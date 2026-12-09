use std::{
    collections::BTreeMap,
    future::Future,
    io,
    path::PathBuf,
    sync::{Arc, OnceLock, RwLock},
    time::Duration,
};

use async_trait::async_trait;
use cv_iam::ServiceResource;
use cv_token::{certificate_thumbprint, SERVICE_TOKEN_LIFETIME_SECONDS};
use futures::future::BoxFuture;
use hyper_util::rt::TokioIo;
use rustls::{
    pki_types::{CertificateDer, ServerName},
    sign::{CertifiedKey, SingleCertAndKey},
    ClientConfig, RootCertStore,
};
use serde::Deserialize;
use time::OffsetDateTime;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    sync::Mutex,
    time::{timeout, Instant},
};
use tonic::{
    body::Body,
    codegen::http::{self, header::AUTHORIZATION},
    metadata::AsciiMetadataValue,
    transport::{Channel, Endpoint},
};
use tower::{service_fn, Service, ServiceExt};
use url::Url;

use super::{
    client_connection,
    issuer::{issuer_client, response_bytes, ISSUER_TIMEOUT},
    IssuerKeys,
    ServiceAuthError::{self, InvalidCredentials, Unavailable},
};
use crate::{
    transport::{parse_address, FabricEndpoint, RPC_TIMEOUT},
    ClientTls, CredentialKind, PeerIdentity, ServerBinding,
};

const MAX_EXCHANGE_BYTES: usize = 16 * 1024;

/// An immutable leaf and its private key. Pin a generation when dialing either
/// the token exchange or the destination so a resolver cannot rotate under it.
pub struct ServiceCredential {
    identity: Arc<CertifiedKey>,
    leaf: CertificateDer<'static>,
    peer: PeerIdentity,
    thumbprint: String,
}

impl ServiceCredential {
    pub fn new(key: CertifiedKey) -> Result<Self, ServiceAuthError> {
        key.keys_match().map_err(|_| InvalidCredentials)?;
        let leaf = key.cert.first().ok_or(InvalidCredentials)?.clone();
        let peer = PeerIdentity::from_leaf(&leaf).ok_or(InvalidCredentials)?;
        if peer.kind() == CredentialKind::MetaPeer {
            return Err(InvalidCredentials);
        }
        Ok(Self {
            thumbprint: certificate_thumbprint(leaf.as_ref()),
            leaf,
            peer,
            identity: Arc::new(key),
        })
    }

    pub fn leaf(&self) -> &CertificateDer<'static> {
        &self.leaf
    }

    pub fn thumbprint(&self) -> &str {
        &self.thumbprint
    }

    pub fn tls(&self, roots: RootCertStore) -> Arc<ClientConfig> {
        cv_tls::client_config(
            roots,
            Some(Arc::new(SingleCertAndKey::from(self.identity.clone()))),
        )
    }

    pub fn fabric_tls(&self, roots: RootCertStore) -> ClientTls {
        ClientTls::new(
            roots,
            Arc::new(SingleCertAndKey::from(self.identity.clone())),
            vec![b"h2".to_vec()],
        )
    }
}

#[async_trait]
pub trait TokenExchange: Send + Sync {
    /// Exchange using precisely this leaf and its key, including for in-process issuance.
    async fn exchange(
        &self,
        client_id: &str,
        audience: ServiceResource,
        credential: &ServiceCredential,
    ) -> Result<String, ServiceAuthError>;
}

pub struct HttpTokenExchange {
    endpoint: Url,
    roots: RootCertStore,
    binding: ServerBinding,
}

impl HttpTokenExchange {
    pub fn new(
        endpoint: Url,
        roots: RootCertStore,
        binding: ServerBinding,
    ) -> Result<Self, ServiceAuthError> {
        cv_token::advertise_mtls(&mut serde_json::json!({}), &endpoint).map_err(|_| Unavailable)?;
        Ok(Self {
            endpoint,
            roots,
            binding,
        })
    }
}

#[derive(Deserialize)]
struct ExchangeResponse {
    access_token: String,
    token_type: String,
    expires_in: u32,
}

#[async_trait]
impl TokenExchange for HttpTokenExchange {
    async fn exchange(
        &self,
        client_id: &str,
        audience: ServiceResource,
        credential: &ServiceCredential,
    ) -> Result<String, ServiceAuthError> {
        let tls = ClientTls::new(
            self.roots.clone(),
            Arc::new(SingleCertAndKey::from(credential.identity.clone())),
            vec![],
        )
        .for_https_server(&self.binding)
        .map_err(|_| InvalidCredentials)?;
        let http = issuer_client(&tls)?;
        let form = [
            ("grant_type", "client_credentials"),
            ("client_id", client_id),
            ("resource", audience.uri()),
        ];
        let response = http
            .post(self.endpoint.clone())
            .form(&form)
            .send()
            .await
            .map_err(|_| Unavailable)?;
        if matches!(
            response.status(),
            reqwest::StatusCode::UNAUTHORIZED
                | reqwest::StatusCode::BAD_REQUEST
                | reqwest::StatusCode::FORBIDDEN
        ) {
            return Err(InvalidCredentials);
        }
        let body = response_bytes(response, MAX_EXCHANGE_BYTES).await?;
        let token: ExchangeResponse = serde_json::from_slice(&body).map_err(|_| Unavailable)?;
        if !token.token_type.eq_ignore_ascii_case("bearer")
            || !(1..=SERVICE_TOKEN_LIFETIME_SECONDS).contains(&token.expires_in)
        {
            return Err(InvalidCredentials);
        }
        Ok(token.access_token)
    }
}

struct CachedToken {
    header: AsciiMetadataValue,
    expires: Instant,
    exp: i64,
    refresh: Instant,
}

impl CachedToken {
    fn current(&self) -> bool {
        Instant::now() < self.expires && OffsetDateTime::now_utc().unix_timestamp() < self.exp
    }
}

#[derive(Default)]
struct TokenState {
    token: Option<CachedToken>,
    retry: Option<(Instant, ServiceAuthError)>,
    failures: u32,
}

#[derive(Default)]
struct TokenSlot {
    state: Mutex<TokenState>,
    refresh: Mutex<()>,
    refresher: OnceLock<tokio::task::JoinHandle<()>>,
}

/// One in-memory cache namespace for (issuer, client ID, leaf thumbprint).
/// Entries are keyed by audience. Reuse the manager across destinations.
pub struct ServiceTokenManager {
    issuer: Arc<IssuerKeys>,
    exchange: Arc<dyn TokenExchange>,
    client_id: String,
    credential: Arc<ServiceCredential>,
    slots: BTreeMap<ServiceResource, TokenSlot>,
}

impl ServiceTokenManager {
    pub fn new(
        issuer: Arc<IssuerKeys>,
        exchange: Arc<dyn TokenExchange>,
        client_id: String,
        credential: Arc<ServiceCredential>,
    ) -> Result<Self, ServiceAuthError> {
        if !cv_iam::resource::valid_id(&client_id) {
            return Err(InvalidCredentials);
        }
        Ok(Self {
            issuer,
            exchange,
            client_id,
            credential,
            slots: ServiceResource::ALL
                .into_iter()
                .map(|resource| (resource, TokenSlot::default()))
                .collect(),
        })
    }

    pub(super) async fn local_credentials(
        &self,
        audience: ServiceResource,
    ) -> Result<(Arc<ServiceCredential>, AsciiMetadataValue), ServiceAuthError> {
        Ok((self.credential.clone(), self.metadata(audience).await?))
    }

    pub async fn verified_claims(
        &self,
        audience: ServiceResource,
    ) -> Result<cv_token::Claims, ServiceAuthError> {
        let header = self.metadata(audience).await?;
        let token = header
            .to_str()
            .map_err(|_| InvalidCredentials)?
            .strip_prefix("Bearer ")
            .ok_or(InvalidCredentials)?;
        self.issuer
            .verify(
                token,
                audience,
                self.credential.peer.node_id(),
                self.credential.leaf(),
            )
            .await
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    pub fn credential(&self) -> &ServiceCredential {
        &self.credential
    }

    async fn metadata(
        &self,
        audience: ServiceResource,
    ) -> Result<AsciiMetadataValue, ServiceAuthError> {
        let state = self.slots[&audience].state.lock().await;
        if let Some(token) = state.token.as_ref().filter(|token| token.current()) {
            return Ok(token.header.clone());
        }
        drop(state);
        self.refresh_slot(audience).await
    }

    async fn refresh_slot(
        &self,
        audience: ServiceResource,
    ) -> Result<AsciiMetadataValue, ServiceAuthError> {
        let slot = &self.slots[&audience];
        let _refresh = slot.refresh.lock().await;
        {
            let state = slot.state.lock().await;
            let now = Instant::now();
            let current = state.token.as_ref().filter(|token| token.current());
            if let Some(token) = current.filter(|token| now < token.refresh) {
                return Ok(token.header.clone());
            }
            if let Some((_, error)) = state.retry.filter(|(retry, _)| now < *retry) {
                return current.map(|token| token.header.clone()).ok_or(error);
            }
        }
        let refreshed = self.refresh(audience).await;
        let mut state = slot.state.lock().await;
        match refreshed {
            Ok(token) => {
                let header = token.header.clone();
                *state = TokenState {
                    token: Some(token),
                    ..TokenState::default()
                };
                Ok(header)
            }
            Err(error) => {
                if error != Unavailable {
                    state.token = None;
                }
                let wait = Duration::from_millis((500_u64 << state.failures).min(30_000));
                state.failures = (state.failures + 1).min(6);
                let now = Instant::now();
                let retry = state
                    .token
                    .as_ref()
                    .filter(|token| token.current())
                    .map_or(now + wait, |token| (now + wait).min(token.expires));
                state.retry = Some((retry, error));
                state
                    .token
                    .as_ref()
                    .filter(|token| token.current())
                    .map(|token| token.header.clone())
                    .ok_or(error)
            }
        }
    }

    async fn refresh(&self, audience: ServiceResource) -> Result<CachedToken, ServiceAuthError> {
        let access_token = tokio::time::timeout(
            ISSUER_TIMEOUT,
            self.exchange
                .exchange(&self.client_id, audience, &self.credential),
        )
        .await
        .map_err(|_| Unavailable)??;
        let claims = self
            .issuer
            .verify(
                &access_token,
                audience,
                self.credential.peer.node_id(),
                &self.credential.leaf,
            )
            .await?;
        let now = OffsetDateTime::now_utc().unix_timestamp();
        if now >= claims.exp {
            return Err(InvalidCredentials);
        }
        let age = Instant::now();
        let lifetime = Duration::from_secs((claims.exp - claims.iat) as u64);
        let remaining = Duration::from_secs((claims.exp - now) as u64);
        let mut byte = [0];
        aws_lc_rs::rand::fill(&mut byte).map_err(|_| Unavailable)?;
        // Jitter by +/- 5% of the signed lifetime around the two-thirds point.
        let lead = lifetime.mul_f64(1.0 / 3.0 + (f64::from(byte[0]) / 255.0 - 0.5) / 10.0);
        let mut header: AsciiMetadataValue = format!("Bearer {access_token}")
            .parse()
            .map_err(|_| InvalidCredentials)?;
        header.set_sensitive(true);
        Ok(CachedToken {
            header,
            expires: age + remaining,
            exp: claims.exp,
            refresh: age
                + remaining
                    .saturating_sub(lead)
                    .max(Duration::from_secs(1).min(remaining / 2)),
        })
    }

    fn schedule_refresh(self: &Arc<Self>, audience: ServiceResource) {
        self.slots[&audience].refresher.get_or_init(|| {
            let manager = Arc::downgrade(self);
            tokio::spawn(async move {
                while let Some(current) = manager.upgrade() {
                    let next = {
                        let state = current.slots[&audience].state.lock().await;
                        state
                            .retry
                            .map(|(retry, _)| retry)
                            .or_else(|| state.token.as_ref().map(|token| token.refresh))
                    };
                    let Some(next) = next else { break };
                    drop(current);
                    tokio::time::sleep_until(next).await;
                    let Some(current) = manager.upgrade() else {
                        break;
                    };
                    let _ = current.refresh_slot(audience).await;
                }
            })
        });
    }

    /// Open the destination using the same immutable identity as token exchange.
    pub async fn bind(
        self: &Arc<Self>,
        audience: ServiceResource,
        endpoint: FabricEndpoint,
        roots: RootCertStore,
        server_kind: CredentialKind,
        server_binding: ServerBinding,
    ) -> Result<ServiceChannel, ServiceAuthError> {
        let authority = parse_address(&endpoint.address).map_err(|_| Unavailable)?;
        let host = authority.host().trim_matches(['[', ']']).to_owned();
        let port = authority.port_u16().ok_or(Unavailable)?;
        let destination = Destination {
            endpoint,
            roots,
            server_kind,
            server_binding,
        };
        self.bind_with(audience, destination, move || {
            let host = host.clone();
            async move {
                let stream = TcpStream::connect((host.as_str(), port)).await?;
                stream.set_nodelay(true)?;
                Ok(stream)
            }
        })
        .await
    }

    /// Bind the token and TLS connection to a specific node-agent assignment.
    pub async fn bind_node_assignment(
        self: &Arc<Self>,
        endpoint: FabricEndpoint,
        roots: RootCertStore,
        assignment: String,
    ) -> Result<ServiceChannel, ServiceAuthError> {
        if !cv_iam::resource::valid_uuid(&assignment) {
            return Err(InvalidCredentials);
        }
        self.bind(
            ServiceResource::NodeAgent,
            endpoint,
            roots,
            CredentialKind::Node,
            ServerBinding {
                component: "node-agent".into(),
                assignment_id: assignment,
            },
        )
        .await
    }

    /// Bind a pinned service to a caller-supplied transport, including in-memory I/O.
    pub async fn bind_with_connector<I, F>(
        self: &Arc<Self>,
        audience: ServiceResource,
        endpoint: FabricEndpoint,
        roots: RootCertStore,
        server_kind: CredentialKind,
        server_binding: ServerBinding,
        dial: impl Fn() -> F + Send + Sync + 'static,
    ) -> Result<ServiceChannel, ServiceAuthError>
    where
        I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        F: Future<Output = io::Result<I>> + Send + 'static,
    {
        self.bind_with(
            audience,
            Destination {
                endpoint,
                roots,
                server_kind,
                server_binding,
            },
            dial,
        )
        .await
    }

    pub(super) async fn bind_with<I, F>(
        self: &Arc<Self>,
        audience: ServiceResource,
        destination: Destination,
        dial: impl Fn() -> F + Send + Sync + 'static,
    ) -> Result<ServiceChannel, ServiceAuthError>
    where
        I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        F: Future<Output = io::Result<I>> + Send + 'static,
    {
        let dial = Arc::new(dial);
        let connect: Connect = Arc::new(move |tokens, destination| {
            let dial = dial.clone();
            Box::pin(async move {
                destination
                    .connect(&tokens.credential, move || dial())
                    .await
            })
        });
        let generation = self.open(audience, &destination, &connect).await?;
        Ok(ServiceChannel {
            inner: Arc::new(ChannelState {
                audience,
                destination,
                connect,
                generation: RwLock::new(Arc::new(generation)),
                renewal: Mutex::default(),
            }),
        })
    }

    async fn open(
        self: &Arc<Self>,
        audience: ServiceResource,
        destination: &Destination,
        connect: &Connect,
    ) -> Result<ChannelGeneration, ServiceAuthError> {
        self.metadata(audience).await?;
        let channel = connect(self.clone(), destination.clone()).await?;
        self.metadata(audience).await?;
        self.schedule_refresh(audience);
        Ok(ChannelGeneration {
            tokens: self.clone(),
            channel,
        })
    }
}

impl Drop for ServiceTokenManager {
    fn drop(&mut self) {
        for slot in self.slots.values() {
            if let Some(task) = slot.refresher.get() {
                task.abort();
            }
        }
    }
}

#[derive(Clone)]
pub(super) struct Destination {
    pub(super) endpoint: FabricEndpoint,
    pub(super) roots: RootCertStore,
    pub(super) server_kind: CredentialKind,
    pub(super) server_binding: ServerBinding,
}

impl Destination {
    async fn connect<I, F>(
        &self,
        credential: &ServiceCredential,
        dial: impl Fn() -> F + Send + Sync + 'static,
    ) -> Result<Channel, ServiceAuthError>
    where
        I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        F: Future<Output = io::Result<I>> + Send + 'static,
    {
        let authority = parse_address(&self.endpoint.address).map_err(|_| Unavailable)?;
        let endpoint =
            Endpoint::from_shared(format!("http://{authority}")).map_err(|_| Unavailable)?;
        let origin = format!("https://{authority}")
            .parse()
            .map_err(|_| Unavailable)?;
        let config = credential
            .fabric_tls(self.roots.clone())
            .for_server(
                &self.endpoint.node_id,
                self.server_kind,
                &self.server_binding,
            )
            .map_err(|_| InvalidCredentials)?;
        let server_name =
            ServerName::try_from(self.endpoint.node_id.clone()).map_err(|_| InvalidCredentials)?;
        let credential = credential.identity.clone();
        let connector = service_fn(move |_| {
            let (config, credential, server_name, stream) = (
                config.clone(),
                credential.clone(),
                server_name.clone(),
                dial(),
            );
            async move {
                timeout(RPC_TIMEOUT, async {
                    let stream =
                        client_connection::connect(config, &credential, server_name, stream.await?)
                            .await?;
                    Ok::<_, io::Error>(TokioIo::new(stream))
                })
                .await?
            }
        });
        endpoint
            .origin(origin)
            .connect_with_connector(connector)
            .await
            .map_err(|_| Unavailable)
    }
}

type Connect = Arc<
    dyn Fn(
            Arc<ServiceTokenManager>,
            Destination,
        ) -> BoxFuture<'static, Result<Channel, ServiceAuthError>>
        + Send
        + Sync,
>;

/// Retains one token manager per current file-backed leaf. Existing channels
/// pair a replacement with its token through `renew_for`.
pub struct RotatingServiceTokens {
    current: Mutex<Arc<ServiceTokenManager>>,
    files: OnceLock<(PathBuf, PathBuf)>,
}

impl RotatingServiceTokens {
    pub fn new(manager: Arc<ServiceTokenManager>) -> Self {
        Self {
            current: Mutex::new(manager),
            files: OnceLock::new(),
        }
    }

    pub fn watch_files(&self, certificate: PathBuf, key: PathBuf) -> Result<(), ServiceAuthError> {
        self.files.set((certificate, key)).map_err(|_| Unavailable)
    }

    pub async fn current(&self) -> Result<Arc<ServiceTokenManager>, ServiceAuthError> {
        let mut current = self.current.lock().await;
        if let Some((certificate, key)) = self.files.get().cloned() {
            let certified = tokio::task::spawn_blocking(move || {
                let resolver =
                    cv_tls::load_cert_resolver(&certificate, &key).map_err(|_| Unavailable)?;
                rustls::client::ResolvesClientCert::resolve(resolver.as_ref(), &[], &[])
                    .ok_or(InvalidCredentials)
            })
            .await
            .map_err(|_| Unavailable)??;
            if certified.cert.first() != Some(current.credential.leaf()) {
                *current = Arc::new(ServiceTokenManager::new(
                    current.issuer.clone(),
                    current.exchange.clone(),
                    current.client_id.clone(),
                    Arc::new(ServiceCredential::new((*certified).clone())?),
                )?);
            }
        }
        Ok(current.clone())
    }
}

struct ChannelGeneration {
    tokens: Arc<ServiceTokenManager>,
    channel: Channel,
}

struct ChannelState {
    audience: ServiceResource,
    destination: Destination,
    connect: Connect,
    generation: RwLock<Arc<ChannelGeneration>>,
    renewal: Mutex<()>,
}

/// A tonic transport that injects its token inside dispatch. Each call snapshots
/// one immutable TLS generation. Clones observe the same atomic renewal.
#[derive(Clone)]
pub struct ServiceChannel {
    inner: Arc<ChannelState>,
}

impl ServiceChannel {
    pub async fn renew_for(
        &self,
        tokens: &Arc<ServiceTokenManager>,
    ) -> Result<(), ServiceAuthError> {
        if Arc::ptr_eq(&self.generation()?.tokens, tokens) {
            return Ok(());
        }
        self.renew(tokens).await
    }

    pub async fn renew(&self, tokens: &Arc<ServiceTokenManager>) -> Result<(), ServiceAuthError> {
        let _renewal = self.inner.renewal.lock().await;
        let current = self.generation()?;
        if current.tokens.issuer.issuer() != tokens.issuer.issuer()
            || current.tokens.client_id != tokens.client_id
        {
            return Err(InvalidCredentials);
        }
        let next = tokens
            .open(
                self.inner.audience,
                &self.inner.destination,
                &self.inner.connect,
            )
            .await?;
        *self.inner.generation.write().map_err(|_| Unavailable)? = Arc::new(next);
        Ok(())
    }

    fn generation(&self) -> Result<Arc<ChannelGeneration>, ServiceAuthError> {
        self.inner
            .generation
            .read()
            .map(|generation| generation.clone())
            .map_err(|_| Unavailable)
    }
}

impl Service<http::Request<Body>> for ServiceChannel {
    type Response = http::Response<Body>;
    type Error = tonic::transport::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, mut request: http::Request<Body>) -> Self::Future {
        let generation = self.generation();
        let audience = self.inner.audience;
        Box::pin(async move {
            let generation = match generation {
                Ok(generation) => generation,
                Err(error) => return Ok(tonic::Status::from(error).into_http()),
            };
            let token = match generation.tokens.metadata(audience).await {
                Ok(token) => token,
                Err(error) => return Ok(tonic::Status::from(error).into_http()),
            };
            let mut header = http::HeaderValue::from_bytes(token.as_encoded_bytes())
                .expect("valid authorization metadata");
            header.set_sensitive(true);
            request.headers_mut().insert(AUTHORIZATION, header);
            generation.channel.clone().oneshot(request).await
        })
    }
}
