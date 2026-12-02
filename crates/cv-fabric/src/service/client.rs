use std::{
    collections::BTreeMap,
    future::Future,
    sync::{Arc, OnceLock},
    time::Duration,
};

use async_trait::async_trait;
use cv_iam::ServiceResource;
use cv_token::{certificate_thumbprint, SERVICE_TOKEN_LIFETIME_SECONDS};
use rustls::{
    pki_types::CertificateDer,
    sign::{CertifiedKey, SingleCertAndKey},
    ClientConfig, RootCertStore,
};
use serde::Deserialize;
use time::OffsetDateTime;
use tokio::{sync::Mutex, time::Instant};
use tonic::{metadata::AsciiMetadataValue, Request};
use url::Url;

use super::{
    issuer::{issuer_client, response_bytes, ISSUER_TIMEOUT},
    IssuerKeys,
    ServiceAuthError::{self, InvalidCredentials, Unavailable},
};
use crate::{ClientTls, CredentialKind, PeerIdentity};

const MAX_EXCHANGE_BYTES: usize = 16 * 1024;

/// An immutable leaf and its private key. Pin a generation when dialing either
/// the token exchange or the destination so a resolver cannot rotate under it.
pub struct ServiceCredential {
    identity: Arc<SingleCertAndKey>,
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
            identity: Arc::new(SingleCertAndKey::from(key)),
        })
    }

    pub fn leaf(&self) -> &CertificateDer<'static> {
        &self.leaf
    }

    pub fn thumbprint(&self) -> &str {
        &self.thumbprint
    }

    pub fn tls(&self, roots: RootCertStore) -> Arc<ClientConfig> {
        cv_tls::client_config(roots, Some(self.identity.clone()))
    }

    pub fn fabric_tls(&self, roots: RootCertStore) -> ClientTls {
        ClientTls::new(roots, self.identity.clone(), vec![b"h2".to_vec()])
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
}

impl HttpTokenExchange {
    pub fn new(endpoint: Url, roots: RootCertStore) -> Result<Self, ServiceAuthError> {
        cv_token::advertise_mtls(&mut serde_json::json!({}), &endpoint).map_err(|_| Unavailable)?;
        Ok(Self { endpoint, roots })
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
        let http = issuer_client(&credential.tls(self.roots.clone()))?;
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
        if now < claims.iat.max(claims.nbf) || now >= claims.exp {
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

    /// Establish a channel generation using the exact identity used for exchange.
    /// Awaiting this before publishing a replacement keeps rollover atomic.
    pub async fn bind<C, F>(
        self: &Arc<Self>,
        audience: ServiceResource,
        connect: impl FnOnce(Arc<ServiceCredential>) -> F,
    ) -> Result<ServiceChannel<C>, ServiceAuthError>
    where
        F: Future<Output = Result<C, ServiceAuthError>>,
    {
        self.metadata(audience).await?;
        let channel = connect(self.credential.clone()).await?;
        self.schedule_refresh(audience);
        Ok(ServiceChannel {
            tokens: self.clone(),
            audience,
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

/// A channel pinned to the leaf used by its token manager. Swap the entire value
/// on renewal. In-flight calls own their original channel and metadata.
#[derive(Clone)]
pub struct ServiceChannel<C> {
    tokens: Arc<ServiceTokenManager>,
    audience: ServiceResource,
    channel: C,
}

impl<C: Clone> ServiceChannel<C> {
    /// Replace the token and channel only after the renewed identity is ready.
    pub async fn renew<F>(
        &mut self,
        tokens: &Arc<ServiceTokenManager>,
        connect: impl FnOnce(Arc<ServiceCredential>) -> F,
    ) -> Result<(), ServiceAuthError>
    where
        F: Future<Output = Result<C, ServiceAuthError>>,
    {
        if self.tokens.issuer.issuer() != tokens.issuer.issuer()
            || self.tokens.client_id != tokens.client_id
        {
            return Err(InvalidCredentials);
        }
        *self = tokens.bind(self.audience, connect).await?;
        Ok(())
    }

    pub async fn request<T>(
        &self,
        mut request: Request<T>,
    ) -> Result<(C, Request<T>), ServiceAuthError> {
        let header = self.tokens.metadata(self.audience).await?;
        request.metadata_mut().insert("authorization", header);
        Ok((self.channel.clone(), request))
    }
}
