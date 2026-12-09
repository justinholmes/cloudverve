use std::{
    collections::{BTreeMap, HashMap},
    future::Future,
    io,
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use crate::listener::{peer_leaf, server_tls, BoundListener, TlsFiles, TlsPeer};
use axum::{
    extract::{rejection::FormRejection, ConnectInfo, Form, State},
    http::{
        header::{AUTHORIZATION, CACHE_CONTROL, PRAGMA, WWW_AUTHENTICATE},
        HeaderMap, HeaderName, HeaderValue, StatusCode,
    },
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use cv_fabric::{
    service::{
        IssuerKeys, PublishedKeys, ServiceAuthError, ServiceCa, ServiceCredential, ServiceTrust,
        TokenExchange,
    },
    CredentialKind, PeerIdentity,
};
use cv_iam::{
    AuthorizationContext, ComponentKind, IamError, IamMutation, IamRepo, InstanceIdentity,
    Principal, ResourceName, ServiceResource, SystemBootstrap, SystemControlSeed,
};
use cv_meta::{Compare, MetaStore};
use cv_registry::RegistryRepo;
use cv_tls::ClientAuth;
use cv_token::{
    Claims, DelegationScope, SigningKeyProvider, TokenType, SERVICE_TOKEN_LIFETIME_SECONDS,
};
use rustls::{
    pki_types::{CertificateDer, ServerName},
    ClientConfig, RootCertStore, ServerConfig,
};
use serde::{Deserialize, Serialize};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use url::Url;
use uuid::Uuid;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceIdentitySettings {
    pub listen: SocketAddr,
    pub endpoint: String,
    pub registry_region: String,
    pub tls: TlsFiles,
    pub issuing_cas: Vec<IssuingCaFile>,
    pub controls: Vec<SystemControlSeed>,
    pub meta_client: Option<MetaClientSettings>,
    #[serde(default)]
    pub components: Vec<SystemControlSeed>,
    #[serde(default)]
    pub local_clients: BTreeMap<ComponentKind, MetaClientSettings>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MetaClientSettings {
    pub client_id: String,
    pub identity: TlsFiles,
    pub issuer_ca: PathBuf,
    pub token_endpoint: String,
    pub token_server: cv_fabric::ServerBinding,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IssuingCaFile {
    pub region: String,
    pub component: ComponentKind,
    pub cert: PathBuf,
}

pub(crate) struct IssuingClient {
    pub identity: InstanceIdentity,
    pub principal: Principal,
    pub(crate) authorization: Compare,
}

pub(crate) enum IssuedClaims<'a> {
    Access {
        resource: ServiceResource,
        leaf: &'a [u8],
    },
    Workload {
        subject: &'a cv_iam::Member,
        audience: &'a str,
    },
}

/// One issuer and its dedicated mTLS transport. Both issuance paths use the same
/// configured trust, IAM repository, resource allowlist and signing key provider.
pub struct ServiceTokens {
    endpoint: Url,
    listen: SocketAddr,
    tls: Arc<ServerConfig>,
    trust: Arc<ServiceTrust>,
    bootstrap: SystemBootstrap,
    controls: Vec<SystemControlSeed>,
    local_clients: BTreeMap<ComponentKind, MetaClientSettings>,
    repo: IamRepo<dyn MetaStore>,
    registries: BTreeMap<String, RegistryRepo<dyn MetaStore>>,
    registry_region: String,
    keys: Arc<dyn SigningKeyProvider>,
}

impl ServiceTokens {
    /// Supply authoritative registry stores keyed by region. Use leader-local
    /// stores for replicated metadata to avoid forwarding issuer liveness reads.
    pub fn new(
        mut settings: ServiceIdentitySettings,
        issuer: String,
        keys: Arc<dyn SigningKeyProvider>,
        store: Arc<dyn MetaStore>,
        regional_stores: BTreeMap<String, Arc<dyn MetaStore>>,
    ) -> io::Result<Self> {
        let issuer_url = Url::parse(&issuer).map_err(io::Error::other)?;
        cv_token::discovery_document(&issuer_url).map_err(io::Error::other)?;
        let endpoint = Url::parse(&settings.endpoint).map_err(io::Error::other)?;
        cv_token::advertise_mtls(&mut serde_json::json!({}), &endpoint)
            .map_err(io::Error::other)?;
        let mut authorities = Vec::new();
        for file in settings.issuing_cas {
            let mut chain = cv_tls::load_cert_chain(&file.cert)?;
            if chain.len() != 1 {
                return Err(invalid_config(
                    "an issuing CA file must contain exactly one certificate",
                ));
            }
            authorities.push(ServiceCa {
                region: file.region,
                component: file.component,
                certificate: chain.remove(0),
            });
        }
        let trust = Arc::new(ServiceTrust::new(authorities)?);
        if settings.controls.is_empty() {
            return Err(invalid_config(
                "service identity requires the initial control instances",
            ));
        }
        if settings
            .controls
            .iter()
            .any(|seed| seed.instance.identity.trust.component != ComponentKind::Control)
        {
            return Err(invalid_config(
                "bootstrap controls must use control credentials",
            ));
        }
        settings.controls.append(&mut settings.components);
        let registries: BTreeMap<_, _> = regional_stores
            .into_iter()
            .map(|(region, store)| {
                RegistryRepo::new(store, region.clone()).map(|repo| (region, repo))
            })
            .collect::<Result<_, _>>()
            .map_err(io::Error::other)?;
        if !registries.contains_key(&settings.registry_region) {
            return Err(invalid_config(
                "registry_region requires an authoritative registry store",
            ));
        }
        Ok(Self {
            endpoint,
            listen: settings.listen,
            tls: server_tls(&settings.tls, ClientAuth::Required(trust.roots().clone()))?,
            bootstrap: SystemBootstrap {
                issuer,
                trust: trust.identities().cloned().collect(),
            },
            trust,
            controls: settings.controls,
            local_clients: settings.local_clients,
            repo: IamRepo::from_shared(store),
            registries,
            registry_region: settings.registry_region,
            keys,
        })
    }

    pub fn trust(&self) -> Arc<ServiceTrust> {
        self.trust.clone()
    }

    pub fn issuer_keys(&self) -> Result<Arc<IssuerKeys>, ServiceAuthError> {
        Ok(Arc::new(IssuerKeys::new(
            self.bootstrap.issuer.clone(),
            Arc::new(PublishedKeys(self.keys.clone())),
            Duration::from_secs(30),
        )?))
    }

    pub fn delegation_signer(&self) -> Arc<dyn SigningKeyProvider> {
        self.keys.clone()
    }

    pub fn registry_region(&self) -> &str {
        &self.registry_region
    }

    pub fn endpoint(&self) -> &Url {
        &self.endpoint
    }

    pub fn bootstrap_settings(&self) -> (&SystemBootstrap, &[SystemControlSeed]) {
        (&self.bootstrap, &self.controls)
    }

    pub async fn bootstrap(&self) -> Result<(), IamError> {
        self.bootstrap_with(None).await
    }

    pub async fn bootstrap_with(&self, extra: Option<IamMutation<()>>) -> Result<(), IamError> {
        self.repo
            .bootstrap_system_identity_with(&self.bootstrap, &self.controls, extra)
            .await
    }

    pub fn registry_meta_client(
        &self,
        raft: &cv_meta::RaftStore,
        identity: &cv_meta::MetaServiceIdentity,
        sender: u64,
    ) -> io::Result<cv_meta::RaftStore> {
        let settings = self
            .local_clients
            .get(&ComponentKind::Registry)
            .ok_or_else(|| invalid_config("registry requires a dedicated MetaStore client"))?;
        let tokens = self.client_tokens(settings)?;
        self.verify_meta_client(
            &settings.client_id,
            tokens.credential(),
            raft,
            sender,
            false,
        )?;
        raft.component_client(
            identity,
            tokens,
            settings.identity.cert.clone(),
            settings.identity.key.clone(),
        )
        .map_err(io::Error::other)
    }

    pub fn client_tokens(
        &self,
        settings: &MetaClientSettings,
    ) -> io::Result<Arc<cv_fabric::service::ServiceTokenManager>> {
        use cv_fabric::service::{HttpTokenExchange, ServiceTokenManager};
        let resolver = cv_tls::load_cert_resolver(&settings.identity.cert, &settings.identity.key)?;
        let key = rustls::client::ResolvesClientCert::resolve(resolver.as_ref(), &[], &[])
            .ok_or_else(|| invalid_config("local component key is unavailable"))?;
        let credential =
            Arc::new(ServiceCredential::new((*key).clone()).map_err(io::Error::other)?);
        let exchange = Arc::new(
            HttpTokenExchange::new(
                settings.token_endpoint.parse().map_err(io::Error::other)?,
                cv_tls::load_roots(&settings.issuer_ca)?,
                settings.token_server.clone(),
            )
            .map_err(io::Error::other)?,
        );
        Ok(Arc::new(
            ServiceTokenManager::new(
                self.issuer_keys().map_err(io::Error::other)?,
                exchange,
                settings.client_id.clone(),
                credential,
            )
            .map_err(io::Error::other)?,
        ))
    }

    pub fn local_client(
        &self,
        component: ComponentKind,
        store: Arc<dyn MetaStore>,
    ) -> io::Result<cv_fabric::service::InProcessClient> {
        use cv_fabric::service::{
            IamServiceAuthorizer, InProcessClient, RotatingServiceTokens, ServiceVerifier,
        };
        let settings = self
            .local_clients
            .get(&component)
            .ok_or_else(|| invalid_config("a local component service client is required"))?;
        let manager = self.client_tokens(settings)?;
        let identity = self
            .trust
            .identify(manager.credential().leaf(), CredentialKind::Node)
            .ok_or_else(|| {
                invalid_config("local service client does not match configured trust")
            })?;
        if identity.trust.component != component
            || identity.trust.region != self.registry_region
            || !self.controls.iter().any(|seed| {
                seed.instance.identity == identity
                    && seed.instance.client_id == settings.client_id
                    && seed.instance.resources.contains(&ServiceResource::Control)
            })
        {
            return Err(invalid_config(
                "local service client has no committed control audience grant",
            ));
        }
        let keys = self.issuer_keys().map_err(io::Error::other)?;
        let tokens = RotatingServiceTokens::new(manager);
        tokens
            .watch_files(
                settings.identity.cert.clone(),
                settings.identity.key.clone(),
            )
            .map_err(io::Error::other)?;
        let authorizer = IamServiceAuthorizer::new(
            IamRepo::from_shared(store.clone()),
            Arc::new(ActiveComponent(store)),
        );
        Ok(InProcessClient::new(
            ServiceVerifier::new(self.trust(), keys, Arc::new(authorizer)),
            tokens,
            component,
        ))
    }

    pub fn verify_meta_client(
        &self,
        client_id: &str,
        credential: &ServiceCredential,
        raft: &cv_meta::RaftStore,
        sender: u64,
        control: bool,
    ) -> io::Result<()> {
        let identity = self
            .trust
            .identify(credential.leaf(), CredentialKind::Node)
            .ok_or_else(|| invalid_config("MetaStore client does not match configured trust"))?;
        let seed = self
            .controls
            .iter()
            .find(|seed| {
                seed.instance.identity == identity
                    && seed.instance.client_id == client_id
                    && seed.instance.resources.contains(&ServiceResource::Meta)
            })
            .ok_or_else(|| invalid_config("MetaStore client has no committed service seed"))?;
        raft.verify_client_member(&identity.node_id)
            .map_err(io::Error::other)?;
        let cluster = raft.cluster_digest();
        let granted = |action, relay| {
            seed.instance.meta_grants.iter().any(|grant| {
                grant.cluster == cluster
                    && grant.sender == sender
                    && grant.action == action
                    && (action != cv_iam::MetaAction::Forward
                        || if control {
                            !grant.key_prefixes.is_empty()
                        } else {
                            registry_forward_ready(grant, &self.registry_region)
                        })
                    && grant.relay == relay
            })
        };
        use cv_iam::MetaAction;
        let component = if control {
            ComponentKind::MetaClient
        } else {
            ComponentKind::Registry
        };
        if identity.trust.component != component
            || identity.trust.region != self.registry_region
            || !granted(MetaAction::Forward, false)
            || !granted(MetaAction::ReadIndex, false)
            || !granted(MetaAction::Forward, true)
            || (control && !granted(MetaAction::Status, false))
        {
            return Err(invalid_config(
                "MetaStore client is missing required cluster and sender grants",
            ));
        }
        Ok(())
    }

    pub async fn bind(&self) -> io::Result<BoundListener> {
        BoundListener::bind_mtls(self.listen, self.tls.clone()).await
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/v1/token", post(exchange))
            .with_state(self)
    }

    /// Use the local issuer with the same TLS identity as the destination channel.
    pub fn in_process_exchange(self: Arc<Self>, roots: RootCertStore) -> impl TokenExchange {
        InProcessExchange {
            issuer: self,
            roots,
        }
    }

    /// Exchange a registered instance credential without a network connection.
    /// The in-memory TLS handshake verifies possession of the current private key
    /// and supplies exactly the leaf that authenticated the TLS client.
    pub async fn issue_in_process(
        &self,
        client: Arc<ClientConfig>,
        server_name: ServerName<'static>,
        client_id: &str,
        resource: ServiceResource,
    ) -> Result<ServiceToken, ExchangeError> {
        let (client_io, server_io) = tokio::io::duplex(32 * 1024);
        let connector = TlsConnector::from(client);
        let acceptor = TlsAcceptor::from(self.tls.clone());
        let (_client, server) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::try_join!(
                connector.connect(server_name, client_io),
                acceptor.accept(server_io),
            )
        })
        .await
        .map_err(|_| ExchangeError::InvalidClient)?
        .map_err(|_| ExchangeError::InvalidClient)?;
        let leaf = peer_leaf(server.get_ref().1).ok_or(ExchangeError::InvalidClient)?;
        self.issue(&leaf, client_id, resource).await
    }

    async fn issue(
        &self,
        leaf: &CertificateDer<'_>,
        client_id: &str,
        resource: ServiceResource,
    ) -> Result<ServiceToken, ExchangeError> {
        let client = self.authenticate(leaf, Some(client_id), resource).await?;
        let access_token = self
            .finish_issuance(
                &client,
                IssuedClaims::Access {
                    resource,
                    leaf: leaf.as_ref(),
                },
                async { Ok::<_, ExchangeError>(()) },
            )
            .await?;
        Ok(ServiceToken {
            access_token,
            token_type: "Bearer",
            expires_in: SERVICE_TOKEN_LIFETIME_SECONDS,
        })
    }

    pub(crate) async fn authenticate(
        &self,
        leaf: &CertificateDer<'_>,
        client_id: Option<&str>,
        resource: ServiceResource,
    ) -> Result<IssuingClient, ExchangeError> {
        let peer = PeerIdentity::from_leaf(leaf).ok_or(ExchangeError::InvalidClient)?;
        let identity = self
            .trust
            .identify(leaf, peer.kind())
            .ok_or(ExchangeError::InvalidClient)?;
        if peer.kind() == CredentialKind::Command
            && (client_id.is_none()
                || !matches!(
                    identity.trust.component,
                    ComponentKind::Control | ComponentKind::StorageWorker
                ))
        {
            return Err(ExchangeError::InvalidClient);
        }
        let authorization = self.repo.authorization_precondition().await?;
        let resolved;
        let client_id = match client_id {
            Some(id) => id,
            None => {
                resolved = self.repo.system_instance_client_id(&identity).await?;
                &resolved
            }
        };
        let principal = self
            .repo
            .authenticate_system_instance(client_id, &identity, resource, &self.bootstrap.issuer)
            .await?;
        self.require_active_assignment(&identity).await?;
        Ok(IssuingClient {
            identity,
            principal,
            authorization,
        })
    }

    pub(crate) async fn require_active_assignment(
        &self,
        identity: &InstanceIdentity,
    ) -> Result<(), ExchangeError> {
        let id =
            Uuid::parse_str(&identity.assignment_id).map_err(|_| ExchangeError::InvalidClient)?;
        if self
            .registry(&identity.trust.region)?
            .is_assignment_retired(id)
            .await
            .map_err(|_| ExchangeError::Unavailable)?
        {
            return Err(ExchangeError::InvalidClient);
        }
        Ok(())
    }

    pub(crate) fn registry(
        &self,
        region: &str,
    ) -> Result<&RegistryRepo<dyn MetaStore>, ExchangeError> {
        self.registries
            .get(region)
            .ok_or(ExchangeError::Unavailable)
    }

    pub(crate) fn iam(&self) -> &IamRepo<dyn MetaStore> {
        &self.repo
    }

    pub(crate) fn verify_caller_token(
        &self,
        client: &IssuingClient,
        leaf: &[u8],
        bearer: &str,
        resource: ServiceResource,
    ) -> Result<(), ExchangeError> {
        let keys = self.verification_keys()?;
        let claims = cv_token::verify_certificate_bound(
            &keys,
            bearer,
            &self.bootstrap.issuer,
            resource,
            &client.identity.node_id,
            leaf,
        )
        .map_err(|_| ExchangeError::InvalidClient)?;
        if claims.access_member().as_ref() != Some(client.principal.member())
            || claims.cv_epoch != Some(client.principal.credential_epoch())
        {
            return Err(ExchangeError::InvalidClient);
        }
        Ok(())
    }

    fn verification_keys(&self) -> Result<Vec<cv_token::VerificationKey>, ExchangeError> {
        self.keys
            .verification_keys()
            .map_err(|_| ExchangeError::Unavailable)
    }

    pub(crate) async fn authorize_delegation_origin(
        &self,
        principal: &Principal,
        target: ResourceName<'_>,
        permission: &str,
    ) -> Result<(), IamError> {
        let (grants, _) = self
            .repo
            .authorize(principal, target, &[permission], AuthorizationContext::None)
            .await?;
        if grants.contains(permission) {
            Ok(())
        } else {
            Err(IamError::PermissionDenied(
                "Delegation origin lacks authority".into(),
            ))
        }
    }

    pub(crate) fn verify_delegation(
        &self,
        token: &str,
        scope: &DelegationScope,
        valid_until: i64,
    ) -> Result<(), ExchangeError> {
        self.delegation_expiry(token, scope, valid_until)
            .map(|_| ())
    }

    fn delegation_expiry(
        &self,
        token: &str,
        scope: &DelegationScope,
        valid_until: i64,
    ) -> Result<i64, ExchangeError> {
        cv_token::verified_delegation_expiry(
            &self.verification_keys()?,
            token,
            &self.bootstrap.issuer,
            scope,
            valid_until,
        )
        .map_err(|_| ExchangeError::InvalidClient)
    }

    /// Sign only after the controller has checked the originating operation.
    pub(crate) async fn issue_delegation<E: From<ExchangeError>>(
        &self,
        authorization: Compare,
        scope: &DelegationScope,
        valid_until: i64,
        recheck: impl Future<Output = Result<(), E>>,
    ) -> Result<(String, i64), E> {
        let token = self.signed(cv_token::mint_delegation(
            self.keys.as_ref(),
            &self.bootstrap.issuer,
            scope,
            valid_until,
        ))?;
        recheck.await?;
        let expires_at = self.delegation_expiry(&token, scope, valid_until)?;
        self.require_authorization(&authorization).await?;
        tracing::info!(target: "cloudverve::audit", event = "delegation-issued", origin = %scope.principal,
            action = %scope.action, resource_uid = %scope.resource_uid, operation = %scope.operation,
            caller_registration = %scope.caller_registration, recipient_assignment = %scope.recipient_assignment);
        Ok((token, expires_at))
    }

    fn signed(&self, result: cv_token::Result<String>) -> Result<String, ExchangeError> {
        result.map_err(|error| {
            tracing::error!(%error, "Service token signing failed");
            ExchangeError::Unavailable
        })
    }

    async fn require_authorization(&self, authorization: &Compare) -> Result<(), ExchangeError> {
        if self.repo.authorization_precondition().await? != *authorization {
            return Err(ExchangeError::Unavailable);
        }
        Ok(())
    }

    /// Sign and release tokens through one issuer, with a final authority fence
    /// and one audit event for every successfully issued token.
    pub(crate) async fn finish_issuance<E: From<ExchangeError>>(
        &self,
        client: &IssuingClient,
        target: IssuedClaims<'_>,
        recheck: impl Future<Output = Result<(), E>>,
    ) -> Result<String, E> {
        let issuer = &self.bootstrap.issuer;
        let (claims, kind) = match target {
            IssuedClaims::Access { resource, leaf } => (
                Claims::certificate_bound(
                    issuer,
                    &client.principal,
                    resource,
                    &client.identity.node_id,
                    leaf,
                )
                .map_err(|_| ExchangeError::Unavailable)?,
                TokenType::Access,
            ),
            IssuedClaims::Workload { subject, audience } => (
                Claims::new(issuer, subject.to_string(), audience),
                TokenType::Identity,
            ),
        };
        let token = self.signed(cv_token::mint(self.keys.as_ref(), &claims, kind))?;
        self.require_active_assignment(&client.identity).await?;
        recheck.await?;
        self.require_authorization(&client.authorization).await?;
        tracing::info!(target: "cloudverve::audit", event = "token-issued",
            caller = %client.principal.stable_identity(), assignment = %client.identity.assignment_id,
            subject = %claims.sub, audience = ?claims.aud, token_id = %claims.jti);
        Ok(token)
    }
}

struct ActiveComponent(Arc<dyn MetaStore>);

#[async_trait::async_trait]
impl cv_fabric::service::AssignmentAuthorizer for ActiveComponent {
    async fn authorize(
        &self,
        caller: &cv_fabric::service::ServiceCaller,
        _: cv_fabric::service::ServiceMethod,
        _: cv_fabric::service::RpcTarget<'_>,
        _: &(dyn std::any::Any + Sync),
    ) -> Result<Vec<cv_meta::Compare>, ServiceAuthError> {
        let identity = caller.instance();
        let key = format!(
            "node-assignments-retired/{}/{}",
            identity.trust.region, identity.assignment_id
        )
        .into_bytes();
        if self
            .0
            .get(&key)
            .await
            .map_err(|_| ServiceAuthError::Unavailable)?
            .is_some()
        {
            return Err(ServiceAuthError::InvalidCredentials);
        }
        Ok(vec![cv_meta::Compare::Missing(key)])
    }
}

struct InProcessExchange {
    issuer: Arc<ServiceTokens>,
    roots: RootCertStore,
}

#[async_trait::async_trait]
impl TokenExchange for InProcessExchange {
    async fn exchange(
        &self,
        client_id: &str,
        audience: ServiceResource,
        credential: &ServiceCredential,
    ) -> Result<String, ServiceAuthError> {
        let host = self
            .issuer
            .endpoint
            .host_str()
            .ok_or(ServiceAuthError::Unavailable)?;
        let name = ServerName::try_from(host.trim_matches(['[', ']']).to_owned())
            .map_err(|_| ServiceAuthError::Unavailable)?;
        self.issuer
            .issue_in_process(
                credential.tls(self.roots.clone()),
                name,
                client_id,
                audience,
            )
            .await
            .map(|token| token.access_token)
            .map_err(|error| match error {
                ExchangeError::Unavailable => ServiceAuthError::Unavailable,
                _ => ServiceAuthError::InvalidCredentials,
            })
    }
}

fn registry_forward_ready(grant: &cv_iam::MetaGrant, region: &str) -> bool {
    let retired = format!("node-assignments-retired/{region}/");
    cv_meta::valid_registry_forward_grant(grant, region)
        && grant.manage_leases
        && ["nodes/", "node-registrations/", retired.as_str()]
            .into_iter()
            .all(|prefix| grant.key_prefixes.contains(prefix))
}

fn invalid_config(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[derive(Serialize)]
pub struct ServiceToken {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: u32,
}

#[derive(Debug, thiserror::Error)]
pub enum ExchangeError {
    #[error("Invalid client credentials")]
    InvalidClient,
    #[error("Invalid token request")]
    InvalidRequest,
    #[error("Unsupported grant type")]
    UnsupportedGrant,
    #[error("Invalid target resource")]
    InvalidTarget,
    #[error("Service token exchange unavailable")]
    Unavailable,
}

impl From<IamError> for ExchangeError {
    fn from(error: IamError) -> Self {
        match error {
            IamError::Unauthenticated => Self::InvalidClient,
            IamError::InvalidArgument(_) => Self::InvalidTarget,
            _ => Self::Unavailable,
        }
    }
}

type TokenForm = Form<Vec<(String, String)>>;

async fn exchange(
    State(tokens): State<Arc<ServiceTokens>>,
    peer: Option<axum::Extension<ConnectInfo<TlsPeer>>>,
    headers: HeaderMap,
    form: Result<TokenForm, FormRejection>,
) -> Response {
    let peer = peer.and_then(|axum::Extension(ConnectInfo(peer))| peer.0);
    let mut response = match exchange_token(&tokens, peer, &headers, form).await {
        Ok(token) => Json(token).into_response(),
        Err(error) => {
            let (status, code) = match error {
                ExchangeError::InvalidClient => (StatusCode::UNAUTHORIZED, "invalid_client"),
                ExchangeError::InvalidRequest => (StatusCode::BAD_REQUEST, "invalid_request"),
                ExchangeError::UnsupportedGrant => {
                    (StatusCode::BAD_REQUEST, "unsupported_grant_type")
                }
                ExchangeError::InvalidTarget => (StatusCode::BAD_REQUEST, "invalid_target"),
                ExchangeError::Unavailable => {
                    (StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
                }
            };
            (status, Json(serde_json::json!({"error": code}))).into_response()
        }
    };
    if response.status() == StatusCode::UNAUTHORIZED {
        response
            .headers_mut()
            .insert(WWW_AUTHENTICATE, client_challenge(&headers));
    }
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

async fn exchange_token(
    tokens: &ServiceTokens,
    leaf: Option<CertificateDer<'static>>,
    headers: &HeaderMap,
    form: Result<TokenForm, FormRejection>,
) -> Result<ServiceToken, ExchangeError> {
    if headers.contains_key(AUTHORIZATION) || has_forwarded_certificate(headers) {
        return Err(ExchangeError::InvalidClient);
    }
    let leaf = leaf.ok_or(ExchangeError::InvalidClient)?;
    let Form(fields) = form.map_err(|_| ExchangeError::InvalidRequest)?;
    if fields.iter().any(|(name, _)| name == "client_secret") {
        return Err(ExchangeError::InvalidClient);
    }
    let form: HashMap<_, _> = fields
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    if form.len() != fields.len() {
        return Err(ExchangeError::InvalidRequest);
    }
    match form.get("grant_type") {
        Some(&"client_credentials") => {}
        Some(_) => return Err(ExchangeError::UnsupportedGrant),
        None => return Err(ExchangeError::InvalidRequest),
    }
    let client_id = form.get("client_id").ok_or(ExchangeError::InvalidClient)?;
    let resource = form
        .get("resource")
        .and_then(|uri| ServiceResource::from_uri(uri))
        .ok_or(ExchangeError::InvalidTarget)?;
    tokens.issue(&leaf, client_id, resource).await
}

fn client_challenge(headers: &HeaderMap) -> HeaderValue {
    let scheme = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_ascii_whitespace().next())
        .filter(|scheme| HeaderName::from_bytes(scheme.as_bytes()).is_ok());
    scheme
        .and_then(|scheme| HeaderValue::from_str(&format!(r#"{scheme} realm="cloudverve""#)).ok())
        .unwrap_or_else(|| HeaderValue::from_static(r#"TLS-Client-Cert realm="cloudverve""#))
}

pub fn has_forwarded_certificate(headers: &HeaderMap) -> bool {
    headers.keys().any(|name| {
        let normalized = name.as_str().replace(['-', '_'], "");
        normalized.contains("clientcert")
            || (normalized.contains("forwarded") && normalized.contains("cert"))
            || matches!(
                normalized.as_str(),
                "sslclientverify" | "xsslclientverify" | "xsslcert"
            )
    })
}

#[cfg(all(test, unix))]
mod tests;
