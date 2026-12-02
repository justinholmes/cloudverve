use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io,
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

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
use cv_iam::{
    resource::{valid_id, valid_uuid},
    ComponentKind, IamError, IamRepo, InstanceIdentity, ServiceResource, SystemBootstrap,
    SystemControlSeed, TrustIdentity,
};
use cv_meta::MetaStore;
use cv_registry::RegistryRepo;
use cv_tls::ClientAuth;
use cv_token::{
    certificate_thumbprint, Claims, SigningKeyProvider, TokenType, SERVICE_TOKEN_LIFETIME_SECONDS,
};
use rustls::{
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::{danger::ClientCertVerifier, WebPkiClientVerifier},
    ClientConfig, RootCertStore, ServerConfig,
};
use serde::{Deserialize, Serialize};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use url::Url;
use uuid::Uuid;
use x509_parser::{
    oid_registry::{OID_USERID, OID_X509_SERIALNUMBER},
    parse_x509_certificate,
};

use crate::listener::{peer_leaf, server_tls, BoundListener, TlsFiles, TlsPeer};

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceIdentitySettings {
    pub listen: SocketAddr,
    pub endpoint: String,
    pub registry_region: String,
    pub tls: TlsFiles,
    pub issuing_cas: Vec<IssuingCaFile>,
    pub controls: Vec<SystemControlSeed>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IssuingCaFile {
    pub region: String,
    pub component: ComponentKind,
    pub cert: PathBuf,
}

struct IssuingCa {
    identity: TrustIdentity,
    verifier: Arc<dyn ClientCertVerifier>,
}

/// One issuer and its dedicated mTLS transport. Both issuance paths use the same
/// configured trust, IAM repository, resource allowlist and signing key provider.
pub struct ServiceTokens {
    endpoint: Url,
    listen: SocketAddr,
    tls: Arc<ServerConfig>,
    authorities: Vec<IssuingCa>,
    bootstrap: SystemBootstrap,
    controls: Vec<SystemControlSeed>,
    repo: IamRepo<dyn MetaStore>,
    registries: BTreeMap<String, RegistryRepo<dyn MetaStore>>,
    registry_region: String,
    keys: Arc<dyn SigningKeyProvider>,
}

impl ServiceTokens {
    /// Supply authoritative registry stores keyed by region. Use leader-local
    /// stores for replicated metadata to avoid forwarding issuer liveness reads.
    pub fn new(
        settings: ServiceIdentitySettings,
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
        let mut roots = RootCertStore::empty();
        let mut authorities = Vec::new();
        let mut public_keys = HashSet::new();
        for file in settings.issuing_cas {
            let chain = cv_tls::load_cert_chain(&file.cert)?;
            let [ca] = chain.as_slice() else {
                return Err(invalid_config(
                    "an issuing CA file must contain exactly one certificate",
                ));
            };
            let (remaining, certificate) = parse_x509_certificate(ca.as_ref())
                .map_err(|_| invalid_config("invalid issuing CA"))?;
            if !remaining.is_empty()
                || !certificate.is_ca()
                || !valid_id(&file.region)
                || !public_keys.insert(certificate.public_key().raw.to_vec())
            {
                return Err(invalid_config(
                    "issuing CAs must have distinct keys and a valid region",
                ));
            }
            let mut root = RootCertStore::empty();
            root.add(ca.clone()).map_err(io::Error::other)?;
            roots.add(ca.clone()).map_err(io::Error::other)?;
            let verifier = WebPkiClientVerifier::builder_with_provider(
                Arc::new(root),
                Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
            )
            .build()
            .map_err(io::Error::other)?;
            authorities.push(IssuingCa {
                identity: TrustIdentity {
                    region: file.region,
                    component: file.component,
                    issuer_sha256: certificate_thumbprint(ca.as_ref()),
                },
                verifier,
            });
        }
        if settings.controls.is_empty() {
            return Err(invalid_config(
                "service identity requires the initial control instances",
            ));
        }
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
            tls: server_tls(&settings.tls, ClientAuth::Required(roots))?,
            bootstrap: SystemBootstrap {
                issuer,
                trust: authorities.iter().map(|ca| ca.identity.clone()).collect(),
            },
            authorities,
            controls: settings.controls,
            repo: IamRepo::from_shared(store),
            registries,
            registry_region: settings.registry_region,
            keys,
        })
    }

    pub fn registry_region(&self) -> &str {
        &self.registry_region
    }

    pub fn endpoint(&self) -> &Url {
        &self.endpoint
    }

    pub fn bootstrap_settings(&self) -> &SystemBootstrap {
        &self.bootstrap
    }

    pub async fn bootstrap(&self) -> Result<(), IamError> {
        self.repo
            .bootstrap_system_identity(&self.bootstrap, &self.controls)
            .await
    }

    pub async fn bind(&self) -> io::Result<BoundListener> {
        BoundListener::bind_mtls(self.listen, self.tls.clone()).await
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/v1/token", post(exchange))
            .with_state(self)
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
        let identity = self.identify(leaf).ok_or(ExchangeError::InvalidClient)?;
        let snapshot = self.repo.authorization_precondition().await?;
        let principal = self
            .repo
            .authenticate_system_instance(client_id, &identity, resource, &self.bootstrap.issuer)
            .await?;
        let assignment_id =
            Uuid::parse_str(&identity.assignment_id).map_err(|_| ExchangeError::InvalidClient)?;
        let registry = self
            .registries
            .get(&identity.trust.region)
            .ok_or(ExchangeError::Unavailable)?;
        if registry
            .is_assignment_retired(assignment_id)
            .await
            .map_err(|_| ExchangeError::Unavailable)?
        {
            return Err(ExchangeError::InvalidClient);
        }
        let claims = Claims::certificate_bound(
            &self.bootstrap.issuer,
            &principal,
            resource,
            &identity.node_id,
            leaf.as_ref(),
        )
        .map_err(|_| ExchangeError::Unavailable)?;
        let access_token =
            cv_token::mint(self.keys.as_ref(), &claims, TokenType::Access).map_err(|error| {
                tracing::error!(%error, "Service token signing failed");
                ExchangeError::Unavailable
            })?;
        if self.repo.authorization_precondition().await? != snapshot {
            return Err(ExchangeError::Unavailable);
        }
        Ok(ServiceToken {
            access_token,
            token_type: "Bearer",
            expires_in: SERVICE_TOKEN_LIFETIME_SECONDS,
        })
    }

    fn identify(&self, leaf: &CertificateDer<'_>) -> Option<InstanceIdentity> {
        let node_id = cv_fabric::certificate_node_id(leaf)?;
        let (_, cert) = parse_x509_certificate(leaf.as_ref()).ok()?;
        let subject = cert.subject();
        let one = |mut values: Box<dyn Iterator<Item = _> + '_>| {
            let result = values.next()?;
            values.next().is_none().then_some(result)
        };
        let component = match one(Box::new(subject.iter_organizational_unit()))?
            .as_str()
            .ok()?
        {
            "node-agent" => ComponentKind::NodeAgent,
            "control" => ComponentKind::Control,
            "registry" => ComponentKind::Registry,
            "meta-client" => ComponentKind::MetaClient,
            _ => return None,
        };
        let instance = one(Box::new(subject.iter_by_oid(&OID_USERID)))?
            .as_str()
            .ok()?;
        let assignment = one(Box::new(subject.iter_by_oid(&OID_X509_SERIALNUMBER)))?
            .as_str()
            .ok()?;
        if !valid_uuid(instance) || !valid_uuid(assignment) {
            return None;
        }
        // Each CA is a distinct regional, component-specific anchor. Verifying with
        // no intermediates pins the direct issuing CA instead of any subordinate.
        let now = UnixTime::now();
        let mut authorities = self
            .authorities
            .iter()
            .filter(|ca| ca.verifier.verify_client_cert(leaf, &[], now).is_ok());
        let ca = authorities.next()?;
        if authorities.next().is_some() || ca.identity.component != component {
            return None;
        }
        Some(InstanceIdentity {
            trust: ca.identity.clone(),
            node_id: node_id.into(),
            instance_id: instance.into(),
            assignment_id: assignment.into(),
        })
    }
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
