//! Node identity bootstrap, durable caching, and live TLS certificate renewal.

mod cache;
mod certificate;

use std::{
    fmt,
    future::Future,
    io,
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use arc_swap::ArcSwap;
use cv_bao::{
    pki::{AssignmentCsr, IssuedCertificate},
    AuthMethod, BaoClient, BaoConfig,
};
use cv_fabric::{valid_node_id, FABRIC_NAME};
use rustls::{
    client::ResolvesClientCert,
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
    RootCertStore, SignatureScheme,
};
use secrecy::SecretString;
use tokio::{task::JoinHandle, time::sleep};
use url::Url;
use uuid::Uuid;

use certificate::{Identity, Scope, CERTIFICATE_TTL_HOURS};

/// The node PKI role used by the fabric deployment.
pub const FABRIC_NODE_ROLE: &str = "fabric-node";
pub const COMPUTE_SERVICE_ROLE: &str = "compute-service";
const RETRY_BASE: Duration = Duration::from_secs(1);
const MAX_RETRY: Duration = Duration::from_secs(60);
const CLOCK_RECHECK: Duration = Duration::from_secs(30 * 60);

pub struct NodePkiConfig {
    /// A DNS name used as the subject common name and as a DNS SAN.
    pub node_id: String,
    pub assignment_id: Uuid,
    pub instance_id: Uuid,
    /// File in an existing, operator-controlled directory on local storage.
    pub cache_path: PathBuf,
    /// PEM trust anchors for issued and cached node certificate chains.
    pub node_ca_pem: PathBuf,
    pub openbao: OpenBaoConfig,
    pub pki_mount: String,
    /// Signing role, typically [`FABRIC_NODE_ROLE`].
    pub pki_role: String,
    pub cert_auth_mount: String,
    /// Required only when the node has no usable cached identity.
    pub approle: Option<AppRoleConfig>,
}

#[derive(Clone)]
pub struct OpenBaoConfig {
    pub addr: Url,
    pub ca_pem: PathBuf,
    pub timeout: Duration,
}

pub struct AppRoleConfig {
    pub auth_mount: String,
    pub role_name: String,
    pub role_id: SecretString,
    /// Mode-0600 file containing the single-use wrapping token.
    pub secret_id_file: PathBuf,
    pub secret_id_lookup_token: Option<SecretString>,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("node ID must be a DNS name distinct from the reserved fabric service names")]
    InvalidNodeId,
    #[error("node PKI requires non-nil assignment and instance UUIDs")]
    InvalidAssignment,
    #[error("node identity needs bootstrap with a fresh response-wrapped AppRole secret_id")]
    NeedsBootstrap,
    #[error("unable to load node CA trust anchors")]
    InvalidNodeCa,
    #[error("unable to generate the node key or certificate signing request")]
    KeyGeneration,
    #[error("node certificate chain, identity, or private key is invalid")]
    InvalidIdentity,
    #[error("node certificate chain does not validate against the configured node CA")]
    UntrustedChain,
    #[error("node certificate has expired")]
    CertificateExpired,
    #[error("node certificate start time exceeds the allowed clock skew")]
    CertificateNotCurrent,
    #[error("unable to access the private node identity cache: {0}")]
    Cache(#[from] io::Error),
    #[error("node identity cache task failed")]
    CacheTask,
    #[error("OpenBao node PKI operation failed: {0}")]
    OpenBao(#[from] cv_bao::BaoError),
}

type Result<T> = std::result::Result<T, Error>;
type Clock = Arc<dyn Fn() -> Duration + Send + Sync>;
type Jitter = fn(u64, u64) -> u64;

/// Owns the renewal task. Keep this handle alive for as long as renewal is needed.
/// Fabric TLS uses `cv-tls` (M3.6) to disable session resumption and require
/// certificate authentication on each new connection.
pub struct NodeIdentity {
    resolver: Arc<IdentityResolver>,
    renewal: JoinHandle<()>,
}

/// A client-only identity for the compute service. Use a dedicated issuing CA,
/// bootstrap credential, certificate renewal policy and private cache path.
pub struct ComputeIdentity(NodeIdentity);

impl ComputeIdentity {
    pub async fn load_or_bootstrap(
        cfg: NodePkiConfig,
        instance: Uuid,
        assignment: Uuid,
    ) -> Result<Self> {
        if cfg.pki_role != COMPUTE_SERVICE_ROLE || instance.is_nil() || assignment.is_nil() {
            return Err(Error::InvalidIdentity);
        }
        NodeIdentity::bootstrap(
            cfg,
            Scope::Compute {
                instance,
                assignment,
            },
        )
        .await
        .map(Self)
    }

    /// Snapshot the current leaf and key for one service-token exchange and its
    /// pinned compute channel. The returned identity never follows renewal.
    pub fn pin_client(&self) -> Option<Arc<CertifiedKey>> {
        self.0
            .resolver
            .resolve(&[SignatureScheme::ECDSA_NISTP256_SHA256])
    }

    pub fn client_resolver(&self) -> Arc<dyn ResolvesClientCert> {
        self.0.client_resolver()
    }
}

impl NodeIdentity {
    /// Loads a usable identity from disk, or obtains and caches one using AppRole.
    /// A cached identity can serve TLS before the background worker reaches OpenBao.
    /// An expired cache returns [`Error::NeedsBootstrap`]. See the crate README.
    pub async fn load_or_bootstrap(cfg: NodePkiConfig) -> Result<Self> {
        Self::bootstrap(cfg, Scope::Node).await
    }

    async fn bootstrap(cfg: NodePkiConfig, scope: Scope) -> Result<Self> {
        let openbao = cfg.openbao.clone();
        let connect = move |auth, mount: &str| {
            BaoClient::new_with_auth_mount(
                BaoConfig {
                    addr: openbao.addr.clone(),
                    ca_pem: openbao.ca_pem.clone(),
                    timeout: openbao.timeout,
                    auth,
                    max_response_bytes: None,
                },
                mount,
            )
            .map_err(Error::from)
        };
        let clock = Arc::new(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
        });
        Self::load_scoped(cfg, scope, connect, clock, system_jitter).await
    }

    /// Resolves the current certified key for incoming TLS handshakes.
    pub fn server_resolver(&self) -> Arc<dyn ResolvesServerCert> {
        self.resolver.clone()
    }

    /// Snapshot the current leaf and key for certificate-bound client credentials.
    pub fn certified_key(&self) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let identity = self.resolver.current.load();
        identity
            .is_current((self.resolver.clock)().as_secs())
            .then(|| identity.certified.clone())
    }

    /// Resolves the same certified key for outgoing mutual TLS handshakes.
    pub fn client_resolver(&self) -> Arc<dyn ResolvesClientCert> {
        self.resolver.clone()
    }

    #[cfg(all(test, unix))]
    async fn load<S: SigningSession>(
        cfg: NodePkiConfig,
        connect: impl Fn(AuthMethod, &str) -> Result<S> + Send + Sync + 'static,
        clock: Clock,
        jitter: Jitter,
    ) -> Result<Self> {
        Self::load_scoped(cfg, Scope::Node, connect, clock, jitter).await
    }

    async fn load_scoped<S: SigningSession>(
        mut cfg: NodePkiConfig,
        scope: Scope,
        connect: impl Fn(AuthMethod, &str) -> Result<S> + Send + Sync + 'static,
        clock: Clock,
        jitter: Jitter,
    ) -> Result<Self> {
        if !valid_node_id(&cfg.node_id) {
            return Err(Error::InvalidNodeId);
        }
        if matches!(scope, Scope::Node) && (cfg.assignment_id.is_nil() || cfg.instance_id.is_nil())
        {
            return Err(Error::InvalidAssignment);
        }
        let path = cfg.cache_path.clone();
        let node_id = cfg.node_id.clone();
        let ca_path = cfg.node_ca_pem.clone();
        let assignment_id = cfg.assignment_id;
        let instance_id = cfg.instance_id;
        let cache_clock = Arc::clone(&clock);
        let (roots, cached) = tokio::task::spawn_blocking(move || {
            let roots = certificate::load_roots(&ca_path)?;
            let cached =
                cache::load_scoped(&path, &node_id, scope, &roots, cache_clock().as_secs())
                    .and_then(|identity| match scope {
                        Scope::Node => identity.for_assignment(assignment_id, instance_id),
                        Scope::Compute { .. } => Ok(identity),
                    });
            Ok::<_, Error>((roots, cached))
        })
        .await
        .map_err(|_| Error::CacheTask)??;
        let approle = cfg.approle.take();
        let identity = match cached {
            Ok(identity) if identity.is_current(clock().as_secs()) => identity,
            Ok(identity) if identity.remaining(clock()).is_zero() => {
                return Err(Error::NeedsBootstrap)
            }
            Err(Error::CertificateExpired) => return Err(Error::NeedsBootstrap),
            Err(Error::Cache(error)) if error.kind() == io::ErrorKind::Unsupported => {
                return Err(Error::Cache(error));
            }
            unusable => {
                let approle = approle.ok_or_else(|| match unusable {
                    Err(Error::Cache(error)) if error.kind() == io::ErrorKind::NotFound => {
                        Error::NeedsBootstrap
                    }
                    Err(error) => error,
                    Ok(_) => Error::NeedsBootstrap,
                })?;
                let session = connect(
                    AuthMethod::AppRole {
                        role_name: approle.role_name,
                        role_id: approle.role_id,
                        secret_id_file: approle.secret_id_file,
                        secret_id_lookup_token: approle.secret_id_lookup_token,
                    },
                    &approle.auth_mount,
                )?;
                issue(&cfg, scope, &roots, &session, &clock).await?
            }
        };
        let resolver = Arc::new(IdentityResolver {
            current: ArcSwap::from_pointee(identity),
            clock,
        });
        let renewal = tokio::spawn(renew(
            cfg,
            scope,
            roots,
            connect,
            Arc::clone(&resolver),
            jitter,
        ));
        Ok(Self { resolver, renewal })
    }
}

impl Drop for NodeIdentity {
    fn drop(&mut self) {
        self.renewal.abort();
    }
}

struct IdentityResolver {
    current: ArcSwap<Identity>,
    clock: Clock,
}

impl fmt::Debug for IdentityResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityResolver").finish_non_exhaustive()
    }
}

impl IdentityResolver {
    fn resolve(&self, schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        let identity = self.current.load();
        if identity.is_current((self.clock)().as_secs())
            && identity.certified.key.choose_scheme(schemes).is_some()
        {
            Some(Arc::clone(&identity.certified))
        } else {
            None
        }
    }
}

impl ResolvesServerCert for IdentityResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.resolve(hello.signature_schemes())
    }
}

impl ResolvesClientCert for IdentityResolver {
    fn resolve(
        &self,
        _root_hints: &[&[u8]],
        schemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.resolve(schemes)
    }

    fn has_certs(&self) -> bool {
        self.current.load().is_current((self.clock)().as_secs())
    }
}

enum SigningRequest<'a> {
    Node(AssignmentCsr<'a>),
    Compute { csr: &'a str, ttl: &'a str },
}

trait SigningSession: Sync + Send + 'static {
    fn login(&self) -> impl Future<Output = Result<()>> + Send;
    fn sign(
        &self,
        mount: &str,
        role: &str,
        request: SigningRequest<'_>,
    ) -> impl Future<Output = Result<IssuedCertificate>> + Send;
}

impl SigningSession for BaoClient {
    async fn login(&self) -> Result<()> {
        Ok(self.login().await?)
    }

    async fn sign(
        &self,
        mount: &str,
        role: &str,
        request: SigningRequest<'_>,
    ) -> Result<IssuedCertificate> {
        let pki = self.pki(mount)?;
        Ok(match request {
            SigningRequest::Node(request) => pki.issue_assignment(role, &request).await?,
            SigningRequest::Compute { csr, ttl } => pki.issue(role, csr, Some(ttl)).await?,
        })
    }
}

async fn issue(
    cfg: &NodePkiConfig,
    scope: Scope,
    roots: &RootCertStore,
    session: &impl SigningSession,
    clock: &Clock,
) -> Result<Identity> {
    let (csr, key) = certificate::create_scoped_request(&cfg.node_id, scope)?;
    let ttl = format!("{CERTIFICATE_TTL_HOURS}h");
    let issued = match scope {
        Scope::Node => {
            let request = SigningRequest::Node(AssignmentCsr {
                csr: &csr,
                common_name: &cfg.node_id,
                alt_names: &format!("{FABRIC_NAME},{}", cfg.node_id),
                serial_number: &cfg.assignment_id.to_string(),
                user_ids: &cfg.instance_id.to_string(),
                ttl: &ttl,
            });
            session.sign(&cfg.pki_mount, &cfg.pki_role, request).await?
        }
        Scope::Compute { .. } => {
            let request = SigningRequest::Compute {
                csr: &csr,
                ttl: &ttl,
            };
            session.sign(&cfg.pki_mount, &cfg.pki_role, request).await?
        }
    };
    let chain = certificate::issued_chain(&issued)?;
    let identity = Identity::new_scoped(
        chain,
        key.as_ref(),
        &cfg.node_id,
        scope,
        roots,
        clock().as_secs(),
    )?;
    let identity = match scope {
        Scope::Node => identity.for_assignment(cfg.assignment_id, cfg.instance_id)?,
        Scope::Compute { .. } => identity,
    };

    let path = cfg.cache_path.clone();
    let certified = Arc::clone(&identity.certified);
    tokio::task::spawn_blocking(move || cache::store(&path, key.as_ref(), &certified.cert))
        .await
        .map_err(|_| Error::CacheTask)??;
    if identity.remaining(clock()).is_zero() {
        return Err(Error::CertificateExpired);
    }
    Ok(identity)
}

async fn renew<S: SigningSession>(
    cfg: NodePkiConfig,
    scope: Scope,
    roots: RootCertStore,
    connect: impl Fn(AuthMethod, &str) -> Result<S>,
    resolver: Arc<IdentityResolver>,
    jitter: Jitter,
) {
    let mut session = None;
    let mut retry = RETRY_BASE;
    let mut renew_at = resolver.current.load().renewal_time(jitter);
    loop {
        let attempt = async {
            let client = match &mut session {
                Some(client) => client,
                slot @ None => {
                    let client = connect(
                        AuthMethod::CertResolver(resolver.clone()),
                        &cfg.cert_auth_mount,
                    )?;
                    client.login().await?;
                    slot.insert(client)
                }
            };
            if (resolver.clock)().as_secs() >= renew_at {
                return issue(&cfg, scope, &roots, client, &resolver.clock)
                    .await
                    .map(Some);
            }
            Ok(None)
        }
        .await;

        let delay = match attempt {
            Ok(Some(identity)) => {
                renew_at = identity.renewal_time(jitter);
                resolver.current.store(Arc::new(identity));
                // Drop the token and connection pool so the next cert login presents
                // the new leaf even when the previous TLS connection is still open.
                session = None;
                retry = RETRY_BASE;
                RETRY_BASE
            }
            Ok(None) => {
                retry = RETRY_BASE;
                Duration::from_secs(renew_at)
                    .saturating_sub((resolver.clock)())
                    .clamp(RETRY_BASE, CLOCK_RECHECK)
            }
            Err(error) => {
                let current = resolver.current.load();
                let remaining = current.remaining((resolver.clock)());
                let remaining_seconds = remaining.as_secs();
                if remaining < Duration::from_secs(current.lifetime()) / 3 {
                    tracing::warn!(%error, remaining_seconds, "node certificate renewal failed with less than one third of its lifetime remaining");
                } else {
                    tracing::debug!(%error, remaining_seconds, "node certificate renewal attempt failed");
                }
                let delay = retry_delay(retry, remaining, jitter);
                retry = (retry * 2).min(MAX_RETRY);
                delay
            }
        };
        sleep(delay).await;
    }
}

fn system_jitter(low: u64, high: u64) -> u64 {
    let width = high - low + 1;
    // Discard the incomplete residue cycle to keep each result equally likely.
    let threshold = width.wrapping_neg() % width;
    let mut bytes = [0; 8];
    loop {
        if aws_lc_rs::rand::fill(&mut bytes).is_err() {
            return low + (high - low) / 2;
        }
        let draw = u64::from_le_bytes(bytes);
        if draw >= threshold {
            return low + draw % width;
        }
    }
}

fn retry_delay(backoff: Duration, remaining: Duration, jitter: Jitter) -> Duration {
    let cap = if remaining.is_zero() {
        // An existing OpenBao session may still be usable after leaf expiry.
        backoff
    } else {
        backoff.min(remaining)
    };
    Duration::from_nanos(jitter(0, cap.as_nanos() as u64))
}

#[cfg(all(test, unix))]
mod tests;
