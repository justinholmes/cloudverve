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
use cv_bao::{pki::IssuedCertificate, AuthMethod, BaoClient, BaoConfig};
use rustls::{
    client::ResolvesClientCert,
    pki_types::DnsName,
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
    SignatureScheme,
};
use secrecy::SecretString;
use tokio::{task::JoinHandle, time::sleep};
use url::Url;

use certificate::Identity;

/// The node PKI role used by the fabric deployment.
pub const FABRIC_NODE_ROLE: &str = "fabric-node";
const CERTIFICATE_TTL: &str = "72h";
const MIN_RETRY: Duration = Duration::from_secs(1);
const MAX_RETRY: Duration = Duration::from_secs(60);
const CLOCK_RECHECK: Duration = Duration::from_secs(30 * 60);

pub struct NodePkiConfig {
    /// A DNS name used as the subject common name and as a DNS SAN.
    pub node_id: String,
    /// File in an existing, operator-controlled directory on local storage.
    pub cache_path: PathBuf,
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
    #[error("node ID must be a DNS name")]
    InvalidNodeId,
    #[error("no valid node identity is cached and no AppRole bootstrap credential is configured")]
    BootstrapRequired,
    #[error("unable to generate the node key or certificate signing request")]
    KeyGeneration,
    #[error("node certificate chain, identity, or private key is invalid")]
    InvalidIdentity,
    #[error("node certificate is outside its validity period")]
    CertificateNotCurrent,
    #[error("unable to access the private node identity cache: {0}")]
    Cache(#[from] io::Error),
    #[error("node identity cache task failed")]
    CacheTask,
    #[error("OpenBao node PKI operation failed: {0}")]
    OpenBao(#[from] cv_bao::BaoError),
}

type Result<T> = std::result::Result<T, Error>;
type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Owns the renewal task. Keep this handle alive for as long as renewal is needed.
/// Disable TLS session resumption in consumers that require a current certificate
/// on every new connection. Rustls consults certificate resolvers on full handshakes.
pub struct NodeIdentity {
    resolver: Arc<IdentityResolver>,
    renewal: JoinHandle<()>,
}

impl NodeIdentity {
    /// Loads a usable identity from disk, or obtains and caches one using AppRole.
    /// A cached identity can serve TLS before the background worker reaches OpenBao.
    pub async fn load_or_bootstrap(cfg: NodePkiConfig) -> Result<Self> {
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
                .as_secs()
        });
        Self::load(cfg, connect, clock).await
    }

    /// Resolves the current certified key for incoming TLS handshakes.
    pub fn server_resolver(&self) -> Arc<dyn ResolvesServerCert> {
        self.resolver.clone()
    }

    /// Resolves the same certified key for outgoing mutual TLS handshakes.
    pub fn client_resolver(&self) -> Arc<dyn ResolvesClientCert> {
        self.resolver.clone()
    }

    async fn load<S: SigningSession>(
        mut cfg: NodePkiConfig,
        connect: impl Fn(AuthMethod, &str) -> Result<S> + Send + Sync + 'static,
        clock: Clock,
    ) -> Result<Self> {
        DnsName::try_from(cfg.node_id.as_str()).map_err(|_| Error::InvalidNodeId)?;
        let path = cfg.cache_path.clone();
        let node_id = cfg.node_id.clone();
        let cached = tokio::task::spawn_blocking(move || cache::load(&path, &node_id))
            .await
            .map_err(|_| Error::CacheTask)?;
        let approle = cfg.approle.take();
        let identity = match cached {
            Ok(identity) if identity.is_current(clock()) => identity,
            Err(Error::Cache(error)) if error.kind() == io::ErrorKind::Unsupported => {
                return Err(Error::Cache(error));
            }
            unusable => {
                let approle = approle.ok_or_else(|| match unusable {
                    Err(Error::Cache(error)) if error.kind() != io::ErrorKind::NotFound => {
                        Error::Cache(error)
                    }
                    _ => Error::BootstrapRequired,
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
                issue(&cfg, &session, &clock).await?
            }
        };
        let resolver = Arc::new(IdentityResolver {
            current: ArcSwap::from_pointee(identity),
            clock,
        });
        let renewal = tokio::spawn(renew(cfg, connect, Arc::clone(&resolver)));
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
        if identity.is_current((self.clock)())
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
        self.current.load().is_current((self.clock)())
    }
}

trait SigningSession: Sync + Send + 'static {
    fn login(&self) -> impl Future<Output = Result<()>> + Send;
    fn sign(
        &self,
        mount: &str,
        role: &str,
        csr: &str,
        ttl: &str,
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
        csr: &str,
        ttl: &str,
    ) -> Result<IssuedCertificate> {
        Ok(self.pki(mount)?.issue(role, csr, Some(ttl)).await?)
    }
}

async fn issue(
    cfg: &NodePkiConfig,
    session: &impl SigningSession,
    clock: &Clock,
) -> Result<Identity> {
    let (csr, key) = certificate::create_request(&cfg.node_id)?;
    let issued = session
        .sign(&cfg.pki_mount, &cfg.pki_role, &csr, CERTIFICATE_TTL)
        .await?;
    let chain = certificate::issued_chain(&issued)?;
    let identity = Identity::new(chain, key.as_ref(), &cfg.node_id)?;
    if !identity.is_current(clock()) {
        return Err(Error::CertificateNotCurrent);
    }

    let path = cfg.cache_path.clone();
    let certified = Arc::clone(&identity.certified);
    tokio::task::spawn_blocking(move || cache::store(&path, key.as_ref(), &certified.cert))
        .await
        .map_err(|_| Error::CacheTask)??;
    Ok(identity)
}

async fn renew<S: SigningSession>(
    cfg: NodePkiConfig,
    connect: impl Fn(AuthMethod, &str) -> Result<S>,
    resolver: Arc<IdentityResolver>,
) {
    let mut session = None;
    let mut retry = MIN_RETRY;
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
            let renew_at = resolver.current.load().renew_at;
            if (resolver.clock)() >= renew_at {
                return issue(&cfg, client, &resolver.clock).await.map(Some);
            }
            Ok(None)
        }
        .await;

        let delay = match attempt {
            Ok(Some(identity)) => {
                resolver.current.store(Arc::new(identity));
                // Drop the token and connection pool so the next cert login presents
                // the new leaf even when the previous TLS connection is still open.
                session = None;
                retry = MIN_RETRY;
                MIN_RETRY
            }
            Ok(None) => {
                retry = MIN_RETRY;
                let renew_at = resolver.current.load().renew_at;
                Duration::from_secs(renew_at.saturating_sub((resolver.clock)()))
                    .clamp(MIN_RETRY, CLOCK_RECHECK)
            }
            Err(error) => {
                tracing::warn!(%error, "node certificate renewal attempt failed");
                let delay = retry;
                retry = (retry * 2).min(MAX_RETRY);
                delay
            }
        };
        sleep(delay).await;
    }
}

#[cfg(all(test, unix))]
mod tests;
