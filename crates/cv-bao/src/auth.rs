use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use reqwest::Method;
use rustls::{
    client::{ResolvesClientCert, Resumption},
    crypto::aws_lc_rs,
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    sign::{CertifiedKey, SingleCertAndKey},
    version::TLS13,
    ClientConfig, RootCertStore,
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use tokio::{
    sync::Mutex,
    time::{sleep_until, Instant},
};
use zeroize::Zeroizing;

use crate::{data, decode, encode, BaoError, Result, StatusHandling, Transport};

pub enum AuthMethod {
    AppRole {
        role_name: String,
        role_id: SecretString,
        /// A mode-0600 file holding a single-use response-wrapping token.
        secret_id_file: PathBuf,
        /// An optional separate bootstrap token for the role's SecretID lookup endpoint.
        /// If absent or denied by policy, the wrapped issue response supplies the use count.
        secret_id_lookup_token: Option<SecretString>,
    },
    Cert {
        /// PEM client certificate chain and PEM private key on disk.
        cert: PathBuf,
        key: PathBuf,
    },
    /// Obtain the client identity from an in-memory resolver at each TLS handshake.
    CertResolver(Arc<dyn ResolvesClientCert>),
    #[cfg(test)]
    TestToken(SecretString),
}

impl AuthMethod {
    pub(crate) fn default_mount(&self) -> &'static str {
        if self.is_cert() {
            "cert"
        } else {
            "approle"
        }
    }

    fn is_cert(&self) -> bool {
        matches!(self, Self::Cert { .. } | Self::CertResolver(_))
    }
}

pub(crate) fn tls_config(ca: &Path, auth: &AuthMethod) -> Result<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for cert in certificates(ca)? {
        roots
            .add(cert)
            .map_err(|_| BaoError::Configuration("invalid CA certificate"))?;
    }

    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::X25519,
    ];
    let provider = Arc::new(provider);
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&TLS13])
        .map_err(|_| BaoError::Configuration("invalid TLS provider"))?
        .with_root_certificates(roots);

    match auth {
        AuthMethod::Cert { cert, key } => {
            let chain = certificates(cert)?;
            let key = Zeroizing::new(
                PrivateKeyDer::from_pem_file(key)
                    .map_err(|_| BaoError::Configuration("invalid client private key PEM"))?,
            );
            let key = aws_lc_rs::sign::any_supported_type(&key)
                .map_err(|_| BaoError::Configuration("invalid client private key"))?;
            let identity = CertifiedKey::new(chain, key);
            identity
                .keys_match()
                .map_err(|_| BaoError::Configuration("client certificate and key do not match"))?;
            Ok(builder.with_client_cert_resolver(Arc::new(SingleCertAndKey::from(identity))))
        }
        AuthMethod::CertResolver(resolver) => {
            let mut config = builder.with_client_cert_resolver(Arc::clone(resolver));
            config.resumption = Resumption::disabled();
            Ok(config)
        }
        _ => Ok(builder.with_no_client_auth()),
    }
}

fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_file_iter(path)
        .and_then(Iterator::collect::<std::result::Result<Vec<_>, _>>)
        .map_err(|_| BaoError::Configuration("invalid certificate PEM"))?;
    if certs.is_empty() {
        return Err(BaoError::Configuration("empty certificate PEM"));
    }
    Ok(certs)
}

pub(crate) struct Session {
    pub transport: Transport,
    method: AuthMethod,
    auth_mount: String,
    lease: Mutex<Option<Arc<Lease>>>,
}

struct Lease {
    token: Arc<SecretString>,
    expires: Option<Instant>,
    renew_at: Option<Instant>,
}

impl Lease {
    fn usable(&self) -> bool {
        self.expires.is_none_or(|expires| Instant::now() < expires)
    }
}

#[derive(Deserialize)]
struct AuthResponse {
    auth: AuthLease,
}

#[derive(Deserialize)]
struct AuthLease {
    client_token: SecretString,
    lease_duration: u64,
    renewable: bool,
}

impl AuthLease {
    fn into_lease(self, started: Instant, previous: Option<&Arc<SecretString>>) -> Result<Lease> {
        if self.client_token.expose_secret().is_empty() {
            return Err(BaoError::Decode);
        }

        let ttl = Duration::from_secs(self.lease_duration);
        let expires = if ttl.is_zero() {
            None
        } else {
            Some(started.checked_add(ttl).ok_or(BaoError::Decode)?)
        };
        let token = match previous {
            Some(old) if old.expose_secret() == self.client_token.expose_secret() => {
                Arc::clone(old)
            }
            _ => Arc::new(self.client_token),
        };
        Ok(Lease {
            token,
            expires,
            renew_at: expires.filter(|_| self.renewable).map(|end| end - ttl / 3),
        })
    }
}

impl Session {
    pub fn new(transport: Transport, method: AuthMethod, auth_mount: &str) -> Self {
        Self {
            transport,
            method,
            auth_mount: auth_mount.to_owned(),
            lease: Mutex::new(None),
        }
    }

    pub async fn token(self: &Arc<Self>) -> Result<Arc<SecretString>> {
        let mut state = self.lease.lock().await;
        if let Some(lease) = state.as_ref().filter(|lease| lease.usable()) {
            return Ok(Arc::clone(&lease.token));
        }
        self.replace_with_login(&mut state).await
    }

    pub async fn reauthenticate(
        self: &Arc<Self>,
        rejected: &Arc<SecretString>,
    ) -> Result<Option<Arc<SecretString>>> {
        if !self.method.is_cert() {
            return Ok(None);
        }

        let mut state = self.lease.lock().await;
        if let Some(lease) = state
            .as_ref()
            .filter(|lease| lease.usable() && !Arc::ptr_eq(&lease.token, rejected))
        {
            return Ok(Some(Arc::clone(&lease.token)));
        }
        *state = None;
        self.replace_with_login(&mut state).await.map(Some)
    }

    async fn replace_with_login(
        self: &Arc<Self>,
        state: &mut Option<Arc<Lease>>,
    ) -> Result<Arc<SecretString>> {
        let lease = Arc::new(self.login().await?);
        let token = Arc::clone(&lease.token);
        self.schedule_renewal(&lease);
        *state = Some(lease);
        Ok(token)
    }

    async fn login(&self) -> Result<Lease> {
        match &self.method {
            AuthMethod::AppRole {
                role_name,
                role_id,
                secret_id_file,
                secret_id_lookup_token,
            } => {
                self.approle_login(
                    role_name,
                    role_id,
                    secret_id_file,
                    secret_id_lookup_token.as_ref(),
                )
                .await
            }
            AuthMethod::Cert { .. } | AuthMethod::CertResolver(_) => {
                self.authenticate(&serde_json::json!({})).await
            }
            #[cfg(test)]
            AuthMethod::TestToken(token) => Ok(Lease {
                token: Arc::new(token.clone()),
                expires: None,
                renew_at: None,
            }),
        }
    }

    async fn approle_login(
        &self,
        role_name: &str,
        role_id: &SecretString,
        secret_id_file: &Path,
        lookup_token: Option<&SecretString>,
    ) -> Result<Lease> {
        #[derive(Deserialize)]
        struct WrappingProperties {
            creation_path: SecretString,
        }
        #[derive(Deserialize)]
        struct Unwrapped {
            secret_id: SecretString,
            secret_id_num_uses: Option<u64>,
        }
        #[derive(Deserialize)]
        struct SecretIdProperties {
            secret_id_num_uses: Option<u64>,
        }
        #[derive(Serialize)]
        struct SecretId<'a> {
            secret_id: &'a str,
        }
        #[derive(Serialize)]
        struct Login<'a> {
            role_id: &'a str,
            secret_id: &'a str,
        }

        let creation_path = self.auth_path().chain(["role", role_name, "secret-id"]);
        let lookup_url = self
            .transport
            .url(creation_path.clone().chain(["lookup"]))?;
        let wrapped = wrapping_token(secret_id_file).await?;
        let properties: WrappingProperties = self.wrapping_request("lookup", &wrapped).await?;
        if properties.creation_path.expose_secret() != creation_path.collect::<Vec<_>>().join("/") {
            return Err(BaoError::UnexpectedWrappingPath);
        }
        let unwrapped: Unwrapped = self.wrapping_request("unwrap", &wrapped).await?;
        drop(wrapped);
        let secret_id = unwrapped.secret_id.expose_secret();

        let mut uses = unwrapped.secret_id_num_uses;
        if let Some(token) = lookup_token {
            let response = self
                .transport
                .request(
                    Method::POST,
                    lookup_url,
                    Some(token),
                    Some(encode(&SecretId { secret_id })?),
                    StatusHandling::Standard,
                )
                .await;
            match response {
                Ok(body) => uses = data::<SecretIdProperties>(&body)?.secret_id_num_uses,
                Err(error) if error.error == BaoError::PermissionDenied => {}
                Err(error) => return Err(error.error),
            }
        }
        // The issue response records the original limit. A later lookup must not
        // accept a formerly reusable SecretID with one remaining use.
        if uses != Some(1) || unwrapped.secret_id_num_uses.is_some_and(|count| count != 1) {
            return Err(BaoError::SecretIdNotSingleUse);
        }
        self.authenticate(&Login {
            role_id: role_id.expose_secret(),
            secret_id,
        })
        .await
    }

    async fn wrapping_request<T: serde::de::DeserializeOwned>(
        &self,
        action: &str,
        token: &SecretString,
    ) -> Result<T> {
        let response = self
            .transport
            .request(
                Method::POST,
                self.transport.url(["sys", "wrapping", action])?,
                Some(token),
                None,
                StatusHandling::Standard,
            )
            .await
            .map_err(|error| error.error)?;
        data(&response)
    }

    fn auth_path(&self) -> impl Iterator<Item = &str> + Clone {
        std::iter::once("auth").chain(self.auth_mount.split('/'))
    }

    async fn authenticate(&self, body: &impl Serialize) -> Result<Lease> {
        let started = Instant::now();
        let response = self
            .transport
            .request(
                Method::POST,
                self.transport.url(self.auth_path().chain(["login"]))?,
                None,
                Some(encode(body)?),
                StatusHandling::Standard,
            )
            .await
            .map_err(|error| error.error)?;
        decode::<AuthResponse>(&response)?
            .auth
            .into_lease(started, None)
    }

    async fn renew(&self, lease: &Lease) -> Result<Lease> {
        let started = Instant::now();
        let response = self
            .transport
            .request(
                Method::POST,
                self.transport.url(["auth", "token", "renew-self"])?,
                Some(&lease.token),
                None,
                StatusHandling::Standard,
            )
            .await
            .map_err(|error| error.error)?;
        decode::<AuthResponse>(&response)?
            .auth
            .into_lease(started, Some(&lease.token))
    }

    fn schedule_renewal(self: &Arc<Self>, lease: &Arc<Lease>) {
        if let Some(mut renew_at) = lease.renew_at {
            // A sleeping task must not extend the lifetime of the token or client.
            let session = Arc::downgrade(self);
            let lease = Arc::downgrade(lease);
            tokio::spawn(async move {
                loop {
                    sleep_until(renew_at).await;
                    let (Some(session), Some(lease)) = (session.upgrade(), lease.upgrade()) else {
                        return;
                    };
                    if !session.renew_current(&lease).await {
                        return;
                    }
                    renew_at = Instant::now() + Duration::from_secs(1);
                }
            });
        }
    }

    /// Returns whether a transient failure warrants another attempt before expiry.
    async fn renew_current(self: &Arc<Self>, lease: &Arc<Lease>) -> bool {
        let mut state = self.lease.lock().await;
        if !state
            .as_ref()
            .is_some_and(|state| Arc::ptr_eq(state, lease))
            || !lease.usable()
        {
            return false;
        }

        let renewed =
            match self.renew(lease).await {
                Err(
                    BaoError::PermissionDenied | BaoError::Http(reqwest::StatusCode::BAD_REQUEST),
                ) if self.method.is_cert() => self.login().await,
                renewed => renewed,
            };
        match renewed {
            Ok(renewed) => {
                let renewed = Arc::new(renewed);
                self.schedule_renewal(&renewed);
                *state = Some(renewed);
                false
            }
            Err(BaoError::Timeout | BaoError::Transport) => lease.usable(),
            Err(BaoError::Http(status)) if status.is_server_error() => lease.usable(),
            Err(_) => false,
        }
    }
}

#[cfg(unix)]
async fn wrapping_token(path: &Path) -> Result<SecretString> {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || read_wrapping_token(&path))
        .await
        .map_err(|_| BaoError::BootstrapCredential)?
}

#[cfg(unix)]
fn read_wrapping_token(path: &Path) -> Result<SecretString> {
    use std::{fs::File, io::Read, os::unix::fs::PermissionsExt};

    let mut file = File::open(path).map_err(|_| BaoError::BootstrapCredential)?;
    let metadata = file.metadata().map_err(|_| BaoError::BootstrapCredential)?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o777 != 0o600 {
        return Err(BaoError::BootstrapCredential);
    }
    let len = usize::try_from(metadata.len()).map_err(|_| BaoError::BootstrapCredential)?;
    let mut text = Zeroizing::new(Vec::new());
    text.try_reserve_exact(len)
        .map_err(|_| BaoError::BootstrapCredential)?;
    text.resize(len, 0);
    file.read_exact(&mut text)
        .map_err(|_| BaoError::BootstrapCredential)?;
    let mut trailing = Zeroizing::new([0_u8; 1]);
    if file
        .read(&mut *trailing)
        .map_err(|_| BaoError::BootstrapCredential)?
        != 0
    {
        return Err(BaoError::BootstrapCredential);
    }
    let token = std::str::from_utf8(&text)
        .map_err(|_| BaoError::BootstrapCredential)?
        .trim();
    if token.is_empty() {
        return Err(BaoError::BootstrapCredential);
    }
    Ok(SecretString::from(token))
}

#[cfg(not(unix))]
async fn wrapping_token(_path: &Path) -> Result<SecretString> {
    Err(BaoError::UnsupportedPlatform)
}
