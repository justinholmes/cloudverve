use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use reqwest::Method;
use rustls::{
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
        role_id: SecretString,
        /// A mode-0600 file holding a single-use response-wrapping token.
        secret_id_file: PathBuf,
    },
    Cert {
        /// PEM client certificate chain and PEM private key on disk.
        cert: PathBuf,
        key: PathBuf,
    },
    #[cfg(test)]
    TestToken(SecretString),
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

    if let AuthMethod::Cert { cert, key } = auth {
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
    } else {
        Ok(builder.with_no_client_auth())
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
    pub fn new(transport: Transport, method: AuthMethod) -> Self {
        Self {
            transport,
            method,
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
        if !matches!(self.method, AuthMethod::Cert { .. }) {
            return Ok(None);
        }

        let mut state = self.lease.lock().await;
        match state.as_ref() {
            Some(lease) if Arc::ptr_eq(&lease.token, rejected) => {
                *state = None;
                self.replace_with_login(&mut state).await.map(Some)
            }
            Some(lease) if lease.usable() => Ok(Some(Arc::clone(&lease.token))),
            _ => Ok(None),
        }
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
                role_id,
                secret_id_file,
            } => {
                #[derive(Deserialize)]
                struct Unwrapped {
                    secret_id: SecretString,
                }
                #[derive(Serialize)]
                struct Login<'a> {
                    role_id: &'a str,
                    secret_id: &'a str,
                }

                let wrapped = wrapping_token(secret_id_file).await?;
                let response = self
                    .transport
                    .request(
                        Method::POST,
                        self.transport.url(["sys", "wrapping", "unwrap"])?,
                        Some(&wrapped),
                        None,
                        StatusHandling::Standard,
                    )
                    .await
                    .map_err(|error| error.error)?;
                let unwrapped: Unwrapped = data(&response)?;
                self.authenticate(
                    ["auth", "approle", "login"],
                    &Login {
                        role_id: role_id.expose_secret(),
                        secret_id: unwrapped.secret_id.expose_secret(),
                    },
                )
                .await
            }
            AuthMethod::Cert { .. } => {
                self.authenticate(["auth", "cert", "login"], &serde_json::json!({}))
                    .await
            }
            #[cfg(test)]
            AuthMethod::TestToken(token) => Ok(Lease {
                token: Arc::new(token.clone()),
                expires: None,
                renew_at: None,
            }),
        }
    }

    async fn authenticate(&self, path: [&str; 3], body: &impl Serialize) -> Result<Lease> {
        let started = Instant::now();
        let response = self
            .transport
            .request(
                Method::POST,
                self.transport.url(path)?,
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
                ) if matches!(self.method, AuthMethod::Cert { .. }) => self.login().await,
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

async fn wrapping_token(path: &Path) -> Result<SecretString> {
    use tokio::io::AsyncReadExt;

    let mut file = tokio::fs::File::open(path)
        .await
        .map_err(|_| BaoError::BootstrapCredential)?;
    let metadata = file
        .metadata()
        .await
        .map_err(|_| BaoError::BootstrapCredential)?;
    if !metadata.is_file() {
        return Err(BaoError::BootstrapCredential);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o777 != 0o600 {
            return Err(BaoError::BootstrapCredential);
        }
    }
    let mut text = Zeroizing::new(String::new());
    file.read_to_string(&mut text)
        .await
        .map_err(|_| BaoError::BootstrapCredential)?;
    let token = text.trim();
    if token.is_empty() {
        return Err(BaoError::BootstrapCredential);
    }
    Ok(SecretString::from(token))
}
