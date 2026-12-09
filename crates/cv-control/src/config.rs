use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use cv_bao::{AuthMethod, BaoClient, BaoConfig};
use cv_kms::{BaoTransit, Transit};
use cv_meta::MetaConfig;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

use cv_control::{
    listener::{Listen, TlsFiles},
    network::NetworkSettings,
    service_tokens::ServiceIdentitySettings,
    storage::StorageSettings,
};

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    Evaluation,
    #[default]
    Production,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MetaMode {
    Memory,
    #[default]
    Raft,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    mode: MetaMode,
    raft: Option<MetaConfig>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecretsSettings {
    address: String,
    ca: PathBuf,
    cert: PathBuf,
    key: PathBuf,
    auth_mount: Option<String>,
    kv_mount: String,
    #[serde(default = "secrets_timeout")]
    timeout_secs: u64,
}

fn secrets_timeout() -> u64 {
    3
}

impl SecretsSettings {
    pub fn connect(
        self,
        store: Arc<dyn cv_meta::MetaStore>,
        envelope: cv_kms::Envelope,
    ) -> Result<cv_secrets::Secrets, ConfigError> {
        let address = Url::parse(&self.address)
            .map_err(|_| ConfigError::Invalid("secrets.address must be an HTTPS API address"))?;
        if self.timeout_secs == 0 {
            return Err(ConfigError::Invalid(
                "secrets.timeout_secs must be positive",
            ));
        }
        let config = BaoConfig {
            addr: address,
            ca_pem: self.ca,
            timeout: Duration::from_secs(self.timeout_secs),
            auth: AuthMethod::Cert {
                cert: self.cert,
                key: self.key,
            },
            max_response_bytes: None,
        };
        let client =
            BaoClient::new_with_auth_mount(config, self.auth_mount.as_deref().unwrap_or("cert"))?;
        Ok(cv_secrets::Secrets::new(
            store,
            client,
            self.kv_mount,
            Arc::new(cv_secrets::TracingRotationSink),
            envelope,
        )?)
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    profile: Profile,
    meta: Metadata,
    listen: Option<String>,
    tls: Option<TlsFiles>,
    kms: Option<KmsSettings>,
    issuer: Option<String>,
    audience: Option<String>,
    signing_key_dir: Option<PathBuf>,
    token_ttl_secs: u32,
    secrets: Option<SecretsSettings>,
    registry: Option<crate::nodes::Settings>,
    service_identity: Option<ServiceIdentitySettings>,
    bootstrap: Option<crate::bootstrap::Settings>,
    network: Option<NetworkSettings>,
    storage: Option<StorageSettings>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            profile: Profile::default(),
            meta: Metadata::default(),
            listen: None,
            tls: None,
            kms: None,
            issuer: None,
            audience: None,
            signing_key_dir: None,
            token_ttl_secs: 900,
            secrets: None,
            registry: None,
            service_identity: None,
            bootstrap: None,
            network: None,
            storage: None,
        }
    }
}

pub struct Config {
    pub meta: Option<MetaConfig>,
    pub listen: Listen,
    pub tls: Option<TlsFiles>,
    pub kms: Option<KmsSettings>,
    pub issuer: String,
    pub audience: String,
    pub signing_key_dir: PathBuf,
    pub token_ttl_secs: u32,
    pub secrets: Option<SecretsSettings>,
    pub registry: Option<crate::nodes::Settings>,
    pub service_identity: Option<ServiceIdentitySettings>,
    pub bootstrap: Option<crate::bootstrap::Settings>,
    pub network: Option<NetworkSettings>,
    pub storage: Option<StorageSettings>,
    pub profile: Profile,
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error(transparent)]
    Load(#[from] cv_config::ConfigError),
    #[error(transparent)]
    OpenBao(#[from] cv_bao::BaoError),
    #[error("{0}")]
    Invalid(&'static str),
}

impl Config {
    pub fn load(path: Option<&Path>) -> Result<Self, ConfigError> {
        let settings = cv_config::load::<Settings>(path, "CV_CONTROL__")?;
        Self::try_from(settings)
    }
}

impl TryFrom<Settings> for Config {
    type Error = ConfigError;

    fn try_from(settings: Settings) -> Result<Self, Self::Error> {
        use ConfigError::Invalid;
        let meta = match (settings.profile, settings.meta.mode) {
            (Profile::Production, MetaMode::Memory) => {
                return Err(Invalid("meta.mode = memory requires profile = evaluation"));
            }
            (Profile::Evaluation, MetaMode::Memory) => None,
            (_, MetaMode::Raft) => {
                Some(settings.meta.raft.ok_or(Invalid("meta.raft is required"))?)
            }
        };
        if !(1..=3600).contains(&settings.token_ttl_secs) {
            return Err(Invalid("token_ttl_secs must be between 1 and 3600"));
        }
        if settings.service_identity.is_none()
            && (matches!(settings.profile, Profile::Production)
                || settings.registry.is_some()
                || settings.bootstrap.is_some())
        {
            return Err(Invalid(
                "service_identity is required for production and registry bootstrap",
            ));
        }
        if matches!(settings.profile, Profile::Production)
            && settings
                .bootstrap
                .as_ref()
                .is_none_or(|bootstrap| bootstrap.pki_retirement.is_none())
        {
            return Err(Invalid("production node services require bootstrap assignments and the issuer retirement verifier"));
        }
        if matches!(settings.profile, Profile::Production)
            && (meta
                .as_ref()
                .is_none_or(|meta| meta.service_client_ca.is_none())
                || settings
                    .service_identity
                    .as_ref()
                    .is_none_or(|service| service.meta_client.is_none()))
        {
            return Err(Invalid(
                "production MetaStore requires a distinct service client identity and issuing CA",
            ));
        }
        let address = settings.listen.ok_or(Invalid("listen is required"))?;
        let listen = if let Ok(address) = address.parse::<SocketAddr>() {
            if settings.tls.is_none() && !address.ip().is_loopback() {
                return Err(Invalid("non-loopback listeners require TLS"));
            }
            Listen::Tcp(address)
        } else if let Some(path) = address
            .strip_prefix("unix:")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
        {
            if settings.tls.is_some() {
                return Err(Invalid("TLS settings require a TCP listener"));
            }
            Listen::Unix(path)
        } else {
            return Err(Invalid(
                "listen must be a TCP socket address or unix:/absolute/path",
            ));
        };
        let issuer = settings.issuer.ok_or(Invalid("issuer is required"))?;
        let audience = settings
            .audience
            .filter(|value| !value.trim().is_empty())
            .ok_or(Invalid("audience is required"))?;
        let signing_key_dir = settings
            .signing_key_dir
            .filter(|path| !path.as_os_str().is_empty())
            .ok_or(Invalid("signing_key_dir is required"))?;
        Ok(Self {
            meta,
            listen,
            tls: settings.tls,
            kms: settings.kms,
            issuer,
            audience,
            signing_key_dir,
            token_ttl_secs: settings.token_ttl_secs,
            secrets: settings.secrets,
            registry: settings.registry,
            service_identity: settings.service_identity,
            bootstrap: settings.bootstrap,
            network: settings.network,
            storage: settings.storage,
            profile: settings.profile,
        })
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KmsSettings {
    addr: String,
    ca_pem: PathBuf,
    transit_mount: String,
    auth_mount: String,
    kms_crypto: TlsFiles,
    kms_lifecycle: TlsFiles,
    #[serde(default = "default_clock_skew_allowance")]
    clock_skew_allowance: u64,
}

fn default_clock_skew_allowance() -> u64 {
    cv_kms::DEFAULT_CLOCK_SKEW_ALLOWANCE.as_secs()
}

pub struct KmsBackend {
    pub transit: Arc<dyn Transit>,
    pub clock_skew_allowance: Duration,
}

impl KmsSettings {
    pub fn connect(self) -> cv_bao::Result<KmsBackend> {
        let crypto = self.client(&self.kms_crypto)?;
        let lifecycle = self.client(&self.kms_lifecycle)?;
        Ok(KmsBackend {
            transit: Arc::new(BaoTransit::new(crypto, lifecycle, self.transit_mount)?),
            clock_skew_allowance: Duration::from_secs(self.clock_skew_allowance),
        })
    }

    fn client(&self, identity: &TlsFiles) -> cv_bao::Result<BaoClient> {
        let addr = self
            .addr
            .parse()
            .map_err(|_| cv_bao::BaoError::Configuration("invalid API address"))?;
        BaoClient::new_with_auth_mount(
            BaoConfig {
                addr,
                ca_pem: self.ca_pem.clone(),
                timeout: Duration::from_secs(5),
                auth: AuthMethod::Cert {
                    cert: identity.cert.clone(),
                    key: identity.key.clone(),
                },
                max_response_bytes: None,
            },
            &self.auth_mount,
        )
    }
}
