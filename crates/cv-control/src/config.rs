use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};

use cv_meta::MetaConfig;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::listener::{Listen, TlsFiles};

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
pub struct Settings {
    profile: Profile,
    meta: Metadata,
    listen: Option<String>,
    tls: Option<TlsFiles>,
    issuer: Option<String>,
    audience: Option<String>,
    signing_key_dir: Option<PathBuf>,
    token_ttl_secs: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            profile: Profile::default(),
            meta: Metadata::default(),
            listen: None,
            tls: None,
            issuer: None,
            audience: None,
            signing_key_dir: None,
            token_ttl_secs: 900,
        }
    }
}

pub struct Config {
    pub meta: Option<MetaConfig>,
    pub listen: Listen,
    pub tls: Option<TlsFiles>,
    pub issuer: String,
    pub audience: String,
    pub signing_key_dir: PathBuf,
    pub token_ttl_secs: u32,
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error(transparent)]
    Load(#[from] cv_config::ConfigError),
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
            issuer,
            audience,
            signing_key_dir,
            token_ttl_secs: settings.token_ttl_secs,
        })
    }
}
