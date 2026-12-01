use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};

use cv_meta::MetaConfig;
use serde::{Deserialize, Serialize};
use thiserror::Error;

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
    listen: Option<SocketAddr>,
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
            issuer: None,
            audience: None,
            signing_key_dir: None,
            token_ttl_secs: 900,
        }
    }
}

pub struct Config {
    pub meta: Option<MetaConfig>,
    pub listen: SocketAddr,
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
        let listen = settings.listen.ok_or(Invalid("listen is required"))?;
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
            issuer,
            audience,
            signing_key_dir,
            token_ttl_secs: settings.token_ttl_secs,
        })
    }
}
