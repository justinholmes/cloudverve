use std::{collections::BTreeMap, time::Duration};

use cv_api::ApiError;
use cv_bao::transit::{HashAlgorithm, KeyType};
use serde::{Deserialize, Serialize};

pub use cv_api::values::{
    KeyProtection as Protection, KeyPurpose as Purpose, KeyVersionState as VersionState,
};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum Algorithm {
    #[serde(rename = "aes256-gcm96")]
    Aes256Gcm96,
    #[serde(rename = "ecdsa-p256")]
    EcdsaP256,
    #[serde(rename = "ecdsa-p384")]
    EcdsaP384,
    #[serde(rename = "rsa-2048")]
    Rsa2048,
    #[serde(rename = "rsa-3072")]
    Rsa3072,
    #[serde(rename = "rsa-4096")]
    Rsa4096,
    #[serde(rename = "ed25519")]
    Ed25519,
    #[serde(rename = "hmac")]
    Hmac,
}

impl Algorithm {
    pub(crate) fn supports(self, purpose: Purpose) -> bool {
        use Algorithm::*;
        match purpose {
            Purpose::SymmetricEncrypt => self == Aes256Gcm96,
            Purpose::AsymmetricSign => {
                matches!(
                    self,
                    EcdsaP256 | EcdsaP384 | Rsa2048 | Rsa3072 | Rsa4096 | Ed25519
                )
            }
            Purpose::AsymmetricDecrypt => matches!(self, Rsa2048 | Rsa3072 | Rsa4096),
            Purpose::Mac => self == Hmac,
        }
    }

    pub(crate) fn signing_hash(self) -> HashAlgorithm {
        match self {
            Self::EcdsaP384 => HashAlgorithm::Sha2_384,
            Self::Ed25519 => HashAlgorithm::None,
            _ => HashAlgorithm::Sha2_256,
        }
    }
}

impl From<Algorithm> for KeyType {
    fn from(algorithm: Algorithm) -> Self {
        match algorithm {
            Algorithm::Aes256Gcm96 => Self::Aes256Gcm96,
            Algorithm::EcdsaP256 => Self::EcP256,
            Algorithm::EcdsaP384 => Self::EcP384,
            Algorithm::Rsa2048 => Self::Rsa2048,
            Algorithm::Rsa3072 => Self::Rsa3072,
            Algorithm::Rsa4096 => Self::Rsa4096,
            Algorithm::Ed25519 => Self::Ed25519,
            Algorithm::Hmac => Self::Hmac,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum VersionUpdate {
    Enabled,
    Disabled,
}

pub type Labels = BTreeMap<String, String>;

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct CreateKey {
    pub key_id: String,
    pub purpose: Purpose,
    pub algorithm: Algorithm,
    #[serde(default = "software")]
    pub protection: Protection,
    #[serde(default)]
    pub labels: Labels,
    #[serde(default = "default_destroy_days")]
    pub destroy_schedule_days: u32,
    pub rotation_interval: Option<u64>,
}

fn software() -> Protection {
    Protection::Software
}

fn default_destroy_days() -> u32 {
    30
}

/// Omit a field to preserve it. Set rotation-interval to null to clear the schedule.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct UpdateKey {
    pub labels: Option<Labels>,
    #[serde(default, deserialize_with = "rotation_update")]
    pub rotation_interval: Option<Option<u64>>,
}

fn rotation_update<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<u64>>, D::Error> {
    Option::deserialize(deserializer).map(Some)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct KeyRing {
    pub name: String,
    pub labels: Labels,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Key {
    pub name: String,
    pub purpose: Purpose,
    pub algorithm: Algorithm,
    pub protection: Protection,
    pub labels: Labels,
    pub destroy_schedule_days: u32,
    pub primary_version: Option<String>,
    /// In seconds.
    pub rotation_interval: Option<u64>,
    /// Unix timestamp in seconds.
    pub rotate_at: Option<u64>,
}

impl Key {
    pub(crate) fn schedule(&mut self, interval: Option<u64>, now: u64) -> Result<(), ApiError> {
        self.rotate_at = interval
            .map(|seconds| {
                if self.purpose != Purpose::SymmetricEncrypt || seconds == 0 {
                    return Err(ApiError::InvalidArgument(
                        "Rotation requires a positive interval on a symmetric-encrypt key".into(),
                    ));
                }
                now.checked_add(seconds).ok_or_else(|| {
                    ApiError::InvalidArgument("Rotation interval is too large".into())
                })
            })
            .transpose()?;
        self.rotation_interval = interval;
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct KeyVersion {
    pub name: String,
    pub state: VersionState,
    /// Exclusive Unix timestamp in seconds.
    pub restore_until: Option<u64>,
}

impl KeyVersion {
    pub(crate) fn effective_at(mut self, now: Duration, clock_skew_allowance: Duration) -> Self {
        if self.state == VersionState::DestroyScheduled
            && self.restore_until.is_some_and(|at| {
                now > Duration::from_secs(at).saturating_add(clock_skew_allowance)
            })
        {
            self.state = VersionState::Destroyed;
        }
        self
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct ImportJob {
    pub name: String,
    pub target_key: String,
    pub public_key: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Encryption {
    pub ciphertext: String,
    pub key_version: String,
}
