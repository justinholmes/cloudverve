//! Versioned secrets in the KV v2 engine.

use std::collections::BTreeMap;

use reqwest::Method;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use url::Url;

use crate::{append, data, encode, BaoError, Mount, Result, StatusHandling};

pub struct Kv<'a>(pub(crate) Mount<'a>);

/// A KV JSON object stored in zeroizing memory and redacted in debug output.
#[derive(Debug)]
pub struct KvSecret(SecretString);

impl KvSecret {
    pub fn from_serializable(value: &impl Serialize) -> Result<Self> {
        let bytes = encode(value)?;
        let raw: &RawValue = serde_json::from_slice(&bytes).map_err(|_| BaoError::Encode)?;
        if !raw.get().starts_with('{') {
            return Err(BaoError::Encode);
        }
        Ok(Self(SecretString::from(raw.get())))
    }

    /// Deserializes into caller-owned data. Use secret types for sensitive fields.
    pub fn expose_as<'a, T: Deserialize<'a>>(&'a self) -> Result<T> {
        serde_json::from_str(self.0.expose_secret()).map_err(|_| BaoError::Decode)
    }
}

impl<'de> Deserialize<'de> for KvSecret {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let raw = <&RawValue>::deserialize(deserializer)?;
        if !raw.get().starts_with('{') {
            return Err(serde::de::Error::custom("expected a KV object"));
        }
        Ok(Self(SecretString::from(raw.get())))
    }
}

#[derive(Debug, Deserialize)]
pub struct SecretVersion {
    #[serde(rename = "data")]
    pub secret: KvSecret,
    pub metadata: VersionMetadata,
}

#[derive(Debug, Deserialize)]
pub struct VersionMetadata {
    pub version: u32,
    #[serde(flatten)]
    pub state: VersionState,
}

#[derive(Debug, Deserialize)]
pub struct VersionState {
    pub created_time: String,
    pub deletion_time: String,
    pub destroyed: bool,
}

#[derive(Debug, Deserialize)]
pub struct Metadata {
    pub current_version: u32,
    pub oldest_version: u32,
    pub versions: BTreeMap<u32, VersionState>,
    pub cas_required: bool,
    pub max_versions: u32,
    pub created_time: String,
    pub updated_time: String,
}

impl Kv<'_> {
    /// CAS zero creates a new path only. A positive CAS must match the current version.
    pub async fn put(
        &self,
        path: &str,
        secret: &KvSecret,
        cas: Option<u32>,
    ) -> Result<VersionMetadata> {
        #[derive(Serialize)]
        struct Options {
            cas: u32,
        }
        #[derive(Serialize)]
        struct Request<'a> {
            data: &'a RawValue,
            #[serde(skip_serializing_if = "Option::is_none")]
            options: Option<Options>,
        }
        let request = encode(&Request {
            data: serde_json::from_str(secret.0.expose_secret()).map_err(|_| BaoError::Encode)?,
            options: cas.map(|cas| Options { cas }),
        })?;
        let body = self
            .0
            .request(
                Method::POST,
                self.url("data", path)?,
                Some(request),
                StatusHandling::KvWrite,
            )
            .await?;
        data(&body)
    }

    pub async fn get(&self, path: &str, version: Option<u32>) -> Result<SecretVersion> {
        let mut url = self.url("data", path)?;
        if let Some(version) = version {
            url.query_pairs_mut()
                .append_pair("version", &version.to_string());
        }
        self.0.read_url(url).await
    }

    pub async fn metadata(&self, path: &str) -> Result<Metadata> {
        self.0.read_url(self.url("metadata", path)?).await
    }

    pub async fn destroy(&self, path: &str, versions: &[u32]) -> Result<()> {
        self.versions("destroy", path, versions).await
    }

    /// Soft-deletes the latest version when `versions` is empty.
    pub async fn delete(&self, path: &str, versions: &[u32]) -> Result<()> {
        if versions.is_empty() {
            self.0
                .request(
                    Method::DELETE,
                    self.url("data", path)?,
                    None,
                    StatusHandling::Standard,
                )
                .await?;
            return Ok(());
        }
        self.versions("delete", path, versions).await
    }

    async fn versions(&self, action: &str, path: &str, versions: &[u32]) -> Result<()> {
        let body = encode(&serde_json::json!({ "versions": versions }))?;
        self.0
            .request(
                Method::POST,
                self.url(action, path)?,
                Some(body),
                StatusHandling::Standard,
            )
            .await?;
        Ok(())
    }

    fn url(&self, action: &str, path: &str) -> Result<Url> {
        append(
            self.0.url.clone(),
            std::iter::once(action).chain(path.split('/')),
        )
    }
}
