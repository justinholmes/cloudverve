use std::{
    collections::HashSet,
    sync::{Arc, RwLock},
    time::Duration,
};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cv_iam::ServiceResource;
use cv_token::{verify_certificate_bound, Claims, MetaDelegation, VerificationKey};
use rustls::{pki_types::CertificateDer, ClientConfig, RootCertStore};
use serde::Deserialize;
use tokio::{
    sync::Mutex,
    time::{sleep_until, Instant},
};
use url::Url;

use super::ServiceAuthError::{self, InvalidCredentials, Unavailable};

pub(super) const ISSUER_TIMEOUT: Duration = Duration::from_secs(3);
const MIN_REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const MAX_JWKS_BYTES: usize = 64 * 1024;
const MAX_KEYS: usize = 128;

#[async_trait]
pub trait JwksSource: Send + Sync {
    /// Load the configured issuer's current public signing keys.
    async fn fetch(&self) -> Result<Vec<VerificationKey>, ServiceAuthError>;
}

/// JWKS backed by the issuer's local publication source.
pub struct PublishedKeys(pub Arc<dyn cv_token::SigningKeyProvider>);

#[async_trait]
impl JwksSource for PublishedKeys {
    async fn fetch(&self) -> Result<Vec<VerificationKey>, ServiceAuthError> {
        self.0.verification_keys().map_err(|_| Unavailable)
    }
}

/// Fetches keys from the configured issuer's cloudverve JWKS endpoint over HTTPS.
pub struct HttpJwks {
    http: reqwest::Client,
    endpoint: Url,
}

impl HttpJwks {
    pub fn new(issuer: &str, roots: RootCertStore) -> Result<Self, ServiceAuthError> {
        let metadata =
            cv_token::discovery_document(&issuer_url(issuer)?).map_err(|_| Unavailable)?;
        let endpoint = Url::parse(metadata["jwks_uri"].as_str().ok_or(Unavailable)?)
            .map_err(|_| Unavailable)?;
        let http = issuer_client(&cv_tls::client_config(roots, None))?;
        Ok(Self { http, endpoint })
    }
}

#[async_trait]
impl JwksSource for HttpJwks {
    async fn fetch(&self) -> Result<Vec<VerificationKey>, ServiceAuthError> {
        let response = self
            .http
            .get(self.endpoint.clone())
            .send()
            .await
            .map_err(|_| Unavailable)?;
        parse_jwks(&response_bytes(response, MAX_JWKS_BYTES).await?)
    }
}

#[derive(Deserialize)]
struct JwkSet {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Jwk {
    kid: String,
    kty: String,
    crv: String,
    alg: String,
    #[serde(rename = "use")]
    usage: String,
    x: String,
}

fn parse_jwks(body: &[u8]) -> Result<Vec<VerificationKey>, ServiceAuthError> {
    let set: JwkSet = serde_json::from_slice(body).map_err(|_| Unavailable)?;
    set.keys
        .into_iter()
        .map(|jwk| {
            if (
                jwk.kty.as_str(),
                jwk.crv.as_str(),
                jwk.alg.as_str(),
                jwk.usage.as_str(),
            ) != ("OKP", "Ed25519", "EdDSA", "sig")
            {
                return Err(Unavailable);
            }
            let bytes = URL_SAFE_NO_PAD.decode(jwk.x).map_err(|_| Unavailable)?;
            let key = VerificationKey::from_public_key(bytes.try_into().map_err(|_| Unavailable)?);
            (key.kid() == jwk.kid).then_some(key).ok_or(Unavailable)
        })
        .collect()
}

pub(super) fn issuer_url(issuer: &str) -> Result<Url, ServiceAuthError> {
    let url = Url::parse(issuer).map_err(|_| Unavailable)?;
    cv_token::discovery_document(&url).map_err(|_| Unavailable)?;
    Ok(url)
}

pub(super) fn issuer_client(tls: &ClientConfig) -> Result<reqwest::Client, ServiceAuthError> {
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls.clone())
        .https_only(true)
        .timeout(ISSUER_TIMEOUT)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .build()
        .map_err(|_| Unavailable)
}

pub(super) async fn response_bytes(
    response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, ServiceAuthError> {
    let mut response = response.error_for_status().map_err(|_| Unavailable)?;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| Unavailable)? {
        if chunk.len() > limit - body.len() {
            return Err(Unavailable);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[derive(Default)]
struct KeyCache {
    keys: Option<(Instant, Vec<VerificationKey>)>,
    last_attempt: Option<Instant>,
    completed: u64,
}

/// One bounded cache per configured issuer. Share it across that issuer's routes.
pub struct IssuerKeys {
    issuer: String,
    source: Arc<dyn JwksSource>,
    max_age: Duration,
    cache: RwLock<KeyCache>,
    refresh: Mutex<()>,
}

impl IssuerKeys {
    pub fn new(
        issuer: String,
        source: Arc<dyn JwksSource>,
        max_age: Duration,
    ) -> Result<Self, ServiceAuthError> {
        issuer_url(&issuer)?;
        if max_age < MIN_REFRESH_INTERVAL {
            return Err(Unavailable);
        }
        Ok(Self {
            issuer,
            source,
            max_age,
            cache: RwLock::default(),
            refresh: Mutex::default(),
        })
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub async fn verify(
        &self,
        token: &str,
        audience: ServiceResource,
        node: &str,
        leaf: &CertificateDer<'_>,
    ) -> Result<Claims, ServiceAuthError> {
        let check = |keys: &[VerificationKey]| {
            verify_certificate_bound(keys, token, &self.issuer, audience, node, leaf.as_ref())
        };
        self.verify_with(check).await
    }

    pub async fn verify_meta_delegation(
        &self,
        token: &str,
    ) -> Result<MetaDelegation, ServiceAuthError> {
        self.verify_with(|keys| MetaDelegation::verify(keys, token, &self.issuer))
            .await
    }

    async fn verify_with<T>(
        &self,
        check: impl Fn(&[VerificationKey]) -> cv_token::Result<T> + Copy,
    ) -> Result<T, ServiceAuthError> {
        // Reject malformed headers without contacting the issuer, even on a cold cache.
        if !matches!(check(&[]), Err(cv_token::Error::UnknownKey)) {
            return Err(InvalidCredentials);
        }
        let observed = {
            let cache = self.cache.read().map_err(|_| Unavailable)?;
            if let Some(claims) = self.check_cached(&cache, check)? {
                return Ok(claims);
            }
            cache.completed
        };
        let _refresh = self.refresh.lock().await;
        let next_attempt = {
            let cache = self.cache.read().map_err(|_| Unavailable)?;
            if let Some(claims) = self.check_cached(&cache, check)? {
                return Ok(claims);
            }
            // Every caller that missed before this attempt completed shares its result.
            if cache.completed != observed {
                return self.missing_key(&cache);
            }
            cache.last_attempt.map(|last| last + MIN_REFRESH_INTERVAL)
        };
        if let Some(next) = next_attempt {
            sleep_until(next).await;
        }
        let started = Instant::now();
        self.cache.write().map_err(|_| Unavailable)?.last_attempt = Some(started);
        let keys = tokio::time::timeout(ISSUER_TIMEOUT, self.source.fetch())
            .await
            .ok()
            .and_then(Result::ok);
        let mut cache = self.cache.write().map_err(|_| Unavailable)?;
        cache.completed = cache.completed.wrapping_add(1);
        if let Some(keys) = keys {
            let mut kids = HashSet::new();
            if !keys.is_empty()
                && keys.len() <= MAX_KEYS
                && keys.iter().all(|key| kids.insert(key.kid()))
            {
                cache.keys = Some((started, keys));
            }
        }
        self.check_cached(&cache, check)?
            .map_or_else(|| self.missing_key(&cache), Ok)
    }

    fn missing_key<T>(&self, cache: &KeyCache) -> Result<T, ServiceAuthError> {
        Err(if self.fresh_keys(cache).is_some() {
            InvalidCredentials
        } else {
            Unavailable
        })
    }

    fn check_cached<T>(
        &self,
        cache: &KeyCache,
        check: impl FnOnce(&[VerificationKey]) -> cv_token::Result<T>,
    ) -> Result<Option<T>, ServiceAuthError> {
        let Some(keys) = self.fresh_keys(cache) else {
            return Ok(None);
        };
        match check(keys) {
            Ok(claims) => Ok(Some(claims)),
            Err(cv_token::Error::UnknownKey) => Ok(None),
            Err(_) => Err(InvalidCredentials),
        }
    }

    fn fresh_keys<'a>(&self, cache: &'a KeyCache) -> Option<&'a [VerificationKey]> {
        let (observed, keys) = cache.keys.as_ref()?;
        (observed.elapsed() < self.max_age).then_some(keys.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_published_signing_keys_and_rejects_mismatched_kid() {
        let key = VerificationKey::from_public_key([7; 32]);
        let mut jwks = cv_token::jwks(std::slice::from_ref(&key));
        let parse = |value: &serde_json::Value| parse_jwks(&serde_json::to_vec(value).unwrap());
        assert_eq!(parse(&jwks).unwrap()[0].kid(), key.kid());
        jwks["keys"][0]["kid"] = serde_json::json!("mismatched");
        assert!(matches!(parse(&jwks), Err(Unavailable)));
    }
}
