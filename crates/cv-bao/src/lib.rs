//! Typed client for OpenBao's Vault-compatible HTTP API.
//!
//! The client owns no persistent token store. Use an AppRole client to bootstrap,
//! then construct a cert-auth client with the issued certificate and local private key.

mod auth;
mod error;
pub mod kv;
pub mod pki;
pub mod transit;

pub use auth::AuthMethod;
pub use error::{BaoError, Result};

use std::{path::PathBuf, sync::Arc, time::Duration};

use bytes::Bytes;
use reqwest::{
    header::{HeaderValue, CONTENT_TYPE},
    Method, StatusCode,
};
use secrecy::{ExposeSecret, SecretString};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

use auth::Session;
use error::{Rejection, StatusHandling};

const TOKEN_HEADER: &str = "X-Vault-Token";

pub struct BaoConfig {
    pub addr: Url,
    pub ca_pem: PathBuf,
    pub timeout: Duration,
    pub auth: AuthMethod,
}

/// Clones share one authentication session and HTTP connection pool.
#[derive(Clone)]
pub struct BaoClient {
    inner: Arc<Session>,
}

impl BaoClient {
    /// Builds a TLS 1.3 client using the configured CA. The first operation logs in.
    pub fn new(cfg: BaoConfig) -> Result<Self> {
        if cfg.addr.scheme() != "https"
            || !cfg.addr.has_host()
            || !cfg.addr.username().is_empty()
            || cfg.addr.password().is_some()
            || cfg.addr.query().is_some()
            || cfg.addr.fragment().is_some()
        {
            return Err(BaoError::Configuration("expected an HTTPS API address"));
        }

        let builder = Transport::builder(cfg.timeout)
            .https_only(true)
            .tls_backend_preconfigured(auth::tls_config(&cfg.ca_pem, &cfg.auth)?);
        Ok(Self::with_transport(
            Transport::new(cfg.addr, builder)?,
            cfg.auth,
        ))
    }

    fn with_transport(transport: Transport, method: AuthMethod) -> Self {
        Self {
            inner: Arc::new(Session::new(transport, method)),
        }
    }

    /// Authenticates eagerly if the client has no usable token.
    pub async fn login(&self) -> Result<()> {
        self.inner.token().await.map(|_| ())
    }

    pub fn transit(&self, mount: &str) -> Result<transit::Transit<'_>> {
        Ok(transit::Transit(self.mount(mount)?))
    }

    pub fn kv(&self, mount: &str) -> Result<kv::Kv<'_>> {
        Ok(kv::Kv(self.mount(mount)?))
    }

    pub fn pki(&self, mount: &str) -> Result<pki::Pki<'_>> {
        Ok(pki::Pki(self.mount(mount)?))
    }

    fn mount(&self, name: &str) -> Result<Mount<'_>> {
        Ok(Mount {
            client: self,
            url: self.inner.transport.url(name.split('/'))?,
        })
    }
}

struct Mount<'a> {
    client: &'a BaoClient,
    url: Url,
}

impl Mount<'_> {
    async fn read<T: DeserializeOwned>(&self, path: &[&str]) -> Result<T> {
        self.read_url(append(self.url.clone(), path.iter().copied())?)
            .await
    }

    async fn read_url<T: DeserializeOwned>(&self, url: Url) -> Result<T> {
        let body = self
            .request(Method::GET, url, None, StatusHandling::Standard)
            .await?;
        data(&body)
    }

    async fn write<T: DeserializeOwned>(&self, path: &[&str], body: &impl Serialize) -> Result<T> {
        let body = self
            .request(
                Method::POST,
                append(self.url.clone(), path.iter().copied())?,
                Some(encode(body)?),
                StatusHandling::Standard,
            )
            .await?;
        data(&body)
    }

    async fn update(&self, path: &[&str], body: &impl Serialize) -> Result<()> {
        self.request(
            Method::POST,
            append(self.url.clone(), path.iter().copied())?,
            Some(encode(body)?),
            StatusHandling::Standard,
        )
        .await
        .map(|_| ())
    }

    async fn request(
        &self,
        method: Method,
        url: Url,
        body: Option<Bytes>,
        status_handling: StatusHandling,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let session = &self.client.inner;
        let token = session.token().await?;
        let result = session
            .transport
            .request(
                method.clone(),
                url.clone(),
                Some(&token),
                body,
                status_handling,
            )
            .await;

        match result {
            Err(rejection) if rejection.token_denied => {
                let fresh = session.reauthenticate(&token).await;
                if method != Method::GET {
                    return Err(rejection.error);
                }
                if let Some(token) = fresh? {
                    return session
                        .transport
                        .request(method, url, Some(&token), None, StatusHandling::Standard)
                        .await
                        .map_err(|rejection| rejection.error);
                }
                Err(rejection.error)
            }
            result => result.map_err(|rejection| rejection.error),
        }
    }
}

struct Transport {
    addr: Url,
    http: reqwest::Client,
}

impl Transport {
    fn builder(timeout: Duration) -> reqwest::ClientBuilder {
        reqwest::Client::builder()
            .timeout(timeout)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
    }

    fn new(addr: Url, builder: reqwest::ClientBuilder) -> Result<Self> {
        let http = builder
            .build()
            .map_err(|_| BaoError::Configuration("unable to build HTTP client"))?;
        Ok(Self { addr, http })
    }

    fn url<'a>(&self, path: impl IntoIterator<Item = &'a str>) -> Result<Url> {
        append(self.addr.clone(), std::iter::once("v1").chain(path))
    }

    async fn request(
        &self,
        method: Method,
        url: Url,
        token: Option<&SecretString>,
        body: Option<Bytes>,
        status_handling: StatusHandling,
    ) -> std::result::Result<Zeroizing<Vec<u8>>, Rejection> {
        let mut request = self.http.request(method, url);
        if let Some(token) = token {
            let mut header =
                HeaderValue::from_str(token.expose_secret()).map_err(|_| BaoError::Decode)?;
            header.set_sensitive(true);
            request = request.header(TOKEN_HEADER, header);
        }
        if let Some(body) = body {
            request = request.header(CONTENT_TYPE, "application/json").body(body);
        }

        let mut response = request.send().await.map_err(transport_error)?;
        let status = response.status();
        let mut body = Zeroizing::new(Vec::new());
        while let Some(chunk) = response.chunk().await.map_err(transport_error)? {
            body.extend_from_slice(&chunk);
        }
        // OpenBao includes per-item results in partially failed batch responses.
        if status.is_success()
            || (status_handling == StatusHandling::TransitBatch
                && status == StatusCode::BAD_REQUEST
                && has_batch_results(&body))
        {
            Ok(body)
        } else {
            Err(Rejection::from_response(status, &body, status_handling))
        }
    }
}

fn has_batch_results(body: &[u8]) -> bool {
    #[derive(Deserialize)]
    struct Batch {
        batch_results: Vec<serde::de::IgnoredAny>,
    }
    data::<Batch>(body).is_ok_and(|batch| !batch.batch_results.is_empty())
}

fn append<'a>(mut url: Url, path: impl IntoIterator<Item = &'a str>) -> Result<Url> {
    let mut segments = url.path_segments_mut().map_err(|_| BaoError::InvalidPath)?;
    segments.pop_if_empty();
    for segment in path {
        if segment.is_empty()
            || matches!(segment, "." | "..")
            || segment.contains(['/', '\\'])
            || segment.chars().any(char::is_control)
        {
            return Err(BaoError::InvalidPath);
        }
        segments.push(segment);
    }
    drop(segments);
    Ok(url)
}

fn transport_error(error: reqwest::Error) -> BaoError {
    if error.is_timeout() {
        BaoError::Timeout
    } else {
        BaoError::Transport
    }
}

fn encode(body: &impl Serialize) -> Result<Bytes> {
    let mut buffer = Zeroizing::new(Vec::new());
    serde_json::to_writer(&mut *buffer, body).map_err(|_| BaoError::Encode)?;
    Ok(Bytes::from_owner(buffer))
}

fn decode<'de, T: Deserialize<'de>>(body: &'de [u8]) -> Result<T> {
    serde_json::from_slice(body).map_err(|_| BaoError::Decode)
}

fn data<'de, T: Deserialize<'de>>(body: &'de [u8]) -> Result<T> {
    #[derive(Deserialize)]
    struct Envelope<T> {
        data: T,
    }
    decode::<Envelope<T>>(body).map(|envelope| envelope.data)
}

#[cfg(test)]
mod tests;
