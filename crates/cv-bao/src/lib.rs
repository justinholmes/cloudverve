//! Typed client for OpenBao's Vault-compatible HTTP API.
//!
//! The client owns no persistent token store. Use an AppRole client to bootstrap,
//! then construct a cert-auth client with the issued certificate and local private key.

mod auth;
mod error;
pub mod kv;
pub mod pki;
pub mod pki_admin;
mod secret_http;
pub mod transit;

pub use auth::AuthMethod;
pub use error::{BaoError, Result};

use std::{io, path::PathBuf, sync::Arc, time::Duration};

use bytes::Bytes;
use reqwest::{
    header::{HeaderValue, CONTENT_LENGTH, CONTENT_TYPE},
    Method, StatusCode,
};
use secrecy::{ExposeSecret, SecretString};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

use auth::Session;
use error::{Rejection, StatusHandling};

const TOKEN_HEADER: &str = "X-Vault-Token";
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 1024 * 1024;

pub struct BaoConfig {
    pub addr: Url,
    pub ca_pem: PathBuf,
    pub timeout: Duration,
    pub auth: AuthMethod,
    /// Maximum size of any response body, including errors. Defaults to 1 MiB.
    pub max_response_bytes: Option<usize>,
}

/// Clones share one authentication session and HTTP connection pool.
#[derive(Clone)]
pub struct BaoClient {
    inner: Arc<Session>,
}

impl BaoClient {
    /// Builds a TLS 1.3 client using the configured CA. The first operation logs in.
    pub fn new(cfg: BaoConfig) -> Result<Self> {
        let mount = cfg.auth.default_mount();
        Self::new_with_auth_mount(cfg, mount)
    }

    /// Builds a client for an AppRole or cert auth method mounted at a custom path.
    pub fn new_with_auth_mount(cfg: BaoConfig, mount: &str) -> Result<Self> {
        #[cfg(any(test, feature = "test-support"))]
        if matches!(cfg.auth, AuthMethod::TestToken(_)) {
            return Err(BaoError::Configuration(
                "test token requires the loopback test client",
            ));
        }
        validate_https(&cfg.addr)?;

        let roots = cv_tls::load_roots(&cfg.ca_pem)
            .map_err(|_| BaoError::Configuration("invalid CA certificate"))?;
        let tls = cv_tls::client_config(
            roots,
            match &cfg.auth {
                AuthMethod::Cert { cert, key } => Some(
                    cv_tls::load_cert_resolver(cert, key)
                        .map_err(|_| BaoError::Configuration("invalid client TLS identity"))?,
                ),
                AuthMethod::CertResolver(resolver) => Some(Arc::clone(resolver)),
                _ => None,
            },
        );
        let transport = Transport::new(
            cfg.addr,
            cfg.timeout,
            tls,
            cfg.max_response_bytes.unwrap_or(DEFAULT_MAX_RESPONSE_BYTES),
        )?;
        transport.url(std::iter::once("auth").chain(mount.split('/')))?;
        Ok(Self {
            inner: Arc::new(Session::new(transport, cfg.auth, mount)),
        })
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
        self.read_url_with_handling(url, StatusHandling::Standard)
            .await
    }

    async fn read_url_with_handling<T: DeserializeOwned>(
        &self,
        url: Url,
        status_handling: StatusHandling,
    ) -> Result<T> {
        let body = self
            .request(Method::GET, url, None, status_handling)
            .await?;
        data(&body)
    }

    async fn write<T: DeserializeOwned>(&self, path: &[&str], body: &impl Serialize) -> Result<T> {
        data(&self.post(path, body, StatusHandling::Standard).await?)
    }

    async fn post(
        &self,
        path: &[&str],
        body: &impl Serialize,
        handling: StatusHandling,
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.request(
            Method::POST,
            append(self.url.clone(), path.iter().copied())?,
            Some(encode(body)?),
            handling,
        )
        .await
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
                        .request(method, url, Some(&token), None, status_handling)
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
    tls: Arc<rustls::ClientConfig>,
    timeout: Duration,
    max_response_bytes: usize,
}

impl Transport {
    fn new(
        addr: Url,
        timeout: Duration,
        tls: Arc<rustls::ClientConfig>,
        max_response_bytes: usize,
    ) -> Result<Self> {
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured((*tls).clone())
            .https_only(addr.scheme() == "https")
            .timeout(timeout)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .build()
            .map_err(|_| BaoError::Configuration("unable to build HTTP client"))?;
        Ok(Self {
            addr,
            http,
            tls,
            timeout,
            max_response_bytes,
        })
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
        let token = token.map(sensitive_header).transpose()?;
        let (status, body) = if status_handling.secret_body() {
            tokio::time::timeout(
                self.timeout,
                secret_http::request(
                    &method,
                    &url,
                    token.as_ref(),
                    body.as_deref(),
                    &self.tls,
                    self.max_response_bytes,
                    None,
                ),
            )
            .await
            .map_err(|_| BaoError::Timeout)??
        } else {
            self.request_buffered(method, url, token, body).await?
        };
        // OpenBao includes per-item results in partially failed batch responses.
        if status.is_success()
            || (status_handling.is_batch()
                && status == StatusCode::BAD_REQUEST
                && has_batch_results(&body))
        {
            Ok(body)
        } else {
            Err(Rejection::from_response(status, &body, status_handling))
        }
    }

    async fn request_buffered(
        &self,
        method: Method,
        url: Url,
        token: Option<HeaderValue>,
        body: Option<Bytes>,
    ) -> Result<(StatusCode, Zeroizing<Vec<u8>>)> {
        let mut request = self.http.request(method, url);
        if let Some(token) = token {
            request = request.header(TOKEN_HEADER, token);
        }
        if let Some(body) = body {
            request = request.header(CONTENT_TYPE, "application/json").body(body);
        }

        let mut response = request.send().await.map_err(transport_error)?;
        let status = response.status();
        let content_length = match response.headers().get(CONTENT_LENGTH) {
            Some(value) => Some(
                value
                    .to_str()
                    .ok()
                    .and_then(|text| text.parse().ok())
                    .ok_or(BaoError::Decode)?,
            ),
            None => response.content_length(),
        };
        let mut buffer = ResponseBuffer::new(content_length, self.max_response_bytes)?;
        while let Some(chunk) = response.chunk().await.map_err(transport_error)? {
            buffer.append(&chunk)?;
        }
        Ok((status, buffer.bytes))
    }
}

fn validate_https(addr: &Url) -> Result<()> {
    if addr.scheme() != "https"
        || !addr.has_host()
        || !addr.username().is_empty()
        || addr.password().is_some()
        || addr.query().is_some()
        || addr.fragment().is_some()
    {
        return Err(BaoError::Configuration("expected an HTTPS API address"));
    }
    Ok(())
}

fn sensitive_header(token: &SecretString) -> Result<HeaderValue> {
    let storage = Zeroizing::new(token.expose_secret().as_bytes().to_vec());
    let mut header =
        HeaderValue::from_maybe_shared(Bytes::from_owner(storage)).map_err(|_| BaoError::Decode)?;
    header.set_sensitive(true);
    Ok(header)
}

struct ResponseBuffer {
    bytes: Zeroizing<Vec<u8>>,
    limit: usize,
}

impl ResponseBuffer {
    fn new(content_length: Option<u64>, max_response_bytes: usize) -> Result<Self> {
        let limit = match content_length {
            Some(length) => usize::try_from(length)
                .ok()
                .filter(|&length| length <= max_response_bytes)
                .ok_or(BaoError::ResponseTooLarge)?,
            None => max_response_bytes,
        };
        let mut bytes = Zeroizing::new(Vec::new());
        bytes
            .try_reserve_exact(limit)
            .map_err(|_| BaoError::ResponseBufferAllocation)?;
        Ok(Self { bytes, limit })
    }

    fn append(&mut self, chunk: &[u8]) -> Result<()> {
        if chunk.len() > self.limit - self.bytes.len() {
            return Err(BaoError::ResponseTooLarge);
        }
        self.bytes.extend_from_slice(chunk);
        Ok(())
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

#[derive(Default)]
struct RequestBuffer(Zeroizing<Vec<u8>>);

impl io::Write for RequestBuffer {
    fn write(&mut self, chunk: &[u8]) -> io::Result<usize> {
        let needed = self
            .0
            .len()
            .checked_add(chunk.len())
            .ok_or_else(|| io::Error::other("OpenBao request is too large"))?;
        if needed > self.0.capacity() {
            let capacity = needed.max(self.0.capacity().saturating_mul(2));
            let mut replacement = Zeroizing::new(Vec::new());
            replacement
                .try_reserve_exact(capacity)
                .map_err(io::Error::other)?;
            replacement.extend_from_slice(&self.0);
            // Assigning drops and wipes the old allocation before the next write.
            self.0 = replacement;
        }
        self.0.extend_from_slice(chunk);
        Ok(chunk.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn encode(body: &impl Serialize) -> Result<Bytes> {
    let mut buffer = RequestBuffer::default();
    serde_json::to_writer(&mut buffer, body).map_err(|_| BaoError::Encode)?;
    Ok(Bytes::from_owner(buffer.0))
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

/// Socket-test helpers for disposable loopback dev servers.
#[cfg(feature = "test-support")]
pub mod test_support {
    use super::*;

    pub async fn post_secret<T: DeserializeOwned>(
        client: &BaoClient,
        path: &[&str],
        token: Option<&SecretString>,
        body: &impl Serialize,
    ) -> Result<T> {
        let transport = &client.inner.transport;
        let url = transport.url(path.iter().copied())?;
        let response = transport
            .request(
                Method::POST,
                url,
                token,
                Some(encode(body)?),
                StatusHandling::Secret,
            )
            .await
            .map_err(|error| error.error)?;
        decode(&response)
    }

    pub fn loopback_client(addr: Url, token: SecretString) -> Result<BaoClient> {
        if addr.scheme() != "http"
            || !matches!(addr.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))
            || !addr.username().is_empty()
            || addr.password().is_some()
            || addr.query().is_some()
            || addr.fragment().is_some()
        {
            return Err(BaoError::Configuration("expected a loopback test server"));
        }
        let tls = cv_tls::client_config(rustls::RootCertStore::empty(), None);
        let transport = Transport::new(
            addr,
            Duration::from_secs(5),
            tls,
            DEFAULT_MAX_RESPONSE_BYTES,
        )?;
        Ok(BaoClient {
            inner: Arc::new(Session::new(
                transport,
                AuthMethod::TestToken(token),
                "approle",
            )),
        })
    }

    /// Wait for a disposable dev server before sending fixture mutations.
    pub async fn wait_for_dev_server(client: &BaoClient) -> Result<()> {
        let transport = &client.inner.transport;
        let url = transport.url(["sys", "health"])?;
        tokio::time::timeout(transport.timeout, async {
            loop {
                // The health endpoint is public. Do not send the fixture token
                // or retry a mount creation with an unknown outcome.
                match transport
                    .request_buffered(Method::GET, url.clone(), None, None)
                    .await
                {
                    Ok((status, _)) if status.is_success() => return Ok(()),
                    Ok((status, _)) => return Err(BaoError::Http(status)),
                    Err(BaoError::Transport) => {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    Err(error) => return Err(error),
                }
            }
        })
        .await
        .map_err(|_| BaoError::Timeout)?
    }

    pub async fn enable_transit(client: &BaoClient, mount: &str) -> Result<()> {
        client
            .mount("sys/mounts")?
            .update(&[mount], &serde_json::json!({"type": "transit"}))
            .await
    }

    pub async fn enable_kv_v2(client: &BaoClient, mount: &str) -> Result<()> {
        client
            .mount("sys/mounts")?
            .update(
                &[mount],
                &serde_json::json!({"type": "kv", "options": {"version": "2"}}),
            )
            .await
    }
}
