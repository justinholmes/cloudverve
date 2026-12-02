use std::{
    collections::BTreeMap,
    future::Future,
    io,
    net::{Ipv4Addr, SocketAddrV4},
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll},
    time::Duration,
};

use async_trait::async_trait;
use axum::body::Body;
use bytes::Bytes;
use cv_iam::ResourceName;
use hyper::{
    header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, HOST, TRANSFER_ENCODING},
    http::uri::Authority,
    Method, Request, Response, StatusCode,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::watch,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    bootstrap::{render_seed, validate_snapshot, NoCloudSeed},
    kernel::NetError,
    model::{AttachmentKey, GuestSnapshot},
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LiveBinding {
    pub project: String,
    pub attachment: AttachmentKey,
    pub tap_ifindex: u32,
    pub mac: [u8; 6],
    pub ip: Ipv4Addr,
}

#[derive(Clone, Copy)]
pub enum GuestTransport {
    Metadata,
    DnsTcp,
    DnsUdp,
}

/// Trusted host dataplane lookup for an accepted TCP flow or received UDP packet.
/// Supply the attachment generation observed at ingress. The writer must fence
/// old flows and queued packets before reusing a tuple. A lookup by address alone
/// cannot provide this provenance, including inside an isolated namespace.
pub trait CheckedIngress: Send + Sync {
    fn local_tap(
        &self,
        project: &str,
        transport: GuestTransport,
        peer: SocketAddrV4,
        destination: SocketAddrV4,
    ) -> Option<LiveBinding>;
}

#[async_trait]
pub trait GuestPayloadReader: Send + Sync {
    async fn user_data(
        &self,
        binding: &LiveBinding,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, NetError>;
}

#[async_trait]
pub trait GuestIdentityClient: Send + Sync {
    async fn mint(
        &self,
        binding: &LiveBinding,
        audience: &str,
        delegation: &MintDelegation,
    ) -> Result<String, NetError>;
}

/// Provisioned by the controller with the committed VM attachment.
#[derive(Default, PartialEq, Eq)]
pub struct GuestPayload {
    pub user_data: GuestUserData,
    pub delegation: Option<Arc<MintDelegation>>,
}

#[derive(Default, PartialEq, Eq)]
pub enum GuestUserData {
    #[default]
    Absent,
    Available(Arc<Zeroizing<Vec<u8>>>),
    Unavailable,
}

impl GuestUserData {
    fn read(&self) -> Result<Option<&Zeroizing<Vec<u8>>>, NetError> {
        match self {
            Self::Absent => Ok(None),
            Self::Available(data) => Ok(Some(data)),
            Self::Unavailable => Err(NetError::Kernel("VM bootstrap payload unavailable".into())),
        }
    }
}

#[derive(PartialEq, Eq)]
pub struct MintDelegation {
    pub recipient_assignment: Uuid,
    pub token: Zeroizing<String>,
    pub expires_at_unix_s: i64,
    pub renewable: bool,
}

struct Publication {
    binding: LiveBinding,
    snapshot: Arc<GuestSnapshot>,
    payload: GuestPayload,
    live_delegation: delegation::DelegationSlot,
    renewal_flight: Arc<tokio::sync::Mutex<()>>,
    closed: watch::Sender<bool>,
}

type Publications = BTreeMap<AttachmentKey, Arc<Publication>>;

/// The host writer owns the publishing handle. Listener handles only read it.
#[derive(Default)]
pub struct GuestServices {
    publications: Arc<Mutex<Publications>>,
    retired: BTreeMap<Uuid, u64>,
    delegation_renewal: Option<delegation::DelegationRenewal>,
}

impl GuestServices {
    /// Install the compute-side renewal client when composing guest services.
    pub fn with_delegation_refresher(
        runtime: tokio::runtime::Handle,
        refresher: Arc<dyn MintDelegationRefresher>,
    ) -> Self {
        Self {
            publications: Arc::default(),
            retired: BTreeMap::new(),
            delegation_renewal: Some(delegation::DelegationRenewal { runtime, refresher }),
        }
    }

    pub fn publish(
        &mut self,
        binding: LiveBinding,
        snapshot: Arc<GuestSnapshot>,
    ) -> Result<(), NetError> {
        self.publish_snapshot(binding, snapshot, None)
    }

    /// Atomically publish the snapshot, payload and issuer delegation for a VM.
    pub fn publish_with_payload(
        &mut self,
        binding: LiveBinding,
        snapshot: Arc<GuestSnapshot>,
        payload: GuestPayload,
    ) -> Result<(), NetError> {
        self.publish_snapshot(binding, snapshot, Some(payload))
    }

    fn publish_snapshot(
        &mut self,
        binding: LiveBinding,
        snapshot: Arc<GuestSnapshot>,
        payload: Option<GuestPayload>,
    ) -> Result<(), NetError> {
        validate_snapshot(&snapshot)?;
        if !matches_snapshot(&binding, &snapshot) {
            return Err(NetError::InvalidArgument(
                "TAP binding differs from the guest snapshot".into(),
            ));
        }
        if self
            .retired
            .get(&binding.attachment.id)
            .is_some_and(|&generation| generation >= binding.attachment.generation)
        {
            return Err(NetError::InvalidArgument(
                "Guest attachment generation has been withdrawn".into(),
            ));
        }
        if self.delegation_renewal.is_none()
            && payload
                .as_ref()
                .and_then(|payload| payload.delegation.as_ref())
                .is_some_and(|proof| proof.renewable)
        {
            return Err(NetError::Kernel(
                "Workload delegation renewal unavailable".into(),
            ));
        }
        let mut publications = lock(&self.publications);
        let current = publications.get(&binding.attachment);
        let renewal_flight = current
            .map(|entry| entry.renewal_flight.clone())
            .unwrap_or_default();
        if let Some(current) = current {
            if current.binding != binding
                || current.snapshot.vm != snapshot.vm
                || current.snapshot.instance_id != snapshot.instance_id
            {
                return Err(overlapping_binding());
            }
            if current.snapshot == snapshot
                && payload
                    .as_ref()
                    .is_none_or(|payload| *payload == current.payload)
            {
                return Ok(());
            }
            current.closed.send_replace(true);
        } else if publications.values().any(|current| {
            let other = &current.binding;
            other.attachment.id == binding.attachment.id
                || other.tap_ifindex == binding.tap_ifindex
                || other.project == binding.project
                    && (other.ip == binding.ip || other.mac == binding.mac)
        }) {
            return Err(overlapping_binding());
        }
        let payload = payload.unwrap_or_default();
        let live_delegation = Arc::new(Mutex::new(payload.delegation.clone()));
        let (closed, closing) = watch::channel(false);
        if let Some(renewal) = self
            .delegation_renewal
            .as_ref()
            .filter(|_| payload.delegation.is_some())
        {
            renewal.start(
                binding.clone(),
                live_delegation.clone(),
                renewal_flight.clone(),
                closing,
            );
        }
        publications.insert(
            binding.attachment,
            Arc::new(Publication {
                binding,
                snapshot,
                payload,
                live_delegation,
                renewal_flight,
                closed,
            }),
        );
        Ok(())
    }

    pub fn withdraw(&mut self, attachment: AttachmentKey) -> Result<(), NetError> {
        let floor = self.retired.entry(attachment.id).or_default();
        *floor = (*floor).max(attachment.generation);
        let mut publications = lock(&self.publications);
        let start = AttachmentKey {
            id: attachment.id,
            generation: 0,
        };
        let retired = AttachmentKey {
            id: attachment.id,
            generation: *floor,
        };
        let active = publications
            .range(start..=retired)
            .next()
            .map(|(key, _)| *key);
        if let Some(publication) = active.and_then(|key| publications.remove(&key)) {
            publication.closed.send_replace(true);
        }
        Ok(())
    }

    pub fn reader(&self) -> GuestServiceReader {
        GuestServiceReader(self.publications.clone())
    }
}

impl Drop for GuestServices {
    fn drop(&mut self) {
        let mut publications = lock(&self.publications);
        for publication in std::mem::take(&mut *publications).into_values() {
            publication.closed.send_replace(true);
        }
    }
}

fn overlapping_binding() -> NetError {
    NetError::InvalidArgument("An overlapping guest binding is still published".into())
}

fn matches_snapshot(binding: &LiveBinding, snapshot: &GuestSnapshot) -> bool {
    ResourceName::parse(&snapshot.vm)
        .ok()
        .and_then(|vm| vm.project())
        == Some(&binding.project)
        && binding.tap_ifindex != 0
        && snapshot.nics.iter().any(|nic| {
            nic.attachment == binding.attachment && nic.mac == binding.mac && nic.ip == binding.ip
        })
}

#[derive(Clone)]
pub struct GuestServiceReader(Arc<Mutex<Publications>>);

impl GuestServiceReader {
    /// Read the same publication used by the instance and user-data endpoints.
    pub fn seed(&self, binding: &LiveBinding) -> Result<NoCloudSeed, NetError> {
        let publications = lock(&self.0);
        let publication = Self::payload_for(&publications, binding)?;
        render_seed(
            &publication.snapshot,
            publication
                .payload
                .user_data
                .read()?
                .map(|data| data.as_slice()),
        )
    }

    fn payload_for<'a>(
        publications: &'a Publications,
        binding: &LiveBinding,
    ) -> Result<&'a Publication, NetError> {
        publications
            .get(&binding.attachment)
            .filter(|entry| entry.binding == *binding)
            .map(Arc::as_ref)
            .ok_or_else(|| NetError::Kernel("VM bootstrap payload unavailable".into()))
    }

    fn authenticate(
        &self,
        project: &str,
        provenance: &LiveBinding,
        source: Ipv4Addr,
        destination: Ipv4Addr,
    ) -> Option<GuestSession> {
        let publications = lock(&self.0);
        let current = publications.get(&provenance.attachment)?;
        if current.binding != *provenance
            || current.binding.project != project
            || current.binding.ip != source
            || current.snapshot.metadata_ip != destination
        {
            return None;
        }
        Some(GuestSession {
            reader: self.clone(),
            publication: current.clone(),
        })
    }

    pub(crate) fn accept(
        &self,
        project: &str,
        ingress: &dyn CheckedIngress,
        transport: GuestTransport,
        peer: SocketAddrV4,
        destination: SocketAddrV4,
    ) -> Option<GuestSession> {
        let provenance = ingress.local_tap(project, transport, peer, destination)?;
        self.authenticate(project, &provenance, *peer.ip(), *destination.ip())
    }
}

#[async_trait]
impl GuestPayloadReader for GuestServiceReader {
    async fn user_data(
        &self,
        binding: &LiveBinding,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, NetError> {
        let publications = lock(&self.0);
        Ok(Self::payload_for(&publications, binding)?
            .payload
            .user_data
            .read()?
            .cloned())
    }
}

#[derive(Clone)]
pub(crate) struct GuestSession {
    reader: GuestServiceReader,
    publication: Arc<Publication>,
}

impl GuestSession {
    /// Keep the generation check and a nonblocking socket write under one lock.
    pub(crate) fn deliver<T>(&self, write: impl FnOnce() -> T) -> io::Result<T> {
        let publications = lock(&self.reader.0);
        if publications
            .get(&self.publication.binding.attachment)
            .is_none_or(|current| !Arc::ptr_eq(current, &self.publication))
        {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        Ok(write())
    }

    pub(crate) async fn until_closed<T>(&self, work: impl Future<Output = T>) -> Option<T> {
        let mut closed = self.publication.closed.subscribe();
        tokio::select! {
            biased;
            _ = closed.wait_for(|closed| *closed) => None,
            result = work => Some(result),
        }
    }

    pub(crate) fn stream<S>(&self, stream: S) -> GuestStream<S> {
        GuestStream {
            stream,
            session: self.clone(),
        }
    }
}

pub(crate) struct GuestStream<S> {
    stream: S,
    session: GuestSession,
}

impl<S: AsyncRead + Unpin> AsyncRead for GuestStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for GuestStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.session
            .deliver(|| Pin::new(&mut this.stream).poll_write(cx, buf))?
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

pub struct Metadata {
    authority: Authority,
    issuer: Arc<dyn GuestIdentityClient>,
}

impl Metadata {
    pub fn new(
        authority: Authority,
        issuer: Arc<dyn GuestIdentityClient>,
    ) -> Result<Self, NetError> {
        if authority.as_str().contains('@') {
            return Err(NetError::InvalidArgument(
                "Invalid metadata authority".into(),
            ));
        }
        Ok(Self { authority, issuer })
    }

    pub(crate) async fn serve(
        &self,
        session: GuestSession,
        stream: impl AsyncRead + AsyncWrite + Unpin,
    ) {
        let service = hyper::service::service_fn(|request| async {
            Ok::<_, std::convert::Infallible>(self.respond(&session, request).await)
        });
        let mut http = hyper::server::conn::http1::Builder::new();
        http.keep_alive(false)
            .timer(TokioTimer::new())
            .header_read_timeout(Duration::from_secs(5));
        let connection = http.serve_connection(TokioIo::new(session.stream(stream)), service);
        let _ = session
            .until_closed(tokio::time::timeout(Duration::from_secs(15), connection))
            .await;
    }

    async fn respond<B>(&self, session: &GuestSession, request: Request<B>) -> Response<Body> {
        let (status, kind, body) = self.response_body(session, request).await;
        let mut response = Response::new(body);
        *response.status_mut() = status;
        response
            .headers_mut()
            .insert(CACHE_CONTROL, "no-store".parse().expect("valid header"));
        response
            .headers_mut()
            .insert(CONTENT_TYPE, kind.parse().expect("valid header"));
        if status == StatusCode::METHOD_NOT_ALLOWED {
            response
                .headers_mut()
                .insert(hyper::header::ALLOW, "GET".parse().expect("valid header"));
        }
        response
    }

    async fn response_body<B>(
        &self,
        session: &GuestSession,
        request: Request<B>,
    ) -> (StatusCode, &'static str, Body) {
        const TEXT: &str = "text/plain";
        let empty = |status| (status, TEXT, Body::empty());
        let publication = &session.publication;
        let headers = request.headers();
        let exact = |name: &str, expected: &str| {
            let mut values = headers.get_all(name).iter();
            values
                .next()
                .is_some_and(|value| value.as_bytes() == expected.as_bytes())
                && values.next().is_none()
        };
        if !exact(HOST.as_str(), self.authority.as_str())
            || !exact("metadata-request", "true")
            || request.uri().scheme().is_some()
            || request.uri().authority().is_some()
            || headers.keys().any(|name| {
                let name = name.as_str().replace('_', "-");
                name.contains("forwarded")
                    || name.contains("proxy")
                    || matches!(
                        name.as_str(),
                        "via"
                            | "x-real-ip"
                            | "x-original-host"
                            | "x-original-uri"
                            | "x-original-url"
                            | "x-rewrite-url"
                    )
            })
        {
            return empty(StatusCode::FORBIDDEN);
        }
        if request.method() != Method::GET {
            return empty(StatusCode::METHOD_NOT_ALLOWED);
        }
        if headers.contains_key(TRANSFER_ENCODING)
            || headers.contains_key(CONTENT_LENGTH) && !exact(CONTENT_LENGTH.as_str(), "0")
        {
            return empty(StatusCode::BAD_REQUEST);
        }
        if request.uri().path() != "/v1/identity-token" && request.uri().query().is_some() {
            return empty(StatusCode::BAD_REQUEST);
        }
        match request.uri().path() {
            "/v1/instance" => match serde_json::to_vec(&publication.snapshot.instance_metadata()) {
                Ok(body) => (StatusCode::OK, "application/json", Body::from(body)),
                Err(_) => empty(StatusCode::SERVICE_UNAVAILABLE),
            },
            "/v1/user-data" => match publication.payload.user_data.read() {
                Ok(Some(data)) => (
                    StatusCode::OK,
                    "application/octet-stream",
                    Body::from(Bytes::from_owner(Payload(data.clone()))),
                ),
                Ok(None) => empty(StatusCode::NOT_FOUND),
                Err(_) => empty(StatusCode::SERVICE_UNAVAILABLE),
            },
            "/v1/identity-token" => {
                let Some(query) = request.uri().query() else {
                    return empty(StatusCode::BAD_REQUEST);
                };
                let mut parts = url::form_urlencoded::parse(query.as_bytes());
                let Some((key, audience)) = parts.next() else {
                    return empty(StatusCode::BAD_REQUEST);
                };
                if key != "audience" || audience.is_empty() || parts.next().is_some() {
                    return empty(StatusCode::BAD_REQUEST);
                }
                let delegation = lock(&publication.live_delegation).clone();
                let Some(delegation) = delegation
                    .filter(|proof| !proof.remaining(std::time::SystemTime::now()).is_zero())
                else {
                    return empty(StatusCode::SERVICE_UNAVAILABLE);
                };
                match self
                    .issuer
                    .mint(&publication.binding, &audience, &delegation)
                    .await
                {
                    Ok(token) => (
                        StatusCode::OK,
                        "application/jwt",
                        Body::from(Bytes::from_owner(Payload(Zeroizing::new(
                            token.into_bytes(),
                        )))),
                    ),
                    Err(_) => empty(StatusCode::SERVICE_UNAVAILABLE),
                }
            }
            _ => empty(StatusCode::NOT_FOUND),
        }
    }
}

struct Payload(Zeroizing<Vec<u8>>);

impl AsRef<[u8]> for Payload {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().expect("guest services lock poisoned")
}

#[cfg(target_os = "linux")]
mod listeners;
#[cfg(target_os = "linux")]
pub use listeners::ProjectGuestListeners;

mod delegation;
pub use delegation::{DelegationRefreshError, MintDelegationRefresher};
mod identity;
pub use identity::{FabricGuestIdentity, MintEndpoint, PinnedMintCredentials};

#[cfg(test)]
mod tests;
