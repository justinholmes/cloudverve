use std::{
    collections::HashMap,
    error::Error,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use futures::{stream, StreamExt};
use hyper_util::rt::TokioIo;
use openraft::{
    errors::{ForwardToLeader, RPCError, ReplicationClosed, StreamingError, Unreachable},
    network::{RPCOption, RaftNetworkFactory, RaftNetworkV2},
    raft::{AppendEntriesRequest, AppendResult, SnapshotResponse, VoteRequest, VoteResponse},
    type_config::alias::{LogIdOf, SnapshotOf, VoteOf},
    BasicNode,
};
use prost::Message;
use rustls::{
    pki_types::{DnsName, ServerName},
    ClientConfig,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncSeekExt},
    net::TcpStream,
    runtime::Handle,
    sync::oneshot,
    time::{timeout, timeout_at, Instant},
};
use tokio_rustls::{client::TlsStream, TlsConnector};
use tonic::{
    codegen::Service,
    transport::{Channel, Endpoint, Uri},
    ConnectError, Request, Status,
};

use crate::MetaError;

use super::{
    decode,
    rpc::{
        meta_rpc_client::MetaRpcClient, snapshot_frame::Frame, snapshot_reply::Reply, Payload,
        ProbeRequest, ReadIndexRequest, SnapshotChunk, SnapshotFrame, SnapshotHeader,
    },
    Command, CommandResponse, SnapshotData, TypeConfig,
};

pub(super) const SNAPSHOT_CHUNK_BYTES: usize =
    crate::apply::MAX_VALUE_BYTES + crate::apply::MAX_KEY_BYTES + 128;
// Allow for the log id, entry variant, request header, and protobuf envelope.
pub(super) const APPEND_OVERHEAD: usize = 256;

pub(crate) fn check_command_size(command: &Command, limit: usize) -> Result<(), MetaError> {
    let size = postcard::experimental::serialized_size(command).map_err(unavailable)?;
    if size > limit {
        return Err(MetaError::TooLarge);
    }
    Ok(())
}

type Client = MetaRpcClient<Channel>;
pub(crate) type WriteAttempt<T = CommandResponse> = Result<Result<T, MetaError>, WriteFailure>;

#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum WriteFailure {
    Rejected(ForwardToLeader<TypeConfig>),
    NotSent(String),
    Unknown(String),
}

impl WriteFailure {
    pub(super) fn unknown(error: impl std::fmt::Display) -> Self {
        Self::Unknown(error.to_string())
    }

    pub(crate) fn into_meta_error(self) -> MetaError {
        match self {
            Self::Rejected(forward) => MetaError::NotLeader {
                leader: forward
                    .leader_node
                    .and_then(|node| public_address(&node.addr)),
            },
            Self::NotSent(error) | Self::Unknown(error) => unavailable(error),
        }
    }
}

pub(super) type ReadIndexResult = Result<LogIdOf<TypeConfig>, MetaError>;

#[derive(Clone)]
pub(crate) struct Network {
    tls: Arc<ClientConfig>,
    runtime: Handle,
    channels: Arc<Mutex<HashMap<String, Channel>>>,
    timeout: Duration,
    connect_timeout: Duration,
    max_message_bytes: usize,
}

impl Network {
    pub(super) fn new(
        tls: Arc<ClientConfig>,
        timeout: Duration,
        connect_timeout: Duration,
        max_message_bytes: usize,
    ) -> Self {
        Self {
            tls,
            runtime: Handle::current(),
            timeout,
            connect_timeout,
            max_message_bytes,
            channels: Arc::default(),
        }
    }

    fn client(&self, address: &str) -> Result<Client, MetaError> {
        let address = PeerAddress::from_persisted(address).ok_or_else(invalid_address)?;
        let mut channels = self.channels.lock().expect("peer channel cache poisoned");
        if let Some(channel) = channels.get(address.authority) {
            return Ok(rpc_client(channel.clone(), self.max_message_bytes));
        }
        let channel = self.dial(&address)?;
        channels.insert(address.authority.to_owned(), channel.clone());
        Ok(rpc_client(channel, self.max_message_bytes))
    }

    fn dial(&self, address: &PeerAddress<'_>) -> Result<Channel, MetaError> {
        let uri = format!("http://{}", address.authority)
            .parse::<Uri>()
            .map_err(|_| invalid_address())?;
        let origin = format!("https://{}", address.authority)
            .parse::<Uri>()
            .map_err(|_| invalid_address())?;
        // Tonic spawns its channel worker on the current runtime even for a lazy connection.
        let _runtime = self.runtime.enter();
        Ok(Endpoint::from(uri)
            // The custom connector performs TLS. The origin still advertises HTTPS on the wire.
            .origin(origin)
            .timeout(self.timeout)
            .connect_with_connector_lazy(Connector {
                tls: TlsConnector::from(Arc::clone(&self.tls)),
                timeout: self.connect_timeout,
                host: address.host.to_owned(),
                port: address.port,
                server_name: address.tls_server_name()?,
            }))
    }

    pub(super) async fn probe(
        &self,
        id: u64,
        address: &str,
        until: Instant,
    ) -> Result<(), MetaError> {
        // Verify a fresh connection before publishing it under the new address.
        let address = PeerAddress::parse(address)?;
        let channel = self.dial(&address)?;
        let mut client = rpc_client(channel.clone(), self.max_message_bytes);
        let budget = until.saturating_duration_since(Instant::now());
        match timeout_at(until, client.probe(deadline(ProbeRequest {}, id, budget)))
            .await
            .map_err(unavailable)?
        {
            Ok(reply) if reply.get_ref().node_id == id => (),
            Err(error) if error.code() != tonic::Code::FailedPrecondition => {
                return Err(unavailable(error));
            }
            _ => {
                return Err(MetaError::InvalidArgument(format!(
                    "new address does not identify Raft node {id}"
                )));
            }
        }
        self.channels
            .lock()
            .expect("peer channel cache poisoned")
            .insert(address.authority.to_owned(), channel);
        Ok(())
    }

    pub(crate) async fn forward(
        &self,
        id: u64,
        address: &str,
        command: &Command,
        until: Instant,
    ) -> WriteAttempt {
        self.forward_request(id, address, command, until, async |client, request| {
            client.forward(request).await
        })
        .await
    }

    pub(super) async fn forward_request<T: DeserializeOwned>(
        &self,
        id: u64,
        address: &str,
        request: &impl Serialize,
        until: Instant,
        send: impl AsyncFnOnce(
            &mut Client,
            Request<Payload>,
        ) -> Result<tonic::Response<Payload>, Status>,
    ) -> WriteAttempt<T> {
        let mut client = self
            .client(address)
            .map_err(|error| WriteFailure::NotSent(error.to_string()))?;
        let payload = encode(request).map_err(|error| WriteFailure::NotSent(error.to_string()))?;
        let budget = until.saturating_duration_since(Instant::now());
        if budget.is_zero() {
            return Err(WriteFailure::NotSent(
                "forward deadline elapsed before dispatch".into(),
            ));
        }
        let response = timeout_at(until, send(&mut client, deadline(payload, id, budget)))
            .await
            .map_err(WriteFailure::unknown)?
            .map_err(forward_transport_error)?;
        decode(&response.into_inner().data).map_err(WriteFailure::unknown)?
    }

    pub(crate) async fn read_index(
        &self,
        id: u64,
        address: &str,
        budget: Duration,
    ) -> ReadIndexResult {
        let mut client = self.client(address)?;
        let request = deadline(ReadIndexRequest {}, id, budget);
        let response = client.read_index(request).await.map_err(unavailable)?;
        decode(&response.into_inner().data).map_err(unavailable)?
    }
}

fn forward_transport_error(status: Status) -> WriteFailure {
    // The recipient check runs before dispatch. ConnectError also proves the
    // call could not submit an operation.
    if status.code() == tonic::Code::FailedPrecondition {
        return WriteFailure::NotSent(status.to_string());
    }
    let mut source = status.source();
    while let Some(error) = source {
        if let Some(connect) = error.downcast_ref::<ConnectError>() {
            return WriteFailure::NotSent(connect.to_string());
        }
        source = error.source();
    }
    WriteFailure::unknown(status)
}

pub(super) fn rpc_client(channel: Channel, max_message_bytes: usize) -> Client {
    MetaRpcClient::new(channel)
        .max_decoding_message_size(max_message_bytes)
        .max_encoding_message_size(max_message_bytes)
}

pub(crate) struct PeerAddress<'a> {
    authority: &'a str,
    host: &'a str,
    port: u16,
    ip: Option<IpAddr>,
}

impl<'a> PeerAddress<'a> {
    pub(crate) fn parse(address: &'a str) -> Result<Self, MetaError> {
        let authority = if let Some((scheme, authority)) = address.split_once("://") {
            if !scheme.eq_ignore_ascii_case("https") {
                return Err(invalid_address());
            }
            authority
        } else {
            address
        };
        let (host, port) = authority.rsplit_once(':').ok_or_else(invalid_address)?;
        if !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid_address());
        }
        let port = port
            .parse::<u16>()
            .ok()
            .filter(|&port| port != 0)
            .ok_or_else(invalid_address)?;
        let (host, ip) = if let Some(host) = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
        {
            let ip = host.parse::<Ipv6Addr>().map_err(|_| invalid_address())?;
            (host, Some(IpAddr::V6(ip)))
        } else if let Ok(ip) = host.parse::<Ipv4Addr>() {
            (host, Some(IpAddr::V4(ip)))
        } else {
            let name = host.strip_suffix('.').unwrap_or(host);
            if name.len() > 253 || !name.split('.').all(valid_dns_label) {
                return Err(invalid_address());
            }
            // TLS must be able to authenticate the name. In particular, ambiguous
            // numeric address spellings must use the literal parser above.
            DnsName::try_from(name).map_err(|_| invalid_address())?;
            (host, None)
        };
        Ok(Self {
            authority,
            host,
            port,
            ip,
        })
    }

    pub(crate) fn from_persisted(address: &'a str) -> Option<Self> {
        Self::parse(address).ok().or_else(|| {
            // Older versions accepted userinfo. Keep only the valid endpoint suffix.
            let (userinfo, endpoint) = address.rsplit_once('@')?;
            let userinfo = userinfo.strip_prefix("https://").unwrap_or(userinfo);
            if userinfo.contains(['/', '?', '#']) {
                return None;
            }
            Self::parse(endpoint).ok()
        })
    }

    pub(crate) fn duplicate_key(&self) -> String {
        let host = self.host.strip_suffix('.').unwrap_or(self.host);
        self.format_endpoint(host)
    }

    fn tls_server_name(&self) -> Result<ServerName<'static>, MetaError> {
        if let Some(ip) = self.ip {
            return Ok(ServerName::IpAddress(ip.into()));
        }
        // DNS resolution uses `host` as admitted. SNI takes the DNS name without
        // its trailing root dot, including at the 253-character length limit.
        let name = self.host.strip_suffix('.').unwrap_or(self.host);
        DnsName::try_from(name.to_owned())
            .map(ServerName::DnsName)
            .map_err(|_| invalid_address())
    }

    fn format_endpoint(&self, dns_host: &str) -> String {
        let host = match self.ip {
            Some(IpAddr::V6(ip)) => format!("[{ip}]"),
            Some(IpAddr::V4(ip)) => ip.to_string(),
            None => dns_host.to_ascii_lowercase(),
        };
        format!("{host}:{}", self.port)
    }
}

fn valid_dns_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

pub(crate) fn public_address(address: &str) -> Option<String> {
    let address = PeerAddress::from_persisted(address)?;
    Some(address.format_endpoint(address.host))
}

fn invalid_address() -> MetaError {
    MetaError::InvalidArgument(
        "invalid Raft peer address (expected host:port or https://host:port)".into(),
    )
}

#[derive(Clone)]
struct Connector {
    tls: TlsConnector,
    timeout: Duration,
    host: String,
    port: u16,
    server_name: ServerName<'static>,
}

impl Service<Uri> for Connector {
    type Response = TokioIo<TlsStream<TcpStream>>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: Uri) -> Self::Future {
        let tls = self.tls.clone();
        let budget = self.timeout;
        let host = self.host.clone();
        let port = self.port;
        let server_name = self.server_name.clone();
        Box::pin(async move {
            timeout(budget, async move {
                let socket = TcpStream::connect((host.as_str(), port)).await?;
                socket.set_nodelay(true)?;
                let stream = tls.connect(server_name, socket).await?;
                if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
                    return Err(io::Error::other("peer did not negotiate HTTP/2"));
                }
                Ok(TokioIo::new(stream))
            })
            .await?
        })
    }
}

impl RaftNetworkFactory<TypeConfig> for Network {
    type Network = Peer;

    async fn new_client(&mut self, id: u64, node: &BasicNode) -> Peer {
        Peer {
            id,
            client: self.client(&node.addr),
            timeout: self.timeout,
            max_message_bytes: self.max_message_bytes,
        }
    }
}

pub(crate) struct Peer {
    id: u64,
    client: Result<Client, MetaError>,
    timeout: Duration,
    max_message_bytes: usize,
}

impl Peer {
    fn client(&mut self) -> Result<&mut Client, RPCError<TypeConfig>> {
        self.client.as_mut().map_err(rpc_error)
    }
}

impl RaftNetworkV2<TypeConfig> for Peer {
    type SnapshotData = SnapshotData;

    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<AppendResult<TypeConfig>, RPCError<TypeConfig>> {
        let request = deadline(
            append_payload(rpc, self.max_message_bytes)?,
            self.id,
            self.timeout.min(option.soft_ttl()),
        );
        let response = self
            .client()?
            .append_entries(request)
            .await
            .map_err(rpc_error)?;
        let result: openraft::raft::StreamAppendResult<TypeConfig> =
            decode_rpc(response.into_inner())?;
        Ok(result.map_err(Into::into))
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
        let request = deadline(
            encode(&rpc).map_err(rpc_error)?,
            self.id,
            self.timeout.min(option.soft_ttl()),
        );
        let response = self.client()?.vote(request).await.map_err(rpc_error)?;
        decode_rpc(response.into_inner())
    }

    async fn pre_vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
        let request = deadline(
            encode(&rpc).map_err(rpc_error)?,
            self.id,
            self.timeout.min(option.soft_ttl()),
        );
        let response = self.client()?.pre_vote(request).await.map_err(rpc_error)?;
        decode_rpc(response.into_inner())
    }

    async fn full_snapshot(
        &mut self,
        vote: VoteOf<TypeConfig>,
        snapshot: SnapshotOf<TypeConfig, SnapshotData>,
        cancel: impl Future<Output = ReplicationClosed> + Send + 'static,
        option: RPCOption,
    ) -> Result<SnapshotResponse<TypeConfig>, StreamingError<TypeConfig>> {
        let budget = option.soft_ttl();
        let id = self.id;
        tokio::select! {
            biased;
            closed = cancel => Err(closed.into()),
            result = timeout(budget, send_snapshot(self.client()?, id, vote, snapshot, budget)) => {
                result.map_err(rpc_error)?.map_err(Into::into)
            }
        }
    }
}

fn append_payload(
    mut rpc: AppendEntriesRequest<TypeConfig>,
    cap: usize,
) -> Result<Payload, RPCError<TypeConfig>> {
    let size = postcard::experimental::serialized_size(&rpc).map_err(rpc_error)?;
    if size.saturating_add(6) > cap && !rpc.entries.is_empty() {
        let entries = std::mem::take(&mut rpc.entries);
        // The empty request already accounts for the vector tag. Allow space for
        // its length to grow and for the protobuf bytes field around the request.
        let mut size = postcard::experimental::serialized_size(&rpc).map_err(rpc_error)? + 16;
        for entry in entries {
            size = size.saturating_add(
                postcard::experimental::serialized_size(&entry).map_err(rpc_error)?,
            );
            if size > cap {
                break;
            }
            rpc.entries.push(entry);
        }
        if rpc.entries.is_empty() {
            return Err(rpc_error("one Raft entry exceeds the RPC message limit"));
        }
    }
    let payload = encode(&rpc).map_err(rpc_error)?;
    if payload.encoded_len() > cap {
        return Err(rpc_error("AppendEntries exceeds the RPC message limit"));
    }
    Ok(payload)
}

pub(super) fn snapshot_id(metadata: &[u8]) -> [u8; 32] {
    Sha256::digest(metadata).into()
}

pub(super) fn snapshot_header(
    vote: &VoteOf<TypeConfig>,
    snapshot: &SnapshotOf<TypeConfig, SnapshotData>,
) -> Result<SnapshotHeader, RPCError<TypeConfig>> {
    let metadata = encode(&snapshot.meta).map_err(rpc_error)?.data;
    Ok(SnapshotHeader {
        vote: encode(vote).map_err(rpc_error)?.data,
        snapshot_id: snapshot_id(&metadata).to_vec(),
        metadata,
        size: snapshot.snapshot.len(),
        sha256: snapshot.snapshot.digest().to_vec(),
    })
}

pub(super) async fn send_snapshot(
    client: &mut Client,
    id: u64,
    vote: VoteOf<TypeConfig>,
    snapshot: SnapshotOf<TypeConfig, SnapshotData>,
    budget: Duration,
) -> Result<SnapshotResponse<TypeConfig>, RPCError<TypeConfig>> {
    let header = snapshot_header(&vote, &snapshot)?;
    let bytes = snapshot.snapshot;
    let size = bytes.len();
    let mut file = tokio::fs::File::open(bytes.path())
        .await
        .map_err(rpc_error)?;
    let (resume, offset) = oneshot::channel();
    let chunks = stream::once(async move {
        let offset = offset.await.ok()?;
        file.seek(io::SeekFrom::Start(offset)).await.ok()?;
        Some((file, bytes, offset))
    })
    .flat_map(|start| {
        stream::unfold(start, |start| async move {
            let (mut file, bytes, offset) = start?;
            let count = (bytes.len() - offset).min(SNAPSHOT_CHUNK_BYTES as u64) as usize;
            if count == 0 {
                return None;
            }
            let mut data = vec![0; count];
            // Ending the stream early makes the receiver reject an incomplete transfer.
            file.read_exact(&mut data).await.ok()?;
            let frame = SnapshotFrame {
                frame: Some(Frame::Chunk(SnapshotChunk { offset, data })),
            };
            Some((frame, Some((file, bytes, offset + count as u64))))
        })
    });
    let frames = stream::iter([SnapshotFrame {
        frame: Some(Frame::Header(header)),
    }])
    .chain(chunks);
    let mut replies = client
        .install_snapshot(deadline(frames, id, budget))
        .await
        .map_err(rpc_error)?
        .into_inner();
    match replies
        .message()
        .await
        .map_err(rpc_error)?
        .and_then(|reply| reply.reply)
    {
        Some(Reply::Offset(offset)) if offset <= size => {
            resume
                .send(offset)
                .map_err(|_| rpc_error("snapshot request closed"))?;
        }
        _ => return Err(rpc_error("invalid snapshot resume offset")),
    }

    match replies
        .message()
        .await
        .map_err(rpc_error)?
        .and_then(|reply| reply.reply)
    {
        Some(Reply::Installed(data)) => decode_rpc(Payload { data }),
        _ => Err(rpc_error("missing snapshot installation response")),
    }
}

const TARGET_NODE_ID: &str = "target-node-id";

pub(super) fn targeted<T>(message: T, id: u64) -> Request<T> {
    let mut request = Request::new(message);
    request.metadata_mut().insert(TARGET_NODE_ID, id.into());
    request
}

pub(super) fn verify_target<T>(request: &Request<T>, id: u64) -> Result<(), Status> {
    let mut targets = request.metadata().get_all(TARGET_NODE_ID).iter();
    let target = targets
        .next()
        .and_then(|value| value.to_str().ok()?.parse::<u64>().ok());
    if target != Some(id) || targets.next().is_some() {
        return Err(Status::failed_precondition(format!(
            "RPC recipient does not match Raft node {id}"
        )));
    }
    Ok(())
}

fn deadline<T>(message: T, id: u64, budget: Duration) -> Request<T> {
    let mut request = targeted(message, id);
    request.set_timeout(budget);
    request
}

pub(super) fn encode(value: &impl Serialize) -> Result<Payload, Status> {
    postcard::to_stdvec(value)
        .map(|data| Payload { data })
        .map_err(|error| Status::internal(error.to_string()))
}

pub(super) fn decode_request<T: DeserializeOwned>(data: &[u8]) -> Result<T, Status> {
    decode(data).map_err(|error| Status::invalid_argument(error.to_string()))
}

fn decode_rpc<T: DeserializeOwned>(payload: Payload) -> Result<T, RPCError<TypeConfig>> {
    decode(&payload.data).map_err(rpc_error)
}

fn rpc_error(error: impl std::fmt::Display) -> RPCError<TypeConfig> {
    Unreachable::from_string(error).into()
}

pub(crate) fn unavailable(error: impl std::fmt::Display) -> MetaError {
    MetaError::Unavailable(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_peer_endpoint_formats() {
        assert_eq!(
            PeerAddress::parse("HTTPS://Node.Example.:00443")
                .unwrap()
                .duplicate_key(),
            "node.example:443"
        );
        assert_eq!(
            PeerAddress::parse("https://[2001:0DB8:0000::1]:443")
                .unwrap()
                .duplicate_key(),
            "[2001:db8::1]:443"
        );
        for invalid in [
            "http://node.example:443",
            "node.example:443/",
            "https://node.example:443/path",
            "node.example:443?query",
            "https://node.example:443#fragment",
            "node.example",
            "node.example:0",
            "node.example:65536",
            "host:123:443",
            "node..example:443",
            "-node.example:443",
            "node-.example:443",
            "bad_label.example:443",
            "nodé.example:443",
            "127.0.0.256:443",
            "127.1:443",
            "0x7f000001:443",
            "[127.0.0.1]:443",
            "::1:443",
        ] {
            assert!(PeerAddress::parse(invalid).is_err(), "accepted {invalid}");
        }
        assert!(PeerAddress::parse(&format!("{}.example:443", "a".repeat(64))).is_err());
        let limit = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        let absolute = format!("{limit}.:443");
        let parsed = PeerAddress::parse(&absolute).unwrap();
        assert_eq!(parsed.host.len(), 254);
        assert!(parsed.tls_server_name().is_ok());
        assert!(PeerAddress::parse(&format!("{limit}a:443")).is_err());
    }

    #[test]
    fn double_trailing_dot_rejected() {
        for address in ["node.example..:443", "https://Node.Example..:443"] {
            assert!(PeerAddress::parse(address).is_err());
            assert!(PeerAddress::from_persisted(address).is_none());
        }
    }

    #[test]
    fn root_dot_preserved_for_dial() {
        let address = "https://Node.Example.:00443";
        let parsed = PeerAddress::from_persisted(address).unwrap();
        assert_eq!(parsed.authority, "Node.Example.:00443");
        assert_eq!((parsed.host, parsed.port), ("Node.Example.", 443));
        assert_eq!(parsed.tls_server_name().unwrap().to_str(), "Node.Example");
        assert_eq!(
            public_address(address).as_deref(),
            Some("node.example.:443")
        );
    }

    struct FailedConnector;

    impl Service<Uri> for FailedConnector {
        type Response = TokioIo<tokio::io::DuplexStream>;
        type Error = io::Error;
        type Future = std::future::Ready<io::Result<Self::Response>>;

        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, _: Uri) -> Self::Future {
            std::future::ready(Err(io::ErrorKind::ConnectionRefused.into()))
        }
    }

    #[tokio::test]
    async fn tonic_preserves_local_connection_failure_before_forward() {
        let channel = Endpoint::from_static("http://peer.invalid")
            .connect_with_connector_lazy(FailedConnector);
        let error = rpc_client(channel, crate::raft_store::default_max_rpc_message_bytes())
            .forward(Payload::default())
            .await
            .unwrap_err();
        assert!(matches!(
            forward_transport_error(error),
            WriteFailure::NotSent(_)
        ));
    }

    #[test]
    fn append_payload_sends_the_prefix_that_fits() {
        use openraft::{
            entry::RaftEntry,
            type_config::alias::{CommittedLeaderIdOf, EntryOf},
            vote::RaftLeaderId,
        };

        let leader = CommittedLeaderIdOf::<TypeConfig>::new(1, 1);
        let append = AppendEntriesRequest {
            vote: VoteOf::<TypeConfig>::new_committed(1, 1),
            prev_log_id: None,
            entries: (1..=3)
                .map(|index| {
                    EntryOf::<TypeConfig>::new_normal(
                        LogIdOf::<TypeConfig>::new(leader, index),
                        Command::Put {
                            key: vec![index as u8],
                            value: vec![7; 1024 * 1024],
                            lease: None,
                        },
                    )
                })
                .collect(),
            leader_commit: None,
        };
        let limit = 2_500_000;
        let payload = append_payload(append, limit).unwrap();
        assert!(payload.encoded_len() <= limit);
        let rpc: AppendEntriesRequest<TypeConfig> = decode(&payload.data).unwrap();
        assert_eq!(rpc.entries.len(), 2);
        assert_eq!(rpc.last_log_id().unwrap().index, 2);
    }

    #[test]
    fn only_connection_failure_proves_forward_was_not_sent() {
        let error = ConnectError(Box::new(io::Error::from(io::ErrorKind::ConnectionRefused)));
        assert!(matches!(
            forward_transport_error(Status::from_error(Box::new(error))),
            WriteFailure::NotSent(_)
        ));
        for status in [
            Status::unavailable("server or connection disappeared"),
            Status::deadline_exceeded("request timed out"),
        ] {
            assert!(matches!(
                forward_transport_error(status),
                WriteFailure::Unknown(_)
            ));
        }
    }
}
