use std::{
    collections::HashMap,
    error::Error,
    future::Future,
    io,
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
use rustls::{pki_types::ServerName, ClientConfig};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncSeekExt},
    net::TcpStream,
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
        ReadIndexRequest, SnapshotChunk, SnapshotFrame, SnapshotHeader,
    },
    Command, CommandResult, SnapshotData, TypeConfig,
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
pub(crate) type WriteAttempt = Result<CommandResult, WriteFailure>;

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
}

pub(super) type ReadIndexResult = Result<LogIdOf<TypeConfig>, MetaError>;

#[derive(Clone)]
pub(crate) struct Network {
    tls: Arc<ClientConfig>,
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
            timeout,
            connect_timeout,
            max_message_bytes,
            channels: Arc::default(),
        }
    }

    pub(crate) fn validate_address(address: &str) -> Result<(), MetaError> {
        peer_uri(address).map(|_| ())
    }

    fn client(&self, address: &str) -> Result<Client, MetaError> {
        let mut channels = self.channels.lock().expect("peer channel cache poisoned");
        if let Some(channel) = channels.get(address) {
            return Ok(rpc_client(channel.clone(), self.max_message_bytes));
        }

        let uri = peer_uri(address)?;
        let origin = format!("https://{address}")
            .parse::<Uri>()
            .map_err(invalid_address)?;
        let channel = Endpoint::from(uri)
            // The custom connector performs TLS. The origin still advertises HTTPS on the wire.
            .origin(origin)
            .timeout(self.timeout)
            .connect_with_connector_lazy(Connector {
                tls: TlsConnector::from(Arc::clone(&self.tls)),
                timeout: self.connect_timeout,
            });
        channels.insert(address.to_owned(), channel.clone());
        Ok(rpc_client(channel, self.max_message_bytes))
    }

    pub(crate) async fn forward(
        &self,
        address: &str,
        command: &Command,
        until: Instant,
    ) -> WriteAttempt {
        let mut client = self
            .client(address)
            .map_err(|error| WriteFailure::NotSent(error.to_string()))?;
        let payload = encode(command).map_err(|error| WriteFailure::NotSent(error.to_string()))?;
        let budget = until.saturating_duration_since(Instant::now());
        if budget.is_zero() {
            return Err(WriteFailure::NotSent(
                "forward deadline elapsed before dispatch".into(),
            ));
        }
        let response = timeout_at(until, client.forward(deadline(payload, budget)))
            .await
            .map_err(WriteFailure::unknown)?
            .map_err(forward_transport_error)?;
        decode(&response.into_inner().data).map_err(WriteFailure::unknown)?
    }

    pub(crate) async fn read_index(&self, address: &str, budget: Duration) -> ReadIndexResult {
        let mut client = self.client(address)?;
        let request = deadline(ReadIndexRequest {}, budget);
        let response = client.read_index(request).await.map_err(unavailable)?;
        decode(&response.into_inner().data).map_err(unavailable)?
    }
}

fn forward_transport_error(status: Status) -> WriteFailure {
    // Tonic preserves ConnectError in the local error chain. Only that marker
    // proves the call failed before it could send a request on the connection.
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

fn peer_uri(address: &str) -> Result<Uri, MetaError> {
    let authority = address
        .parse::<tonic::codegen::http::uri::Authority>()
        .map_err(invalid_address)?;
    if authority.port_u16().is_none()
        || ServerName::try_from(authority.host().trim_matches(['[', ']'])).is_err()
    {
        return Err(invalid_address(address));
    }

    Uri::builder()
        .scheme("http")
        .authority(authority)
        .path_and_query("/")
        .build()
        .map_err(invalid_address)
}

fn invalid_address(err: impl std::fmt::Display) -> MetaError {
    MetaError::InvalidArgument(format!("invalid Raft peer address: {err}"))
}

#[derive(Clone)]
struct Connector {
    tls: TlsConnector,
    timeout: Duration,
}

impl Service<Uri> for Connector {
    type Response = TokioIo<TlsStream<TcpStream>>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let tls = self.tls.clone();
        let budget = self.timeout;
        Box::pin(async move {
            timeout(budget, async move {
                let host = uri
                    .host()
                    .expect("validated peer host")
                    .trim_matches(['[', ']']);
                let port = uri.port_u16().expect("validated peer port");
                let server_name =
                    ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
                let socket = TcpStream::connect((host, port)).await?;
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

    async fn new_client(&mut self, _: u64, node: &BasicNode) -> Peer {
        Peer {
            client: self.client(&node.addr),
            timeout: self.timeout,
            max_message_bytes: self.max_message_bytes,
        }
    }
}

pub(crate) struct Peer {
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
        tokio::select! {
            biased;
            closed = cancel => Err(closed.into()),
            result = timeout(budget, send_snapshot(self.client()?, vote, snapshot, budget)) => {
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
        .install_snapshot(deadline(frames, budget))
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

pub(super) fn deadline<T>(message: T, budget: Duration) -> Request<T> {
    let mut request = Request::new(message);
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
