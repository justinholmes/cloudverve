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
use rustls::{pki_types::ServerName, ClientConfig};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use tokio::{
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

pub(super) const SNAPSHOT_CHUNK_BYTES: usize = 256 * 1024;
// Transactions may contain many values, and Raft can replicate multiple transactions in one RPC.
pub(super) const MAX_MESSAGE_BYTES: usize = u32::MAX as usize;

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
}

impl Network {
    pub(super) fn new(
        tls: Arc<ClientConfig>,
        timeout: Duration,
        connect_timeout: Duration,
    ) -> Self {
        Self {
            tls,
            timeout,
            connect_timeout,
            channels: Arc::default(),
        }
    }

    pub(crate) fn validate_address(address: &str) -> Result<(), MetaError> {
        peer_uri(address).map(|_| ())
    }

    fn client(&self, address: &str) -> Result<Client, MetaError> {
        let mut channels = self.channels.lock().expect("peer channel cache poisoned");
        if let Some(channel) = channels.get(address) {
            return Ok(rpc_client(channel.clone()));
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
        Ok(rpc_client(channel))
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

fn rpc_client(channel: Channel) -> Client {
    MetaRpcClient::new(channel)
        .max_decoding_message_size(MAX_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_MESSAGE_BYTES)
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
        }
    }
}

pub(crate) struct Peer {
    client: Result<Client, MetaError>,
    timeout: Duration,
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
            encode(&rpc).map_err(rpc_error)?,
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
        let budget = self.timeout.min(option.soft_ttl());
        tokio::select! {
            biased;
            closed = cancel => Err(closed.into()),
            result = timeout(budget, send_snapshot(self.client()?, vote, snapshot, budget)) => {
                result.map_err(rpc_error)?.map_err(Into::into)
            }
        }
    }
}

pub(super) async fn send_snapshot(
    client: &mut Client,
    vote: VoteOf<TypeConfig>,
    snapshot: SnapshotOf<TypeConfig, SnapshotData>,
    budget: Duration,
) -> Result<SnapshotResponse<TypeConfig>, RPCError<TypeConfig>> {
    let bytes = snapshot.snapshot;
    let size = bytes.len() as u64;
    let header = SnapshotHeader {
        vote: encode(&vote).map_err(rpc_error)?.data,
        metadata: encode(&snapshot.meta).map_err(rpc_error)?.data,
        size,
    };
    let (resume, offset) = oneshot::channel();
    let chunks =
        stream::once(async move { offset.await.ok() }).flat_map(move |offset: Option<usize>| {
            let start = offset.unwrap_or(bytes.len());
            let bytes = Arc::clone(&bytes);
            stream::iter(
                (start..bytes.len())
                    .step_by(SNAPSHOT_CHUNK_BYTES)
                    .map(move |start| {
                        let end = start.saturating_add(SNAPSHOT_CHUNK_BYTES).min(bytes.len());
                        SnapshotFrame {
                            frame: Some(Frame::Chunk(SnapshotChunk {
                                offset: start as u64,
                                data: bytes[start..end].to_vec(),
                            })),
                        }
                    }),
            )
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
                .send(offset as usize)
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
        let error = rpc_client(channel)
            .forward(Payload::default())
            .await
            .unwrap_err();
        assert!(matches!(
            forward_transport_error(error),
            WriteFailure::NotSent(_)
        ));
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
