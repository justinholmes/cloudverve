use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use futures::{stream, StreamExt};
use openraft::{
    async_runtime::watch::WatchReceiver,
    errors::{ClientWriteError, ForwardToLeader},
    impls::ProgressResponder,
    raft::{ReadPolicy, StreamAppendResult},
    type_config::alias::{CommittedLeaderIdOf, SnapshotMetaOf, SnapshotOf, VoteOf},
    vote::RaftLeaderId,
    Config, LinearizerOption, Raft, RaftMetrics, SnapshotPolicy,
};
use tokio::{
    net::TcpListener,
    sync::{oneshot, Mutex, OwnedMutexGuard},
    task::JoinHandle,
    time::{timeout, timeout_at, Instant},
};
use tokio_rustls::TlsAcceptor;
use tonic::{
    transport::{server::TcpIncoming, Server},
    Request, Response, Status, Streaming,
};

use crate::{tls, MetaConfig, MetaError};

use super::{
    blocking,
    network::{
        decode_request, encode, unavailable, Network, ReadIndexResult, WriteAttempt, WriteFailure,
        MAX_MESSAGE_BYTES, SNAPSHOT_CHUNK_BYTES,
    },
    rpc::{
        meta_rpc_server::{MetaRpc, MetaRpcServer},
        snapshot_frame::Frame,
        snapshot_reply::Reply,
        Payload, ReadIndexRequest, SnapshotFrame, SnapshotHeader, SnapshotReply,
    },
    Command, RedbLogStore, RedbStateMachine, SnapshotData, TypeConfig,
};

pub(crate) type MetaRaft = Raft<TypeConfig, RedbStateMachine>;

pub(crate) struct Node {
    pub(crate) raft: MetaRaft,
    pub(crate) state: RedbStateMachine,
    pub(crate) network: Network,
    pub(crate) address: SocketAddr,
    pub(crate) rpc_timeout: Duration,
    stop: Option<oneshot::Sender<()>>,
    server: Option<JoinHandle<Result<(), MetaError>>>,
}

impl Node {
    pub(crate) async fn start(
        config: &MetaConfig,
        listener: TcpListener,
    ) -> Result<Self, MetaError> {
        if config.rpc_timeout_ms == 0 || config.watch_history == 0 {
            return Err(MetaError::InvalidArgument(
                "RPC timeout and watch history must be positive".into(),
            ));
        }
        let raft_config = Config {
            election_timeout_min: config.election_timeout_min_ms,
            election_timeout_max: config.election_timeout_max_ms,
            heartbeat_interval: config.heartbeat_interval_ms,
            install_snapshot_timeout: config.rpc_timeout_ms,
            snapshot_policy: SnapshotPolicy::LogsSinceLast(config.snapshot_every),
            snapshot_max_chunk_size: SNAPSHOT_CHUNK_BYTES as u64,
            enable_pre_vote: Some(true),
            ..Config::default()
        }
        .validate()
        .map_err(|error| MetaError::InvalidArgument(error.to_string()))?;
        let rpc_timeout = Duration::from_millis(config.rpc_timeout_ms);
        let address = listener.local_addr().map_err(unavailable)?;

        let config_for_disk = config.clone();
        let (log, state, (server_tls, client_tls)) = blocking(move || {
            let cfg = config_for_disk;
            let tls = tls::configs(&cfg.tls)?;
            super::create_dir_durable(&cfg.data_dir)?;
            let log = RedbLogStore::open(cfg.data_dir.join("log.redb"))?;
            let state = RedbStateMachine::open(cfg.data_dir.join("state.redb"), cfg.watch_history)?;
            Ok((log, state, tls))
        })
        .await
        .map_err(|error| MetaError::Storage(error.to_string()))?;

        let connect_timeout =
            rpc_timeout.min(Duration::from_millis(config.election_timeout_min_ms));
        let network = Network::new(client_tls, rpc_timeout, connect_timeout);
        let raft = Raft::new(
            config.node_id,
            Arc::new(raft_config),
            network.clone(),
            log,
            state.clone(),
        )
        .await
        .map_err(unavailable)?;

        let service = MetaRpcServer::new(Rpc {
            raft: raft.clone(),
            rpc_timeout,
            staged: Arc::default(),
        })
        .max_decoding_message_size(MAX_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_MESSAGE_BYTES);
        let acceptor = TlsAcceptor::from(server_tls);
        let incoming = TcpIncoming::from(listener)
            .with_nodelay(Some(true))
            .map(move |socket| {
                let acceptor = acceptor.clone();
                async move {
                    let socket = socket?;
                    // A failed handshake affects this connection only.
                    let stream = timeout(rpc_timeout, acceptor.accept(socket))
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .filter(|stream| stream.get_ref().1.alpn_protocol() == Some(b"h2"));
                    Ok::<_, io::Error>(stream)
                }
            })
            .buffer_unordered(32)
            .filter_map(|connection| async move { connection.transpose() });
        let (stop, stopped) = oneshot::channel();
        let ra = raft.clone();
        let machine = state.clone();
        let server = tokio::spawn(async move {
            let result = Server::builder()
                .timeout(rpc_timeout)
                .add_service(service)
                .serve_with_incoming_shutdown(incoming, async {
                    let _ = stopped.await;
                })
                .await
                .map_err(unavailable);
            let shutdown = ra.try_shutdown().await.map_err(unavailable);
            machine.close_watches();
            result.and(shutdown)
        });

        Ok(Self {
            raft,
            state,
            network,
            address,
            rpc_timeout,
            stop: Some(stop),
            server: Some(server),
        })
    }

    pub(crate) async fn shutdown(&mut self) -> Result<(), MetaError> {
        self.stop.take();
        if let Some(server) = self.server.take() {
            server.await.map_err(unavailable)??;
        }
        Ok(())
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop.take();
    }
}

pub(crate) async fn write(raft: &MetaRaft, command: Command, until: Instant) -> WriteAttempt {
    let mut metrics = raft.metrics();
    let leader = loop {
        {
            let current = metrics.borrow_and_update();
            if current.current_leader != Some(*raft.node_id()) {
                return Err(WriteFailure::Rejected(leader_hint(&current)));
            }
            if let Some(leader) = applied_leader(&current) {
                break leader;
            }
        }
        timeout_at(until, metrics.changed())
            .await
            .map_err(|_| WriteFailure::NotSent("leader's first entry has not applied".into()))?
            .map_err(|error| WriteFailure::NotSent(error.to_string()))?;
    };

    if until <= Instant::now() {
        return Err(WriteFailure::NotSent(
            "proposal deadline elapsed before submission".into(),
        ));
    }
    timeout_at(until, async {
        let (responder, response) = ProgressResponder::complete_only();
        // The core checks the term before appending, closing the race with the metrics check.
        raft.write(command)
            .with_leader(leader)
            .responder(responder)
            .await
            .map_err(WriteFailure::unknown)?;
        response
            .await
            .map_err(WriteFailure::unknown)?
            .map(|result| result.data)
            .map_err(write_failure)
    })
    .await
    .map_err(WriteFailure::unknown)?
}

fn write_failure(error: ClientWriteError<TypeConfig>) -> WriteFailure {
    match error {
        ClientWriteError::ForwardToLeader(forward) => WriteFailure::Rejected(forward),
        // LogEntryDiscarded also contains a routing hint, but the write may still commit.
        error => WriteFailure::unknown(error),
    }
}

// An applied entry for this exact leader means its first entry is applied too.
pub(super) fn applied_leader(
    metrics: &RaftMetrics<TypeConfig>,
) -> Option<CommittedLeaderIdOf<TypeConfig>> {
    let leader = metrics.vote.leader_id().to_committed();
    metrics
        .last_applied
        .filter(|applied| metrics.vote.is_committed() && applied.leader_id == leader)
        .map(|_| leader)
}

fn leader_hint(metrics: &RaftMetrics<TypeConfig>) -> ForwardToLeader<TypeConfig> {
    metrics
        .current_leader
        .and_then(|id| {
            metrics
                .membership_config
                .get_node(&id)
                .map(|node| ForwardToLeader::new(id, node.clone()))
        })
        .unwrap_or_else(ForwardToLeader::empty)
}

pub(crate) async fn read_index(raft: &MetaRaft, budget: Duration) -> ReadIndexResult {
    let option = LinearizerOption::from(ReadPolicy::ReadIndex).with_wait_timeout(budget);
    let read = timeout(budget, raft.ensure_linearizable(option))
        .await
        .map_err(unavailable)?
        .map_err(|error| {
            error
                .forward_to_leader()
                .map_or_else(|| unavailable(error.to_string()), not_leader)
        })?;
    Ok(*read.log_id())
}

fn not_leader(forward: &ForwardToLeader<TypeConfig>) -> MetaError {
    MetaError::NotLeader {
        leader: forward.leader_node.as_ref().map(|node| node.addr.clone()),
    }
}

struct Rpc {
    raft: MetaRaft,
    rpc_timeout: Duration,
    staged: Arc<Mutex<Option<StagedSnapshot>>>,
}

struct StagedSnapshot {
    header: SnapshotHeader,
    partial: Vec<u8>,
    complete: Option<SnapshotData>,
}

impl StagedSnapshot {
    fn offset(&self) -> u64 {
        self.complete.as_deref().unwrap_or(&self.partial).len() as u64
    }

    fn push(&mut self, chunk: super::rpc::SnapshotChunk) -> Result<(), Status> {
        let size = chunk.data.len();
        if size == 0
            || size > SNAPSHOT_CHUNK_BYTES
            || chunk.offset != self.offset()
            || size as u64 > self.header.size.saturating_sub(chunk.offset)
        {
            return Err(Status::invalid_argument("invalid snapshot chunk"));
        }
        self.partial
            .try_reserve(size)
            .map_err(|_| Status::resource_exhausted("cannot buffer snapshot"))?;
        self.partial.extend(chunk.data);
        Ok(())
    }
}

#[tonic::async_trait]
impl MetaRpc for Rpc {
    async fn append_entries(&self, req: Request<Payload>) -> Result<Response<Payload>, Status> {
        let result: StreamAppendResult<TypeConfig> = self
            .raft
            .append_entries(decode_request(&req.into_inner().data)?)
            .await
            .map_err(raft_status)?
            .map_err(Into::into);
        encode(&result).map(Response::new)
    }

    async fn vote(&self, req: Request<Payload>) -> Result<Response<Payload>, Status> {
        let result = self
            .raft
            .vote(decode_request(&req.into_inner().data)?)
            .await
            .map_err(raft_status)?;
        encode(&result).map(Response::new)
    }

    async fn pre_vote(&self, req: Request<Payload>) -> Result<Response<Payload>, Status> {
        let result = self
            .raft
            .pre_vote(decode_request(&req.into_inner().data)?)
            .await
            .map_err(raft_status)?;
        encode(&result).map(Response::new)
    }

    async fn forward(&self, req: Request<Payload>) -> Result<Response<Payload>, Status> {
        let command = decode_request(&req.into_inner().data)?;
        let until = Instant::now() + self.rpc_timeout;
        encode(&write(&self.raft, command, until).await).map(Response::new)
    }

    async fn read_index(&self, _: Request<ReadIndexRequest>) -> Result<Response<Payload>, Status> {
        encode(&read_index(&self.raft, self.rpc_timeout).await).map(Response::new)
    }

    type InstallSnapshotStream = futures::stream::BoxStream<'static, Result<SnapshotReply, Status>>;

    async fn install_snapshot(
        &self,
        req: Request<Streaming<SnapshotFrame>>,
    ) -> Result<Response<Self::InstallSnapshotStream>, Status> {
        let mut input = req.into_inner();
        let budget = self.rpc_timeout;
        let first = timeout(budget, next_frame(&mut input))
            .await
            .map_err(|_| Status::deadline_exceeded("waiting for snapshot header"))??;
        let Some(Frame::Header(header)) = first else {
            return Err(Status::invalid_argument("missing snapshot header"));
        };
        let vote: VoteOf<TypeConfig> = decode_request(&header.vote)?;
        let meta: SnapshotMetaOf<TypeConfig> = decode_request(&header.metadata)?;
        if header.size == 0 || header.size > isize::MAX as u64 {
            return Err(Status::invalid_argument("invalid snapshot size"));
        }
        let mut staged = timeout(budget, Arc::clone(&self.staged).lock_owned())
            .await
            .map_err(|_| Status::deadline_exceeded("waiting for snapshot receiver"))?;
        if staged.as_ref().is_none_or(|staged| staged.header != header) {
            *staged = Some(StagedSnapshot {
                header,
                partial: Vec::new(),
                complete: None,
            });
        }
        let offset = staged.as_ref().expect("snapshot staged").offset();
        let resume = SnapshotReply {
            reply: Some(Reply::Offset(offset)),
        };
        let raft = self.raft.clone();
        let transfer = async move {
            timeout(budget, receive_snapshot(raft, input, staged, vote, meta))
                .await
                .map_err(|_| Status::deadline_exceeded("snapshot transfer timed out"))?
        };
        let replies = stream::iter([Ok(resume)]).chain(stream::once(transfer));
        Ok(Response::new(replies.boxed()))
    }
}

async fn next_frame(input: &mut Streaming<SnapshotFrame>) -> Result<Option<Frame>, Status> {
    input
        .message()
        .await?
        .map(|message| {
            message
                .frame
                .ok_or_else(|| Status::invalid_argument("empty snapshot frame"))
        })
        .transpose()
}

async fn receive_snapshot(
    raft: MetaRaft,
    mut input: Streaming<SnapshotFrame>,
    mut guard: OwnedMutexGuard<Option<StagedSnapshot>>,
    vote: VoteOf<TypeConfig>,
    meta: SnapshotMetaOf<TypeConfig>,
) -> Result<SnapshotReply, Status> {
    let staged = guard.as_mut().expect("snapshot staged");
    while let Some(frame) = next_frame(&mut input).await? {
        let Frame::Chunk(chunk) = frame else {
            return Err(Status::invalid_argument("unexpected snapshot header"));
        };
        staged.push(chunk)?;
    }
    if staged.offset() != staged.header.size {
        return Err(Status::failed_precondition("incomplete snapshot"));
    }
    let snapshot = Arc::clone(
        staged
            .complete
            .get_or_insert_with(|| std::mem::take(&mut staged.partial).into()),
    );
    let installed = raft
        .install_full_snapshot(vote, SnapshotOf::<TypeConfig, _> { meta, snapshot })
        .await
        .map_err(raft_status)?;
    Ok(SnapshotReply {
        reply: Some(Reply::Installed(encode(&installed)?.data)),
    })
}

fn raft_status(error: impl std::fmt::Display) -> Status {
    Status::unavailable(error.to_string())
}

#[cfg(test)]
mod tests;
