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
    sync::{oneshot, OwnedRwLockWriteGuard, RwLock, Semaphore},
    task::JoinHandle,
    time::{timeout, timeout_at, Instant},
};
use tokio_rustls::TlsAcceptor;
use tonic::{transport::server::TcpIncoming, Request, Response, Status, Streaming};

use crate::{
    apply::{MAX_KEY_BYTES, MAX_VALUE_BYTES},
    tls, MetaConfig, MetaError,
};

use super::{
    blocking, lease,
    network::{
        decode_request, encode, snapshot_id, unavailable, Network, ReadIndexResult, WriteAttempt,
        WriteFailure, APPEND_OVERHEAD, SNAPSHOT_CHUNK_BYTES,
    },
    rpc::{
        meta_rpc_server::MetaRpc, snapshot_frame::Frame, snapshot_reply::Reply, Payload,
        ReadIndexRequest, SnapshotFrame, SnapshotReply,
    },
    server::{self, Connections},
    snapshot_incoming::{IncomingSnapshots, StageError, Transfer, TransferHeader, TransferKey},
    state_machine::StateMeta,
    Command, RedbLogStore, RedbStateMachine, SnapshotData, TypeConfig,
};

pub(crate) type MetaRaft = Raft<TypeConfig, RedbStateMachine>;

pub(crate) struct Node {
    pub(crate) raft: MetaRaft,
    pub(crate) state: RedbStateMachine,
    pub(crate) network: Network,
    pub(crate) address: SocketAddr,
    pub(crate) rpc_timeout: Duration,
    pub(crate) max_command_bytes: usize,
    pub(crate) protocol: Arc<RwLock<()>>,
    pub(crate) lease_clock: Arc<lease::LeaderClock>,
    stop: Option<oneshot::Sender<()>>,
    server: Option<JoinHandle<Result<(), MetaError>>>,
    lease_expiry: Option<JoinHandle<()>>,
}

impl Node {
    pub(crate) async fn start(
        config: &MetaConfig,
        listener: TcpListener,
    ) -> Result<Self, MetaError> {
        if config.rpc_timeout_ms == 0
            || config.watch_history == 0
            || config.watch_compaction_interval_ms == 0
        {
            return Err(MetaError::InvalidArgument(
                "RPC timeout, watch history and watch compaction interval must be positive".into(),
            ));
        }
        let max_payload_entries = validate_limits(config)?;
        let raft_config = Config {
            election_timeout_min: config.election_timeout_min_ms,
            election_timeout_max: config.election_timeout_max_ms,
            heartbeat_interval: config.heartbeat_interval_ms,
            install_snapshot_timeout: config.rpc_timeout_ms.max(config.snapshot_transfer_ttl_ms),
            max_payload_entries,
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
        let (log, state, (server_tls, client_tls), staged) = blocking(move || {
            let cfg = config_for_disk;
            let tls = tls::configs(&cfg.tls)?;
            super::create_dir_durable(&cfg.data_dir)?;
            let log = RedbLogStore::open(cfg.data_dir.join("log.redb"))?;
            let state = RedbStateMachine::open(cfg.data_dir.join("state.redb"), cfg.watch_history)?;
            let staged = IncomingSnapshots::open(
                &cfg.data_dir,
                cfg.max_snapshot_bytes,
                cfg.max_connections,
                Duration::from_millis(cfg.snapshot_transfer_ttl_ms),
            )?;
            Ok((log, state, tls, Arc::new(staged)))
        })
        .await
        .map_err(|error| MetaError::Storage(error.to_string()))?;

        let connect_timeout =
            rpc_timeout.min(Duration::from_millis(config.election_timeout_min_ms));
        let network = Network::new(
            client_tls,
            rpc_timeout,
            connect_timeout,
            config.max_rpc_message_bytes,
        );
        let raft = Raft::new(
            config.node_id,
            Arc::new(raft_config),
            network.clone(),
            log,
            state.clone(),
        )
        .await
        .map_err(unavailable)?;

        let protocol = Arc::new(RwLock::new(()));
        let lease_clock = Arc::new(lease::LeaderClock::default());
        let rpc = Rpc {
            raft: raft.clone(),
            machine: state.clone(),
            rpc_timeout,
            max_command_bytes: config.max_command_bytes,
            staged,
            protocol: Arc::clone(&protocol),
            lease_clock: Arc::clone(&lease_clock),
        };
        let acceptor = TlsAcceptor::from(server_tls);
        let connections = Arc::new(Connections::new(config.max_connections));
        let accepting = Arc::clone(&connections);
        let incoming = TcpIncoming::from(listener)
            .with_nodelay(Some(true))
            .map(move |socket| {
                let acceptor = acceptor.clone();
                let accepting = Arc::clone(&accepting);
                async move {
                    let socket = socket?;
                    let Some(permit) = accepting.permit() else {
                        return Ok(None);
                    };
                    // The permit covers both the handshake and the established connection.
                    let stream = timeout(rpc_timeout, acceptor.accept(socket))
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .filter(|stream| stream.get_ref().1.alpn_protocol() == Some(b"h2"))
                        .map(|stream| accepting.wrap(stream, permit));
                    Ok::<_, io::Error>(stream)
                }
            })
            .buffer_unordered(config.max_connections.min(32))
            .filter_map(|connection| async move { connection.transpose() });
        let (stop, stopped) = oneshot::channel();
        let server = tokio::spawn(server::run(
            config.clone(),
            rpc,
            state.clone(),
            connections,
            incoming,
            stopped,
        ));
        let lease_expiry = tokio::spawn(lease::run(
            raft.clone(),
            state.clone(),
            Arc::clone(&protocol),
            Arc::clone(&lease_clock),
            rpc_timeout,
        ));

        Ok(Self {
            raft,
            state,
            network,
            address,
            rpc_timeout,
            max_command_bytes: config.max_command_bytes,
            protocol,
            lease_clock,
            stop: Some(stop),
            server: Some(server),
            lease_expiry: Some(lease_expiry),
        })
    }

    pub(crate) async fn shutdown(&mut self) -> Result<(), MetaError> {
        self.stop.take();
        if let Some(lease_expiry) = self.lease_expiry.take() {
            lease_expiry.abort();
            let _ = lease_expiry.await;
        }
        if let Some(server) = self.server.take() {
            server.await.map_err(unavailable)??;
        }
        Ok(())
    }
}

fn validate_limits(config: &MetaConfig) -> Result<u64, MetaError> {
    if config.max_command_bytes < MAX_KEY_BYTES + MAX_VALUE_BYTES + 64
        || config
            .max_rpc_message_bytes
            .saturating_sub(config.max_command_bytes)
            < APPEND_OVERHEAD
        || config.max_rpc_message_bytes > u32::MAX as usize
    {
        return Err(MetaError::InvalidArgument(
            "command and RPC limits need room for a 1 MiB value and its encoding".into(),
        ));
    }
    if config.max_snapshot_bytes == 0
        || config.snapshot_transfer_ttl_ms == 0
        || config.max_connections == 0
        || config.max_connections > Semaphore::MAX_PERMITS
        || config.max_concurrent_streams == 0
        || config.http2_keepalive_interval_ms == 0
        || config.http2_keepalive_timeout_ms == 0
    {
        return Err(MetaError::InvalidArgument(
            "invalid snapshot or HTTP/2 limits".into(),
        ));
    }
    // OpenRaft limits entries by count. Reserve room for wire overhead and
    // also enforce the actual serialized prefix in the transport.
    Ok(((config.max_rpc_message_bytes - APPEND_OVERHEAD / 2)
        / (config.max_command_bytes + APPEND_OVERHEAD / 2)) as u64)
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(lease_expiry) = &self.lease_expiry {
            lease_expiry.abort();
        }
    }
}

pub(crate) async fn write(
    raft: &MetaRaft,
    state: &RedbStateMachine,
    protocol: &RwLock<()>,
    lease_clock: &lease::LeaderClock,
    mut command: Command,
    until: Instant,
) -> WriteAttempt {
    if let Err(error) = command.validate_client() {
        return Ok(Err(error));
    }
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

    write_as_leader(raft, protocol, leader, until, || {
        lease::stamp_deadline(state, lease_clock, leader, &mut command)?;
        Ok(command)
    })
    .await
}

pub(super) async fn write_as_leader(
    raft: &MetaRaft,
    protocol: &RwLock<()>,
    leader: CommittedLeaderIdOf<TypeConfig>,
    until: Instant,
    prepare_command: impl FnOnce() -> Result<Command, MetaError> + Send,
) -> WriteAttempt {
    let _protocol = timeout_at(until, protocol.read())
        .await
        .map_err(|_| WriteFailure::NotSent("proposal deadline elapsed before submission".into()))?;
    if until <= Instant::now() {
        return Err(WriteFailure::NotSent(
            "proposal deadline elapsed before submission".into(),
        ));
    }
    let command = match prepare_command() {
        Ok(command) => command,
        Err(error) => return Ok(Err(error)),
    };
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

pub(super) struct Rpc {
    pub(super) raft: MetaRaft,
    pub(super) staged: Arc<IncomingSnapshots>,
    pub(super) protocol: Arc<RwLock<()>>,
    machine: RedbStateMachine,
    rpc_timeout: Duration,
    max_command_bytes: usize,
    lease_clock: Arc<lease::LeaderClock>,
}

#[tonic::async_trait]
impl MetaRpc for Rpc {
    async fn append_entries(&self, req: Request<Payload>) -> Result<Response<Payload>, Status> {
        let append = decode_request(&req.into_inner().data)?;
        let result: StreamAppendResult<TypeConfig> = {
            let _protocol = self.protocol.read().await;
            self.raft.append_entries(append).await
        }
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
        let data = req.into_inner().data;
        if data.len() > self.max_command_bytes {
            let result: WriteAttempt = Ok(Err(MetaError::TooLarge));
            return encode(&result).map(Response::new);
        }
        let command = decode_request(&data)?;
        let until = Instant::now() + self.rpc_timeout;
        encode(
            &write(
                &self.raft,
                &self.machine,
                &self.protocol,
                &self.lease_clock,
                command,
                until,
            )
            .await,
        )
        .map(Response::new)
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
        if header.metadata.len() > SNAPSHOT_CHUNK_BYTES || header.vote.len() > SNAPSHOT_CHUNK_BYTES
        {
            return Err(Status::invalid_argument(
                "snapshot header exceeds its size limit",
            ));
        }
        let vote: VoteOf<TypeConfig> = decode_request(&header.vote)?;
        let meta: SnapshotMetaOf<TypeConfig> = decode_request(&header.metadata)?;
        let id = snapshot_id(&header.metadata);
        let digest = header
            .sha256
            .try_into()
            .map_err(|_| Status::invalid_argument("invalid snapshot digest"))?;
        if header.size == 0
            || header.snapshot_id != id
            || !vote.is_committed()
            || meta.last_log_id.as_ref().is_some_and(|log| {
                log.index == u64::MAX
                    || meta.last_membership.log_id().is_none()
                    || log.committed_leader_id() > &vote.leader_id().to_committed()
            })
        {
            return Err(Status::invalid_argument(
                "invalid snapshot id, log id, or vote",
            ));
        }

        let key = TransferKey {
            leader: *vote.leader_id().node_id(),
            snapshot: id,
        };
        let details = TransferHeader {
            len: header.size,
            digest,
        };
        let staging = Arc::clone(&self.staged);
        let staged = tokio::task::spawn_blocking(move || staging.prepare(key, details))
            .await
            .map_err(raft_status)?
            .map_err(|error| match error {
                StageError::Busy => Status::aborted("snapshot transfer already in progress"),
                StageError::Quota => Status::resource_exhausted("snapshot staging quota exceeded"),
                StageError::Io(error) => raft_status(error),
            })?;
        let resume = SnapshotReply {
            reply: Some(Reply::Offset(staged.offset())),
        };
        let raft = self.raft.clone();
        let state = self.machine.clone();
        let protocol = Arc::clone(&self.protocol);
        let transfer_ttl = self.staged.transfer_ttl();
        let transfer = async move {
            let staged = timeout(transfer_ttl, receive_snapshot(&mut input, staged, budget))
                .await
                .map_err(|_| Status::deadline_exceeded("snapshot transfer took too long"))??;
            let meta_for_file = meta.clone();
            let (staged, snapshot, metadata) = blocking(move || {
                let mut staged = staged;
                let header = staged.header();
                let file = staged.take_file();
                let (snapshot, metadata) = SnapshotData::received(
                    file,
                    header.len,
                    header.digest,
                    &meta_for_file,
                    staged.data_dir(),
                )?;
                Ok((staged, snapshot, metadata))
            })
            .await
            .map_err(snapshot_status)?;

            let handoff = snapshot_handoff(&raft, &state, &protocol, metadata, budget).await?;
            // OpenRaft's public future waits for durability. Give the guard to the
            // queued snapshot so the worker can release it on entry, or the core
            // can release it by discarding an unnecessary snapshot.
            let snapshot = snapshot.with_handoff(handoff);
            let installed = raft
                .install_full_snapshot(vote, SnapshotOf::<TypeConfig, _> { meta, snapshot })
                .await
                .map_err(raft_status)?;
            drop(staged);
            Ok(SnapshotReply {
                reply: Some(Reply::Installed(encode(&installed)?.data)),
            })
        };
        let replies = stream::iter([Ok(resume)]).chain(stream::once(transfer));
        Ok(Response::new(replies.boxed()))
    }
}

async fn snapshot_handoff(
    raft: &MetaRaft,
    state: &RedbStateMachine,
    protocol: &Arc<RwLock<()>>,
    metadata: StateMeta,
    budget: Duration,
) -> Result<OwnedRwLockWriteGuard<()>, Status> {
    let last = metadata.snapshot_meta().last_log_id;
    let metadata = Arc::new(metadata);
    timeout(budget, async {
        loop {
            let committed = raft
                .with_raft_state(|state| state.local_committed().copied())
                .await
                .map_err(raft_status)?;
            if let (Some(last), Some(committed)) = (last, committed) {
                if last.index.cmp(&committed.index) != last.cmp(&committed) {
                    return Err(Status::invalid_argument(
                        "snapshot conflicts with committed logs",
                    ));
                }
            }

            // Drain the committed prefix and read redb before entering the gate.
            // This also lets an earlier snapshot install finish while RPCs continue.
            raft.wait(Some(budget))
                .applied_index_at_least(
                    committed.map(|log| log.index),
                    "apply committed prefix before snapshot",
                )
                .await
                .map_err(raft_status)?;
            if last > committed {
                let state = state.clone();
                let metadata = Arc::clone(&metadata);
                blocking(move || state.check_snapshot_state(&metadata))
                    .await
                    .map_err(snapshot_status)?;
            }

            let guard = Arc::clone(protocol).write_owned().await;
            let current = raft
                .with_raft_state(|state| state.local_committed().copied())
                .await
                .map_err(raft_status)?;
            if current == committed {
                return Ok(guard);
            }
            // An append advanced the prefix during preflight. Recheck off-lock.
        }
    })
    .await
    .map_err(|_| Status::deadline_exceeded("waiting to hand off snapshot"))?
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
    input: &mut Streaming<SnapshotFrame>,
    mut staged: Transfer,
    budget: Duration,
) -> Result<Transfer, Status> {
    loop {
        let result = timeout(budget, next_frame(input))
            .await
            .map_err(|_| Status::deadline_exceeded("waiting for snapshot chunk"))?;
        let frame = match result {
            Ok(Some(frame)) => frame,
            Ok(None) => break,
            Err(error) => {
                if error.code() == tonic::Code::InvalidArgument {
                    staged.discard();
                }
                return Err(error);
            }
        };
        let Frame::Chunk(chunk) = frame else {
            staged.discard();
            return Err(Status::invalid_argument("unexpected snapshot header"));
        };
        staged = blocking(move || {
            staged.push(chunk.offset, &chunk.data)?;
            Ok(staged)
        })
        .await
        .map_err(snapshot_status)?;
    }
    if staged.offset() != staged.header().len {
        return Err(Status::failed_precondition("incomplete snapshot"));
    }
    Ok(staged)
}

fn snapshot_status(error: io::Error) -> Status {
    match error.kind() {
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => {
            Status::invalid_argument(error.to_string())
        }
        _ => raft_status(error),
    }
}

fn raft_status(error: impl std::fmt::Display) -> Status {
    Status::unavailable(error.to_string())
}

#[cfg(test)]
mod tests;
