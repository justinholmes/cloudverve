use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::SocketAddr,
    sync::Arc,
    thread,
    time::Duration,
};

use cv_fabric::{authorize_peer, PeerIdentity};
use futures::{stream, Stream, StreamExt};
use openraft::{
    async_runtime::watch::WatchReceiver,
    errors::{ClientWriteError, ForwardToLeader, RaftError},
    impls::ProgressResponder,
    raft::{
        AppendEntriesRequest, AppendError, AppendResult, ReadPolicy, SnapshotResponse,
        StreamAppendResult, VoteRequest, VoteResponse,
    },
    type_config::alias::{CommittedLeaderIdOf, SnapshotMetaOf, SnapshotOf, VoteOf},
    vote::RaftLeaderId,
    Config, LinearizerOption, Raft, RaftMetrics, SnapshotPolicy,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    runtime::{Builder, Handle},
    sync::{oneshot, OwnedRwLockWriteGuard, RwLock, Semaphore},
    time::{timeout, timeout_at, Instant},
};
use tokio_rustls::TlsAcceptor;
use tonic::{
    transport::server::{Connected, TcpIncoming},
    Request, Response, Status, Streaming,
};

use crate::{
    apply::{MAX_KEY_BYTES, MAX_VALUE_BYTES},
    tls, MetaConfig, MetaError, Revision, WatchStream,
};

use super::{
    admin, blocking, lease,
    network::{
        claimed_sender, decode_request, encode, redact_meta_error, redact_write_failure,
        snapshot_id, unavailable, verify_target, Network, WriteAttempt, WriteFailure,
        APPEND_OVERHEAD, SNAPSHOT_CHUNK_BYTES,
    },
    rpc::{
        meta_rpc_server::MetaRpc, snapshot_frame::Frame, snapshot_reply::Reply, Payload,
        ProbeRequest, ProbeResponse, ReadIndexRequest, SnapshotFrame, SnapshotReply,
    },
    server::{self, Connection, Connections},
    snapshot_incoming::{IncomingSnapshots, StageError, Transfer, TransferHeader, TransferKey},
    state_machine::StateMeta,
    watch, Command, MemberNode, RedbLogStore, RedbStateMachine, SnapshotData, TypeConfig,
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
    pub(crate) admin: Arc<admin::Admin>,
    stop: Option<oneshot::Sender<()>>,
    worker: Option<thread::JoinHandle<Result<(), MetaError>>>,
    runtime: Handle,
    #[cfg(debug_assertions)]
    log: Option<RedbLogStore>,
}

impl Node {
    pub(crate) async fn start(
        config: &MetaConfig,
        listener: TcpListener,
    ) -> Result<Self, MetaError> {
        let address = listener.local_addr().map_err(unavailable)?;
        let listener = listener.into_std().map_err(unavailable)?;
        let handshake_limit = config.max_connections.min(32);
        Self::start_with_incoming(config, address, move |server_tls, connections, timeout| {
            let listener = TcpListener::from_std(listener).map_err(unavailable)?;
            Ok(tcp_incoming(
                listener,
                server_tls,
                connections,
                timeout,
                handshake_limit,
            ))
        })
        .await
    }

    async fn start_with_incoming<T, I>(
        config: &MetaConfig,
        address: SocketAddr,
        incoming: impl FnOnce(Arc<rustls::ServerConfig>, Arc<Connections<T>>, Duration) -> Result<I, MetaError>
            + Send
            + 'static,
    ) -> Result<Self, MetaError>
    where
        T: Connected + AsyncRead + AsyncWrite + Unpin + Send + 'static,
        I: Stream<Item = io::Result<Connection<T>>> + Send + 'static,
    {
        if config.rpc_timeout_ms == 0
            || config.watch_history == 0
            || config.watch_compaction_interval_ms == 0
        {
            return Err(MetaError::InvalidArgument(
                "RPC timeout, watch history and watch compaction interval must be positive".into(),
            ));
        }
        if !config
            .admin_identities
            .iter()
            .all(|id| cv_fabric::valid_node_id(id))
        {
            return Err(MetaError::InvalidArgument(
                "invalid fabric node ID in admin_identities".into(),
            ));
        }
        crate::raft_store::validate_peer_identities(&config.peer_identities)?;
        let max_payload_entries = validate_limits(config)?;
        let raft_config = Config {
            election_timeout_min: config.election_timeout_min_ms,
            election_timeout_max: config.election_timeout_max_ms,
            heartbeat_interval: config.heartbeat_interval_ms,
            install_snapshot_timeout: config.rpc_timeout_ms.max(config.snapshot_transfer_ttl_ms),
            max_payload_entries,
            replication_lag_threshold: config.promotion_max_lag,
            snapshot_policy: SnapshotPolicy::LogsSinceLast(config.snapshot_every),
            snapshot_max_chunk_size: SNAPSHOT_CHUNK_BYTES as u64,
            enable_pre_vote: Some(true),
            ..Config::default()
        }
        .validate()
        .map_err(|error| MetaError::InvalidArgument(error.to_string()))?;
        let (stop, stopped) = oneshot::channel();
        let (ready, started) = oneshot::channel();
        let config = config.clone();
        // OpenRaft and tonic spawn workers whose join handles stay inside those crates.
        // Own their runtime so shutdown also waits for their tasks and blocking storage I/O.
        let worker = thread::Builder::new()
            .name(format!("cv-meta-{}", config.node_id))
            .spawn(move || {
                let runtime = Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(unavailable)?;
                let result = runtime.block_on(Self::run(
                    config,
                    raft_config,
                    address,
                    incoming,
                    ready,
                    stopped,
                ));
                drop(runtime);
                result
            })
            .map_err(unavailable)?;
        match started.await {
            Ok(mut node) => {
                node.stop = Some(stop);
                node.worker = Some(worker);
                Ok(node)
            }
            Err(error) => {
                tokio::task::spawn_blocking(move || join_worker(worker))
                    .await
                    .map_err(unavailable)??;
                Err(unavailable(error))
            }
        }
    }

    async fn run<T, I>(
        config: MetaConfig,
        raft_config: Config,
        address: SocketAddr,
        incoming: impl FnOnce(
            Arc<rustls::ServerConfig>,
            Arc<Connections<T>>,
            Duration,
        ) -> Result<I, MetaError>,
        ready: oneshot::Sender<Self>,
        stopped: oneshot::Receiver<()>,
    ) -> Result<(), MetaError>
    where
        T: Connected + AsyncRead + AsyncWrite + Unpin + Send + 'static,
        I: Stream<Item = io::Result<Connection<T>>> + Send + 'static,
    {
        let rpc_timeout = Duration::from_millis(config.rpc_timeout_ms);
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

        let connections = Arc::new(Connections::new(config.max_connections));
        let incoming = incoming(server_tls, Arc::clone(&connections), rpc_timeout)?;
        let connect_timeout =
            rpc_timeout.min(Duration::from_millis(config.election_timeout_min_ms));
        // Keep snapshot storage alive only for the worker, so a stopped node releases its DB.
        let snapshots = Arc::new(super::network::SnapshotSource::new(
            state.clone(),
            log.clone(),
            Duration::from_millis(raft_config.install_snapshot_timeout),
        ));
        let network = Network::new(
            client_tls,
            config.node_id,
            rpc_timeout,
            connect_timeout,
            config.max_rpc_message_bytes,
        )
        .with_snapshots(&snapshots);
        #[cfg(debug_assertions)]
        let log_for_shutdown = log.clone();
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
        let admin = Arc::new(admin::Admin::new(
            network.clone(),
            config.admin_identities.clone(),
        ));
        let rpc = Rpc {
            authorization: Authorization::new(
                raft.clone(),
                config.peers.clone(),
                config.peer_identities.clone(),
            ),
            raft: raft.clone(),
            machine: state.clone(),
            rpc_timeout,
            max_command_bytes: config.max_command_bytes,
            staged,
            protocol: Arc::clone(&protocol),
            lease_clock: Arc::clone(&lease_clock),
            admin: Arc::clone(&admin),
        };
        let lease_expiry = tokio::spawn(lease::run(
            raft.clone(),
            state.clone(),
            Arc::clone(&protocol),
            Arc::clone(&lease_clock),
            rpc_timeout,
        ));
        let compaction = tokio::spawn({
            let raft = raft.clone();
            let state = state.clone();
            let protocol = Arc::clone(&protocol);
            let history = config.watch_history;
            let interval = Duration::from_millis(config.watch_compaction_interval_ms);
            async move {
                watch::compact_history(&raft, &state, &protocol, history, interval, rpc_timeout)
                    .await
            }
        });
        let _ = ready.send(Self {
            raft: raft.clone(),
            state: state.clone(),
            network,
            address,
            rpc_timeout,
            max_command_bytes: config.max_command_bytes,
            protocol,
            lease_clock,
            admin,
            stop: None,
            worker: None,
            runtime: Handle::current(),
            #[cfg(debug_assertions)]
            log: Some(log_for_shutdown),
        });
        let server = tokio::spawn(server::run(
            config,
            rpc,
            state,
            connections,
            incoming,
            stopped,
        ))
        .await;

        // Join the maintenance tasks before dropping the runtime, which also waits for
        // any blocking redb work that was in flight when the tasks were cancelled.
        lease_expiry.abort();
        compaction.abort();
        let (lease_result, compaction_result) = tokio::join!(lease_expiry, compaction);
        match server {
            Ok(result) => result,
            Err(error) => {
                raft.try_shutdown().await.map_err(unavailable)?;
                Err(unavailable(error))
            }
        }?;
        for result in [lease_result, compaction_result] {
            if let Err(error) = result {
                if !error.is_cancelled() {
                    return Err(unavailable(error));
                }
            }
        }
        Ok(())
    }

    pub(crate) async fn shutdown(mut self) -> Result<(), MetaError> {
        self.stop.take();
        if let Some(worker) = self.worker.take() {
            return tokio::task::spawn_blocking(move || {
                let result = join_worker(worker);
                #[cfg(debug_assertions)]
                if let Some(log) = &self.log {
                    log.assert_database_unique();
                    self.state.assert_database_unique();
                }
                drop(self);
                result
            })
            .await
            .map_err(unavailable)?;
        }
        self.state.close_watches();
        self.raft.try_shutdown().await.map_err(unavailable)
    }

    pub(crate) async fn watch(
        &self,
        prefix: &[u8],
        from: Revision,
    ) -> Result<WatchStream, MetaError> {
        watch::on_runtime(&self.runtime, &self.state, prefix, from).await
    }
}

fn join_worker(worker: thread::JoinHandle<Result<(), MetaError>>) -> Result<(), MetaError> {
    worker
        .join()
        .map_err(|_| unavailable("Raft node runtime panicked"))?
}

fn tcp_incoming(
    listener: TcpListener,
    server_tls: Arc<rustls::ServerConfig>,
    connections: Arc<Connections<tokio_rustls::server::TlsStream<tokio::net::TcpStream>>>,
    rpc_timeout: Duration,
    handshake_limit: usize,
) -> impl Stream<Item = io::Result<Connection<tokio_rustls::server::TlsStream<tokio::net::TcpStream>>>>
{
    let acceptor = TlsAcceptor::from(server_tls);
    TcpIncoming::from(listener)
        .with_nodelay(Some(true))
        .map(move |socket| {
            let acceptor = acceptor.clone();
            let connections = Arc::clone(&connections);
            async move {
                let socket = socket?;
                let Some(permit) = connections.permit() else {
                    return Ok(None);
                };
                // The permit covers both the handshake and the established connection.
                let stream = timeout(rpc_timeout, acceptor.accept(socket))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .filter(|stream| stream.get_ref().1.alpn_protocol() == Some(b"h2"))
                    .map(|stream| connections.wrap(stream, permit));
                Ok::<_, io::Error>(stream)
            }
        })
        .buffer_unordered(handshake_limit)
        .filter_map(|connection| async move { connection.transpose() })
}

fn validate_limits(config: &MetaConfig) -> Result<u64, MetaError> {
    if config.max_rpc_message_bytes > crate::raft_store::default_max_rpc_message_bytes() {
        return Err(MetaError::InvalidArgument(
            "RPC message limit cannot exceed 4 MiB".into(),
        ));
    }
    if config.max_command_bytes < MAX_KEY_BYTES + MAX_VALUE_BYTES + 64
        || config
            .max_rpc_message_bytes
            .saturating_sub(config.max_command_bytes)
            < APPEND_OVERHEAD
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
    let leader = wait_for_applied_leader(raft, until).await?;

    write_as_leader(raft, protocol, leader, until, || {
        lease::stamp_time(state, lease_clock, leader, &mut command)?;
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

pub(super) async fn wait_for_applied_leader(
    raft: &MetaRaft,
    until: Instant,
) -> Result<CommittedLeaderIdOf<TypeConfig>, WriteFailure> {
    let mut metrics = raft.metrics();
    loop {
        {
            let current = metrics.borrow_and_update();
            if current.current_leader != Some(*raft.node_id()) {
                return Err(WriteFailure::Rejected(leader_hint(&current)));
            }
            if let Some(leader) = applied_leader(&current) {
                return Ok(leader);
            }
        }
        timeout_at(until, metrics.changed())
            .await
            .map_err(|_| WriteFailure::NotSent("leader's first entry has not applied".into()))?
            .map_err(|error| WriteFailure::NotSent(error.to_string()))?;
    }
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

pub(super) fn leader_hint(metrics: &RaftMetrics<TypeConfig>) -> ForwardToLeader<TypeConfig> {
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

pub(crate) async fn read_index(
    raft: &MetaRaft,
    budget: Duration,
) -> Result<openraft::type_config::alias::LogIdOf<TypeConfig>, WriteFailure> {
    let option = LinearizerOption::from(ReadPolicy::ReadIndex).with_wait_timeout(budget);
    let read = timeout(budget, raft.ensure_linearizable(option))
        .await
        .map_err(|error| WriteFailure::NotSent(error.to_string()))?
        .map_err(|error| {
            error.forward_to_leader().map_or_else(
                || WriteFailure::NotSent(error.to_string()),
                |forward| WriteFailure::Rejected(forward.clone()),
            )
        })?;
    Ok(*read.log_id())
}

pub(super) async fn handle_append_entries(
    raft: &MetaRaft,
    protocol: &RwLock<()>,
    append: AppendEntriesRequest<TypeConfig>,
) -> Result<AppendResult<TypeConfig>, RaftError<TypeConfig>> {
    let _protocol = protocol.read().await;
    raft.append_entries(append).await
}

pub(super) async fn handle_vote(
    raft: &MetaRaft,
    vote: VoteRequest<TypeConfig>,
) -> Result<VoteResponse<TypeConfig>, RaftError<TypeConfig>> {
    raft.vote(vote).await
}

pub(super) async fn handle_pre_vote(
    raft: &MetaRaft,
    vote: VoteRequest<TypeConfig>,
) -> Result<VoteResponse<TypeConfig>, RaftError<TypeConfig>> {
    raft.pre_vote(vote).await
}

#[derive(Clone)]
pub(super) struct Authorization {
    raft: MetaRaft,
    bootstrap_peers: Arc<BTreeMap<u64, MemberNode>>,
    peer_identities: Arc<BTreeSet<String>>,
}

#[derive(Clone)]
struct AuthenticatedSender {
    id: u64,
    peer: PeerIdentity,
}

impl Authorization {
    fn new(
        raft: MetaRaft,
        bootstrap_peers: BTreeMap<u64, MemberNode>,
        peer_identities: BTreeSet<String>,
    ) -> Self {
        Self {
            raft,
            bootstrap_peers: Arc::new(bootstrap_peers),
            peer_identities: Arc::new(peer_identities),
        }
    }

    #[allow(clippy::result_large_err)]
    pub(super) fn authenticate<T>(&self, request: &mut Request<T>) -> Result<(), Status> {
        verify_target(request, *self.raft.node_id())?;
        let sender = AuthenticatedSender {
            id: claimed_sender(request)?,
            peer: PeerIdentity::from_request(request)?,
        };
        request.extensions_mut().insert(sender);
        Ok(())
    }

    #[allow(clippy::result_large_err)]
    fn member<'a, T>(&self, request: &'a Request<T>) -> Result<&'a AuthenticatedSender, Status> {
        let sender = authenticated_sender(request)?;
        let metrics = self.raft.metrics();
        let current = metrics.borrow_watched();
        let committed = &current.committed_membership_config;
        let expected = if committed.log_id().is_none() {
            self.bootstrap_peers.get(&sender.id)
        } else {
            committed.get_node(&sender.id)
        };
        authorize_peer(&sender.peer, expected.map(|node| node.node_id.as_str()))?;
        Ok(sender)
    }

    #[allow(clippy::result_large_err)]
    fn raft_sender<'a, T>(
        &self,
        request: &'a Request<T>,
    ) -> Result<&'a AuthenticatedSender, Status> {
        let sender = authenticated_sender(request)?;
        self.authorize_raft_sender(sender)?;
        Ok(sender)
    }

    #[allow(clippy::result_large_err)]
    fn authorize_raft_sender(&self, sender: &AuthenticatedSender) -> Result<(), Status> {
        let identity = sender.peer.node_id();
        let metrics = self.raft.metrics();
        let current = metrics.borrow_watched();
        if !self.peer_identities.contains(identity)
            || [
                &current.committed_membership_config,
                &current.membership_config,
            ]
            .into_iter()
            .filter_map(|membership| membership.get_node(&sender.id))
            .any(|member| member.node_id != identity)
        {
            return Err(Status::permission_denied("Raft peer is not authorized"));
        }
        Ok(())
    }
}

#[allow(clippy::result_large_err)]
fn verify_vote_sender(
    sender: &AuthenticatedSender,
    vote: &VoteOf<TypeConfig>,
) -> Result<(), Status> {
    if sender.id != *vote.leader_id().node_id() {
        return Err(Status::permission_denied(
            "Raft vote does not match authenticated sender",
        ));
    }
    Ok(())
}

#[allow(clippy::result_large_err)]
fn authenticated_sender<T>(request: &Request<T>) -> Result<&AuthenticatedSender, Status> {
    request
        .extensions()
        .get()
        .ok_or_else(|| Status::unauthenticated("missing authenticated Raft sender"))
}

pub(super) struct Rpc {
    authorization: Authorization,
    pub(super) raft: MetaRaft,
    pub(super) staged: Arc<IncomingSnapshots>,
    protocol: Arc<RwLock<()>>,
    machine: RedbStateMachine,
    rpc_timeout: Duration,
    max_command_bytes: usize,
    lease_clock: Arc<lease::LeaderClock>,
    admin: Arc<admin::Admin>,
}

impl Rpc {
    pub(super) fn authorization(&self) -> Authorization {
        self.authorization.clone()
    }
}

#[tonic::async_trait]
impl MetaRpc for Rpc {
    async fn append_entries(&self, req: Request<Payload>) -> Result<Response<Payload>, Status> {
        let sender = self.authorization.raft_sender(&req)?;
        let append: AppendEntriesRequest<TypeConfig> = decode_request(&req.get_ref().data)?;
        verify_vote_sender(sender, &append.vote)?;
        let leader_has_commit = append.leader_commit.is_some();
        let result = handle_append_entries(&self.raft, &self.protocol, append)
            .await
            .map_err(raft_status)?;
        if matches!(result, Err(AppendError::Conflict { .. }))
            && leader_has_commit
            && self
                .raft
                .metrics()
                .borrow_watched()
                .last_log_index
                .is_none()
        {
            return Err(super::network::snapshot_required());
        }
        let result: StreamAppendResult<TypeConfig> = result.map_err(Into::into);
        encode(&result).map(Response::new)
    }

    async fn vote(&self, req: Request<Payload>) -> Result<Response<Payload>, Status> {
        let sender = self.authorization.raft_sender(&req)?;
        let vote: VoteRequest<TypeConfig> = decode_request(&req.get_ref().data)?;
        verify_vote_sender(sender, &vote.vote)?;
        let result = handle_vote(&self.raft, vote).await.map_err(raft_status)?;
        encode(&result).map(Response::new)
    }

    async fn pre_vote(&self, req: Request<Payload>) -> Result<Response<Payload>, Status> {
        let sender = self.authorization.raft_sender(&req)?;
        let vote: VoteRequest<TypeConfig> = decode_request(&req.get_ref().data)?;
        verify_vote_sender(sender, &vote.vote)?;
        let result = handle_pre_vote(&self.raft, vote)
            .await
            .map_err(raft_status)?;
        encode(&result).map(Response::new)
    }

    async fn forward(&self, req: Request<Payload>) -> Result<Response<Payload>, Status> {
        self.authorization.member(&req)?;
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
            .await
            .map(|result| result.map_err(redact_meta_error))
            .map_err(redact_write_failure),
        )
        .map(Response::new)
    }

    async fn read_index(
        &self,
        req: Request<ReadIndexRequest>,
    ) -> Result<Response<Payload>, Status> {
        self.authorization.member(&req)?;
        let result = read_index(&self.raft, self.rpc_timeout)
            .await
            .map_err(|error| redact_meta_error(error.into_meta_error()));
        encode(&result).map(Response::new)
    }

    async fn admin(&self, req: Request<Payload>) -> Result<Response<Payload>, Status> {
        let peer = self.authorization.member(&req)?.peer.clone();
        self.admin
            .serve(
                &self.raft,
                &self.protocol,
                self.max_command_bytes,
                Instant::now() + self.rpc_timeout,
                req.into_inner(),
                &peer,
            )
            .await
    }

    async fn probe(&self, req: Request<ProbeRequest>) -> Result<Response<ProbeResponse>, Status> {
        // Before the first commit a new learner can prove its endpoint to an
        // allowlisted enrolling leader that has no binding in local membership yet.
        if self
            .raft
            .metrics()
            .borrow_watched()
            .committed_membership_config
            .log_id()
            .is_none()
        {
            self.authorization.raft_sender(&req)?;
        } else {
            self.authorization.member(&req)?;
        }
        let node_id = *self.raft.node_id();
        Ok(Response::new(ProbeResponse { node_id }))
    }

    type InstallSnapshotStream = futures::stream::BoxStream<'static, Result<SnapshotReply, Status>>;

    async fn install_snapshot(
        &self,
        req: Request<Streaming<SnapshotFrame>>,
    ) -> Result<Response<Self::InstallSnapshotStream>, Status> {
        let sender = self.authorization.raft_sender(&req)?.clone();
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
        verify_vote_sender(&sender, &vote)?;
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
                StageError::TooLarge => super::network::snapshot_too_large(),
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
        let authorization = self.authorization();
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

            authorization.authorize_raft_sender(&sender)?;
            let installed = handle_install_snapshot(
                &raft,
                &state,
                &protocol,
                vote,
                SnapshotOf::<TypeConfig, _> { meta, snapshot },
                metadata,
                budget,
            )
            .await
            .map_err(SnapshotInstallError::into_status)?;
            drop(staged);
            Ok(SnapshotReply {
                reply: Some(Reply::Installed(encode(&installed)?.data)),
            })
        };
        let replies = stream::iter([Ok(resume)]).chain(stream::once(transfer));
        Ok(Response::new(replies.boxed()))
    }
}

#[derive(Debug, thiserror::Error)]
pub(super) enum SnapshotInstallError {
    #[error("snapshot conflicts with committed logs")]
    CommittedConflict,
    #[error("waiting to hand off snapshot")]
    Deadline,
    #[error(transparent)]
    State(io::Error),
    #[error("{0}")]
    Raft(String),
}

impl SnapshotInstallError {
    fn raft(error: impl std::fmt::Display) -> Self {
        Self::Raft(error.to_string())
    }

    fn into_status(self) -> Status {
        match self {
            Self::CommittedConflict => Status::invalid_argument(self.to_string()),
            Self::Deadline => Status::deadline_exceeded(self.to_string()),
            Self::State(error) => snapshot_status(error),
            Self::Raft(error) => raft_status(error),
        }
    }
}

pub(super) async fn handle_install_snapshot(
    raft: &MetaRaft,
    state: &RedbStateMachine,
    protocol: &Arc<RwLock<()>>,
    vote: VoteOf<TypeConfig>,
    mut snapshot: SnapshotOf<TypeConfig, SnapshotData>,
    metadata: StateMeta,
    budget: Duration,
) -> Result<SnapshotResponse<TypeConfig>, SnapshotInstallError> {
    let handoff = snapshot_handoff(raft, state, protocol, metadata, budget).await?;
    // OpenRaft's public future waits for durability. Give the guard to the
    // queued snapshot so the worker can release it on entry, or the core
    // can release it by discarding an unnecessary snapshot.
    snapshot.snapshot = snapshot.snapshot.with_handoff(handoff);
    raft.install_full_snapshot(vote, snapshot)
        .await
        .map_err(SnapshotInstallError::raft)
}

async fn snapshot_handoff(
    raft: &MetaRaft,
    state: &RedbStateMachine,
    protocol: &Arc<RwLock<()>>,
    metadata: StateMeta,
    budget: Duration,
) -> Result<OwnedRwLockWriteGuard<()>, SnapshotInstallError> {
    let last = metadata.snapshot_meta().last_log_id;
    let metadata = Arc::new(metadata);
    timeout(budget, async {
        loop {
            let committed = raft
                .with_raft_state(|state| state.local_committed().copied())
                .await
                .map_err(SnapshotInstallError::raft)?;
            if let (Some(last), Some(committed)) = (last, committed) {
                if last.index.cmp(&committed.index) != last.cmp(&committed) {
                    return Err(SnapshotInstallError::CommittedConflict);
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
                .map_err(SnapshotInstallError::raft)?;
            if last > committed {
                let state = state.clone();
                let metadata = Arc::clone(&metadata);
                blocking(move || state.check_snapshot_state(&metadata))
                    .await
                    .map_err(SnapshotInstallError::State)?;
            }

            let guard = Arc::clone(protocol).write_owned().await;
            let current = raft
                .with_raft_state(|state| state.local_committed().copied())
                .await
                .map_err(SnapshotInstallError::raft)?;
            if current == committed {
                return Ok(guard);
            }
            // An append advanced the prefix during preflight. Recheck off-lock.
        }
    })
    .await
    .map_err(|_| SnapshotInstallError::Deadline)?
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
            tracing::debug!(%error, "invalid MetaStore snapshot");
            Status::invalid_argument("invalid snapshot data")
        }
        _ => raft_status(error),
    }
}

fn raft_status(error: impl std::fmt::Display) -> Status {
    tracing::warn!(%error, "MetaStore Raft or snapshot operation failed");
    Status::unavailable("metadata operation unavailable")
}

#[cfg(test)]
mod tests;
