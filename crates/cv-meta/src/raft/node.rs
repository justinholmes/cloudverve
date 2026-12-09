use std::{collections::BTreeSet, io, net::SocketAddr, sync::Arc, thread, time::Duration};

use cv_fabric::{
    authorize_peer, peer_certificates,
    service::{AuthorizedService, ServiceAuthError},
    CredentialKind, PeerIdentity, ServerBinding,
};
use futures::{stream, Stream, StreamExt};
use openraft::{
    async_runtime::watch::WatchReceiver,
    entry::RaftEntry,
    errors::{ClientWriteError, ForwardToLeader, InitializeError, RaftError},
    impls::ProgressResponder,
    raft::{
        AppendEntriesRequest, AppendError, AppendResult, ReadPolicy, SnapshotResponse,
        StreamAppendResult, VoteRequest, VoteResponse,
    },
    storage::{IOFlushed, RaftLogStorage, RaftStateMachine},
    type_config::alias::{
        CommittedLeaderIdOf, EntryOf, LeaderIdOf, LogIdOf, SnapshotMetaOf, SnapshotOf, VoteOf,
    },
    vote::RaftLeaderId,
    Config, LinearizerOption, Membership, Raft, RaftLogReader, RaftMetrics, SnapshotPolicy,
};
use rustls::{
    pki_types::{CertificateDer, UnixTime},
    server::{danger::ClientCertVerifier, WebPkiClientVerifier},
};
use std::collections::BTreeMap;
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
    admin, blocking,
    cluster_identity::ClusterIdentity,
    lease,
    network::{
        claimed_sender, decode_request, encode, matches_cluster, redact_meta_error,
        redact_write_failure, snapshot_id, unavailable, verify_target, Network, WriteAttempt,
        WriteFailure, APPEND_OVERHEAD, SNAPSHOT_CHUNK_BYTES,
    },
    rpc::{
        meta_rpc_server::MetaRpc, snapshot_frame::Frame, snapshot_reply::Reply, Payload,
        ProbeRequest, ProbeResponse, ReadIndexRequest, SnapshotFrame, SnapshotReply,
    },
    server::{self, Connection, Connections},
    service_identity::{ForwardError, MetaCall, MetaServiceIdentity, ServiceSlot},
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
    pub(crate) services: Arc<ServiceSlot>,
    pub(crate) cluster_digest: [u8; 32],
    pub(crate) assignment_id: String,
    stop: Option<oneshot::Sender<()>>,
    worker: Option<thread::JoinHandle<Result<(), MetaError>>>,
    runtime: Handle,
    #[cfg(any(test, debug_assertions))]
    log: Option<RedbLogStore>,
}

impl Node {
    pub(crate) async fn local_service_call(
        &self,
        service: &MetaServiceIdentity,
        call: &MetaCall,
    ) -> Result<AuthorizedService, MetaError> {
        let evidence = service.authorize_local(call).await.map_err(service_error)?;
        let metrics = self.raft.metrics();
        let current = metrics.borrow_watched();
        if current
            .committed_membership_config
            .get_node(&call.sender)
            .is_none_or(|node| node.node_id != evidence.caller().instance().node_id)
        {
            return Err(service_error(ServiceAuthError::Denied));
        }
        Ok(evidence)
    }

    pub(crate) async fn local_forward(
        &self,
        service: Option<&MetaServiceIdentity>,
        command: Command,
        until: Instant,
    ) -> WriteAttempt {
        let Some(service) = service else {
            if self.services.requires_service() {
                return Ok(Err(unavailable("metadata service identity is unavailable")));
            }
            return write(
                &self.raft,
                &self.state,
                &self.protocol,
                &self.lease_clock,
                command,
                until,
            )
            .await;
        };
        let leader = wait_for_applied_leader(&self.raft, until).await?;
        let request = match service
            .local_forward_call(*self.raft.node_id(), command)
            .await
        {
            Ok(request) => request,
            Err(error) => return Ok(Err(service_error(error))),
        };
        let evidence = match self.local_service_call(service, &request).await {
            Ok(evidence) => evidence,
            Err(error) => return Ok(Err(error)),
        };
        let mut command = match service.fence_forward(&evidence, request).await {
            Ok(command) => command,
            Err(ForwardError::Authorization(error)) => return Ok(Err(service_error(error))),
            Err(ForwardError::ReRegistrationRequired) => {
                return Ok(Err(MetaError::ReRegistrationRequired));
            }
        };
        if let Err(error) = command.check_size(self.max_command_bytes) {
            return Ok(Err(error));
        }
        write_as_leader(&self.raft, &self.protocol, leader, until, || {
            lease::stamp_time(&self.state, &self.lease_clock, leader, &mut command)?;
            Ok(command)
        })
        .await
    }

    pub(crate) async fn start(
        config: &MetaConfig,
        listener: TcpListener,
        lease_clock: lease::LeaderClock,
    ) -> Result<Self, MetaError> {
        let address = listener.local_addr().map_err(unavailable)?;
        let listener = listener.into_std().map_err(unavailable)?;
        let handshake_limit = config.max_connections.min(32);
        let incoming = move |server_tls, connections, timeout| {
            let listener = TcpListener::from_std(listener).map_err(unavailable)?;
            Ok(tcp_incoming(
                listener,
                server_tls,
                connections,
                timeout,
                handshake_limit,
            ))
        };
        Self::start_inner(config, address, incoming, lease_clock).await
    }

    #[cfg(test)]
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
        Self::start_inner(config, address, incoming, lease::LeaderClock::default()).await
    }

    async fn start_inner<T, I>(
        config: &MetaConfig,
        address: SocketAddr,
        incoming: impl FnOnce(Arc<rustls::ServerConfig>, Arc<Connections<T>>, Duration) -> Result<I, MetaError>
            + Send
            + 'static,
        lease_clock: lease::LeaderClock,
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
                    lease_clock,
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
        lease_clock: lease::LeaderClock,
    ) -> Result<(), MetaError>
    where
        T: Connected + AsyncRead + AsyncWrite + Unpin + Send + 'static,
        I: Stream<Item = io::Result<Connection<T>>> + Send + 'static,
    {
        let rpc_timeout = Duration::from_millis(config.rpc_timeout_ms);
        let configured_cluster = ClusterIdentity::from_config(&config)?;
        let config_for_disk = config.clone();
        let (mut log, mut state, (server_tls, client_tls), staged) = blocking(move || {
            let cfg = config_for_disk;
            let tls = tls::configs_with_clients(&cfg.tls, cfg.service_client_ca.as_deref())?;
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
        let has_applied_state = state
            .applied_state()
            .await
            .map_err(|error| MetaError::Storage(error.to_string()))?
            .0
            .is_some();
        let bootstrap = if configured_cluster
            .initial_members
            .contains_key(&config.node_id)
            && !has_applied_state
            && log
                .get_log_state()
                .await
                .map_err(storage_error)?
                .last_log_id
                .is_none()
        {
            let membership = Membership::from(config.peers.clone());
            if !configured_cluster.matches(&membership) {
                return Err(MetaError::InvalidArgument(
                    "initial Raft peers must match durable initial_members".into(),
                ));
            }
            Some(membership)
        } else {
            None
        };
        let cluster = {
            let log = log.clone();
            Arc::new(
                blocking(move || log.open_cluster(configured_cluster, has_applied_state))
                    .await
                    .map_err(storage_error)?,
            )
        };
        let had_vote = log.read_vote().await.map_err(storage_error)?.is_some();
        if let Some(membership) = bootstrap.as_ref().filter(|_| had_vote) {
            if log.read_committed().await.map_err(storage_error)?.is_some() {
                return Err(MetaError::Storage(
                    "committed Raft history is missing".into(),
                ));
            }
            // Recover a voter left with a vote and no genesis by an interrupted bootstrap.
            // Keep the stored vote and let the elected leader commit the membership.
            let initial_leader = LeaderIdOf::<TypeConfig>::new(0, config.node_id);
            let genesis = LogIdOf::<TypeConfig>::new(initial_leader.to_committed(), 0);
            let entry = EntryOf::<TypeConfig>::new_membership(genesis, membership.clone());
            log.append([entry], IOFlushed::noop())
                .await
                .map_err(storage_error)?;
        }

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
        let services = Arc::new(ServiceSlot::new(config.service_client_ca.is_some()));
        let roots = cv_tls::load_roots(&config.tls.ca).map_err(unavailable)?;
        let peers = PeerCredentials::new(&config).map_err(unavailable)?;
        let assignment_id = peers.probe.assignment_id.clone();
        let network = Network::new(
            client_tls,
            config.node_id,
            rpc_timeout,
            connect_timeout,
            config.max_rpc_message_bytes,
            cluster.digest,
        )
        .with_snapshots(&snapshots)
        .with_service_identity(config.peer_assignments.clone(), roots, services.clone());
        let local_log = log.clone();
        let raft = Raft::new(
            config.node_id,
            Arc::new(raft_config),
            network.clone(),
            log,
            state.clone(),
        )
        .await
        .map_err(unavailable)?;
        if let Some(membership) = bootstrap {
            let result = timeout(rpc_timeout, initialize(&raft, &local_log, membership))
                .await
                .map_err(unavailable)
                .and_then(|result| result);
            if let Err(error) = result {
                raft.try_shutdown().await.map_err(unavailable)?;
                return Err(error);
            }
        }

        let protocol = Arc::new(RwLock::new(()));
        let lease_clock = Arc::new(lease_clock);
        let admin = Arc::new(admin::Admin::new(
            network.clone(),
            config.admin_identities.clone(),
        ));
        let rpc = Rpc {
            authorization: Authorization::new(
                raft.clone(),
                cluster.clone(),
                config.peer_identities.clone(),
                had_vote,
                peers,
            ),
            services: services.clone(),
            raft: raft.clone(),
            machine: state.clone(),
            rpc_timeout,
            max_command_bytes: config.max_command_bytes,
            staged,
            protocol: Arc::clone(&protocol),
            lease_clock: Arc::clone(&lease_clock),
            admin: Arc::clone(&admin),
            #[cfg(test)]
            test_append_delay_ms: Arc::clone(&network.test_append_delay_ms),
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
        let membership_recovery = tokio::spawn({
            let (raft, protocol, admin) = (raft.clone(), protocol.clone(), admin.clone());
            let limit = config.max_command_bytes;
            async move {
                admin
                    .recover_joint(&raft, &protocol, limit, rpc_timeout)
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
            services,
            cluster_digest: cluster.digest,
            assignment_id,
            stop: None,
            worker: None,
            runtime: Handle::current(),
            #[cfg(any(test, debug_assertions))]
            log: Some(local_log),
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
        membership_recovery.abort();
        let (lease_result, compaction_result, recovery_result) =
            tokio::join!(lease_expiry, compaction, membership_recovery);
        match server {
            Ok(result) => result,
            Err(error) => {
                raft.try_shutdown().await.map_err(unavailable)?;
                Err(unavailable(error))
            }
        }?;
        for result in [lease_result, compaction_result, recovery_result] {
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

async fn initialize(
    raft: &MetaRaft,
    log: &RedbLogStore,
    membership: Membership<u64, MemberNode>,
) -> Result<(), MetaError> {
    match raft.initialize(membership.clone()).await {
        Ok(()) => Ok(()),
        Err(error @ RaftError::APIError(InitializeError::NotAllowed(_))) => {
            let genesis = log
                .clone()
                .try_get_log_entries(0..1)
                .await
                .map_err(storage_error)?;
            if genesis.first().and_then(RaftEntry::get_membership) == Some(membership) {
                return Ok(());
            }
            Err(unavailable(error))
        }
        Err(error) => Err(unavailable(error)),
    }
}

fn storage_error(error: io::Error) -> MetaError {
    MetaError::Storage(error.to_string())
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

pub(super) fn service_error(error: ServiceAuthError) -> MetaError {
    match error {
        ServiceAuthError::Unavailable => unavailable("metadata service authorization unavailable"),
        _ => MetaError::PermissionDenied("fabric request denied".into()),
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

struct PeerCredentials {
    authority: Arc<dyn ClientCertVerifier>,
    bindings: BTreeMap<String, String>,
    bootstrap_members: BTreeMap<u64, String>,
    probe_members: BTreeMap<u64, String>,
    probe: ProbeResponse,
}

impl PeerCredentials {
    fn new(config: &MetaConfig) -> io::Result<Self> {
        let certs = cv_tls::load_cert_chain(&config.tls.cert)?;
        let peer = PeerIdentity::from_leaf(&certs[0])
            .filter(|peer| peer.kind() == CredentialKind::MetaPeer)
            .ok_or_else(|| io::Error::other("invalid local meta-peer certificate"))?;
        let binding = ServerBinding::from_leaf(&certs[0])
            .filter(|binding| binding.component == "meta-peer")
            .ok_or_else(|| {
                io::Error::other("local meta-peer certificate requires a signed assignment")
            })?;
        if config
            .initial_members
            .get(&config.node_id)
            .is_some_and(|node| node != peer.node_id())
        {
            return Err(io::Error::other(
                "local meta-peer node ID does not match configuration",
            ));
        }
        if config.peer_assignments.get(peer.node_id()) != Some(&binding.assignment_id) {
            return Err(io::Error::other(
                "local meta-peer assignment does not match configuration",
            ));
        }
        let roots = cv_tls::load_roots(&config.tls.ca)?;
        let authority = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .build()
        .map_err(io::Error::other)?;
        let mut seen = BTreeSet::new();
        for (id, node) in &config.probe_members {
            if !seen.insert(node)
                || !config.peer_identities.contains(node)
                || !config.peer_assignments.contains_key(node)
                || config
                    .initial_members
                    .get(id)
                    .is_some_and(|initial| initial != node)
                || config
                    .peers
                    .get(id)
                    .is_some_and(|peer| peer.node_id != *node)
            {
                return Err(io::Error::other("invalid configured Probe peer binding"));
            }
        }
        Ok(Self {
            authority,
            bindings: config.peer_assignments.clone(),
            probe_members: config.probe_members.clone(),
            bootstrap_members: config
                .peers
                .iter()
                .map(|(&id, member)| (id, member.node_id.clone()))
                .chain(config.initial_members.clone())
                .collect(),
            probe: ProbeResponse {
                node_id: peer.node_id().into(),
                raft_id: config.node_id,
                credential_kind: "meta-peer".into(),
                assignment_id: binding.assignment_id,
            },
        })
    }
}

#[derive(Clone)]
pub(super) struct Authorization {
    raft: MetaRaft,
    cluster: Arc<ClusterIdentity>,
    peer_identities: Arc<BTreeSet<String>>,
    had_vote: bool,
    peers: Arc<PeerCredentials>,
}

#[derive(Clone)]
struct AuthenticatedSender {
    id: u64,
    peer: PeerIdentity,
    chain: Arc<Vec<CertificateDer<'static>>>,
}

enum RaftBinding {
    Bound,
    Unbound,
}

impl Authorization {
    fn new(
        raft: MetaRaft,
        cluster: Arc<ClusterIdentity>,
        peer_identities: BTreeSet<String>,
        had_vote: bool,
        peers: PeerCredentials,
    ) -> Self {
        Self {
            raft,
            cluster,
            peer_identities: Arc::new(peer_identities),
            had_vote,
            peers: Arc::new(peers),
        }
    }

    #[allow(clippy::result_large_err)]
    pub(super) fn authenticate<T>(&self, request: &mut Request<T>) -> Result<(), Status> {
        verify_target(request, *self.raft.node_id())?;
        let peer = PeerIdentity::from_request(request)?;
        if !matches_cluster(request, &self.cluster.digest) {
            return Err(Status::permission_denied("Raft cluster digest mismatch"));
        }
        let sender = AuthenticatedSender {
            id: claimed_sender(request)?,
            peer,
            chain: peer_certificates(request).ok_or(ServiceAuthError::InvalidCredentials)?,
        };
        request.extensions_mut().insert(sender);
        Ok(())
    }

    #[allow(clippy::result_large_err)]
    fn committed_member(&self, sender: &AuthenticatedSender) -> Result<(), Status> {
        let metrics = self.raft.metrics();
        let current = metrics.borrow_watched();
        let committed = &current.committed_membership_config;
        let node = committed
            .log_id()
            .and_then(|_| committed.get_node(&sender.id));
        authorize_peer(&sender.peer, node.map(|node| node.node_id.as_str()))
    }

    #[allow(clippy::result_large_err)]
    fn require_peer(&self, sender: &AuthenticatedSender) -> Result<(), Status> {
        sender.peer.require_kind(CredentialKind::MetaPeer)?;
        let [leaf, intermediates @ ..] = sender.chain.as_slice() else {
            return Err(ServiceAuthError::InvalidCredentials.into());
        };
        let binding = ServerBinding::from_leaf(leaf).ok_or(ServiceAuthError::InvalidCredentials)?;
        if !self.peer_identities.contains(sender.peer.node_id()) {
            return Err(ServiceAuthError::Denied.into());
        }
        if binding.component != "meta-peer"
            || self.peers.bindings.get(sender.peer.node_id()) != Some(&binding.assignment_id)
            || self
                .peers
                .authority
                .verify_client_cert(leaf, intermediates, UnixTime::now())
                .is_err()
        {
            return Err(ServiceAuthError::InvalidCredentials.into());
        }
        Ok(())
    }

    #[allow(clippy::result_large_err)]
    fn require_voter(&self, sender: &AuthenticatedSender) -> Result<(), Status> {
        let metrics = self.raft.metrics();
        let current = metrics.borrow_watched();
        let committed = &current.committed_membership_config;
        let eligible = if committed.log_id().is_some() {
            committed.voter_ids().any(|id| id == sender.id)
        } else {
            self.cluster
                .initial_members
                .get(&sender.id)
                .is_some_and(|node| node == sender.peer.node_id())
        };
        if !eligible {
            return Err(ServiceAuthError::Denied.into());
        }
        Ok(())
    }

    async fn raft_sender<'a, T>(
        &self,
        request: &'a Request<T>,
    ) -> Result<&'a AuthenticatedSender, Status> {
        let sender = authenticated_sender(request)?;
        self.authorize_raft_sender(sender).await?;
        Ok(sender)
    }

    async fn authorize_raft_sender(
        &self,
        sender: &AuthenticatedSender,
    ) -> Result<RaftBinding, Status> {
        self.require_peer(sender)?;
        let binding = self.raft_binding(sender)?;
        if matches!(binding, RaftBinding::Unbound) && !self.pristine().await? {
            return Err(Status::permission_denied(
                "Raft peer requires a membership binding",
            ));
        }
        Ok(binding)
    }

    async fn pristine(&self) -> Result<bool, Status> {
        if self.had_vote {
            return Ok(false);
        }
        let initial_vote = VoteOf::<TypeConfig>::new(0, *self.raft.node_id());
        self.raft
            .with_raft_state(move |state| {
                state.log_ids.last().is_none()
                    && state.membership_state.effective().log_id().is_none()
                    && state.membership_state.committed().log_id().is_none()
                    && *state.vote_ref() == initial_vote
            })
            .await
            .map_err(raft_status)
    }

    fn initialized(&self, metrics: &RaftMetrics<TypeConfig>) -> bool {
        self.had_vote
            || metrics.last_log_index.is_some()
            || metrics.committed_membership_config.log_id().is_some()
            || metrics.membership_config.log_id().is_some()
            || metrics.current_term != 0
            || metrics.vote != VoteOf::<TypeConfig>::new(0, metrics.id)
    }

    #[allow(clippy::result_large_err)]
    fn raft_binding(&self, sender: &AuthenticatedSender) -> Result<RaftBinding, Status> {
        let identity = sender.peer.node_id();
        if !self.peer_identities.contains(identity) {
            tracing::debug!(
                receiver = *self.raft.node_id(),
                sender = sender.id,
                peer = identity,
                "Rejected Raft peer outside the allowlist"
            );
            return Err(Status::permission_denied("Raft peer is not allowlisted"));
        }
        let metrics = self.raft.metrics();
        let current = metrics.borrow_watched();
        let committed = current.committed_membership_config.get_node(&sender.id);
        let appended = current.membership_config.get_node(&sender.id);
        let denied = |reason| {
            tracing::debug!(
                receiver = current.id,
                sender = sender.id,
                peer = identity,
                vote = %current.vote,
                last_log = ?current.last_log_index,
                reason,
                "Rejected Raft peer"
            );
            Status::permission_denied("Raft peer is not authorized")
        };
        if [committed, appended]
            .into_iter()
            .flatten()
            .any(|member| member.node_id != identity)
        {
            return Err(denied("conflicting membership binding"));
        }
        if committed.is_some() || appended.is_some() {
            return Ok(RaftBinding::Bound);
        }
        if current.committed_membership_config.log_id().is_none() {
            if let Some(expected) = self.cluster.initial_members.get(&sender.id) {
                authorize_peer(&sender.peer, Some(expected))?;
                return Ok(RaftBinding::Bound);
            }
        }
        if self.initialized(&current) {
            return Err(denied("missing local membership binding"));
        }
        if self
            .cluster
            .initial_members
            .values()
            .any(|member| member == identity)
        {
            return Err(denied("node identity is bound to another initial Raft ID"));
        }
        Ok(RaftBinding::Unbound)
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
    services: Arc<ServiceSlot>,
    authorization: Authorization,
    pub(super) raft: MetaRaft,
    pub(super) staged: Arc<IncomingSnapshots>,
    protocol: Arc<RwLock<()>>,
    machine: RedbStateMachine,
    rpc_timeout: Duration,
    max_command_bytes: usize,
    lease_clock: Arc<lease::LeaderClock>,
    admin: Arc<admin::Admin>,
    #[cfg(test)]
    test_append_delay_ms: Arc<std::sync::atomic::AtomicU64>,
}

impl Rpc {
    pub(super) fn authorization(&self) -> Authorization {
        self.authorization.clone()
    }
    #[allow(clippy::result_large_err)]
    fn service_sender<T>(&self, request: &Request<T>) -> Result<u64, Status> {
        let sender = authenticated_sender(request)?;
        self.authorization.committed_member(sender)?;
        if sender.peer.kind() != CredentialKind::Node {
            return Err(ServiceAuthError::InvalidCredentials.into());
        }
        let [leaf, issuers @ ..] = sender.chain.as_slice() else {
            return Err(ServiceAuthError::InvalidCredentials.into());
        };
        if self
            .authorization
            .peers
            .authority
            .verify_client_cert(leaf, issuers, UnixTime::now())
            .is_ok()
        {
            return Err(ServiceAuthError::Denied.into());
        }
        Ok(sender.id)
    }

    async fn service_call(
        &self,
        request: &Request<MetaCall>,
        service: &MetaServiceIdentity,
    ) -> Result<AuthorizedService, Status> {
        Ok(service.authorize(request).await?)
    }
}

#[tonic::async_trait]
impl MetaRpc for Rpc {
    async fn append_entries(&self, req: Request<Payload>) -> Result<Response<Payload>, Status> {
        let sender = authenticated_sender(&req)?;
        let unbound = matches!(
            self.authorization.authorize_raft_sender(sender).await?,
            RaftBinding::Unbound
        );
        let append: AppendEntriesRequest<TypeConfig> = decode_request(&req.get_ref().data)?;
        verify_vote_sender(sender, &append.vote)?;
        #[cfg(test)]
        {
            let delay_ms = self
                .test_append_delay_ms
                .load(std::sync::atomic::Ordering::Relaxed);
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
        }
        let leader_has_commit = append.leader_commit.is_some();
        // An empty learner cannot match a committed prefix. Request the snapshot
        // before recording the leader's vote, while the learner is still pristine.
        let needs_first_log = unbound
            || (!self
                .authorization
                .cluster
                .initial_members
                .contains_key(self.raft.node_id())
                && self
                    .raft
                    .metrics()
                    .borrow_watched()
                    .last_log_index
                    .is_none());
        if leader_has_commit && append.prev_log_id.is_some() && needs_first_log {
            tracing::debug!(
                receiver = *self.raft.node_id(),
                sender = sender.id,
                prev_log = ?append.prev_log_id,
                "Requesting a snapshot for an empty Raft learner"
            );
            return Err(super::network::snapshot_required());
        }
        // OpenRaft persists the vote even for an empty heartbeat or a log conflict.
        // An unbound learner must stay pristine until it receives a log or snapshot.
        if needs_first_log && (append.entries.is_empty() || append.prev_log_id.is_some()) {
            tracing::debug!(
                receiver = *self.raft.node_id(),
                sender = sender.id,
                vote = %append.vote,
                prev_log = ?append.prev_log_id,
                leader_commit = ?append.leader_commit,
                "Declined Raft append before the learner received its first log"
            );
            return Err(Status::failed_precondition(
                "Raft learner requires an initial log or snapshot",
            ));
        }
        if let Some(first) = append
            .entries
            .first()
            .filter(|entry| entry.log_id.index == 0)
        {
            let matches_initial = first
                .get_membership()
                .is_some_and(|membership| self.authorization.cluster.matches(&membership));
            if !matches_initial {
                return Err(Status::permission_denied(
                    "first Raft log entry does not match durable initial_members",
                ));
            }
        }
        let result = if unbound {
            // Only one unbound append or snapshot may consume the pristine state.
            let _protocol = self.protocol.write().await;
            self.authorization.authorize_raft_sender(sender).await?;
            self.raft.append_entries(append).await
        } else {
            handle_append_entries(&self.raft, &self.protocol, append).await
        }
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
        let sender = authenticated_sender(&req)?;
        if matches!(
            self.authorization.authorize_raft_sender(sender).await?,
            RaftBinding::Unbound
        ) {
            return Err(Status::permission_denied(
                "Raft vote requires a local membership binding",
            ));
        }
        self.authorization.require_voter(sender)?;
        let vote: VoteRequest<TypeConfig> = decode_request(&req.get_ref().data)?;
        verify_vote_sender(sender, &vote.vote)?;
        let result = handle_vote(&self.raft, vote).await.map_err(raft_status)?;
        encode(&result).map(Response::new)
    }

    async fn pre_vote(&self, req: Request<Payload>) -> Result<Response<Payload>, Status> {
        let sender = self.authorization.raft_sender(&req).await?;
        self.authorization.require_voter(sender)?;
        let vote: VoteRequest<TypeConfig> = decode_request(&req.get_ref().data)?;
        verify_vote_sender(sender, &vote.vote)?;
        let result = handle_pre_vote(&self.raft, vote)
            .await
            .map_err(raft_status)?;
        encode(&result).map(Response::new)
    }

    async fn forward(&self, req: Request<Payload>) -> Result<Response<Payload>, Status> {
        let sender = self.service_sender(&req)?;
        let service = self.services.get()?;
        service.check_credentials(&req).await?;
        if req.get_ref().data.len() > self.max_command_bytes {
            let result: WriteAttempt = Ok(Err(MetaError::TooLarge));
            return encode(&result).map(Response::new);
        }
        let data = &req.get_ref().data;
        let (tag, _) = postcard::take_from_bytes::<u32>(data)
            .map_err(|_| Status::invalid_argument("invalid Forward command"))?;
        if tag == crate::command::AUTHORIZED_COMMAND_TAG {
            let result: WriteAttempt = Ok(Err(MetaError::InvalidArgument(
                "Authorized is an internal Raft command".into(),
            )));
            return encode(&result).map(Response::new);
        }
        let command: Command = crate::command::with_forward_decode_budget(|| decode_request(data))?;
        if let Err(error) = command.validate_client() {
            let result: WriteAttempt = Ok(Err(error));
            return encode(&result).map(Response::new);
        }
        let delegation = service.delegation(&req).await?;
        let request = req.map(|_| MetaCall::forward(sender, command, delegation));
        let until = Instant::now() + self.rpc_timeout;
        let leader = wait_for_applied_leader(&self.raft, until)
            .await
            .map_err(|_| ServiceAuthError::Unavailable)?;
        let evidence = self.service_call(&request, &service).await?;
        let mut command = match service.fence_forward(&evidence, request.into_inner()).await {
            Ok(command) => command,
            Err(ForwardError::Authorization(error)) => return Err(error.into()),
            Err(ForwardError::ReRegistrationRequired) => {
                let result: WriteAttempt = Ok(Err(MetaError::ReRegistrationRequired));
                return encode(&result).map(Response::new);
            }
        };
        command
            .check_size(self.max_command_bytes)
            .map_err(|_| Status::resource_exhausted("metadata request exceeds its budget"))?;
        let result = write_as_leader(&self.raft, &self.protocol, leader, until, || {
            lease::stamp_time(&self.machine, &self.lease_clock, leader, &mut command)?;
            Ok(command)
        })
        .await;
        encode(
            &result
                .map(|value| value.map_err(redact_meta_error))
                .map_err(redact_write_failure),
        )
        .map(Response::new)
    }

    async fn read_index(
        &self,
        req: Request<ReadIndexRequest>,
    ) -> Result<Response<Payload>, Status> {
        let sender = self.service_sender(&req)?;
        let service = self.services.get()?;
        let req = req.map(|_| MetaCall::read_index(sender));
        self.service_call(&req, &service).await?;
        let result = read_index(&self.raft, self.rpc_timeout)
            .await
            .map_err(|error| redact_meta_error(error.into_meta_error()));
        self.authorization
            .committed_member(authenticated_sender(&req)?)?;
        encode(&result).map(Response::new)
    }

    async fn admin(&self, req: Request<Payload>) -> Result<Response<Payload>, Status> {
        let sender = self.service_sender(&req)?;
        let service = self.services.get()?;
        service.check_credentials(&req).await?;
        if req.get_ref().data.len() > self.max_command_bytes {
            return Err(Status::resource_exhausted(
                "metadata request exceeds its budget",
            ));
        }
        let action: admin::AdminRequest = decode_request(&req.get_ref().data)?;
        let request = req.map(|_| MetaCall::admin(sender, action));
        let evidence = self.service_call(&request, &service).await?;
        let action = request
            .into_inner()
            .into_admin()
            .ok_or(ServiceAuthError::Denied)?;
        if !self
            .admin
            .permits_network(&action, &evidence.caller().instance().node_id)
        {
            return Err(Status::permission_denied(
                "membership mutation requires operator authorization",
            ));
        }
        let until = (Instant::now() + self.rpc_timeout).min(evidence.valid_until());
        let result = self
            .admin
            .execute(
                &self.raft,
                &self.protocol,
                self.max_command_bytes,
                until,
                &action,
                Some(admin::AdminAuthorization {
                    machine: &self.machine,
                    evidence: &evidence,
                    sender,
                }),
            )
            .await;
        encode(
            &result
                .map(|value| value.map_err(redact_meta_error))
                .map_err(redact_write_failure),
        )
        .map(Response::new)
    }

    async fn probe(&self, req: Request<ProbeRequest>) -> Result<Response<ProbeResponse>, Status> {
        let sender = authenticated_sender(&req)?;
        self.authorization.require_peer(sender)?;
        let metrics = self.raft.metrics();
        let current = metrics.borrow_watched();
        let committed = &current.committed_membership_config;
        let known = if committed.log_id().is_some() {
            committed
                .get_node(&sender.id)
                .map(|member| member.node_id.as_str())
        } else if !self.authorization.initialized(&current) {
            self.authorization
                .peers
                .bootstrap_members
                .get(&sender.id)
                .map(String::as_str)
        } else {
            None
        };
        let known = known.or_else(|| {
            self.authorization
                .peers
                .probe_members
                .get(&sender.id)
                .map(String::as_str)
        });
        authorize_peer(&sender.peer, known)?;
        Ok(Response::new(self.authorization.peers.probe.clone()))
    }

    type InstallSnapshotStream = futures::stream::BoxStream<'static, Result<SnapshotReply, Status>>;

    async fn install_snapshot(
        &self,
        req: Request<Streaming<SnapshotFrame>>,
    ) -> Result<Response<Self::InstallSnapshotStream>, Status> {
        let sender = self.authorization.raft_sender(&req).await?.clone();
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
        if meta
            .last_membership
            .log_id()
            .is_some_and(|log| log.index == 0)
            && !self
                .authorization
                .cluster
                .matches(meta.last_membership.membership())
        {
            return Err(Status::permission_denied(
                "snapshot initial membership does not match durable initial_members",
            ));
        }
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

            let handoff = snapshot_handoff(&raft, &state, &protocol, metadata, budget)
                .await
                .map_err(SnapshotInstallError::into_status)?;
            authorization.authorize_raft_sender(&sender).await?;
            let installed = install_snapshot(
                &raft,
                vote,
                SnapshotOf::<TypeConfig, _> { meta, snapshot },
                handoff,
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

#[cfg(all(feature = "sim", tokio_unstable))]
pub(super) async fn handle_install_snapshot(
    raft: &MetaRaft,
    state: &RedbStateMachine,
    protocol: &Arc<RwLock<()>>,
    vote: VoteOf<TypeConfig>,
    snapshot: SnapshotOf<TypeConfig, SnapshotData>,
    metadata: StateMeta,
    budget: Duration,
) -> Result<SnapshotResponse<TypeConfig>, SnapshotInstallError> {
    let handoff = snapshot_handoff(raft, state, protocol, metadata, budget).await?;
    install_snapshot(raft, vote, snapshot, handoff).await
}

async fn install_snapshot(
    raft: &MetaRaft,
    vote: VoteOf<TypeConfig>,
    mut snapshot: SnapshotOf<TypeConfig, SnapshotData>,
    handoff: OwnedRwLockWriteGuard<()>,
) -> Result<SnapshotResponse<TypeConfig>, SnapshotInstallError> {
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
