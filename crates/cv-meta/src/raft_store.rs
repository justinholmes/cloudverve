use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
};

use async_trait::async_trait;
use openraft::async_runtime::watch::WatchReceiver;
use serde::{Deserialize, Serialize};
use tokio::{
    net::TcpListener,
    time::{timeout_at, Instant},
};

use crate::{
    apply::validate_key,
    raft::{
        admin::default_promotion_max_lag,
        lease::LeaderClock,
        network::{public_address, unavailable, PeerAddress, WriteAttempt, WriteFailure},
        node::{self, Node},
        service_identity::MetaCall,
        Command, CommandResponse, CommandResult, MemberNode,
    },
    tls::TlsPaths,
    Compare, KeyValue, LeaseId, MetaError, MetaStore, Op, Revision, TxnResult, WatchStream,
};

/// Configuration for a replicated metadata node.
///
/// When nested under `meta` in a `cv-config` settings struct, environment overrides
/// use `CV_META__*`, for example `CV_META__RPC_TIMEOUT_MS` and `CV_META__TLS__CA`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MetaConfig {
    /// The stable Raft ID of this node.
    pub node_id: u64,
    /// Local address for the mTLS gRPC listener.
    pub listen: SocketAddr,
    /// Directory containing the node's durable Raft log and applied state.
    pub data_dir: PathBuf,
    /// Original voter identity bindings, shared by voters and later learners.
    #[serde(with = "peer_ids")]
    pub initial_members: BTreeMap<u64, String>,
    /// Operator-chosen identifier unique to this cluster.
    pub cluster_token: String,
    /// Original voter endpoints and certificate node IDs, required on fresh initial voters.
    #[serde(default, with = "peer_ids")]
    pub peers: BTreeMap<u64, MemberNode>,
    /// Required non-empty allowlist of certificate node IDs for Raft traffic.
    /// Remove a departed voter's identity on every node to revoke its Raft authority.
    #[serde(deserialize_with = "deserialize_peer_identities")]
    pub peer_identities: BTreeSet<String>,
    /// CA-signed assignments expected for each configured peer endpoint.
    #[serde(default)]
    pub peer_assignments: BTreeMap<String, String>,
    /// Explicit Raft ID bindings for allowlisted peers that may probe before joining.
    #[serde(default, with = "peer_ids")]
    pub probe_members: BTreeMap<u64, String>,
    /// Client CA bundle for token-protected MetaStore routes.
    #[serde(default)]
    pub service_client_ca: Option<PathBuf>,
    /// Certificate node IDs authorized to mutate membership over Admin RPCs.
    /// Defaults to empty. List every control node that may relay operator commands
    /// and configure the same allowlist on every potential leader.
    #[serde(default)]
    pub admin_identities: BTreeSet<String>,
    /// Certificate and private key files for this node.
    pub tls: TlsPaths,
    /// Log entries between snapshots. Defaults to 10,000.
    #[serde(default = "snapshot_every")]
    pub snapshot_every: u64,
    /// Number of revisions retained through the revision used to compute an automatic
    /// compaction floor. Defaults to 100,000.
    #[serde(default = "watch_history")]
    pub watch_history: u64,
    /// Minimum wait before a leader's first automatic compaction proposal and between
    /// subsequent proposals, in milliseconds. Defaults to 1,000.
    #[serde(default = "default_watch_compaction_interval_ms")]
    pub watch_compaction_interval_ms: u64,
    /// Lower bound of the randomized election timeout, in milliseconds. Defaults to 1,000.
    #[serde(default = "election_timeout_min_ms")]
    pub election_timeout_min_ms: u64,
    /// Upper bound of the randomized election timeout, in milliseconds. Defaults to 2,000.
    #[serde(default = "election_timeout_max_ms")]
    pub election_timeout_max_ms: u64,
    /// Heartbeat interval in milliseconds. Defaults to 250. Heartbeat RPCs use
    /// OpenRaft's interval-derived deadline, capped by `rpc_timeout_ms`.
    #[serde(default = "heartbeat_interval_ms")]
    pub heartbeat_interval_ms: u64,
    /// Timeout in milliseconds for peer RPCs and client operations. Defaults to 5,000.
    /// AppendEntries used for log replication get this budget, including empty
    /// log probes. Snapshot installs get the larger of this budget and
    /// `snapshot_transfer_ttl_ms`.
    /// Heartbeats and election RPCs may use shorter OpenRaft deadlines.
    #[serde(default = "rpc_timeout_ms")]
    pub rpc_timeout_ms: u64,
    /// Maximum encoded protobuf message size, capped at the default of 4 MiB.
    ///
    /// Use the same wire limit on all peers.
    #[serde(default = "default_max_rpc_message_bytes")]
    pub max_rpc_message_bytes: usize,
    /// Maximum encoded command size before append. Defaults to 2 MiB.
    #[serde(default = "default_max_command_bytes")]
    pub max_command_bytes: usize,
    /// Size of one snapshot and aggregate quota for incomplete transfers. Defaults to 1 GiB.
    #[serde(default = "default_max_snapshot_bytes")]
    pub max_snapshot_bytes: u64,
    /// Idle lifetime of an incomplete snapshot in milliseconds. Defaults to 10 minutes.
    #[serde(default = "default_snapshot_transfer_ttl_ms")]
    pub snapshot_transfer_ttl_ms: u64,
    /// Maximum concurrent connections, including TLS handshakes. Defaults to 64.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// Maximum concurrent HTTP/2 streams and RPCs per connection. Defaults to 32.
    #[serde(default = "default_max_concurrent_streams")]
    pub max_concurrent_streams: u32,
    /// HTTP/2 keepalive interval in milliseconds. Defaults to 30 seconds.
    #[serde(default = "default_http2_keepalive_interval_ms")]
    pub http2_keepalive_interval_ms: u64,
    /// HTTP/2 keepalive timeout in milliseconds. Defaults to 10 seconds.
    #[serde(default = "default_http2_keepalive_timeout_ms")]
    pub http2_keepalive_timeout_ms: u64,
    /// Graceful shutdown budget in milliseconds. Defaults to five seconds.
    #[serde(default = "default_shutdown_grace_ms")]
    pub shutdown_grace_ms: u64,
    /// Maximum number of log entries a learner may lag behind at promotion. Defaults to 64.
    #[serde(default = "default_promotion_max_lag")]
    pub promotion_max_lag: u64,
}

fn deserialize_peer_identities<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeSet<String>, D::Error> {
    let identities = BTreeSet::deserialize(deserializer)?;
    validate_peer_identities(&identities).map_err(serde::de::Error::custom)?;
    Ok(identities)
}

pub(crate) fn validate_peer_identities(identities: &BTreeSet<String>) -> Result<(), MetaError> {
    if identities.is_empty() || !identities.iter().all(|id| cv_fabric::valid_node_id(id)) {
        return Err(MetaError::InvalidArgument(
            "peer_identities must contain valid fabric node IDs".into(),
        ));
    }
    Ok(())
}

fn snapshot_every() -> u64 {
    10_000
}

fn watch_history() -> u64 {
    100_000
}

pub(crate) const fn default_watch_compaction_interval_ms() -> u64 {
    1_000
}

fn election_timeout_min_ms() -> u64 {
    1_000
}

fn election_timeout_max_ms() -> u64 {
    2_000
}

fn heartbeat_interval_ms() -> u64 {
    250
}

fn rpc_timeout_ms() -> u64 {
    5_000
}

pub(crate) const fn default_max_rpc_message_bytes() -> usize {
    4 * 1024 * 1024
}

pub(crate) const fn default_max_command_bytes() -> usize {
    crate::DEFAULT_MAX_COMMAND_BYTES
}

pub(crate) const fn default_max_snapshot_bytes() -> u64 {
    1024 * 1024 * 1024
}

pub(crate) const fn default_snapshot_transfer_ttl_ms() -> u64 {
    600_000
}

pub(crate) const fn default_max_connections() -> usize {
    64
}

pub(crate) const fn default_max_concurrent_streams() -> u32 {
    32
}

pub(crate) const fn default_http2_keepalive_interval_ms() -> u64 {
    30_000
}

pub(crate) const fn default_http2_keepalive_timeout_ms() -> u64 {
    10_000
}

pub(crate) const fn default_shutdown_grace_ms() -> u64 {
    5_000
}

mod peer_ids {
    use super::*;

    pub(super) fn serialize<T: Serialize, S: serde::Serializer>(
        peers: &BTreeMap<u64, T>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_map(peers.iter().map(|(id, address)| (id.to_string(), address)))
    }

    pub(super) fn deserialize<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<u64, T>, D::Error> {
        use serde::de::Error;

        let mut peers = BTreeMap::new();
        for (id, address) in BTreeMap::<String, T>::deserialize(deserializer)? {
            let id = id.parse::<u64>().map_err(D::Error::custom)?;
            if peers.insert(id, address).is_some() {
                return Err(D::Error::custom(format!("duplicate Raft peer ID {id}")));
            }
        }
        Ok(peers)
    }
}

/// Replicated metadata backed by OpenRaft and redb.
///
/// Lease grants and renewals persist deadlines. The leader resets inherited deadlines
/// and commits expiry through the Raft log.
///
/// A write whose submission or reply is interrupted can return
/// [`MetaError::Unavailable`] with an unknown outcome. It may still commit.
/// The store retries only before submission or after an explicit pre-append
/// rejection. API-level idempotency IDs are planned for milestone M2.
/// Peer RPCs authenticate the Raft sender and recipient over mutual TLS.
pub struct RaftStore {
    pub(crate) node: Arc<Node>,
    leader_only: bool,
    component_client: Option<Arc<crate::MetaServiceIdentity>>,
    node_id: u64,
    #[cfg(test)]
    pub(crate) fixture_service_identity: Option<Arc<crate::MetaServiceIdentity>>,
}

impl RaftStore {
    /// Opens durable state, initializes a fresh initial voter, and starts listening.
    pub async fn start(config: MetaConfig) -> Result<Self, MetaError> {
        let listener = TcpListener::bind(config.listen)
            .await
            .map_err(unavailable)?;
        Self::start_with_clock(config, listener, LeaderClock::default()).await
    }

    /// Start a real Raft node with test-controlled lease time and normal RPC timers.
    #[cfg(feature = "test-support")]
    pub async fn start_with_lease_clock(
        config: MetaConfig,
        now: impl Fn() -> Instant + Send + Sync + 'static,
    ) -> Result<Self, MetaError> {
        let listener = TcpListener::bind(config.listen)
            .await
            .map_err(unavailable)?;
        let budget = std::time::Duration::from_millis(config.rpc_timeout_ms);
        let clock = LeaderClock::default().with_monotonic_clock(now);
        let store = Self::start_with_clock(config, listener, clock).await?;
        // Keep the test clock fixed until the leader has applied its initial lease reset.
        tokio::time::timeout(budget, store.node.lease_clock.initial_reset.notified())
            .await
            .map_err(|_| unavailable("waiting for initial lease reset"))?;
        Ok(store)
    }

    #[cfg(test)]
    pub(crate) async fn start_with_listener(
        config: MetaConfig,
        listener: TcpListener,
        lease_clock: LeaderClock,
    ) -> Result<Self, MetaError> {
        Self::start_with_clock(config, listener, lease_clock).await
    }

    async fn start_with_clock(
        config: MetaConfig,
        listener: TcpListener,
        lease_clock: LeaderClock,
    ) -> Result<Self, MetaError> {
        if config.data_dir.as_os_str().is_empty() {
            return Err(MetaError::InvalidArgument(
                "Raft data directory is empty".into(),
            ));
        }
        let mut endpoints = BTreeSet::new();
        let mut identities = BTreeSet::new();
        for member in config.peers.values() {
            let key = PeerAddress::parse(&member.addr)?.duplicate_key();
            if !endpoints.insert(key.clone()) {
                return Err(MetaError::InvalidArgument(format!(
                    "duplicate Raft peer endpoint {key}"
                )));
            }
            if !cv_fabric::valid_node_id(&member.node_id) || !identities.insert(&member.node_id) {
                return Err(MetaError::InvalidArgument(
                    "initial Raft peers require valid and unique fabric node IDs".into(),
                ));
            }
        }
        let node = Node::start(&config, listener, lease_clock).await?;
        Ok(Self::from_node(node))
    }

    pub(crate) fn from_node(node: Node) -> Self {
        Self {
            node_id: *node.raft.node_id(),
            node: Arc::new(node),
            leader_only: false,
            component_client: None,
            #[cfg(test)]
            fixture_service_identity: None,
        }
    }

    /// Attach identity after Raft startup, before enabling service traffic.
    pub fn configure_service_identity(
        &self,
        region: String,
        trust: Arc<cv_fabric::service::ServiceTrust>,
        issuer: Arc<cv_fabric::service::IssuerKeys>,
        client: Arc<cv_fabric::service::ServiceTokenManager>,
    ) -> Result<Arc<crate::MetaServiceIdentity>, cv_fabric::service::ServiceAuthError> {
        let identity = self.prepare_service_identity(region, trust, issuer, client);
        self.enable_service_identity(&identity)?;
        Ok(identity)
    }

    /// Prepare all clients and listeners before publishing the RPC identity.
    pub fn prepare_service_identity(
        &self,
        region: String,
        trust: Arc<cv_fabric::service::ServiceTrust>,
        issuer: Arc<cv_fabric::service::IssuerKeys>,
        client: Arc<cv_fabric::service::ServiceTokenManager>,
    ) -> Arc<crate::MetaServiceIdentity> {
        Arc::new(crate::MetaServiceIdentity::new(
            Arc::new(self.leader_local()),
            self.node.cluster_digest,
            self.node.assignment_id.clone(),
            region,
            trust,
            issuer,
            client,
        ))
    }

    pub fn enable_service_identity(
        &self,
        identity: &Arc<crate::MetaServiceIdentity>,
    ) -> Result<(), cv_fabric::service::ServiceAuthError> {
        identity.verify_destination(self.node.cluster_digest, &self.node.assignment_id)?;
        self.node.services.set(identity)
    }

    /// Close service admission even if in-flight requests still hold the verifier.
    pub fn disable_service_identity(&self) {
        self.node.services.close();
    }

    pub fn verify_client_member(&self, node_id: &str) -> Result<(), MetaError> {
        let metrics = self.node.raft.metrics();
        if metrics
            .borrow_watched()
            .committed_membership_config
            .get_node(&self.node_id)
            .is_some_and(|member| member.node_id == node_id)
        {
            Ok(())
        } else {
            Err(MetaError::PermissionDenied(
                "service client does not match its committed Raft member".into(),
            ))
        }
    }

    /// Give a colocated component its own MetaStore identity and token cache.
    pub fn component_client(
        &self,
        service: &crate::MetaServiceIdentity,
        client: Arc<cv_fabric::service::ServiceTokenManager>,
        certificate: PathBuf,
        key: PathBuf,
    ) -> Result<Self, cv_fabric::service::ServiceAuthError> {
        service.verify_destination(self.node.cluster_digest, &self.node.assignment_id)?;
        let identity = service.with_client(client)?;
        identity.watch_client_files(certificate, key)?;
        Ok(Self {
            node: self.node.clone(),
            leader_only: false,
            component_client: Some(Arc::new(identity)),
            node_id: self.node_id,
            #[cfg(test)]
            fixture_service_identity: None,
        })
    }

    pub(crate) fn has_component_client(&self) -> bool {
        self.component_client.is_some()
    }

    pub(crate) fn component_identity(&self) -> Option<Arc<crate::MetaServiceIdentity>> {
        let service = self.node.services.get().ok()?;
        Some(self.component_client.clone().unwrap_or(service))
    }

    /// Identifies the cluster in IAM registration grants and Forward delegations.
    pub fn cluster_digest(&self) -> [u8; 32] {
        self.node.cluster_digest
    }

    /// Creates an authoritative view that uses the local leader and replication quorum only.
    /// Authoritative reads and writes fail closed on a follower without client RPCs.
    pub fn leader_local(&self) -> impl MetaStore + 'static {
        Self {
            node: self.node.clone(),
            node_id: self.node_id,
            leader_only: true,
            component_client: None,
            #[cfg(test)]
            fixture_service_identity: None,
        }
    }

    /// Reports the local election observation. Authoritative operations still
    /// obtain a fresh quorum barrier or require a committed write.
    pub fn is_local_leader(&self) -> bool {
        self.node.raft.metrics().borrow_watched().current_leader == Some(self.node_id)
    }

    /// Checks whether the locally observed leader is a remote member with a committed endpoint.
    pub fn has_known_remote_leader(&self) -> bool {
        let metrics = self.node.raft.metrics();
        let current = metrics.borrow_watched();
        current.current_leader.is_some_and(|id| {
            id != self.node_id && current.committed_membership_config.get_node(&id).is_some()
        })
    }

    /// Reads the committed, locally applied state without a quorum freshness check.
    /// Use this for startup readiness, never for authentication or authorization.
    pub fn applied_entry(&self, key: &[u8]) -> Result<Option<KeyValue>, MetaError> {
        validate_key(key)?;
        self.node.state.get(key)
    }

    /// Returns the address bound by the gRPC listener.
    pub fn local_addr(&self) -> SocketAddr {
        self.node.address
    }

    /// Stops the Raft node and releases its storage. Drop local views first.
    pub async fn shutdown(self) -> Result<(), MetaError> {
        #[cfg(test)]
        drop(self.fixture_service_identity);
        Arc::try_unwrap(self.node)
            .map_err(|_| unavailable("local Raft views are still active"))?
            .shutdown()
            .await
    }

    pub(crate) async fn propose(&self, command: Command) -> CommandResult {
        self.propose_until(command, Instant::now() + self.node.rpc_timeout)
            .await
    }

    async fn propose_until(&self, command: Command, until: Instant) -> CommandResult {
        command.validate_client()?;
        command.check_size(self.max_command_bytes())?;
        if self.leader_only {
            #[cfg(not(test))]
            if self.node.services.configured() {
                return Err(MetaError::PermissionDenied(
                    "the authoritative view is read-only after service cutover".into(),
                ));
            }
            return node::write(
                &self.node.raft,
                &self.node.state,
                &self.node.protocol,
                &self.node.lease_clock,
                command,
                until,
            )
            .await
            .map_err(WriteFailure::into_meta_error)?;
        }
        if (self.has_component_client() || self.node.services.requires_service())
            && self.component_identity().is_none()
        {
            return Err(unavailable("metadata service identity is unavailable"));
        }
        let command = &command;
        self.route_to_leader(until, "write", |id, peer| async move {
            if id == self.node_id {
                self.node
                    .local_forward(self.component_identity().as_deref(), command.clone(), until)
                    .await
            } else {
                self.node
                    .network
                    .forward(
                        self.component_identity().as_deref(),
                        id,
                        &peer,
                        command,
                        until,
                    )
                    .await
            }
        })
        .await
    }

    /// Submit a relayed command with issuer-signed authority for its exact recipient.
    pub async fn forward_delegated(
        &self,
        command: Command,
        delegation: &str,
    ) -> Result<CommandResponse, MetaError> {
        command.validate_client()?;
        command.check_size(self.node.max_command_bytes)?;
        let command = &command;
        let until = Instant::now() + self.node.rpc_timeout;
        self.route_to_leader(
            until,
            "forward delegated operation",
            |id, peer| async move {
                self.node
                    .network
                    .forward_delegated(id, &peer, command, delegation, until)
                    .await
            },
        )
        .await
    }

    pub(crate) async fn route_to_leader<T, Fut>(
        &self,
        until: Instant,
        operation: &str,
        mut attempt: impl FnMut(u64, MemberNode) -> Fut,
    ) -> Result<T, MetaError>
    where
        Fut: Future<Output = WriteAttempt<T>>,
    {
        let mut metrics = self.node.raft.metrics();
        let mut last_progress = None;
        let mut attempted = BTreeSet::new();
        let mut redirect = None;
        let mut last_error = MetaError::NotLeader { leader: None };
        while Instant::now() < until {
            let (progress, known) = {
                let current = metrics.borrow_and_update();
                let known = current.current_leader.and_then(|id| {
                    current
                        .committed_membership_config
                        .get_node(&id)
                        .map(|node| (id, node.clone()))
                });
                let progress = (
                    current.vote,
                    current.last_leader_contact,
                    current.last_quorum_acked,
                    known.clone(),
                );
                (progress, known)
            };
            if last_progress.as_ref() != Some(&progress) {
                // Prefer a newly observed leader over a redirect from an older attempt.
                if let (Some((vote, _, _, previous_leader)), Some(known)) = (&last_progress, &known)
                {
                    if *vote != progress.0 || previous_leader.as_ref() != Some(known) {
                        redirect = None;
                    }
                }
                last_progress = Some(progress);
                attempted.clear();
            }

            // A remote redirect can name a Raft ID. Resolve its endpoint and identity from
            // locally committed membership before opening a connection.
            let redirected = redirect.take().and_then(|id| {
                metrics
                    .borrow_watched()
                    .committed_membership_config
                    .get_node(&id)
                    .map(|peer| (id, peer.clone()))
            });
            let target = redirected
                .into_iter()
                .chain(known)
                .find(|target| attempted.insert(target.clone()));
            let Some((id, peer)) = target else {
                match timeout_at(until, metrics.changed()).await {
                    Ok(Ok(())) => continue,
                    Ok(Err(error)) => return Err(unavailable(error)),
                    Err(_) => break,
                }
            };

            let result = attempt(id, peer).await;
            match result {
                Ok(result) => return result,
                Err(WriteFailure::Rejected(forward)) => {
                    redirect = forward.leader_id;
                    let leader = redirect.and_then(|id| {
                        metrics
                            .borrow_watched()
                            .committed_membership_config
                            .get_node(&id)
                            .and_then(|peer| public_address(&peer.addr))
                    });
                    last_error = MetaError::NotLeader { leader };
                }
                Err(WriteFailure::NotSent(error)) => last_error = unavailable(error),
                Err(WriteFailure::Unknown(error)) => {
                    return Err(unavailable(format!("{operation} outcome unknown: {error}")));
                }
            }
        }
        Err(last_error)
    }

    async fn read_barrier(&self) -> Result<(), MetaError> {
        self.read_barrier_until(Instant::now() + self.node.rpc_timeout)
            .await
    }

    async fn read_barrier_until(&self, until: Instant) -> Result<(), MetaError> {
        let node = &self.node;
        if self.leader_only {
            node::read_index(&node.raft, until.saturating_duration_since(Instant::now()))
                .await
                .map_err(WriteFailure::into_meta_error)?;
            return Ok(());
        }
        if (self.has_component_client() || node.services.requires_service())
            && self.component_identity().is_none()
        {
            return Err(unavailable("metadata service identity is unavailable"));
        }
        let mut metrics = node.raft.metrics();
        let mut last_error = unavailable("waiting for the read barrier");
        let result = timeout_at(until, async {
            loop {
                metrics.borrow_and_update();
                let remaining = || until.saturating_duration_since(Instant::now());
                let result = match node::read_index(&node.raft, remaining()).await {
                    Ok(_) => {
                        if let Some(service) = self.component_identity() {
                            node.local_service_call(&service, &MetaCall::read_index(self.node_id))
                                .await?;
                        } else if self.has_component_client() || node.services.requires_service() {
                            return Err(unavailable("metadata service identity is unavailable"));
                        }
                        return Ok(());
                    }
                    Err(WriteFailure::Rejected(forward)) => {
                        let target = forward.leader_id.and_then(|id| {
                            metrics
                                .borrow_watched()
                                .committed_membership_config
                                .get_node(&id)
                                .map(|peer| (id, peer.clone()))
                        });
                        match target {
                            Some((id, peer)) => match &self.component_client {
                                Some(client) => {
                                    node.network
                                        .read_index_with(client, id, &peer, remaining())
                                        .await
                                }
                                None => node.network.read_index(id, &peer, remaining()).await,
                            },
                            None => Err(MetaError::NotLeader { leader: None }),
                        }
                    }
                    Err(error) => Err(error.into_meta_error()),
                };
                match result {
                    Ok(log_id) => {
                        last_error =
                            unavailable("waiting for the local state machine to apply ReadIndex");
                        node.raft
                            .wait(Some(remaining()))
                            .applied_index_at_least(Some(log_id.index), "apply through ReadIndex")
                            .await
                            .map_err(unavailable)?;
                        return Ok(());
                    }
                    Err(error @ MetaError::PermissionDenied(_)) => return Err(error),
                    Err(error) => {
                        // ReadIndex does not submit a mutation, so a failed read can be repeated.
                        last_error = error;
                        metrics.changed().await.map_err(unavailable)?;
                    }
                }
            }
        })
        .await;
        result.unwrap_or(Err(last_error))
    }

    #[cfg(test)]
    pub(crate) fn node(&self) -> &Node {
        &self.node
    }
}

#[async_trait]
impl MetaStore for RaftStore {
    fn max_command_bytes(&self) -> usize {
        self.node.max_command_bytes
    }

    async fn get(&self, key: &[u8]) -> Result<Option<KeyValue>, MetaError> {
        validate_key(key)?;
        self.read_barrier().await?;
        self.node.state.get(key)
    }

    async fn range(
        &self,
        prefix: &[u8],
        limit: usize,
    ) -> Result<(Vec<KeyValue>, Revision), MetaError> {
        self.range_after(prefix, None, limit).await
    }

    async fn range_after(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<(Vec<KeyValue>, Revision), MetaError> {
        let start = crate::range_start(prefix, after)?;
        self.read_barrier().await?;
        self.node.state.range_from(prefix, start, limit)
    }

    async fn put(
        &self,
        key: Vec<u8>,
        value: Vec<u8>,
        lease: Option<LeaseId>,
    ) -> Result<Revision, MetaError> {
        validate_key(&key)?;
        crate::apply::validate_value(&value)?;
        match self.propose(Command::Put { key, value, lease }).await? {
            CommandResponse::Revision(revision) => Ok(revision),
            response => Err(unexpected(response)),
        }
    }

    async fn delete(&self, key: Vec<u8>) -> Result<Revision, MetaError> {
        validate_key(&key)?;
        match self.propose(Command::Delete { key }).await? {
            CommandResponse::Revision(revision) => Ok(revision),
            response => Err(unexpected(response)),
        }
    }

    async fn txn(
        &self,
        compares: Vec<Compare>,
        success: Vec<Op>,
        failure: Vec<Op>,
    ) -> Result<TxnResult, MetaError> {
        crate::apply::validate_txn(&compares, &success, &failure)?;
        let command = Command::transaction(compares, success, failure);
        match self.propose(command).await? {
            CommandResponse::Txn(result) => Ok(result),
            response => Err(unexpected(response)),
        }
    }

    async fn lease_grant(&self, ttl_s: u32) -> Result<LeaseId, MetaError> {
        crate::apply::validate_ttl(ttl_s)?;
        let mut bytes = [0; size_of::<LeaseId>()];
        rustls::crypto::aws_lc_rs::default_provider()
            .secure_random
            .fill(&mut bytes)
            .map_err(|_| unavailable("could not generate lease ID"))?;
        let id = LeaseId::from_le_bytes(bytes);
        match self
            .propose(Command::LeaseGrant {
                id,
                ttl_s,
                deadline: 0,
            })
            .await?
        {
            CommandResponse::LeaseGranted(id) => Ok(id),
            response => Err(unexpected(response)),
        }
    }

    async fn lease_keepalive(&self, id: LeaseId) -> Result<u32, MetaError> {
        let until = Instant::now() + self.node.rpc_timeout;
        self.read_barrier_until(until).await?;
        match self
            .propose_until(Command::LeaseKeepalive { id, deadline: 0 }, until)
            .await?
        {
            CommandResponse::LeaseKeptAlive(ttl_s) => Ok(ttl_s),
            response => Err(unexpected(response)),
        }
    }

    async fn lease_keepalive_if(
        &self,
        id: LeaseId,
        compare: Compare,
    ) -> Result<Option<u32>, MetaError> {
        match self
            .propose(Command::LeaseKeepaliveIf {
                id,
                compare,
                renewed_at_ms: 0,
            })
            .await?
        {
            CommandResponse::ConditionalLeaseKeptAlive(ttl_s) => Ok(ttl_s),
            response => Err(unexpected(response)),
        }
    }

    async fn lease_revoke(&self, id: LeaseId) -> Result<(), MetaError> {
        match self.propose(Command::LeaseRevoke { id }).await? {
            CommandResponse::Done => Ok(()),
            response => Err(unexpected(response)),
        }
    }

    async fn watch(&self, prefix: &[u8], from: Revision) -> Result<WatchStream, MetaError> {
        self.node.watch(prefix, from).await
    }
}

fn unexpected(response: CommandResponse) -> MetaError {
    unavailable(format!("unexpected Raft command response: {response:?}"))
}
