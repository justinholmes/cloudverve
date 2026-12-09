//! Compute command dispatch. The production composition supplies an M4 service
//! verifier, a host writer and the current registry session.

mod registry;
mod wire;

pub use registry::RegistryCommandClient;

use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use cv_fabric::{
    network as pb,
    service::{AuthorizedService, CommandQuery, NodeTarget, RpcTarget, ServiceVerifier},
    transport::BoundPeer,
};
use cv_net::{
    firewall_owner::ActivationDeadline,
    host::{CommittedProject, HostNetwork},
    kernel::NetError,
    model as net,
};
use prost::Message;
use sha2::{Digest, Sha256};
use tokio::{
    sync::watch,
    task::spawn_blocking,
    time::{timeout_at, Instant},
};
use tonic::{Request, Response, Status};

use crate::idempotency::{Execution, Idempotency, Reconciliation, Scope};

/// Refresh the local underlay evidence before publishing leased inventory.
pub fn probe_readiness(
    underlay: &cv_net::overlay::Underlay,
    health: &cv_net::overlay::PathHealth,
) -> cv_node_inventory::NetworkReadiness {
    let mtu = cv_net::overlay::LinuxOverlay::local_mtu(underlay).unwrap_or(0);
    underlay_readiness(underlay, health, mtu)
}

fn underlay_readiness(
    underlay: &cv_net::overlay::Underlay,
    health: &cv_net::overlay::PathHealth,
    mtu: u32,
) -> cv_node_inventory::NetworkReadiness {
    cv_node_inventory::NetworkReadiness {
        ready: mtu >= underlay.path_mtu && health.ready(),
        interface: underlay.interface.clone(),
        endpoint: underlay.endpoint,
        min_usable_underlay_mtu: mtu,
    }
}

/// Opens the compute RPC client with the command leaf and the matching M4
/// token. Use fabric request metadata and bind typed replies to the live session.
pub async fn connect_compute(
    tokens: &Arc<cv_fabric::service::ServiceTokenManager>,
    endpoint: cv_fabric::transport::FabricEndpoint,
    roots: rustls::RootCertStore,
    assignment_id: String,
) -> Result<
    cv_fabric::node::compute_network_client::ComputeNetworkClient<
        cv_fabric::service::ServiceChannel,
    >,
    cv_fabric::service::ServiceAuthError,
> {
    let channel = tokens
        .bind(
            cv_iam::ServiceResource::NodeAgent,
            endpoint,
            roots,
            cv_fabric::CredentialKind::Node,
            cv_fabric::ServerBinding {
                component: "node-agent".into(),
                assignment_id,
            },
        )
        .await?;
    Ok(
        cv_fabric::node::compute_network_client::ComputeNetworkClient::new(channel)
            .max_encoding_message_size(pb::MAX_MESSAGE_BYTES)
            .max_decoding_message_size(pb::MAX_MESSAGE_BYTES),
    )
}

#[derive(Clone, Copy)]
pub enum NetworkMethod {
    EnsureProjectNetwork,
    AttachVmNetwork,
    DetachVmNetwork,
    ApplyProjectFirewall,
    RemoveProjectNetwork,
    DescribeProjectNetwork,
}

impl NetworkMethod {
    pub fn rpc(self) -> &'static str {
        match self {
            Self::EnsureProjectNetwork => "EnsureProjectNetwork",
            Self::AttachVmNetwork => "AttachVmNetwork",
            Self::DetachVmNetwork => "DetachVmNetwork",
            Self::ApplyProjectFirewall => "ApplyProjectFirewall",
            Self::RemoveProjectNetwork => "RemoveProjectNetwork",
            Self::DescribeProjectNetwork => "DescribeProjectNetwork",
        }
    }
}

/// Recheck the exact decision's authorization, assignment and lease fences
/// against authoritative state before a host effect or replay.
#[tonic::async_trait]
pub trait CommitAuthority: Send + Sync {
    async fn check(
        &self,
        query: &CommandQuery,
        generation: u64,
        evidence: &AuthorizedService,
    ) -> Result<(), Status>;
}

/// Reads a coherent, current network snapshot from the controller's authoritative state.
#[tonic::async_trait]
pub trait CommittedNetwork: Send + Sync {
    async fn project(
        &self,
        project: &str,
        target: &net::NodeSession,
    ) -> Result<CommittedProject, Status>;
}

pub struct NetworkCommands {
    host: Arc<Mutex<HostNetwork>>,
    journal: Idempotency<()>,
    commit: Arc<dyn CommitAuthority>,
    committed: Option<Arc<dyn CommittedNetwork>>,
    path_health: Option<cv_net::overlay::PathHealth>,
    region: String,
    assignment: String,
}

impl NetworkCommands {
    pub fn new(
        host: HostNetwork,
        journal_directory: &Path,
        capacity: usize,
        commit: Arc<dyn CommitAuthority>,
        region: String,
        assignment: String,
    ) -> std::io::Result<Self> {
        let journal = Idempotency::open_reconciling(
            &journal_directory.join("network-commands.json"),
            capacity,
        )?;
        let path_health = host.path_health();
        Ok(Self {
            host: Arc::new(Mutex::new(host)),
            journal,
            commit,
            committed: None,
            path_health,
            region,
            assignment,
        })
    }

    pub fn path_health(&self) -> Option<cv_net::overlay::PathHealth> {
        self.path_health.clone()
    }

    pub fn with_committed_network(mut self, source: Arc<dyn CommittedNetwork>) -> Self {
        self.committed = Some(source);
        self
    }

    #[allow(clippy::result_large_err)]
    pub(crate) async fn mutate<T: Mutation>(
        &self,
        request: Request<T>,
        peer: &BoundPeer,
        node: &str,
        generation: &watch::Receiver<Option<u64>>,
        verifier: &ServiceVerifier,
    ) -> Result<Response<T::Reply>, Status> {
        let authority = self
            .authorize(&request, peer, node, generation, verifier, T::METHOD)
            .await?;
        let arguments = request.get_ref().encode_to_vec();
        let (key, target, mutation) = request.into_inner().decode()?;
        authority.check_target(&target)?;
        let envelope = Arc::new(mutation);
        let execution = {
            let state = self.host.clone();
            let authority = authority.clone();
            let mutation = envelope.clone();
            move || async move {
                match spawn_blocking(move || {
                    let mut host = state.lock().map_err(|_| unavailable())?;
                    authority.check_under_lock()?;
                    if !mutation.withdraws() {
                        authority.confirm(&mut host, mutation.project(), Some(&mutation))?;
                    }
                    mutation.apply(&mut host, &authority)?;
                    Ok(())
                })
                .await
                .unwrap_or_else(|_| Err(unavailable()))
                {
                    Ok(()) => Execution::Completed(Ok(())),
                    Err(error) if confirmed_rejection(&error) => Execution::Completed(Err(error)),
                    Err(error) => Execution::Uncertain(error),
                }
            }
        };
        let reconcile = {
            let host = self.host.clone();
            let envelope = envelope.clone();
            let target = target.clone();
            let authority = authority.clone();
            move || async move {
                spawn_blocking(move || {
                    let host = host.lock().map_err(|_| unavailable())?;
                    authority.check_under_lock()?;
                    envelope.check_activation(&authority)?;
                    if !envelope.withdraws() && host.needs_confirmation(envelope.project()) {
                        return Ok(Reconciliation::NotApplied);
                    }
                    match T::reply(&envelope, &host, &target) {
                        Ok(_) => Ok(Reconciliation::Completed(Ok(()))),
                        Err(error)
                            if matches!(
                                error.code(),
                                tonic::Code::FailedPrecondition
                                    | tonic::Code::Unavailable
                                    | tonic::Code::AlreadyExists
                            ) =>
                        {
                            // The host repeats only an intent that still passes
                            // its persisted floors and current binding checks.
                            Ok(Reconciliation::NotApplied)
                        }
                        Err(error) => Err(error),
                    }
                })
                .await
                .map_err(|_| unavailable())?
            }
        };
        timeout_at(
            authority.deadline,
            self.journal.execute(
                authority.scope.clone(),
                &key,
                &arguments,
                // The host journal checks revision and tombstone floors before any
                // recovery and adopts verified effects or finishes pending intent.
                reconcile,
                execution,
            ),
        )
        .await
        .map_err(|_| expired())??;

        let host = self.host.clone();
        let reply = timeout_at(
            authority.deadline,
            spawn_blocking(move || {
                authority.check()?;
                let mut host = host.lock().map_err(|_| unavailable())?;
                authority.check_under_lock()?;
                envelope.check_activation(&authority)?;
                if !envelope.withdraws() {
                    authority.confirm(&mut host, envelope.project(), None)?;
                }
                let reply = T::reply(&envelope, &host, &target)?;
                pb::preflight_message(&reply)?;
                authority.check()?;
                Ok::<_, Status>(reply)
            }),
        )
        .await
        .map_err(|_| expired())?
        .map_err(|_| unavailable())??;
        Ok(Response::new(reply))
    }

    pub(crate) async fn describe(
        &self,
        request: Request<pb::DescribeProjectNetworkRequest>,
        peer: &BoundPeer,
        node: &str,
        generation: &watch::Receiver<Option<u64>>,
        verifier: &ServiceVerifier,
    ) -> Result<Response<pb::ProjectObservation>, Status> {
        let authority = self
            .authorize(
                &request,
                peer,
                node,
                generation,
                verifier,
                NetworkMethod::DescribeProjectNetwork,
            )
            .await?;
        let host = self.host.clone();
        let reply = timeout_at(
            authority.deadline,
            spawn_blocking(move || {
                let mut host = host.lock().map_err(|_| unavailable())?;
                authority.check_under_lock()?;
                let project = request.into_inner().project;
                authority.confirm(&mut host, &project, None)?;
                let state = host.describe(&project).map_err(status)?;
                authority.check_target(&state.session)?;
                let reply = wire::observation(state);
                pb::preflight_message(&reply)?;
                Ok::<_, Status>(reply)
            }),
        )
        .await
        .map_err(|_| expired())?
        .map_err(|_| unavailable())??;
        Ok(Response::new(reply))
    }

    async fn authorize<T: Message + Sync + 'static>(
        &self,
        request: &Request<T>,
        peer: &BoundPeer,
        node: &str,
        generation: &watch::Receiver<Option<u64>>,
        verifier: &ServiceVerifier,
        method: NetworkMethod,
    ) -> Result<CallAuthority, Status> {
        pb::preflight_message(request.get_ref())?;
        peer.ensure_current()?;
        let current = (*generation.borrow()).ok_or_else(unavailable)?;
        let method = cv_registry::service::network_command_method(method.rpc())
            .expect("known network method");
        let target = RpcTarget::system(Some(NodeTarget {
            region: &self.region,
            node_id: node,
            assignment_id: &self.assignment,
        }));
        let authorized = timeout_at(peer.deadline(), verifier.authorize(request, method, target))
            .await
            .map_err(|_| expired())??;
        peer.ensure_current()?;
        let caller = authorized.caller();
        let query = CommandQuery::for_call(caller, method, target)?.ok_or_else(unavailable)?;
        let authority = CallAuthority {
            query,
            evidence: authorized.clone(),
            commit: self.commit.clone(),
            committed: self.committed.clone(),
            session: net::NodeSession {
                node: node.into(),
                generation: current,
            },
            live: generation.clone(),
            deadline: peer.deadline().min(authorized.valid_until()),
            scope: Scope {
                caller: format!(
                    "{}/{}",
                    caller.principal().stable_identity(),
                    caller.instance().instance_id
                ),
                target: format!("{}/{}/{}", self.region, node, self.assignment),
                method: method.rpc.into(),
            },
        };
        authority.check()?;
        Ok(authority)
    }
}

#[derive(Clone)]
struct CallAuthority {
    query: CommandQuery,
    evidence: AuthorizedService,
    commit: Arc<dyn CommitAuthority>,
    committed: Option<Arc<dyn CommittedNetwork>>,
    session: net::NodeSession,
    live: watch::Receiver<Option<u64>>,
    deadline: Instant,
    scope: Scope,
}

#[allow(clippy::result_large_err)]
impl CallAuthority {
    fn check(&self) -> Result<(), Status> {
        if Instant::now() >= self.deadline {
            return Err(expired());
        }
        if *self.live.borrow() != Some(self.session.generation) {
            return Err(Status::permission_denied("compute registration changed"));
        }
        Ok(())
    }

    fn check_under_lock(&self) -> Result<(), Status> {
        self.check()?;
        tokio::runtime::Handle::current().block_on(async {
            timeout_at(
                self.deadline,
                self.commit
                    .check(&self.query, self.session.generation, &self.evidence),
            )
            .await
            .map_err(|_| expired())?
        })?;
        self.check()
    }

    fn confirm(
        &self,
        host: &mut HostNetwork,
        project: &str,
        recovery: Option<&Intent>,
    ) -> Result<(), Status> {
        if !host.needs_confirmation(project) {
            return Ok(());
        }
        let committed = self.read_committed(project)?;
        // Keep the original authorization fences through the authoritative read.
        self.check_under_lock()?;
        match host.confirm_committed(project, &committed) {
            Err(NetError::Stale(_))
                if recovery.is_some_and(|intent| intent.rebuilds(&committed)) =>
            {
                Ok(())
            }
            result => result.map_err(status),
        }
    }

    fn read_committed(&self, project: &str) -> Result<CommittedProject, Status> {
        let source = self.committed.as_ref().ok_or_else(unavailable)?;
        tokio::runtime::Handle::current().block_on(async {
            timeout_at(self.deadline, source.project(project, &self.session))
                .await
                .map_err(|_| expired())?
        })
    }

    fn check_target(&self, target: &net::NodeSession) -> Result<(), Status> {
        self.check()?;
        if target != &self.session {
            return Err(Status::permission_denied(
                "network command targets another compute session",
            ));
        }
        Ok(())
    }
}

pub(crate) enum Intent {
    Ensure(net::ProjectSnapshot),
    Attach(net::AttachVmNetworkRequest),
    Detach(net::DetachVmNetworkRequest),
    Policy(net::FirewallSnapshot),
    Remove(net::RemoveProjectNetworkRequest),
}

#[allow(clippy::result_large_err)]
pub(crate) trait Mutation: Message + Sized + Sync + 'static {
    const METHOD: NetworkMethod;
    type Reply: Message;

    fn decode(self) -> Result<(String, net::NodeSession, Intent), Status>;
    fn reply(
        intent: &Intent,
        host: &HostNetwork,
        target: &net::NodeSession,
    ) -> Result<Self::Reply, Status>;
}

#[allow(clippy::result_large_err)]
impl Intent {
    fn check_activation(&self, authority: &CallAuthority) -> Result<(), Status> {
        if let Self::Attach(request) = self {
            if request.admission.is_some() {
                authority.check_under_lock()?;
                let committed = authority.read_committed(&request.project)?;
                if !committed.permits_activation(request).map_err(status)? {
                    return Err(Status::permission_denied(
                        "attachment admission is not current",
                    ));
                }
                authority.check()?;
            }
        }
        Ok(())
    }

    fn project(&self) -> &str {
        match self {
            Self::Ensure(intent) => &intent.project,
            Self::Attach(intent) => &intent.project,
            Self::Detach(intent) => &intent.project,
            Self::Policy(intent) => &intent.project,
            Self::Remove(intent) => &intent.project,
        }
    }

    fn withdraws(&self) -> bool {
        matches!(self, Self::Detach(_) | Self::Remove(_))
    }

    fn rebuilds(&self, committed: &CommittedProject) -> bool {
        match self {
            Self::Ensure(topology) => topology == &committed.topology,
            Self::Policy(policy) => committed.policy.as_ref().is_some_and(|wanted| {
                wanted
                    .digest()
                    .ok()
                    .zip(policy.digest().ok())
                    .is_some_and(|(a, b)| a == b)
            }),
            // Other operations must establish current topology and policy first.
            _ => false,
        }
    }

    fn apply(&self, host: &mut HostNetwork, authority: &CallAuthority) -> Result<(), Status> {
        match self {
            Self::Attach(intent) => host.check_session(&intent.project, &authority.session),
            Self::Policy(intent) => host.check_session(&intent.project, &authority.session),
            _ => Ok(()),
        }
        .map_err(status)?;
        self.check_activation(authority)?;
        let activation = matches!(self, Self::Attach(request) if request.admission.is_some());
        let guard = || {
            let result = if activation {
                self.check_activation(authority)
            } else {
                authority.check_under_lock()
            };
            result.map_err(|error| NetError::Kernel(error.message().into()))
        };
        match self {
            Self::Ensure(topology) => host.ensure_authorized(topology, &guard).map(drop),
            Self::Attach(attach) => {
                let deadline = activation
                    .then(|| {
                        ActivationDeadline::from_remaining(|| {
                            authority.deadline.saturating_duration_since(Instant::now())
                        })
                    })
                    .transpose()
                    .map_err(status)?;
                host.attach_until(attach, &guard, deadline).map(drop)
            }
            Self::Detach(detach) => host.detach_authorized(detach, &guard).map(drop),
            Self::Policy(policy) => host.apply_policy_authorized(policy, &guard).map(drop),
            Self::Remove(remove) => host.remove_authorized(remove, &guard).map(drop),
        }
        .map_err(status)
    }
}

macro_rules! command {
    ($message:ident, $method:ident, $variant:ident, $decode:ident, $reply:ident, $validator:expr, $finish:expr) => {
        #[allow(clippy::result_large_err)]
        impl Mutation for pb::$message {
            const METHOD: NetworkMethod = NetworkMethod::$method;
            type Reply = pb::$reply;

            fn decode(self) -> Result<(String, net::NodeSession, Intent), Status> {
                let payload = wire::required(self.intent)?;
                let wire_digest = command_intent_digest(&payload);
                let target = wire::session(wire::required(self.target)?);
                let intent = wire::$decode(payload)?;
                let expected = ($validator)(&intent, &target, wire_digest)?;
                if wire::digest(self.intent_digest)? != expected {
                    return Err(invalid("network command intent digest does not match"));
                }
                Ok((self.idempotency_key, target, Intent::$variant(intent)))
            }

            fn reply(
                intent: &Intent,
                host: &HostNetwork,
                target: &net::NodeSession,
            ) -> Result<Self::Reply, Status> {
                let Intent::$variant(intent) = intent else {
                    return Err(unavailable());
                };
                ($finish)(intent, host, target)
            }
        }
    };
}

/// Fingerprint for non-policy wire intents. Policy commands use the canonical
/// model digest shared by all target sessions.
pub fn command_intent_digest(intent: &impl Message) -> net::SnapshotDigest {
    Sha256::digest(intent.encode_to_vec()).into()
}

#[allow(clippy::result_large_err)]
fn session_observation(
    host: &HostNetwork,
    project: &str,
    target: &net::NodeSession,
) -> Result<net::ProjectObservation, Status> {
    let observation = host.describe(project).map_err(status)?;
    if &observation.session != target {
        return Err(Status::failed_precondition(
            "project topology has not been verified for this session",
        ));
    }
    Ok(observation)
}

#[allow(clippy::result_large_err)]
fn check_observed(
    state: net::ProjectObservation,
    topology_revision: u64,
) -> Result<net::ProjectObservation, Status> {
    if !state.path_ready || state.topology_revision != topology_revision {
        return Err(Status::failed_precondition(
            "project path or topology cannot be verified",
        ));
    }
    Ok(state)
}

command!(
    EnsureProjectNetworkCommand,
    EnsureProjectNetwork,
    Ensure,
    topology,
    ProjectObservation,
    |intent: &net::ProjectSnapshot, target: &net::NodeSession, digest| {
        if &intent.target != target {
            return Err(Status::permission_denied(
                "topology targets another compute session",
            ));
        }
        Ok(digest)
    },
    |intent: &net::ProjectSnapshot, host: &HostNetwork, target| {
        host.check_ensure(intent).map_err(status)?;
        let observed = session_observation(host, &intent.project, target)?;
        Ok(wire::observation(check_observed(
            observed,
            intent.revision,
        )?))
    }
);

command!(
    AttachVmNetworkCommand,
    AttachVmNetwork,
    Attach,
    attach,
    ProjectObservation,
    |intent: &net::AttachVmNetworkRequest, target: &net::NodeSession, digest| {
        if intent.attachment.node != target.node
            || intent
                .admission
                .as_ref()
                .is_some_and(|admission| &admission.session != target)
        {
            return Err(Status::permission_denied(
                "attachment targets another compute session",
            ));
        }
        Ok(digest)
    },
    |intent: &net::AttachVmNetworkRequest, host: &HostNetwork, target| {
        host.check_attach_receipt(intent).map_err(status)?;
        let state = check_observed(
            session_observation(host, &intent.project, target)?,
            intent.topology_revision,
        )?;
        let expected = if intent.admission.is_some() {
            &state.active_attachments
        } else {
            &state.staged_attachments
        };
        if !expected.contains(&intent.attachment.key) {
            return Err(Status::failed_precondition("attachment cannot be verified"));
        }
        Ok(wire::observation(state))
    }
);

command!(
    DetachVmNetworkCommand,
    DetachVmNetwork,
    Detach,
    detach,
    WithdrawalProof,
    |_: &net::DetachVmNetworkRequest, _, digest| Ok::<_, Status>(digest),
    |intent: &net::DetachVmNetworkRequest, host: &HostNetwork, _| {
        host.withdrawal(intent)
            .map_err(status)?
            .map(wire::withdrawal)
            .ok_or_else(|| Status::failed_precondition("withdrawal cannot be verified"))
    }
);

command!(
    ApplyProjectFirewallCommand,
    ApplyProjectFirewall,
    Policy,
    policy,
    PolicyAck,
    |intent: &net::FirewallSnapshot, _, _| intent.digest().map_err(status),
    |intent: &net::FirewallSnapshot, host: &HostNetwork, target| {
        host.check_policy(intent).map_err(status)?;
        let state = session_observation(host, &intent.project, target)?;
        let digest = intent.digest().map_err(status)?;
        state
            .policy
            .filter(|ack| ack.generation == intent.generation && ack.digest == digest)
            .map(wire::policy_ack)
            .ok_or_else(|| Status::failed_precondition("installed policy cannot be verified"))
    }
);

command!(
    RemoveProjectNetworkCommand,
    RemoveProjectNetwork,
    Remove,
    remove,
    ProjectObservation,
    |_: &net::RemoveProjectNetworkRequest, _, digest| Ok::<_, Status>(digest),
    |intent: &net::RemoveProjectNetworkRequest, host: &HostNetwork, target: &net::NodeSession| {
        host.removal(intent, target.clone())
            .map(wire::observation)
            .map_err(status)
    }
);

fn confirmed_rejection(error: &Status) -> bool {
    matches!(
        error.code(),
        tonic::Code::InvalidArgument | tonic::Code::FailedPrecondition | tonic::Code::AlreadyExists
    )
}

fn status(error: NetError) -> Status {
    match error {
        NetError::InvalidArgument(message) => invalid(&message),
        NetError::Stale(message) => Status::failed_precondition(message),
        NetError::Conflict(message) => Status::already_exists(message),
        NetError::Pending(message) => Status::unavailable(message),
        NetError::PathBusy | NetError::AllocatorShutdownTimeout => {
            Status::unavailable(error.to_string())
        }
        NetError::UnversionedJournalLock | NetError::PipeWriterSpawn(_) => {
            tracing::warn!(%error, "Network realization is unavailable");
            unavailable()
        }
        NetError::Kernel(message) | NetError::Journal(message) | NetError::Quarantined(message) => {
            tracing::warn!(%message, "Network realization is unavailable");
            unavailable()
        }
    }
}

fn invalid(message: &str) -> Status {
    Status::invalid_argument(message)
}

fn unavailable() -> Status {
    Status::unavailable("network realization is unavailable")
}

fn expired() -> Status {
    Status::deadline_exceeded("network command deadline elapsed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use cv_net::overlay::{PathHealth, Underlay};

    #[test]
    fn any_quarantined_project_excludes_compute_inventory_until_recovery() {
        let underlay = Underlay {
            interface: "fabric0".into(),
            endpoint: "192.0.2.10".parse().unwrap(),
            path_mtu: 1500,
        };
        let health = PathHealth::default();
        let inventory_health = health.clone();
        assert!(underlay_readiness(&underlay, &inventory_health, 1500).ready);
        health.set("project-one", false);
        health.set("project-two", false);
        assert!(!underlay_readiness(&underlay, &inventory_health, 1500).ready);
        health.set("project-one", true);
        assert!(!underlay_readiness(&underlay, &inventory_health, 1500).ready);
        health.set("project-two", true);
        assert!(underlay_readiness(&underlay, &inventory_health, 1500).ready);
        assert!(!underlay_readiness(&underlay, &inventory_health, 1499).ready);
    }
}
