use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use cv_fabric::service::AuthorizedService;
use cv_iam::MetaAction;
use openraft::{
    async_runtime::watch::WatchReceiver,
    errors::{ChangeMembershipError, ClientWriteError, PreconditionFailed, RaftError},
    impls::ChangeMembers,
    membership::{RaftMembership, RaftMembershipEdit},
    raft::Precondition,
    type_config::alias::{CommittedLeaderIdOf, LogIdOf},
    Membership, RaftMetrics,
};
use serde::{Deserialize, Deserializer, Serialize};
use tokio::{
    sync::{Mutex, RwLock},
    time::{timeout_at, Instant},
};

use crate::{MetaError, RaftStore};

use super::{
    network::{
        public_address, unavailable, Network, PeerAddress, WriteAttempt, WriteFailure,
        APPEND_OVERHEAD, SNAPSHOT_CHUNK_BYTES,
    },
    node::{self, MetaRaft},
    service_identity::MetaCall,
    MemberNode, RedbStateMachine, TypeConfig,
};

/// The leader's view of the committed cluster membership and its local Raft progress.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterStatus {
    /// ID of the leader, if known.
    pub leader: Option<u64>,
    /// Voters and learners, keyed by Raft node ID.
    pub members: BTreeMap<u64, ClusterMember>,
    /// Index of the last applied Raft entry, if any.
    pub applied: Option<u64>,
    /// Index of the last Raft entry covered by a completed snapshot, if any.
    pub snapshot_index: Option<u64>,
    /// Current Raft term.
    pub term: u64,
    /// Blocking replication errors reported by the leader, keyed by Raft node ID.
    pub replication_errors: BTreeMap<u64, String>,
}

/// The advertised address and role of a member.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterMember {
    /// Normalized mTLS `host:port` address. Empty if an older entry has no usable endpoint.
    pub addr: String,
    /// Certificate node ID authorized for this Raft member.
    pub node_id: String,
    /// True for a voter in any active voter set during joint consensus.
    pub voter: bool,
}

pub(crate) const fn default_promotion_max_lag() -> u64 {
    64
}

const MAX_METASTORE_VOTERS: usize = 5;
// Allow the union of two voter sets at spec 0001's largest MetaStore layout.
const MAX_PROMOTE_MEMBER_IDS: usize = 2 * MAX_METASTORE_VOTERS;

#[derive(Clone, Serialize, Deserialize)]
pub(super) enum AdminRequest {
    AddLearner { id: u64, member: MemberNode },
    Promote(#[serde(deserialize_with = "decode_promote_ids")] BTreeSet<u64>),
    Remove(u64),
    Status,
    UpdateAddress { id: u64, member: MemberNode },
}

fn decode_promote_ids<'de, D: Deserializer<'de>>(decoder: D) -> Result<BTreeSet<u64>, D::Error> {
    use serde::de::{Error, SeqAccess, Visitor};

    struct PromoteIds;

    impl<'de> Visitor<'de> for PromoteIds {
        type Value = BTreeSet<u64>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "at most {MAX_PROMOTE_MEMBER_IDS} Raft node IDs")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut input: A) -> Result<Self::Value, A::Error> {
            // Postcard omits the count if it exceeds the number of remaining bytes.
            let count = input
                .size_hint()
                .ok_or_else(|| A::Error::custom("missing or truncated promotion ID list"))?;
            if count > MAX_PROMOTE_MEMBER_IDS {
                return Err(A::Error::custom("too many promotion IDs"));
            }

            let mut ids = BTreeSet::new();
            for _ in 0..count {
                let id = input
                    .next_element()?
                    .ok_or_else(|| A::Error::custom("truncated promotion ID list"))?;
                ids.insert(id);
            }
            Ok(ids)
        }
    }

    decoder.deserialize_seq(PromoteIds)
}

impl AdminRequest {
    pub(super) fn action(&self) -> (MetaAction, &'static str) {
        match self {
            Self::Status => (MetaAction::Status, "Status"),
            Self::AddLearner { .. } => (MetaAction::AddLearner, "AddLearner"),
            Self::Promote(_) => (MetaAction::Promote, "Promote"),
            Self::Remove(_) => (MetaAction::Remove, "Remove"),
            Self::UpdateAddress { .. } => (MetaAction::UpdateAddress, "UpdateAddress"),
        }
    }

    pub(super) fn covered_by(&self, members: &BTreeSet<u64>) -> bool {
        match self {
            Self::Status => true,
            Self::AddLearner { id, .. } | Self::UpdateAddress { id, .. } | Self::Remove(id) => {
                members.contains(id)
            }
            Self::Promote(ids) => !ids.is_empty() && ids.is_subset(members),
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(super) enum AdminResponse {
    Changed,
    Status(ClusterStatus),
}

impl RaftStore {
    /// Adds a learner with an advertised address and expected certificate node ID.
    /// Verifies the endpoint's certificate node ID and Raft ID before admission.
    /// Repeating an add with the same binding succeeds.
    pub async fn add_learner(
        &self,
        id: u64,
        addr: impl Into<String>,
        node_id: impl Into<String>,
    ) -> Result<(), MetaError> {
        self.change(AdminRequest::AddLearner {
            id,
            member: MemberNode {
                addr: addr.into(),
                node_id: node_id.into(),
            },
        })
        .await
    }

    /// Promotes the given learners while retaining the current voters.
    /// Accepts up to ten distinct node IDs, ignoring duplicates.
    /// Each learner must have matched a leader log index within `MetaConfig::promotion_max_lag`.
    /// The leader completes any interrupted joint configuration before processing a mutation.
    pub async fn promote(&self, ids: impl IntoIterator<Item = u64>) -> Result<(), MetaError> {
        let mut members = BTreeSet::new();
        for id in ids {
            members.insert(id);
            if members.len() > MAX_PROMOTE_MEMBER_IDS {
                return Err(MetaError::InvalidArgument(format!(
                    "promotion accepts at most {MAX_PROMOTE_MEMBER_IDS} distinct node IDs"
                )));
            }
        }
        self.change(AdminRequest::Promote(members)).await
    }

    /// Removes a voter or learner, including its address. At least one voter must remain.
    /// Removing an absent ID succeeds.
    pub async fn remove(&self, id: u64) -> Result<(), MetaError> {
        self.change(AdminRequest::Remove(id)).await
    }

    /// Updates a binding after verifying the expected certificate node ID and Raft ID.
    pub async fn update_address(
        &self,
        id: u64,
        addr: impl Into<String>,
        node_id: impl Into<String>,
    ) -> Result<(), MetaError> {
        self.change(AdminRequest::UpdateAddress {
            id,
            member: MemberNode {
                addr: addr.into(),
                node_id: node_id.into(),
            },
        })
        .await
    }

    /// Requests the current cluster status from the leader.
    pub async fn status(&self) -> Result<ClusterStatus, MetaError> {
        match self.admin(AdminRequest::Status).await? {
            AdminResponse::Status(status) => Ok(status),
            AdminResponse::Changed => Err(unavailable("unexpected admin status response")),
        }
    }

    async fn change(&self, request: AdminRequest) -> Result<(), MetaError> {
        match self.admin(request).await? {
            AdminResponse::Changed => Ok(()),
            AdminResponse::Status(_) => Err(unavailable("unexpected membership change response")),
        }
    }

    async fn admin(&self, request: AdminRequest) -> Result<AdminResponse, MetaError> {
        let request = &request;
        let n = &self.node;
        if (self.has_component_client() || n.services.requires_service())
            && self.component_identity().is_none()
        {
            return Err(unavailable("metadata service identity is unavailable"));
        }
        check_size(request, n.max_command_bytes)?;
        let until = Instant::now() + n.rpc_timeout;
        self.route_to_leader(until, "admin request", |id, peer| async move {
            if id == *n.raft.node_id() {
                let evidence = if let Some(service) = self.component_identity() {
                    let call = MetaCall::admin(id, request.clone());
                    match n.local_service_call(&service, &call).await {
                        Ok(evidence)
                            if n.admin.permits_network(
                                request,
                                &evidence.caller().instance().node_id,
                            ) =>
                        {
                            Some(evidence)
                        }
                        Ok(_) => {
                            return Ok(Err(MetaError::PermissionDenied(
                                "membership mutation requires operator authorization".into(),
                            )))
                        }
                        Err(error) => return Ok(Err(error)),
                    }
                } else if self.has_component_client() || n.services.requires_service() {
                    return Ok(Err(unavailable("metadata service identity is unavailable")));
                } else {
                    None
                };
                let deadline = evidence
                    .as_ref()
                    .map_or(until, |evidence| until.min(evidence.valid_until()));
                let authorization = evidence.as_ref().map(|evidence| AdminAuthorization {
                    machine: &n.state,
                    evidence,
                    sender: id,
                });
                n.admin
                    .execute(
                        &n.raft,
                        &n.protocol,
                        n.max_command_bytes,
                        deadline,
                        request,
                        authorization,
                    )
                    .await
            } else {
                if self.has_component_client() {
                    return Ok(Err(MetaError::PermissionDenied(
                        "component client cannot dispatch Admin".into(),
                    )));
                }
                n.network
                    .forward_request(id, &peer, request, until, async |client, request| {
                        client.admin(request).await
                    })
                    .await
            }
        })
        .await
    }
}

pub(super) struct AdminAuthorization<'a> {
    pub machine: &'a RedbStateMachine,
    pub evidence: &'a AuthorizedService,
    pub sender: u64,
}

pub(crate) struct Admin {
    mutation: Mutex<()>,
    network: Network,
    identities: BTreeSet<String>,
}

impl Admin {
    pub(super) fn new(network: Network, identities: BTreeSet<String>) -> Self {
        Self {
            mutation: Mutex::new(()),
            network,
            identities,
        }
    }

    pub(super) fn permits_network(&self, request: &AdminRequest, node: &str) -> bool {
        matches!(request, AdminRequest::Status) || self.identities.contains(node)
    }

    pub(super) async fn execute(
        &self,
        raft: &MetaRaft,
        protocol: &RwLock<()>,
        max_command_bytes: usize,
        until: Instant,
        request: &AdminRequest,
        authorization: Option<AdminAuthorization<'_>>,
    ) -> WriteAttempt<AdminResponse> {
        let status = matches!(request, AdminRequest::Status);
        let leader = node::wait_for_applied_leader(raft, until).await?;
        let (metrics, _mutation) = if status {
            (observe(raft, leader, until, false, 0).await?, None)
        } else {
            // Wait for inherited recovery before taking the mutation gate.
            observe(raft, leader, until, true, 0).await?;
            let guard = timeout_at(until, self.mutation.lock()).await.map_err(|_| {
                WriteFailure::NotSent(
                    "deadline elapsed waiting for another membership change".into(),
                )
            })?;
            (observe(raft, leader, until, true, 0).await?, Some(guard))
        };
        if status {
            return Ok(Ok(AdminResponse::Status(status_from(
                &metrics,
                &self.network,
            ))));
        }
        let change = MembershipChange {
            raft,
            protocol,
            leader,
            until,
            max_membership_bytes: max_command_bytes.min(SNAPSHOT_CHUNK_BYTES - APPEND_OVERHEAD),
            authorization,
        };
        let edit = match membership_edit(request, &metrics, raft.config().replication_lag_threshold)
        {
            Ok(Some(edit)) => edit,
            Ok(None) => return Ok(Ok(AdminResponse::Changed)),
            Err(error) => return Ok(Err(error)),
        };
        if let ChangeMembers::AddNodes(nodes) | ChangeMembers::SetNodes(nodes) = &edit {
            // The edit preserves the exact certificate and endpoint checked by the probe.
            for (&id, member) in nodes {
                if let Err(error) = self.network.probe(id, member, until).await {
                    return Ok(Err(error));
                }
            }
        }
        change
            .submit(&metrics, edit, matches!(request, AdminRequest::Promote(_)))
            .await
            .map(|result| result.map(|_| AdminResponse::Changed))
    }
    /// Complete a prior leader's committed joint configuration under Raft's own authority.
    pub(super) async fn recover_joint(
        &self,
        raft: &MetaRaft,
        protocol: &RwLock<()>,
        max_command_bytes: usize,
        budget: Duration,
    ) {
        let mut metrics = raft.metrics();
        loop {
            let candidate = {
                let view = metrics.borrow_and_update();
                let committed = &view.committed_membership_config;
                node::applied_leader(&view).filter(|leader| {
                    view.current_leader == Some(*raft.node_id())
                        && committed.log_id() == view.membership_config.log_id()
                        && committed
                            .log_id()
                            .is_some_and(|log| log.leader_id != *leader)
                        && finish_joint(committed.membership()).is_some()
                })
            };
            if let Some(leader) = candidate {
                let until = Instant::now() + budget;
                let result = async {
                    let _mutation = timeout_at(until, self.mutation.lock()).await.ok()?;
                    let view = observe(raft, leader, until, false, 0).await.ok()?;
                    let committed = &view.committed_membership_config;
                    if committed.log_id() != view.membership_config.log_id()
                        || committed.log_id().is_none_or(|log| log.leader_id == leader)
                    {
                        return None;
                    }
                    let edit = finish_joint(committed.membership())?;
                    MembershipChange {
                        raft,
                        protocol,
                        leader,
                        until,
                        max_membership_bytes: max_command_bytes
                            .min(SNAPSHOT_CHUNK_BYTES - APPEND_OVERHEAD),
                        authorization: None,
                    }
                    .submit(&view, edit, false)
                    .await
                    .ok()?
                    .ok()
                }
                .await;
                if result.is_some() {
                    continue;
                }
                tokio::select! {
                    changed = metrics.changed() => {
                        if changed.is_err() { return; }
                    }
                    () = tokio::time::sleep(Duration::from_millis(100)) => {}
                }
            } else if metrics.changed().await.is_err() {
                return;
            }
        }
    }
}

async fn observe(
    raft: &MetaRaft,
    leader: CommittedLeaderIdOf<TypeConfig>,
    until: Instant,
    settled: bool,
    minimum_index: u64,
) -> Result<RaftMetrics<TypeConfig>, WriteFailure> {
    let remaining = || until.saturating_duration_since(Instant::now());
    let applied = node::read_index(raft, remaining()).await?;
    let minimum_index = minimum_index.max(applied.index);
    // A retried mutation can return success without appending when the desired
    // membership is already committed. Observe that state after a fresh ReadIndex.
    let leads = |metrics: &RaftMetrics<TypeConfig>| {
        metrics.current_leader == Some(*raft.node_id())
            && node::applied_leader(metrics) == Some(leader)
    };
    let metrics = raft
        .wait(Some(remaining()))
        .metrics(
            |metrics| {
                !leads(metrics)
                    || (metrics
                        .last_applied
                        .is_some_and(|log| log.index >= minimum_index)
                        && (!settled
                            || metrics.membership_config.log_id()
                                == metrics.committed_membership_config.log_id()
                                && finish_joint(metrics.membership_config.membership()).is_none()))
            },
            "apply through admin ReadIndex and wait for pending membership",
        )
        .await
        .map_err(|error| WriteFailure::NotSent(error.to_string()))?;
    if !leads(&metrics) {
        return Err(WriteFailure::Rejected(node::leader_hint(&metrics)));
    }
    Ok(metrics)
}

fn finish_joint(
    membership: &Membership<u64, MemberNode>,
) -> Option<ChangeMembers<u64, MemberNode>> {
    let configs = membership.get_joint_config();
    // OpenRaft appends the target voter set last. retain=false drops any outgoing voters
    // while preserving learners that were already outside the voter sets.
    (configs.len() > 1).then(|| ChangeMembers::ReplaceAllVoters(configs.last().unwrap().clone()))
}

struct MembershipChange<'a> {
    raft: &'a MetaRaft,
    protocol: &'a RwLock<()>,
    leader: CommittedLeaderIdOf<TypeConfig>,
    until: Instant,
    max_membership_bytes: usize,
    authorization: Option<AdminAuthorization<'a>>,
}

impl MembershipChange<'_> {
    async fn submit(
        &self,
        metrics: &RaftMetrics<TypeConfig>,
        edit: ChangeMembers<u64, MemberNode>,
        guard_tip: bool,
    ) -> WriteAttempt<LogIdOf<TypeConfig>> {
        let Self {
            raft,
            protocol,
            leader,
            until,
            max_membership_bytes,
            ref authorization,
        } = *self;
        let effective = metrics.membership_config.membership();
        let target = match edit.clone().apply(effective, false) {
            Ok(target) => target,
            Err(error) => return Ok(Err(MetaError::InvalidArgument(error.to_string()))),
        };
        // Both log entry forms must fit AppendEntries and the snapshot metadata header.
        if let Err(error) = check_size(&target, max_membership_bytes).and_then(|()| {
            if effective.supports_direct_transition_to(&target) {
                Ok(())
            } else {
                check_size(&effective.joint_with(&target), max_membership_bytes)
            }
        }) {
            return Ok(Err(error));
        }

        let mut preconditions = vec![
            Precondition::CommittedLeaderId {
                committed_leader_id: leader,
            },
            Precondition::LastMembershipLogId {
                last_membership_log_id: *metrics.membership_config.log_id(),
            },
        ];
        let _gate = timeout_at(until, protocol.write()).await.map_err(|_| {
            WriteFailure::NotSent("admin deadline elapsed before submission".into())
        })?;
        if until <= Instant::now() {
            return Err(WriteFailure::NotSent(
                "admin deadline elapsed before submission".into(),
            ));
        }
        if let Some(authorization) = authorization {
            let tip = authorization
                .machine
                .authorization_tip(
                    authorization.evidence.compares(),
                    (
                        authorization.sender,
                        &authorization.evidence.caller().instance().node_id,
                    ),
                )
                .map_err(WriteFailure::unknown)?;
            let Some(tip) = tip else {
                return Ok(Err(MetaError::PermissionDenied(
                    "service authorization changed".into(),
                )));
            };
            let current_tip = raft
                .with_raft_state(|state| state.log_ids.last().copied())
                .await
                .map_err(WriteFailure::unknown)?;
            if current_tip != Some(tip) || (guard_tip && metrics.last_log_index != Some(tip.index))
            {
                return Err(WriteFailure::NotSent(
                    "metadata changed during admin authorization".into(),
                ));
            }
            preconditions.push(Precondition::LastLogId {
                last_log_id: Some(tip),
            });
        } else if guard_tip {
            preconditions.push(Precondition::LastLogId {
                last_log_id: metrics
                    .last_log_index
                    .map(|index| LogIdOf::<TypeConfig>::new(leader, index)),
            });
        }
        match timeout_at(until, raft.change_membership_if(edit, false, preconditions))
            .await
            .map_err(WriteFailure::unknown)?
        {
            Ok(response) => Ok(Ok(response.log_id)),
            Err(RaftError::APIError(ClientWriteError::ChangeMembershipError(
                ChangeMembershipError::EmptyMembership(error),
            ))) => Ok(Err(MetaError::InvalidArgument(error.to_string()))),
            Err(RaftError::APIError(ClientWriteError::PreconditionFailed(
                error @ PreconditionFailed::LastLogIdMismatch { .. },
            ))) => Err(WriteFailure::NotSent(error.to_string())),
            // An error after submission could occur after a joint configuration was committed.
            Err(error) => Err(WriteFailure::unknown(error)),
        }
    }
}

fn membership_edit(
    request: &AdminRequest,
    metrics: &RaftMetrics<TypeConfig>,
    max_lag: u64,
) -> Result<Option<ChangeMembers<u64, MemberNode>>, MetaError> {
    let membership = metrics.membership_config.membership();
    let configs = membership.get_joint_config();
    let target = configs
        .last()
        .ok_or_else(|| unavailable("cluster is not initialized"))?;
    let edit = match request {
        AdminRequest::AddLearner { id, member } => {
            validate_binding(membership, *id, member)?;
            if let Some(node) = membership.get_node(id) {
                return if node == member {
                    Ok(None)
                } else {
                    Err(MetaError::InvalidArgument(format!(
                        "Raft node {id} already has a binding (use update_address to change it)"
                    )))
                };
            }
            ChangeMembers::AddNodes(BTreeMap::from([(*id, member.clone())]))
        }
        AdminRequest::UpdateAddress { id, member } => {
            let current = membership.get_node(id).ok_or_else(|| {
                MetaError::InvalidArgument(format!("Raft node {id} is not a member"))
            })?;
            validate_binding(membership, *id, member)?;
            if current == member {
                return Ok(None);
            }
            ChangeMembers::SetNodes(BTreeMap::from([(*id, member.clone())]))
        }
        AdminRequest::Promote(ids) => {
            if ids.is_empty() {
                return Err(MetaError::InvalidArgument(
                    "promotion requires at least one node ID".into(),
                ));
            }
            let tip = metrics.last_log_index.unwrap_or_default();
            for id in ids.difference(target) {
                if membership.get_node(id).is_none() {
                    return Err(MetaError::InvalidArgument(format!(
                        "Raft learner {id} is not a member"
                    )));
                }
                let matched = metrics
                    .replication
                    .as_ref()
                    .and_then(|peers| peers.get(id))
                    .and_then(Option::as_ref);
                if matched.is_none_or(|log| tip.saturating_sub(log.index) > max_lag) {
                    let matched = matched.map(|log| log.index);
                    return Err(MetaError::InvalidArgument(format!(
                        "Raft learner {id} is not caught up (matched index {matched:?}, leader log index {tip}, maximum lag {max_lag})"
                    )));
                }
            }
            if configs.len() == 1 && ids.is_subset(target) {
                return Ok(None);
            }
            ChangeMembers::AddVoterIds(ids.clone())
        }
        AdminRequest::Remove(id) => {
            if membership.get_node(id).is_none() {
                return Ok(None);
            }
            let ids = BTreeSet::from([*id]);
            if configs.iter().any(|voters| voters.contains(id)) {
                if target == &ids {
                    return Err(MetaError::InvalidArgument(format!(
                        "cannot remove the last Raft voter {id}"
                    )));
                }
                ChangeMembers::Batch(vec![
                    ChangeMembers::RemoveVoters(ids.clone()),
                    ChangeMembers::RemoveNodes(ids),
                ])
            } else {
                ChangeMembers::RemoveNodes(ids)
            }
        }
        AdminRequest::Status => return Ok(None),
    };
    Ok(Some(edit))
}

pub(super) fn status_from(metrics: &RaftMetrics<TypeConfig>, network: &Network) -> ClusterStatus {
    let membership = metrics.committed_membership_config.membership();
    let voters: BTreeSet<_> = membership.voter_ids().collect();
    ClusterStatus {
        leader: metrics.current_leader,
        members: membership
            .nodes()
            .map(|(&id, node)| {
                (
                    id,
                    ClusterMember {
                        addr: public_address(&node.addr).unwrap_or_default(),
                        node_id: node.node_id.clone(),
                        voter: voters.contains(&id),
                    },
                )
            })
            .collect(),
        applied: metrics.last_applied.map(|log| log.index),
        snapshot_index: metrics.snapshot.map(|log| log.index),
        term: metrics.current_term,
        replication_errors: network.replication_errors(membership),
    }
}

fn validate_binding(
    membership: &Membership<u64, MemberNode>,
    id: u64,
    member: &MemberNode,
) -> Result<(), MetaError> {
    let key = PeerAddress::parse(&member.addr)?.duplicate_key();
    if let Some((&other, _)) = membership.nodes().find(|(other, node)| {
        **other != id
            && PeerAddress::parse(&node.addr).is_ok_and(|address| address.duplicate_key() == key)
    }) {
        return Err(MetaError::InvalidArgument(format!(
            "duplicate Raft peer endpoint {key} already belongs to node {other}"
        )));
    }
    if !cv_fabric::valid_node_id(&member.node_id) {
        return Err(MetaError::InvalidArgument("invalid fabric node ID".into()));
    }
    if let Some((&other, _)) = membership
        .nodes()
        .find(|(other, node)| **other != id && node.node_id == member.node_id)
    {
        return Err(MetaError::InvalidArgument(format!(
            "fabric node ID already belongs to Raft node {other}"
        )));
    }
    Ok(())
}

fn check_size(value: &impl Serialize, limit: usize) -> Result<(), MetaError> {
    if postcard::experimental::serialized_size(value).map_err(unavailable)? > limit {
        return Err(MetaError::TooLarge);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use openraft::{type_config::alias::StoredMembershipOf, vote::RaftLeaderId};

    use super::*;

    #[test]
    fn promotion_decodes_at_member_limit() {
        let ids = (1..=10).collect::<BTreeSet<_>>();
        let data = postcard::to_stdvec(&AdminRequest::Promote(ids.clone())).unwrap();
        assert!(matches!(
            super::super::decode(&data),
            Ok(AdminRequest::Promote(decoded)) if decoded == ids
        ));
    }

    #[test]
    fn promotion_checks_lag_and_can_finish_the_committed_joint_config() {
        let mut metrics = RaftMetrics::<TypeConfig>::new_initial(1);
        let leader = metrics.vote.leader_id().to_committed();
        let log_id = |index| LogIdOf::<TypeConfig>::new(leader, index);
        let membership = Membership::new(
            vec![BTreeSet::from([1])],
            BTreeMap::from([
                (
                    1,
                    MemberNode {
                        addr: "voter.invalid:1234".into(),
                        node_id: "node-1".into(),
                    },
                ),
                (
                    2,
                    MemberNode {
                        addr: "learner-a.invalid:1234".into(),
                        node_id: "node-2".into(),
                    },
                ),
                (
                    3,
                    MemberNode {
                        addr: "learner-b.invalid:1234".into(),
                        node_id: "node-3".into(),
                    },
                ),
            ]),
        )
        .unwrap();
        metrics.membership_config = Arc::new(StoredMembershipOf::<TypeConfig>::new(
            Some(log_id(7)),
            membership.clone(),
        ));
        metrics.last_log_index = Some(10);
        metrics.replication = Some(BTreeMap::from([
            (2, Some(log_id(9))),
            (3, Some(log_id(10))),
        ]));
        let promote = AdminRequest::Promote(BTreeSet::from([2, 3]));

        assert!(matches!(
            membership_edit(&promote, &metrics, 0),
            Err(MetaError::InvalidArgument(message)) if message.contains("learner 2 is not caught up")
        ));
        let edit = membership_edit(&promote, &metrics, 1).unwrap().unwrap();
        let target = edit.apply(&membership, false).unwrap();
        assert_eq!(target.get_joint_config(), &[BTreeSet::from([1, 2, 3])]);
        assert!(!membership.supports_direct_transition_to(&target));

        let joint = membership.joint_with(&target);
        assert_eq!(
            finish_joint(&joint).unwrap().apply(&joint, false).unwrap(),
            target
        );
        assert!(finish_joint(&target).is_none());
    }
}
