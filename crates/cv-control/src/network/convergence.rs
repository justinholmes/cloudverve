//! Durable desired firewall state, serving obligations and attachment fencing.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use cv_api::{
    ApiError, ErrorDetail, FirewallMutationKind, FirewallOperationOrigin, MutationPlan, Operation,
    OperationAccess, OperationUpdate, Operations,
};
use cv_fabric::network as wire;
use cv_iam::{Principal, ResourceKind};
use cv_meta::{Compare, KeyValue, MetaStore, Op};
use cv_net::model::{
    Action, Attachment, AttachmentKey, Direction, FirewallRule, FirewallSnapshot,
    ForwardingAdmission, Ipv4Cidr, NetworkCommand, NodeSession, PolicyAck, ProjectObservation,
    Protocol, SnapshotDigest, WithdrawalProof,
};
use cv_registry::{RegistryError, Role};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use super::{
    ipam::{
        attachment_record_key, changed, corrupt, decode, exists, fence, invalid, next, project_id,
        project_key, put, resource, status, withdrawal_key, withdrawal_required, NetworkRepo,
        ProjectState, VerifiedWithdrawal,
    },
    recovery::{RecoveryScope, RestoreAssignment},
};

#[derive(Clone, Debug)]
pub enum FirewallChange {
    Create(FirewallRule),
    Update(FirewallRule),
    Delete { name: String },
}

impl FirewallChange {
    pub(super) fn access(&self) -> (&str, &'static str, FirewallMutationKind) {
        match self {
            Self::Create(rule) => (
                &rule.name,
                "compute:firewalls.create",
                FirewallMutationKind::Create,
            ),
            Self::Update(rule) => (
                &rule.name,
                "compute:firewalls.update",
                FirewallMutationKind::Update,
            ),
            Self::Delete { name } => (
                name,
                "compute:firewalls.delete",
                FirewallMutationKind::Delete,
            ),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DesiredFirewall {
    pub rule: FirewallRule,
    pub generation: u64,
}

/// Transport for the existing M4 command service. Implementations must use the
/// service token manager for the node-agent audience, pin the compute assignment
/// and bind replies to the authenticated session. The receiving command service
/// verifies each method's grant and delegation for tenant work.
#[async_trait]
pub trait PolicyTransport: Send + Sync {
    async fn describe(
        &self,
        project: &str,
        target: &NodeSession,
        assignment: Uuid,
        operation: &str,
    ) -> Result<ProjectObservation, ApiError>;

    async fn apply(
        &self,
        command: NetworkCommand<FirewallSnapshot>,
        assignment: Uuid,
        operation: &str,
    ) -> Result<PolicyAck, PolicyApplyError>;
}

#[derive(Debug)]
pub enum PolicyApplyError {
    Retry,
    /// A verified rejection of the complete policy by the expected agent.
    Rejected(ApiError),
}

/// Exact old assignment whose local and remote paths must stay closed.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WithdrawalIntent {
    pub proof: WithdrawalProof,
    pub node_assignment: Uuid,
}

pub enum WithdrawalEvidence {
    /// Construct from a reply bound to the authenticated node's current session.
    Node {
        proof: WithdrawalProof,
        peer: NodeSession,
    },
    /// Identifier of an out-of-band, independently durable dataplane fence.
    Fence {
        project: String,
        attachment: AttachmentKey,
        fence_id: Uuid,
    },
}

#[async_trait]
pub trait DataplaneFenceVerifier: Send + Sync {
    /// Verify all paths (TAP, service, gateway and overlay) for this exact intent.
    async fn verify(&self, fence_id: Uuid, intent: &WithdrawalIntent) -> Result<(), ApiError>;
}

#[derive(Clone, Default, Deserialize, Serialize)]
struct PolicyState {
    generation: u64,
    digest: SnapshotDigest,
    rollout: Option<Rollout>,
}

#[derive(Clone, Deserialize, Serialize)]
struct Rollout {
    operation: String,
    nodes: BTreeMap<String, Obligation>,
}

#[derive(Clone, Deserialize, Serialize)]
struct Obligation {
    assignment: Uuid,
    attachments: BTreeSet<AttachmentKey>,
    ack: Option<NodeSession>,
    rejection: Option<ErrorDetail>,
    attempts: u32,
    retry_at_ms: u64,
}

impl Obligation {
    fn new(assignment: Uuid) -> Self {
        Self {
            assignment,
            attachments: BTreeSet::new(),
            ack: None,
            rejection: None,
            attempts: 0,
            retry_at_ms: 0,
        }
    }

    fn defer(&mut self, now_ms: u64, call_budget_ms: u64) {
        self.attempts = self.attempts.saturating_add(1);
        let delay_ms = 250 * (1 << self.attempts.min(7));
        self.retry_at_ms = now_ms.saturating_add(delay_ms.max(call_budget_ms));
    }
}

fn now_ms() -> u64 {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    elapsed.as_millis().try_into().unwrap_or(u64::MAX)
}

#[derive(Serialize, Deserialize)]
pub(super) struct AdmissionRecord {
    pub(super) admission: ForwardingAdmission,
    node_assignment: Uuid,
}

pub struct NetworkController<S: MetaStore + ?Sized> {
    pub(super) repo: Arc<NetworkRepo<S>>,
    operations: Operations<S>,
    transport: Arc<dyn PolicyTransport>,
    fence_verifier: Arc<dyn DataplaneFenceVerifier>,
}

impl<S: MetaStore + ?Sized> NetworkController<S> {
    pub fn new(
        repo: Arc<NetworkRepo<S>>,
        transport: Arc<dyn PolicyTransport>,
        fence_verifier: Arc<dyn DataplaneFenceVerifier>,
    ) -> Self {
        Self {
            operations: Operations::new(repo.store.clone()),
            repo,
            transport,
            fence_verifier,
        }
    }

    pub async fn plan_firewall(
        &self,
        caller: &Principal,
        change: FirewallChange,
    ) -> Result<MutationPlan<Operation>, ApiError> {
        let (name, permission, mutation) = change.access();
        let name = name.to_owned();
        let target = resource(&name, ResourceKind::Firewall)?;
        let project = target.project().ok_or_else(corrupt)?;
        let scope = if mutation == FirewallMutationKind::Create {
            target.policy_ancestors().next().ok_or_else(corrupt)?
        } else {
            target
        };
        let (grants, mut compares) = self
            .repo
            .iam
            .authorize(caller, scope, &[permission], Default::default())
            .await?;
        if !grants.contains(permission) {
            return Err(ApiError::PermissionDenied("Permission denied".into()));
        }
        compares.extend(self.project_fences(project).await?);
        let topology = self.repo.load(project).await?;
        compares.push(topology.overlay_fence.clone());
        let (current, policy_fence) = self.policy(project).await?;
        compares.push(policy_fence);
        let mut ops = Vec::new();
        let mut nodes = BTreeMap::new();
        if let Some(old) = &current.rollout {
            if !old.nodes.values().any(|node| node.rejection.is_some()) {
                return Err(precondition("A firewall generation is pending"));
            }
            let correction = self
                .operations
                .plan_update(
                    &old.operation,
                    Some(rollout_metadata(current.generation, old, None)),
                    OperationUpdate::Failed(precondition(
                        "Firewall generation was superseded after permanent rejection",
                    )),
                )
                .await?;
            compares.extend(correction.compares);
            ops.extend(correction.ops);
            for (node, obligation) in &old.nodes {
                if !self.withdrawn(project, node, obligation).await? {
                    let mut carry = Obligation::new(obligation.assignment);
                    carry.attachments.clone_from(&obligation.attachments);
                    nodes.insert(node.clone(), carry);
                }
            }
        }

        let mut rules = self.rules(project).await?;
        let index = rules.iter().position(|rule| rule.name == name);
        match (mutation, index) {
            (FirewallMutationKind::Create, Some(_)) => {
                return Err(exists("Firewall rule already exists"))
            }
            (FirewallMutationKind::Delete | FirewallMutationKind::Update, None) => {
                return Err(missing_rule())
            }
            _ => {}
        }
        let key = rule_key(&name);
        let previous = self.repo.store.get(&key).await?;
        if previous.is_some() != index.is_some() {
            return Err(changed());
        }
        compares.push(
            previous
                .as_ref()
                .map_or_else(|| Compare::Missing(key.clone()), fence),
        );
        #[derive(Deserialize)]
        struct StoredIdentity {
            uid: Option<Uuid>,
        }
        let resource_uid = previous
            .as_ref()
            .map(decode::<StoredIdentity>)
            .transpose()?
            .and_then(|record| record.uid)
            .unwrap_or_else(Uuid::new_v4);
        let submitter = caller.stable_identity();
        let access = OperationAccess {
            target: name.clone(),
            submitter: submitter.clone(),
            firewall_mutation: mutation,
        };
        let generation = current
            .generation
            .checked_add(1)
            .ok_or_else(|| super::ipam::exhausted("Firewall generation exhausted"))?;
        let mut operation = self.operations.plan_create_firewall_with_origin(
            access,
            FirewallOperationOrigin {
                resource_uid,
                credential_epoch: caller.credential_epoch(),
            },
            Some(json!({"generation": generation})),
        )?;
        let operation_id = operation
            .result
            .name
            .rsplit('/')
            .next()
            .ok_or_else(corrupt)?;
        let audit_key = project_key(project, "network-audit", operation_id);
        ops.push(put(
            audit_key,
            &json!({
                "caller": submitter, "project": project, "target": name, "permission": permission,
                "generation": generation, "operation": operation.result.name,
            }),
        )?);
        #[derive(Serialize)]
        struct StoredRule<'a> {
            uid: Uuid,
            #[serde(flatten)]
            rule: &'a FirewallRule,
        }
        match change {
            FirewallChange::Create(rule) => {
                ops.push(put(
                    key,
                    &StoredRule {
                        uid: resource_uid,
                        rule: &rule,
                    },
                )?);
                rules.push(rule);
            }
            FirewallChange::Update(rule) => {
                ops.push(put(
                    key,
                    &StoredRule {
                        uid: resource_uid,
                        rule: &rule,
                    },
                )?);
                rules[index.ok_or_else(corrupt)?] = rule;
            }
            FirewallChange::Delete { .. } => {
                ops.push(Op::Delete { key });
                rules.remove(index.ok_or_else(corrupt)?);
            }
        }
        let snapshot = FirewallSnapshot {
            project: project.into(),
            generation,
            rules,
        };
        let digest = validate_policy(&snapshot)?;

        for (attachment, _) in topology.attachments.values() {
            let assignment = topology
                .gateway_macs
                .get(&attachment.node)
                .ok_or_else(corrupt)?
                .assignment;
            if let Some(proof) = self
                .verified_proof(project, &attachment.node, assignment, attachment.key)
                .await?
            {
                compares.push(proof);
                continue;
            }
            let node = nodes
                .entry(attachment.node.clone())
                .or_insert_with(|| Obligation::new(assignment));
            if node.assignment != assignment {
                return Err(withdrawal_required());
            }
            node.attachments.insert(attachment.key);
        }
        ops.push(put(
            policy_key(project),
            &PolicyState {
                generation,
                digest,
                rollout: Some(Rollout {
                    operation: operation.result.name.clone(),
                    nodes,
                }),
            },
        )?);
        operation.compares.extend(compares);
        operation.ops.extend(ops);
        self.repo
            .store
            .preflight_txn(&operation.compares, &operation.ops, &[])?;
        Ok(operation)
    }

    pub async fn desired_firewall(&self, project: &str) -> Result<FirewallSnapshot, ApiError> {
        let mut compares = self.project_fences(project).await?;
        let (snapshot, compare) = self.read_policy_snapshot(project).await?;
        compares.push(compare);
        self.commit(compares, vec![]).await?;
        Ok(snapshot)
    }

    pub(super) async fn read_policy_snapshot(
        &self,
        project: &str,
    ) -> Result<(FirewallSnapshot, Compare), ApiError> {
        let (state, compare) = self.policy(project).await?;
        let mut rules = self.rules(project).await?;
        rules.sort_unstable_by(|a, b| (a.priority, &a.name).cmp(&(b.priority, &b.name)));
        let snapshot = FirewallSnapshot {
            project: project.into(),
            generation: state.generation,
            rules,
        };
        let valid = if state.generation == 0 {
            snapshot.rules.is_empty() && state.digest == SnapshotDigest::default()
        } else {
            snapshot.digest().map_err(|_| corrupt())? == state.digest
        };
        if !valid {
            return Err(corrupt());
        }
        Ok((snapshot, compare))
    }

    async fn policy(&self, project: &str) -> Result<(PolicyState, Compare), ApiError> {
        let key = policy_key(project);
        let entry = self.repo.store.get(&key).await?;
        match entry {
            Some(entry) => Ok((decode(&entry)?, fence(&entry))),
            None => Ok((PolicyState::default(), Compare::Missing(key))),
        }
    }

    pub(super) async fn restore_obligations(
        &self,
        project: &str,
    ) -> Result<Vec<RestoreAssignment>, ApiError> {
        let (state, _) = self.policy(project).await?;
        let mut paths = Vec::new();
        if let Some(rollout) = state.rollout {
            for (node, obligation) in rollout.nodes {
                paths.extend(obligation.attachments.into_iter().map(|attachment| {
                    RestoreAssignment {
                        project: project.into(),
                        node: node.clone(),
                        node_assignment: obligation.assignment,
                        attachment,
                    }
                }));
            }
        }
        Ok(paths)
    }

    pub(super) async fn policy_version(&self, project: &str) -> Result<(u64, Compare), ApiError> {
        let (state, compare) = self.policy(project).await?;
        Ok((state.generation, compare))
    }

    async fn rules(&self, project: &str) -> Result<Vec<FirewallRule>, ApiError> {
        self.repo
            .scan(rule_prefix(project))
            .await?
            .iter()
            .map(|entry| decode_rule(project, entry))
            .collect()
    }

    pub(super) async fn project_fences(&self, project: &str) -> Result<Vec<Compare>, ApiError> {
        project_id(project)?;
        let mut fences = self
            .repo
            .recovery
            .fences(&RecoveryScope::Forwarding)
            .await?;
        fences.push(self.repo.iam.project_revision_precondition(project).await?);
        Ok(fences)
    }

    pub(super) async fn current_session(
        &self,
        node: &str,
        assignment: Uuid,
    ) -> Result<Option<(NodeSession, [Compare; 3])>, ApiError> {
        let entry = self
            .repo
            .registry
            .get_fenced(node)
            .await
            .map_err(|e| match e {
                RegistryError::Store(error) => error.into(),
                _ => corrupt(),
            })?;
        Ok(entry.and_then(|(status, fences)| {
            let agent = status.record.agent?;
            (status.alive
                && status.record.assignment.assignment_id() == assignment
                && status.record.operator.roles.contains(&Role::Compute))
            .then(|| {
                (
                    NodeSession {
                        node: node.into(),
                        generation: agent.generation,
                    },
                    fences,
                )
            })
        }))
    }

    /// Record an authenticated observation without trusting a registry departure
    /// or allowing an acknowledgement from a replacement machine.
    pub async fn record_policy_ack(
        &self,
        ack: &PolicyAck,
        peer: &NodeSession,
    ) -> Result<(), ApiError> {
        let project = &ack.project;
        let mut compares = self.project_fences(project).await?;
        let (mut state, revision) = self.policy(project).await?;
        compares.push(revision);
        if ack.session != *peer || ack.generation != state.generation || ack.digest != state.digest
        {
            return Err(precondition(
                "Firewall acknowledgement does not match desired policy and session",
            ));
        }
        let rollout = state
            .rollout
            .as_mut()
            .ok_or_else(|| precondition("No firewall generation is pending"))?;
        let node = rollout
            .nodes
            .get_mut(&peer.node)
            .ok_or_else(|| precondition("Node has no serving obligation"))?;
        let (session, registry) = self
            .current_session(&peer.node, node.assignment)
            .await?
            .filter(|(session, _)| session == peer)
            .ok_or_else(|| precondition("Firewall acknowledgement is from a stale session"))?;
        compares.extend(registry);
        node.ack = Some(session);
        node.rejection = None;
        self.commit(compares, vec![put(policy_key(project), &state)?])
            .await
    }

    pub async fn reconcile_project(&self, project: &str) -> Result<(), ApiError> {
        self.reconcile_project_at(project, now_ms()).await
    }

    pub(super) async fn reconcile_project_at(
        &self,
        project: &str,
        now: u64,
    ) -> Result<(), ApiError> {
        const CALL_TIMEOUT: Duration = Duration::from_secs(5);
        let gate = self.project_fences(project).await?;
        let (state, _) = self.policy(project).await?;
        let Some(rollout) = state.rollout else {
            return Ok(());
        };
        let snapshot = self.desired_firewall(project).await?;
        if snapshot.generation != state.generation {
            return Err(changed());
        }
        let digest = state.digest;

        for (node, obligation) in &rollout.nodes {
            if self.withdrawn(project, node, obligation).await? || obligation.retry_at_ms > now {
                continue;
            }
            let Some((session, registry)) =
                self.current_session(node, obligation.assignment).await?
            else {
                continue;
            };
            if obligation.ack.as_ref() == Some(&session) {
                continue;
            }
            let (mut current, compare) = self.policy(project).await?;
            let Some(pending) = current
                .rollout
                .as_mut()
                .filter(|pending| pending.operation == rollout.operation)
            else {
                return Ok(());
            };
            let pending_node = pending.nodes.get_mut(node).ok_or_else(corrupt)?;
            if pending_node.ack.as_ref() == Some(&session) || pending_node.retry_at_ms > now {
                continue;
            }
            // Claim and persist one bounded attempt before making any call. Other
            // controllers observe the delay even if this process dies mid-command.
            pending_node.defer(now, 2 * CALL_TIMEOUT.as_millis() as u64);
            let compares = gate
                .iter()
                .cloned()
                .chain([compare])
                .chain(registry)
                .collect();
            self.commit(compares, vec![put(policy_key(project), &current)?])
                .await?;
            let observed = tokio::time::timeout(
                CALL_TIMEOUT,
                self.transport.describe(
                    project,
                    &session,
                    obligation.assignment,
                    &rollout.operation,
                ),
            )
            .await;
            if let Ok(Ok(observation)) = observed {
                if observation.project == project && observation.session == session {
                    if let Some(ack) = observation
                        .policy
                        .filter(|ack| matches_ack(ack, &snapshot, digest, &session))
                    {
                        self.record_policy_ack(&ack, &session).await?;
                        continue;
                    }
                }
            }
            if obligation.rejection.is_some() {
                continue;
            }
            let id = rollout.operation.rsplit('/').next().ok_or_else(corrupt)?;
            let command = NetworkCommand {
                idempotency_key: format!("{id}-{}", session.generation),
                intent_digest: digest,
                target: session.clone(),
                intent: snapshot.clone(),
            };
            match tokio::time::timeout(
                CALL_TIMEOUT,
                self.transport
                    .apply(command, obligation.assignment, &rollout.operation),
            )
            .await
            {
                Ok(Ok(ack)) if matches_ack(&ack, &snapshot, digest, &session) => {
                    self.record_policy_ack(&ack, &session).await?
                }
                Ok(Err(PolicyApplyError::Rejected(error))) => {
                    self.record_rejection(
                        project,
                        &rollout.operation,
                        &session,
                        obligation.assignment,
                        error,
                    )
                    .await?;
                }
                _ => {}
            }
        }
        self.publish_rollout(project).await
    }

    async fn record_rejection(
        &self,
        project: &str,
        operation: &str,
        session: &NodeSession,
        assignment: Uuid,
        error: ApiError,
    ) -> Result<(), ApiError> {
        let mut compares = self.project_fences(project).await?;
        let (mut state, compare) = self.policy(project).await?;
        let Some(rollout) = state
            .rollout
            .as_mut()
            .filter(|rollout| rollout.operation == operation)
        else {
            return Ok(());
        };
        let node = rollout.nodes.get_mut(&session.node).ok_or_else(corrupt)?;
        if node.ack.as_ref() == Some(session) {
            return Ok(());
        }
        let Some((_, registry)) = self
            .current_session(&session.node, assignment)
            .await?
            .filter(|(current, _)| current == session)
        else {
            return Ok(());
        };
        compares.extend(registry);
        compares.push(compare);
        // Keep persisted diagnostics bounded before writing the operation and rollout.
        let mut detail = error.detail();
        detail.message = detail.message.chars().take(256).collect();
        node.rejection = Some(detail);
        let update = self
            .operations
            .plan_update(
                operation,
                Some(rollout_metadata(state.generation, rollout, None)),
                OperationUpdate::Running,
            )
            .await?;
        compares.extend(update.compares);
        let mut ops = update.ops;
        ops.push(put(policy_key(project), &state)?);
        self.commit(compares, ops).await
    }

    async fn publish_rollout(&self, project: &str) -> Result<(), ApiError> {
        let mut compares = self.project_fences(project).await?;
        let topology = self.repo.load(project).await?;
        compares.push(topology.overlay_fence);
        let (mut state, policy_fence) = self.policy(project).await?;
        compares.push(policy_fence);
        let Some(rollout) = &state.rollout else {
            return Ok(());
        };
        let mut pending = Vec::new();
        let mut completed = Vec::new();

        for (node, obligation) in &rollout.nodes {
            if let Some(proofs) = self.withdrawal_fences(project, node, obligation).await? {
                completed.extend(proofs);
            } else if let Some((_, registry)) = self
                .current_session(node, obligation.assignment)
                .await?
                .filter(|(session, _)| Some(session) == obligation.ack.as_ref())
            {
                completed.extend(registry);
            } else {
                pending.push(node.as_str());
            }
        }
        let metadata = Some(rollout_metadata(state.generation, rollout, Some(&pending)));
        let done = pending.is_empty();
        let update = if done {
            compares.extend(completed);
            OperationUpdate::Succeeded(json!({"generation": state.generation}))
        } else {
            OperationUpdate::Running
        };
        let update = self
            .operations
            .plan_update(&rollout.operation, metadata, update)
            .await?;
        compares.extend(update.compares);
        let mut ops = update.ops;
        if done {
            state.rollout = None;
            ops.push(put(policy_key(project), &state)?);
        }
        self.commit(compares, ops).await
    }

    async fn withdrawn(
        &self,
        project: &str,
        node: &str,
        obligation: &Obligation,
    ) -> Result<bool, ApiError> {
        Ok(self
            .withdrawal_fences(project, node, obligation)
            .await?
            .is_some())
    }

    async fn withdrawal_fences(
        &self,
        project: &str,
        node: &str,
        obligation: &Obligation,
    ) -> Result<Option<Vec<Compare>>, ApiError> {
        if obligation.attachments.is_empty() {
            return Err(corrupt());
        }
        let mut fences = Vec::new();
        for &key in &obligation.attachments {
            let Some(proof) = self
                .verified_proof(project, node, obligation.assignment, key)
                .await?
            else {
                return Ok(None);
            };
            fences.push(proof);
        }
        Ok(Some(fences))
    }

    async fn verified_proof(
        &self,
        project: &str,
        node: &str,
        assignment: Uuid,
        attachment: AttachmentKey,
    ) -> Result<Option<Compare>, ApiError> {
        let Some(entry) = self
            .repo
            .store
            .get(&withdrawal_key(project, attachment))
            .await?
        else {
            return Ok(None);
        };
        let intent = self
            .repo
            .store
            .get(&attachment_record_key(
                project,
                "withdrawal-intents",
                attachment,
            ))
            .await?
            .ok_or_else(corrupt)?;
        let intent: WithdrawalIntent = decode(&intent)?;
        let proof: WithdrawalProof = decode(&entry)?;
        if proof != intent.proof
            || proof.project != project
            || proof.node != node
            || proof.attachment != attachment
            || intent.node_assignment != assignment
        {
            return Err(corrupt());
        }
        Ok(Some(fence(&entry)))
    }

    /// The observation must come from the authenticated target session.
    pub async fn plan_forwarding_admission(
        &self,
        observation: &ProjectObservation,
        attachment: AttachmentKey,
    ) -> Result<MutationPlan<ForwardingAdmission>, ApiError> {
        let project = &observation.project;
        let mut compares = self.project_fences(project).await?;
        let topology = self.repo.load(project).await?;
        let (nic, attachment_fence) = find_attachment(&topology, attachment)?;
        let registered = self.repo.admitted_session(&nic.node, None).await?;
        let assignment = topology
            .gateway_macs
            .get(&nic.node)
            .ok_or_else(corrupt)?
            .assignment;
        if registered.session != observation.session || registered.assignment != assignment {
            return Err(precondition(
                "Forwarding observation is from a stale session",
            ));
        }
        if observation.topology_revision != topology.overlay.revision
            || !observation.path_ready
            || !observation.services_ready
            || !observation.staged_attachments.contains(&attachment)
        {
            return Err(precondition(
                "Current topology, TAP and service bindings must be staged",
            ));
        }
        compares.extend([topology.overlay_fence.clone(), attachment_fence.clone()]);
        compares.extend(registered.fences);
        self.require_no_withdrawal(project, attachment, &mut compares)
            .await?;
        let (mut policy, policy_fence) = self.policy(project).await?;
        compares.push(policy_fence);
        let digest = if policy.generation == 0 {
            FirewallSnapshot {
                project: project.clone(),
                generation: 0,
                rules: vec![],
            }
            .digest()
            .map_err(|_| corrupt())?
        } else {
            policy.digest
        };
        if !observation.policy.as_ref().is_some_and(|ack| {
            ack.session == registered.session
                && ack.project == *project
                && ack.generation == policy.generation
                && ack.digest == digest
        }) {
            return Err(precondition(
                "Desired firewall must be installed before forwarding",
            ));
        }
        if let Some(rollout) = policy.rollout.as_mut() {
            let node = rollout
                .nodes
                .entry(nic.node.clone())
                .or_insert_with(|| Obligation::new(assignment));
            if node.assignment != assignment {
                return Err(withdrawal_required());
            }
            node.attachments.insert(attachment);
            node.ack = Some(registered.session.clone());
            node.rejection = None;
        }
        let key = attachment_record_key(project, "forwarding-admissions", attachment);
        let existing = self.repo.store.get(&key).await?;
        compares.push(
            existing
                .as_ref()
                .map_or_else(|| Compare::Missing(key.clone()), fence),
        );
        let previous = existing
            .as_ref()
            .map(decode::<AdmissionRecord>)
            .transpose()?;
        let mut admission = ForwardingAdmission {
            project: project.clone(),
            attachment,
            session: registered.session,
            intent_revision: nic.intent_revision,
            topology_revision: observation.topology_revision,
            policy_generation: policy.generation,
            policy_digest: digest,
        };
        let previous_revision = previous
            .as_ref()
            .map_or(0, |record| record.admission.intent_revision);
        if let Some(record) = previous {
            admission.intent_revision = previous_revision;
            if record.node_assignment == assignment
                && record.admission == admission
                && previous_revision > nic.intent_revision
            {
                return Ok(MutationPlan {
                    compares,
                    ops: vec![],
                    result: admission,
                });
            }
        }
        admission.intent_revision = next(
            nic.intent_revision
                .max(previous_revision)
                .max(topology.overlay.revision),
        )?;
        // Write the same project record used to serialize firewall completion, even
        // when there is no active rollout. IPAM membership writes fence the overlay.
        let ops = vec![
            put(policy_key(project), &policy)?,
            put(
                key,
                &AdmissionRecord {
                    admission: admission.clone(),
                    node_assignment: assignment,
                },
            )?,
        ];
        self.repo.store.preflight_txn(&compares, &ops, &[])?;
        Ok(MutationPlan {
            compares,
            ops,
            result: admission,
        })
    }

    /// Includes the live assignment, admitted session and restore gate fences
    /// that the workload issuer rechecks after signing.
    pub async fn minting_fences(
        &self,
        project: &str,
        attachment: AttachmentKey,
        peer: &NodeSession,
    ) -> Result<Vec<Compare>, ApiError> {
        let mut compares = self.repo.recovery.fences(&RecoveryScope::Minting).await?;
        let topology = self.repo.load(project).await?;
        let (nic, attachment_fence) = find_attachment(&topology, attachment)?;
        let key = attachment_record_key(project, "forwarding-admissions", attachment);
        let entry = self
            .repo
            .store
            .get(&key)
            .await?
            .ok_or_else(withdrawal_required)?;
        let record: AdmissionRecord = decode(&entry)?;
        if nic.node != peer.node
            || record.admission.session != *peer
            || record.admission.project != project
            || record.admission.attachment != attachment
            || record.admission.intent_revision <= nic.intent_revision
        {
            return Err(precondition(
                "Attachment has no live forwarding admission in this session",
            ));
        }
        let (_, registry) = self
            .current_session(&peer.node, record.node_assignment)
            .await?
            .filter(|(current, _)| current == peer)
            .ok_or_else(|| precondition("Attachment session is stale"))?;
        compares.extend([fence(&entry), attachment_fence.clone()]);
        compares.extend(registry);
        self.require_no_withdrawal(project, attachment, &mut compares)
            .await?;
        let project_fence = self.repo.iam.project_revision_precondition(project).await?;
        compares.push(project_fence);
        if !self
            .repo
            .store
            .txn(compares.clone(), vec![], vec![])
            .await?
            .succeeded
        {
            return Err(changed());
        }
        Ok(compares)
    }

    /// Record withdrawal before any detach command or out-of-band fence is issued.
    pub async fn plan_withdrawal(
        &self,
        project: &str,
        attachment: AttachmentKey,
    ) -> Result<MutationPlan<WithdrawalIntent>, ApiError> {
        let mut compares = self.project_fences(project).await?;
        let topology = self.repo.load(project).await?;
        let (nic, attachment_fence) = find_attachment(&topology, attachment)?;
        compares.extend([topology.overlay_fence.clone(), attachment_fence.clone()]);
        let key = attachment_record_key(project, "withdrawal-intents", attachment);
        if let Some(entry) = self.repo.store.get(&key).await? {
            compares.push(fence(&entry));
            return Ok(MutationPlan {
                compares,
                ops: vec![],
                result: decode(&entry)?,
            });
        }
        compares.push(Compare::Missing(key.clone()));
        let admission_key = attachment_record_key(project, "forwarding-admissions", attachment);
        let admission = self.repo.store.get(&admission_key).await?;
        let activation_revision = admission
            .as_ref()
            .map(decode::<AdmissionRecord>)
            .transpose()?
            .map_or(0, |record| record.admission.intent_revision);
        compares.push(
            admission
                .as_ref()
                .map_or(Compare::Missing(admission_key), fence),
        );
        let mut overlay = topology.overlay.clone();
        overlay.revision = next(
            overlay
                .revision
                .max(nic.intent_revision)
                .max(activation_revision),
        )?;
        let intent = WithdrawalIntent {
            proof: WithdrawalProof {
                project: project.into(),
                attachment,
                node: nic.node.clone(),
                intent_revision: overlay.revision,
            },
            node_assignment: topology
                .gateway_macs
                .get(&nic.node)
                .ok_or_else(corrupt)?
                .assignment,
        };
        let ops = vec![
            put(
                cv_iam::repo::network_retirement::project_allocation_key(project),
                &overlay,
            )?,
            put(key, &intent)?,
        ];
        self.repo.store.preflight_txn(&compares, &ops, &[])?;
        Ok(MutationPlan {
            compares,
            ops,
            result: intent,
        })
    }

    pub async fn verify_withdrawal(
        &self,
        evidence: &WithdrawalEvidence,
    ) -> Result<VerifiedWithdrawal, ApiError> {
        let (project, attachment) = match evidence {
            WithdrawalEvidence::Node { proof, .. } => (&proof.project, proof.attachment),
            WithdrawalEvidence::Fence {
                project,
                attachment,
                ..
            } => (project, *attachment),
        };
        let mut compares = self.project_fences(project).await?;
        let key = attachment_record_key(project, "withdrawal-intents", attachment);
        let entry = self
            .repo
            .store
            .get(&key)
            .await?
            .ok_or_else(withdrawal_required)?;
        let intent: WithdrawalIntent = decode(&entry)?;
        if intent.proof.project != *project || intent.proof.attachment != attachment {
            return Err(corrupt());
        }
        compares.push(fence(&entry));
        match evidence {
            WithdrawalEvidence::Node { proof, peer } => {
                if *proof != intent.proof || peer.node != proof.node {
                    return Err(withdrawal_required());
                }
                let (_, registry) = self
                    .current_session(&peer.node, intent.node_assignment)
                    .await?
                    .filter(|(session, _)| session == peer)
                    .ok_or_else(withdrawal_required)?;
                compares.extend(registry);
            }
            WithdrawalEvidence::Fence { fence_id, .. } => {
                self.fence_verifier.verify(*fence_id, &intent).await?
            }
        }
        let key = withdrawal_key(project, attachment);
        let mut ops = Vec::new();
        if let Some(stored) = self.repo.store.get(&key).await? {
            if decode::<WithdrawalProof>(&stored)? != intent.proof {
                return Err(corrupt());
            }
            compares.push(fence(&stored));
        } else {
            compares.push(Compare::Missing(key.clone()));
            ops.extend([
                put(key, &intent.proof)?,
                Op::Delete {
                    key: attachment_record_key(project, "forwarding-admissions", attachment),
                },
            ]);
        }
        self.commit(compares, ops).await?;
        self.repo.committed_withdrawal(project, attachment).await
    }

    async fn require_no_withdrawal(
        &self,
        project: &str,
        attachment: AttachmentKey,
        compares: &mut Vec<Compare>,
    ) -> Result<(), ApiError> {
        for key in [
            attachment_record_key(project, "withdrawal-intents", attachment),
            withdrawal_key(project, attachment),
        ] {
            if self.repo.store.get(&key).await?.is_some() {
                return Err(precondition("Attachment withdrawal has already started"));
            }
            compares.push(Compare::Missing(key));
        }
        Ok(())
    }

    pub(super) async fn commit(
        &self,
        compares: Vec<Compare>,
        ops: Vec<Op>,
    ) -> Result<(), ApiError> {
        self.repo.store.preflight_txn(&compares, &ops, &[])?;
        if !self.repo.store.txn(compares, ops, vec![]).await?.succeeded {
            return Err(changed());
        }
        Ok(())
    }
}

fn find_attachment(
    state: &ProjectState,
    key: AttachmentKey,
) -> Result<(&Attachment, &Compare), ApiError> {
    state
        .attachments
        .values()
        .find(|(attachment, _)| attachment.key == key)
        .map(|(attachment, compare)| (attachment, compare))
        .ok_or_else(withdrawal_required)
}

fn rollout_metadata(generation: u64, rollout: &Rollout, pending: Option<&[&str]>) -> Value {
    let rejected: BTreeMap<_, _> = rollout
        .nodes
        .iter()
        .filter_map(|(node, state)| state.rejection.as_ref().map(|error| (node, error)))
        .collect();
    let outstanding = pending.map_or_else(
        || rollout.nodes.keys().map(String::as_str).collect(),
        |nodes| nodes.to_vec(),
    );
    json!({"generation": generation, "pending_nodes": outstanding, "rejected_nodes": rejected})
}

fn matches_ack(
    ack: &PolicyAck,
    snapshot: &FirewallSnapshot,
    digest: SnapshotDigest,
    session: &NodeSession,
) -> bool {
    ack.project == snapshot.project
        && ack.generation == snapshot.generation
        && ack.digest == digest
        && &ack.session == session
}

pub(super) fn precondition(message: &str) -> ApiError {
    ApiError::FailedPrecondition(message.into())
}

pub(super) fn missing_rule() -> ApiError {
    ApiError::NotFound("Firewall rule not found".into())
}

pub(super) fn rule_prefix(project: &str) -> Vec<u8> {
    project_key(project, "firewalls", "")
}

pub(super) fn rule_key(name: &str) -> Vec<u8> {
    format!("/compute/{name}").into_bytes()
}

pub(super) fn decode_rule(project: &str, entry: &KeyValue) -> Result<FirewallRule, ApiError> {
    let rule: FirewallRule = decode(entry)?;
    let target = resource(&rule.name, ResourceKind::Firewall).map_err(|_| corrupt())?;
    if target.project() != Some(project) || rule_key(&rule.name) != entry.key {
        return Err(corrupt());
    }
    Ok(rule)
}

pub(super) fn policy_key(project: &str) -> Vec<u8> {
    project_key(project, "firewall-state", "desired")
}

pub(super) fn validate_policy(snapshot: &FirewallSnapshot) -> Result<SnapshotDigest, ApiError> {
    let digest = snapshot
        .digest()
        .map_err(|error| invalid(&error.to_string()))?;
    let intent = wire::FirewallSnapshot {
        project: snapshot.project.clone(),
        generation: snapshot.generation,
        rules: snapshot.rules.iter().map(wire_rule).collect(),
    };
    // The maximum permitted node ID and session bound every future join too.
    let session = wire::NodeSession {
        node: "n".repeat(63),
        generation: u64::MAX,
    };
    wire::preflight_message(&wire::ApplyProjectFirewallCommand {
        idempotency_key: format!("{}-{}", Uuid::nil(), u64::MAX),
        intent_digest: digest.to_vec(),
        target: Some(session.clone()),
        intent: Some(intent),
    })
    .map_err(status)?;
    wire::preflight_message(&wire::PolicyAck {
        project: snapshot.project.clone(),
        generation: snapshot.generation,
        digest: digest.to_vec(),
        session: Some(session),
    })
    .map_err(status)?;
    Ok(digest)
}

fn wire_rule(rule: &FirewallRule) -> wire::FirewallRule {
    let cidr = |cidr: Ipv4Cidr| wire::Ipv4Cidr {
        network: cidr.network.into(),
        prefix_len: cidr.prefix_len.into(),
    };
    wire::FirewallRule {
        name: rule.name.clone(),
        priority: rule.priority.into(),
        direction: match rule.direction {
            Direction::Ingress => wire::Direction::Ingress,
            Direction::Egress => wire::Direction::Egress,
        }
        .into(),
        action: match rule.action {
            Action::Allow => wire::Action::Allow,
            Action::Deny => wire::Action::Deny,
        }
        .into(),
        protocol: match rule.protocol {
            Protocol::Any => wire::Protocol::Any,
            Protocol::Tcp => wire::Protocol::Tcp,
            Protocol::Udp => wire::Protocol::Udp,
            Protocol::Icmp => wire::Protocol::Icmp,
        }
        .into(),
        source: rule.source.map(cidr),
        destination: rule.destination.map(cidr),
        destination_ports: rule.destination_ports.map(|(first, last)| wire::PortRange {
            first: first.into(),
            last: last.into(),
        }),
    }
}
