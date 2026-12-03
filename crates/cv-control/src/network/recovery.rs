//! Restore gates and replay of independently verified network state.

use std::{collections::BTreeMap, net::Ipv4Addr, sync::Arc};

use async_trait::async_trait;
use cv_api::{firewall_restore_batches, is_api_restore_key, ApiError, MutationPlan};
use cv_iam::repo::network_retirement::{
    network_retirement_fence, project_allocation_key, NetworkRestoreBarrier, ProjectAllocation,
    VniReservation, NETWORK_RESTORE_BARRIER,
};
use cv_meta::{Compare, KeyValue, MetaStore, Op};
use cv_net::{
    model::{Attachment, AttachmentKey, NodeSession, SnapshotDigest},
    nat::{gateway_ledger_key, unicast, NatLedger},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    convergence::{precondition, AdmissionRecord, NetworkController, WithdrawalIntent},
    ipam::{
        attachment_record_key, changed, corrupt, decode, fence, invalid, project_key, put,
        GatewayMac,
    },
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecoveryScope {
    Allocation,
    Forwarding,
    Minting,
    Gateway(Ipv4Addr),
}

/// A checkpoint ID is a lookup key, never evidence in its own right.
pub struct RestoreEvidence {
    pub epoch: Uuid,
    pub checkpoint: Uuid,
}

/// One immutable restore checkpoint, supplied by the independent recovery authority.
#[derive(Clone)]
pub struct RestoreCheckpoint {
    /// Exact writes and deletions required to recover current intent, floors and
    /// durable retirements. The authority must account for every change since the
    /// snapshot, including identity reservations and the firewall operation.
    pub records: Vec<RestoreRecord>,
    /// Independently witnessed final topology and firewall policy for each affected project.
    pub projects: BTreeMap<String, RestoreProject>,

    /// Every affected assignment, including former members absent from MetaStore.
    pub paths: Vec<RestorePath>,
    /// Complete M5.5 ownership ledger values for recoverable gateway addresses,
    /// including inactive addresses and retired blocks. Omission keeps an address closed.
    pub gateway_ledgers: BTreeMap<Ipv4Addr, NatLedger>,
}

#[derive(Clone)]
pub struct RestoreRecord {
    pub key: Vec<u8>,
    pub value: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct RestoreAssignment {
    pub project: String,
    pub node: String,
    pub node_assignment: Uuid,
    pub attachment: AttachmentKey,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RestoreProject {
    pub topology_revision: u64,
    pub policy_generation: u64,
    pub policy_digest: SnapshotDigest,
}

#[derive(Clone)]
pub struct RestorePathAttestation {
    pub assignment: RestoreAssignment,
    pub epoch: Uuid,
    pub version: RestoreProject,
    pub attachment_revision: u64,
}

#[derive(Clone)]
pub enum RestorePath {
    /// Verified to enforce the recovered policy and floors in the current session.
    Current {
        attestation: RestorePathAttestation,
        session: NodeSession,
    },
    /// All old paths independently fenced and intended live paths rebuilt under the gate.
    FencedAndRebuilt(RestorePathAttestation),
    Unverified(RestoreAssignment),
}

/// The independently durable authority for one restored epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RestoreEpoch {
    pub epoch: Uuid,
    pub store_id: Uuid,
}

#[async_trait]
pub trait RecoveryAuthority: Send + Sync {
    /// The independent epoch is published only after `close_for_restore` has
    /// committed on the live store and on any isolated replacement store.
    /// Retain the published epoch after reopening. None explicitly attests that
    /// the region has never been restored.
    async fn current_epoch(&self, region: &str) -> Result<Option<RestoreEpoch>, ApiError>;

    /// Resolve the authoritative live MetaStore for this cutover. Keep this
    /// binding fixed through publication, including for callers on the replacement.
    async fn live_meta_store(
        &self,
        region: &str,
        epoch: Uuid,
    ) -> Result<Arc<dyn MetaStore>, ApiError>;

    /// Atomically publish the epoch and its only authorized store. An epoch's
    /// store binding must stay immutable, including after later cutovers.
    async fn publish_epoch(
        &self,
        region: &str,
        previous: Option<RestoreEpoch>,
        next: RestoreEpoch,
    ) -> Result<(), ApiError>;

    /// Verify the checkpoint's durability, region, epoch and completeness
    /// outside MetaStore. Verify all path results independently of the snapshot.
    /// A given checkpoint ID must always resolve to identical records and paths.
    async fn checkpoint(
        &self,
        region: &str,
        evidence: &RestoreEvidence,
    ) -> Result<RestoreCheckpoint, ApiError>;
}

struct VerifiedPaths {
    floors: BTreeMap<RestoreAssignment, u64>,
    sessions: Vec<Compare>,
}

#[derive(Deserialize, Serialize)]
struct Marker {
    epoch: Uuid,
    #[serde(default)]
    previous_epoch: Option<Uuid>,
    #[serde(default)]
    live_publication_committed: bool,
    checkpoint: Option<Uuid>,
    applied: usize,
    open: bool,
}

struct ClosedCutover {
    marker: Marker,
    barrier: NetworkRestoreBarrier,
    compares: Vec<Compare>,
}

pub struct RecoveryGate<S: MetaStore + ?Sized> {
    store: Arc<S>,
    region: String,
    store_id: Uuid,
    authority: Option<Arc<dyn RecoveryAuthority>>,
}

impl<S: MetaStore + ?Sized> RecoveryGate<S> {
    pub(super) fn new(store: Arc<S>, region: String) -> Self {
        Self {
            store,
            region,
            store_id: Uuid::nil(),
            authority: None,
        }
    }

    pub(super) fn set_authority(&mut self, authority: Arc<dyn RecoveryAuthority>, store_id: Uuid) {
        self.authority = Some(authority);
        self.store_id = store_id;
    }

    fn authority(&self) -> Result<&dyn RecoveryAuthority, ApiError> {
        self.authority
            .as_deref()
            .filter(|_| !self.store_id.is_nil())
            .ok_or_else(closed)
    }

    pub async fn check(&self, scope: &RecoveryScope) -> Result<(), ApiError> {
        let compares = self.fences(scope).await?;
        if !self.store.txn(compares, vec![], vec![]).await?.succeeded {
            return Err(closed());
        }
        Ok(())
    }

    /// Fence plans on this store and record the store selected for reopening.
    /// Close both stores with the same selection before publishing the epoch.
    pub async fn close_for_restore(
        &self,
        epoch: Uuid,
        reopen_store_id: Uuid,
    ) -> Result<(), ApiError> {
        if epoch.is_nil() || reopen_store_id.is_nil() {
            return Err(invalid("Invalid restore epoch or MetaStore identity"));
        }
        let selected = RestoreEpoch {
            epoch,
            store_id: reopen_store_id,
        };
        let current = self.authority()?.current_epoch(&self.region).await?;
        if current.is_some_and(|value| value.epoch == epoch && value != selected) {
            return Err(closed());
        }
        let key = self.marker_key();
        let prior = self.store.get(&key).await?;
        let barrier = self.store.get(NETWORK_RESTORE_BARRIER).await?;
        let active = barrier
            .as_ref()
            .map(decode::<NetworkRestoreBarrier>)
            .transpose()?;
        if let Some(active) = &active {
            if !active.open
                && (active.region != self.region
                    || active.epoch != epoch
                    || active.store_id != self.store_id
                    || active.reopen_store_id != reopen_store_id)
            {
                return Err(precondition(
                    "Network restore is already fenced for another store or epoch",
                ));
            }
        }
        if let Some(prior) = &prior {
            let existing: Marker = decode(prior)?;
            if existing.epoch == epoch {
                if !existing.open && active.is_some_and(|barrier| !barrier.open) {
                    return Ok(());
                }
                return Err(precondition("Network restore epoch was already used"));
            }
            if !existing.open {
                return Err(precondition("Another network restore is in progress"));
            }
        }
        let compares = vec![
            marker_compare(&key, prior.as_ref()),
            marker_compare(NETWORK_RESTORE_BARRIER, barrier.as_ref()),
        ];
        let ops = vec![
            put(
                key,
                &Marker {
                    epoch,
                    previous_epoch: current.map(|value| value.epoch),
                    live_publication_committed: false,
                    checkpoint: None,
                    applied: 0,
                    open: false,
                },
            )?,
            put(
                NETWORK_RESTORE_BARRIER.to_vec(),
                &NetworkRestoreBarrier {
                    region: self.region.clone(),
                    epoch,
                    store_id: self.store_id,
                    reopen_store_id,
                    open: false,
                },
            )?,
        ];
        self.store.preflight_txn(&compares, &ops, &[])?;
        if !self.store.txn(compares, ops, vec![]).await?.succeeded {
            return Err(changed());
        }
        Ok(())
    }

    /// Commit publication on the authoritative live store after fencing it,
    /// then mirror the epoch to the independent authority.
    pub async fn publish_restore_epoch(&self, epoch: Uuid) -> Result<(), ApiError> {
        let authority = self.authority()?;
        let key = self.marker_key();
        let local = self
            .closed_cutover(self.store.as_ref(), &key, epoch)
            .await?;
        let live = authority.live_meta_store(&self.region, epoch).await?;
        let ClosedCutover {
            mut marker,
            barrier,
            compares,
        } = self.closed_cutover(live.as_ref(), &key, epoch).await?;
        if local.barrier.store_id != self.store_id
            || local.barrier.reopen_store_id != barrier.reopen_store_id
            || local.marker.previous_epoch != marker.previous_epoch
        {
            return Err(closed());
        }
        let next = RestoreEpoch {
            epoch,
            store_id: barrier.reopen_store_id,
        };
        let current = authority.current_epoch(&self.region).await?;
        if current != Some(next)
            && (current.map(|value| value.epoch) != marker.previous_epoch
                || current.is_some_and(|value| value.store_id != barrier.store_id))
        {
            return Err(closed());
        }

        // Closing the live barrier invalidated plans issued before cutover.
        // Compare the exact barrier with its selected store at publication.
        let ops = if marker.live_publication_committed {
            vec![]
        } else {
            marker.live_publication_committed = true;
            vec![put(key, &marker)?]
        };
        live.preflight_txn(&compares, &ops, &[])?;
        if !live.txn(compares, ops, vec![]).await?.succeeded {
            return Err(changed());
        }
        if current == Some(next) {
            return Ok(());
        }
        authority.publish_epoch(&self.region, current, next).await
    }

    async fn closed_cutover(
        &self,
        store: &(impl MetaStore + ?Sized),
        key: &[u8],
        epoch: Uuid,
    ) -> Result<ClosedCutover, ApiError> {
        let entry = store.get(key).await?.ok_or_else(closed)?;
        let marker: Marker = decode(&entry)?;
        let barrier_entry = store
            .get(NETWORK_RESTORE_BARRIER)
            .await?
            .ok_or_else(closed)?;
        let barrier: NetworkRestoreBarrier = decode(&barrier_entry)?;
        if marker.epoch != epoch
            || marker.open
            || barrier.epoch != epoch
            || barrier.open
            || barrier.region != self.region
            || barrier.store_id.is_nil()
            || barrier.reopen_store_id.is_nil()
        {
            return Err(closed());
        }
        Ok(ClosedCutover {
            marker,
            barrier,
            compares: vec![
                marker_compare(key, Some(&entry)),
                marker_compare(NETWORK_RESTORE_BARRIER, Some(&barrier_entry)),
            ],
        })
    }

    /// Include these comparisons in the consuming transaction or in the
    /// authoritative recheck before returning a read-side result.
    pub async fn fences(&self, scope: &RecoveryScope) -> Result<Vec<Compare>, ApiError> {
        let authority = self.authority()?;
        let barrier = network_retirement_fence(self.store.as_ref()).await?;
        let barrier_store = if let Compare::Value(_, value) = &barrier {
            let active: NetworkRestoreBarrier =
                serde_json::from_slice(value).map_err(|_| corrupt())?;
            if active.store_id != self.store_id {
                return Err(closed());
            }
            Some(active.store_id)
        } else {
            None
        };
        let current = authority.current_epoch(&self.region).await?;
        let key = self.marker_key();
        let entry = self.store.get(&key).await?;
        let mut compares = vec![barrier, marker_compare(&key, entry.as_ref())];
        let Some(entry) = entry else {
            return if current.is_none() {
                Ok(compares)
            } else {
                Err(closed())
            };
        };
        let marker: Marker = decode(&entry)?;
        let expected = RestoreEpoch {
            epoch: marker.epoch,
            store_id: self.store_id,
        };
        if !marker.open || current != Some(expected) || barrier_store != Some(self.store_id) {
            return Err(closed());
        }
        if let RecoveryScope::Gateway(address) = scope {
            if !unicast(*address) {
                return Err(unavailable_ledger());
            }
            let key = self.gateway_key(marker.epoch, *address);
            let entry = self.store.get(&key).await?.ok_or_else(unavailable_ledger)?;
            compares.push(fence(&entry));
            let ledger = self
                .store
                .get(&gateway_ledger_key(*address))
                .await?
                .ok_or_else(unavailable_ledger)?;
            decode::<NatLedger>(&ledger)?
                .validate()
                .map_err(|_| unavailable_ledger())?;
            compares.push(fence(&ledger));
        }
        Ok(compares)
    }

    fn marker_key(&self) -> Vec<u8> {
        format!("/compute/regions/{}/network-restore", self.region).into_bytes()
    }

    fn gateway_key(&self, epoch: Uuid, gateway: Ipv4Addr) -> Vec<u8> {
        format!(
            "/compute/regions/{}/network-restore/{epoch}/gateways/{gateway}",
            self.region
        )
        .into_bytes()
    }
}

impl<S: MetaStore + ?Sized> NetworkController<S> {
    pub async fn reconcile_restore(&self, evidence: &RestoreEvidence) -> Result<(), ApiError> {
        let gate = &self.repo.recovery;
        let authority = gate.authority()?;
        let expected = RestoreEpoch {
            epoch: evidence.epoch,
            store_id: gate.store_id,
        };
        if evidence.epoch.is_nil()
            || evidence.checkpoint.is_nil()
            || authority.current_epoch(&gate.region).await? != Some(expected)
        {
            return Err(closed());
        }

        let key = gate.marker_key();
        let entry = self.repo.store.get(&key).await?.ok_or_else(closed)?;
        let mut marker: Marker = decode(&entry)?;
        if marker.epoch != evidence.epoch {
            return Err(closed());
        }
        if marker
            .checkpoint
            .is_some_and(|checkpoint| checkpoint != evidence.checkpoint)
        {
            return Err(precondition(
                "A different restore checkpoint is already being replayed",
            ));
        }
        let barrier = self
            .repo
            .store
            .get(NETWORK_RESTORE_BARRIER)
            .await?
            .ok_or_else(closed)?;
        let active: NetworkRestoreBarrier = decode(&barrier)?;
        if active.store_id != expected.store_id
            || active.reopen_store_id != expected.store_id
            || active.open != marker.open
        {
            return Err(closed());
        }
        if marker.open {
            return Ok(());
        }
        if active.epoch != evidence.epoch || active.region != gate.region {
            return Err(closed());
        }
        let barrier_fence = marker_compare(NETWORK_RESTORE_BARRIER, Some(&barrier));

        let checkpoint = authority.checkpoint(&gate.region, evidence).await?;
        let paths = self.restore_paths(evidence.epoch, &checkpoint).await?;
        if marker.checkpoint.is_none() {
            self.check_snapshot_paths(&gate.region, &checkpoint.projects, &paths.floors)
                .await?;
        }

        let mut records = BTreeMap::new();
        let mut api = BTreeMap::new();
        for record in checkpoint.records {
            if is_api_restore_key(&record.key) {
                if api.insert(record.key, record.value).is_some() {
                    return Err(invalid("Duplicate API restore record"));
                }
                continue;
            }
            if !allowed_record(&record.key, &gate.region, record.value.is_some())
                || project_record(&record.key)
                    .is_some_and(|(project, _)| !checkpoint.projects.contains_key(project))
                || records.insert(record.key, record.value).is_some()
            {
                return Err(invalid("Invalid or duplicate restore record"));
            }
        }
        let mut batches = Vec::new();
        for (gateway, ledger) in checkpoint.gateway_ledgers {
            if !unicast(gateway) {
                return Err(invalid("Invalid NAT gateway address"));
            }
            validate_ledger(
                self.repo
                    .store
                    .get(&gateway_ledger_key(gateway))
                    .await?
                    .as_ref(),
                &ledger,
            )?;
            batches.push(vec![
                put(gateway_ledger_key(gateway), &ledger)?,
                put(
                    gate.gateway_key(evidence.epoch, gateway),
                    &evidence.checkpoint,
                )?,
            ]);
        }
        batches.extend(records.into_iter().map(|(key, value)| {
            vec![match value {
                Some(value) => Op::Put {
                    key,
                    value,
                    lease: None,
                },
                None => Op::Delete { key },
            }]
        }));
        let mut batches: Vec<_> = batches
            .into_iter()
            .map(|ops| MutationPlan {
                compares: vec![],
                ops,
                result: (),
            })
            .collect();
        batches.extend(firewall_restore_batches(self.repo.store.as_ref(), api).await?);
        if marker.applied > batches.len() {
            return Err(corrupt());
        }

        // Progress and each replay batch share a commit, including all API
        // records and expiry indexes for one operation.
        let mut compare = marker_compare(&key, Some(&entry));
        marker.checkpoint = Some(evidence.checkpoint);
        for batch in batches.into_iter().skip(marker.applied) {
            let mut ops = batch.ops;
            let mut compares = batch.compares;
            compares.extend([compare, barrier_fence.clone()]);
            for op in &ops {
                let (record_key, value) = match op {
                    Op::Put { key, value, .. } => (key, Some(value.as_slice())),
                    Op::Delete { key } => (key, None),
                    Op::DeletePrefix { .. } => return Err(corrupt()),
                };
                let prior = self.repo.store.get(record_key).await?;
                if let (Some(prior), Some(value)) = (&prior, value) {
                    check_floor(prior, value)?;
                }
                compares.push(
                    prior
                        .as_ref()
                        .map_or_else(|| Compare::Missing(record_key.clone()), fence),
                );
            }
            marker.applied += 1;
            let progress = put(key.clone(), &marker)?;
            let Op::Put { value, .. } = &progress else {
                return Err(corrupt());
            };
            compare = Compare::Value(key.clone(), value.clone());
            ops.push(progress);
            self.commit(compares, ops).await?;
        }

        let mut compares = vec![compare, barrier_fence];
        compares.extend(paths.sessions);
        self.check_snapshot_paths(&gate.region, &checkpoint.projects, &paths.floors)
            .await?;
        for (project, version) in &checkpoint.projects {
            compares.extend(
                self.verify_recovered_project(&gate.region, project, version)
                    .await?,
            );
        }
        for (assignment, attested_revision) in paths.floors {
            self.check_attachment_floor(&assignment, attested_revision)
                .await?;
        }
        if authority.current_epoch(&gate.region).await? != Some(expected) {
            return Err(closed());
        }
        marker.open = true;
        self.commit(
            compares,
            vec![
                put(key, &marker)?,
                put(
                    NETWORK_RESTORE_BARRIER.to_vec(),
                    &NetworkRestoreBarrier {
                        open: true,
                        ..active
                    },
                )?,
            ],
        )
        .await
    }

    async fn restore_paths(
        &self,
        epoch: Uuid,
        checkpoint: &RestoreCheckpoint,
    ) -> Result<VerifiedPaths, ApiError> {
        let mut paths = BTreeMap::new();
        let mut sessions = Vec::new();
        for path in &checkpoint.paths {
            let attestation = match path {
                RestorePath::Current {
                    attestation,
                    session,
                } => {
                    let (_, registry) = self
                        .current_session(&session.node, attestation.assignment.node_assignment)
                        .await?
                        .filter(|(current, _)| {
                            current == session && session.node == attestation.assignment.node
                        })
                        .ok_or_else(|| {
                            precondition("Restore path observation is from a stale session")
                        })?;
                    for compare in registry {
                        if !sessions.contains(&compare) {
                            sessions.push(compare);
                        }
                    }
                    attestation
                }
                RestorePath::FencedAndRebuilt(attestation) => attestation,
                RestorePath::Unverified(_) => {
                    return Err(precondition("A serving assignment remains unverified"))
                }
            };
            let assignment = &attestation.assignment;
            if attestation.epoch != epoch
                || checkpoint.projects.get(&assignment.project) != Some(&attestation.version)
                || assignment.node_assignment.is_nil()
                || assignment.attachment.id.is_nil()
                || !cv_fabric::valid_node_id(&assignment.node)
                || attestation.attachment_revision < assignment.attachment.generation
                || paths
                    .insert(assignment.clone(), attestation.attachment_revision)
                    .is_some()
            {
                return Err(precondition(
                    "Restore path attestation does not cover the recovered version",
                ));
            }
        }
        Ok(VerifiedPaths {
            floors: paths,
            sessions,
        })
    }

    async fn check_snapshot_paths(
        &self,
        region: &str,
        projects: &BTreeMap<String, RestoreProject>,
        paths: &BTreeMap<RestoreAssignment, u64>,
    ) -> Result<(), ApiError> {
        for project in self.repo.iam.list_projects().await? {
            let overlay = self
                .repo
                .store
                .get(&project_allocation_key(&project.id))
                .await?;
            if let Some(overlay) = &overlay {
                if decode::<ProjectAllocation>(overlay)?.region != region {
                    continue;
                }
            }
            let records = self
                .repo
                .scan(project_key(&project.id, "attachments", ""))
                .await?;
            let (policy, _) = self.read_policy_snapshot(&project.id).await?;
            if (overlay.is_some() || policy.generation != 0 || !records.is_empty())
                && !projects.contains_key(&project.id)
            {
                return Err(precondition(
                    "Restore checkpoint omits a project's policy and revision floor",
                ));
            }
            for obligation in self.restore_obligations(&project.id).await? {
                if !paths.contains_key(&obligation) {
                    return Err(precondition(
                        "Restore checkpoint omits an outstanding serving path",
                    ));
                }
            }
            for entry in records {
                let attachment: Attachment = decode(&entry)?;
                let gateway = self
                    .repo
                    .store
                    .get(&project_key(&project.id, "gateway-macs", &attachment.node))
                    .await?
                    .ok_or_else(corrupt)?;
                let gateway: GatewayMac = decode(&gateway)?;
                let assignment = RestoreAssignment {
                    project: project.id.clone(),
                    node: attachment.node,
                    node_assignment: gateway.assignment,
                    attachment: attachment.key,
                };
                let revision = paths.get(&assignment).ok_or_else(|| {
                    precondition("Restore checkpoint does not cover an attachment")
                })?;
                if *revision < attachment.intent_revision {
                    return Err(precondition("Restore path predates the attachment intent"));
                }
                self.check_attachment_floor(&assignment, *revision).await?;
            }
        }
        Ok(())
    }

    async fn check_attachment_floor(
        &self,
        assignment: &RestoreAssignment,
        revision: u64,
    ) -> Result<(), ApiError> {
        let key_for = |collection| {
            attachment_record_key(&assignment.project, collection, assignment.attachment)
        };
        if let Some(entry) = self.repo.store.get(&key_for("withdrawal-intents")).await? {
            let intent: WithdrawalIntent = decode(&entry)?;
            if intent.node_assignment != assignment.node_assignment
                || intent.proof.node != assignment.node
                || intent.proof.intent_revision > revision
            {
                return Err(precondition(
                    "Restore path predates the attachment withdrawal",
                ));
            }
        }
        if let Some(entry) = self
            .repo
            .store
            .get(&key_for("forwarding-admissions"))
            .await?
        {
            if decode::<AdmissionRecord>(&entry)?.admission.intent_revision > revision {
                return Err(precondition(
                    "Restore path predates the forwarding admission",
                ));
            }
        }
        Ok(())
    }

    async fn verify_recovered_project(
        &self,
        region: &str,
        project: &str,
        expected: &RestoreProject,
    ) -> Result<[Compare; 2], ApiError> {
        super::ipam::project_id(project)?;
        let key = project_allocation_key(project);
        let entry = self.repo.store.get(&key).await?;
        let floor = entry
            .as_ref()
            .map(decode::<ProjectAllocation>)
            .transpose()?;
        let (policy, policy_fence) = self.read_policy_snapshot(project).await.map_err(|error| {
            if matches!(error, ApiError::Internal(_)) {
                precondition("Recovered rules do not match the recorded policy")
            } else {
                error
            }
        })?;
        if floor.as_ref().is_some_and(|floor| floor.region != region)
            || floor.as_ref().map_or(0, |floor| floor.revision) != expected.topology_revision
            || policy.generation != expected.policy_generation
            || policy.digest().map_err(|_| corrupt())? != expected.policy_digest
        {
            return Err(precondition(
                "Recovered project does not match the independently verified policy and topology",
            ));
        }
        Ok([marker_compare(&key, entry.as_ref()), policy_fence])
    }
}

fn marker_compare(key: &[u8], entry: Option<&KeyValue>) -> Compare {
    entry.map_or_else(
        || Compare::Missing(key.to_vec()),
        |entry| Compare::Value(key.to_vec(), entry.value.clone()),
    )
}

fn unavailable_ledger() -> ApiError {
    precondition("Gateway ownership and retirement history is unavailable")
}

fn validate_ledger(prior: Option<&KeyValue>, ledger: &NatLedger) -> Result<(), ApiError> {
    let old = prior
        .map(decode::<NatLedger>)
        .transpose()?
        .unwrap_or_default();
    old.validate_successor(ledger)
        .map_err(|error| precondition(&error.to_string()))
}

fn project_record(key: &[u8]) -> Option<(&str, &str)> {
    std::str::from_utf8(key)
        .ok()?
        .strip_prefix("/compute/projects/")?
        .split_once('/')
}

fn allowed_record(key: &[u8], region: &str, put: bool) -> bool {
    let Ok(key) = std::str::from_utf8(key) else {
        return false;
    };
    if let Some(rest) = key.strip_prefix(&format!("/compute/regions/{region}/")) {
        return put
            && (rest == "next-vni"
                || rest
                    .strip_prefix("vnis/")
                    .is_some_and(|vni| vni.parse::<u32>().is_ok()));
    }
    if let Some((project, path)) = project_record(key.as_bytes()) {
        const MUTABLE: &[&str] = &[
            "networks",
            "attachments",
            "gateway-macs",
            "vm-network-intents",
            "firewalls",
            "forwarding-admissions",
        ];
        const RETAINED: &[&str] = &[
            "attachment-ids",
            "vm-identities",
            "withdrawals",
            "withdrawal-intents",
            "network-audit",
        ];
        let collection = path.split_once('/').map(|(collection, _)| collection);
        return cv_iam::resource::valid_project_id(project)
            && (collection.is_some_and(|collection| MUTABLE.contains(&collection))
                || (put
                    && (matches!(path, "overlay" | "firewall-state/desired")
                        || collection.is_some_and(|collection| RETAINED.contains(&collection)))));
    }
    if let Some((gateway, path)) = key
        .strip_prefix("/compute/nat/gateways/")
        .and_then(|key| key.split_once('/'))
    {
        return gateway.parse::<Ipv4Addr>().is_ok()
            && put
            && path
                .strip_prefix("projects/")
                .is_some_and(cv_iam::resource::valid_project_id);
    }
    key.starts_with("/compute/nat/transits/")
}

fn check_floor(prior: &cv_meta::KeyValue, value: &[u8]) -> Result<(), ApiError> {
    let key = std::str::from_utf8(&prior.key).map_err(|_| corrupt())?;
    if key.starts_with("/compute/nat/gateways/") && key.ends_with("/ownership") {
        let ledger = serde_json::from_slice(value).map_err(|_| corrupt())?;
        return validate_ledger(Some(prior), &ledger);
    }
    let project_path = key
        .strip_prefix("/compute/projects/")
        .and_then(|key| key.split_once('/'))
        .map(|(_, path)| path);
    let regional_path = key
        .strip_prefix("/compute/regions/")
        .and_then(|key| key.split_once('/'))
        .map(|(_, path)| path);
    let regresses = if project_path == Some("overlay") {
        let old: ProjectAllocation = decode(prior)?;
        let new: ProjectAllocation = serde_json::from_slice(value).map_err(|_| corrupt())?;
        new.region != old.region
            || new.revision < old.revision
            || new.next_mac < old.next_mac
            || (old.vni.is_some() && new.vni != old.vni)
            || (old.retired && !new.retired)
    } else if regional_path.is_some_and(|path| path.starts_with("vnis/")) {
        let old: VniReservation = decode(prior)?;
        let new: VniReservation = serde_json::from_slice(value).map_err(|_| corrupt())?;
        new.project != old.project || (old.retired && !new.retired)
    } else if regional_path == Some("next-vni") {
        decode::<u32>(prior)? > serde_json::from_slice::<u32>(value).map_err(|_| corrupt())?
    } else if project_path == Some("firewall-state/desired") {
        #[derive(Deserialize)]
        struct Version {
            generation: u64,
            digest: [u8; 32],
        }
        let old: Version = decode(prior)?;
        let new: Version = serde_json::from_slice(value).map_err(|_| corrupt())?;
        new.generation < old.generation
            || (new.generation == old.generation && new.digest != old.digest)
    } else if [
        "attachment-ids/",
        "vm-identities/",
        "withdrawals/",
        "withdrawal-intents/",
    ]
    .iter()
    .any(|part| project_path.is_some_and(|path| path.starts_with(part)))
    {
        prior.value != value
    } else {
        false
    };
    if regresses {
        return Err(precondition(
            "Restore checkpoint regresses a durable network floor or reservation",
        ));
    }
    Ok(())
}

fn closed() -> ApiError {
    precondition("Network restore gate is closed")
}
