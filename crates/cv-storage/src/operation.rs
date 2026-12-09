//! Lease-fenced journal for recovering storage mutations.

mod phases;
mod primary_recovery;
mod proof;
mod reissue;

use std::{collections::BTreeMap, sync::Mutex};

use cv_api::{ApiError, MutationPlan, OperationUpdate};
use cv_iam::{IamRepo, Member, Principal, Provenance, ResourceKind};
use cv_meta::{Compare, LeaseId, MetaStore, Op, Revision};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::{
    model::{
        Attachment, DiskLifecycle, DiskRecord, DiskSettings, NodeBoot, ServingPrimary,
        SnapshotLifecycle, SnapshotRecord,
    },
    placement::{Placement, Reservation},
    repo::{
        conflict, decode, disk_key, disk_state_key, invalid, not_found, parse, precondition,
        revision, snapshot_key, snapshot_state_key, vm_key, vm_reservation_key, vm_uid_key,
        DiskState, Draft, SnapshotState, StorageRepo, VmRecord,
    },
};

const PENDING: &str = "/storage/pending/";
const WORKER_TTL: u32 = 30;
pub const ADMITTED_STEP: &str = "admitted";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MutationKind {
    Create,
    Attach,
    Detach,
    Transfer,
    Recover,
    PromoteStorage,
    StopAttachment,
    Grow,
    Performance,
    Delete,
    Repair,
    CreateSnapshot,
    DeleteSnapshot,
    Clone,
    CreateVm,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiskIdentity {
    pub uid: Uuid,
    pub membership_revision: u64,
    pub attachment_generation: u64,
    pub attachment: Option<Attachment>,
    pub primary_epoch: u64,
    pub primary: Option<ServingPrimary>,
}

impl DiskIdentity {
    pub(crate) fn diskless_primary(&self) -> Option<&ServingPrimary> {
        let attachment = self.attachment.as_ref()?;
        self.primary.as_ref().filter(|primary| {
            attachment.method == cv_api::values::AttachMethod::DrbdDiskless
                && attachment.compute.node_id == primary.node.node_id
        })
    }

    pub(crate) fn current(disk: &DiskRecord, generation: u64, primary_epoch: u64) -> Self {
        Self {
            uid: disk.uid,
            membership_revision: disk.membership.revision,
            attachment_generation: disk
                .attachment
                .as_ref()
                .map_or(generation, |attachment| attachment.generation),
            attachment: disk.attachment.clone(),
            primary_epoch: disk
                .primary
                .as_ref()
                .map_or(primary_epoch, |primary| primary.epoch),
            primary: disk.primary.clone(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiskIntent {
    pub name: String,
    pub old: Option<DiskIdentity>,
    pub intended: DiskIdentity,
    pub placement: Placement,
    /// Selected customer-managed key for new disks. Its absence selects the
    /// platform-managed key for the disk's project.
    pub cmek: Option<String>,
}

impl DiskIntent {
    pub fn key_ref(&self) -> Result<cv_kms::KeyRef, ApiError> {
        let disk = parse(&self.name, ResourceKind::Disk)?;
        Ok(match &self.cmek {
            Some(key) => cv_kms::KeyRef::Cmek { key: key.clone() },
            None => cv_kms::KeyRef::PlatformManaged {
                project: crate::repo::project(disk).into(),
            },
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SnapshotIntent {
    pub name: String,
    pub uid: Uuid,
    pub disk_uid: Uuid,
    pub barrier_id: Uuid,
}

impl From<&SnapshotRecord> for SnapshotIntent {
    fn from(snapshot: &SnapshotRecord) -> Self {
        Self {
            name: snapshot.name.clone(),
            uid: snapshot.uid,
            disk_uid: snapshot.disk_uid,
            barrier_id: snapshot.barrier_id,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StepPhase {
    Admitted,
    Prepare,
    Initialize,
    Fence,
    TakeoverFence,
    Demote,
    Promote,
    Map,
    ApplyLimits,
    Grow,
    Capture,
    Copy,
    Remove,
    Verify,
    Cleanup,
    Finalize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind", content = "value")]
pub enum EvidenceKind {
    Fence,
    PrimaryBootFenced,
    HostObservation,
    Initialized,
    Promoted,
    DisklessPrimaryExcluded,
    Mapped,
    Unmapped,
    GeometryApplied(DiskSettings),
    Captured { uid: Uuid, barrier: Uuid },
    Copied(Uuid),
    VmReady,
    VmDeviceReady(DiskSettings),
    VmRemoved,
    DiskRemoved,
    SnapshotRemoved(Uuid),
    LimitsApplied(DiskSettings),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum EvidenceBinding {
    Disk(DiskIdentity),
    Vm { vm_uid: Uuid },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EvidenceRequirement {
    pub binding: EvidenceBinding,
    pub node: NodeBoot,
    pub kind: EvidenceKind,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReceiptOutcome {
    #[default]
    Verified,
    Failed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FenceProof {
    pub durable: bool,
    pub access_closed: bool,
    pub revoked_through: u64,
}

/// Positive evidence from the returning primary's current boot. The
/// node must close and drain old access, verify it is non-serving, and
/// durably fence the outgoing epoch before returning this proof.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PrimaryBootFenceProof {
    pub access_closed: bool,
    pub non_serving: bool,
    pub durable: bool,
    pub fenced_epoch: u64,
}

/// A storage peer has durably excluded the outgoing diskless primary.
/// Storage membership and quorum are observed after disconnection.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DisklessDemotionProof {
    pub peer_disconnected: bool,
    pub reconnect_blocked_durably: bool,
    pub storage_membership_unchanged: bool,
    pub storage_quorum: bool,
    pub last_member_quorum_excluded: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepReceipt {
    pub claim_id: Uuid,
    pub operation_id: String,
    pub step_id: String,
    pub evidence: EvidenceRequirement,
    #[serde(default)]
    pub outcome: ReceiptOutcome,
    /// Verified, command-specific proof retained for recovery. Fence receipts
    /// carry a `FenceProof`, primary reboot fences carry a
    /// `PrimaryBootFenceProof`, diskless demotion receipts carry a
    /// `DisklessDemotionProof`, removal receipts attest `object_absent`,
    /// and other successful observations attest `verified`.
    #[serde(with = "proof")]
    pub proof: serde_json::Value,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StepTransition {
    pub phase: StepPhase,
    pub disks: Vec<DiskIntent>,
    pub required_evidence: Vec<EvidenceRequirement>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommittedStep {
    pub operation_id: String,
    pub step_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reissue: Option<StepReissue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_recovery: Option<PrimaryRecovery>,
    pub kind: MutationKind,
    pub transition: StepTransition,
    pub snapshot: Option<SnapshotIntent>,
    pub vm: Option<VmRecord>,
    pub observed_disks: Vec<DiskRecord>,
    pub observed_snapshot: Option<SnapshotRecord>,
    pub receipts: Vec<StepReceipt>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StepReissue {
    pub previous_step_id: String,
    pub effect_step_id: String,
}

/// Same-node primary recovery and the suspended attempts to replay after
/// the new epoch is observed serving.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PrimaryRecovery {
    pub outgoing: BTreeMap<Uuid, DiskIdentity>,
    /// After Fence and Promote, replay these attempts in order. Read each
    /// saved step to obtain the next phase and its logical effect ID.
    pub resume_steps: Vec<String>,
}

impl CommittedStep {
    pub(crate) fn retained_nvme_primary(&self) -> Option<(&DiskIntent, &NodeBoot)> {
        use cv_api::values::{AttachMethod, ReplicaLayout};

        let [disk] = self.transition.disks.as_slice() else {
            return None;
        };
        let old = disk.old.as_ref()?;
        let primary = disk.intended.primary.as_ref()?;
        (self.kind == MutationKind::Recover
            && matches!(
                self.transition.phase,
                StepPhase::Promote | StepPhase::Map | StepPhase::ApplyLimits | StepPhase::Verify
            )
            && disk.placement.layout != ReplicaLayout::Single
            && old.attachment.as_ref()?.method == AttachMethod::NvmeTcp
            && disk.intended.attachment.as_ref()?.method == AttachMethod::NvmeTcp
            && old.primary.as_ref()?.node.node_id == primary.node.node_id)
            .then_some((disk, &primary.node))
    }

    pub(crate) fn following_phase(&self, admitted: &Self) -> Result<StepPhase, ApiError> {
        if self.transition.phase == StepPhase::TakeoverFence {
            return Ok(StepPhase::Promote);
        }
        if self.transition.phase == StepPhase::Cleanup {
            return Ok(StepPhase::Finalize);
        }
        if let Some(recovery) = &self.primary_recovery {
            if self.transition.phase == StepPhase::Fence {
                return Ok(StepPhase::Promote);
            }
            if !recovery.resume_steps.is_empty() {
                return Err(precondition(
                    "Primary recovery continuation requires its saved phase",
                ));
            }
        }
        phases::sequence(admitted)
            .windows(2)
            .find_map(|edge| (edge[0] == self.transition.phase).then_some(edge[1]))
            .ok_or_else(|| precondition("Storage operation has no next phase"))
    }
    /// Stable step component of the node-side effect key. The node must
    /// persist effects across boot and registration changes, keyed by the
    /// operation ID, this step ID, the resource UID, recipient node ID, and
    /// the logical action (including its target if the phase has several).
    /// The boot, registration generation, attempt ID, and authorization
    /// binding are delivery metadata outside the durable effect key.
    ///
    /// Authorize each delivery against the current journal attempt, including
    /// its boot ID and full binding. Use a separate transport idempotency key
    /// when that binding changes. Before mutating, inspect the owned object
    /// and any recorded effect. Reuse the result if postconditions still
    /// hold, or converge the same owned object if the reboot lost local state.
    /// Reject changes to the logical action's arguments or ownership, and obtain fresh
    /// authorization before reopening a writable path. Never treat a stable
    /// effect ID or an old successful receipt as authority to access a disk.
    /// Return freshly observed postconditions with the current attempt's
    /// `step_id`, binding, and boot ID.
    pub fn effect_step_id(&self) -> &str {
        self.reissue
            .as_ref()
            .map_or(&self.step_id, |reissue| &reissue.effect_step_id)
    }
}

pub struct StepAdvance {
    pub step_id: String,
    pub transition: StepTransition,
    pub receipts: Vec<StepReceipt>,
    pub disks: Vec<DiskRecord>,
    pub snapshot: Option<SnapshotRecord>,
    pub reservations: Vec<ReservationDelta>,
    pub operation: OperationUpdate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReservationDelta {
    ReleaseDisk(Uuid),
    ReleaseSnapshot(Uuid),
    SettleLimits(Uuid),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SubmitterIdentity {
    pub member: Member,
    pub credential_epoch: u64,
}

impl From<&Principal> for SubmitterIdentity {
    fn from(principal: &Principal) -> Self {
        Self {
            member: principal.member().clone(),
            credential_epoch: principal.credential_epoch(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Journal {
    pub(crate) kind: MutationKind,
    pub(crate) target: String,
    pub(crate) submitter: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) initiator: Option<JournalInitiator>,
    #[serde(default)]
    pub(crate) submitter_identity: Option<SubmitterIdentity>,
    pub(crate) disks: BTreeMap<String, Uuid>,
    pub(crate) snapshot: Option<SnapshotIntent>,
    pub(crate) vm: Option<VmRecord>,
    pub(crate) limit_targets: BTreeMap<Uuid, Reservation>,
    pub(crate) step: String,
    pub(crate) done: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct JournalInitiator {
    pub(crate) principal: String,
    pub(crate) credential_epoch: u64,
}

pub struct WorkerClaim {
    id: Uuid,
    operation_id: String,
    lease: LeaseId,
    lock: Compare,
    expected: Mutex<Expected>,
}

#[derive(Clone)]
struct Expected {
    journal: Revision,
    disks: BTreeMap<String, Revision>,
}

impl WorkerClaim {
    pub fn id(&self) -> Uuid {
        self.id
    }

    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }

    pub fn disk_revisions(&self) -> BTreeMap<String, Revision> {
        self.expected
            .lock()
            .expect("worker claim mutex")
            .disks
            .clone()
    }
}

impl StorageRepo {
    /// Read the admitted identity for delegation and verify its current UID and epoch.
    pub async fn delegation_submitter(
        &self,
        operation: &str,
    ) -> Result<SubmitterIdentity, ApiError> {
        parse(operation, ResourceKind::Operation)?;
        let mut draft = Draft::new(&*self.store);
        let journal = draft.require(&journal_key(operation)).await?;
        let identity = self.fence_submitter(&mut draft, &journal).await?;
        if !draft.validate().await? {
            return Err(conflict());
        }
        Ok(identity)
    }

    pub(crate) async fn fence_submitter(
        &self,
        draft: &mut Draft<'_>,
        journal: &Journal,
    ) -> Result<SubmitterIdentity, ApiError> {
        let identity = journal
            .submitter_identity
            .clone()
            .ok_or_else(|| precondition("Storage operation has no original credential binding"))?;
        let principal = Principal::new(identity.member.clone(), vec![], Provenance::Native)
            .map_err(|_| precondition("Storage operation has an invalid initiating identity"))?
            .with_credential_epoch(identity.credential_epoch);
        if principal.stable_identity() != journal.submitter {
            return Err(precondition(
                "Storage operation has a mismatched initiating identity",
            ));
        }
        draft
            .compares
            .extend(self.iam.live_principal_preconditions(&principal).await?);
        Ok(identity)
    }

    /// Recover operations with journal work outstanding after controller restart.
    pub async fn pending_operations(&self) -> Result<Vec<String>, ApiError> {
        let (entries, _) = self.store.range(PENDING.as_bytes(), usize::MAX).await?;
        entries.iter().map(|entry| decode(&entry.value)).collect()
    }

    pub async fn claim(&self, op: &str) -> Result<WorkerClaim, ApiError> {
        self.claim_inner(op, false).await?.ok_or_else(conflict)
    }

    /// Claim an operation from a pending scan. Completion or a lost claim
    /// comparison can race the scan and leave no work for this controller.
    pub async fn claim_pending(&self, op: &str) -> Result<Option<WorkerClaim>, ApiError> {
        self.claim_inner(op, true).await
    }

    async fn claim_inner(
        &self,
        op: &str,
        pending_scan: bool,
    ) -> Result<Option<WorkerClaim>, ApiError> {
        parse(op, ResourceKind::Operation)?;
        let mut draft = Draft::new(&*self.store);
        let journal_key = journal_key(op);
        let journal: Journal = draft.require(&journal_key).await?;
        if journal.done {
            if pending_scan {
                return Ok(None);
            }
            return Err(precondition("Storage operation is complete"));
        }
        let expected = match read_expected(&mut draft, op, &journal).await {
            Err(error @ (ApiError::Aborted(_) | ApiError::NotFound(_))) if pending_scan => {
                let listed = revision(draft.entry(&journal_key).await?);
                let current = self.store.get(journal_key.as_bytes()).await?;
                if current.is_some_and(|entry| entry.mod_revision != listed) {
                    return Ok(None);
                }
                return Err(error);
            }
            result => result?,
        };
        let key = lock_key(op);
        let lease = self.store.lease_grant(WORKER_TTL).await?;
        let id = Uuid::new_v4();
        let value = id.as_bytes().to_vec();
        let lock = Compare::Value(key.clone(), value.clone());
        let plan = draft.finish(MutationPlan {
            compares: vec![Compare::Missing(key.clone())],
            ops: vec![Op::Put {
                key,
                value,
                lease: Some(lease),
            }],
            result: (),
        });
        match self.store.txn(plan.compares, plan.ops, vec![]).await {
            Ok(result) if result.succeeded => Ok(Some(WorkerClaim {
                id,
                operation_id: op.into(),
                lease,
                lock,
                expected: Mutex::new(expected),
            })),
            result => {
                // Revoking an ambiguously granted lock is safe. The unique
                // lease cannot be shared by another claimant.
                let _ = self.store.lease_revoke(lease).await;
                result.map(|_| None).map_err(Into::into)
            }
        }
    }

    pub async fn renew_claim(&self, claim: &WorkerClaim) -> Result<(), ApiError> {
        self.store
            .lease_keepalive_if(claim.lease, claim.lock.clone())
            .await?
            .map(|_| ())
            .ok_or_else(conflict)
    }

    pub async fn release_claim(&self, claim: WorkerClaim) -> Result<(), ApiError> {
        self.store
            .lease_revoke(claim.lease)
            .await
            .map_err(Into::into)
    }

    pub async fn read_intent(&self, op: &str, step: &str) -> Result<CommittedStep, ApiError> {
        parse(op, ResourceKind::Operation)?;
        validate_step_id(step)?;
        let entry = self
            .store
            .get(step_key(op, step).as_bytes())
            .await?
            .ok_or_else(not_found)?;
        decode(&entry.value)
    }

    pub async fn current_step(&self, op: &str) -> Result<CommittedStep, ApiError> {
        parse(op, ResourceKind::Operation)?;
        let entry = self
            .store
            .get(journal_key(op).as_bytes())
            .await?
            .ok_or_else(not_found)?;
        let journal: Journal = decode(&entry.value)?;
        self.read_intent(op, &journal.step).await
    }

    pub async fn commit_step(
        &self,
        claim: &WorkerClaim,
        advance: StepAdvance,
    ) -> Result<Revision, ApiError> {
        self.commit_step_inner(claim, advance, false).await
    }

    /// The lifecycle worker verifies each receipt against its authorized dispatch
    /// and records the resulting fence or handoff proof in the step.
    pub(crate) async fn commit_lifecycle_step(
        &self,
        claim: &WorkerClaim,
        advance: StepAdvance,
    ) -> Result<Revision, ApiError> {
        self.commit_step_inner(claim, advance, true).await
    }

    /// Suspend the retained writer's phase before dispatching any peer exclusion.
    pub(crate) async fn begin_recovery_takeover(
        &self,
        claim: &WorkerClaim,
        expected_step_id: &str,
    ) -> Result<(), ApiError> {
        let mut draft = Draft::new(&*self.store);
        let (journal, mut step) = self.load_claimed_step(&mut draft, claim).await?;
        if step.step_id != expected_step_id {
            return Err(conflict());
        }
        let (disk, outgoing) = step
            .retained_nvme_primary()
            .ok_or_else(|| precondition("No retained NVMe primary to fence"))?;
        step.transition.required_evidence = disk
            .placement
            .members
            .iter()
            .filter(|member| member.boot.node_id != outgoing.node_id)
            .map(|member| EvidenceRequirement {
                binding: EvidenceBinding::Disk(disk.intended.clone()),
                node: member.boot.clone(),
                kind: EvidenceKind::Fence,
            })
            .collect();
        step.step_id = format!("takeover-fence-{}", Uuid::new_v4().simple());
        step.reissue = None;
        step.primary_recovery = None;
        step.transition.phase = StepPhase::TakeoverFence;
        validate_transition(&journal, step.vm.as_ref(), &step.transition, None)?;
        for disk in &mut step.observed_disks {
            let key = disk_key(parse(&disk.name, ResourceKind::Disk)?)?;
            *disk = draft.require(&key).await?;
            draft.put(&key, disk)?;
        }
        // Preserve the completed effects for audit. This phase has its own effect IDs.
        self.persist_step(draft, claim, journal, step, false, OperationUpdate::Running)
            .await?;
        Ok(())
    }

    async fn commit_step_inner(
        &self,
        claim: &WorkerClaim,
        mut advance: StepAdvance,
        lifecycle: bool,
    ) -> Result<Revision, ApiError> {
        validate_step_id(&advance.step_id)?;
        let op = claim.operation_id();
        let mut draft = Draft::new(&*self.store);
        let (journal, previous) = self.load_claimed_step(&mut draft, claim).await?;
        if journal.kind == MutationKind::Repair {
            return Err(precondition(
                "Repair transitions require committed membership and retained-copy proofs",
            ));
        }
        if previous.transition.phase == StepPhase::TakeoverFence && !lifecycle {
            return Err(precondition("Takeover requires verified writer fencing"));
        }
        let admission_key = step_key(op, ADMITTED_STEP);
        let admitted: CommittedStep = draft.require(&admission_key).await?;
        let admitted_revision = revision(draft.entry(&admission_key).await?);
        let resume =
            primary_recovery::next_step(&mut draft, &admitted, &previous, &mut advance).await?;
        if !lifecycle {
            crate::online::effects::require_completion(
                &mut draft,
                &previous,
                &mut advance.receipts,
                advance.transition.phase == StepPhase::Cleanup,
            )
            .await?;
        } else if matches!(journal.kind, MutationKind::Grow | MutationKind::Performance) {
            return Err(precondition(
                "Online changes require journaled node effects",
            ));
        }
        phases::validate_receipts(&previous, claim.id, &advance, lifecycle)?;
        let aborted_capture = previous.kind == MutationKind::CreateSnapshot
            && previous.transition.phase == StepPhase::Capture
            && advance.transition.phase == StepPhase::Cleanup
            && advance
                .receipts
                .iter()
                .all(|receipt| receipt.outcome == ReceiptOutcome::Failed);
        if !aborted_capture {
            let evidence: Vec<_> = advance
                .receipts
                .iter()
                .map(|receipt| &receipt.evidence)
                .collect();
            self.fence_evidence_boots(&mut draft, &previous, &evidence)
                .await?;
            if advance.transition.phase == StepPhase::Finalize {
                if let Some(effect) =
                    crate::online::effects::verify_effect_step(&mut draft, &previous).await?
                {
                    self.fence_evidence_boots(
                        &mut draft,
                        &effect,
                        &effect
                            .transition
                            .required_evidence
                            .iter()
                            .collect::<Vec<_>>(),
                    )
                    .await?;
                }
            }
            self.fence_primary_boots(&mut draft, &previous).await?;
        }
        validate_transition(&journal, previous.vm.as_ref(), &advance.transition, None)?;
        validate_deltas(&journal, &advance)?;

        let done = matches!(
            advance.operation,
            OperationUpdate::Succeeded(_) | OperationUpdate::Failed(_)
        );
        let succeeded = matches!(advance.operation, OperationUpdate::Succeeded(_));
        let deleted = self
            .apply_disk_changes(&mut draft, &previous, &advance, done)
            .await?;
        self.apply_snapshot_changes(&mut draft, op, &journal, &previous, &advance, done)
            .await?;
        if done && !succeeded {
            self.rollback_vm(&mut draft, &admitted, admitted_revision, &advance, &deleted)
                .await?;
        } else if succeeded {
            if let Some((original, current)) = admitted.vm.as_ref().zip(previous.vm.as_ref()) {
                if original.compute != current.compute {
                    let key = vm_key(&original.name);
                    let record: VmRecord = draft.require(&key).await?;
                    if record != *original
                        || revision(draft.entry(&key).await?) != admitted_revision
                    {
                        return Err(conflict());
                    }
                    draft.put(&key, current)?;
                }
            }
        }
        if succeeded
            && ((journal.kind == MutationKind::Delete && deleted.is_empty())
                || (journal.kind == MutationKind::DeleteSnapshot
                    && !advance
                        .reservations
                        .iter()
                        .any(|delta| matches!(delta, ReservationDelta::ReleaseSnapshot(_))))
                || (journal.kind == MutationKind::Performance
                    && journal.limit_targets.keys().any(|uid| {
                        !advance
                            .reservations
                            .contains(&ReservationDelta::SettleLimits(*uid))
                    })))
        {
            return Err(precondition("Storage cleanup or convergence is incomplete"));
        }

        let mut observed_disks = Vec::new();
        for name in journal.disks.keys() {
            if let Some(disk) = draft
                .read(&disk_key(parse(name, ResourceKind::Disk)?)?)
                .await?
            {
                observed_disks.push(disk);
            }
        }
        let observed_snapshot = match &journal.snapshot {
            Some(snapshot) => draft.read(&snapshot_key(&snapshot.name)).await?,
            None => None,
        };
        let step = CommittedStep {
            operation_id: op.into(),
            step_id: advance.step_id,
            reissue: resume.reissue,
            primary_recovery: resume.recovery,
            kind: journal.kind,
            transition: advance.transition,
            snapshot: journal.snapshot.clone(),
            vm: previous.vm.clone(),
            observed_disks,
            observed_snapshot,
            receipts: advance.receipts,
        };
        let update = match advance.operation {
            OperationUpdate::Succeeded(_) => {
                OperationUpdate::Succeeded(json!({ "target": journal.target }))
            }
            OperationUpdate::Failed(error) => OperationUpdate::Failed(public_failure(error)),
            other => other,
        };
        self.persist_step(draft, claim, journal, step, done, update)
            .await
    }

    pub(crate) async fn load_claimed_step(
        &self,
        draft: &mut Draft<'_>,
        claim: &WorkerClaim,
    ) -> Result<(Journal, CommittedStep), ApiError> {
        let op = claim.operation_id();
        let journal: Journal = draft.require(&journal_key(op)).await?;
        let expected = claim.expected.lock().expect("worker claim mutex").clone();
        let current = read_expected(draft, op, &journal).await?;
        if journal.done || expected.journal != current.journal || expected.disks != current.disks {
            return Err(conflict());
        }
        if self
            .store
            .get(&lock_key(op))
            .await?
            .is_none_or(|lock| lock.lease != Some(claim.lease) || lock.value != claim.id.as_bytes())
        {
            return Err(conflict());
        }
        draft.compares.push(claim.lock.clone());
        let previous = draft.require(&step_key(op, &journal.step)).await?;
        Ok((journal, previous))
    }

    pub(crate) async fn persist_step(
        &self,
        mut draft: Draft<'_>,
        claim: &WorkerClaim,
        mut journal: Journal,
        step: CommittedStep,
        done: bool,
        update: OperationUpdate,
    ) -> Result<Revision, ApiError> {
        let op = claim.operation_id();
        let step_key = step_key(op, &step.step_id);
        if draft.entry(&step_key).await?.is_some() {
            return Err(conflict());
        }
        journal.step.clone_from(&step.step_id);
        journal.done = done;
        let outcome = match &update {
            OperationUpdate::Succeeded(_) => "succeeded",
            OperationUpdate::Failed(_) => "failed",
            _ => "advanced",
        };
        audit_step(&mut draft, &journal, &step, outcome)?;
        draft.put(&journal_key(op), &journal)?;
        draft.put(&step_key, &step)?;
        if done {
            draft.delete(&pending_key(op));
        }
        let plan = self
            .operations
            .plan_update(op, Some(json!({ "target": journal.target })), update)
            .await?;
        let plan = draft.finish(plan);
        let committed_revision = match self.store.txn(plan.compares, plan.ops, vec![]).await {
            Ok(result) if result.succeeded => result.revision,
            Ok(_) => return Err(conflict()),
            Err(error) => {
                let Some(entry) = self.store.get(step_key.as_bytes()).await? else {
                    return Err(error.into());
                };
                if decode::<CommittedStep>(&entry.value)? != step {
                    return Err(conflict());
                }
                entry.mod_revision
            }
        };
        let mut expected = claim.expected.lock().expect("worker claim mutex");
        if expected.journal < committed_revision {
            *expected = Expected {
                journal: committed_revision,
                disks: journal
                    .disks
                    .into_keys()
                    .map(|name| {
                        let remains = step.observed_disks.iter().any(|disk| disk.name == name);
                        (name, if remains { committed_revision } else { 0 })
                    })
                    .collect(),
            };
        }
        Ok(committed_revision)
    }

    async fn apply_disk_changes(
        &self,
        draft: &mut Draft<'_>,
        previous: &CommittedStep,
        advance: &StepAdvance,
        done: bool,
    ) -> Result<Vec<String>, ApiError> {
        if advance.disks.iter().enumerate().any(|(index, disk)| {
            !previous
                .transition
                .disks
                .iter()
                .any(|intent| intent.name == disk.name && intent.intended.uid == disk.uid)
                || advance.disks[..index]
                    .iter()
                    .any(|other| other.uid == disk.uid)
        }) {
            return Err(invalid("Unexpected disk update"));
        }
        let mut deleted = Vec::new();
        for intent in &advance.transition.disks {
            let name = &intent.name;
            let uid = intent.intended.uid;
            let resource = parse(name, ResourceKind::Disk)?;
            let key = disk_key(resource)?;
            let before: DiskRecord = draft.require(&key).await?;
            let state_key = disk_state_key(uid);
            let mut state: DiskState = draft.require(&state_key).await?;
            let disk = advance
                .disks
                .iter()
                .find(|disk| disk.uid == uid)
                .unwrap_or(&before);
            if disk.disk_type != before.disk_type
                || disk.layout != before.layout
                || disk.luks_uuid != before.luks_uuid
                || disk.membership != before.membership
                || disk.desired != before.desired
            {
                return Err(invalid("Immutable disk attributes changed"));
            }
            let prior = previous
                .transition
                .disks
                .iter()
                .find(|prior| prior.name == *name)
                .ok_or_else(conflict)?;
            if intent.placement.members != prior.placement.members
                || intent.placement.consumer != prior.placement.consumer
            {
                return Err(precondition("Endpoint changes require a fenced reissue"));
            }
            let rolling_back = previous.transition.phase == StepPhase::Cleanup && done;
            validate_disk_intent(&before, disk, &state, prior, intent, rolling_back, false)?;
            if !done && (before.attachment != disk.attachment || before.lifecycle != disk.lifecycle)
            {
                return Err(precondition(
                    "Disk lifecycle changes require completed reconciliation",
                ));
            }
            let demoted = previous.transition.phase == StepPhase::Demote;
            if demoted && (disk.primary.is_some() || intent.intended.primary.is_some()) {
                return Err(precondition(
                    "Diskless demotion must clear the outgoing primary",
                ));
            }
            let promoted = previous.transition.phase == StepPhase::Promote
                && advance.transition.phase != StepPhase::Cleanup;
            if promoted
                && previous
                    .primary_recovery
                    .as_ref()
                    .is_some_and(|recovery| recovery.outgoing.contains_key(&uid))
                && disk.primary != intent.intended.primary
            {
                return Err(precondition("New primary observation is missing"));
            }
            if before.primary != disk.primary && !promoted && !demoted && !rolling_back {
                return Err(precondition(
                    "Primary changes require promotion or demotion evidence",
                ));
            }
            if prior.intended.primary != intent.intended.primary
                && !matches!(
                    advance.transition.phase,
                    StepPhase::Promote | StepPhase::Demote
                )
            {
                return Err(precondition(
                    "Primary intent belongs to the promotion phase",
                ));
            }
            if advance.transition.phase == StepPhase::Promote
                && !matches!(
                    previous.transition.phase,
                    StepPhase::Fence | StepPhase::TakeoverFence
                )
                && prior
                    .old
                    .as_ref()
                    .and_then(|old| old.primary.as_ref())
                    .is_some_and(|old| intent.intended.primary.as_ref() != Some(old))
            {
                return Err(precondition("Primary handoff requires a durable fence"));
            }
            if before.applied != disk.applied
                && !matches!(
                    previous.transition.phase,
                    StepPhase::Grow | StepPhase::ApplyLimits | StepPhase::Verify
                )
            {
                return Err(precondition(
                    "Applied settings require reconciliation evidence",
                ));
            }
            if previous.kind == MutationKind::Grow {
                let applied_size = disk.applied.map(|applied| applied.size_gib);
                if (done && applied_size != Some(disk.desired.size_gib))
                    || (disk.applied != before.applied && disk.applied != Some(disk.desired))
                {
                    return Err(precondition("Disk geometry has not converged"));
                }
            }
            if advance
                .reservations
                .contains(&ReservationDelta::ReleaseDisk(uid))
            {
                let unready_cleanup = matches!(
                    previous.kind,
                    MutationKind::Create | MutationKind::Clone | MutationKind::CreateVm
                ) && rolling_back
                    && intent.old.is_none();
                if !(previous.kind == MutationKind::Delete || unready_cleanup)
                    || disk.attachment.is_some()
                    || !state.snapshots.is_empty()
                    || state.repair_operation.is_some()
                    || !done
                    || !all_removed(
                        phase_receipts(previous, advance),
                        uid,
                        EvidenceKind::DiskRemoved,
                        disk.membership
                            .replicas
                            .iter()
                            .map(|replica| replica.node_id.as_str()),
                    )
                {
                    return Err(precondition("Disk removal evidence is incomplete"));
                }
                state.held.settle(&Reservation::default(), draft).await?;
                draft.delete(&key);
                draft.delete(&state_key);
                draft
                    .ops
                    .push(IamRepo::<dyn MetaStore>::plan_retire_disk_policy(
                        resource, uid,
                    )?);
                deleted.push(name.clone());
                continue;
            }
            if advance
                .reservations
                .contains(&ReservationDelta::SettleLimits(uid))
            {
                let journal: Journal = draft.require(&journal_key(&previous.operation_id)).await?;
                let target = journal
                    .limit_targets
                    .get(&uid)
                    .ok_or_else(|| invalid("No limits change was admitted"))?;
                let applied = disk
                    .applied
                    .ok_or_else(|| precondition("Disk limits are unobserved"))?;
                if applied != disk.desired
                    || (disk.attachment.is_some()
                        && !phase_receipts(previous, advance).any(|receipt| {
                            disk.attachment.as_ref().is_some_and(|attachment| {
                                receipt.evidence.binding
                                    == EvidenceBinding::Disk(DiskIdentity::current(
                                        disk,
                                        state.attachment_generation,
                                        state.primary_epoch,
                                    ))
                                    && receipt.evidence.node == attachment.compute
                                    && receipt.evidence.kind == EvidenceKind::LimitsApplied(applied)
                            })
                        }))
                {
                    return Err(precondition("Disk limits are unobserved"));
                }
                state.held.settle(target, draft).await?;
                state.held = target.clone();
            }
            state.placement = intent.placement.clone();
            state.primary_epoch = intent.intended.primary_epoch;
            if done {
                if previous.kind == MutationKind::Detach
                    && disk.primary.is_some()
                    && intent
                        .old
                        .as_ref()
                        .and_then(DiskIdentity::diskless_primary)
                        .is_some()
                {
                    return Err(precondition("Outgoing diskless primary has not demoted"));
                }
                if rolling_back
                    && ((intent.old.is_none()
                        && matches!(
                            previous.kind,
                            MutationKind::Create | MutationKind::Clone | MutationKind::CreateVm
                        ))
                        || (matches!(
                            previous.kind,
                            MutationKind::Attach
                                | MutationKind::Transfer
                                | MutationKind::Recover
                                | MutationKind::CreateVm
                        ) && disk.attachment.is_some()))
                {
                    return Err(precondition(
                        "Failed storage allocation still has host resources",
                    ));
                }
                if !matches!(
                    disk.lifecycle,
                    DiskLifecycle::Detached | DiskLifecycle::Attached
                ) || (disk.lifecycle == DiskLifecycle::Detached) != disk.attachment.is_none()
                    || matches!(advance.operation, OperationUpdate::Succeeded(_))
                        && (disk.attachment != intent.intended.attachment
                            || disk.applied != Some(disk.desired)
                            || (disk.attachment.is_some()
                                && disk.primary != intent.intended.primary))
                {
                    return Err(precondition("Disk reconciliation is incomplete"));
                }
                state.active_operation = None;
            }
            draft.put(&key, disk)?;
            draft.put(&state_key, &state)?;
        }
        Ok(deleted)
    }

    async fn apply_snapshot_changes(
        &self,
        draft: &mut Draft<'_>,
        op: &str,
        journal: &Journal,
        previous: &CommittedStep,
        advance: &StepAdvance,
        done: bool,
    ) -> Result<(), ApiError> {
        let Some(intent) = &journal.snapshot else {
            if advance.snapshot.is_some()
                || advance
                    .reservations
                    .iter()
                    .any(|delta| matches!(delta, ReservationDelta::ReleaseSnapshot(_)))
            {
                return Err(invalid("Unexpected snapshot update"));
            }
            return Ok(());
        };
        let key = snapshot_key(&intent.name);
        let before: SnapshotRecord = draft.require(&key).await?;
        let state_key = snapshot_state_key(intent.uid);
        let mut state: SnapshotState = draft.require(&state_key).await?;
        if journal.kind == MutationKind::Clone {
            if advance.snapshot.is_some()
                || advance
                    .reservations
                    .iter()
                    .any(|delta| matches!(delta, ReservationDelta::ReleaseSnapshot(_)))
            {
                return Err(invalid("Clone workers cannot change the source snapshot"));
            }
            if !state.pins.contains(op) {
                return Err(conflict());
            }
            let progress_key = crate::clone::progress_key(op, before.uid);
            if previous.transition.phase == StepPhase::Copy
                && advance.transition.phase == StepPhase::Verify
            {
                let progress: crate::clone::CopyProgress = draft.require(&progress_key).await?;
                if progress.extent_bytes == 0
                    || progress.verified_bytes != progress.extent_bytes
                    || !before.copies.contains(&progress.source)
                    || !advance
                        .receipts
                        .iter()
                        .all(|receipt| receipt.proof["bytes"] == progress.extent_bytes)
                {
                    return Err(precondition("Clone copy has not been verified"));
                }
            }
            if done {
                state.pins.remove(op);
                draft.delete(&progress_key);
                draft.delete(&crate::clone::source_key(op));
                draft.put(&state_key, &state)?;
            }
            return Ok(());
        }

        let disk_state_key = disk_state_key(intent.disk_uid);
        let mut disk_state: DiskState = draft.require(&disk_state_key).await?;
        if journal.kind == MutationKind::CreateSnapshot {
            let barrier = draft
                .read(&crate::snapshot::barrier_key(intent.uid))
                .await?;
            crate::snapshot::validate_snapshot_transition(
                previous,
                advance,
                &before,
                barrier.as_ref(),
            )?;
            if done {
                draft.delete(&crate::snapshot::barrier_key(intent.uid));
            }
        }
        if advance
            .reservations
            .contains(&ReservationDelta::ReleaseSnapshot(intent.uid))
        {
            let mut nodes: Vec<&str> = before
                .copies
                .iter()
                .map(|copy| copy.node_id.as_str())
                .collect();
            if before.lifecycle == SnapshotLifecycle::Creating {
                nodes.extend(
                    disk_state
                        .placement
                        .members
                        .iter()
                        .filter(|member| member.record.backing.is_some())
                        .map(|member| member.record.node_id.as_str()),
                );
            }
            if !done
                || !matches!(
                    (journal.kind, before.lifecycle),
                    (MutationKind::CreateSnapshot, SnapshotLifecycle::Creating)
                        | (MutationKind::DeleteSnapshot, SnapshotLifecycle::Deleting)
                )
                || !state.pins.is_empty()
                || disk_state.repair_operation.is_some()
                || !all_removed(
                    phase_receipts(previous, advance),
                    intent.disk_uid,
                    EvidenceKind::SnapshotRemoved(intent.uid),
                    nodes.into_iter(),
                )
            {
                return Err(precondition("Snapshot removal evidence is incomplete"));
            }
            state.held.settle(&Reservation::default(), draft).await?;
            disk_state.snapshots.remove(&intent.name);
            draft.put(&disk_state_key, &disk_state)?;
            draft.delete(&key);
            draft.delete(&state_key);
        } else if done && previous.transition.phase == StepPhase::Cleanup {
            return Err(precondition("Snapshot cleanup is incomplete"));
        } else if let Some(snapshot) = &advance.snapshot {
            if SnapshotIntent::from(snapshot) != *intent
                || before.envelope != snapshot.envelope
                || before.luks_uuid != snapshot.luks_uuid
                || before.size_gib != snapshot.size_gib
            {
                return Err(invalid("Immutable snapshot attributes changed"));
            }
            if (done && snapshot.lifecycle != SnapshotLifecycle::Ready)
                || (snapshot.lifecycle == SnapshotLifecycle::Ready
                    && before.lifecycle != SnapshotLifecycle::Ready
                    && (!done || previous.transition.phase != StepPhase::Verify))
            {
                return Err(precondition("Snapshot reconciliation is incomplete"));
            }
            draft.put(&key, snapshot)?;
        } else if done && before.lifecycle != SnapshotLifecycle::Ready {
            return Err(precondition("Snapshot reconciliation is incomplete"));
        }
        Ok(())
    }
    async fn rollback_vm(
        &self,
        draft: &mut Draft<'_>,
        admitted: &CommittedStep,
        admitted_revision: Revision,
        advance: &StepAdvance,
        deleted: &[String],
    ) -> Result<(), ApiError> {
        let Some(vm) = &admitted.vm else {
            return Ok(());
        };
        let cleaned = advance.receipts.iter().any(|receipt| {
            receipt.evidence.kind == EvidenceKind::VmRemoved
                && receipt.evidence.binding == (EvidenceBinding::Vm { vm_uid: vm.uid })
                && receipt.evidence.node.node_id == vm.compute.node_id
        });
        if !cleaned
            || admitted
                .transition
                .disks
                .iter()
                .any(|intent| intent.old.is_none() && !deleted.contains(&intent.name))
        {
            return Err(precondition("VM cleanup is incomplete"));
        }

        let key = vm_key(&vm.name);
        let uid_key = vm_uid_key(vm.uid);
        let reservation_key = vm_reservation_key(vm.uid);
        for key in [&key, &uid_key, &reservation_key] {
            if revision(draft.entry(key).await?) != admitted_revision {
                return Err(conflict());
            }
        }
        let current: VmRecord = draft.require(&key).await?;
        let indexed: String = draft.require(&uid_key).await?;
        if current != *vm || indexed != vm.name {
            return Err(conflict());
        }
        let reservation: Reservation = draft.require(&reservation_key).await?;
        reservation.settle(&Reservation::default(), draft).await?;
        draft.delete(&reservation_key);
        draft.delete(&uid_key);
        draft.delete(&key);
        Ok(())
    }
}

async fn read_expected(
    draft: &mut Draft<'_>,
    op: &str,
    journal: &Journal,
) -> Result<Expected, ApiError> {
    let journal_revision = revision(draft.entry(&journal_key(op)).await?);
    let mut disks = BTreeMap::new();
    for (name, uid) in &journal.disks {
        let key = disk_key(parse(name, ResourceKind::Disk)?)?;
        let entry = draft.entry(&key).await?.ok_or_else(conflict)?;
        let disk: DiskRecord = decode(&entry.value)?;
        let disk_revision = entry.mod_revision;
        let state: DiskState = draft.require(&disk_state_key(*uid)).await?;
        if disk.uid != *uid || state.active_operation.as_deref() != Some(op) {
            return Err(conflict());
        }
        disks.insert(name.clone(), disk_revision);
    }
    Ok(Expected {
        journal: journal_revision,
        disks,
    })
}

fn validate_transition(
    journal: &Journal,
    vm: Option<&VmRecord>,
    transition: &StepTransition,
    recovery: Option<&PrimaryRecovery>,
) -> Result<(), ApiError> {
    if transition.disks.len() != journal.disks.len() {
        return Err(invalid("Transition must retain all admitted disks"));
    }
    for (index, intent) in transition.disks.iter().enumerate() {
        if transition.disks[..index]
            .iter()
            .any(|other| other.name == intent.name)
            || journal.disks.get(&intent.name) != Some(&intent.intended.uid)
            || intent
                .old
                .as_ref()
                .is_some_and(|old| old.uid != intent.intended.uid)
            || intent.placement.disk_uid != intent.intended.uid
            || intent.placement.disk_name != intent.name
        {
            return Err(invalid("Intent does not match the claimed disk"));
        }
    }
    for (index, evidence) in transition.required_evidence.iter().enumerate() {
        let valid = match &evidence.binding {
            EvidenceBinding::Vm { vm_uid } => vm.is_some_and(|vm| {
                vm.uid == *vm_uid
                    && evidence.node == vm.compute
                    && matches!(
                        evidence.kind,
                        EvidenceKind::VmReady | EvidenceKind::VmRemoved
                    )
            }),
            EvidenceBinding::Disk(binding) if evidence.kind == EvidenceKind::PrimaryBootFenced => {
                transition.phase == StepPhase::Fence
                    && recovery.is_some_and(|recovery| {
                        recovery.outgoing.get(&binding.uid) == Some(binding)
                    })
                    && transition.disks.iter().any(|intent| {
                        intent.intended.uid == binding.uid
                            && intent
                                .intended
                                .primary
                                .as_ref()
                                .is_some_and(|primary| primary.node == evidence.node)
                    })
            }
            EvidenceBinding::Disk(binding) => transition.disks.iter().any(|intent| {
                (intent.intended == *binding || intent.old.as_ref() == Some(binding))
                    && (!matches!(
                        evidence.kind,
                        EvidenceKind::Mapped
                            | EvidenceKind::LimitsApplied(_)
                            | EvidenceKind::VmDeviceReady(_)
                    ) || binding
                        .attachment
                        .as_ref()
                        .is_some_and(|attachment| attachment.compute == evidence.node))
                    && (intent
                        .placement
                        .members
                        .iter()
                        .any(|member| member.boot == evidence.node)
                        || intent.old.iter().chain([&intent.intended]).any(|identity| {
                            identity
                                .attachment
                                .as_ref()
                                .is_some_and(|attachment| attachment.compute == evidence.node)
                                || identity
                                    .primary
                                    .as_ref()
                                    .is_some_and(|primary| primary.node == evidence.node)
                        })
                        || matches!(evidence.kind, EvidenceKind::SnapshotRemoved(_)))
                    && !matches!(
                        evidence.kind,
                        EvidenceKind::VmReady | EvidenceKind::VmRemoved
                    )
            }),
        };
        if !valid
            || evidence.node.boot_id.is_nil()
            || transition.required_evidence[..index].contains(evidence)
        {
            return Err(invalid(
                "Evidence has no unique matching endpoint and resource intent",
            ));
        }
    }
    Ok(())
}

fn validate_disk_intent(
    before: &DiskRecord,
    disk: &DiskRecord,
    state: &DiskState,
    prior: &DiskIntent,
    intent: &DiskIntent,
    rolling_back: bool,
    reissuing: bool,
) -> Result<(), ApiError> {
    let intended = &intent.intended;
    if intent.old != prior.old {
        return Err(precondition(
            "Old disk identity differs from committed intent",
        ));
    }
    if intended.membership_revision != disk.membership.revision
        || intended.attachment_generation != prior.intended.attachment_generation
        || intended.attachment_generation > state.attachment_generation
        || intended.attachment != prior.intended.attachment
            && !(reissuing
                && prior
                    .intended
                    .attachment
                    .as_ref()
                    .zip(intended.attachment.as_ref())
                    .is_some_and(|(prior, next)| {
                        prior.compute.node_id == next.compute.node_id
                            && prior.disk_uid == next.disk_uid
                            && prior.vm_uid == next.vm_uid
                            && prior.generation == next.generation
                            && prior.method == next.method
                    }))
        || intent.cmek != prior.cmek
        || intent.placement.layout != disk.layout
        || intent.placement.settings != disk.desired
        || !intent
            .placement
            .members
            .iter()
            .map(|member| &member.record)
            .eq(disk.membership.replicas.iter())
        || intent.placement.members.iter().any(|member| {
            member.boot.node_id != member.record.node_id || member.boot.boot_id.is_nil()
        })
    {
        return Err(precondition(
            "Disk identity differs from committed admission",
        ));
    }
    if let Some(attachment) = &disk.attachment {
        attachment.validate_for(disk)?;
    }
    if disk.attachment != before.attachment
        && disk.attachment != intended.attachment
        && !(rolling_back && disk.attachment.is_none())
    {
        return Err(precondition("Attachment is not the committed destination"));
    }
    if disk.primary != before.primary
        && disk.primary != intended.primary
        && !(rolling_back && disk.primary.is_none())
    {
        return Err(precondition("Primary is not the committed destination"));
    }
    if intended.primary_epoch < state.primary_epoch
        || intended.primary.as_ref().is_some_and(|primary| {
            primary.epoch == 0
                || primary.epoch != intended.primary_epoch
                || prior
                    .intended
                    .primary
                    .iter()
                    .chain(before.primary.iter())
                    .any(|previous| {
                        primary.epoch == previous.epoch && primary.node != previous.node
                    })
        })
    {
        return Err(precondition("Primary epoch is stale"));
    }
    Ok(())
}

fn validate_deltas(journal: &Journal, advance: &StepAdvance) -> Result<(), ApiError> {
    for (index, delta) in advance.reservations.iter().enumerate() {
        let expected = match delta {
            ReservationDelta::ReleaseDisk(uid) | ReservationDelta::SettleLimits(uid) => {
                journal.disks.values().any(|expected| expected == uid)
            }
            ReservationDelta::ReleaseSnapshot(uid) => journal
                .snapshot
                .as_ref()
                .is_some_and(|snapshot| snapshot.uid == *uid),
        };
        if !expected || advance.reservations[..index].contains(delta) {
            return Err(invalid("Unexpected reservation delta"));
        }
    }
    Ok(())
}

fn phase_receipts<'a>(
    previous: &'a CommittedStep,
    advance: &'a StepAdvance,
) -> impl Iterator<Item = &'a StepReceipt> + Clone {
    advance
        .receipts
        .iter()
        .chain(&previous.receipts)
        .filter(|receipt| receipt.outcome == ReceiptOutcome::Verified)
}

fn all_removed<'a>(
    receipts: impl Iterator<Item = &'a StepReceipt> + Clone,
    uid: Uuid,
    kind: EvidenceKind,
    mut nodes: impl Iterator<Item = &'a str>,
) -> bool {
    nodes.all(|node| {
        receipts.clone().any(|receipt| {
            matches!(&receipt.evidence.binding, EvidenceBinding::Disk(binding) if binding.uid == uid)
                && receipt.evidence.node.node_id == node
                && receipt.evidence.kind == kind
        })
    })
}

fn public_failure(error: ApiError) -> ApiError {
    let message = String::from("Storage operation failed");
    match error {
        ApiError::FailedPrecondition(_) => ApiError::FailedPrecondition(message),
        ApiError::InsufficientCapacity(_) => ApiError::InsufficientCapacity(message),
        ApiError::PermissionDenied(_) => ApiError::PermissionDenied(message),
        ApiError::Unavailable(_) => ApiError::Unavailable(message),
        _ => ApiError::Internal(message),
    }
}

pub(crate) fn stage_admission(
    draft: &mut Draft<'_>,
    step: &CommittedStep,
    journal: &Journal,
) -> Result<(), ApiError> {
    draft.compares.extend([
        Compare::Missing(journal_key(&step.operation_id).into_bytes()),
        Compare::Missing(step_key(&step.operation_id, &step.step_id).into_bytes()),
        Compare::Missing(pending_key(&step.operation_id).into_bytes()),
    ]);
    draft.put(&journal_key(&step.operation_id), journal)?;
    draft.put(&step_key(&step.operation_id, &step.step_id), step)?;
    audit_step(draft, journal, step, "admitted")?;
    draft.put(&pending_key(&step.operation_id), &step.operation_id)
}

fn audit_step(
    draft: &mut Draft<'_>,
    journal: &Journal,
    step: &CommittedStep,
    outcome: &str,
) -> Result<(), ApiError> {
    for disk in &step.transition.disks {
        let target = journal
            .snapshot
            .as_ref()
            .filter(|snapshot| snapshot.name == journal.target)
            .map_or(disk.intended.uid, |snapshot| snapshot.uid);
        stage_audit(
            draft,
            journal.submitter.clone(),
            target,
            &step.operation_id,
            outcome,
            disk.intended.attachment_generation,
        )?;
    }
    Ok(())
}

pub(crate) fn stage_audit(
    draft: &mut Draft<'_>,
    principal: String,
    target_uid: Uuid,
    operation: &str,
    outcome: &str,
    generation: u64,
) -> Result<(), ApiError> {
    let event = serde_json::json!({
        "principal": principal,
        "target_uid": target_uid,
        "operation": operation,
        "outcome": outcome,
        "generation": generation,
    });
    draft.put(&format!("/storage/audit/{}", Uuid::new_v4()), &event)
}

pub(crate) fn validate_step_id(step: &str) -> Result<(), ApiError> {
    if step.is_empty()
        || step.len() > 128
        || !step
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
    {
        return Err(invalid("Invalid storage step ID"));
    }
    Ok(())
}

pub(crate) fn journal_key(op: &str) -> String {
    format!("/storage/journals/{op}")
}

pub(crate) fn step_key(op: &str, step: &str) -> String {
    format!("/storage/steps/{op}/{step}")
}

pub(crate) fn lock_key(op: &str) -> Vec<u8> {
    format!("/storage/workers/{op}").into_bytes()
}

fn pending_key(op: &str) -> String {
    format!("{PENDING}{op}")
}
