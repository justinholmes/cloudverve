//! Snapshot capture and removal through a durable, node-local I/O barrier.

use cv_api::{ApiError, OperationUpdate};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::{
    fabric::{BackingVolume, CommandBinding, StorageAction, StorageObservation},
    lifecycle::{binding, receipt, LifecycleWorker},
    model::{DiskUid, NodeBoot, Redundancy, ReplicaRole, SnapshotCopy, SnapshotLifecycle},
    operation::{
        CommittedStep, EvidenceKind, MutationKind, ReceiptOutcome, ReservationDelta, StepAdvance,
        StepPhase, StepTransition, WorkerClaim, ADMITTED_STEP,
    },
    repo::{conflict, internal, precondition, unix_ms, Draft},
};

pub const BARRIER_MS: u64 = 45_000;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureBarrier {
    pub id: Uuid,
    pub disk_uid: DiskUid,
    pub membership_revision: u64,
    pub attachment_generation: u64,
    pub primary_epoch: u64,
    pub deadline_unix_ms: u64,
}

impl CaptureBarrier {
    pub fn matches(&self, binding: &CommandBinding) -> bool {
        !self.id.is_nil()
            && self.disk_uid == binding.disk_uid
            && self.membership_revision == binding.membership_revision
            && self.attachment_generation == binding.attachment_generation
            && self.primary_epoch == binding.primary_epoch
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureReceipt {
    pub barrier: CaptureBarrier,
    pub snapshot_uid: Uuid,
    pub binding: CommandBinding,
    pub copy: SnapshotCopy,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SnapshotVolume {
    pub snapshot_uid: Uuid,
    pub disk_uid: DiskUid,
    pub barrier_id: Uuid,
    pub pool_id: String,
    pub volume: BackingVolume,
}

impl SnapshotVolume {
    pub fn accepts(&self, copy: &SnapshotCopy) -> bool {
        let name = format!("cv-{}@", self.snapshot_uid.simple());
        copy.backing.pool_id == self.pool_id
            && copy
                .backing
                .volume_id
                .strip_prefix(&name)
                .is_some_and(|id| {
                    id.len() == 38 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            && copy.offset_bytes == 0
            && copy.length_bytes != 0
            && copy.length_bytes.is_multiple_of(512)
            && copy.length_bytes <= self.volume.size_bytes
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum SubmissionGate {
    Detached,
    Nvme,
    Diskless { luks_uuid: Uuid },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BarrierRequest {
    pub barrier: CaptureBarrier,
    pub gate: SubmissionGate,
    pub visible_bytes: u64,
    pub luks_uuid: Uuid,
    pub snapshot_uid: Uuid,
    pub replicas: Vec<NodeBoot>,
    pub resource: Option<cv_storage_model::DrbdResource>,
    pub local: Option<SnapshotVolume>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum BarrierObservation {
    Held { length_bytes: u64 },
    Completed { captures: Vec<CaptureReceipt> },
    Aborted,
}

pub struct SnapshotWorker {
    worker: LifecycleWorker,
}

impl SnapshotWorker {
    pub fn new(worker: LifecycleWorker) -> Self {
        Self { worker }
    }

    pub async fn reconcile(&self, claim: &WorkerClaim) -> Result<(), ApiError> {
        loop {
            let step = self.worker.repo.claimed_step(claim).await?;
            match self.advance(claim, &step).await {
                Ok(StepPhase::Finalize) => return Ok(()),
                Ok(_) => {}
                Err(error) => {
                    let retryable_phase = matches!(
                        step.transition.phase,
                        StepPhase::Remove | StepPhase::Cleanup
                    );
                    let mut reissued = false;
                    if retryable_phase {
                        for endpoint in &step.transition.required_evidence {
                            if self
                                .worker
                                .repo
                                .reissue_step(claim, &step.step_id, &endpoint.node.node_id)
                                .await
                                .is_ok()
                            {
                                reissued = true;
                                break;
                            }
                        }
                    }
                    if !reissued {
                        self.worker
                            .config
                            .pending(claim.operation_id(), step.transition.phase);
                        return Err(error);
                    }
                }
            }
        }
    }

    async fn advance(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
    ) -> Result<StepPhase, ApiError> {
        let create = step.kind == MutationKind::CreateSnapshot;
        if !create && step.kind != MutationKind::DeleteSnapshot {
            return Err(precondition("The operation does not manage a snapshot"));
        }
        let admitted = self
            .worker
            .repo
            .read_intent(claim.operation_id(), ADMITTED_STEP)
            .await?;
        let mut next = step.following_phase(&admitted)?;
        let mut snapshot = step.observed_snapshot.clone().ok_or_else(internal)?;
        let intent = &step.transition.disks[0];
        let mut receipts = vec![];
        let mut release = vec![];
        let mut update = OperationUpdate::Running;
        match step.transition.phase {
            StepPhase::Capture => match self.capture(claim, step).await? {
                Some(captures) => {
                    for evidence in &step.transition.required_evidence {
                        let capture = captures
                            .iter()
                            .find(|r| r.binding.recipient == evidence.node)
                            .ok_or_else(internal)?;
                        receipts.push(receipt(
                            claim,
                            step,
                            evidence.clone(),
                            ReceiptOutcome::Verified,
                            json!({"verified": true, "capture": capture, "resumed": true}),
                        ));
                    }
                    snapshot.copies = captures.into_iter().map(|r| r.copy).collect();
                }
                None => {
                    next = StepPhase::Cleanup;
                    let required = step
                        .transition
                        .required_evidence
                        .first()
                        .ok_or_else(internal)?;
                    receipts.push(receipt(
                        claim,
                        step,
                        required.clone(),
                        ReceiptOutcome::Failed,
                        json!({"barrier_invalidated_and_resumed": true}),
                    ));
                }
            },
            StepPhase::Remove | StepPhase::Cleanup => {
                for evidence in &step.transition.required_evidence {
                    let member = intent
                        .placement
                        .members
                        .iter()
                        .find(|m| m.boot == evidence.node)
                        .ok_or_else(|| precondition("Snapshot copy endpoint is unavailable"))?;
                    let copy = snapshot
                        .copies
                        .iter()
                        .find(|copy| copy.node_id == evidence.node.node_id);
                    let volume = self
                        .worker
                        .snapshot_volume(intent, member, &snapshot)
                        .await?;
                    self.worker
                        .command(
                            claim,
                            step,
                            binding(&intent.intended, &evidence.node),
                            StorageAction::RemoveSnapshot {
                                volume,
                                copy: copy.cloned(),
                            },
                            "remove-snapshot",
                        )
                        .await?;
                    receipts.push(receipt(
                        claim,
                        step,
                        evidence.clone(),
                        ReceiptOutcome::Verified,
                        json!({"object_absent": true}),
                    ));
                }
            }
            _ => {}
        }
        let mut record = None;
        if next == StepPhase::Finalize {
            if step.transition.phase == StepPhase::Cleanup {
                release.push(ReservationDelta::ReleaseSnapshot(snapshot.uid));
                update = OperationUpdate::Failed(precondition(
                    "Snapshot capture timed out or was aborted",
                ));
            } else {
                update = OperationUpdate::Succeeded(json!({}));
                if create {
                    snapshot.lifecycle = SnapshotLifecycle::Ready;
                    snapshot.redundancy = Redundancy::Full;
                    record = Some(snapshot);
                } else {
                    release.push(ReservationDelta::ReleaseSnapshot(snapshot.uid));
                }
            }
        } else if step.transition.phase == StepPhase::Capture && next == StepPhase::Verify {
            record = Some(snapshot);
        }
        self.worker
            .repo
            .commit_step(
                claim,
                StepAdvance {
                    step_id: format!("snapshot-{}", Uuid::new_v4().simple()),
                    transition: StepTransition {
                        phase: next,
                        disks: step.transition.disks.clone(),
                        required_evidence: vec![],
                    },
                    receipts,
                    disks: vec![],
                    snapshot: record,
                    reservations: release,
                    operation: update,
                },
            )
            .await?;
        Ok(next)
    }

    async fn capture(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
    ) -> Result<Option<Vec<CaptureReceipt>>, ApiError> {
        let disk = &step.observed_disks[0];
        let intent = &step.transition.disks[0];
        let snapshot = step.observed_snapshot.as_ref().ok_or_else(internal)?;
        let member = intent
            .placement
            .members
            .iter()
            .find(|m| m.record.role == ReplicaRole::Diskful)
            .ok_or_else(internal)?;
        let consumer = disk
            .attachment
            .as_ref()
            .filter(|attach| attach.is_diskless());
        let coordinator = disk
            .primary
            .as_ref()
            .map_or(&member.boot, |primary| &primary.node);
        let bound = binding(&intent.intended, coordinator);
        let replication = if disk.disk_type == cv_api::values::DiskType::Zonal {
            let result = self
                .worker
                .replication(claim, step, intent, consumer)
                .await?;
            Some(result)
        } else {
            None
        };
        let local_member = intent
            .placement
            .members
            .iter()
            .find(|m| m.boot == *coordinator);
        let local = if let Some(local_member) =
            local_member.filter(|member| member.record.backing.is_some())
        {
            Some(
                self.worker
                    .snapshot_volume(intent, local_member, snapshot)
                    .await?,
            )
        } else {
            None
        };
        let gate = match disk.attachment.as_ref() {
            Some(attachment) if attachment.is_diskless() => SubmissionGate::Diskless {
                luks_uuid: disk.luks_uuid,
            },
            Some(_) => SubmissionGate::Nvme,
            None => SubmissionGate::Detached,
        };
        let barrier_key = barrier_key(snapshot.uid);
        let mut draft = Draft::new(&*self.worker.repo.store);
        let (_, current) = self
            .worker
            .repo
            .load_claimed_step(&mut draft, claim)
            .await?;
        if current.step_id != step.step_id {
            return Err(conflict());
        }
        let barrier: CaptureBarrier = match draft.read(&barrier_key).await? {
            Some(barrier) => barrier,
            None => {
                let barrier = CaptureBarrier {
                    id: snapshot.barrier_id,
                    disk_uid: bound.disk_uid,
                    membership_revision: bound.membership_revision,
                    attachment_generation: bound.attachment_generation,
                    primary_epoch: bound.primary_epoch,
                    deadline_unix_ms: unix_ms()?.checked_add(BARRIER_MS).ok_or_else(internal)?,
                };
                draft.put(&barrier_key, &barrier)?;
                let plan = draft.finish(cv_api::MutationPlan {
                    compares: vec![],
                    ops: vec![],
                    result: (),
                });
                if !self
                    .worker
                    .repo
                    .store
                    .txn(plan.compares, plan.ops, vec![])
                    .await?
                    .succeeded
                {
                    return Err(conflict());
                }
                barrier
            }
        };
        let request = BarrierRequest {
            barrier,
            gate,
            visible_bytes: snapshot
                .size_gib
                .checked_mul(1 << 30)
                .ok_or_else(internal)?,
            luks_uuid: snapshot.luks_uuid,
            snapshot_uid: snapshot.uid,
            replicas: intent
                .placement
                .members
                .iter()
                .filter(|member| member.record.backing.is_some())
                .map(|member| member.boot.clone())
                .collect(),
            resource: replication.as_ref().map(|r| r.resource.clone()),
            local,
        };

        let region = &member.record.region;
        let registry = cv_registry::RegistryRepo::new(self.worker.repo.store.clone(), region)
            .map_err(|_| internal())?;
        let current_boot = |node: &NodeBoot| {
            let id = node.node_id.clone();
            let registry = &registry;
            async move {
                let current = registry
                    .registered_node(&id)
                    .await
                    .map_err(|_| conflict())?
                    .and_then(|node| node.status.inventory)
                    .and_then(|inventory| inventory.boot_id);
                Ok::<_, ApiError>(current)
            }
        };
        let actual = current_boot(coordinator).await?;
        let mut rebooted = actual.is_some_and(|boot| boot != coordinator.boot_id);
        for node in intent.placement.members.iter().map(|member| &member.boot) {
            rebooted |= current_boot(node)
                .await?
                .is_some_and(|boot| boot != node.boot_id);
        }
        if rebooted {
            let mut rebound = bound.clone();
            if let Some(boot_id) = actual {
                rebound.recipient.boot_id = boot_id;
            }
            let result = self
                .worker
                .command(
                    claim,
                    step,
                    rebound,
                    StorageAction::AbortBarrier(request.clone()),
                    "rebooted-barrier-abort",
                )
                .await?;
            if matches!(
                result,
                StorageObservation::Barrier(
                    BarrierObservation::Aborted | BarrierObservation::Completed { .. }
                )
            ) {
                return Ok(None);
            }
            return Err(precondition(
                "Capture watchdog has not confirmed resumption",
            ));
        }
        let observe = |action, effect| {
            self.worker
                .command(claim, step, bound.clone(), action, effect)
        };
        match observe(
            StorageAction::InspectBarrier(request.clone()),
            "barrier-status",
        )
        .await?
        {
            StorageObservation::Barrier(BarrierObservation::Completed { captures }) => {
                self.validate_captures(step, &request.barrier, &captures)?;
                return Ok(Some(captures));
            }
            StorageObservation::Barrier(BarrierObservation::Aborted) => return Ok(None),
            StorageObservation::Barrier(BarrierObservation::Held { .. })
            | StorageObservation::BarrierAbsent => {}
            _ => return Err(internal()),
        }
        let result = async {
            if unix_ms()? >= request.barrier.deadline_unix_ms {
                return Err(precondition("Capture barrier expired"));
            }
            if let Some(replication) = &replication {
                for node in intent.placement.members.iter().map(|m| &m.boot).chain(consumer.map(|a| &a.compute)) {
                    let observed = self.worker.command(claim, step, binding(&intent.intended, node),
                        StorageAction::InspectDrbd(replication.resource.clone()), "capture-check-replica").await?;
                    if !matches!(observed, StorageObservation::Drbd(ref state)
                        if replication.complete_member(node, state)
                            && state.primary == disk.primary.as_ref().is_some_and(|p| p.node == *node))
                    {
                        return Err(precondition("Capture requires current stable replicas"));
                    }
                }
            }
            let StorageObservation::Barrier(BarrierObservation::Held { length_bytes }) =
                observe(StorageAction::HoldBarrier(request.clone()), "hold-barrier").await?
            else { return Err(precondition("Capture barrier is no longer held")); };
            if length_bytes < snapshot.size_gib.checked_mul(1 << 30).ok_or_else(internal)? {
                return Err(precondition("Capture extent is smaller than the applied disk"));
            }
            let mut captures = Vec::new();
            for member in intent.placement.members.iter().filter(|m| m.record.backing.is_some()) {
                let volume = self.worker.snapshot_volume(intent, member, snapshot).await?;
                let action = StorageAction::CaptureSnapshot { barrier: request.barrier.clone(), volume, length_bytes };
                let StorageObservation::SnapshotCaptured(capture) = self.worker.command(
                    claim, step, binding(&intent.intended, &member.boot), action, "capture-replica").await?
                else { return Err(internal()); };
                captures.push(capture);
            }
            if let Some(replication) = &replication {
                for node in intent.placement.members.iter().map(|m| &m.boot).chain(consumer.map(|a| &a.compute)) {
                    let observed = self.worker.command(claim, step, binding(&intent.intended, node),
                        StorageAction::InspectDrbd(replication.resource.clone()), "capture-final-replica").await?;
                    let StorageObservation::Drbd(mut state) = observed else { return Err(internal()); };
                    if node == coordinator && disk.primary.is_some() {
                        if !state.io_suspended { return Err(precondition("DRBD capture gate resumed early")); }
                        state.io_suspended = false;
                    }
                    if !replication.complete_member(node, &state) || state.primary != disk.primary.as_ref().is_some_and(|p| p.node == *node) {
                        return Err(precondition("Capture lost its current stable membership"));
                    }
                }
            }
            self.validate_captures(step, &request.barrier, &captures)?;
            match observe(StorageAction::FinishBarrier { request: request.clone(), captures }, "finish-barrier").await? {
                StorageObservation::Barrier(BarrierObservation::Completed { captures }) => Ok(Some(captures)),
                StorageObservation::Barrier(BarrierObservation::Aborted) => Ok(None),
                _ => Err(precondition("Capture barrier is still held")),
            }
        }.await;
        match result {
            Ok(captures) => Ok(captures),
            Err(_) => match observe(
                StorageAction::AbortBarrier(request.clone()),
                "abort-barrier",
            )
            .await?
            {
                StorageObservation::Barrier(BarrierObservation::Aborted) => Ok(None),
                StorageObservation::Barrier(BarrierObservation::Completed { captures }) => {
                    self.validate_captures(step, &request.barrier, &captures)?;
                    Ok(Some(captures))
                }
                _ => Err(precondition(
                    "Capture watchdog has not confirmed resumption",
                )),
            },
        }
    }

    fn validate_captures(
        &self,
        step: &CommittedStep,
        barrier: &CaptureBarrier,
        captures: &[CaptureReceipt],
    ) -> Result<(), ApiError> {
        let snapshot = step.observed_snapshot.as_ref().ok_or_else(internal)?;
        let members = &step.transition.disks[0].placement.members;
        let diskful = members.iter().filter(|m| m.record.backing.is_some());
        if captures.len() != diskful.clone().count()
            || !diskful.clone().zip(captures).all(|(member, capture)| {
                capture.barrier == *barrier
                    && capture.snapshot_uid == snapshot.uid
                    && capture.binding == binding(&step.transition.disks[0].intended, &member.boot)
                    && capture.copy.node_id == member.boot.node_id
                    && capture.copy.backing.pool_id
                        == member.record.backing.as_ref().expect("diskful").pool_id
                    && capture.copy.offset_bytes == 0
                    && capture.copy.length_bytes == captures[0].copy.length_bytes
                    && capture.copy.length_bytes >= snapshot.size_gib.saturating_mul(1 << 30)
            })
        {
            return Err(precondition(
                "Capture proofs disagree with the committed barrier",
            ));
        }
        Ok(())
    }
}

pub(crate) fn barrier_key(snapshot_uid: Uuid) -> String {
    format!("/storage/capture-barriers/{snapshot_uid}")
}

pub(crate) fn validate_snapshot_transition(
    previous: &CommittedStep,
    advance: &StepAdvance,
    before: &crate::model::SnapshotRecord,
    barrier: Option<&CaptureBarrier>,
) -> Result<(), ApiError> {
    if advance.transition.phase == StepPhase::Verify
        && previous.transition.phase == StepPhase::Capture
    {
        let record = advance
            .snapshot
            .as_ref()
            .ok_or_else(|| precondition("Missing captured extents"))?;
        let captures: Vec<CaptureReceipt> = advance
            .receipts
            .iter()
            .map(|receipt| {
                let capture: CaptureReceipt =
                    serde_json::from_value(receipt.proof["capture"].clone())
                        .map_err(|_| precondition("Missing capture proof"))?;
                let crate::operation::EvidenceBinding::Disk(disk) = &receipt.evidence.binding
                else {
                    return Err(internal());
                };
                if capture.binding != binding(disk, &receipt.evidence.node)
                    || !capture.barrier.matches(&capture.binding)
                    || capture.barrier.id != before.barrier_id
                    || capture.snapshot_uid != before.uid
                    || receipt.proof["resumed"] != true
                {
                    return Err(precondition(
                        "Capture proof does not match the resumed barrier",
                    ));
                }
                Ok(capture)
            })
            .collect::<Result<_, _>>()?;
        let first = captures.first().ok_or_else(internal)?;
        if barrier != Some(&first.barrier)
            || !captures.iter().all(|r| {
                r.barrier == first.barrier
                    && r.copy.length_bytes == first.copy.length_bytes
                    && r.copy.offset_bytes == 0
                    && r.copy.node_id == r.binding.recipient.node_id
            })
            || !captures.iter().map(|r| &r.copy).eq(&record.copies)
        {
            return Err(precondition(
                "Capture proofs do not cover the recorded copies",
            ));
        }
    }
    if let Some(record) = &advance.snapshot {
        if previous.transition.phase != StepPhase::Capture && record.copies != before.copies {
            return Err(precondition("Captured extents cannot be changed"));
        }
    }
    if advance.transition.phase == StepPhase::Cleanup
        && previous.transition.phase == StepPhase::Capture
        && !advance
            .receipts
            .iter()
            .any(|r| r.proof["barrier_invalidated_and_resumed"] == true)
    {
        return Err(precondition(
            "Cleanup requires the invalidated and resumed barrier",
        ));
    }
    if previous.transition.phase == StepPhase::Capture
        && advance.receipts.iter().any(|r| {
            matches!(r.evidence.kind, EvidenceKind::Captured { uid, barrier }
            if uid != before.uid || barrier != before.barrier_id)
        })
    {
        return Err(precondition("Snapshot proof targets a different capture"));
    }
    Ok(())
}
