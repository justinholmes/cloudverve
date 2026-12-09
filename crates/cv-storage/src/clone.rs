//! Independent encrypted clones with lease-fenced, verified copy progress.

use std::{collections::BTreeSet, fmt};

use cv_api::{ApiError, MutationPlan, OperationUpdate};
use cv_iam::ResourceKind;
use cv_registry::RegistryRepo;
use cv_storage_model::DrbdResource;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::{
    fabric::{CryptVolume, StorageAction, StorageObservation},
    lifecycle::{binding, receipt, LifecycleWorker},
    model::{DiskRecord, IoLimits, NodeBoot, SnapshotCopy, SnapshotLifecycle, SnapshotRecord},
    operation::{
        CommittedStep, DiskIdentity, DiskIntent, MutationKind, ReceiptOutcome, StepAdvance,
        StepPhase, StepReissue, StepTransition, WorkerClaim,
    },
    repo::{
        conflict, denied, disk_key, disk_state_key, internal, parse, precondition, snapshot_key,
        snapshot_parent, snapshot_state_key, DiskState, Draft, SnapshotState,
    },
    snapshot::SnapshotVolume,
};

pub const COPY_CHUNK_BYTES: u64 = 512 * 1024;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CopyRead {
    pub volume: SnapshotVolume,
    pub copy: SnapshotCopy,
    pub luks_uuid: Option<Uuid>,
    pub extent_bytes: u64,
    pub limits: IoLimits,
    pub offset: u64,
    /// Zero queries geometry without reading a payload.
    pub bytes: u64,
}

impl CopyRead {
    pub fn matches(&self, chunk: &CopyChunk) -> bool {
        chunk.proof.snapshot_uid == self.volume.snapshot_uid
            && chunk.proof.offset == self.offset
            && chunk.proof.bytes == self.bytes
            && chunk.valid()
            && chunk.proof.extent_bytes == self.extent_bytes
            && self.extent_bytes <= self.copy.length_bytes
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum CopyDestination {
    Clone {
        volume: CryptVolume,
        drbd: Option<DrbdResource>,
        local_pool: Option<(String, crate::fabric::BackingVolume)>,
    },
    Repair(SnapshotVolume),
}

impl CopyDestination {
    pub fn is_clone(&self) -> bool {
        matches!(self, Self::Clone { .. })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CopyWrite {
    pub destination: CopyDestination,
    pub limits: IoLimits,
    pub chunk: CopyChunk,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ChunkProof {
    pub snapshot_uid: Uuid,
    pub offset: u64,
    pub bytes: u64,
    pub extent_bytes: u64,
    pub digest: [u8; 32],
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct CopyChunk {
    pub proof: ChunkProof,
    pub data: Vec<u8>,
}

impl fmt::Debug for CopyChunk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.proof.fmt(f)
    }
}

impl Drop for CopyChunk {
    fn drop(&mut self) {
        self.data.zeroize();
    }
}

impl CopyChunk {
    pub fn new(snapshot_uid: Uuid, offset: u64, extent_bytes: u64, data: Vec<u8>) -> Self {
        let digest = Sha256::digest(&data).into();
        Self {
            proof: ChunkProof {
                snapshot_uid,
                offset,
                bytes: data.len() as u64,
                extent_bytes,
                digest,
            },
            data,
        }
    }

    pub fn valid(&self) -> bool {
        let p = &self.proof;
        !p.snapshot_uid.is_nil()
            && p.extent_bytes != 0
            && [p.extent_bytes, p.offset, p.bytes]
                .into_iter()
                .all(|value| value.is_multiple_of(512))
            && p.bytes <= COPY_CHUNK_BYTES
            && p.bytes == self.data.len() as u64
            && p.offset
                .checked_add(p.bytes)
                .is_some_and(|end| end <= p.extent_bytes)
            && p.digest == <[u8; 32]>::from(Sha256::digest(&self.data))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct CopyProgress {
    pub source: SnapshotCopy,
    pub recipient: NodeBoot,
    pub extent_bytes: u64,
    pub verified_bytes: u64,
}

pub(crate) enum TransferError {
    Source(ApiError),
    Other(ApiError),
}

impl From<ApiError> for TransferError {
    fn from(error: ApiError) -> Self {
        Self::Other(error)
    }
}

impl From<TransferError> for ApiError {
    fn from(error: TransferError) -> Self {
        match error {
            TransferError::Source(error) | TransferError::Other(error) => error,
        }
    }
}

pub(crate) fn source_key(operation: &str) -> String {
    format!("/storage/clone-source/{operation}")
}

#[derive(Serialize, Deserialize)]
struct CloneSource {
    #[serde(flatten)]
    read: CopyRead,
    #[serde(default)]
    boot: Option<NodeBoot>,
    #[serde(default)]
    superseded: BTreeSet<String>,
}

pub(crate) async fn record_source(
    draft: &mut Draft<'_>,
    step: &CommittedStep,
    node: &NodeBoot,
    read: &CopyRead,
) -> Result<(), ApiError> {
    let key = source_key(&step.operation_id);
    let mut saved = draft.read::<CloneSource>(&key).await?.unwrap_or_else(|| {
        let mut read = read.clone();
        read.offset = 0;
        read.bytes = 0;
        CloneSource {
            read,
            boot: None,
            superseded: BTreeSet::new(),
        }
    });
    if saved.read.copy != read.copy
        || saved.read.volume != read.volume
        || saved.read.luks_uuid != read.luks_uuid
        || saved.boot.as_ref().is_some_and(|boot| boot != node)
    {
        return Err(conflict());
    }
    if saved.boot.is_none() {
        saved.boot = Some(node.clone());
        draft.put(&key, &saved)?;
    }
    Ok(())
}

pub(crate) fn progress_key(operation: &str, snapshot: Uuid) -> String {
    format!("/storage/copy-progress/{operation}/{snapshot}")
}

pub(crate) async fn persist_progress(
    worker: &LifecycleWorker,
    claim: &WorkerClaim,
    step: &CommittedStep,
    snapshot: Uuid,
    progress: &CopyProgress,
) -> Result<(), ApiError> {
    let mut draft = Draft::new(&*worker.repo.store);
    let (_, current) = worker.repo.load_claimed_step(&mut draft, claim).await?;
    if current.step_id != step.step_id || step.transition.phase != StepPhase::Copy {
        return Err(conflict());
    }
    let key = progress_key(&step.operation_id, snapshot);
    let previous: Option<CopyProgress> = draft.read(&key).await?;
    if previous.is_some_and(|old| {
        old.source != progress.source
            || old.recipient.node_id != progress.recipient.node_id
            || old.extent_bytes != progress.extent_bytes
            || old.verified_bytes > progress.verified_bytes
            || progress.verified_bytes - old.verified_bytes > COPY_CHUNK_BYTES
    }) || progress.extent_bytes == 0
        || progress.verified_bytes > progress.extent_bytes
    {
        return Err(conflict());
    }
    draft.put(&key, progress)?;
    let plan = draft.finish(MutationPlan {
        compares: vec![],
        ops: vec![],
        result: (),
    });
    if !worker
        .repo
        .store
        .txn(plan.compares, plan.ops, vec![])
        .await?
        .succeeded
    {
        return Err(conflict());
    }
    Ok(())
}

pub struct CloneWorker {
    worker: LifecycleWorker,
}

impl CloneWorker {
    pub fn new(worker: LifecycleWorker) -> Self {
        Self { worker }
    }

    pub async fn reconcile(&self, claim: &WorkerClaim) -> Result<(), ApiError> {
        loop {
            let step = self.worker.repo.claimed_step(claim).await?;
            if step.kind != MutationKind::Clone {
                return Err(precondition("The operation does not create a clone"));
            }
            let next = if step.transition.phase == StepPhase::Copy {
                self.copy(claim, &step).await
            } else {
                if step.transition.phase == StepPhase::Cleanup {
                    if let Err(error) = self.close_source(claim, &step).await {
                        if !matches!(error, ApiError::Unavailable(_)) {
                            return Err(error);
                        }
                        // Cleanup revokes the read grant. The unreachable source
                        // has only read-only mappings, also closed on copy removal.
                    }
                }
                self.worker.advance(claim, &step).await
            };
            match next {
                Ok(StepPhase::Finalize) => return Ok(()),
                Ok(_) => {}
                Err(error) => {
                    let mut reissued = false;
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

    async fn copy(&self, claim: &WorkerClaim, step: &CommittedStep) -> Result<StepPhase, ApiError> {
        let result = self.copy_data(claim, step).await;
        let progress = match result {
            Ok(progress) => progress,
            Err(failure) => {
                let source_failed = matches!(failure, TransferError::Source(_));
                let error = ApiError::from(failure);
                if matches!(
                    error,
                    ApiError::Unavailable(_) | ApiError::FailedPrecondition(_)
                ) && self.recover_source(claim, step, source_failed).await?
                {
                    return Ok(StepPhase::Copy);
                }
                if matches!(
                    error,
                    ApiError::PermissionDenied(_)
                        | ApiError::FailedPrecondition(_)
                        | ApiError::NotFound(_)
                ) {
                    return self
                        .worker
                        .start_cleanup(
                            claim,
                            step,
                            step.transition
                                .required_evidence
                                .first()
                                .ok_or_else(internal)?
                                .clone(),
                        )
                        .await;
                }
                return Err(error);
            }
        };
        let receipts = step.transition.required_evidence.iter().map(|evidence| receipt(
            claim, step, evidence.clone(), ReceiptOutcome::Verified,
            json!({"verified": true, "bytes": progress.verified_bytes, "source": progress.source}),
        )).collect();
        self.worker
            .repo
            .commit_step(
                claim,
                StepAdvance {
                    step_id: format!("clone-verify-{}", Uuid::new_v4().simple()),
                    transition: StepTransition {
                        phase: StepPhase::Verify,
                        disks: step.transition.disks.clone(),
                        required_evidence: vec![],
                    },
                    receipts,
                    disks: vec![],
                    snapshot: None,
                    reservations: vec![],
                    operation: OperationUpdate::Running,
                },
            )
            .await?;
        Ok(StepPhase::Verify)
    }

    async fn copy_data(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
    ) -> Result<CopyProgress, TransferError> {
        let (snapshot, parent, state) = source_state(&self.worker, claim, step).await?;
        let dest = &step.transition.disks[0];
        let disk = &step.observed_disks[0];
        let bound_read = self.recorded_source(claim, step, false).await?;
        let (source_node, read, limits) = if let Some((source, read)) = bound_read {
            let limits = read.limits;
            (source, read, limits)
        } else {
            source_reader(
                &self.worker,
                &snapshot,
                &parent,
                &state,
                dest.placement.settings.limits,
                true,
                |_| false,
            )
            .await?
        };
        let (formatter, target) = self.worker.clone_destination(claim, step).await?;
        let formatter_member = dest
            .placement
            .members
            .iter()
            .find(|member| member.boot == formatter)
            .ok_or_else(internal)?;
        let registry = RegistryRepo::new(
            self.worker.repo.store.clone(),
            &formatter_member.record.region,
        )
        .map_err(|_| internal())?;
        let node = registry
            .registered_node(&formatter.node_id)
            .await
            .map_err(|_| conflict())?
            .ok_or_else(conflict)?;
        let pool = &formatter_member
            .record
            .backing
            .as_ref()
            .ok_or_else(internal)?
            .pool_id;
        let limits =
            crate::placement::copy_limits(&node, pool, dest.placement.layout, limits, false)?;
        let progress = transfer(
            &self.worker,
            claim,
            step,
            &dest.intended,
            &source_node,
            read,
            &formatter,
            target,
            limits,
        )
        .await?;
        self.worker
            .command(
                claim,
                step,
                binding(&dest.intended, &formatter),
                StorageAction::CloseClone {
                    luks_uuid: disk.luks_uuid,
                },
                "clone-close",
            )
            .await?;
        self.close_source(claim, step).await?;
        Ok(progress)
    }
    async fn close_source(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
    ) -> Result<(), ApiError> {
        if let Some((node, read)) = self.recorded_source(claim, step, true).await? {
            let identity = &step.transition.disks[0].intended;
            self.worker
                .command(
                    claim,
                    step,
                    binding(identity, &node),
                    StorageAction::CloseCopySource(read),
                    "close-copy-source",
                )
                .await?;
        }
        Ok(())
    }

    async fn recover_source(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
        source_failed: bool,
    ) -> Result<bool, ApiError> {
        let (snapshot, parent, state) = source_state(&self.worker, claim, step).await?;
        let repo = &self.worker.repo;
        let mut draft = Draft::new(&*repo.store);
        let (journal, current) = repo.load_claimed_step(&mut draft, claim).await?;
        if current.step_id != step.step_id {
            return Err(conflict());
        }
        let key = source_key(&step.operation_id);
        let mut saved: Option<CloneSource> = draft.read(&key).await?;
        let destination = &step.transition.disks[0];
        let mut superseded = BTreeSet::new();
        if let Some(prior) = &mut saved {
            // A geometry query cannot clear a failure reading payload bytes.
            if !source_failed {
                if let Some(boot) = self
                    .source_boot(&mut draft, step, &prior.read.copy.node_id)
                    .await?
                {
                    if prior.boot.as_ref().is_some_and(|old| old != &boot) {
                        // A fresh command will re-verify the same retained copy on
                        // the registered boot before copying any more data.
                        prior.boot = Some(boot);
                        draft.put(&key, prior)?;
                        self.rebind_source(draft, claim, journal, current).await?;
                        return Ok(true);
                    }
                    if self
                        .worker
                        .command(
                            claim,
                            step,
                            binding(&destination.intended, &boot),
                            StorageAction::ReadCopy(prior.read.clone()),
                            "read-0",
                        )
                        .await
                        .is_ok()
                    {
                        return Ok(false);
                    }
                }
            }
            superseded.clone_from(&prior.superseded);
            superseded.insert(prior.read.copy.node_id.clone());
        }
        let replacement = source_reader(
            &self.worker,
            &snapshot,
            &parent,
            &state,
            destination.placement.settings.limits,
            true,
            |node| superseded.contains(node),
        )
        .await;
        let (boot, read, _) = match replacement {
            Ok(replacement) => replacement,
            Err(ApiError::Unavailable(_)) => {
                self.worker
                    .start_cleanup(
                        claim,
                        step,
                        step.transition
                            .required_evidence
                            .first()
                            .ok_or_else(internal)?
                            .clone(),
                    )
                    .await?;
                return Ok(true);
            }
            Err(error) => return Err(error),
        };
        if saved.is_none() {
            return Ok(false);
        }
        if self.source_boot(&mut draft, step, &boot.node_id).await? != Some(boot.clone()) {
            return Err(conflict());
        }
        draft.put(
            &key,
            &CloneSource {
                read,
                boot: Some(boot),
                superseded,
            },
        )?;
        let progress = progress_key(&step.operation_id, snapshot.uid);
        draft.entry(&progress).await?;
        draft.delete(&progress);
        self.rebind_source(draft, claim, journal, current).await?;
        Ok(true)
    }

    async fn rebind_source(
        &self,
        mut draft: Draft<'_>,
        claim: &WorkerClaim,
        journal: crate::operation::Journal,
        mut current: CommittedStep,
    ) -> Result<(), ApiError> {
        current.reissue = Some(StepReissue {
            previous_step_id: current.step_id.clone(),
            effect_step_id: current.effect_step_id().into(),
        });
        current.step_id = format!("clone-source-{}", Uuid::new_v4().simple());
        for disk in &current.observed_disks {
            draft.put(&disk_key(parse(&disk.name, ResourceKind::Disk)?)?, disk)?;
        }
        self.worker
            .repo
            .persist_step(
                draft,
                claim,
                journal,
                current,
                false,
                OperationUpdate::Running,
            )
            .await?;
        Ok(())
    }

    async fn recorded_source(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
        closing: bool,
    ) -> Result<Option<(NodeBoot, CopyRead)>, ApiError> {
        let mut draft = Draft::new(&*self.worker.repo.store);
        let (_, current) = self
            .worker
            .repo
            .load_claimed_step(&mut draft, claim)
            .await?;
        let source: Option<CloneSource> = draft.read(&source_key(&step.operation_id)).await?;
        if current.step_id != step.step_id {
            return Err(conflict());
        }
        let Some(source) = source else {
            return Ok(None);
        };
        let boot = self
            .source_boot(&mut draft, step, &source.read.copy.node_id)
            .await?;
        if !draft.validate().await? {
            return Err(conflict());
        }
        if closing && matches!((&source.boot, &boot), (Some(old), Some(new)) if old != new) {
            // Read-only kernel mappings vanished with the original boot.
            return Ok(None);
        }
        let boot = boot
            .filter(|boot| source.boot.as_ref().is_none_or(|old| old == boot))
            .ok_or_else(|| {
                ApiError::Unavailable("Recorded snapshot source is unavailable".into())
            })?;
        Ok(Some((boot, source.read)))
    }

    async fn source_boot(
        &self,
        draft: &mut Draft<'_>,
        step: &CommittedStep,
        id: &str,
    ) -> Result<Option<NodeBoot>, ApiError> {
        let region = &step.transition.disks[0].placement.members[0].record.region;
        let registry =
            RegistryRepo::new(self.worker.repo.store.clone(), region).map_err(|_| internal())?;
        let Some(node) = registry.registered_node(id).await.map_err(|_| conflict())? else {
            return Ok(None);
        };
        draft.compares.extend(node.compares);
        Ok(node
            .status
            .inventory
            .and_then(|inventory| inventory.boot_id)
            .map(|boot_id| NodeBoot {
                node_id: id.into(),
                boot_id,
            }))
    }
}

async fn source_state(
    worker: &LifecycleWorker,
    claim: &WorkerClaim,
    step: &CommittedStep,
) -> Result<(SnapshotRecord, DiskRecord, DiskState), ApiError> {
    let mut draft = Draft::new(&*worker.repo.store);
    let (_, current) = worker.repo.load_claimed_step(&mut draft, claim).await?;
    let intent = current.snapshot.as_ref().ok_or_else(internal)?;
    let snapshot: SnapshotRecord = draft.require(&snapshot_key(&intent.name)).await?;
    let parent: DiskRecord = draft
        .require(&disk_key(snapshot_parent(parse(
            &intent.name,
            ResourceKind::DiskSnapshot,
        )?))?)
        .await?;
    let state: DiskState = draft.require(&disk_state_key(parent.uid)).await?;
    let pinned: SnapshotState = draft.require(&snapshot_state_key(snapshot.uid)).await?;
    if current.step_id != step.step_id
        || snapshot.uid != intent.uid
        || snapshot.disk_uid != parent.uid
        || snapshot.lifecycle != SnapshotLifecycle::Ready
        || !pinned.pins.contains(&step.operation_id)
        || state.repair_operation.is_some()
        || !draft.validate().await?
    {
        return Err(conflict());
    }
    Ok((snapshot, parent, state))
}

pub(crate) async fn source_reader(
    worker: &LifecycleWorker,
    snapshot: &SnapshotRecord,
    parent: &DiskRecord,
    state: &DiskState,
    ceiling: IoLimits,
    decrypt: bool,
    excluded: impl Fn(&str) -> bool,
) -> Result<(NodeBoot, CopyRead, IoLimits), ApiError> {
    let identity = DiskIdentity::current(parent, state.attachment_generation, state.primary_epoch);
    let intent = DiskIntent {
        name: parent.name.clone(),
        old: Some(identity.clone()),
        intended: identity,
        placement: state.placement.clone(),
        cmek: None,
    };
    for copy in &snapshot.copies {
        if excluded(&copy.node_id) {
            continue;
        }
        let Some(member) = intent
            .placement
            .members
            .iter()
            .find(|m| m.boot.node_id == copy.node_id)
        else {
            continue;
        };
        let registry = RegistryRepo::new(worker.repo.store.clone(), &member.record.region)
            .map_err(|_| internal())?;
        let Some(node) = registry
            .registered_node(&copy.node_id)
            .await
            .map_err(|_| conflict())?
        else {
            continue;
        };
        let Some(boot_id) = node.status.inventory.as_ref().and_then(|i| i.boot_id) else {
            continue;
        };
        let mut volume = worker.snapshot_volume(&intent, member, snapshot).await?;
        volume.volume.size_bytes = copy.length_bytes;
        if !volume.accepts(copy) {
            return Err(precondition("The snapshot extent is unverified"));
        }
        let limits = match crate::placement::copy_limits(
            &node,
            &volume.pool_id,
            intent.placement.layout,
            ceiling,
            !decrypt,
        ) {
            Ok(limits) => limits,
            Err(ApiError::InsufficientCapacity(_)) => continue,
            Err(error) => return Err(error),
        };
        return Ok((
            NodeBoot {
                node_id: copy.node_id.clone(),
                boot_id,
            },
            CopyRead {
                volume,
                copy: copy.clone(),
                luks_uuid: decrypt.then_some(snapshot.luks_uuid),
                extent_bytes: if decrypt {
                    snapshot
                        .size_gib
                        .checked_mul(1 << 30)
                        .ok_or_else(internal)?
                } else {
                    copy.length_bytes
                },
                limits,
                offset: 0,
                bytes: 0,
            },
            limits,
        ));
    }
    Err(ApiError::Unavailable(
        "No verified snapshot copy is currently available".into(),
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn transfer(
    worker: &LifecycleWorker,
    claim: &WorkerClaim,
    step: &CommittedStep,
    identity: &DiskIdentity,
    source: &NodeBoot,
    mut read: CopyRead,
    recipient: &NodeBoot,
    destination: CopyDestination,
    limits: IoLimits,
) -> Result<CopyProgress, TransferError> {
    let snapshot = read.volume.snapshot_uid;
    let key = progress_key(&step.operation_id, snapshot);
    let read_at = |request: CopyRead| async move {
        let effect = format!("read-{:x}", request.offset);
        match worker
            .command(
                claim,
                step,
                binding(identity, source),
                StorageAction::ReadCopy(request),
                &effect,
            )
            .await?
        {
            StorageObservation::CopyRead(chunk) => Ok(chunk),
            _ => Err(internal()),
        }
    };
    let extent_bytes = read_at(read.clone())
        .await
        .map_err(TransferError::Source)?
        .proof
        .extent_bytes;
    let mut draft = Draft::new(&*worker.repo.store);
    let (_, current) = worker.repo.load_claimed_step(&mut draft, claim).await?;
    if current.step_id != step.step_id {
        return Err(conflict().into());
    }
    let mut progress: CopyProgress = draft.read(&key).await?.unwrap_or(CopyProgress {
        source: read.copy.clone(),
        recipient: recipient.clone(),
        extent_bytes,
        verified_bytes: 0,
    });
    if progress.extent_bytes != extent_bytes
        || progress.recipient.node_id != recipient.node_id
        || progress.source != read.copy
    {
        return Err(conflict().into());
    }
    if progress.recipient != *recipient {
        progress.recipient = recipient.clone();
        persist_progress(worker, claim, step, snapshot, &progress).await?;
    }
    let chunk_bytes = chunk_budget(limits);
    while progress.verified_bytes < extent_bytes {
        read.offset = progress.verified_bytes;
        read.bytes = chunk_bytes.min(extent_bytes - read.offset);
        let chunk = read_at(read.clone()).await.map_err(TransferError::Source)?;
        if chunk.proof.extent_bytes != extent_bytes {
            return Err(TransferError::Source(precondition(
                "Copy source extent changed",
            )));
        }
        let effect = format!("write-{:x}", read.offset);
        worker
            .command(
                claim,
                step,
                binding(identity, recipient),
                StorageAction::WriteCopy(CopyWrite {
                    destination: destination.clone(),
                    limits,
                    chunk,
                }),
                &effect,
            )
            .await?;
        progress.verified_bytes += read.bytes;
        persist_progress(worker, claim, step, snapshot, &progress).await?;
    }
    Ok(progress)
}

pub(crate) async fn validate_source_dispatch(
    draft: &mut Draft<'_>,
    step: &CommittedStep,
    read: &CopyRead,
) -> Result<SnapshotRecord, ApiError> {
    let capture = step.snapshot.as_ref().ok_or_else(denied)?;
    let snapshot: SnapshotRecord = draft.require(&snapshot_key(&capture.name)).await?;
    let state: SnapshotState = draft.require(&snapshot_state_key(snapshot.uid)).await?;
    if step.kind != MutationKind::Clone
        || !matches!(step.transition.phase, StepPhase::Copy | StepPhase::Cleanup)
        || snapshot.uid != capture.uid
        || snapshot.disk_uid != capture.disk_uid
        || snapshot.lifecycle != SnapshotLifecycle::Ready
        || !state.pins.contains(&step.operation_id)
        || read.volume.snapshot_uid != snapshot.uid
        || read.volume.barrier_id != snapshot.barrier_id
        || read.volume.disk_uid != snapshot.disk_uid
        || read.luks_uuid != Some(snapshot.luks_uuid)
        || !snapshot.copies.contains(&read.copy)
    {
        return Err(denied());
    }
    Ok(snapshot)
}

pub(crate) fn chunk_budget(limits: IoLimits) -> u64 {
    COPY_CHUNK_BYTES
        .min(limits.iops.saturating_mul(4096))
        .min(limits.mbps.saturating_mul(1_000_000) / 4096 * 4096)
}
