//! Reconcile the admitted disk lifecycle through the lease-fenced journal.

use std::{path::PathBuf, sync::Arc};

use async_trait::async_trait;
use cv_api::{values::AttachMethod, ApiError, OperationUpdate};
use cv_fabric::{CredentialKind, PeerIdentity};
use cv_iam::ResourceKind;
use cv_meta::{Compare, Revision};
use cv_registry::RegistryRepo;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tonic::{Code, Status};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    fabric::{
        wire::StorageFailureReason, AttachmentPath, BackingVolume, CommandBinding, CryptVolume,
        DrbdObservation, IntentAuthority, MapRequest, StorageAction, StorageCommand, StorageFabric,
        StorageFailure, StorageObservation, StorageReceipt, TargetChange,
    },
    fence::{self, IsolatedWriter, Replication, WriterFenceEvidence, WriterFenceScope},
    keys::{DiskKeyBinding, KeyAuthority, KeyGrant, KeyPurpose, KeyRequest},
    model::{
        Attachment, DiskLifecycle, DiskRecord, NodeBoot, Redundancy, ReplicaObservation,
        ReplicaRole, ReplicaState, ServingPrimary,
    },
    operation::{
        journal_key, lock_key, step_key, CommittedStep, DiskIdentity, DiskIntent, EvidenceBinding,
        EvidenceKind, EvidenceRequirement, Journal, MutationKind, ReceiptOutcome, ReservationDelta,
        StepAdvance, StepPhase, StepReceipt, StepTransition, WorkerClaim, ADMITTED_STEP,
    },
    placement::PlacedReplica,
    repo::{
        conflict, denied, disk_key, disk_state_key, internal, parse, precondition, unix_ms,
        DiskState, Draft,
    },
    StorageRepo,
};

pub(crate) const COMMAND_MS: u64 = 12_000;

#[async_trait]
pub trait LifecycleTransport: Send + Sync {
    async fn check_nvme_takeover(&self, node: &NodeBoot) -> Result<(), Status>;

    async fn execute(&self, command: StorageCommand) -> Result<StorageReceipt, Status>;
}

#[async_trait]
impl LifecycleTransport for StorageFabric {
    async fn check_nvme_takeover(&self, node: &NodeBoot) -> Result<(), Status> {
        self.check_nvme_takeover(node).await
    }

    async fn execute(&self, command: StorageCommand) -> Result<StorageReceipt, Status> {
        let node = command.binding.recipient.clone();
        self.execute(&node, command).await
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum TargetMode {
    Fence,
    Remove,
    Passive,
    Serving,
}

/// Deployment inputs for the worker. Implementations resolve reserved objects
/// and stable secret references from the committed identity. They do not
/// perform host mutations. The transport sends those as journaled commands.
#[async_trait]
pub trait LifecycleConfig: Send + Sync {
    async fn backing(
        &self,
        disk: &DiskIntent,
        member: &PlacedReplica,
    ) -> Result<BackingVolume, ApiError>;

    async fn replication(
        &self,
        disk: &DiskIntent,
        consumer: Option<&Attachment>,
    ) -> Result<Replication, ApiError>;

    async fn target(
        &self,
        disk: &DiskIntent,
        binding: &CommandBinding,
        fence_generation: u64,
        attachment: Option<&Attachment>,
        mode: TargetMode,
    ) -> Result<TargetChange, ApiError>;

    async fn mapping(
        &self,
        disk: &DiskRecord,
        attachment: &Attachment,
        excluded: &[NodeBoot],
    ) -> Result<MapRequest, ApiError>;

    async fn wrap(&self, binding: &DiskKeyBinding) -> Result<cv_kms::WrappedDek, ApiError>;

    /// A positive result identifies the exercised topology and confirms that
    /// this deployment qualifies retiring its diskless consumer.
    fn diskless_fence_qualified(
        &self,
        _scope: &WriterFenceScope,
        _replication: &Replication,
    ) -> bool {
        false
    }

    /// Obtain an independent, durable host fence for the exact outgoing
    /// authority when its kernel cannot attest retirement. An observation of
    /// survivor state alone cannot establish isolation.
    async fn isolate_writer(
        &self,
        _scope: &WriterFenceScope,
    ) -> Result<Option<IsolatedWriter>, ApiError> {
        Ok(None)
    }

    fn pending(&self, operation: &str, phase: StepPhase);
}

#[derive(Clone)]
pub struct LifecycleWorker {
    pub(crate) repo: Arc<StorageRepo>,
    pub(crate) transport: Arc<dyn LifecycleTransport>,
    pub(crate) config: Arc<dyn LifecycleConfig>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Dispatch {
    claim: Uuid,
    step: String,
    digest: [u8; 32],
    disk: String,
    disk_revision: Revision,
    deadline: u64,
    #[serde(default)]
    online: bool,
    key: Option<DispatchKey>,
    #[serde(default)]
    snapshot: Option<(String, Revision)>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DispatchKey {
    request: KeyRequest,
    envelope: cv_kms::WrappedDek,
}

#[derive(Deserialize, Serialize)]
struct TargetIntent {
    operation: String,
    effect_step: String,
    mode: TargetMode,
    attachment_generation: u64,
    primary_epoch: u64,
    generation: u64,
}

pub(crate) fn dispatch_key(operation: &str) -> String {
    format!("/storage/dispatch/{operation}")
}

pub(crate) fn command_digest(command: &StorageCommand) -> Result<[u8; 32], ApiError> {
    let encoded = Zeroizing::new(serde_json::to_vec(command).map_err(|_| internal())?);
    Ok(Sha256::digest(encoded.as_slice()).into())
}

#[async_trait]
impl IntentAuthority for StorageRepo {
    async fn validate(&self, command: &StorageCommand) -> Result<(), Status> {
        if command.worker_claim_id.is_some() {
            return self
                .authorize_online_effect(command)
                .await
                .map_err(crate::online::effects::to_status);
        }
        self.validate_dispatch(command)
            .await
            .map_err(|error| match error {
                ApiError::PermissionDenied(_) | ApiError::NotFound(_) | ApiError::Aborted(_) => {
                    Status::permission_denied("storage command is outside the current intent")
                }
                _ => Status::unavailable("committed storage authority is unavailable"),
            })
    }
}

impl StorageRepo {
    async fn validate_dispatch(&self, command: &StorageCommand) -> Result<(), ApiError> {
        let mut draft = Draft::new(&*self.store);
        if crate::repair::is_retirement_command(command) {
            return crate::repair::validate_retirement_dispatch(self, &mut draft, command).await;
        }
        let dispatch = load_dispatch(&mut draft, &command.operation, &command.step).await?;
        crate::replication::validate_command(&mut draft, command).await?;
        if dispatch.digest != command_digest(command)? || !draft.validate().await? {
            return Err(denied());
        }
        Ok(())
    }

    pub(crate) async fn claimed_step(
        &self,
        claim: &WorkerClaim,
    ) -> Result<CommittedStep, ApiError> {
        let mut draft = Draft::new(&*self.store);
        let (_, step) = self.load_claimed_step(&mut draft, claim).await?;
        if !draft.validate().await? {
            return Err(conflict());
        }
        Ok(step)
    }

    pub(crate) async fn authorize_dispatch(
        &self,
        claim: &WorkerClaim,
        command: &StorageCommand,
    ) -> Result<(), ApiError> {
        let mut draft = Draft::new(&*self.store);
        let (_, step) = self.load_claimed_step(&mut draft, claim).await?;
        if step.step_id != command.step
            || step.operation_id != command.operation
            || step.effect_step_id() != command.effect_step_id()
        {
            return Err(conflict());
        }
        let key = dispatch_key(&command.operation);
        draft.entry(&key).await?;
        let intent = step
            .transition
            .disks
            .iter()
            .find(|intent| intent.intended.uid == command.binding.disk_uid)
            .ok_or_else(denied)?;
        crate::replication::validate_command(&mut draft, command).await?;
        let disk_revision = claim
            .disk_revisions()
            .get(&intent.name)
            .copied()
            .ok_or_else(conflict)?;
        let mut source = None;
        let mut source_revision = None;
        if let StorageAction::ReadCopy(read) | StorageAction::CloseCopySource(read) =
            &command.action
        {
            let snapshot = if step.kind == MutationKind::Repair
                && matches!(command.action, StorageAction::ReadCopy(_))
            {
                crate::repair::validate_repair_read(&mut draft, &step, read).await?
            } else {
                crate::clone::validate_source_dispatch(&mut draft, &step, read).await?
            };
            if read.copy.node_id != command.binding.recipient.node_id {
                return Err(denied());
            }
            if step.kind == MutationKind::Clone {
                if matches!(command.action, StorageAction::ReadCopy(_))
                    && step.transition.phase != StepPhase::Copy
                {
                    return Err(denied());
                }
                crate::clone::record_source(&mut draft, &step, &command.binding.recipient, read)
                    .await?;
            }
            let region = &intent
                .placement
                .members
                .first()
                .ok_or_else(denied)?
                .record
                .region;
            let node = RegistryRepo::new(self.store.clone(), region)
                .map_err(|_| denied())?
                .registered_node(&read.copy.node_id)
                .await
                .map_err(|_| conflict())?
                .ok_or_else(denied)?;
            if node
                .status
                .inventory
                .and_then(|inventory| inventory.boot_id)
                != Some(command.binding.recipient.boot_id)
            {
                return Err(denied());
            }
            draft.compares.extend(node.compares);
            let key = crate::repo::snapshot_key(&snapshot.name);
            source_revision = Some((
                key.clone(),
                draft.entry(&key).await?.ok_or_else(denied)?.mod_revision,
            ));
            source = Some(snapshot);
        }
        let key_grant = match &command.action {
            StorageAction::Format { volume, .. } => Some((KeyPurpose::Format, &volume.envelope)),
            StorageAction::Map(mapping) => Some((KeyPurpose::Attach, &mapping.envelope)),
            StorageAction::WriteCopy(write) => match &write.destination {
                crate::clone::CopyDestination::Clone { volume, .. } => {
                    let disk = step
                        .observed_disks
                        .iter()
                        .find(|disk| disk.uid == command.binding.disk_uid)
                        .ok_or_else(denied)?;
                    if step.kind != MutationKind::Clone
                        || step.transition.phase != StepPhase::Copy
                        || disk.lifecycle != DiskLifecycle::Creating
                        || disk.luks_uuid != volume.luks_uuid
                        || disk.envelope.as_ref() != Some(&volume.envelope)
                        || disk_key_binding(intent, disk)?.formatter != command.binding.recipient
                    {
                        return Err(denied());
                    }
                    Some((KeyPurpose::CloneDestination, &volume.envelope))
                }
                _ => None,
            },
            StorageAction::ReadCopy(read) if read.luks_uuid.is_some() => Some((
                KeyPurpose::CloneSource,
                &source.as_ref().ok_or_else(denied)?.envelope,
            )),
            _ => None,
        };
        draft.put(
            &key,
            &Dispatch {
                claim: claim.id(),
                step: command.step.clone(),
                digest: command_digest(command)?,
                disk: intent.name.clone(),
                disk_revision,
                deadline: command.deadline_unix_ms,
                online: command.worker_claim_id.is_some(),
                snapshot: source_revision,
                key: key_grant.map(|(purpose, envelope)| DispatchKey {
                    request: KeyRequest {
                        operation: command.operation.clone(),
                        step: command.step.clone(),
                        binding: command.binding.clone(),
                        purpose,
                    },
                    envelope: envelope.clone(),
                }),
            },
        )?;
        let plan = draft.finish(cv_api::MutationPlan {
            compares: vec![],
            ops: vec![],
            result: (),
        });
        if !self
            .store
            .txn(plan.compares, plan.ops, vec![])
            .await?
            .succeeded
        {
            return Err(conflict());
        }
        Ok(())
    }

    async fn target_generation(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
        binding: &CommandBinding,
        mode: TargetMode,
    ) -> Result<u64, ApiError> {
        let mut draft = Draft::new(&*self.store);
        let (_, current) = self.load_claimed_step(&mut draft, claim).await?;
        if current.step_id != step.step_id {
            return Err(conflict());
        }
        let generation = reserve_target_generation(
            &mut draft,
            &step.operation_id,
            step.effect_step_id(),
            binding,
            mode,
        )
        .await?;
        let plan = draft.finish(cv_api::MutationPlan {
            compares: vec![],
            ops: vec![],
            result: (),
        });
        if !self
            .store
            .txn(plan.compares, plan.ops, vec![])
            .await?
            .succeeded
        {
            return Err(conflict());
        }
        Ok(generation)
    }

    pub(crate) async fn step_revision(&self, op: &str, step: &str) -> Result<Revision, ApiError> {
        self.store
            .get(step_key(op, step).as_bytes())
            .await?
            .map(|entry| entry.mod_revision)
            .ok_or_else(conflict)
    }
}

pub(crate) async fn reserve_target_generation(
    draft: &mut Draft<'_>,
    operation: &str,
    effect_step: &str,
    binding: &CommandBinding,
    mode: TargetMode,
) -> Result<u64, ApiError> {
    let key = format!(
        "/storage/target-generations/{}/{}",
        binding.disk_uid, binding.recipient.node_id
    );
    let prior: Option<TargetIntent> = draft.read(&key).await?;
    if let Some(prior) = &prior {
        if prior.operation == operation
            && prior.effect_step == effect_step
            && prior.mode == mode
            && prior.attachment_generation == binding.attachment_generation
            && prior.primary_epoch == binding.primary_epoch
        {
            return Ok(prior.generation);
        }
    }
    // Ordinal 3 is above every fence from the original worker. An existing
    // ledger advances independently of attachment generation and epoch.
    let floor = binding
        .attachment_generation
        .checked_add(binding.primary_epoch)
        .and_then(|sum| sum.checked_mul(4))
        .and_then(|base| base.checked_add(3))
        .ok_or_else(internal)?;
    let generation = prior
        .map_or(Some(floor), |prior| {
            prior.generation.checked_add(1).map(|next| next.max(floor))
        })
        .ok_or_else(internal)?;
    draft.put(
        &key,
        &TargetIntent {
            operation: operation.into(),
            effect_step: effect_step.into(),
            mode,
            attachment_generation: binding.attachment_generation,
            primary_epoch: binding.primary_epoch,
            generation,
        },
    )?;
    Ok(generation)
}

async fn load_dispatch(
    draft: &mut Draft<'_>,
    operation: &str,
    step: &str,
) -> Result<Dispatch, ApiError> {
    let journal: Journal = draft.require(&journal_key(operation)).await?;
    let dispatch: Dispatch = draft.require(&dispatch_key(operation)).await?;
    if journal.done
        || journal.step != step
        || dispatch.step != step
        || dispatch.deadline <= unix_ms()?
        || draft
            .entry(&disk_key(parse(&dispatch.disk, ResourceKind::Disk)?)?)
            .await?
            .is_none_or(|entry| entry.mod_revision != dispatch.disk_revision)
    {
        return Err(denied());
    }
    if let Some((key, revision)) = &dispatch.snapshot {
        if draft
            .entry(key)
            .await?
            .is_none_or(|entry| entry.mod_revision != *revision)
        {
            return Err(denied());
        }
    }
    draft.compares.push(Compare::Value(
        lock_key(operation),
        dispatch.claim.as_bytes().to_vec(),
    ));
    Ok(dispatch)
}

#[async_trait]
impl KeyAuthority for StorageRepo {
    async fn authorize_wrap(&self, binding: &DiskKeyBinding) -> Result<(), ApiError> {
        let mut draft = Draft::new(&*self.store);
        let disk: DiskRecord = draft
            .require(&disk_key(parse(&binding.disk_name, ResourceKind::Disk)?)?)
            .await?;
        let state: DiskState = draft.require(&disk_state_key(disk.uid)).await?;
        let op = state.active_operation.as_deref().ok_or_else(denied)?;
        let journal: Journal = draft.require(&journal_key(op)).await?;
        let step: CommittedStep = draft.require(&step_key(op, &journal.step)).await?;
        let intent = step
            .transition
            .disks
            .iter()
            .find(|intent| intent.intended.uid == disk.uid)
            .ok_or_else(denied)?;
        if journal.done
            || step.transition.phase != StepPhase::Prepare
            || intent.old.is_some()
            || disk.envelope.is_some()
            || disk.lifecycle != DiskLifecycle::Creating
            || disk_key_binding(intent, &disk)? != *binding
            || !draft.validate().await?
        {
            return Err(denied());
        }
        Ok(())
    }

    async fn release_grant(
        &self,
        peer: &PeerIdentity,
        request: &KeyRequest,
    ) -> Result<KeyGrant, ApiError> {
        if peer.kind() != CredentialKind::Node
            || peer.node_id() != request.binding.recipient.node_id
        {
            return Err(denied());
        }
        let mut draft = Draft::new(&*self.store);
        let dispatch = load_dispatch(&mut draft, &request.operation, &request.step).await?;
        let grant = dispatch
            .key
            .filter(|key| key.request == *request)
            .ok_or_else(denied)?;
        let step: CommittedStep = draft
            .require(&step_key(&request.operation, &request.step))
            .await?;
        let intent = step
            .transition
            .disks
            .iter()
            .find(|intent| {
                intent.name == dispatch.disk && intent.intended.uid == request.binding.disk_uid
            })
            .ok_or_else(denied)?;
        let disk: DiskRecord = draft
            .require(&disk_key(parse(&intent.name, ResourceKind::Disk)?)?)
            .await?;
        let (identity, envelope) = if request.purpose == KeyPurpose::CloneSource {
            let intent = step.snapshot.as_ref().ok_or_else(denied)?;
            let key = crate::repo::snapshot_key(&intent.name);
            let snapshot: crate::model::SnapshotRecord = draft.require(&key).await?;
            let state: crate::repo::SnapshotState = draft
                .require(&crate::repo::snapshot_state_key(snapshot.uid))
                .await?;
            let parent =
                crate::repo::snapshot_parent(parse(&snapshot.name, ResourceKind::DiskSnapshot)?);
            if dispatch
                .snapshot
                .as_ref()
                .is_none_or(|(record, _)| *record != key)
                || snapshot.uid != intent.uid
                || snapshot.disk_uid != intent.disk_uid
                || snapshot.lifecycle != crate::model::SnapshotLifecycle::Ready
                || !state.pins.contains(&step.operation_id)
                || !snapshot
                    .copies
                    .iter()
                    .any(|copy| copy.node_id == request.binding.recipient.node_id)
                || !step.observed_snapshot.as_ref().is_some_and(|captured| {
                    captured.uid == snapshot.uid
                        && captured.envelope == snapshot.envelope
                        && captured.luks_uuid == snapshot.luks_uuid
                })
            {
                return Err(denied());
            }
            let key = recorded_key(parent.as_str(), &snapshot.envelope)?;
            (
                DiskKeyBinding {
                    disk_name: parent.as_str().into(),
                    disk_uid: snapshot.disk_uid,
                    luks_uuid: snapshot.luks_uuid,
                    key,
                    formatter: request.binding.recipient.clone(),
                },
                snapshot.envelope,
            )
        } else {
            (
                disk_key_binding(intent, &disk)?,
                disk.envelope.clone().ok_or_else(denied)?,
            )
        };
        let region = &disk.membership.replicas.first().ok_or_else(denied)?.region;
        let endpoint = RegistryRepo::new(self.store.clone(), region)
            .map_err(|_| denied())?
            .registered_node(peer.node_id())
            .await
            .map_err(|_| {
                ApiError::Unavailable("Storage recipient registration unavailable".into())
            })?
            .ok_or_else(denied)?;
        let assignment = endpoint.status.record.assignment.assignment_id();
        if endpoint
            .status
            .inventory
            .and_then(|inventory| inventory.boot_id)
            != Some(request.binding.recipient.boot_id)
        {
            return Err(denied());
        }
        draft.compares.extend(endpoint.compares);
        let online_map = dispatch.online
            && matches!(
                step.transition.phase,
                StepPhase::Grow | StepPhase::ApplyLimits
            );
        if online_map {
            let journal = draft.require(&journal_key(&request.operation)).await?;
            self.fence_submitter(&mut draft, &journal).await?;
        }
        if request.purpose == KeyPurpose::Format && step.transition.phase != StepPhase::Initialize
            || request.purpose == KeyPurpose::Attach
                && step.transition.phase != StepPhase::Map
                && !online_map
            || matches!(
                request.purpose,
                KeyPurpose::CloneSource | KeyPurpose::CloneDestination
            ) && (step.kind != MutationKind::Clone || step.transition.phase != StepPhase::Copy)
            || disk.uid != request.binding.disk_uid
            || !draft.validate().await?
        {
            return Err(denied());
        }
        Ok(KeyGrant {
            request: grant.request,
            recipient_assignment: assignment,
            disk: identity.clone(),
            expected_disk: identity,
            envelope,
            expected_envelope: grant.envelope,
        })
    }
}

fn disk_key_binding(intent: &DiskIntent, disk: &DiskRecord) -> Result<DiskKeyBinding, ApiError> {
    let formatter = intent
        .placement
        .members
        .iter()
        .find(|member| member.record.role == ReplicaRole::Diskful)
        .ok_or_else(internal)?;
    let key = if intent.old.is_some() {
        recorded_key(&disk.name, disk.envelope.as_ref().ok_or_else(denied)?)?
    } else {
        intent.key_ref()?
    };
    Ok(DiskKeyBinding {
        disk_name: disk.name.clone(),
        disk_uid: disk.uid,
        luks_uuid: disk.luks_uuid,
        key,
        formatter: formatter.boot.clone(),
    })
}

fn recorded_key(name: &str, envelope: &cv_kms::WrappedDek) -> Result<cv_kms::KeyRef, ApiError> {
    let (key, _) = envelope
        .key_version
        .rsplit_once("/versions/")
        .ok_or_else(denied)?;
    let name = parse(name, ResourceKind::Disk)?;
    let project = crate::repo::project(name);
    Ok(
        if key
            == format!(
                "projects/{project}/regions/global/kms/key-rings/platform-managed/keys/envelope"
            )
        {
            cv_kms::KeyRef::PlatformManaged {
                project: project.into(),
            }
        } else {
            cv_kms::KeyRef::Cmek { key: key.into() }
        },
    )
}

impl LifecycleWorker {
    pub(crate) async fn replication(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
        disk: &DiskIntent,
        consumer: Option<&Attachment>,
    ) -> Result<Replication, ApiError> {
        if consumer.is_some() {
            self.repo
                .pin_replication(claim, step, disk, None, self.config.replication(disk, None))
                .await?;
        }
        self.repo
            .pin_replication(
                claim,
                step,
                disk,
                consumer,
                self.config.replication(disk, consumer),
            )
            .await
    }

    pub fn new(
        repo: Arc<StorageRepo>,
        transport: Arc<dyn LifecycleTransport>,
        config: Arc<dyn LifecycleConfig>,
    ) -> Self {
        Self {
            repo,
            transport,
            config,
        }
    }

    pub async fn reconcile(&self, claim: &WorkerClaim) -> Result<(), ApiError> {
        loop {
            let step = self.repo.claimed_step(claim).await?;
            match self.advance(claim, &step).await {
                Ok(StepPhase::Finalize) => return Ok(()),
                Ok(_) => {}
                Err(error) if error == StorageFailure::LegacyDrbdJournal.worker_error() => {
                    return Err(error)
                }
                Err(error) => {
                    if matches!(error, ApiError::VersionMismatch(_)) {
                        self.config
                            .pending(claim.operation_id(), step.transition.phase);
                        return Err(error);
                    }
                    if self.try_recovery_takeover(claim, &step).await? {
                        continue;
                    }
                    let mut candidates: Vec<_> = step
                        .transition
                        .required_evidence
                        .iter()
                        .map(|evidence| evidence.node.node_id.as_str())
                        .collect();
                    candidates.extend(step.transition.disks.iter().filter_map(|disk| {
                        disk.intended
                            .primary
                            .as_ref()
                            .map(|primary| primary.node.node_id.as_str())
                    }));
                    candidates.sort_unstable();
                    candidates.dedup();
                    let mut reissued = false;
                    for node in candidates {
                        if self
                            .repo
                            .reissue_step(claim, &step.step_id, node)
                            .await
                            .is_ok()
                        {
                            reissued = true;
                            break;
                        }
                    }
                    if reissued {
                        continue;
                    }
                    self.config
                        .pending(claim.operation_id(), step.transition.phase);
                    return Err(error);
                }
            }
        }
    }

    async fn try_recovery_takeover(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
    ) -> Result<bool, ApiError> {
        let Some((intent, primary)) = step.retained_nvme_primary() else {
            return Ok(false);
        };
        let Ok(replication) = self.teardown_replication(intent, None).await else {
            return Ok(false);
        };
        if !matches!(
            self.command(
                claim,
                step,
                binding(&intent.intended, primary),
                StorageAction::InspectDrbd(replication.resource),
                "inspect-retained-primary",
            )
            .await,
            Ok(StorageObservation::DrbdAbsent) | Err(ApiError::Unavailable(_))
        ) {
            return Ok(false);
        }
        self.repo
            .begin_recovery_takeover(claim, &step.step_id)
            .await?;
        Ok(true)
    }

    async fn teardown_replication(
        &self,
        intent: &DiskIntent,
        consumer: Option<&Attachment>,
    ) -> Result<Replication, ApiError> {
        let mut draft = Draft::new(&*self.repo.store);
        let topology = match crate::replication::load(&mut draft, intent, consumer).await? {
            Some(topology) => topology,
            None => self.config.replication(intent, consumer).await?,
        };
        topology.validate_layout(intent, consumer)?;
        Ok(topology)
    }

    pub(crate) async fn command(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
        binding: CommandBinding,
        action: StorageAction,
        effect: &str,
    ) -> Result<StorageObservation, ApiError> {
        self.repo.renew_claim(claim).await?;
        let command = StorageCommand {
            operation: step.operation_id.clone(),
            step: step.step_id.clone(),
            effect_step_id: step.reissue.as_ref().map(|_| step.effect_step_id().into()),
            node_effect_id: Some(effect.into()),
            binding,
            deadline_unix_ms: unix_ms()?.checked_add(COMMAND_MS).ok_or_else(internal)?,
            worker_claim_id: None,
            action: action.without_unused_drbd_credentials(),
        };
        self.repo.authorize_dispatch(claim, &command).await?;
        let receipt = match self.transport.execute(command.clone()).await {
            Ok(receipt) => receipt,
            Err(status)
                if matches!(command.action, StorageAction::InspectDrbd(_))
                    && StorageFailureReason::DrbdResourceAbsent.matches(&status) =>
            {
                self.repo.renew_claim(claim).await?;
                return Ok(StorageObservation::DrbdAbsent);
            }
            Err(status)
                if matches!(command.action, StorageAction::DisconnectNvme { .. })
                    && StorageFailureReason::NvmeSurvivorUnverified.matches(&status) =>
            {
                return Err(precondition(
                    "Live survivor NVMe path could not be verified",
                ));
            }
            Err(status) => return Err(storage_command_error(&status)),
        };
        if !receipt.matches(&command) {
            return Err(precondition(
                "Storage receipt differs from the committed command",
            ));
        }
        self.repo.renew_claim(claim).await?;
        Ok(receipt.observation)
    }

    pub(crate) async fn clone_destination(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
    ) -> Result<(NodeBoot, crate::clone::CopyDestination), ApiError> {
        let mut record = step.observed_disks.first().cloned().ok_or_else(internal)?;
        let intent = step.transition.disks.first().ok_or_else(internal)?;
        let effect = DiskWork {
            worker: self,
            claim,
            step,
            intent,
            record: &mut record,
        };
        let formatter = effect.formatter()?;
        let (volume, drbd) = effect.formatted_path().await?;
        let local_pool = if drbd.is_none() {
            Some((
                formatter
                    .record
                    .backing
                    .as_ref()
                    .ok_or_else(internal)?
                    .pool_id
                    .clone(),
                effect.backing(formatter).await?,
            ))
        } else {
            None
        };
        Ok((
            formatter.boot.clone(),
            crate::clone::CopyDestination::Clone {
                volume,
                drbd,
                local_pool,
            },
        ))
    }

    pub(crate) async fn snapshot_volume(
        &self,
        intent: &DiskIntent,
        member: &PlacedReplica,
        snapshot: &crate::model::SnapshotRecord,
    ) -> Result<crate::snapshot::SnapshotVolume, ApiError> {
        let reserved = member.record.backing.as_ref().ok_or_else(internal)?;
        Ok(crate::snapshot::SnapshotVolume {
            snapshot_uid: snapshot.uid,
            disk_uid: snapshot.disk_uid,
            barrier_id: snapshot.barrier_id,
            pool_id: reserved.pool_id.clone(),
            volume: self.config.backing(intent, member).await?,
        })
    }

    pub(crate) async fn advance(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
    ) -> Result<StepPhase, ApiError> {
        if !matches!(
            step.kind,
            MutationKind::Create
                | MutationKind::Clone
                | MutationKind::Attach
                | MutationKind::Detach
                | MutationKind::Transfer
                | MutationKind::Delete
                | MutationKind::Recover
                | MutationKind::PromoteStorage
                | MutationKind::StopAttachment
        ) {
            return Err(precondition(
                "The operation belongs to another storage worker",
            ));
        }
        let admitted = self
            .repo
            .read_intent(claim.operation_id(), ADMITTED_STEP)
            .await?;
        let phase = step.transition.phase;
        if phase == StepPhase::ApplyLimits && self.try_recovery_takeover(claim, step).await? {
            return Ok(StepPhase::TakeoverFence);
        }
        let next = if let Some(saved) = step
            .primary_recovery
            .as_ref()
            .filter(|_| phase != StepPhase::Fence)
            .and_then(|recovery| recovery.resume_steps.first())
        {
            self.repo
                .read_intent(claim.operation_id(), saved)
                .await?
                .transition
                .phase
        } else {
            step.following_phase(&admitted)?
        };
        let mut intents = step.transition.disks.clone();
        let mut records = step.observed_disks.clone();
        let mut evidence = Vec::new();
        let mut receipts = Vec::new();
        let mut reservations = Vec::new();
        let mut update = OperationUpdate::Running;

        for intent in &mut intents {
            let record = records
                .iter_mut()
                .find(|record| record.uid == intent.intended.uid)
                .ok_or_else(internal)?;
            let mut effect = DiskWork {
                worker: self,
                claim,
                step,
                intent,
                record,
            };
            if let Some(failure) = effect.run(&mut receipts).await? {
                if self.try_recovery_takeover(claim, step).await? {
                    return Ok(StepPhase::TakeoverFence);
                }
                return self.start_cleanup(claim, step, failure).await;
            }
            if next == StepPhase::Promote && step.primary_recovery.is_none() {
                for receipt in &receipts {
                    if matches!(&receipt.evidence.binding, EvidenceBinding::Disk(disk) if disk.uid == intent.intended.uid)
                    {
                        if let Some(candidate) = receipt
                            .proof
                            .get("takeover_primary")
                            .filter(|value| !value.is_null())
                        {
                            let candidate: ServingPrimary =
                                serde_json::from_value(candidate.clone())
                                    .map_err(|_| internal())?;
                            intent.intended.primary_epoch = candidate.epoch;
                            intent.intended.primary = Some(candidate);
                            break;
                        }
                    }
                }
                choose_primary(intent)?;
            }
            if next == StepPhase::Prepare && intent.old.is_none() {
                evidence.extend(
                    intent
                        .placement
                        .members
                        .iter()
                        .filter(|member| member.record.backing.is_some())
                        .map(|member| EvidenceRequirement {
                            binding: EvidenceBinding::Disk(intent.intended.clone()),
                            node: member.boot.clone(),
                            kind: EvidenceKind::HostObservation,
                        }),
                );
            }
            if next == StepPhase::Finalize {
                match step.kind {
                    MutationKind::Delete | MutationKind::Clone
                        if step.kind == MutationKind::Delete || phase == StepPhase::Cleanup =>
                    {
                        reservations.push(ReservationDelta::ReleaseDisk(record.uid))
                    }
                    _ => {
                        let cleanup = phase == StepPhase::Cleanup;
                        record.attachment = if cleanup {
                            None
                        } else {
                            intent.intended.attachment.clone()
                        };
                        if cleanup {
                            record.primary = None;
                        }
                        record.lifecycle = if record.attachment.is_some() {
                            DiskLifecycle::Attached
                        } else {
                            DiskLifecycle::Detached
                        };
                    }
                }
            }
        }
        if next == StepPhase::Finalize {
            update = if phase == StepPhase::Cleanup {
                OperationUpdate::Failed(precondition("Disk attachment could not be unlocked"))
            } else {
                OperationUpdate::Succeeded(json!({}))
            };
        }
        self.repo
            .commit_lifecycle_step(
                claim,
                StepAdvance {
                    step_id: format!("{}-{}", phase_label(next), Uuid::new_v4().simple()),
                    transition: StepTransition {
                        phase: next,
                        disks: intents,
                        required_evidence: evidence,
                    },
                    receipts,
                    disks: records,
                    snapshot: None,
                    reservations,
                    operation: update,
                },
            )
            .await?;
        Ok(next)
    }

    pub(crate) async fn start_cleanup(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
        failed: EvidenceRequirement,
    ) -> Result<StepPhase, ApiError> {
        self.repo
            .commit_lifecycle_step(
                claim,
                StepAdvance {
                    step_id: format!("cleanup-{}", Uuid::new_v4().simple()),
                    transition: StepTransition {
                        phase: StepPhase::Cleanup,
                        disks: step.transition.disks.clone(),
                        required_evidence: vec![],
                    },
                    receipts: vec![receipt(
                        claim,
                        step,
                        failed,
                        ReceiptOutcome::Failed,
                        json!({"unlock_failed": true}),
                    )],
                    disks: vec![],
                    snapshot: None,
                    reservations: vec![],
                    operation: OperationUpdate::Running,
                },
            )
            .await?;
        Ok(StepPhase::Cleanup)
    }
}

fn storage_command_error(status: &Status) -> ApiError {
    if let Some(failure) = StorageFailure::from_status(status) {
        return failure.worker_error();
    }
    if StorageFailureReason::NvmeTakeoverVersionMismatch.matches(status) {
        return ApiError::VersionMismatch(
            "Worker and compute node require matching NVMe takeover command versions".into(),
        );
    }
    match status.code() {
        Code::FailedPrecondition => precondition("Storage host postcondition is unverified"),
        Code::PermissionDenied | Code::Unauthenticated => {
            ApiError::PermissionDenied("Storage command authority was denied".into())
        }
        _ => ApiError::Unavailable("Storage host evidence is unavailable".into()),
    }
}

pub(crate) fn binding(identity: &DiskIdentity, recipient: &NodeBoot) -> CommandBinding {
    CommandBinding {
        disk_uid: identity.uid,
        membership_revision: identity.membership_revision,
        attachment_generation: identity.attachment_generation,
        primary_epoch: identity.primary_epoch,
        recipient: recipient.clone(),
    }
}

pub(crate) fn receipt(
    claim: &WorkerClaim,
    step: &CommittedStep,
    evidence: EvidenceRequirement,
    outcome: ReceiptOutcome,
    proof: Value,
) -> StepReceipt {
    StepReceipt {
        claim_id: claim.id(),
        operation_id: step.operation_id.clone(),
        step_id: step.step_id.clone(),
        evidence,
        outcome,
        proof,
    }
}

fn phase_label(phase: StepPhase) -> &'static str {
    match phase {
        StepPhase::Prepare => "prepare",
        StepPhase::Initialize => "initialize",
        StepPhase::Fence => "fence",
        StepPhase::TakeoverFence => "takeover-fence",
        StepPhase::Demote => "demote",
        StepPhase::Promote => "promote",
        StepPhase::Map => "map",
        StepPhase::ApplyLimits => "limits",
        StepPhase::Verify => "verify",
        StepPhase::Remove => "remove",
        StepPhase::Cleanup => "cleanup",
        StepPhase::Finalize => "finalize",
        _ => "storage",
    }
}

fn choose_primary(intent: &mut DiskIntent) -> Result<(), ApiError> {
    if intent.intended.primary != intent.old.as_ref().and_then(|old| old.primary.clone()) {
        // A storage-only change has already committed its candidate.
        if intent.intended.primary.is_some() {
            return Ok(());
        }
    }
    let attachment = intent.intended.attachment.as_ref().ok_or_else(internal)?;
    let node = if attachment.method == AttachMethod::DrbdDiskless {
        attachment.compute.clone()
    } else {
        let diskful =
            |node: &NodeBoot| {
                intent.placement.members.iter().any(|member| {
                    member.record.role == ReplicaRole::Diskful && member.boot == *node
                })
            };
        intent
            .intended
            .primary
            .as_ref()
            .filter(|primary| diskful(&primary.node))
            .map(|primary| primary.node.clone())
            .or_else(|| {
                intent
                    .placement
                    .members
                    .iter()
                    .find(|member| member.record.role == ReplicaRole::Diskful)
                    .map(|member| member.boot.clone())
            })
            .ok_or_else(internal)?
    };
    if intent
        .intended
        .primary
        .as_ref()
        .is_none_or(|primary| primary.node != node)
    {
        let epoch = intent
            .intended
            .primary_epoch
            .checked_add(1)
            .ok_or_else(internal)?;
        intent.intended.primary_epoch = epoch;
        intent.intended.primary = Some(ServingPrimary { node, epoch });
    }
    Ok(())
}

struct DiskWork<'a> {
    worker: &'a LifecycleWorker,
    claim: &'a WorkerClaim,
    step: &'a CommittedStep,
    intent: &'a DiskIntent,
    record: &'a mut DiskRecord,
}

impl DiskWork<'_> {
    async fn send(
        &self,
        identity: &DiskIdentity,
        node: &NodeBoot,
        action: StorageAction,
        effect: &str,
    ) -> Result<StorageObservation, ApiError> {
        self.worker
            .command(
                self.claim,
                self.step,
                binding(identity, node),
                action,
                effect,
            )
            .await
    }

    async fn run(
        &mut self,
        receipts: &mut Vec<StepReceipt>,
    ) -> Result<Option<EvidenceRequirement>, ApiError> {
        use StepPhase::*;
        let new = &self.intent.intended;
        let old = self.intent.old.as_ref().unwrap_or(new);
        match self.step.transition.phase {
            Admitted => {}
            Prepare if self.intent.old.is_none() => {
                self.prepare().await?;
                self.certify(
                    receipts,
                    EvidenceKind::HostObservation,
                    json!({"verified": true}),
                );
            }
            Prepare => {}
            Initialize => {
                self.initialize().await?;
                self.format_new().await?;
                self.certify(
                    receipts,
                    EvidenceKind::Initialized,
                    json!({"verified": true}),
                );
            }
            Fence => self.fence(receipts).await?,
            TakeoverFence => self.fence_retained_primary(receipts).await?,
            Demote => {
                self.exclude_consumer(old, new, receipts, EvidenceKind::DisklessPrimaryExcluded)
                    .await?;
                self.record.primary = None;
            }
            Promote => {
                let state = self.promote().await?;
                self.record.primary.clone_from(&new.primary);
                let mut proof = self.handoff_evidence();
                if proof
                    .get("kernel")
                    .and_then(|value| {
                        serde_json::from_value::<Vec<fence::EndpointExclusion>>(value.clone()).ok()
                    })
                    .is_some_and(|exclusions| {
                        exclusions
                            .iter()
                            .any(|item| item.writer.attachment.is_none())
                    })
                {
                    self.record.redundancy = Redundancy::Degraded;
                }
                proof["candidate"] = json!(state);
                self.certify(receipts, EvidenceKind::Promoted, proof);
            }
            Map => {
                let attachment = new.attachment.as_ref().ok_or_else(internal)?;
                let excluded: Vec<_> = self
                    .diskful()
                    .filter(|member| fence::is_excluded(self.step, &member.boot))
                    .map(|member| member.boot.clone())
                    .collect();
                let mut request = self
                    .worker
                    .config
                    .mapping(self.record, attachment, &excluded)
                    .await?;
                self.pin_mapping(&mut request, attachment).await?;
                self.verify_mapping(&request, attachment)?;
                let replace_paths = if excluded.is_empty() {
                    None
                } else {
                    let action = self.replace_nvme_paths(attachment, &request).await?;
                    let check = self
                        .worker
                        .transport
                        .check_nvme_takeover(&attachment.compute)
                        .await;
                    if let Err(status) = check {
                        let status = if status.code() == Code::Unimplemented {
                            crate::fabric::nvme_takeover_version_mismatch()
                        } else {
                            status
                        };
                        return Err(storage_command_error(&status));
                    }
                    Some(action)
                };
                self.open_targets(&request).await?;
                if let Some(action) = replace_paths {
                    self.send(
                        new,
                        &attachment.compute,
                        action,
                        "replace-excluded-nvme-paths",
                    )
                    .await?;
                }
                let action = StorageAction::Map(request);
                match self.send(new, &attachment.compute, action, "map").await {
                    Ok(_) => self.certify(receipts, EvidenceKind::Mapped, self.handoff_evidence()),
                    Err(ApiError::FailedPrecondition(_))
                        if excluded.is_empty()
                            && self.step.kind != MutationKind::PromoteStorage
                            && self
                                .intent
                                .old
                                .as_ref()
                                .and_then(|old| old.attachment.as_ref())
                                != Some(attachment) =>
                    {
                        return self
                            .step
                            .transition
                            .required_evidence
                            .iter()
                            .find(|evidence| {
                                evidence.kind == EvidenceKind::Mapped
                                    && evidence.binding == EvidenceBinding::Disk(new.clone())
                            })
                            .cloned()
                            .map(Some)
                            .ok_or_else(internal);
                    }
                    Err(error) => return Err(error),
                }
            }
            ApplyLimits => {
                let attachment = new.attachment.as_ref().ok_or_else(internal)?;
                self.send(
                    new,
                    &attachment.compute,
                    StorageAction::SetLimits(self.record.desired.limits),
                    "apply-limits",
                )
                .await?;
                self.certify(
                    receipts,
                    EvidenceKind::LimitsApplied(self.record.desired),
                    self.handoff_evidence(),
                );
            }
            Verify if self.intent.old.is_none() => self.verify_creation(receipts).await?,
            Verify if self.step.kind == MutationKind::StopAttachment => {
                self.close(new, new.attachment.as_ref().ok_or_else(internal)?)
                    .await?;
                self.certify(receipts, EvidenceKind::Unmapped, json!({"verified": true}));
            }
            Verify => {
                if let Some(attachment) = &new.attachment {
                    self.check_serving_primary("before-vm-device").await?;
                    self.send(
                        new,
                        &attachment.compute,
                        StorageAction::PresentVm {
                            vm_uid: attachment.vm_uid,
                            limits: self.record.desired.limits,
                        },
                        "present-vm",
                    )
                    .await?;
                    self.certify(
                        receipts,
                        EvidenceKind::VmDeviceReady(self.record.desired),
                        self.handoff_evidence(),
                    );
                }
            }
            Remove => self.remove(receipts).await?,
            Cleanup if self.step.kind == MutationKind::Clone => {
                let formatter = self.formatter()?;
                self.send(
                    new,
                    &formatter.boot,
                    StorageAction::CloseClone {
                        luks_uuid: self.record.luks_uuid,
                    },
                    "cleanup-clone-close",
                )
                .await?;
                if self.replicated() {
                    let replication = self.teardown_replication(None).await?;
                    self.send(
                        new,
                        &formatter.boot,
                        StorageAction::Demote(replication.resource),
                        "cleanup-clone-demote",
                    )
                    .await?;
                }
                self.remove(receipts).await?;
            }
            Cleanup => {
                self.fence_targets(new, None, TargetMode::Fence, None)
                    .await?;
                if let Some(attachment) = &new.attachment {
                    self.close(new, attachment).await?;
                }
                self.exclude_consumer(new, new, receipts, EvidenceKind::Fence)
                    .await?;
                if let Some(primary) = &new.primary {
                    if self.replicated() {
                        let consumer = new
                            .attachment
                            .as_ref()
                            .filter(|attachment| attachment.method == AttachMethod::DrbdDiskless);
                        let resource = self.teardown_replication(consumer).await?.resource;
                        self.send(
                            new,
                            &primary.node,
                            StorageAction::Demote(resource),
                            "cleanup-demote",
                        )
                        .await?;
                    }
                }
                // The outgoing path was proved fenced before promotion and
                // mapping. Retain that proof for the cleanup requirements.
                self.certify(
                    receipts,
                    EvidenceKind::Fence,
                    json!({
                        "durable": true, "access_closed": true,
                    }),
                );
            }
            _ => return Err(precondition("The phase belongs to another storage worker")),
        }
        Ok(None)
    }

    fn replicated(&self) -> bool {
        self.record.disk_type == cv_api::values::DiskType::Zonal
    }

    async fn replication(&self, consumer: Option<&Attachment>) -> Result<Replication, ApiError> {
        self.worker
            .replication(self.claim, self.step, self.intent, consumer)
            .await
    }

    async fn teardown_replication(
        &self,
        consumer: Option<&Attachment>,
    ) -> Result<Replication, ApiError> {
        self.worker
            .teardown_replication(self.intent, consumer)
            .await
    }

    async fn backing(&self, member: &PlacedReplica) -> Result<BackingVolume, ApiError> {
        let backing = self.worker.config.backing(self.intent, member).await?;
        let mut draft = Draft::new(&*self.worker.repo.store);
        let (_, current) = self
            .worker
            .repo
            .load_claimed_step(&mut draft, self.claim)
            .await?;
        let state: DiskState = draft.require(&disk_state_key(self.record.uid)).await?;
        let reserved = member.record.backing.as_ref().ok_or_else(internal)?;
        if current.step_id != self.step.step_id
            || reserved.volume_id != format!("cv-{}", self.record.uid.simple())
            || state.held.backing_bytes(member) != Some(backing.size_bytes)
            || !draft.validate().await?
        {
            return Err(precondition("Backing does not match the reserved disk"));
        }
        Ok(backing)
    }

    async fn backing_action(
        &self,
        member: &PlacedReplica,
        remove: bool,
    ) -> Result<StorageAction, ApiError> {
        let pool_id = member
            .record
            .backing
            .as_ref()
            .ok_or_else(internal)?
            .pool_id
            .clone();
        let volume = self.backing(member).await?;
        Ok(if remove {
            StorageAction::RemoveQualifiedBacking { pool_id, volume }
        } else {
            StorageAction::PrepareQualifiedBacking { pool_id, volume }
        })
    }

    fn members(&self) -> impl Iterator<Item = &PlacedReplica> {
        self.intent.placement.members.iter()
    }

    fn diskful(&self) -> impl Iterator<Item = &PlacedReplica> {
        self.members()
            .filter(|member| member.record.role == ReplicaRole::Diskful)
    }

    fn formatter(&self) -> Result<&PlacedReplica, ApiError> {
        self.diskful().next().ok_or_else(internal)
    }

    async fn prepare(&mut self) -> Result<(), ApiError> {
        let new = &self.intent.intended;
        for member in self.diskful() {
            self.send(
                new,
                &member.boot,
                self.backing_action(member, false).await?,
                "prepare-backing",
            )
            .await?;
        }
        if self.record.envelope.is_none() {
            let key = DiskKeyBinding {
                disk_name: self.record.name.clone(),
                disk_uid: self.record.uid,
                luks_uuid: self.record.luks_uuid,
                key: self.intent.key_ref()?,
                formatter: self.formatter()?.boot.clone(),
            };
            self.record.envelope = Some(self.worker.config.wrap(&key).await?);
        }
        Ok(())
    }

    async fn initialize(&self) -> Result<(), ApiError> {
        if !self.replicated() {
            return Ok(());
        }
        let new = &self.intent.intended;
        let replication = self.replication(None).await?;
        if self.intent.old.is_some()
            || self.record.attachment.is_some()
            || self.record.primary.is_some()
        {
            return Err(precondition(
                "Initial DRBD source requires a fresh disk without consumers",
            ));
        }
        for member in self.members() {
            self.send(
                new,
                &member.boot,
                StorageAction::InitializeDrbd(replication.resource.clone()),
                "initialize-metadata",
            )
            .await?;
        }
        self.send(
            new,
            &self.formatter()?.boot,
            StorageAction::SeedDrbd(replication.resource),
            "select-source",
        )
        .await?;
        Ok(())
    }

    async fn formatted_path(
        &self,
    ) -> Result<(CryptVolume, Option<cv_storage_model::DrbdResource>), ApiError> {
        let new = &self.intent.intended;
        let formatter = self.formatter()?;
        let (resource, device) = if self.replicated() {
            let replication = self.teardown_replication(None).await?;
            for member in self.members() {
                let state = self
                    .observe(new, &member.boot, &replication, "verify-replica")
                    .await?;
                if !replication.full_member(&member.boot, &state) {
                    return Err(precondition(
                        "New disk is waiting for every planned replica",
                    ));
                }
            }
            self.send(
                new,
                &formatter.boot,
                StorageAction::Promote(replication.resource.clone()),
                "format-promote",
            )
            .await?;
            let device = PathBuf::from(format!(
                "/dev/drbd{}",
                replication.resource.volumes[0].minor
            ));
            (Some(replication.resource), device)
        } else {
            let backing = self.backing(formatter).await?;
            let action = StorageAction::Inspect {
                volume_group: backing.volume_group.clone(),
            };
            if self
                .send(new, &formatter.boot, action, "verify-backing")
                .await?
                != StorageObservation::OwnedBacking(Some(backing.size_bytes))
            {
                return Err(precondition("Local backing is unverified"));
            }
            (
                None,
                PathBuf::from("/dev")
                    .join(backing.volume_group)
                    .join(format!("cv-{}", self.record.uid.simple())),
            )
        };
        let volume = CryptVolume {
            device,
            luks_uuid: self.record.luks_uuid,
            envelope: self.record.envelope.clone().ok_or_else(internal)?,
        };
        Ok((volume, resource))
    }

    async fn format_new(&self) -> Result<(), ApiError> {
        let (volume, drbd_resource) = self.formatted_path().await?;
        self.send(
            &self.intent.intended,
            &self.formatter()?.boot,
            StorageAction::Format {
                volume,
                drbd_resource,
            },
            "initialize-luks",
        )
        .await?;
        Ok(())
    }

    async fn verify_creation(&mut self, receipts: &mut Vec<StepReceipt>) -> Result<(), ApiError> {
        let new = &self.intent.intended;
        if self.replicated() {
            let replication = self.teardown_replication(None).await?;
            self.send(
                new,
                &self.formatter()?.boot,
                StorageAction::Demote(replication.resource.clone()),
                "format-demote",
            )
            .await?;
            let mut observed = Vec::new();
            for member in self.members() {
                let state = self
                    .observe(new, &member.boot, &replication, "verify-replica")
                    .await?;
                if state.primary || !replication.full_member(&member.boot, &state) {
                    return Err(precondition(
                        "New disk is waiting for every planned replica",
                    ));
                }
                let boot = &member.boot;
                observed.push((
                    boot.node_id.clone(),
                    ReplicaObservation {
                        boot_id: boot.boot_id,
                        membership_revision: new.membership_revision,
                        state: if state.local_disk_state == "Diskless" {
                            ReplicaState::Diskless
                        } else {
                            ReplicaState::Current
                        },
                        connected: true,
                        quorum: state.quorum,
                    },
                ));
            }
            self.record.observed_replicas.extend(observed);
        }
        self.record.redundancy = Redundancy::Full;
        self.record.applied = Some(self.record.desired);
        self.certify(
            receipts,
            EvidenceKind::HostObservation,
            json!({"verified": true}),
        );
        Ok(())
    }

    async fn observe(
        &self,
        identity: &DiskIdentity,
        node: &NodeBoot,
        replication: &Replication,
        effect: &str,
    ) -> Result<DrbdObservation, ApiError> {
        let action = StorageAction::InspectDrbd(replication.resource.clone());
        match self.send(identity, node, action, effect).await? {
            StorageObservation::Drbd(state) if replication.node_id(node) == state.local_node_id => {
                Ok(state)
            }
            _ => Err(precondition("DRBD observation is from a different replica")),
        }
    }

    async fn close(
        &self,
        identity: &DiskIdentity,
        attachment: &Attachment,
    ) -> Result<(), ApiError> {
        self.send(
            identity,
            &attachment.compute,
            StorageAction::WithdrawVm {
                vm_uid: attachment.vm_uid,
            },
            "withdraw-vm",
        )
        .await?;
        let mut mapping = self
            .worker
            .config
            .mapping(self.record, attachment, &[])
            .await?;
        if let crate::fabric::AttachmentPath::DrbdDiskless(resource) = &mut mapping.path {
            *resource = self.teardown_replication(Some(attachment)).await?.resource;
        }
        self.verify_mapping(&mapping, attachment)?;
        self.send(
            identity,
            &attachment.compute,
            StorageAction::Unmap(mapping),
            "unmap",
        )
        .await?;
        Ok(())
    }

    async fn pin_mapping(
        &self,
        mapping: &mut MapRequest,
        attachment: &Attachment,
    ) -> Result<(), ApiError> {
        if let crate::fabric::AttachmentPath::DrbdDiskless(resource) = &mut mapping.path {
            *resource = self.replication(Some(attachment)).await?.resource;
        }
        Ok(())
    }

    fn verify_mapping(
        &self,
        mapping: &MapRequest,
        attachment: &Attachment,
    ) -> Result<(), ApiError> {
        if Some(&mapping.envelope) != self.record.envelope.as_ref()
            || mapping.luks_uuid != self.record.luks_uuid
            || Some(mapping.visible_bytes) != self.record.desired.size_gib.checked_mul(1 << 30)
            || !matches!(
                (&mapping.path, attachment.method),
                (AttachmentPath::NvmeTcp(_), AttachMethod::NvmeTcp)
                    | (AttachmentPath::DrbdDiskless(_), AttachMethod::DrbdDiskless)
            )
        {
            return Err(precondition(
                "Compute mapping differs from committed disk identity",
            ));
        }
        Ok(())
    }

    async fn replace_nvme_paths(
        &self,
        attachment: &Attachment,
        mapping: &MapRequest,
    ) -> Result<StorageAction, ApiError> {
        let original = self
            .worker
            .config
            .mapping(self.record, attachment, &[])
            .await?;
        self.verify_mapping(&original, attachment)?;
        let (AttachmentPath::NvmeTcp(paths), AttachmentPath::NvmeTcp(remaining)) =
            (original.path, &mapping.path)
        else {
            return Err(precondition("Endpoint exclusion requires an NVMe mapping"));
        };
        let endpoints: Vec<_> = paths
            .targets
            .iter()
            .filter(|target| !remaining.targets.contains(target))
            .map(|target| target.endpoint)
            .collect();
        let mut retained = paths.clone();
        if endpoints.is_empty()
            || !remaining
                .targets
                .iter()
                .all(|target| paths.targets.contains(target))
        {
            return Err(precondition(
                "NVMe mapping does not reflect the excluded endpoints",
            ));
        }
        retained.targets.clone_from(&remaining.targets);
        if &retained != remaining {
            return Err(precondition("NVMe mapping changed its initiator identity"));
        }
        Ok(StorageAction::DisconnectNvme {
            paths,
            endpoints,
            luks_uuid: mapping.luks_uuid,
        })
    }

    async fn fence(&self, receipts: &mut Vec<StepReceipt>) -> Result<(), ApiError> {
        let new = &self.intent.intended;
        let old = self.intent.old.as_ref().unwrap_or(new);
        let delete = self.step.kind == MutationKind::Delete;
        let mut projected = self.intent.clone();
        if new.attachment.is_some() {
            choose_primary(&mut projected)?;
        }
        let mut fence_identity = new.clone();
        fence_identity.primary_epoch = projected.intended.primary_epoch;

        let reboot = self
            .step
            .primary_recovery
            .as_ref()
            .and_then(|recovery| recovery.outgoing.get(&new.uid));
        if let Some(outgoing) = reboot {
            let endpoint = &new.primary.as_ref().ok_or_else(internal)?.node;
            let mut proof = self.handoff_evidence();
            if new.diskless_primary().is_none() {
                self.target(endpoint, &fence_identity, None, TargetMode::Fence)
                    .await?;
            }
            if self.replicated() {
                let consumer = outgoing
                    .attachment
                    .as_ref()
                    .filter(|attachment| attachment.is_diskless());
                let replication = self.teardown_replication(consumer).await?;
                let scope = outgoing
                    .diskless_primary()
                    .map(|primary| fence::writer_scope(self.intent, outgoing, &primary.node));
                if scope.as_ref().is_some_and(|scope| {
                    !self
                        .worker
                        .config
                        .diskless_fence_qualified(scope, &replication)
                }) {
                    return Err(precondition(
                        "Diskless reboot fencing is unqualified for the original layout",
                    ));
                }
                self.send(
                    new,
                    endpoint,
                    StorageAction::Demote(replication.resource.clone()),
                    "reboot-demote",
                )
                .await?;
                if let Some(scope) = scope {
                    let retired = self
                        .send(
                            new,
                            endpoint,
                            StorageAction::RetireDrbdWriter {
                                resource: replication.resource,
                                writer: scope.writer,
                                luks_uuid: self.record.luks_uuid,
                            },
                            "reboot-retire-consumer",
                        )
                        .await?;
                    proof["retired_consumer"] = json!(retired);
                }
            }
            proof["access_closed"] = json!(true);
            proof["non_serving"] = json!(true);
            proof["durable"] = json!(true);
            proof["fenced_epoch"] = json!(outgoing.primary_epoch);
            self.certify(receipts, EvidenceKind::PrimaryBootFenced, proof);
            return Ok(());
        }

        if self.step.kind != MutationKind::Recover && self.step.kind != MutationKind::PromoteStorage
        {
            if let Some(attachment) = &old.attachment {
                self.close(&fence_identity, attachment).await?;
            }
        }
        let (mut kernel, mut witness) = self
            .exclude_consumer(old, &fence_identity, receipts, EvidenceKind::Fence)
            .await?;
        let mut takeover_primary = None;
        let planned = async {
            self.fence_targets(
                &fence_identity,
                None,
                if delete {
                    TargetMode::Remove
                } else {
                    TargetMode::Fence
                },
                None,
            )
            .await?;
            if let Some(primary) = old.primary.as_ref().filter(|_| {
                self.replicated()
                    && kernel.is_empty()
                    && (delete
                        || projected.intended.primary.as_ref().is_some_and(|next| {
                            old.primary
                                .as_ref()
                                .is_some_and(|old| next.node != old.node)
                        }))
            }) {
                let resource = self.teardown_replication(None).await?.resource;
                let observed = self
                    .send(
                        &fence_identity,
                        &primary.node,
                        StorageAction::Demote(resource),
                        "planned-demote",
                    )
                    .await?;
                if let StorageObservation::Drbd(state) = observed {
                    return Ok(Some(state));
                }
                return Err(internal());
            }
            Ok(None)
        }
        .await;
        let old_kernel = match planned {
            Ok(state) => state,
            Err(error) => {
                if !matches!(
                    self.step.kind,
                    MutationKind::PromoteStorage | MutationKind::Recover
                ) || !self.replicated()
                    || old.diskless_primary().is_some()
                    || !new
                        .attachment
                        .as_ref()
                        .is_some_and(|attachment| attachment.method == AttachMethod::NvmeTcp)
                {
                    return Err(error);
                }
                if self.step.kind == MutationKind::Recover {
                    self.choose_takeover_candidate(&mut projected)?;
                    takeover_primary.clone_from(&projected.intended.primary);
                }
                let (exclusions, fenced) = self.fence_takeover(&projected).await?;
                kernel = exclusions;
                let old_kernel = match &fenced {
                    WriterFenceEvidence::Kernel { state, .. } => Some(state.clone()),
                    WriterFenceEvidence::Isolated(_) => None,
                };
                witness = Some(fenced);
                old_kernel
            }
        };
        self.certify(
            receipts,
            EvidenceKind::Fence,
            json!({
                "durable": true, "access_closed": true, "kernel": kernel, "outgoing_kernel": old_kernel,
                "writer_fence": witness, "takeover_primary": takeover_primary,
            }),
        );
        Ok(())
    }

    async fn fence_retained_primary(
        &self,
        receipts: &mut Vec<StepReceipt>,
    ) -> Result<(), ApiError> {
        let mut projected = self.intent.clone();
        // Map may have reached the target already. Fence the authority from
        // the interrupted phase, including its attachment generation and epoch.
        projected.old = Some(self.intent.intended.clone());
        self.choose_takeover_candidate(&mut projected)?;
        let (kernel, witness) = self.fence_takeover(&projected).await?;
        self.certify(
            receipts,
            EvidenceKind::Fence,
            json!({
                "durable": true, "access_closed": true, "kernel": kernel,
                "writer_fence": witness, "takeover_primary": projected.intended.primary,
            }),
        );
        Ok(())
    }

    fn choose_takeover_candidate(&self, projected: &mut DiskIntent) -> Result<(), ApiError> {
        let old = projected.old.as_ref().ok_or_else(internal)?;
        let outgoing = old.primary.as_ref().ok_or_else(internal)?;
        let candidate = self
            .diskful()
            .find(|member| member.boot.node_id != outgoing.node.node_id)
            .ok_or_else(|| precondition("Recovery has no original diskful survivor"))?;
        let epoch = old.primary_epoch.checked_add(1).ok_or_else(internal)?;
        projected.intended.primary_epoch = epoch;
        projected.intended.primary = Some(ServingPrimary {
            node: candidate.boot.clone(),
            epoch,
        });
        Ok(())
    }

    async fn fence_takeover(
        &self,
        projected: &DiskIntent,
    ) -> Result<(Vec<fence::EndpointExclusion>, WriterFenceEvidence), ApiError> {
        let old = projected.old.as_ref().ok_or_else(internal)?;
        let outgoing = &old.primary.as_ref().ok_or_else(internal)?.node;
        let authority = &projected.intended;
        let replication = self.teardown_replication(None).await?;
        let scope = fence::writer_scope(projected, old, outgoing);
        let retained = if self.step.transition.phase == StepPhase::TakeoverFence {
            Some(
                self.fence_retained_writer(authority, &replication, &scope)
                    .await?,
            )
        } else {
            self.observe_outgoing_secondary(authority, outgoing, &replication)
                .await?;
            None
        };
        let kernel = fence::exclude(
            self.worker,
            self.claim,
            self.step,
            projected,
            &replication,
            outgoing,
        )
        .await?;
        let witness = match retained {
            Some(witness) => witness,
            None => {
                self.retire_writer(authority, &replication, &scope, true)
                    .await?
            }
        };
        fence::validate_takeover(projected, &replication, outgoing, &kernel, &witness)?;
        self.fence_targets(authority, None, TargetMode::Fence, Some(outgoing))
            .await?;
        Ok((kernel, witness))
    }

    async fn fence_retained_writer(
        &self,
        authority: &DiskIdentity,
        replication: &Replication,
        scope: &WriterFenceScope,
    ) -> Result<WriterFenceEvidence, ApiError> {
        let node = &scope.writer.node;
        let kernel = async {
            if self
                .inspect_outgoing(authority, node, replication)
                .await?
                .is_none()
            {
                return Err(precondition("Outgoing kernel retirement is unavailable"));
            }
            // Map can open this target before the worker receives its reply.
            self.target(node, authority, None, TargetMode::Fence)
                .await?;
            self.send(
                authority,
                node,
                StorageAction::Demote(replication.resource.clone()),
                "demote-retained-writer",
            )
            .await?;
            self.kernel_writer_fence(authority, replication, scope, true)
                .await
        }
        .await;
        match kernel {
            Ok(witness) => Ok(witness),
            Err(_) => self.isolate_writer(scope).await,
        }
    }

    async fn inspect_outgoing(
        &self,
        authority: &DiskIdentity,
        node: &NodeBoot,
        replication: &Replication,
    ) -> Result<Option<DrbdObservation>, ApiError> {
        match self
            .send(
                authority,
                node,
                StorageAction::InspectDrbd(replication.resource.clone()),
                "inspect-outgoing",
            )
            .await
        {
            Ok(StorageObservation::Drbd(state))
                if replication.node_id(node) == state.local_node_id =>
            {
                Ok(Some(state))
            }
            Ok(StorageObservation::DrbdAbsent) | Err(ApiError::Unavailable(_)) => Ok(None),
            Ok(_) => Err(precondition("DRBD observation is from a different replica")),
            Err(error) => Err(error),
        }
    }

    async fn observe_outgoing_secondary(
        &self,
        authority: &DiskIdentity,
        node: &NodeBoot,
        replication: &Replication,
    ) -> Result<bool, ApiError> {
        match self.inspect_outgoing(authority, node, replication).await? {
            Some(state) if state.primary => {
                Err(precondition("The outgoing kernel still reports Primary"))
            }
            Some(_) => Ok(true),
            None => Ok(false),
        }
    }

    async fn retire_writer(
        &self,
        authority: &DiskIdentity,
        replication: &Replication,
        scope: &WriterFenceScope,
        require_quorum_loss: bool,
    ) -> Result<WriterFenceEvidence, ApiError> {
        let node = &scope.writer.node;
        let reachable = self
            .observe_outgoing_secondary(authority, node, replication)
            .await?;
        if reachable {
            self.kernel_writer_fence(authority, replication, scope, require_quorum_loss)
                .await
        } else {
            self.isolate_writer(scope).await
        }
    }

    async fn kernel_writer_fence(
        &self,
        authority: &DiskIdentity,
        replication: &Replication,
        scope: &WriterFenceScope,
        require_quorum_loss: bool,
    ) -> Result<WriterFenceEvidence, ApiError> {
        let node = &scope.writer.node;
        let observed = self
            .send(
                authority,
                node,
                StorageAction::RetireDrbdWriter {
                    resource: replication.resource.clone(),
                    writer: scope.writer.clone(),
                    luks_uuid: self.record.luks_uuid,
                },
                "retire-drbd-writer",
            )
            .await?;
        if let StorageObservation::DrbdWriterRetired { writer, state } = observed {
            if state.local_node_id == replication.node_id(node)
                && !state.primary
                && (!require_quorum_loss || (!state.quorum && !state.io_suspended))
            {
                return Ok(WriterFenceEvidence::Kernel {
                    binding: binding(authority, node),
                    writer,
                    state,
                });
            }
        }
        Err(precondition("Outgoing kernel retirement is unverified"))
    }

    async fn isolate_writer(
        &self,
        scope: &WriterFenceScope,
    ) -> Result<WriterFenceEvidence, ApiError> {
        let proof = self
            .worker
            .config
            .isolate_writer(scope)
            .await?
            .filter(|proof| proof.scope == *scope && !proof.attestation_id.is_nil())
            .ok_or_else(|| precondition("Independent durable writer isolation is unverified"))?;
        Ok(WriterFenceEvidence::Isolated(proof))
    }

    async fn exclude_consumer(
        &self,
        outgoing: &DiskIdentity,
        authority: &DiskIdentity,
        receipts: &mut Vec<StepReceipt>,
        kind: EvidenceKind,
    ) -> Result<(Vec<fence::EndpointExclusion>, Option<WriterFenceEvidence>), ApiError> {
        let Some(primary) = outgoing.diskless_primary() else {
            return Ok((vec![], None));
        };
        let replication = self
            .teardown_replication(outgoing.attachment.as_ref())
            .await?;
        let mut intent = self.intent.clone();
        intent.old = Some(outgoing.clone());
        intent.intended.clone_from(authority);
        let scope = fence::writer_scope(&intent, outgoing, &primary.node);
        if !self
            .worker
            .config
            .diskless_fence_qualified(&scope, &replication)
        {
            return Err(precondition(
                "Diskless fencing is unqualified for the original layout",
            ));
        }
        if self.step.kind != MutationKind::Recover {
            self.send(
                authority,
                &primary.node,
                StorageAction::Demote(replication.resource.clone()),
                "demote-consumer",
            )
            .await?;
        }
        let witness = self
            .retire_writer(authority, &replication, &scope, false)
            .await?;
        let proofs = fence::exclude(
            self.worker,
            self.claim,
            self.step,
            &intent,
            &replication,
            &primary.node,
        )
        .await?;
        if proofs.len() != self.intent.placement.members.len()
            || proofs.iter().any(|proof| {
                !replication.retained_original_quorum(
                    &proof.binding.recipient,
                    &proof.original,
                    &primary.node,
                ) || !replication.full_member_after_exclusion(
                    &proof.binding.recipient,
                    &proof.state,
                    &primary.node,
                )
            })
        {
            return Err(precondition(
                "Diskless exclusion requires the original storage quorum",
            ));
        }
        if kind == EvidenceKind::DisklessPrimaryExcluded {
            self.certify(
                receipts,
                kind,
                json!({
                    "peer_disconnected": true, "reconnect_blocked_durably": true,
                    "storage_membership_unchanged": true, "storage_quorum": true,
                    "last_member_quorum_excluded": true, "kernel": proofs, "writer_fence": witness,
                }),
            );
        }
        Ok((proofs, Some(witness)))
    }

    fn handoff_evidence(&self) -> Value {
        let mut proof = json!({"verified": true});
        for key in ["kernel", "writer_fence"] {
            if let Some(value) = self
                .step
                .receipts
                .iter()
                .find_map(|receipt| receipt.proof.get(key))
            {
                proof[key] = value.clone();
            }
        }
        proof
    }

    async fn recheck_outgoing_writer(&self) -> Result<(), ApiError> {
        let Some(proof) = self
            .step
            .receipts
            .iter()
            .find_map(|receipt| receipt.proof.get("writer_fence"))
            .filter(|value| !value.is_null())
        else {
            return Ok(());
        };
        let proof: WriterFenceEvidence =
            serde_json::from_value(proof.clone()).map_err(|_| internal())?;
        let WriterFenceEvidence::Kernel { writer, .. } = proof else {
            // Qualified isolation keeps the boot quarantined even if its
            // kernel retains the old Primary role.
            return Ok(());
        };
        let replication = self
            .teardown_replication(writer.attachment.as_ref())
            .await?;
        self.observe_outgoing_secondary(&self.intent.intended, &writer.node, &replication)
            .await?;
        Ok(())
    }

    async fn promote(&self) -> Result<Option<DrbdObservation>, ApiError> {
        self.recheck_outgoing_writer().await?;
        let new = &self.intent.intended;
        let primary = new.primary.as_ref().ok_or_else(internal)?;
        if self
            .intent
            .old
            .as_ref()
            .is_none_or(|old| old.primary.is_none() && old.attachment.is_none())
        {
            self.fence_targets(new, None, TargetMode::Fence, None)
                .await?;
        }
        if !self.replicated() {
            let member = self
                .diskful()
                .find(|member| member.boot == primary.node)
                .ok_or_else(internal)?;
            let backing = self.backing(member).await?;
            if self
                .send(
                    new,
                    &primary.node,
                    StorageAction::Inspect {
                        volume_group: backing.volume_group,
                    },
                    "inspect-local",
                )
                .await?
                != StorageObservation::OwnedBacking(Some(backing.size_bytes))
            {
                return Err(precondition("Local primary backing is unverified"));
            }
            return Ok(None);
        }
        let attachment = new
            .attachment
            .as_ref()
            .filter(|attachment| attachment.method == AttachMethod::DrbdDiskless);
        let replication = self.replication(attachment).await?;
        if let Some(attachment) = attachment {
            for member in self.members() {
                let state = self
                    .observe(new, &member.boot, &replication, "before-consumer")
                    .await?;
                if !replication.full_member(&member.boot, &state) || state.primary {
                    return Err(precondition(
                        "Diskless attach requires the original secondary storage quorum",
                    ));
                }
            }
            let consumer_id = replication
                .node_id(&attachment.compute)
                .ok_or_else(internal)?;
            let configured = StorageAction::ConfigureDrbdConsumer {
                resource: replication.resource.clone(),
                attachment: attachment.clone(),
                consumer_id,
            };
            let primary_present = self
                .observe(new, &attachment.compute, &replication, "inspect-consumer")
                .await
                .is_ok_and(|state| state.primary && state.can_serve(&replication.resource));
            if !primary_present {
                self.send(
                    new,
                    &attachment.compute,
                    configured.clone(),
                    "configure-consumer-secondary",
                )
                .await?;
                for member in self.members() {
                    self.send(
                        new,
                        &member.boot,
                        configured.clone(),
                        "configure-consumer-peer",
                    )
                    .await?;
                }
            }
            for member in self.members() {
                let state = self
                    .observe(new, &member.boot, &replication, "after-consumer")
                    .await?;
                if !replication.full_member(&member.boot, &state) || state.primary {
                    return Err(precondition(
                        "Diskless attach lost the original storage quorum",
                    ));
                }
            }
        }
        let state = self
            .observe(new, &primary.node, &replication, "before-promote")
            .await?;
        if !state.can_serve(&replication.resource) {
            return Err(precondition(
                "Primary candidate has no verified quorate current data",
            ));
        }
        match self
            .send(
                new,
                &primary.node,
                StorageAction::Promote(replication.resource),
                "promote",
            )
            .await?
        {
            StorageObservation::Drbd(state) => Ok(Some(state)),
            _ => Err(internal()),
        }
    }

    async fn open_targets(&self, mapping: &MapRequest) -> Result<(), ApiError> {
        self.recheck_outgoing_writer().await?;
        let new = &self.intent.intended;
        let primary = new.primary.as_ref().ok_or_else(internal)?;
        let attachment = new.attachment.as_ref().ok_or_else(internal)?;
        if attachment.method == AttachMethod::DrbdDiskless {
            return Ok(());
        }
        self.check_serving_primary("before-export").await?;
        for member in self.diskful().filter(|member| member.boot != primary.node) {
            if fence::is_excluded(self.step, &member.boot) {
                continue;
            }
            self.export(&member.boot, new, attachment, mapping, TargetMode::Passive)
                .await?;
        }
        self.export(&primary.node, new, attachment, mapping, TargetMode::Serving)
            .await?;
        Ok(())
    }

    async fn check_serving_primary(&self, effect: &str) -> Result<(), ApiError> {
        if self.replicated() {
            let new = &self.intent.intended;
            let primary = new.primary.as_ref().ok_or_else(internal)?;
            let consumer = new
                .attachment
                .as_ref()
                .filter(|attachment| attachment.method == AttachMethod::DrbdDiskless);
            let replication = self.replication(consumer).await?;
            let observation = self
                .observe(new, &primary.node, &replication, effect)
                .await?;
            if !observation.primary || !observation.can_serve(&replication.resource) {
                return Err(precondition(
                    "Primary lost quorum or current data before granting access",
                ));
            }
        }
        Ok(())
    }

    async fn fence_targets(
        &self,
        identity: &DiskIdentity,
        attachment: Option<&Attachment>,
        mode: TargetMode,
        skip: Option<&NodeBoot>,
    ) -> Result<(), ApiError> {
        for member in self.diskful().filter(|member| Some(&member.boot) != skip) {
            self.target(&member.boot, identity, attachment, mode)
                .await?;
        }
        Ok(())
    }

    async fn target(
        &self,
        node: &NodeBoot,
        identity: &DiskIdentity,
        attachment: Option<&Attachment>,
        mode: TargetMode,
    ) -> Result<(), ApiError> {
        let command_binding = binding(identity, node);
        let generation = self
            .worker
            .repo
            .target_generation(self.claim, self.step, &command_binding, mode)
            .await?;
        let change = self
            .worker
            .config
            .target(self.intent, &command_binding, generation, attachment, mode)
            .await?;
        fence::validate_target(self.record, &change, mode, generation)?;
        let action = StorageAction::FencePath { change, generation };
        let effect = format!("target-{generation}");
        self.worker
            .command(self.claim, self.step, command_binding, action, &effect)
            .await?;
        Ok(())
    }

    async fn export(
        &self,
        node: &NodeBoot,
        identity: &DiskIdentity,
        attachment: &Attachment,
        mapping: &MapRequest,
        mode: TargetMode,
    ) -> Result<(), ApiError> {
        let command_binding = binding(identity, node);
        let generation = self
            .worker
            .repo
            .target_generation(self.claim, self.step, &command_binding, mode)
            .await?;
        let mut change = self
            .worker
            .config
            .target(
                self.intent,
                &command_binding,
                generation,
                Some(attachment),
                mode,
            )
            .await?;
        if mode == TargetMode::Serving && self.replicated() {
            let replication = self.replication(None).await?;
            let device = PathBuf::from(format!(
                "/dev/drbd{}",
                replication.resource.volumes[0].minor
            ));
            if change.serving_device.as_ref() != Some(&device) {
                return Err(precondition(
                    "Replicated export must use the assigned DRBD device",
                ));
            }
            change.drbd_resource = Some(replication.resource);
        }
        fence::validate_target(self.record, &change, mode, generation)?;
        fence::validate_export_path(&change, mapping)?;
        self.worker
            .command(
                self.claim,
                self.step,
                command_binding,
                StorageAction::ExportPath { change, generation },
                &format!("target-{generation}"),
            )
            .await?;
        Ok(())
    }

    async fn remove(&self, receipts: &mut Vec<StepReceipt>) -> Result<(), ApiError> {
        let identity = &self.intent.intended;
        if self.replicated() {
            let replication = self.teardown_replication(None).await?;
            for member in self.members() {
                self.send(
                    identity,
                    &member.boot,
                    StorageAction::RemoveDrbd(replication.resource.clone()),
                    "remove-drbd",
                )
                .await?;
            }
        }
        for member in self.diskful() {
            self.send(
                identity,
                &member.boot,
                self.backing_action(member, true).await?,
                "remove-backing",
            )
            .await?;
        }
        for member in self.members() {
            self.send(identity, &member.boot, StorageAction::Retire, "retire")
                .await?;
        }
        self.certify(
            receipts,
            EvidenceKind::DiskRemoved,
            json!({"object_absent": true}),
        );
        Ok(())
    }

    fn certify(&self, receipts: &mut Vec<StepReceipt>, kind: EvidenceKind, proof: Value) {
        for evidence in &self.step.transition.required_evidence {
            let EvidenceBinding::Disk(identity) = &evidence.binding else {
                continue;
            };
            if identity.uid != self.record.uid || evidence.kind != kind {
                continue;
            }
            let mut proof = proof.clone();
            if kind == EvidenceKind::Fence {
                proof["revoked_through"] = json!(identity.attachment_generation);
            }
            receipts.push(receipt(
                self.claim,
                self.step,
                evidence.clone(),
                ReceiptOutcome::Verified,
                proof,
            ));
        }
    }
}
