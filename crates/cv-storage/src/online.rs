//! Finish-forward online changes using the admitted placement and effect journal.

use std::sync::Arc;

pub(crate) mod effects;
pub use effects::OnlineIntentAuthority;

use cv_api::{values::AttachMethod, ApiError, OperationUpdate};
use cv_storage_model::{DrbdResource, NamespaceBacking};
use serde_json::{json, Value};
use tonic::Status;
use uuid::Uuid;

use crate::{
    fabric::{
        AttachmentPath, BackingGrow, CommandBinding, DrbdGrow, GrowMapping, MapRequest,
        StorageAction, StorageCommand, StorageFabric, StorageObservation, StorageReceipt,
        TargetChange,
    },
    model::{DiskRecord, NodeBoot},
    operation::{
        CommittedStep, DiskIntent, EvidenceBinding, EvidenceRequirement, MutationKind,
        PrimaryBootFenceProof, ReceiptOutcome, ReservationDelta, StepAdvance, StepPhase,
        WorkerClaim, ADMITTED_STEP,
    },
    repo::{precondition, Draft},
    StorageRepo,
};

/// Supplies already configured, owned host objects for the committed disk.
/// Geometry includes the existing DRBD and LUKS overhead of this disk.
pub struct GrowPlan {
    pub replicas: Vec<GrowReplica>,
    pub data_bytes: u64,
    pub attachment: Option<MapRequest>,
}

pub struct GrowReplica {
    pub node: NodeBoot,
    pub backing: BackingGrow,
    pub target: Option<TargetChange>,
}

#[async_trait::async_trait]
pub trait OnlineHost: Send + Sync {
    async fn grow_plan(&self, intent: &DiskIntent, disk: &DiskRecord)
        -> Result<GrowPlan, ApiError>;

    /// Use the lifecycle recovery path for an intervening primary reboot.
    /// The journal independently validates the proof for the required endpoint.
    async fn fence_rebooted_primary(
        &self,
        step: &CommittedStep,
        evidence: &EvidenceRequirement,
    ) -> Result<PrimaryBootFenceProof, ApiError>;

    /// Return the currently assigned DRBD resource for candidate promotion.
    async fn promotion_resource(
        &self,
        step: &CommittedStep,
        evidence: &EvidenceRequirement,
    ) -> Result<DrbdResource, ApiError>;

    /// Restore the serving NVMe export at the geometry that is already live
    /// after a primary boot fence and promotion.
    async fn primary_export(
        &self,
        step: &CommittedStep,
        intent: &DiskIntent,
        disk: &DiskRecord,
    ) -> Result<TargetChange, ApiError>;

    /// Reconstruct the active path when a compute node reboots during a
    /// performance change. This preserves the current applied geometry.
    async fn restored_mapping(
        &self,
        intent: &DiskIntent,
        disk: &DiskRecord,
    ) -> Result<MapRequest, ApiError>;
}

#[async_trait::async_trait]
pub trait OnlineTransport: Send + Sync {
    async fn execute(&self, command: StorageCommand) -> Result<StorageReceipt, Status>;
}

#[async_trait::async_trait]
impl OnlineTransport for StorageFabric {
    async fn execute(&self, command: StorageCommand) -> Result<StorageReceipt, Status> {
        self.execute(&command.binding.recipient.clone(), command)
            .await
    }
}

pub struct OnlineWorker {
    repo: Arc<StorageRepo>,
    host: Arc<dyn OnlineHost>,
    transport: Arc<dyn OnlineTransport>,
}

impl OnlineWorker {
    pub fn new(
        repo: Arc<StorageRepo>,
        host: Arc<dyn OnlineHost>,
        transport: Arc<dyn OnlineTransport>,
    ) -> Self {
        Self {
            repo,
            host,
            transport,
        }
    }

    pub async fn reconcile(&self, claim: &WorkerClaim) -> Result<(), ApiError> {
        self.repo.renew_claim(claim).await?;
        loop {
            use StepPhase::*;
            let step = self.repo.current_step(claim.operation_id()).await?;
            let ([intent], [disk]) = (
                step.transition.disks.as_slice(),
                step.observed_disks.as_slice(),
            ) else {
                return Err(unverified());
            };
            if !matches!(step.kind, MutationKind::Grow | MutationKind::Performance) {
                return Err(precondition("Operation is not an online disk change"));
            }
            let mut receipts = Vec::new();
            let mut updated = Vec::new();
            let mut reservations = Vec::new();
            let phase = match step.transition.phase {
                Admitted => Prepare,
                Prepare if step.kind == MutationKind::Grow => Grow,
                Prepare => ApplyLimits,
                Grow | ApplyLimits => {
                    let observed = self.converge_effects(claim, &step, intent, disk).await?;
                    for requirement in &step.transition.required_evidence {
                        let endpoint: Vec<_> = observed
                            .iter()
                            .filter(|receipt| receipt.binding.recipient == requirement.node)
                            .collect();
                        if endpoint.is_empty() {
                            return Err(unverified());
                        }
                        receipts.push(receipt(
                            claim,
                            &step,
                            requirement,
                            json!({
                                "verified": true, "observations": endpoint,
                            }),
                        ));
                    }
                    Verify
                }
                Fence if step.primary_recovery.is_some() => {
                    for requirement in &step.transition.required_evidence {
                        self.repo.renew_claim(claim).await?;
                        let proof = self.host.fence_rebooted_primary(&step, requirement).await?;
                        receipts.push(receipt(claim, &step, requirement, json!(proof)));
                    }
                    Promote
                }
                Promote if step.primary_recovery.is_some() => {
                    let observed = self.converge_effects(claim, &step, intent, disk).await?;
                    for requirement in &step.transition.required_evidence {
                        let kernel = observed
                            .iter()
                            .rev()
                            .find(|receipt| receipt.binding.recipient == requirement.node
                                && matches!(&receipt.observation, StorageObservation::Drbd(state) if state.primary))
                            .ok_or_else(unverified)?;
                        receipts.push(receipt(claim, &step, requirement, json!(kernel)));
                    }
                    let mut disk = disk.clone();
                    disk.primary.clone_from(&intent.intended.primary);
                    updated.push(disk);
                    let next = step
                        .primary_recovery
                        .as_ref()
                        .and_then(|r| r.resume_steps.first())
                        .ok_or_else(unverified)?;
                    self.repo
                        .read_intent(&step.operation_id, next)
                        .await?
                        .transition
                        .phase
                }
                Verify => {
                    if let Err(error) = self
                        .repo
                        .verify_online_change(claim, &step, self.transport.as_ref())
                        .await
                    {
                        if self.repo.current_step(claim.operation_id()).await?.step_id
                            != step.step_id
                            || self.reissue_after_commit(claim, &step, intent).await
                        {
                            continue;
                        }
                        return Err(error);
                    }
                    let mut disk = disk.clone();
                    disk.applied = Some(disk.desired);
                    disk.attachment.clone_from(&intent.intended.attachment);
                    if step.kind == MutationKind::Performance {
                        reservations.push(ReservationDelta::SettleLimits(disk.uid));
                    }
                    updated.push(disk);
                    Finalize
                }
                Finalize => return Ok(()),
                _ => return Err(precondition("Unexpected online storage phase")),
            };
            let committed = self
                .repo
                .commit_step(
                    claim,
                    StepAdvance {
                        step_id: format!("online-{}", Uuid::new_v4().simple()),
                        transition: crate::operation::StepTransition {
                            phase,
                            disks: step.transition.disks.clone(),
                            required_evidence: Vec::new(),
                        },
                        receipts,
                        disks: updated,
                        snapshot: None,
                        reservations,
                        operation: if phase == Finalize {
                            OperationUpdate::Succeeded(Value::Null)
                        } else {
                            OperationUpdate::Running
                        },
                    },
                )
                .await;
            if let Err(error) = committed {
                if matches!(
                    error,
                    ApiError::FailedPrecondition(_) | ApiError::Aborted(_)
                ) && self.reissue_after_commit(claim, &step, intent).await
                {
                    continue;
                }
                return Err(error);
            }
            if phase == Finalize {
                return Ok(());
            }
        }
    }

    async fn reissue_after_commit(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
        intent: &DiskIntent,
    ) -> bool {
        let mut draft = Draft::new(&*self.repo.store);
        let verify_effect = effects::verify_effect_step(&mut draft, step)
            .await
            .ok()
            .flatten();
        let effect = verify_effect.as_ref().unwrap_or(step);
        let primary = intent.intended.primary.iter().map(|p| &p.node);
        for node in primary.chain(effect.transition.required_evidence.iter().map(|e| &e.node)) {
            if self
                .repo
                .reissue_step(claim, &step.step_id, &node.node_id)
                .await
                .is_ok()
            {
                return true;
            }
        }
        false
    }

    async fn converge_effects(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
        intent: &DiskIntent,
        disk: &DiskRecord,
    ) -> Result<Vec<StorageReceipt>, ApiError> {
        let effects = if let Some(stored) = self.repo.online_effects(claim, step, None).await? {
            stored
        } else {
            let commands = self.plan_effects(claim, step, intent, disk).await?;
            self.repo
                .online_effects(claim, step, Some(commands))
                .await?
                .ok_or_else(unverified)?
        };
        self.repo
            .dispatch_effects(claim, effects, self.transport.as_ref())
            .await
    }

    async fn plan_effects(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
        intent: &DiskIntent,
        disk: &DiskRecord,
    ) -> Result<Vec<StorageCommand>, ApiError> {
        let mut actions = Vec::new();
        match step.transition.phase {
            StepPhase::ApplyLimits => {
                let restore = intent.intended.attachment.as_ref().filter(|attachment| {
                    intent
                        .old
                        .as_ref()
                        .and_then(|identity| identity.attachment.as_ref())
                        .is_some_and(|old| old.compute != attachment.compute)
                });
                if let Some(attachment) = restore {
                    let mut mapping = self.host.restored_mapping(intent, disk).await?;
                    if let AttachmentPath::DrbdDiskless(resource) = &mut mapping.path {
                        *resource = self.pinned_resource(claim, step, intent, resource).await?;
                    }
                    let applied_size = disk.applied.ok_or_else(unverified)?.size_gib;
                    if mapping.visible_bytes
                        != applied_size.checked_mul(1 << 30).ok_or_else(unverified)?
                        || mapping.luks_uuid != disk.luks_uuid
                        || disk.envelope.as_ref() != Some(&mapping.envelope)
                    {
                        return Err(unverified());
                    }
                    actions.push((attachment.compute.clone(), StorageAction::Map(mapping)));
                }
                actions.extend(step.transition.required_evidence.iter().map(|requirement| {
                    (
                        requirement.node.clone(),
                        StorageAction::SetLimits(disk.desired.limits),
                    )
                }));
                if let Some(attachment) = restore {
                    actions.push((
                        attachment.compute.clone(),
                        StorageAction::PresentVm {
                            vm_uid: attachment.vm_uid,
                            limits: disk.desired.limits,
                        },
                    ));
                }
            }
            StepPhase::Promote => {
                let consumer = intent
                    .intended
                    .attachment
                    .as_ref()
                    .filter(|a| a.is_diskless());
                for requirement in &step.transition.required_evidence {
                    let resource = self
                        .repo
                        .pin_replication(claim, step, intent, consumer, async {
                            self.host
                                .promotion_resource(step, requirement)
                                .await
                                .map(crate::replication::online_topology)
                        })
                        .await?
                        .resource;
                    actions.push((
                        requirement.node.clone(),
                        StorageAction::AdjustDrbd(resource.clone()),
                    ));
                    actions.push((
                        requirement.node.clone(),
                        StorageAction::Promote(resource.clone()),
                    ));
                    if intent
                        .intended
                        .attachment
                        .as_ref()
                        .is_some_and(|a| a.method == AttachMethod::NvmeTcp)
                    {
                        let mut export = self.host.primary_export(step, intent, disk).await?;
                        export.drbd_resource = Some(resource);
                        actions.push((
                            requirement.node.clone(),
                            export_action(export, intent.intended.attachment_generation)?,
                        ));
                    }
                }
            }
            StepPhase::Grow => {
                let mut plan = self.host.grow_plan(intent, disk).await?;
                if let Some(candidate) = plan
                    .replicas
                    .first()
                    .and_then(|replica| replica.backing.drbd.as_ref())
                {
                    let resource = self.pinned_resource(claim, step, intent, candidate).await?;
                    for replica in &mut plan.replicas {
                        if replica.backing.drbd.is_some() {
                            replica.backing.drbd = Some(resource.clone());
                        }
                        if let Some(target) = &mut replica.target {
                            if target.drbd_resource.is_some() {
                                target.drbd_resource = Some(resource.clone());
                            }
                        }
                    }
                }
                if let Some(MapRequest {
                    path: AttachmentPath::DrbdDiskless(resource),
                    ..
                }) = &mut plan.attachment
                {
                    *resource = self.pinned_resource(claim, step, intent, resource).await?;
                }
                check_plan(&plan, intent, disk)?;
                let admitted = self
                    .repo
                    .read_intent(&step.operation_id, ADMITTED_STEP)
                    .await?;
                let old = admitted.transition.disks.first().ok_or_else(unverified)?;
                actions = grow_actions(plan, intent, old, disk)?;
            }
            _ => return Err(unverified()),
        }
        Ok(actions
            .into_iter()
            .map(|(recipient, action)| StorageCommand {
                operation: step.operation_id.clone(),
                step: step.step_id.clone(),
                effect_step_id: step.reissue.as_ref().map(|r| r.effect_step_id.clone()),
                node_effect_id: None,
                binding: CommandBinding {
                    disk_uid: intent.intended.uid,
                    membership_revision: intent.intended.membership_revision,
                    attachment_generation: intent.intended.attachment_generation,
                    primary_epoch: intent.intended.primary_epoch,
                    recipient,
                },
                deadline_unix_ms: 0,
                worker_claim_id: None,
                action,
            })
            .collect())
    }

    async fn pinned_resource(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
        intent: &DiskIntent,
        candidate: &DrbdResource,
    ) -> Result<DrbdResource, ApiError> {
        let consumer = intent
            .intended
            .attachment
            .as_ref()
            .filter(|a| a.is_diskless() && crate::replication::has_consumer(candidate));
        Ok(self
            .repo
            .pin_replication(claim, step, intent, consumer, async {
                Ok(crate::replication::online_topology(candidate.clone()))
            })
            .await?
            .resource)
    }
}

fn grow_actions(
    plan: GrowPlan,
    intent: &DiskIntent,
    old: &DiskIntent,
    disk: &DiskRecord,
) -> Result<Vec<(NodeBoot, StorageAction)>, ApiError> {
    let rebinding = |node: &NodeBoot| {
        old.placement
            .members
            .iter()
            .map(|member| &member.boot)
            .chain(old.placement.consumer.iter().map(|consumer| &consumer.boot))
            .any(|previous| previous.node_id == node.node_id && previous.boot_id != node.boot_id)
    };
    let target_reboot = plan
        .replicas
        .iter()
        .any(|replica| replica.target.is_some() && rebinding(&replica.node));
    let mut actions = Vec::new();
    for replica in &plan.replicas {
        if rebinding(&replica.node) {
            if let Some(resource) = &replica.backing.drbd {
                actions.push((
                    replica.node.clone(),
                    StorageAction::AdjustDrbd(resource.clone()),
                ));
            }
        }
    }
    for replica in &plan.replicas {
        actions.push((
            replica.node.clone(),
            StorageAction::CheckGrow(replica.backing.clone()),
        ));
    }
    for replica in &plan.replicas {
        actions.push((
            replica.node.clone(),
            StorageAction::GrowBacking(replica.backing.clone()),
        ));
    }
    let initiator = intent
        .intended
        .primary
        .as_ref()
        .and_then(|primary| plan.replicas.iter().position(|r| r.node == primary.node))
        .unwrap_or(0);
    for index in
        std::iter::once(initiator).chain((0..plan.replicas.len()).filter(|i| *i != initiator))
    {
        let replica = &plan.replicas[index];
        if let Some(resource) = &replica.backing.drbd {
            actions.push((
                replica.node.clone(),
                StorageAction::ResizeDrbd(DrbdGrow {
                    resource: resource.clone(),
                    size_bytes: plan.data_bytes,
                    initiate: index == initiator,
                }),
            ));
        }
    }
    for replica in plan.replicas {
        if let Some(target) = replica.target {
            if rebinding(&replica.node) {
                actions.push((
                    replica.node.clone(),
                    export_action(target.clone(), intent.intended.attachment_generation)?,
                ));
            }
            actions.push((replica.node, StorageAction::ResizeExport(target)));
        }
    }
    if let Some((mapping, attachment)) = plan.attachment.zip(intent.intended.attachment.as_ref()) {
        let visible_bytes = mapping.visible_bytes;
        let node = &attachment.compute;
        let previous = disk.applied.ok_or_else(unverified)?;
        let compute_reboot = rebinding(node);
        if compute_reboot {
            actions.push((node.clone(), StorageAction::Map(mapping.clone())));
        }
        let grow = GrowMapping {
            mapping,
            previous_visible_bytes: previous
                .size_gib
                .checked_mul(1 << 30)
                .ok_or_else(unverified)?,
            path_bytes: plan.data_bytes,
        };
        if target_reboot
            && !rebinding(node)
            && matches!(grow.mapping.path, AttachmentPath::NvmeTcp(_))
        {
            actions.push((node.clone(), StorageAction::ReconnectGrowNvme(grow.clone())));
        }
        actions.push((node.clone(), StorageAction::GrowMapping(grow)));
        if compute_reboot || intent.intended.primary_epoch != old.intended.primary_epoch {
            actions.push((node.clone(), StorageAction::SetLimits(previous.limits)));
        }
        if compute_reboot {
            actions.push((
                node.clone(),
                StorageAction::PresentVm {
                    vm_uid: attachment.vm_uid,
                    limits: previous.limits,
                },
            ));
        }
        actions.push((
            node.clone(),
            StorageAction::NotifyResize {
                vm_uid: attachment.vm_uid,
                visible_bytes,
            },
        ));
    }
    Ok(actions)
}

fn export_action(
    change: TargetChange,
    attachment_generation: u64,
) -> Result<StorageAction, ApiError> {
    let generation = change.generation().ok_or_else(unverified)?;
    Ok(if generation == attachment_generation {
        StorageAction::Export(change)
    } else {
        StorageAction::ExportPath { change, generation }
    })
}

fn check_plan(plan: &GrowPlan, intent: &DiskIntent, disk: &DiskRecord) -> Result<(), ApiError> {
    let old = disk.applied.ok_or_else(unverified)?;
    let delta = disk
        .desired
        .size_gib
        .checked_sub(old.size_gib)
        .filter(|delta| *delta != 0)
        .and_then(|delta| delta.checked_mul(1 << 30))
        .ok_or_else(unverified)?;
    let visible = disk
        .desired
        .size_gib
        .checked_mul(1 << 30)
        .ok_or_else(unverified)?;
    let diskful = intent
        .placement
        .members
        .iter()
        .filter(|member| member.record.backing.is_some());
    let attached = intent.intended.attachment.as_ref();
    let nvme = attached.is_some_and(|a| a.method == AttachMethod::NvmeTcp);
    if plan.replicas.is_empty()
        || plan.data_bytes <= visible
        || !plan.data_bytes.is_multiple_of(512)
        || !plan
            .replicas
            .iter()
            .map(|r| &r.node)
            .eq(diskful.map(|m| &m.boot))
        || plan.attachment.is_some() != attached.is_some()
    {
        return Err(unverified());
    }
    let drbd = plan.replicas[0].backing.drbd.as_ref();
    if drbd.is_some() != (disk.layout != cv_api::values::ReplicaLayout::Single) {
        return Err(unverified());
    }
    for replica in &plan.replicas {
        let serving = intent
            .intended
            .primary
            .as_ref()
            .is_some_and(|p| p.node == replica.node);
        if replica.backing.drbd.as_ref() != drbd
            || replica.backing.previous_bytes.checked_add(delta)
                != Some(replica.backing.target.size_bytes)
            || replica.backing.target.size_bytes < plan.data_bytes
            || (drbd.is_none() && replica.backing.target.size_bytes != plan.data_bytes)
            || replica.target.is_some() != nvme
            || replica.target.as_ref().is_some_and(|target| {
                target.drbd_resource.as_ref() != drbd
                    || !target.config.subsystems.iter().any(|sub| {
                        sub.nqn == target.subsystem_nqn
                            && sub.namespaces.iter().any(|ns| {
                                ns.disk_uid == disk.uid
                                    && ns.enabled
                                    && ns.geometry.size_bytes == plan.data_bytes
                                    && (ns.backing == NamespaceBacking::Serving) == serving
                            })
                    })
            })
        {
            return Err(unverified());
        }
    }
    if let Some(map) = &plan.attachment {
        if map.visible_bytes != visible
            || map.luks_uuid != disk.luks_uuid
            || disk.envelope.as_ref() != Some(&map.envelope)
            || match &map.path {
                AttachmentPath::NvmeTcp(path) => {
                    !nvme || path.geometry.size_bytes != plan.data_bytes
                }
                AttachmentPath::DrbdDiskless(resource) => nvme || drbd != Some(resource),
            }
        {
            return Err(unverified());
        }
    }
    Ok(())
}

fn receipt(
    claim: &WorkerClaim,
    step: &CommittedStep,
    evidence: &EvidenceRequirement,
    proof: Value,
) -> crate::operation::StepReceipt {
    debug_assert!(matches!(evidence.binding, EvidenceBinding::Disk(_)));
    crate::operation::StepReceipt {
        claim_id: claim.id(),
        operation_id: step.operation_id.clone(),
        step_id: step.step_id.clone(),
        evidence: evidence.clone(),
        outcome: ReceiptOutcome::Verified,
        proof,
    }
}

fn unverified() -> ApiError {
    precondition("Online storage change is awaiting verified convergence")
}
