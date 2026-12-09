//! Rebind a pending node effect to the registered host's new boot.

use std::collections::BTreeMap;

use cv_api::{ApiError, OperationUpdate};
use cv_iam::{ResourceKind, ResourceName};
use cv_registry::{RegistryError, RegistryRepo, Role};
use uuid::Uuid;

use super::{
    primary_recovery, step_key, validate_disk_intent, validate_transition, CommittedStep,
    DiskIdentity, DiskIntent, EvidenceBinding, EvidenceKind, EvidenceRequirement, PrimaryRecovery,
    StepPhase, StepReissue, StorageRepo, WorkerClaim, ADMITTED_STEP,
};
use crate::{
    model::{DiskRecord, NodeBoot},
    repo::{
        conflict, disk_key, disk_state_key, internal, parse, precondition, snapshot_key, vm_key,
        vm_uid_key, zone, DiskState, Draft, VmRecord,
    },
};

impl StorageRepo {
    /// Commit a new attempt for a rebooted endpoint of the current step.
    /// If the endpoint was a serving primary, fence its old epoch and require
    /// fresh promotion evidence before restoring the interrupted work.
    /// Each resumed phase preserves the logical effect key described by
    /// [`CommittedStep::effect_step_id`]. Dispatch only the committed attempt.
    /// After a lost response, recover it through [`StorageRepo::current_step`].
    pub async fn reissue_step(
        &self,
        claim: &WorkerClaim,
        expected_step_id: &str,
        node_id: &str,
    ) -> Result<CommittedStep, ApiError> {
        let mut draft = Draft::new(&*self.store);
        let (journal, previous) = self.load_claimed_step(&mut draft, claim).await?;
        if previous.step_id != expected_step_id {
            return Err(conflict());
        }
        let verify_effect =
            crate::online::effects::verify_effect_step(&mut draft, &previous).await?;
        let effect = verify_effect.as_ref().unwrap_or(&previous);
        let pending_promotion = previous
            .primary_recovery
            .as_ref()
            .filter(|_| previous.transition.phase == StepPhase::Promote);
        let primaries: Vec<_> = previous
            .transition
            .disks
            .iter()
            .filter(|disk| {
                ((primary_recovery::requires_current_primary(&previous)
                    && disk.intended.attachment.is_some())
                    || pending_promotion
                        .is_some_and(|recovery| recovery.outgoing.contains_key(&disk.intended.uid)))
                    && disk
                        .intended
                        .primary
                        .as_ref()
                        .is_some_and(|primary| primary.node.node_id == node_id)
            })
            .collect();
        let mut scopes = effect
            .transition
            .required_evidence
            .iter()
            .filter(|evidence| evidence.node.node_id == node_id)
            .map(|evidence| endpoint_scope(effect, evidence))
            .chain(
                primaries
                    .iter()
                    .map(|disk| primary_scope(disk, &disk.intended)),
            );
        let scope = scopes.next().transpose()?.ok_or_else(|| {
            precondition("The phase has no effect or serving primary on this node")
        })?;
        let replacement = self.current_endpoint(&mut draft, &scope, node_id).await?;
        for other in scopes {
            let other = other?;
            if (scope.region, scope.zone) != (other.region, other.zone)
                || !other.matches_roles(&replacement.roles)
            {
                return Err(precondition(
                    "Node is outside its committed effect assignment",
                ));
            }
        }
        let outgoing: BTreeMap<_, _> = primaries
            .iter()
            .filter_map(|disk| {
                let primary = disk.intended.primary.as_ref()?;
                (primary.node != replacement.boot)
                    .then(|| (disk.intended.uid, disk.intended.clone()))
            })
            .collect();
        let stale_endpoint =
            effect.transition.required_evidence.iter().any(|evidence| {
                evidence.node.node_id == node_id && evidence.node != replacement.boot
            });
        if outgoing.is_empty() && !stale_endpoint {
            return Err(precondition("Reissue requires a new endpoint boot"));
        }
        let restarting_primary = !outgoing.is_empty();
        let mut next = previous.clone();
        next.step_id = format!("reissue-{}", Uuid::new_v4().simple());
        next.reissue = Some(StepReissue {
            previous_step_id: previous.step_id.clone(),
            effect_step_id: effect.effect_step_id().into(),
        });
        if restarting_primary {
            let resume_steps = if let Some(recovery) = pending_promotion {
                // The previous promotion may already have reached the kernel.
                // Fence its epoch again without changing the suspended work.
                recovery.resume_steps.clone()
            } else {
                let admitted = draft
                    .require(&step_key(claim.operation_id(), ADMITTED_STEP))
                    .await?;
                primary_recovery::resume_steps(&mut draft, &admitted, &previous).await?
            };
            next.primary_recovery = Some(PrimaryRecovery {
                outgoing,
                resume_steps,
            });
            next.reissue = None;
            next.transition.phase = StepPhase::Fence;
            next.transition.required_evidence.clear();
        } else if let Some(effect) = &verify_effect {
            // Rebuild the host state on the new boot before probing again.
            next.transition.phase = effect.transition.phase;
            next.transition
                .required_evidence
                .clone_from(&effect.transition.required_evidence);
            next.receipts.clone_from(&effect.receipts);
        }
        if let Some(vm) = &mut next.vm {
            if vm.compute.node_id == node_id && replacement.roles.contains(&Role::Compute) {
                fence_vm_assignment(
                    &mut draft,
                    vm.uid,
                    parse(&vm.name, ResourceKind::Vm)?,
                    &scope,
                    node_id,
                )
                .await?;
                vm.compute.clone_from(&replacement.boot);
            }
        }

        next.observed_disks.clear();
        let transition = &mut next.transition;
        for (intent, prior) in transition.disks.iter_mut().zip(&previous.transition.disks) {
            let renew_primary = transition.phase == StepPhase::Promote
                || (transition.phase == StepPhase::Fence
                    && next.primary_recovery.as_ref().is_some_and(|recovery| {
                        recovery.outgoing.contains_key(&intent.intended.uid)
                    }));
            replacement.rebind_disk(intent, renew_primary)?;
            if intent.intended.attachment != prior.intended.attachment {
                let attachment = intent.intended.attachment.as_ref().ok_or_else(internal)?;
                fence_vm_assignment(
                    &mut draft,
                    attachment.vm_uid,
                    parse(&intent.name, ResourceKind::Disk)?,
                    &scope,
                    node_id,
                )
                .await?;
            }
            for evidence in &mut transition.required_evidence {
                let EvidenceBinding::Disk(binding) = &mut evidence.binding else {
                    continue;
                };
                if binding.uid != intent.intended.uid {
                    continue;
                }
                if evidence.node.node_id == node_id {
                    evidence.node.clone_from(&replacement.boot);
                }
                // Old-writer proofs keep the frozen identity they fence.
                let outgoing = matches!(
                    evidence.kind,
                    EvidenceKind::Fence
                        | EvidenceKind::DisklessPrimaryExcluded
                        | EvidenceKind::PrimaryBootFenced
                ) && prior.old.as_ref() == Some(binding);
                if *binding == prior.intended && !outgoing {
                    binding.clone_from(&intent.intended);
                }
            }

            let key = disk_key(parse(&intent.name, ResourceKind::Disk)?)?;
            let disk: DiskRecord = draft.require(&key).await?;
            let state_key = disk_state_key(intent.intended.uid);
            let mut state: DiskState = draft.require(&state_key).await?;
            validate_disk_intent(&disk, &disk, &state, prior, intent, false, true)?;
            draft.put(&key, &disk)?;
            next.observed_disks.push(disk);
            state.placement.clone_from(&intent.placement);
            state.primary_epoch = intent.intended.primary_epoch;
            draft.put(&state_key, &state)?;
        }
        for evidence in &mut transition.required_evidence {
            if matches!(evidence.binding, EvidenceBinding::Vm { .. })
                && evidence.node.node_id == node_id
            {
                evidence.node.clone_from(&replacement.boot);
            }
        }
        if let Some(snapshot) = &next.snapshot {
            next.observed_snapshot = draft.read(&snapshot_key(&snapshot.name)).await?;
        }
        if restarting_primary {
            next.transition.required_evidence = primary_recovery::fence_requirements(&next)?;
        }
        validate_transition(
            &journal,
            next.vm.as_ref(),
            &next.transition,
            next.primary_recovery.as_ref(),
        )?;
        self.persist_step(
            draft,
            claim,
            journal,
            next.clone(),
            false,
            OperationUpdate::Running,
        )
        .await?;
        Ok(next)
    }

    pub(super) async fn fence_evidence_boots(
        &self,
        draft: &mut Draft<'_>,
        previous: &CommittedStep,
        evidence: &[&EvidenceRequirement],
    ) -> Result<(), ApiError> {
        let mut checked = Vec::new();
        for requirement in evidence {
            let node = &requirement.node;
            let scope = endpoint_scope(previous, requirement)?;
            if checked.contains(&(node, scope)) {
                continue;
            }
            let current = self.current_endpoint(draft, &scope, &node.node_id).await?;
            if current.boot != *node {
                return Err(precondition(
                    "Storage phase must be reissued for the current endpoint boot",
                ));
            }
            checked.push((node, scope));
        }
        Ok(())
    }

    pub(super) async fn fence_primary_boots(
        &self,
        draft: &mut Draft<'_>,
        step: &CommittedStep,
    ) -> Result<(), ApiError> {
        if primary_recovery::requires_current_primary(step) {
            for intent in step
                .transition
                .disks
                .iter()
                .filter(|intent| intent.intended.attachment.is_some())
            {
                if let Some(primary) = &intent.intended.primary {
                    let scope = primary_scope(intent, &intent.intended)?;
                    let current = self
                        .current_endpoint(draft, &scope, &primary.node.node_id)
                        .await?;
                    if current.boot != primary.node {
                        return Err(precondition(
                            "The serving primary must be fenced and promoted after reboot",
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    async fn current_endpoint(
        &self,
        draft: &mut Draft<'_>,
        scope: &EndpointScope<'_>,
        node_id: &str,
    ) -> Result<RegisteredEndpoint, ApiError> {
        let unavailable =
            || ApiError::Unavailable("Node registration or boot inventory is unavailable".into());
        let registry =
            RegistryRepo::new(self.store.clone(), scope.region).map_err(|_| internal())?;
        let endpoint = registry
            .registered_node(node_id)
            .await
            .map_err(|error| match error {
                RegistryError::Store(error) => error.into(),
                _ => internal(),
            })?
            .ok_or_else(unavailable)?;
        let record = endpoint.status.record;
        if record.operator.zone != scope.zone || !scope.matches_roles(&record.operator.roles) {
            return Err(precondition(
                "Node is outside its committed effect assignment",
            ));
        }
        let agent = record.agent.ok_or_else(unavailable)?;
        let boot_id = endpoint
            .status
            .inventory
            .and_then(|inventory| inventory.boot_id)
            .filter(|id| !id.is_nil())
            .ok_or_else(unavailable)?;
        draft.compares.extend(endpoint.compares);
        Ok(RegisteredEndpoint {
            boot: NodeBoot {
                node_id: node_id.into(),
                boot_id,
            },
            registration_generation: agent.generation,
            fabric_address: agent.fields.fabric_address,
            roles: record.operator.roles,
        })
    }
}

struct RegisteredEndpoint {
    boot: NodeBoot,
    registration_generation: u64,
    fabric_address: String,
    roles: Vec<Role>,
}

impl RegisteredEndpoint {
    fn rebind_disk(&self, intent: &mut DiskIntent, renew_primary: bool) -> Result<(), ApiError> {
        let node = &self.boot.node_id;
        if self.roles.contains(&Role::Storage) {
            if let Some(member) = intent
                .placement
                .members
                .iter_mut()
                .find(|member| member.boot.node_id == *node)
            {
                member.boot.clone_from(&self.boot);
                member.registration_generation = self.registration_generation;
                member.fabric_address.clone_from(&self.fabric_address);
            }
        }
        if self.roles.contains(&Role::Compute) {
            if let Some(compute) = intent
                .placement
                .consumer
                .as_mut()
                .filter(|compute| compute.boot.node_id == *node)
            {
                compute.boot.clone_from(&self.boot);
                compute.registration_generation = self.registration_generation;
                compute.fabric_address.clone_from(&self.fabric_address);
            }
            if let Some(attachment) = intent
                .intended
                .attachment
                .as_mut()
                .filter(|attachment| attachment.compute.node_id == *node)
            {
                attachment.compute.clone_from(&self.boot);
            }
        }
        // A pending promotion or its recovery fence may prepare authority
        // for the new boot. Neither changes observed ownership.
        if let Some(primary) = intent.intended.primary.as_mut().filter(|primary| {
            renew_primary && primary.node.node_id == *node && primary.node != self.boot
        }) {
            let epoch = primary
                .epoch
                .checked_add(1)
                .ok_or_else(|| precondition("Primary epoch exhausted"))?;
            primary.node.clone_from(&self.boot);
            primary.epoch = epoch;
            intent.intended.primary_epoch = epoch;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct EndpointScope<'a> {
    region: &'a str,
    zone: &'a str,
    storage: bool,
    compute: bool,
}

impl EndpointScope<'_> {
    fn matches_roles(self, roles: &[Role]) -> bool {
        (!self.storage || roles.contains(&Role::Storage))
            && (!self.compute || roles.contains(&Role::Compute))
    }
}

async fn fence_vm_assignment(
    draft: &mut Draft<'_>,
    uid: Uuid,
    target: ResourceName<'_>,
    scope: &EndpointScope<'_>,
    node: &str,
) -> Result<(), ApiError> {
    let name: String = draft.require(&vm_uid_key(uid)).await?;
    let resource = parse(&name, ResourceKind::Vm)?;
    let record: VmRecord = draft.require(&vm_key(&name)).await?;
    crate::repo::same_scope(target, resource)?;
    if (target.kind() == ResourceKind::Vm && record.name != target.as_str())
        || record.uid != uid
        || record.name != name
        || record.region != scope.region
        || record.compute.node_id != node
    {
        return Err(conflict());
    }
    Ok(())
}

fn primary_scope<'a>(
    intent: &'a DiskIntent,
    binding: &DiskIdentity,
) -> Result<EndpointScope<'a>, ApiError> {
    let compute = binding.diskless_primary().is_some();
    Ok(EndpointScope {
        region: &intent
            .placement
            .members
            .first()
            .ok_or_else(internal)?
            .record
            .region,
        zone: zone(parse(&intent.name, ResourceKind::Disk)?),
        storage: !compute,
        compute,
    })
}

fn endpoint_scope<'a>(
    step: &'a CommittedStep,
    evidence: &EvidenceRequirement,
) -> Result<EndpointScope<'a>, ApiError> {
    match &evidence.binding {
        EvidenceBinding::Vm { vm_uid } => {
            let vm = step
                .vm
                .as_ref()
                .filter(|vm| vm.uid == *vm_uid && vm.compute == evidence.node)
                .ok_or_else(internal)?;
            Ok(EndpointScope {
                region: &vm.region,
                zone: zone(parse(&vm.name, ResourceKind::Vm)?),
                storage: false,
                compute: true,
            })
        }
        EvidenceBinding::Disk(binding) => {
            let intent = step
                .transition
                .disks
                .iter()
                .find(|disk| disk.intended.uid == binding.uid)
                .ok_or_else(internal)?;
            if matches!(
                evidence.kind,
                EvidenceKind::Promoted | EvidenceKind::PrimaryBootFenced
            ) {
                return primary_scope(intent, binding);
            }
            let member = intent
                .placement
                .members
                .iter()
                .find(|member| member.record.node_id == evidence.node.node_id);
            let consumer = binding
                .attachment
                .as_ref()
                .is_some_and(|attachment| attachment.compute.node_id == evidence.node.node_id);
            let role = match &evidence.kind {
                EvidenceKind::Mapped
                | EvidenceKind::Unmapped
                | EvidenceKind::LimitsApplied(_)
                | EvidenceKind::VmDeviceReady(_) => Role::Compute,
                _ if member.is_none()
                    && consumer
                    && !matches!(evidence.kind, EvidenceKind::SnapshotRemoved(_)) =>
                {
                    Role::Compute
                }
                _ => Role::Storage,
            };
            // Storage replicas, the compute attachment and retained copies
            // are assigned in the same region and zone for a zonal disk.
            let region = &intent
                .placement
                .members
                .first()
                .ok_or_else(internal)?
                .record
                .region;
            Ok(EndpointScope {
                region,
                zone: zone(parse(&intent.name, ResourceKind::Disk)?),
                storage: role == Role::Storage,
                compute: role == Role::Compute
                    || (consumer && matches!(evidence.kind, EvidenceKind::GeometryApplied(_))),
            })
        }
    }
}
