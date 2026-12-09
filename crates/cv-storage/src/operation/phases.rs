use cv_api::{values::AttachMethod, ApiError, OperationUpdate};
use uuid::Uuid;

use super::{
    CommittedStep, DiskIntent, DisklessDemotionProof, EvidenceBinding, EvidenceKind,
    EvidenceRequirement, FenceProof, MutationKind, PrimaryBootFenceProof, ReceiptOutcome,
    StepAdvance, StepPhase, StepReceipt, StepTransition,
};
use crate::{model::NodeBoot, repo::precondition};

pub(super) fn validate_edge(
    admitted: &CommittedStep,
    previous: &CommittedStep,
    advance: &StepAdvance,
) -> Result<(), ApiError> {
    use StepPhase::*;

    let from = previous.transition.phase;
    let to = advance.transition.phase;
    let normal = sequence(admitted);
    let legal = match (&advance.operation, to) {
        (OperationUpdate::Succeeded(_), Finalize) => from == Verify,
        (OperationUpdate::Failed(_), Finalize) => from == Cleanup && can_cleanup(admitted.kind),
        (OperationUpdate::Running | OperationUpdate::Pending, Cleanup) => {
            can_cleanup(admitted.kind)
                && normal.contains(&from)
                && !matches!(from, Admitted | Finalize)
        }
        (OperationUpdate::Running | OperationUpdate::Pending, phase) if phase != Finalize => {
            normal.windows(2).any(|edge| edge == [from, to])
                || (admitted.kind == MutationKind::Recover
                    && from == TakeoverFence
                    && to == Promote)
        }
        _ => false,
    };
    if !legal {
        return Err(precondition("Illegal storage phase transition"));
    }
    Ok(())
}

fn can_cleanup(kind: MutationKind) -> bool {
    matches!(
        kind,
        MutationKind::Create
            | MutationKind::Clone
            | MutationKind::CreateVm
            | MutationKind::Attach
            | MutationKind::Transfer
            | MutationKind::Recover
            | MutationKind::CreateSnapshot
    )
}

pub(super) fn sequence(admitted: &CommittedStep) -> Vec<StepPhase> {
    use MutationKind::*;
    use StepPhase::{
        Admitted, ApplyLimits, Capture, Copy, Demote, Fence, Finalize, Initialize, Map, Prepare,
        Promote, Remove, Verify,
    };

    let mut phases = vec![Admitted, Prepare];
    match admitted.kind {
        Create => phases.push(Initialize),
        Clone => phases.extend([Initialize, Copy]),
        Attach | Transfer | Recover => {
            if matches!(admitted.kind, Transfer | Recover)
                || admitted.transition.disks.iter().any(needs_fence)
            {
                phases.push(Fence);
            }
            phases.extend([Promote, Map, ApplyLimits]);
        }
        PromoteStorage => phases.extend([Fence, Promote, Map, ApplyLimits]),
        StopAttachment => {}
        CreateVm => {
            let disks = &admitted.transition.disks;
            if disks.iter().any(|disk| disk.old.is_none()) {
                phases.push(Initialize);
            }
            if disks.iter().any(needs_fence) {
                phases.push(Fence);
            }
            if !disks.is_empty() {
                phases.extend([Promote, Map, ApplyLimits]);
            }
        }
        Detach => {
            phases.push(Fence);
            if admitted.transition.disks.iter().any(|disk| {
                disk.old
                    .as_ref()
                    .and_then(super::DiskIdentity::diskless_primary)
                    .is_some()
            }) {
                phases.push(Demote);
            }
        }
        Grow => phases.push(StepPhase::Grow),
        Performance => phases.push(ApplyLimits),
        Delete => phases.extend([Fence, Remove]),
        Repair => phases.extend([Fence, Initialize, Copy]),
        CreateSnapshot => phases.push(Capture),
        DeleteSnapshot => phases.push(Remove),
    }
    phases.extend([Verify, Finalize]);
    phases
}

fn needs_fence(intent: &DiskIntent) -> bool {
    intent.old.as_ref().is_some_and(|old| {
        old.attachment != intent.intended.attachment
            && (old.attachment.is_some() || old.primary.is_some())
    })
}

/// Requirements are derived from the admitted operation and the command's
/// identities. A worker may add checks, but cannot omit required endpoints.
pub(super) fn declare_evidence(
    admitted: &CommittedStep,
    previous: &CommittedStep,
    transition: &mut StepTransition,
) -> Result<(), ApiError> {
    use StepPhase::*;

    if transition.phase == Demote {
        for disk in &mut transition.disks {
            disk.intended.primary = None;
        }
    }
    let mut required = Vec::new();
    for disk in &transition.disks {
        let membership = &disk.placement.members;
        let diskful = || {
            membership
                .iter()
                .filter(|member| member.record.backing.is_some())
        };
        let snapshot = admitted.snapshot.as_ref();
        let mut add = |kind: EvidenceKind, node: &NodeBoot, old: bool| {
            let binding = if old {
                disk.old.as_ref().unwrap_or(&disk.intended)
            } else {
                &disk.intended
            };
            required.push(EvidenceRequirement {
                binding: EvidenceBinding::Disk(binding.clone()),
                node: node.clone(),
                kind,
            });
        };

        match transition.phase {
            Verify
                if matches!(
                    admitted.kind,
                    MutationKind::Attach
                        | MutationKind::Transfer
                        | MutationKind::Recover
                        | MutationKind::PromoteStorage
                ) =>
            {
                let attachment = disk
                    .intended
                    .attachment
                    .as_ref()
                    .ok_or_else(|| precondition("VM presentation requires an attachment"))?;
                add(
                    EvidenceKind::VmDeviceReady(disk.placement.settings),
                    &attachment.compute,
                    false,
                );
            }
            Verify if admitted.kind == MutationKind::StopAttachment => {
                let attachment = disk
                    .intended
                    .attachment
                    .as_ref()
                    .ok_or_else(|| precondition("Stop requires the recorded attachment"))?;
                add(EvidenceKind::Unmapped, &attachment.compute, false);
            }
            Initialize if disk.old.is_none() => {
                for member in membership {
                    add(EvidenceKind::Initialized, &member.boot, false);
                }
            }
            Fence
                if matches!(
                    admitted.kind,
                    MutationKind::Delete
                        | MutationKind::Detach
                        | MutationKind::Recover
                        | MutationKind::PromoteStorage
                ) || needs_fence(disk) =>
            {
                for member in membership.iter().filter(|member| {
                    if admitted.kind == MutationKind::PromoteStorage
                        || (admitted.kind == MutationKind::Recover
                            && !diskless(disk, false)
                            && !diskless(disk, true)
                            && disk.placement.layout != cv_api::values::ReplicaLayout::Single)
                    {
                        return disk
                            .old
                            .as_ref()
                            .and_then(|old| old.primary.as_ref())
                            .is_none_or(|primary| primary.node != member.boot);
                    }
                    member.record.backing.is_some() || diskless(disk, true)
                }) {
                    add(EvidenceKind::Fence, &member.boot, true);
                }
            }
            Demote => {
                if disk
                    .old
                    .as_ref()
                    .and_then(super::DiskIdentity::diskless_primary)
                    .is_none()
                {
                    return Err(precondition("Missing outgoing diskless primary"));
                }
                for member in membership {
                    add(EvidenceKind::DisklessPrimaryExcluded, &member.boot, true);
                }
            }
            Promote => required.push(promotion_requirement(disk)?),
            Map | ApplyLimits => {
                if let Some(attachment) = &disk.intended.attachment {
                    let kind = if transition.phase == Map {
                        EvidenceKind::Mapped
                    } else {
                        EvidenceKind::LimitsApplied(disk.placement.settings)
                    };
                    add(kind, &attachment.compute, false);
                }
            }
            Grow => {
                let kind = EvidenceKind::GeometryApplied(disk.placement.settings);
                for member in diskful() {
                    add(kind.clone(), &member.boot, false);
                }
                if let Some(attachment) = &disk.intended.attachment {
                    add(kind, &attachment.compute, false);
                }
            }
            Capture => {
                let capture = snapshot.ok_or_else(|| precondition("Missing capture intent"))?;
                for member in diskful() {
                    add(
                        EvidenceKind::Captured {
                            uid: capture.uid,
                            barrier: capture.barrier_id,
                        },
                        &member.boot,
                        false,
                    );
                }
            }
            Copy => {
                let source = snapshot.ok_or_else(|| precondition("Missing clone source"))?;
                for member in diskful() {
                    add(EvidenceKind::Copied(source.uid), &member.boot, false);
                }
            }
            Verify
                if matches!(
                    admitted.kind,
                    MutationKind::Create | MutationKind::CreateVm | MutationKind::Clone
                ) =>
            {
                for member in membership {
                    add(EvidenceKind::HostObservation, &member.boot, false);
                }
            }
            Remove if admitted.kind == MutationKind::Delete => {
                for member in membership {
                    add(EvidenceKind::DiskRemoved, &member.boot, false);
                }
            }
            Remove | Cleanup
                if matches!(
                    admitted.kind,
                    MutationKind::DeleteSnapshot | MutationKind::CreateSnapshot
                ) =>
            {
                let snapshot = snapshot.ok_or_else(|| precondition("Missing snapshot intent"))?;
                let kind = EvidenceKind::SnapshotRemoved(snapshot.uid);
                if admitted.kind == MutationKind::CreateSnapshot {
                    for member in diskful() {
                        add(kind.clone(), &member.boot, false);
                    }
                }
                if let Some(record) = &previous.observed_snapshot {
                    for copy in &record.copies {
                        let node = membership
                            .iter()
                            .find(|member| member.boot.node_id == copy.node_id)
                            .map(|member| &member.boot)
                            .or_else(|| {
                                transition
                                    .required_evidence
                                    .iter()
                                    .find(|evidence| {
                                        evidence.node.node_id == copy.node_id
                                            && evidence.kind == kind
                                    })
                                    .map(|evidence| &evidence.node)
                            })
                            .ok_or_else(|| precondition("Snapshot copy endpoint is unavailable"))?;
                        add(kind.clone(), node, false);
                    }
                }
            }
            Cleanup => {
                if disk.old.is_none() {
                    for member in membership {
                        add(EvidenceKind::DiskRemoved, &member.boot, false);
                    }
                }
                if disk.intended.attachment.is_some() {
                    for member in membership
                        .iter()
                        .filter(|member| member.record.backing.is_some() || diskless(disk, false))
                    {
                        add(EvidenceKind::Fence, &member.boot, false);
                    }
                }
                if disk
                    .old
                    .as_ref()
                    .and_then(|old| old.attachment.as_ref())
                    .is_some()
                    && disk.old.as_ref() != Some(&disk.intended)
                {
                    for member in membership
                        .iter()
                        .filter(|member| member.record.backing.is_some() || diskless(disk, true))
                    {
                        add(EvidenceKind::Fence, &member.boot, true);
                    }
                }
            }
            _ => {}
        }
    }

    if let Some(vm) = &previous.vm {
        let kind = match transition.phase {
            StepPhase::Verify => Some(EvidenceKind::VmReady),
            StepPhase::Cleanup => Some(EvidenceKind::VmRemoved),
            _ => None,
        };
        if let Some(kind) = kind {
            required.push(EvidenceRequirement {
                binding: EvidenceBinding::Vm { vm_uid: vm.uid },
                node: vm.compute.clone(),
                kind,
            });
        }
    }
    for evidence in required {
        if !transition.required_evidence.contains(&evidence) {
            transition.required_evidence.push(evidence);
        }
    }
    Ok(())
}

pub(super) fn promotion_requirement(disk: &DiskIntent) -> Result<EvidenceRequirement, ApiError> {
    let primary = disk
        .intended
        .primary
        .as_ref()
        .ok_or_else(|| precondition("Promotion requires a committed primary candidate"))?;
    let eligible = if diskless(disk, false) {
        disk.intended
            .attachment
            .as_ref()
            .is_some_and(|attachment| attachment.compute == primary.node)
    } else {
        disk.placement
            .members
            .iter()
            .any(|member| member.record.backing.is_some() && member.boot == primary.node)
    };
    if !eligible {
        return Err(precondition("Primary candidate is outside the placement"));
    }
    Ok(EvidenceRequirement {
        binding: EvidenceBinding::Disk(disk.intended.clone()),
        node: primary.node.clone(),
        kind: EvidenceKind::Promoted,
    })
}

fn diskless(intent: &DiskIntent, old: bool) -> bool {
    let attachment = if old {
        intent.old.as_ref().and_then(|old| old.attachment.as_ref())
    } else {
        intent.intended.attachment.as_ref()
    };
    attachment.is_some_and(|attachment| attachment.method == AttachMethod::DrbdDiskless)
}

pub(super) fn validate_receipts(
    previous: &CommittedStep,
    claim_id: Uuid,
    advance: &StepAdvance,
    lifecycle: bool,
) -> Result<(), ApiError> {
    let required = &previous.transition.required_evidence;
    let aborting = advance.transition.phase == StepPhase::Cleanup;
    let receipts = &advance.receipts;
    for (index, receipt) in receipts.iter().enumerate() {
        if receipt.claim_id != claim_id
            || receipt.operation_id != previous.operation_id
            || receipt.step_id != previous.step_id
            || receipt.proof.is_null()
            || !required.contains(&receipt.evidence)
            || receipts[..index]
                .iter()
                .any(|other| other.evidence == receipt.evidence)
            || !receipt_valid(previous, receipt, aborting, lifecycle)
        {
            return Err(precondition("Receipt does not match the committed step"));
        }
    }
    let complete = if aborting && !required.is_empty() {
        receipts
            .iter()
            .any(|receipt| receipt.outcome == ReceiptOutcome::Failed)
    } else {
        receipts.len() == required.len()
    };
    if !complete {
        return Err(precondition(
            "Required storage transition evidence is missing",
        ));
    }
    Ok(())
}

fn receipt_valid(
    previous: &CommittedStep,
    receipt: &StepReceipt,
    aborting: bool,
    lifecycle: bool,
) -> bool {
    if receipt.outcome == ReceiptOutcome::Failed {
        return aborting;
    }
    match receipt.evidence.kind {
        EvidenceKind::Promoted if !lifecycle => promotion_valid(previous, receipt),
        EvidenceKind::Fence => {
            let EvidenceBinding::Disk(binding) = &receipt.evidence.binding else {
                return false;
            };
            serde_json::from_value::<FenceProof>(receipt.proof.clone()).is_ok_and(|proof| {
                proof.durable
                    && proof.access_closed
                    && proof.revoked_through == binding.attachment_generation
            })
        }
        EvidenceKind::PrimaryBootFenced => {
            let EvidenceBinding::Disk(binding) = &receipt.evidence.binding else {
                return false;
            };
            binding.primary.is_some()
                && serde_json::from_value::<PrimaryBootFenceProof>(receipt.proof.clone()).is_ok_and(
                    |proof| {
                        proof.durable
                            && proof.access_closed
                            && proof.non_serving
                            && proof.fenced_epoch == binding.primary_epoch
                    },
                )
        }
        EvidenceKind::DisklessPrimaryExcluded => serde_json::from_value::<DisklessDemotionProof>(
            receipt.proof.clone(),
        )
        .is_ok_and(|proof| {
            proof.peer_disconnected
                && proof.reconnect_blocked_durably
                && proof.storage_membership_unchanged
                && proof.storage_quorum
                && proof.last_member_quorum_excluded
        }),
        EvidenceKind::DiskRemoved | EvidenceKind::SnapshotRemoved(_) | EvidenceKind::VmRemoved => {
            receipt
                .proof
                .get("object_absent")
                .and_then(serde_json::Value::as_bool)
                == Some(true)
        }
        _ => {
            receipt
                .proof
                .get("verified")
                .and_then(serde_json::Value::as_bool)
                == Some(true)
        }
    }
}

fn promotion_valid(step: &CommittedStep, receipt: &StepReceipt) -> bool {
    use crate::fabric::{StorageObservation, StorageReceipt};

    let EvidenceBinding::Disk(identity) = &receipt.evidence.binding else {
        return false;
    };
    let Some(primary) = &identity.primary else {
        return false;
    };
    let Ok(kernel) = serde_json::from_value::<StorageReceipt>(receipt.proof.clone()) else {
        return false;
    };
    if kernel.operation != receipt.operation_id
        || kernel.step != receipt.step_id
        || kernel.binding.disk_uid != identity.uid
        || kernel.binding.membership_revision != identity.membership_revision
        || kernel.binding.attachment_generation != identity.attachment_generation
        || kernel.binding.primary_epoch != primary.epoch
        || identity.primary_epoch != primary.epoch
        || kernel.binding.recipient != primary.node
        || receipt.evidence.node != primary.node
    {
        return false;
    }
    let StorageObservation::Drbd(state) = kernel.observation else {
        return false;
    };
    if !state.primary
        || !state.quorum
        || state.io_suspended
        || state.local_node_id.is_none()
        || state.peers.iter().any(|peer| peer.primary)
    {
        return false;
    }
    if identity.diskless_primary().is_none() {
        return state.local_disk_state == "UpToDate";
    }
    let Some(intent) = step
        .transition
        .disks
        .iter()
        .find(|disk| disk.intended.uid == identity.uid)
    else {
        return false;
    };
    let peers: std::collections::BTreeSet<_> =
        state.peers.iter().map(|peer| peer.node_id).collect();
    let diskful = intent
        .placement
        .members
        .iter()
        .filter(|entry| entry.record.backing.is_some())
        .count();
    state.local_disk_state == "Diskless"
        && !state.local_node_id.is_some_and(|id| peers.contains(&id))
        && peers.len() == state.peers.len()
        && state.peers.len() == intent.placement.members.len()
        && state.peers.iter().all(|peer| {
            peer.connected && matches!(peer.disk_state.as_str(), "UpToDate" | "Diskless")
        })
        && state
            .peers
            .iter()
            .filter(|peer| peer.disk_state == "UpToDate")
            .count()
            == diskful
}

#[cfg(test)]
mod tests;
