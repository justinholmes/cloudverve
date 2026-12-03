//! Fence a superseded primary boot before resuming a serving phase.

use cv_api::{ApiError, OperationUpdate};

use super::{
    phases, step_key, CommittedStep, EvidenceBinding, EvidenceKind, EvidenceRequirement,
    MutationKind, PrimaryRecovery, StepAdvance, StepPhase, StepReissue,
};
use crate::repo::{internal, precondition, Draft};

pub(super) fn requires_current_primary(step: &CommittedStep) -> bool {
    use StepPhase::*;
    matches!(step.transition.phase, Map | ApplyLimits | Grow | Capture)
        || (step.transition.phase == Verify
            && matches!(
                step.kind,
                MutationKind::Attach
                    | MutationKind::Transfer
                    | MutationKind::Recover
                    | MutationKind::PromoteStorage
                    | MutationKind::CreateVm
                    | MutationKind::Grow
                    | MutationKind::Performance
                    | MutationKind::CreateSnapshot
            ))
}

/// Replay Map and QoS when promotion interrupts attachment convergence. Other
/// operations resume their interrupted phase. Retain each saved effect ID.
pub(super) async fn resume_steps(
    draft: &mut Draft<'_>,
    admitted: &CommittedStep,
    current: &CommittedStep,
) -> Result<Vec<String>, ApiError> {
    use StepPhase::*;
    let mut saved = vec![current.step_id.clone()];
    let attachment_work = phases::sequence(admitted).contains(&Promote);
    let preceding: &[StepPhase] = match (current.transition.phase, current.kind) {
        (Verify, _) if attachment_work => &[ApplyLimits, Map],
        (ApplyLimits, _) if attachment_work => &[Map],
        (Verify, MutationKind::Performance) => &[ApplyLimits],
        (Verify, MutationKind::Grow) => &[Grow],
        (Verify, MutationKind::CreateSnapshot) => &[Capture],
        _ => &[],
    };
    let mut step = current.clone();
    for &expected in preceding {
        let parent = &step.receipts.first().ok_or_else(internal)?.step_id;
        step = draft
            .require(&step_key(&current.operation_id, parent))
            .await?;
        if step.transition.phase != expected {
            return Err(internal());
        }
        saved.push(step.step_id.clone());
    }
    saved.reverse();
    if let Some(recovery) = &current.primary_recovery {
        saved.extend(recovery.resume_steps.iter().cloned());
    }
    Ok(saved)
}

pub(super) fn fence_requirements(
    step: &CommittedStep,
) -> Result<Vec<EvidenceRequirement>, ApiError> {
    let recovery = step.primary_recovery.as_ref().ok_or_else(internal)?;
    recovery
        .outgoing
        .iter()
        .map(|(&uid, outgoing)| {
            let target = step
                .transition
                .disks
                .iter()
                .find(|disk| disk.intended.uid == uid)
                .and_then(|disk| disk.intended.primary.as_ref())
                .ok_or_else(internal)?;
            Ok(EvidenceRequirement {
                binding: EvidenceBinding::Disk(outgoing.clone()),
                node: target.node.clone(),
                kind: EvidenceKind::PrimaryBootFenced,
            })
        })
        .collect()
}

#[derive(Default)]
pub(super) struct Continuation {
    pub reissue: Option<StepReissue>,
    pub recovery: Option<PrimaryRecovery>,
}

pub(super) async fn next_step(
    draft: &mut Draft<'_>,
    admitted: &CommittedStep,
    previous: &CommittedStep,
    advance: &mut StepAdvance,
) -> Result<Continuation, ApiError> {
    let Some(mut recovery) = previous
        .primary_recovery
        .clone()
        .filter(|_| advance.transition.phase != StepPhase::Cleanup)
    else {
        phases::validate_edge(admitted, previous, advance)?;
        phases::declare_evidence(admitted, previous, &mut advance.transition)?;
        return Ok(Continuation::default());
    };
    if !matches!(
        advance.operation,
        OperationUpdate::Running | OperationUpdate::Pending
    ) || advance.transition.disks != previous.transition.disks
    {
        return Err(precondition(
            "Primary recovery must retain its committed intent",
        ));
    }
    if previous.transition.phase == StepPhase::Fence {
        if advance.transition.phase != StepPhase::Promote {
            return Err(precondition("Illegal primary recovery phase transition"));
        }
        advance.transition.required_evidence = previous
            .transition
            .disks
            .iter()
            .filter(|disk| recovery.outgoing.contains_key(&disk.intended.uid))
            .map(phases::promotion_requirement)
            .collect::<Result<_, _>>()?;
        return Ok(Continuation {
            reissue: None,
            recovery: Some(recovery),
        });
    }

    let saved_id = recovery.resume_steps.first().ok_or_else(internal)?;
    let saved: CommittedStep = draft
        .require(&step_key(&previous.operation_id, saved_id))
        .await?;
    if advance.transition.phase != saved.transition.phase {
        return Err(precondition("Illegal primary recovery phase transition"));
    }
    for evidence in &saved.transition.required_evidence {
        let rebound = resume_evidence(evidence.clone(), &saved, previous)?;
        if !advance.transition.required_evidence.contains(&rebound) {
            advance.transition.required_evidence.push(rebound);
        }
    }
    phases::declare_evidence(admitted, previous, &mut advance.transition)?;
    let effect_step_id = saved.effect_step_id().into();
    recovery.resume_steps.remove(0);
    Ok(Continuation {
        reissue: Some(StepReissue {
            previous_step_id: saved.step_id,
            effect_step_id,
        }),
        recovery: (!recovery.resume_steps.is_empty()).then_some(recovery),
    })
}

fn resume_evidence(
    mut evidence: EvidenceRequirement,
    saved: &CommittedStep,
    current: &CommittedStep,
) -> Result<EvidenceRequirement, ApiError> {
    match &mut evidence.binding {
        EvidenceBinding::Disk(binding) => {
            let prior = saved
                .transition
                .disks
                .iter()
                .find(|disk| disk.intended.uid == binding.uid)
                .ok_or_else(internal)?;
            let current = current
                .transition
                .disks
                .iter()
                .find(|disk| disk.intended.uid == binding.uid)
                .ok_or_else(internal)?;
            if *binding == prior.intended {
                binding.clone_from(&current.intended);
            }
            let node_id = &evidence.node.node_id;
            let compute = binding
                .attachment
                .as_ref()
                .filter(|attachment| attachment.compute.node_id == *node_id)
                .map(|attachment| &attachment.compute);
            let replica = current
                .placement
                .members
                .iter()
                .find(|member| member.boot.node_id == *node_id)
                .map(|member| &member.boot);
            if let Some(node) = compute.or(replica) {
                evidence.node.clone_from(node);
            }
        }
        EvidenceBinding::Vm { vm_uid } => {
            let vm = current
                .vm
                .as_ref()
                .filter(|vm| vm.uid == *vm_uid)
                .ok_or_else(internal)?;
            evidence.node.clone_from(&vm.compute);
        }
    }
    Ok(evidence)
}
