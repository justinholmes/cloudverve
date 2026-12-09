//! Exact command intent and positive receipts for each leased online effect.

use std::{collections::BTreeSet, sync::Arc};

use cv_api::{
    values::{AttachMethod, ReplicaLayout},
    ApiError, MutationPlan,
};
use cv_iam::{ResourceKind, ResourceName};
use serde::{Deserialize, Serialize};
use tonic::Status;

use super::OnlineTransport;
use crate::{
    fabric::{
        CommandBinding, IntentAuthority, StorageAction, StorageCommand, StorageFabric,
        StorageFailure, StorageReceipt,
    },
    lifecycle::dispatch_key,
    operation::{
        journal_key, lock_key, step_key, CommittedStep, EvidenceBinding, EvidenceKind,
        EvidenceRequirement, Journal, MutationKind, StepPhase, StepReceipt, WorkerClaim,
    },
    repo::{conflict, precondition, unix_ms, Draft},
    StorageRepo,
};

/// Controller-side authority for the node's authenticated intent checks.
pub struct OnlineIntentAuthority {
    pub repo: Arc<StorageRepo>,
    pub other: Arc<dyn IntentAuthority>,
}

#[tonic::async_trait]
impl IntentAuthority for OnlineIntentAuthority {
    async fn validate(&self, command: &StorageCommand) -> Result<(), Status> {
        if command.worker_claim_id.is_some() {
            return self
                .repo
                .authorize_online_effect(command)
                .await
                .map_err(to_status);
        }
        let current = self
            .repo
            .current_step(&command.operation)
            .await
            .map_err(to_status)?;
        if current.step_id != command.step
            || (matches!(current.kind, MutationKind::Grow | MutationKind::Performance)
                && effect_phase(current.transition.phase))
        {
            return Err(Status::permission_denied(
                "storage command has no current worker claim",
            ));
        }
        self.other.validate(command).await
    }
}

pub(crate) fn to_status(error: ApiError) -> Status {
    match error {
        ApiError::Unavailable(_) | ApiError::Internal(_) => {
            Status::unavailable("storage intent is unavailable")
        }
        _ => Status::permission_denied("storage command is not authorized"),
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Effects {
    pub commands: Vec<StorageCommand>,
    pub completed: Vec<StorageReceipt>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    legacy: BTreeSet<usize>,
}

impl Effects {
    fn runnable(&self) -> impl Iterator<Item = (usize, &StorageCommand)> {
        // Stages on the same disk may rely on earlier stages. Within a
        // stage, commands on different nodes have independent postconditions.
        self.commands.iter().enumerate().filter(|(index, command)| {
            !self.legacy.range(..=*index).any(|failed| {
                let prior = &self.commands[*failed];
                prior.binding.disk_uid == command.binding.disk_uid
                    && (prior.binding.recipient == command.binding.recipient
                        || effect_rank(&prior.action) != effect_rank(&command.action))
            })
        })
    }

    fn completed_commands(&self) -> impl Iterator<Item = &StorageCommand> {
        self.runnable()
            .take(self.completed.len())
            .map(|(_, command)| command)
    }

    fn next(&self) -> Option<(usize, &StorageCommand)> {
        self.runnable().nth(self.completed.len())
    }
}

impl StorageRepo {
    /// Check the currently authorized online command at the node's intent
    /// boundary. Mutations match the next unfinished effect. Read-only
    /// checks match committed postconditions under the same worker lease.
    pub async fn authorize_online_effect(&self, command: &StorageCommand) -> Result<(), ApiError> {
        if !ResourceName::parse(&command.operation)
            .is_ok_and(|name| name.kind() == ResourceKind::Operation)
            || crate::operation::validate_step_id(&command.step).is_err()
        {
            return Err(conflict());
        }
        let mut draft = Draft::new(&*self.store);
        let journal: Journal = draft.require(&journal_key(&command.operation)).await?;
        let lock = draft.entry(&lock_key_path(&command.operation)).await?;
        if journal.done
            || journal.step != command.step
            || lock.as_ref().is_none_or(|lock| {
                lock.lease.is_none()
                    || command
                        .worker_claim_id
                        .is_none_or(|id| lock.value != id.as_bytes())
            })
            || command.deadline_unix_ms <= unix_ms()?
        {
            return Err(conflict());
        }
        self.fence_submitter(&mut draft, &journal).await?;
        let current: CommittedStep = draft
            .require(&step_key(&command.operation, &command.step))
            .await?;
        let mut candidate = command.clone();
        candidate.deadline_unix_ms = 0;
        candidate.worker_claim_id = None;
        let authorized = if current.transition.phase == StepPhase::Verify {
            verify_commands(&mut draft, &current)
                .await?
                .contains(&candidate)
        } else {
            let effects: Effects = draft
                .require(&key(&command.operation, &command.step))
                .await?;
            validate_plan(&current, &effects.commands)?;
            validate_order(&effects.commands)?;
            match &candidate.action {
                StorageAction::ObserveOnline(action) if action.is_online_postcondition() => {
                    candidate.action = *action.clone();
                    effects.completed_commands().any(|done| done == &candidate)
                }
                _ => matches_next(&effects, command),
            }
        };
        if !authorized {
            return Err(precondition(
                "Storage command differs from the next committed effect",
            ));
        }
        crate::replication::validate_command(&mut draft, command).await?;
        draft
            .compares
            .push(cv_meta::Compare::BeforeDeadline(command.deadline_unix_ms));
        if !draft.validate().await? {
            return Err(conflict());
        }
        Ok(())
    }

    /// Execute the declared effects for a lifecycle phase over the authenticated
    /// storage fabric. Only the fabric response is eligible for checkpointing.
    pub async fn execute_node_effects(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
        commands: Vec<StorageCommand>,
        fabric: &StorageFabric,
    ) -> Result<Vec<StorageReceipt>, ApiError> {
        if !matches!(
            step.transition.phase,
            StepPhase::Promote | StepPhase::ApplyLimits
        ) {
            return Err(pending());
        }
        let effects = self
            .online_effects(claim, step, Some(commands))
            .await?
            .ok_or_else(pending)?;
        self.dispatch_effects(claim, effects, fabric).await
    }

    pub(super) async fn dispatch_effects(
        &self,
        claim: &WorkerClaim,
        effects: Effects,
        transport: &dyn OnlineTransport,
    ) -> Result<Vec<StorageReceipt>, ApiError> {
        let mut effects = effects;
        for command in effects.completed_commands() {
            if command.action.is_online_postcondition() {
                self.execute_online_command(claim, &mut probe(command.clone()), transport)
                    .await?
                    .map_err(StorageFailure::worker_error)?;
            }
        }
        while let Some((index, mut command)) = effects
            .next()
            .map(|(index, command)| (index, command.clone()))
        {
            let receipt = match self
                .execute_online_command(claim, &mut command, transport)
                .await?
            {
                Ok(receipt) => receipt,
                Err(failure @ StorageFailure::LegacyDrbdJournal) => {
                    self.record_online_effect(claim, &command, Err(failure))
                        .await?;
                    effects.legacy.insert(index);
                    continue;
                }
                Err(failure) => return Err(failure.worker_error()),
            };
            self.record_online_effect(claim, &command, Ok(receipt.clone()))
                .await?;
            effects.completed.push(receipt);
        }
        if effects.legacy.is_empty() {
            Ok(effects.completed)
        } else {
            Err(StorageFailure::LegacyDrbdJournal.worker_error())
        }
    }

    pub(super) async fn verify_online_change(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
        transport: &dyn OnlineTransport,
    ) -> Result<(), ApiError> {
        let mut draft = Draft::new(&*self.store);
        let (journal, current) = self.load_claimed_step(&mut draft, claim).await?;
        if current.step_id != step.step_id {
            return Err(conflict());
        }
        self.fence_submitter(&mut draft, &journal).await?;
        for mut command in verify_commands(&mut draft, &current).await? {
            self.execute_online_command(claim, &mut command, transport)
                .await?
                .map_err(StorageFailure::worker_error)?;
        }
        Ok(())
    }

    async fn execute_online_command(
        &self,
        claim: &WorkerClaim,
        command: &mut StorageCommand,
        transport: &dyn OnlineTransport,
    ) -> Result<Result<StorageReceipt, StorageFailure>, ApiError> {
        self.renew_claim(claim).await?;
        command.deadline_unix_ms = unix_ms()?.checked_add(15_000).ok_or_else(pending)?;
        command.worker_claim_id = Some(claim.id());
        self.authorize_online_effect(command).await?;
        if matches!(command.action, StorageAction::Map(_)) {
            self.authorize_dispatch(claim, command).await?;
        }
        let result = transport.execute(command.clone()).await;
        if let Some(failure) = result.as_ref().err().and_then(StorageFailure::from_status) {
            return Ok(Err(failure));
        }
        match result {
            Ok(receipt) if receipt.matches(command) => Ok(Ok(receipt)),
            _ if self
                .reissue_step(claim, &command.step, &command.binding.recipient.node_id)
                .await
                .is_ok() =>
            {
                Err(ApiError::Aborted(
                    "Storage step was reissued after a node reboot".into(),
                ))
            }
            _ => Err(pending()),
        }
    }

    pub(super) async fn online_effects(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
        planned: Option<Vec<StorageCommand>>,
    ) -> Result<Option<Effects>, ApiError> {
        let mut draft = Draft::new(&*self.store);
        let (journal, current) = self.load_claimed_step(&mut draft, claim).await?;
        if current.step_id != step.step_id {
            return Err(conflict());
        }
        self.fence_submitter(&mut draft, &journal).await?;
        let key = key(&step.operation_id, &step.step_id);
        let stored: Option<Effects> = draft.read(&key).await?;
        if let Some(stored) = stored {
            if planned.is_some_and(|plan| plan != stored.commands) {
                return Err(precondition("A different effect plan is already committed"));
            }
            return Ok(Some(stored));
        }
        let Some(commands) = planned else {
            return Ok(None);
        };
        validate_plan(&current, &commands)?;
        validate_order(&commands)?;
        for command in &commands {
            crate::replication::validate_command(&mut draft, command).await?;
        }
        let effects = Effects {
            commands,
            completed: Vec::new(),
            legacy: BTreeSet::new(),
        };
        draft.put(&key, &effects)?;
        self.commit_effect_draft(draft).await?;
        Ok(Some(effects))
    }

    async fn record_online_effect(
        &self,
        claim: &WorkerClaim,
        command: &StorageCommand,
        outcome: Result<StorageReceipt, StorageFailure>,
    ) -> Result<(), ApiError> {
        let mut draft = Draft::new(&*self.store);
        let (journal, current) = self.load_claimed_step(&mut draft, claim).await?;
        if current.step_id != command.step
            || command.worker_claim_id != Some(claim.id())
            || !match &outcome {
                Ok(receipt) => receipt.matches(command),
                Err(failure) => *failure == StorageFailure::LegacyDrbdJournal,
            }
        {
            return Err(conflict());
        }
        self.fence_submitter(&mut draft, &journal).await?;
        let key = key(&command.operation, &command.step);
        let mut effects: Effects = draft.require(&key).await?;
        let index = next_index(&effects, command).ok_or_else(conflict)?;
        match outcome {
            Ok(receipt) => effects.completed.push(receipt),
            Err(_) => {
                effects.legacy.insert(index);
            }
        }
        draft
            .compares
            .push(cv_meta::Compare::BeforeDeadline(command.deadline_unix_ms));
        draft.put(&key, &effects)?;
        if matches!(command.action, StorageAction::Map(_)) {
            let dispatch = dispatch_key(&command.operation);
            draft.entry(&dispatch).await?;
            draft.delete(&dispatch);
        }
        self.commit_effect_draft(draft).await
    }

    async fn commit_effect_draft(&self, draft: Draft<'_>) -> Result<(), ApiError> {
        let plan = draft.finish(MutationPlan {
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
}

fn probe(mut command: StorageCommand) -> StorageCommand {
    command.action = StorageAction::ObserveOnline(Box::new(command.action));
    command
}

/// Verify checks the endpoints from the effect phase that just completed.
/// The Verify step itself carries no receipt requirements.
pub(crate) async fn verify_effect_step(
    draft: &mut Draft<'_>,
    step: &CommittedStep,
) -> Result<Option<CommittedStep>, ApiError> {
    let phase = match (step.transition.phase, step.kind) {
        (StepPhase::Verify, MutationKind::Grow) => StepPhase::Grow,
        (StepPhase::Verify, MutationKind::Performance)
            if step
                .transition
                .disks
                .iter()
                .any(|disk| disk.intended.attachment.is_some()) =>
        {
            StepPhase::ApplyLimits
        }
        _ => return Ok(None),
    };
    let parent = &step.receipts.first().ok_or_else(pending)?.step_id;
    let effect: CommittedStep = draft.require(&step_key(&step.operation_id, parent)).await?;
    if effect.transition.phase != phase || effect.transition.disks != step.transition.disks {
        return Err(pending());
    }
    Ok(Some(effect))
}

async fn verify_commands(
    draft: &mut Draft<'_>,
    step: &CommittedStep,
) -> Result<Vec<StorageCommand>, ApiError> {
    use StorageAction as A;
    let [intent] = step.transition.disks.as_slice() else {
        return Err(pending());
    };
    let mut commands = match step.kind {
        MutationKind::Grow => {
            let grow = verify_effect_step(draft, step).await?.ok_or_else(pending)?;
            let effects: Effects = draft
                .require(&key(&step.operation_id, &grow.step_id))
                .await?;
            validate_plan(&grow, &effects.commands)?;
            effects
                .commands
                .into_iter()
                .filter(|command| {
                    matches!(
                        command.action,
                        A::GrowBacking(_)
                            | A::ResizeDrbd(_)
                            | A::ResizeExport(_)
                            | A::GrowMapping(_)
                    )
                })
                .collect()
        }
        MutationKind::Performance => Vec::new(),
        _ => return Err(pending()),
    };
    if let Some(attachment) = &intent.intended.attachment {
        let settings = intent.placement.settings;
        let visible_bytes = settings.size_gib.checked_mul(1 << 30).ok_or_else(pending)?;
        for action in [
            A::SetLimits(settings.limits),
            A::NotifyResize {
                vm_uid: attachment.vm_uid,
                visible_bytes,
            },
        ] {
            commands.push(StorageCommand {
                operation: step.operation_id.clone(),
                step: step.step_id.clone(),
                effect_step_id: None,
                node_effect_id: None,
                binding: CommandBinding {
                    disk_uid: intent.intended.uid,
                    membership_revision: intent.intended.membership_revision,
                    attachment_generation: intent.intended.attachment_generation,
                    primary_epoch: intent.intended.primary_epoch,
                    recipient: attachment.compute.clone(),
                },
                deadline_unix_ms: 0,
                worker_claim_id: None,
                action,
            });
        }
    }
    Ok(commands
        .into_iter()
        .map(|mut command| {
            command.step.clone_from(&step.step_id);
            command.effect_step_id = None;
            probe(command)
        })
        .collect())
}

fn effect_phase(phase: StepPhase) -> bool {
    matches!(
        phase,
        StepPhase::Grow | StepPhase::ApplyLimits | StepPhase::Promote
    )
}

fn pending() -> ApiError {
    precondition("Storage node effects are still pending")
}

fn effect_binding(requirement: &EvidenceRequirement) -> Option<CommandBinding> {
    let EvidenceBinding::Disk(identity) = &requirement.binding else {
        return None;
    };
    Some(CommandBinding {
        disk_uid: identity.uid,
        membership_revision: identity.membership_revision,
        attachment_generation: identity.attachment_generation,
        primary_epoch: identity.primary_epoch,
        recipient: requirement.node.clone(),
    })
}

fn validate_plan(step: &CommittedStep, commands: &[StorageCommand]) -> Result<(), ApiError> {
    use StorageAction as A;
    let required = &step.transition.required_evidence;
    if !effect_phase(step.transition.phase)
        || commands.iter().enumerate().any(|(index, command)| {
            let allowed_action = match step.transition.phase {
                StepPhase::Promote => matches!(
                    command.action,
                    A::AdjustDrbd(_) | A::Promote(_) | A::Export(_) | A::ExportPath { .. }
                ),
                StepPhase::ApplyLimits => matches!(
                    command.action,
                    A::Map(_) | A::SetLimits(_) | A::PresentVm { .. }
                ),
                StepPhase::Grow => matches!(
                    command.action,
                    A::AdjustDrbd(_)
                        | A::CheckGrow(_)
                        | A::GrowBacking(_)
                        | A::ResizeDrbd(_)
                        | A::Export(_)
                        | A::ExportPath { .. }
                        | A::ResizeExport(_)
                        | A::ReconnectGrowNvme(_)
                        | A::Map(_)
                        | A::SetLimits(_)
                        | A::PresentVm { .. }
                        | A::GrowMapping(_)
                        | A::NotifyResize { .. }
                ),
                _ => false,
            };
            !allowed_action
                || command.operation != step.operation_id
                || command.step != step.step_id
                || command.effect_step_id() != step.effect_step_id()
                || command.worker_claim_id.is_some()
                || command.deadline_unix_ms != 0
                || !required
                    .iter()
                    .any(|evidence| effect_binding(evidence).as_ref() == Some(&command.binding))
                || commands[..index].iter().any(|other| {
                    other.binding == command.binding && other.action.name() == command.action.name()
                })
        })
    {
        return Err(pending());
    }
    for evidence in required {
        let binding = effect_binding(evidence).ok_or_else(pending)?;
        let intent = step.transition.disks.iter().find(|disk| {
            matches!(&evidence.binding, EvidenceBinding::Disk(identity) if *identity == disk.intended)
        }).ok_or_else(pending)?;
        let commands = commands.iter().filter(|c| c.binding == binding);
        let has = |action| commands.clone().any(|c| c.action.name() == action);
        let covered = match evidence.kind {
            EvidenceKind::Promoted => intent.intended.primary.as_ref().is_some_and(|primary| {
                primary.node == evidence.node
                    && primary.epoch == binding.primary_epoch
                    && has("promote")
            }),
            EvidenceKind::LimitsApplied(settings) => {
                settings == intent.placement.settings
                    && intent
                        .intended
                        .attachment
                        .as_ref()
                        .is_some_and(|a| a.compute == evidence.node)
                    && commands
                        .clone()
                        .any(|c| c.action == A::SetLimits(settings.limits))
            }
            EvidenceKind::GeometryApplied(settings) if settings == intent.placement.settings => {
                let storage =
                    intent.placement.members.iter().any(|member| {
                        member.boot == evidence.node && member.record.backing.is_some()
                    });
                let consumer = intent.intended.attachment.as_ref();
                let nvme = consumer.is_some_and(|a| a.method == AttachMethod::NvmeTcp);
                let compute = consumer.is_some_and(|a| a.compute == evidence.node);
                (storage || compute)
                    && (!storage
                        || (has("check-grow")
                            && has("grow-backing")
                            && (intent.placement.layout == ReplicaLayout::Single
                                || has("resize-drbd"))
                            && (!nvme || has("resize-export"))))
                    && (!compute || (has("grow-mapping") && has("notify-resize")))
            }
            _ => false,
        };
        if !covered {
            return Err(pending());
        }
    }
    Ok(())
}

fn effect_rank(action: &StorageAction) -> u8 {
    use StorageAction as A;
    match action {
        A::AdjustDrbd(_) => 0,
        A::Promote(_) | A::CheckGrow(_) => 1,
        A::GrowBacking(_) => 2,
        A::ResizeDrbd(grow) if grow.initiate => 3,
        A::ResizeDrbd(_) => 4,
        A::ResizeExport(_) | A::Export(_) | A::ExportPath { .. } => 5,
        A::Map(_) | A::ReconnectGrowNvme(_) => 6,
        A::GrowMapping(_) => 7,
        A::SetLimits(_) => 8,
        A::PresentVm { .. } => 9,
        A::NotifyResize { .. } => 10,
        _ => u8::MAX,
    }
}

fn validate_order(commands: &[StorageCommand]) -> Result<(), ApiError> {
    let mut ranks = std::collections::BTreeMap::new();
    for command in commands {
        let rank = effect_rank(&command.action);
        if ranks
            .insert(command.binding.disk_uid, rank)
            .is_some_and(|prior| prior > rank)
        {
            return Err(precondition("Storage effects are out of order"));
        }
    }
    Ok(())
}

pub(crate) async fn require_completion(
    draft: &mut Draft<'_>,
    step: &CommittedStep,
    receipts: &mut [StepReceipt],
    cleanup: bool,
) -> Result<(), ApiError> {
    if !effect_phase(step.transition.phase) {
        return Ok(());
    }
    if cleanup {
        if receipts.iter().any(|receipt| {
            receipt.evidence.kind == EvidenceKind::Promoted
                && receipt.outcome == crate::operation::ReceiptOutcome::Verified
        }) {
            return Err(pending());
        }
        return Ok(());
    }
    let effects: Effects = draft
        .read(&key(&step.operation_id, &step.step_id))
        .await?
        .ok_or_else(pending)?;
    validate_plan(step, &effects.commands)?;
    if !effects.legacy.is_empty()
        || effects.commands.len() != effects.completed.len()
        || !effects
            .commands
            .iter()
            .zip(&effects.completed)
            .all(|(command, receipt)| receipt.matches(command))
    {
        return Err(pending());
    }
    for receipt in receipts
        .iter_mut()
        .filter(|receipt| receipt.evidence.kind == EvidenceKind::Promoted)
    {
        let binding = effect_binding(&receipt.evidence).ok_or_else(pending)?;
        let kernel = effects
            .commands
            .iter()
            .zip(&effects.completed)
            .find_map(|(command, node)| {
                (command.binding == binding && matches!(command.action, StorageAction::Promote(_)))
                    .then_some(node)
            })
            .ok_or_else(pending)?;
        let asserted = serde_json::from_value::<StorageReceipt>(receipt.proof.clone());
        if !asserted.is_ok_and(|asserted| asserted == *kernel) {
            return Err(precondition(
                "Promotion receipt differs from the journaled node observation",
            ));
        }
        // Keep the journal's observation, never the incoming JSON.
        receipt.proof = serde_json::to_value(kernel).map_err(|_| pending())?;
    }
    Ok(())
}

fn matches_next(effects: &Effects, command: &StorageCommand) -> bool {
    next_index(effects, command).is_some()
}

fn next_index(effects: &Effects, command: &StorageCommand) -> Option<usize> {
    let (index, expected) = effects.next()?;
    let mut candidate = command.clone();
    candidate.deadline_unix_ms = 0;
    candidate.worker_claim_id = None;
    (&candidate == expected).then_some(index)
}

fn lock_key_path(operation: &str) -> String {
    String::from_utf8(lock_key(operation)).expect("storage keys are UTF-8")
}

fn key(operation: &str, step: &str) -> String {
    format!("/storage/online-effects/{operation}/{step}")
}
