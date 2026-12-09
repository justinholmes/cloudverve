//! Reconcile excluded objects independently of the disk's current operation.

use std::{future::poll_fn, sync::OnceLock, time::Duration};

use cv_meta::{Revision, WatchEvent, WatchStream};
use tokio::{runtime::Handle, sync::Mutex, task::JoinHandle, time};

use super::*;
use crate::{
    fabric::{CommandBinding, StorageCommand},
    lifecycle::{command_digest, reserve_target_generation, TargetMode, COMMAND_MS},
    operation::{journal_key, step_key},
};

pub(super) const RETIRED: &str = "/storage/retired/";
const STEP_PREFIX: &str = "retired-objects-";
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Serialize, Deserialize)]
pub(super) struct RetiredObjects {
    #[serde(default)]
    pub operation: Option<String>,
    pub member: PlacedReplica,
    #[serde(default)]
    pub outgoing_topology: Option<Replication>,
    pub live: Reservation,
    pub snapshots: Vec<(SnapshotRecord, Reservation)>,
    #[serde(default)]
    pub removed: usize,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RetirementDispatch {
    digest: [u8; 32],
    retirement: String,
    revision: Revision,
    deadline: u64,
}

pub(crate) fn is_retirement_command(command: &StorageCommand) -> bool {
    command.step.starts_with(STEP_PREFIX)
}

fn dispatch_key(operation: &str) -> String {
    format!("/storage/retirement-dispatch/{operation}")
}

pub(crate) async fn validate_retirement_dispatch(
    repo: &crate::StorageRepo,
    draft: &mut Draft<'_>,
    command: &StorageCommand,
) -> Result<(), ApiError> {
    let dispatch: RetirementDispatch = draft.require(&dispatch_key(&command.operation)).await?;
    crate::replication::validate_command(draft, command).await?;
    if dispatch.deadline <= unix_ms()?
        || dispatch.digest != command_digest(command)?
        || !dispatch.retirement.starts_with(RETIRED)
        || draft
            .entry(&dispatch.retirement)
            .await?
            .is_none_or(|entry| entry.mod_revision != dispatch.revision)
    {
        return Err(denied());
    }
    let recipient = &command.binding.recipient;
    let retired: RetiredObjects = draft.require(&dispatch.retirement).await?;
    let repair: Repair = draft.require(&repair_key(&command.operation)).await?;
    if retired.member.boot.node_id != recipient.node_id
        || !verified_retirement(
            draft,
            &command.operation,
            &dispatch.retirement,
            &retired,
            &repair,
        )
        .await?
    {
        return Err(denied());
    }
    let node = RegistryRepo::new(repo.store.clone(), &retired.member.record.region)
        .map_err(|_| denied())?
        .registered_node(&recipient.node_id)
        .await
        .map_err(|_| conflict())?
        .ok_or_else(denied)?;
    if node
        .status
        .inventory
        .and_then(|inventory| inventory.boot_id)
        != Some(recipient.boot_id)
        || node.status.record.operator.zone != retired.member.record.zone
        || !node.status.record.operator.roles.contains(&Role::Storage)
    {
        return Err(denied());
    }
    draft.compares.extend(node.compares);
    if !draft.validate().await? {
        return Err(denied());
    }
    Ok(())
}

async fn verified_retirement(
    draft: &mut Draft<'_>,
    operation: &str,
    key: &str,
    record: &RetiredObjects,
    repair: &Repair,
) -> Result<bool, ApiError> {
    let journal: Journal = draft.require(&journal_key(operation)).await?;
    let completed: CommittedStep = draft.require(&step_key(operation, &journal.step)).await?;
    // Earlier controllers could queue failed repairs. Require the committed
    // successful repair before dispatching any removal, including on replay.
    Ok(retirement_key(repair) == key
        && repair.exclusion.is_some()
        && repair.retiring == record.member
        && journal.done
        && journal.kind == MutationKind::Repair
        && completed.transition.phase == StepPhase::Finalize
        && completed.observed_disks.iter().any(|disk| {
            disk.uid == repair.new.intended.uid
                && disk.membership.revision == repair.new.intended.membership_revision
                && disk.redundancy == Redundancy::Full
        }))
}

pub(super) struct RetirementSweep {
    worker: Arc<RetirementWorker>,
    task: OnceLock<JoinHandle<()>>,
}

impl RetirementSweep {
    pub(super) fn new(worker: Arc<LifecycleWorker>) -> Self {
        let sweep = Self {
            worker: Arc::new(RetirementWorker {
                worker,
                sweep: Mutex::new(()),
            }),
            task: OnceLock::new(),
        };
        sweep.start();
        sweep
    }

    pub(super) fn start(&self) {
        if let Ok(runtime) = Handle::try_current() {
            self.task.get_or_init(|| {
                let worker = self.worker.clone();
                runtime.spawn(async move { worker.run().await })
            });
        }
    }
}

impl Drop for RetirementSweep {
    fn drop(&mut self) {
        if let Some(task) = self.task.get() {
            task.abort();
        }
    }
}

struct RetirementWorker {
    worker: Arc<LifecycleWorker>,
    sweep: Mutex<()>,
}

impl RepairWorker {
    /// Retry cleanup on returned endpoints, including records left by older
    /// controllers. A single offline host does not block the rest of the sweep.
    pub async fn reconcile_retired(&self) -> Result<(), ApiError> {
        self.retirements.start();
        self.retirements.worker.reconcile().await
    }
}

impl RetirementWorker {
    async fn run(&self) {
        let store = &self.worker.repo.store;
        let mut ticks = time::interval(SWEEP_INTERVAL);
        ticks.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        let mut nodes: Option<WatchStream> = None;
        loop {
            tokio::select! {
                _ = ticks.tick() => {
                    if nodes.is_none() {
                        if let Ok((_, revision)) = store.range(RETIRED.as_bytes(), 1).await {
                            nodes = RegistryRepo::watch_nodes(&**store, revision.saturating_add(1)).await.ok();
                        }
                    }
                    let _ = self.reconcile().await;
                }
                batch = poll_fn(|cx| nodes.as_mut().expect("active registry watch").as_mut().poll_next(cx)), if nodes.is_some() => {
                    match batch {
                        Some(Ok(batch)) => {
                            if batch.events.iter().any(|event| matches!(event, WatchEvent::Put(_))) {
                                let _ = self.reconcile().await;
                            }
                        }
                        _ => nodes = None,
                    }
                }
            }
        }
    }

    async fn reconcile(&self) -> Result<(), ApiError> {
        let _sweep = self.sweep.lock().await;
        let (entries, _) = self
            .worker
            .repo
            .store
            .range(RETIRED.as_bytes(), usize::MAX)
            .await?;
        let mut result = Ok(());
        for entry in entries {
            let key = std::str::from_utf8(&entry.key).map_err(|_| internal())?;
            let record: RetiredObjects = decode(&entry.value)?;
            if let Err(error) = self
                .reconcile_retirement(key, entry.mod_revision, record)
                .await
            {
                result = Err(error);
            }
        }
        result
    }

    async fn reconcile_retirement(
        &self,
        key: &str,
        mut revision: Revision,
        mut record: RetiredObjects,
    ) -> Result<(), ApiError> {
        let repo = &self.worker.repo;
        let operation = self.retirement_operation(key, &record).await?;
        let mut draft = Draft::new(&*repo.store);
        let repair: Repair = draft.require(&repair_key(&operation)).await?;
        if !verified_retirement(&mut draft, &operation, key, &record, &repair).await? {
            return Ok(());
        }
        let region = &record.member.record.region;
        let registry = RegistryRepo::new(repo.store.clone(), region).map_err(|_| internal())?;
        let node = registry
            .registered_node(&record.member.boot.node_id)
            .await
            .map_err(|_| conflict())?
            .ok_or_else(|| {
                ApiError::Unavailable("Retired storage endpoint is unavailable".into())
            })?;
        let boot_id = node
            .status
            .inventory
            .and_then(|i| i.boot_id)
            .filter(|boot| !boot.is_nil())
            .ok_or_else(conflict)?;
        if node.status.record.operator.zone != record.member.record.zone
            || !node.status.record.operator.roles.contains(&Role::Storage)
        {
            return Err(precondition(
                "Retired endpoint is outside its committed assignment",
            ));
        }
        let recipient = NodeBoot {
            node_id: record.member.boot.node_id.clone(),
            boot_id,
        };
        let boot_fences = node.compares;
        draft.compares.extend(boot_fences.clone());
        if draft
            .entry(key)
            .await?
            .is_none_or(|entry| entry.mod_revision != revision)
        {
            return Err(conflict());
        }
        let topology = match &record.outgoing_topology {
            Some(topology) => topology.clone(),
            None => RepairWorker::load_resources(&mut draft, &repair).await?.0,
        };
        let binding = binding(&repair.new.intended, &recipient);
        let mut actions = Vec::new();
        if record.member.record.backing.is_some() {
            let mode = TargetMode::Remove;
            let mut target = draft.clone();
            let generation = reserve_target_generation(
                &mut target,
                &operation,
                "retired-target",
                &binding,
                mode,
            )
            .await?;
            commit_draft(repo, target).await?;
            let disk = repo
                .current_step(&operation)
                .await?
                .observed_disks
                .into_iter()
                .next()
                .ok_or_else(internal)?;
            let change = self
                .worker
                .config
                .target(&repair.old, &binding, generation, None, mode)
                .await?;
            crate::fence::validate_target(&disk, &change, mode, generation)?;
            actions.push(StorageAction::FencePath { change, generation });
        }
        for (snapshot, _) in &record.snapshots {
            let [copy] = snapshot.copies.as_slice() else {
                return Err(internal());
            };
            let mut volume = self
                .worker
                .snapshot_volume(&repair.old, &record.member, snapshot)
                .await?;
            volume.volume.size_bytes = copy.length_bytes;
            if copy.node_id != recipient.node_id || !volume.accepts(copy) {
                return Err(precondition("Retired snapshot identity is unverified"));
            }
            actions.push(StorageAction::RemoveSnapshot {
                volume,
                copy: Some(copy.clone()),
            });
        }
        let checkpointed = actions.len();
        actions.push(StorageAction::RemoveDrbd(topology.resource));
        if let Some(backing) = &record.member.record.backing {
            let volume = self
                .worker
                .config
                .backing(&repair.old, &record.member)
                .await?;
            if record.live.backing_bytes(&record.member) != Some(volume.size_bytes) {
                return Err(precondition("Retired backing differs from its reservation"));
            }
            actions.push(StorageAction::RemoveQualifiedBacking {
                pool_id: backing.pool_id.clone(),
                volume,
            });
        }
        actions.push(StorageAction::Retire);
        if record.removed >= actions.len() {
            return Err(internal());
        }
        for (index, action) in actions
            .into_iter()
            .enumerate()
            .skip(record.removed.min(checkpointed))
        {
            self.remove_retired(&draft, key, revision, &operation, &binding, action)
                .await?;
            if index >= checkpointed {
                // Re-observe DRBD and backing absence on the current boot
                // before releasing charges, even after an uncertain Retire.
                continue;
            }
            record.removed = index + 1;
            draft.put(key, &record)?;
            let plan = draft.finish(cv_api::MutationPlan {
                compares: vec![],
                ops: vec![],
                result: (),
            });
            let committed = repo.store.txn(plan.compares, plan.ops, vec![]).await?;
            if !committed.succeeded {
                return Err(conflict());
            }
            revision = committed.revision;
            draft = Draft::new(&*repo.store);
            draft.compares.extend(boot_fences.clone());
            if draft
                .entry(key)
                .await?
                .is_none_or(|entry| entry.mod_revision != revision)
            {
                return Err(conflict());
            }
        }
        record
            .live
            .settle(&Reservation::default(), &mut draft)
            .await?;
        for (_, held) in record.snapshots {
            held.settle(&Reservation::default(), &mut draft).await?;
        }
        draft.delete(key);
        let dispatch = dispatch_key(&operation);
        draft.entry(&dispatch).await?;
        draft.delete(&dispatch);
        commit_draft(repo, draft).await
    }

    async fn retirement_operation(
        &self,
        key: &str,
        record: &RetiredObjects,
    ) -> Result<String, ApiError> {
        if let Some(operation) = &record.operation {
            return Ok(operation.clone());
        }
        let repo = &self.worker.repo;
        let (entries, _) = repo.store.range(b"/storage/repair/", usize::MAX).await?;
        for entry in entries {
            let repair: Repair = decode(&entry.value)?;
            if repair.exclusion.is_some()
                && retirement_key(&repair) == key
                && repair.retiring == record.member
            {
                let key = std::str::from_utf8(&entry.key).map_err(|_| internal())?;
                return Ok(key
                    .strip_prefix("/storage/repair/")
                    .ok_or_else(internal)?
                    .into());
            }
        }
        Err(conflict())
    }

    async fn remove_retired(
        &self,
        draft: &Draft<'_>,
        key: &str,
        revision: Revision,
        operation: &str,
        binding: &CommandBinding,
        action: StorageAction,
    ) -> Result<(), ApiError> {
        let repo = &self.worker.repo;
        let deadline = unix_ms()?.checked_add(COMMAND_MS).ok_or_else(internal)?;
        let command = StorageCommand {
            operation: operation.into(),
            step: format!("{STEP_PREFIX}{}", Uuid::new_v4().simple()),
            effect_step_id: None,
            node_effect_id: None,
            binding: binding.clone(),
            deadline_unix_ms: deadline,
            worker_claim_id: None,
            action: action.without_unused_drbd_credentials(),
        };
        let mut draft = draft.clone();
        crate::replication::validate_command(&mut draft, &command).await?;
        let dispatch_key = dispatch_key(operation);
        draft.entry(&dispatch_key).await?;
        draft.put(
            &dispatch_key,
            &RetirementDispatch {
                digest: command_digest(&command)?,
                retirement: key.into(),
                revision,
                deadline,
            },
        )?;
        commit_draft(repo, draft).await?;
        let receipt = self
            .worker
            .transport
            .execute(command.clone())
            .await
            .map_err(|_| ApiError::Unavailable("Retired storage removal is unverified".into()))?;
        if !receipt.matches(&command) {
            return Err(precondition(
                "Retired storage receipt differs from committed intent",
            ));
        }
        Ok(())
    }
}

fn retirement_key(repair: &Repair) -> String {
    format!(
        "{RETIRED}{}/{}",
        repair.new.intended.uid, repair.new.intended.membership_revision
    )
}
