//! Permanent member replacement and verification of every retained snapshot.

mod retirement;

use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    sync::Arc,
};

use cv_api::{values::DiskType, ApiError, OperationUpdate};
use cv_iam::{Member, Principal, ResourceKind, SYSTEM_PROJECT_RESOURCE};
use cv_registry::{RegistryRepo, Role};
use serde::{Deserialize, Serialize};
use serde_json::json;

pub(crate) use retirement::{is_retirement_command, validate_retirement_dispatch};
use retirement::{RetiredObjects, RetirementSweep, RETIRED};
use uuid::Uuid;

use crate::{
    clone::{self, CopyDestination, CopyProgress, CopyRead, TransferError, COPY_CHUNK_BYTES},
    fabric::{StorageAction, StorageObservation},
    fence::{FenceCoordinator, FenceProof, Replication},
    lifecycle::{binding, LifecycleWorker},
    model::{
        DiskLifecycle, DiskRecord, NodeBoot, Redundancy, ReplicaObservation, ReplicaState,
        SnapshotCopy, SnapshotLifecycle, SnapshotRecord,
    },
    operation::{
        stage_admission, CommittedStep, DiskIdentity, DiskIntent, Journal, JournalInitiator,
        MutationKind, StepPhase, StepReissue, StepTransition, SubmitterIdentity, WorkerClaim,
        ADMITTED_STEP,
    },
    placement::{self, PlacedReplica, Reservation},
    repo::{
        capacity, conflict, decode, denied, disk_key, disk_state_key, internal, parse,
        precondition, snapshot_key, snapshot_state_key, unix_ms, zone, DiskState, Draft,
        SnapshotState,
    },
    AdmissionChecks,
};

#[derive(Serialize, Deserialize)]
struct Repair {
    retiring: PlacedReplica,
    replacement: PlacedReplica,
    old: DiskIntent,
    new: DiskIntent,
    #[serde(default)]
    outgoing_topology: Option<Replication>,
    snapshots: BTreeMap<String, Uuid>,
    exclusion: Option<FenceProof>,
    #[serde(default)]
    rebound: BTreeSet<String>,
    #[serde(default)]
    copy_started: bool,
}

impl Repair {
    fn writer_rebooted(&self) -> bool {
        self.old
            .intended
            .primary
            .as_ref()
            .is_some_and(|primary| self.rebound.contains(&primary.node.node_id))
    }
}

pub(crate) async fn repair_fence_topology(
    draft: &mut Draft<'_>,
    operation: &str,
    disk: &DiskIntent,
    consumer: Option<&crate::model::Attachment>,
) -> Result<Replication, ApiError> {
    let repair: Repair = draft.require(&repair_key(operation)).await?;
    let topology = RepairWorker::outgoing_topology(draft, &repair).await?;
    topology.validate(disk, consumer)?;
    Ok(topology)
}

#[derive(Default, Serialize, Deserialize)]
struct ExclusionHistory {
    nodes: BTreeSet<String>,
    kernel_ids: BTreeSet<u8>,
    addresses: BTreeSet<SocketAddr>,
}

impl ExclusionHistory {
    fn add(&mut self, repair: &Repair, old: &Replication) -> Result<(), ApiError> {
        let kernel_id = old.node_id(&repair.retiring.boot).ok_or_else(internal)?;
        let endpoint = old
            .resource
            .nodes
            .iter()
            .find(|node| node.node_id == kernel_id)
            .ok_or_else(internal)?;
        self.nodes.insert(repair.retiring.boot.node_id.clone());
        self.kernel_ids.insert(kernel_id);
        self.addresses.insert(endpoint.address);
        Ok(())
    }

    fn allows(&self, replication: &Replication) -> bool {
        !replication
            .nodes
            .keys()
            .any(|node| self.nodes.contains(node))
            && !replication.resource.nodes.iter().any(|node| {
                self.kernel_ids.contains(&node.node_id) || self.addresses.contains(&node.address)
            })
    }
}

fn history_key(disk: Uuid) -> String {
    format!("/storage/repair-exclusions/{disk}")
}

#[derive(Serialize, Deserialize)]
struct Rebuilt {
    copy: SnapshotCopy,
    verified_bytes: u64,
    #[serde(default)]
    discard: bool,
}

enum RebuildOutcome {
    Verified,
    Reissued,
    Unavailable,
}

fn repair_key(op: &str) -> String {
    format!("/storage/repair/{op}")
}

fn rebuilt_key(op: &str, snapshot: Uuid) -> String {
    format!("/storage/rebuilt/{op}/{snapshot}")
}

pub struct RepairWorker {
    worker: Arc<LifecycleWorker>,
    fence: FenceCoordinator,
    retirements: RetirementSweep,
}

impl RepairWorker {
    /// Keep this worker alive to retry retired-object removal and charge release.
    pub fn new(worker: Arc<LifecycleWorker>) -> Self {
        let fence = FenceCoordinator::new(worker.clone());
        let retirements = RetirementSweep::new(worker.clone());
        Self {
            worker,
            fence,
            retirements,
        }
    }

    /// Admit an internal replacement request. A repeated request for the
    /// exact retiring boot returns its outstanding repair operation.
    pub async fn admit(
        &self,
        caller: &Principal,
        disk_name: &str,
        retiring: &NodeBoot,
        checks: &dyn AdmissionChecks,
    ) -> Result<String, ApiError> {
        self.retirements.start();
        for _ in 0..crate::repo::RETRIES {
            match self.plan(caller, disk_name, retiring, checks).await {
                Err(ApiError::Aborted(_)) => continue,
                result => return result,
            }
        }
        Err(conflict())
    }

    async fn plan(
        &self,
        caller: &Principal,
        disk_name: &str,
        retiring: &NodeBoot,
        checks: &dyn AdmissionChecks,
    ) -> Result<String, ApiError> {
        if !matches!(caller.member(), Member::ServiceAccount { uid: Some(_), .. }) {
            return Err(denied());
        }
        let repo = &self.worker.repo;
        let mut draft = Draft::new(&*repo.store);
        let system = parse(SYSTEM_PROJECT_RESOURCE, ResourceKind::Project)?;
        repo.authorize(
            &mut draft,
            caller,
            system,
            "system:commands.execute-storage",
        )
        .await?;
        draft
            .compares
            .extend(repo.iam.live_principal_preconditions(caller).await?);
        let name = parse(disk_name, ResourceKind::Disk)?;
        let disk_key = disk_key(name)?;
        let mut disk: DiskRecord = draft.require(&disk_key).await?;
        let state_key = disk_state_key(disk.uid);
        let mut state: DiskState = draft.require(&state_key).await?;
        if let Some(op) = &state.repair_operation {
            let repair: Repair = draft.require(&repair_key(op)).await?;
            if repair.retiring.boot == *retiring && draft.validate().await? {
                return Ok(op.clone());
            }
            return Err(precondition("Another repair is outstanding"));
        }
        if state.active_operation.is_some()
            || disk.disk_type != DiskType::Zonal
            || !matches!(
                disk.lifecycle,
                DiskLifecycle::Detached | DiskLifecycle::Attached
            )
            || disk.applied != Some(disk.desired)
            || disk
                .primary
                .as_ref()
                .is_some_and(|primary| primary.node == *retiring)
        {
            return Err(precondition(
                "Repair requires stable disk authority on surviving members",
            ));
        }
        let outgoing = state
            .placement
            .members
            .iter()
            .find(|member| member.boot == *retiring)
            .cloned()
            .ok_or_else(|| precondition("Retiring boot is outside committed membership"))?;
        let nodes = RegistryRepo::new(repo.store.clone(), &outgoing.record.region)
            .map_err(|_| internal())?
            .placement_snapshot(zone(name))
            .await
            .map_err(|_| capacity())?;
        let now = unix_ms()?;
        let mut old_placement = state.placement.clone();
        placement::refresh_members_except(
            &mut draft,
            &mut old_placement,
            &nodes,
            now,
            Some(retiring),
        )?;
        if old_placement.members.iter().any(|member| {
            state
                .placement
                .members
                .iter()
                .any(|old| old.boot.node_id == member.boot.node_id && old.boot != member.boot)
        }) {
            return Err(precondition(
                "Survivor reboot requires storage authority reconciliation",
            ));
        }
        let mut retained = vec![];
        if outgoing.record.backing.is_some() {
            for snapshot in &state.snapshots {
                let snapshot: SnapshotRecord = draft.require(&snapshot_key(snapshot)).await?;
                retained.push(snapshot.copies.first().ok_or_else(internal)?.length_bytes);
            }
        }
        let identity =
            DiskIdentity::current(&disk, state.attachment_generation, state.primary_epoch);
        let old = DiskIntent {
            name: disk.name.clone(),
            old: Some(identity.clone()),
            intended: identity.clone(),
            placement: old_placement,
            cmek: None,
        };
        let consumer = identity
            .attachment
            .as_ref()
            .filter(|attach| attach.is_diskless());
        let old_base = self.plan_replication(&mut draft, &old, None, None).await?;
        let old_topology = if consumer.is_some() {
            self.plan_replication(&mut draft, &old, consumer, Some(&old_base))
                .await?
        } else {
            old_base.clone()
        };
        let index = old
            .placement
            .members
            .iter()
            .position(|member| member.boot == *retiring)
            .ok_or_else(internal)?;
        let history = self.exclusion_history(&mut draft, disk.uid).await?;
        let mut excluded = history.nodes.clone();
        let mut repair = loop {
            let mut candidate = draft.clone();
            let (replacement, reservation) = placement::replacement(
                &mut candidate,
                &disk,
                &old.placement,
                &outgoing,
                &nodes,
                now,
                &retained,
                &excluded,
            )
            .await?;
            let mut new = old.clone();
            new.placement.members[index] = replacement.clone();
            new.intended.membership_revision = identity
                .membership_revision
                .checked_add(1)
                .ok_or_else(internal)?;
            let repair = Repair {
                retiring: outgoing.clone(),
                replacement,
                old: old.clone(),
                new,
                outgoing_topology: Some(old_topology.clone()),
                snapshots: BTreeMap::new(),
                exclusion: None,
                rebound: BTreeSet::new(),
                copy_started: false,
            };
            let base = self
                .plan_replication(&mut candidate, &repair.new, None, Some(&old_base))
                .await?;
            let topology = if consumer.is_some() {
                self.plan_replication(&mut candidate, &repair.new, consumer, Some(&old_topology))
                    .await?
            } else {
                base
            };
            Self::validate_replacement(&repair, &old_topology, &topology)?;
            if history.allows(&topology) {
                checks.validate_placement(&repair.new.placement).await?;
                state.held = reservation.hold(&state.held, &mut candidate).await?;
                draft = candidate;
                break repair;
            }
            excluded.insert(repair.replacement.boot.node_id);
        };
        let replacement = &repair.replacement;
        let node = nodes
            .iter()
            .find(|node| node.status.record.assignment.node_id() == replacement.boot.node_id)
            .ok_or_else(capacity)?;
        for name in &state.snapshots {
            let key = snapshot_key(name);
            let mut snapshot: SnapshotRecord = draft.require(&key).await?;
            let state_key = snapshot_state_key(snapshot.uid);
            let mut saved: SnapshotState = draft.require(&state_key).await?;
            if snapshot.disk_uid != disk.uid
                || snapshot.lifecycle != SnapshotLifecycle::Ready
                || !saved.pins.is_empty()
                || !snapshot
                    .copies
                    .iter()
                    .any(|copy| copy.node_id != retiring.node_id)
            {
                return Err(precondition(
                    "Repair requires retained snapshots with a surviving unpinned copy",
                ));
            }
            if outgoing.record.backing.is_some() {
                let extent = snapshot.copies.first().ok_or_else(internal)?.length_bytes;
                if extent == 0
                    || !snapshot
                        .copies
                        .iter()
                        .all(|copy| copy.length_bytes == extent && copy.offset_bytes == 0)
                    || !snapshot
                        .copies
                        .iter()
                        .any(|copy| copy.node_id == retiring.node_id)
                {
                    return Err(precondition("Retained snapshot membership is unverified"));
                }
                let reserve = placement::rebuild_copy(
                    &mut draft,
                    node,
                    replacement,
                    disk.layout,
                    extent,
                    now,
                )
                .await?;
                saved.held = reserve.hold(&saved.held, &mut draft).await?;
                draft.put(&state_key, &saved)?;
            }
            snapshot.redundancy = Redundancy::Degraded;
            repair.snapshots.insert(name.clone(), snapshot.uid);
            draft.put(&key, &snapshot)?;
        }

        let plan = repo.operations.plan_create(disk_name, None)?;
        let op = plan.result.name.clone();
        disk.redundancy = Redundancy::Degraded;
        disk.observed_replicas.remove(&retiring.node_id);
        state.repair_operation = Some(op.clone());
        state.active_operation = Some(op.clone());
        draft.put(&disk_key, &disk)?;
        draft.put(&state_key, &state)?;
        let initial = CommittedStep {
            operation_id: op.clone(),
            step_id: ADMITTED_STEP.into(),
            reissue: None,
            primary_recovery: None,
            kind: MutationKind::Repair,
            transition: StepTransition {
                phase: StepPhase::Admitted,
                disks: vec![old.clone()],
                required_evidence: vec![],
            },
            snapshot: None,
            vm: None,
            observed_disks: vec![disk],
            observed_snapshot: None,
            receipts: vec![],
        };
        let journal = Journal {
            kind: MutationKind::Repair,
            target: disk_name.into(),
            submitter: caller.stable_identity(),
            initiator: Some(JournalInitiator {
                principal: caller.member().to_string(),
                credential_epoch: caller.credential_epoch(),
            }),
            submitter_identity: Some(SubmitterIdentity::from(caller)),
            disks: [(disk_name.into(), identity.uid)].into(),
            snapshot: None,
            vm: None,
            limit_targets: BTreeMap::new(),
            step: ADMITTED_STEP.into(),
            done: false,
        };
        draft.put(&repair_key(&op), &repair)?;
        stage_admission(&mut draft, &initial, &journal)?;
        let plan = draft.finish(plan);
        if !repo
            .store
            .txn(plan.compares, plan.ops, vec![])
            .await?
            .succeeded
        {
            return Err(conflict());
        }
        Ok(op)
    }

    async fn exclusion_history(
        &self,
        draft: &mut Draft<'_>,
        disk: Uuid,
    ) -> Result<ExclusionHistory, ApiError> {
        let key = history_key(disk);
        if let Some(history) = draft.read(&key).await? {
            return Ok(history);
        }
        let mut history = ExclusionHistory::default();
        // Older repairs kept the proof with the repair journal. The disk's
        // active-operation comparison serializes changes to its history.
        let (entries, _) = self
            .worker
            .repo
            .store
            .range(b"/storage/repair/", usize::MAX)
            .await?;
        for entry in entries {
            let repair: Repair = decode(&entry.value)?;
            if repair.old.intended.uid == disk
                && repair.exclusion.is_some()
                && !history.nodes.contains(&repair.retiring.boot.node_id)
            {
                let (old, _) = Self::resources(&self.worker, &repair).await?;
                history.add(&repair, &old)?;
            }
        }
        Ok(history)
    }

    async fn record_exclusion(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
        repair: &Repair,
    ) -> Result<(), ApiError> {
        let repo = &self.worker.repo;
        let mut draft = Draft::new(&*repo.store);
        let (_, current) = repo.load_claimed_step(&mut draft, claim).await?;
        if current.step_id != step.step_id {
            return Err(conflict());
        }
        let disk = repair.old.intended.uid;
        let mut history = self.exclusion_history(&mut draft, disk).await?;
        let topology = Self::outgoing_topology(&mut draft, repair).await?;
        history.add(repair, &topology)?;
        draft.put(&history_key(disk), &history)?;
        commit_draft(repo, draft).await
    }

    pub async fn reconcile(&self, claim: &WorkerClaim) -> Result<(), ApiError> {
        self.retirements.start();
        'reconcile: loop {
            let mut draft = Draft::new(&*self.worker.repo.store);
            let (journal, step) = self
                .worker
                .repo
                .load_claimed_step(&mut draft, claim)
                .await?;
            if journal.kind != MutationKind::Repair {
                return Err(precondition("The operation does not repair storage"));
            }
            let repair: Repair = draft.require(&repair_key(claim.operation_id())).await?;
            if repair.outgoing_topology.is_none() {
                Self::load_resources(&mut draft, &repair).await?;
            }
            if !draft.validate().await? {
                return Err(conflict());
            }
            if self.rebind_boots(claim, &step).await? {
                continue;
            }
            let (next, proof, observed) = match step.transition.phase {
                StepPhase::Admitted => (StepPhase::Fence, None, None),
                StepPhase::Fence => match self.exclude_member(claim, &step, &repair).await {
                    Ok(proof) => (StepPhase::Initialize, Some(proof), None),
                    Err(ApiError::Unavailable(_) | ApiError::FailedPrecondition(_))
                        if !repair.rebound.is_empty() =>
                    {
                        (StepPhase::Cleanup, None, None)
                    }
                    Err(error) => return Err(error),
                },
                StepPhase::Initialize => match self.sync(claim, &step, &repair).await {
                    Ok(()) => match self.observe_live(claim, &step, &repair).await {
                        Ok(_) => (StepPhase::Copy, None, None),
                        Err(ApiError::Unavailable(_) | ApiError::FailedPrecondition(_))
                            if repair.writer_rebooted() =>
                        {
                            (StepPhase::Cleanup, None, None)
                        }
                        Err(error) => return Err(error),
                    },
                    Err(ApiError::Unavailable(_) | ApiError::FailedPrecondition(_))
                        if !repair.rebound.is_empty() =>
                    {
                        (StepPhase::Cleanup, None, None)
                    }
                    Err(error) => return Err(error),
                },
                StepPhase::Copy => {
                    if repair.retiring.record.backing.is_some() {
                        for name in repair.snapshots.keys() {
                            match self.rebuild(claim, &step, &repair, name).await {
                                Ok(RebuildOutcome::Verified) => {}
                                Ok(RebuildOutcome::Reissued) => continue 'reconcile,
                                Ok(RebuildOutcome::Unavailable) => {
                                    self.advance(claim, &step, StepPhase::Cleanup, None, None)
                                        .await?;
                                    continue 'reconcile;
                                }
                                Err(_) if self.rebind_boots(claim, &step).await? => {
                                    continue 'reconcile;
                                }
                                Err(error) => return Err(error),
                            }
                        }
                    }
                    (StepPhase::Verify, None, None)
                }
                StepPhase::Cleanup => return self.cleanup(claim, &step, &repair).await,
                StepPhase::Verify => match self.observe_live(claim, &step, &repair).await {
                    Ok(observed) => (StepPhase::Finalize, None, Some(observed)),
                    Err(_) if self.rebind_boots(claim, &step).await? => continue,
                    Err(error) => return Err(error),
                },
                _ => return Err(internal()),
            };
            if let Err(error) = self.advance(claim, &step, next, proof, observed).await {
                if next == StepPhase::Finalize && self.rebind_boots(claim, &step).await? {
                    continue;
                }
                return Err(error);
            }
            if next == StepPhase::Finalize {
                let _ = self.reconcile_retired().await;
                return Ok(());
            }
        }
    }

    async fn exclude_member(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
        repair: &Repair,
    ) -> Result<FenceProof, ApiError> {
        if !repair.rebound.is_empty() {
            let (old, _) = Self::resources(&self.worker, repair).await?;
            for node in repair
                .old
                .placement
                .members
                .iter()
                .map(|member| &member.boot)
                .filter(|node| repair.rebound.contains(&node.node_id))
            {
                // Restore the old Secondary only where the agent's durable
                // peer ledger still permits the original topology.
                self.worker
                    .command(
                        claim,
                        step,
                        binding(&repair.old.intended, node),
                        StorageAction::AdjustDrbd(old.resource.clone()),
                        "repair-restore-before-exclusion",
                    )
                    .await?;
            }
        }
        self.record_exclusion(claim, step, repair).await?;
        self.fence
            .exclude_member(claim, &repair.retiring.boot)
            .await
    }

    async fn rebind_boots(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
    ) -> Result<bool, ApiError> {
        let repo = &self.worker.repo;
        let mut draft = Draft::new(&*repo.store);
        let (journal, mut current) = repo.load_claimed_step(&mut draft, claim).await?;
        if current.step_id != step.step_id {
            return Err(conflict());
        }
        let key = repair_key(claim.operation_id());
        let mut repair: Repair = draft.require(&key).await?;
        let registry = RegistryRepo::new(repo.store.clone(), &repair.retiring.record.region)
            .map_err(|_| internal())?;
        let mut changed = BTreeSet::new();
        let mut authority_rebooted = false;
        let mut replacement_rebooted = false;
        for member in &mut repair.new.placement.members {
            let Some(node) = registry
                .registered_node(&member.boot.node_id)
                .await
                .map_err(|_| conflict())?
            else {
                continue;
            };
            let record = node.status.record;
            let Some(boot) = node
                .status
                .inventory
                .and_then(|inventory| inventory.boot_id)
            else {
                continue;
            };
            if boot == member.boot.boot_id {
                continue;
            }
            if boot.is_nil()
                || record.operator.zone != member.record.zone
                || !record.operator.roles.contains(&Role::Storage)
            {
                return Err(precondition(
                    "Repair endpoint is outside its committed assignment",
                ));
            }
            let agent = record.agent.ok_or_else(conflict)?;
            authority_rebooted |= repair
                .old
                .intended
                .primary
                .as_ref()
                .is_some_and(|primary| primary.node == member.boot);
            changed.insert(member.boot.node_id.clone());
            member.boot.boot_id = boot;
            member.registration_generation = agent.generation;
            member.fabric_address = agent.fields.fabric_address;
            draft.compares.extend(node.compares);
            if member.boot.node_id == repair.replacement.boot.node_id {
                replacement_rebooted = true;
                repair.replacement = member.clone();
            } else {
                let old = repair
                    .old
                    .placement
                    .members
                    .iter_mut()
                    .find(|old| old.boot.node_id == member.boot.node_id)
                    .ok_or_else(internal)?;
                *old = member.clone();
            }
        }
        if let Some(consumer) = repair.new.placement.consumer.as_mut().filter(|c| {
            repair
                .new
                .intended
                .attachment
                .as_ref()
                .is_some_and(|attachment| {
                    attachment.is_diskless() && attachment.compute.node_id == c.boot.node_id
                })
        }) {
            if let Some(node) = registry
                .registered_node(&consumer.boot.node_id)
                .await
                .map_err(|_| conflict())?
            {
                if let Some(boot) = node
                    .status
                    .inventory
                    .and_then(|inventory| inventory.boot_id)
                    .filter(|boot| *boot != consumer.boot.boot_id)
                {
                    let record = node.status.record;
                    if boot.is_nil()
                        || record.operator.zone != repair.retiring.record.zone
                        || !record.operator.roles.contains(&Role::Compute)
                    {
                        return Err(precondition(
                            "Repair consumer is outside its committed assignment",
                        ));
                    }
                    let agent = record.agent.ok_or_else(conflict)?;
                    authority_rebooted = true;
                    changed.insert(consumer.boot.node_id.clone());
                    consumer.boot.boot_id = boot;
                    consumer.registration_generation = agent.generation;
                    consumer.fabric_address = agent.fields.fabric_address;
                    repair.old.placement.consumer = Some(consumer.clone());
                    draft.compares.extend(node.compares);
                }
            }
        }
        if changed.is_empty()
            && current.transition.phase != StepPhase::Cleanup
            && repair.copy_started
            && repair.rebound.contains(&repair.replacement.boot.node_id)
        {
            // A previously reissued repair can still carry progress recorded
            // before the replacement rebooted.
            for uid in repair.snapshots.values() {
                let progress: Option<CopyProgress> = draft
                    .read(&clone::progress_key(claim.operation_id(), *uid))
                    .await?;
                if progress.is_some_and(|progress| {
                    progress.recipient.node_id == repair.replacement.boot.node_id
                        && progress.recipient != repair.replacement.boot
                }) {
                    replacement_rebooted = true;
                    break;
                }
            }
        }
        if changed.is_empty() && !replacement_rebooted {
            return Ok(false);
        }
        // Keep the old writer and epoch frozen. Repair never promotes, and
        // M6.5 must fence that exact recorded authority during takeover.
        repair.rebound.extend(changed);
        repair.copy_started |= matches!(
            current.transition.phase,
            StepPhase::Copy | StepPhase::Verify
        );
        let disk = current.observed_disks.first().ok_or_else(internal)?;
        let state_key = disk_state_key(disk.uid);
        let mut state: DiskState = draft.require(&state_key).await?;
        let original = repair.exclusion.is_none();
        let intent = if original { &repair.old } else { &repair.new };
        state.placement.clone_from(&intent.placement);
        draft.put(&state_key, &state)?;
        draft.put(&disk_key(parse(&disk.name, ResourceKind::Disk)?)?, disk)?;
        current.transition.disks = vec![intent.clone()];
        current.reissue = Some(StepReissue {
            previous_step_id: current.step_id.clone(),
            effect_step_id: current.effect_step_id().into(),
        });
        current.step_id = format!("repair-rebind-{}", Uuid::new_v4().simple());
        if current.transition.phase != StepPhase::Cleanup {
            // A replacement reboot can interrupt sealing before the receipt
            // is recorded. Remove the unpublished copy on the registered boot.
            let copy_needs_cleanup = replacement_rebooted
                && repair.copy_started
                && repair.retiring.record.backing.is_some()
                && !repair.snapshots.is_empty();
            if (original && authority_rebooted) || copy_needs_cleanup {
                current.transition.phase = StepPhase::Cleanup;
            } else if !original {
                current.transition.phase = StepPhase::Initialize;
            }
        }
        draft.put(&key, &repair)?;
        repo.persist_step(
            draft,
            claim,
            journal,
            current,
            false,
            OperationUpdate::Running,
        )
        .await?;
        Ok(true)
    }

    async fn cleanup(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
        repair: &Repair,
    ) -> Result<(), ApiError> {
        if repair.exclusion.is_some()
            && repair.retiring.record.backing.is_some()
            && repair.copy_started
        {
            for (name, uid) in &repair.snapshots {
                let repo = &self.worker.repo;
                let mut draft = Draft::new(&*repo.store);
                let (_, current) = repo.load_claimed_step(&mut draft, claim).await?;
                if current.step_id != step.step_id || !draft.validate().await? {
                    return Err(conflict());
                }
                let snapshot: SnapshotRecord = draft.require(&snapshot_key(name)).await?;
                let rebuilt: Option<Rebuilt> =
                    draft.read(&rebuilt_key(claim.operation_id(), *uid)).await?;
                let mut volume = self
                    .worker
                    .snapshot_volume(&repair.new, &repair.replacement, &snapshot)
                    .await?;
                volume.volume.size_bytes =
                    snapshot.copies.first().ok_or_else(internal)?.length_bytes;
                self.worker
                    .command(
                        claim,
                        step,
                        binding(&repair.new.intended, &repair.replacement.boot),
                        StorageAction::RemoveSnapshot {
                            volume,
                            copy: rebuilt.map(|copy| copy.copy),
                        },
                        &format!("repair-cleanup-{}", uid.simple()),
                    )
                    .await?;
            }
        }
        self.advance(claim, step, StepPhase::Finalize, None, None)
            .await
    }

    async fn plan_replication(
        &self,
        draft: &mut Draft<'_>,
        disk: &DiskIntent,
        consumer: Option<&crate::model::Attachment>,
        prior: Option<&Replication>,
    ) -> Result<Replication, ApiError> {
        if let Some(saved) = crate::replication::load(draft, disk, consumer).await? {
            return Ok(saved);
        }
        let mut planned = self.worker.config.replication(disk, consumer).await?;
        if let Some(prior) = prior {
            crate::replication::carry_peers(&mut planned, prior);
        }
        crate::replication::stage(&*self.worker.repo.store, draft, disk, consumer, &planned)
            .await?;
        Ok(planned)
    }

    async fn resources(
        worker: &LifecycleWorker,
        repair: &Repair,
    ) -> Result<(Replication, Replication), ApiError> {
        let mut draft = Draft::new(&*worker.repo.store);
        Self::load_resources(&mut draft, repair).await
    }

    async fn load_resources(
        draft: &mut Draft<'_>,
        repair: &Repair,
    ) -> Result<(Replication, Replication), ApiError> {
        let consumer = repair
            .old
            .intended
            .attachment
            .as_ref()
            .filter(|attach| attach.is_diskless());
        let old = Self::outgoing_topology(draft, repair).await?;
        let new = crate::replication::require(draft, &repair.new, consumer).await?;
        old.validate(&repair.old, consumer)?;
        new.validate(&repair.new, consumer)?;
        Self::validate_replacement(repair, &old, &new)?;
        Ok((old, new))
    }

    async fn outgoing_topology(
        draft: &mut Draft<'_>,
        repair: &Repair,
    ) -> Result<Replication, ApiError> {
        if let Some(topology) = &repair.outgoing_topology {
            return Ok(topology.clone());
        }
        let consumer = repair
            .old
            .intended
            .attachment
            .as_ref()
            .filter(|attach| attach.is_diskless());
        crate::replication::require(draft, &repair.old, consumer).await
    }

    fn validate_replacement(
        repair: &Repair,
        old: &Replication,
        new: &Replication,
    ) -> Result<(), ApiError> {
        let retired = old.node_id(&repair.retiring.boot).ok_or_else(internal)?;
        let replacement = new.node_id(&repair.replacement.boot).ok_or_else(internal)?;
        if retired == replacement
            || old.resource.volumes != new.resource.volumes
            || old
                .resource
                .nodes
                .iter()
                .filter(|node| node.node_id != retired)
                .any(|node| !new.resource.nodes.contains(node))
            || old
                .resource
                .peers
                .iter()
                .filter(|peer| !peer.node_ids.contains(&retired))
                .any(|peer| !new.resource.peers.contains(peer))
        {
            return Err(precondition(
                "Replacement changed surviving DRBD identities",
            ));
        }
        Ok(())
    }

    async fn sync(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
        repair: &Repair,
    ) -> Result<(), ApiError> {
        let (old, new) = Self::resources(&self.worker, repair).await?;
        let excluded = old.node_id(&repair.retiring.boot).ok_or_else(internal)?;
        let replacement = new.node_id(&repair.replacement.boot).ok_or_else(internal)?;
        let identity = &repair.new.intended;
        let fence = repair.exclusion.as_ref().ok_or_else(internal)?;
        let survivors_boots = fence
            .endpoint_exclusions
            .iter()
            .map(|proof| {
                let previous = &proof.binding.recipient;
                repair
                    .new
                    .placement
                    .members
                    .iter()
                    .map(|member| &member.boot)
                    .chain(
                        repair
                            .new
                            .placement
                            .consumer
                            .iter()
                            .map(|consumer| &consumer.boot),
                    )
                    .find(|current| current.node_id == previous.node_id)
                    .unwrap_or(previous)
            })
            .collect::<Vec<_>>();
        for &node in &survivors_boots {
            if repair.rebound.contains(&node.node_id) {
                self.worker
                    .command(
                        claim,
                        step,
                        binding(identity, node),
                        StorageAction::RepairDrbd {
                            resource: new.resource.clone(),
                            previous: old.resource.clone(),
                            retired_id: excluded,
                            replacement_id: replacement,
                        },
                        "repair-rebind-membership",
                    )
                    .await?;
            }
        }
        let mut survivors = 0;
        for &node in &survivors_boots {
            let state = self
                .worker
                .command(
                    claim,
                    step,
                    binding(identity, node),
                    StorageAction::InspectDrbd(new.resource.clone()),
                    "repair-check-survivor",
                )
                .await?;
            if let StorageObservation::Drbd(state) = state {
                let mut before = state.clone();
                before.peers.retain(|peer| peer.node_id != replacement);
                if old.full_member_after_exclusion(node, &before, &repair.retiring.boot)
                    && state.local_disk_state == "UpToDate"
                    && state.primary
                        == identity
                            .primary
                            .as_ref()
                            .is_some_and(|primary| primary.node == *node)
                {
                    survivors += 1;
                }
            }
        }
        if survivors == 0 {
            return Err(precondition(
                "Repair requires a verified current surviving replica",
            ));
        }
        if let Some(backing) = &repair.replacement.record.backing {
            let volume = self
                .worker
                .config
                .backing(&repair.new, &repair.replacement)
                .await?;
            let mut draft = Draft::new(&*self.worker.repo.store);
            let (_, current) = self
                .worker
                .repo
                .load_claimed_step(&mut draft, claim)
                .await?;
            let state: DiskState = draft.require(&disk_state_key(identity.uid)).await?;
            if current.step_id != step.step_id
                || state.held.backing_bytes(&repair.replacement) != Some(volume.size_bytes)
                || !draft.validate().await?
            {
                return Err(conflict());
            }
            self.worker
                .command(
                    claim,
                    step,
                    binding(identity, &repair.replacement.boot),
                    StorageAction::PrepareQualifiedBacking {
                        pool_id: backing.pool_id.clone(),
                        volume,
                    },
                    "repair-prepare-backing",
                )
                .await?;
        }
        for node in survivors_boots
            .into_iter()
            .chain([&repair.replacement.boot])
        {
            self.worker
                .command(
                    claim,
                    step,
                    binding(identity, node),
                    StorageAction::RepairDrbd {
                        resource: new.resource.clone(),
                        previous: old.resource.clone(),
                        retired_id: excluded,
                        replacement_id: replacement,
                    },
                    "repair-membership",
                )
                .await?;
        }
        Ok(())
    }

    async fn observe_live(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
        repair: &Repair,
    ) -> Result<BTreeMap<String, ReplicaObservation>, ApiError> {
        let (_, replication) = Self::resources(&self.worker, repair).await?;
        let identity = &repair.new.intended;
        let mut observations = BTreeMap::new();
        let boots = repair
            .new
            .placement
            .members
            .iter()
            .map(|member| &member.boot)
            .chain(
                identity
                    .attachment
                    .as_ref()
                    .filter(|attachment| attachment.is_diskless())
                    .map(|attachment| {
                        repair
                            .new
                            .placement
                            .consumer
                            .as_ref()
                            .map_or(&attachment.compute, |c| &c.boot)
                    }),
            );
        for node in boots {
            let StorageObservation::Drbd(state) = self
                .worker
                .command(
                    claim,
                    step,
                    binding(identity, node),
                    StorageAction::InspectDrbd(replication.resource.clone()),
                    "repair-observe-live",
                )
                .await?
            else {
                return Err(internal());
            };
            if !replication.complete_member(node, &state)
                || state.primary
                    != identity
                        .primary
                        .as_ref()
                        .is_some_and(|primary| primary.node == *node)
            {
                return Err(precondition(
                    "Replacement is awaiting current data and committed quorum participation",
                ));
            }
            if repair
                .new
                .placement
                .members
                .iter()
                .any(|member| member.boot == *node)
            {
                observations.insert(
                    node.node_id.clone(),
                    ReplicaObservation {
                        boot_id: node.boot_id,
                        membership_revision: identity.membership_revision,
                        state: if state.local_disk_state == "Diskless" {
                            ReplicaState::Diskless
                        } else {
                            ReplicaState::Current
                        },
                        connected: true,
                        quorum: true,
                    },
                );
            }
        }
        Ok(observations)
    }

    async fn rebuild(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
        repair: &Repair,
        name: &str,
    ) -> Result<RebuildOutcome, ApiError> {
        let repo = &self.worker.repo;
        let mut draft = Draft::new(&*repo.store);
        let (journal, mut current) = repo.load_claimed_step(&mut draft, claim).await?;
        let snapshot: SnapshotRecord = draft.require(&snapshot_key(name)).await?;
        let parent = step.observed_disks.first().ok_or_else(internal)?;
        let state: DiskState = draft.require(&disk_state_key(parent.uid)).await?;
        if current.step_id != step.step_id
            || repair.snapshots.get(name) != Some(&snapshot.uid)
            || !draft.validate().await?
        {
            return Err(conflict());
        }
        let member = &repair.replacement;
        let registry =
            RegistryRepo::new(repo.store.clone(), &member.record.region).map_err(|_| internal())?;
        let node = registry
            .registered_node(&member.boot.node_id)
            .await
            .map_err(|_| conflict())?
            .ok_or_else(capacity)?;
        let mut volume = self
            .worker
            .snapshot_volume(&repair.new, member, &snapshot)
            .await?;
        let ceiling = placement::copy_limits(
            &node,
            &volume.pool_id,
            parent.layout,
            parent.desired.limits,
            true,
        )?;
        let identity = &repair.new.intended;
        let mut excluded = BTreeSet::from([repair.retiring.boot.node_id.clone()]);
        let (source, mut read, limits) = loop {
            let (source, read, limits) = match clone::source_reader(
                &self.worker,
                &snapshot,
                parent,
                &state,
                ceiling,
                false,
                |node| excluded.contains(node),
            )
            .await
            {
                Ok(source) => source,
                Err(ApiError::Unavailable(_)) => return Ok(RebuildOutcome::Unavailable),
                Err(error) => return Err(error),
            };
            match self
                .worker
                .command(
                    claim,
                    step,
                    binding(identity, &source),
                    StorageAction::ReadCopy(read.clone()),
                    "read-0",
                )
                .await
            {
                Ok(StorageObservation::CopyRead(_)) => break (source, read, limits),
                Err(ApiError::Unavailable(_)) => {
                    excluded.insert(source.node_id);
                }
                Err(error) => return Err(error),
                _ => return Err(internal()),
            }
        };
        volume.volume.size_bytes = read.copy.length_bytes;
        let key = rebuilt_key(&step.operation_id, snapshot.uid);
        let dest = binding(identity, &member.boot);
        let progress_key = clone::progress_key(&step.operation_id, snapshot.uid);
        let rebuilt = draft.read::<Rebuilt>(&key).await?;
        if rebuilt.is_none()
            && draft
                .read::<CopyProgress>(&progress_key)
                .await?
                .is_some_and(|progress| progress.source != read.copy)
        {
            // Invalidate the old read/write dispatch and verify every byte
            // against the new retained copy before sealing the replacement.
            draft.delete(&progress_key);
            draft.put(&disk_key(parse(&parent.name, ResourceKind::Disk)?)?, parent)?;
            current.reissue = Some(StepReissue {
                previous_step_id: step.step_id.clone(),
                effect_step_id: step.effect_step_id().into(),
            });
            current.step_id = format!("repair-source-{}", Uuid::new_v4().simple());
            repo.persist_step(
                draft,
                claim,
                journal,
                current,
                false,
                OperationUpdate::Running,
            )
            .await?;
            return Ok(RebuildOutcome::Reissued);
        }
        let mut rebuilt = if let Some(rebuilt) = rebuilt {
            rebuilt
        } else {
            match clone::transfer(
                &self.worker,
                claim,
                step,
                identity,
                &source,
                read.clone(),
                &member.boot,
                CopyDestination::Repair(volume.clone()),
                limits,
            )
            .await
            {
                Ok(_) => {}
                Err(TransferError::Source(ApiError::Unavailable(_))) => {
                    return Ok(RebuildOutcome::Unavailable);
                }
                Err(error) => return Err(error.into()),
            }
            let StorageObservation::CopySealed(copy) = self
                .worker
                .command(
                    claim,
                    step,
                    dest.clone(),
                    StorageAction::SealCopy {
                        volume: volume.clone(),
                        bytes: volume.volume.size_bytes,
                    },
                    &format!("seal-{}", snapshot.uid.simple()),
                )
                .await?
            else {
                return Err(internal());
            };
            let rebuilt = Rebuilt {
                copy,
                verified_bytes: 0,
                discard: false,
            };
            self.attest_rebuild(claim, step, &key, &rebuilt).await?;
            rebuilt
        };
        if rebuilt.discard {
            use sha2::{Digest, Sha256};
            let effect = format!(
                "discard-{:x}",
                Sha256::digest(&rebuilt.copy.backing.volume_id)[..16]
                    .iter()
                    .fold(0_u128, |value, byte| (value << 8) | u128::from(*byte))
            );
            self.worker
                .command(
                    claim,
                    step,
                    dest,
                    StorageAction::RemoveSnapshot {
                        volume,
                        copy: Some(rebuilt.copy.clone()),
                    },
                    &effect,
                )
                .await?;
            let mut draft = Draft::new(&*repo.store);
            let (_, current) = repo.load_claimed_step(&mut draft, claim).await?;
            let current_proof: Rebuilt = draft.require(&key).await?;
            if current.step_id != step.step_id
                || !current_proof.discard
                || current_proof.copy != rebuilt.copy
            {
                return Err(conflict());
            }
            draft.delete(&key);
            draft.delete(&clone::progress_key(&step.operation_id, snapshot.uid));
            let plan = draft.finish(cv_api::MutationPlan {
                compares: vec![],
                ops: vec![],
                result: (),
            });
            if !repo
                .store
                .txn(plan.compares, plan.ops, vec![])
                .await?
                .succeeded
            {
                return Err(conflict());
            }
            return Err(precondition(
                "Unpublished retained rebuild was discarded and must be recopied",
            ));
        }
        while rebuilt.verified_bytes < rebuilt.copy.length_bytes {
            read.offset = rebuilt.verified_bytes;
            read.bytes = clone::chunk_budget(limits).min(rebuilt.copy.length_bytes - read.offset);
            let source_read = match self
                .worker
                .command(
                    claim,
                    step,
                    binding(identity, &source),
                    StorageAction::ReadCopy(read.clone()),
                    "repair-verify-source",
                )
                .await
            {
                Ok(read) => read,
                Err(ApiError::Unavailable(_)) => return Ok(RebuildOutcome::Unavailable),
                Err(error) => return Err(error),
            };
            let destination = self
                .worker
                .command(
                    claim,
                    step,
                    dest.clone(),
                    StorageAction::ReadCopy(CopyRead {
                        volume: volume.clone(),
                        copy: rebuilt.copy.clone(),
                        luks_uuid: None,
                        extent_bytes: rebuilt.copy.length_bytes,
                        limits,
                        offset: read.offset,
                        bytes: read.bytes,
                    }),
                    "repair-verify-rebuild",
                )
                .await?;
            if source_read != destination {
                rebuilt.discard = true;
                self.attest_rebuild(claim, step, &key, &rebuilt).await?;
                return Err(precondition(
                    "Sealed retained copy differs from its captured extent",
                ));
            }
            rebuilt.verified_bytes += read.bytes;
            self.attest_rebuild(claim, step, &key, &rebuilt).await?;
        }
        Ok(RebuildOutcome::Verified)
    }

    async fn attest_rebuild(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
        key: &str,
        proof: &Rebuilt,
    ) -> Result<(), ApiError> {
        let mut draft = Draft::new(&*self.worker.repo.store);
        let (_, current) = self
            .worker
            .repo
            .load_claimed_step(&mut draft, claim)
            .await?;
        if current.step_id != step.step_id {
            return Err(conflict());
        }
        let prior: Option<Rebuilt> = draft.read(key).await?;
        if prior.as_ref().map_or(proof.verified_bytes != 0, |prior| {
            proof.copy != prior.copy
                || prior.discard
                || proof.verified_bytes < prior.verified_bytes
                || proof.verified_bytes - prior.verified_bytes > COPY_CHUNK_BYTES
        }) {
            return Err(conflict());
        }
        draft.put(key, proof)?;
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
        Ok(())
    }

    async fn advance(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
        next: StepPhase,
        proof: Option<FenceProof>,
        observed: Option<BTreeMap<String, ReplicaObservation>>,
    ) -> Result<(), ApiError> {
        let repo = &self.worker.repo;
        let mut draft = Draft::new(&*repo.store);
        let (journal, current) = repo.load_claimed_step(&mut draft, claim).await?;
        if current.step_id != step.step_id || journal.kind != MutationKind::Repair {
            return Err(conflict());
        }
        let key = repair_key(claim.operation_id());
        let mut repair: Repair = draft.require(&key).await?;
        let disk_key = disk_key(parse(&repair.old.name, ResourceKind::Disk)?)?;
        let mut disk: DiskRecord = draft.require(&disk_key).await?;
        let state_key = disk_state_key(disk.uid);
        let mut state: DiskState = draft.require(&state_key).await?;
        if state.active_operation.as_deref() != Some(claim.operation_id())
            || state.repair_operation != state.active_operation
            || disk.redundancy != Redundancy::Degraded
            || !repair.snapshots.keys().eq(state.snapshots.iter())
        {
            return Err(conflict());
        }
        if let Some(proof) = proof {
            if next != StepPhase::Initialize
                || proof.step != step.step_id
                || proof.operation != step.operation_id
                || proof.committed_revision == 0
                || proof.old != repair.old.intended
                || proof.intended != repair.old.intended
                || proof.binding.recipient != repair.retiring.boot
            {
                return Err(precondition(
                    "Repair exclusion differs from committed authority",
                ));
            }
            self.fence_boots(&mut draft, &repair).await?;
            repair.exclusion = Some(proof);
            state.placement.clone_from(&repair.new.placement);
            disk.membership = repair.new.placement.membership();
            disk.membership.revision = repair.new.intended.membership_revision;
        }
        repair.copy_started |=
            next == StepPhase::Copy || current.transition.phase == StepPhase::Copy;
        let done = next == StepPhase::Finalize;
        let cleaning = done && current.transition.phase == StepPhase::Cleanup;
        if cleaning {
            if repair.exclusion.is_none() {
                state
                    .held
                    .take_member(&repair.replacement)
                    .settle(&Reservation::default(), &mut draft)
                    .await?;
            }
            for (name, uid) in &repair.snapshots {
                let snapshot_key = snapshot_key(name);
                let mut snapshot: SnapshotRecord = draft.require(&snapshot_key).await?;
                let state_key = snapshot_state_key(*uid);
                let mut saved: SnapshotState = draft.require(&state_key).await?;
                if snapshot.uid != *uid
                    || snapshot.disk_uid != disk.uid
                    || snapshot.lifecycle != SnapshotLifecycle::Ready
                    || !saved.pins.is_empty()
                {
                    return Err(conflict());
                }
                saved
                    .held
                    .take_member(&repair.replacement)
                    .settle(&Reservation::default(), &mut draft)
                    .await?;
                if repair.exclusion.is_some() && repair.retiring.record.backing.is_some() {
                    // Exclusion fences live membership. It proves nothing
                    // about the readability of any other retained copy.
                    saved.pins.insert(claim.operation_id().into());
                }
                draft.put(&state_key, &saved)?;
                draft
                    .entry(&rebuilt_key(claim.operation_id(), *uid))
                    .await?;
                draft.delete(&rebuilt_key(claim.operation_id(), *uid));
                let key = clone::progress_key(claim.operation_id(), *uid);
                draft.entry(&key).await?;
                draft.delete(&key);
                snapshot.redundancy = Redundancy::Degraded;
                draft.put(&snapshot_key, &snapshot)?;
            }
            state.active_operation = None;
            state.repair_operation = None;
        }
        if done && !cleaning {
            self.fence_boots(&mut draft, &repair).await?;
            let (outgoing_topology, _) = Self::load_resources(&mut draft, &repair).await?;
            let mut retired = RetiredObjects {
                operation: Some(step.operation_id.clone()),
                member: repair.retiring.clone(),
                outgoing_topology: Some(outgoing_topology),
                live: state.held.take_member(&repair.retiring),
                snapshots: vec![],
                removed: 0,
            };
            for (name, uid) in &repair.snapshots {
                let key = snapshot_key(name);
                let mut snapshot: SnapshotRecord = draft.require(&key).await?;
                let state_key = snapshot_state_key(*uid);
                let mut saved: SnapshotState = draft.require(&state_key).await?;
                if snapshot.uid != *uid
                    || snapshot.disk_uid != disk.uid
                    || snapshot.lifecycle != SnapshotLifecycle::Ready
                    || snapshot.redundancy != Redundancy::Degraded
                    || !saved.pins.is_empty()
                {
                    return Err(conflict());
                }
                if repair.retiring.record.backing.is_some() {
                    let proof_key = rebuilt_key(claim.operation_id(), *uid);
                    let rebuilt: Rebuilt = draft.require(&proof_key).await?;
                    let progress_key = clone::progress_key(claim.operation_id(), *uid);
                    let progress: CopyProgress = draft.require(&progress_key).await?;
                    if rebuilt.discard
                        || rebuilt.copy.node_id != repair.replacement.boot.node_id
                        || rebuilt.copy.length_bytes != rebuilt.verified_bytes
                        || progress.verified_bytes != rebuilt.verified_bytes
                        || progress.extent_bytes != rebuilt.verified_bytes
                        || progress.recipient != repair.replacement.boot
                        || progress.source.node_id == repair.retiring.boot.node_id
                        || !snapshot.copies.contains(&progress.source)
                    {
                        return Err(precondition(
                            "A retained copy has not been verified read-only",
                        ));
                    }
                    draft.delete(&proof_key);
                    draft.delete(&progress_key);
                    let mut retired_snapshot = snapshot.clone();
                    retired_snapshot
                        .copies
                        .retain(|copy| copy.node_id == repair.retiring.boot.node_id);
                    retired
                        .snapshots
                        .push((retired_snapshot, saved.held.take_member(&repair.retiring)));
                    snapshot
                        .copies
                        .retain(|copy| copy.node_id != repair.retiring.boot.node_id);
                    snapshot.copies.push(rebuilt.copy);
                    draft.put(&state_key, &saved)?;
                }
                let required = repair
                    .new
                    .placement
                    .members
                    .iter()
                    .filter(|member| member.record.backing.is_some());
                if snapshot.copies.len() != required.clone().count()
                    || !required.clone().all(|member| {
                        snapshot
                            .copies
                            .iter()
                            .any(|copy| copy.node_id == member.boot.node_id)
                    })
                {
                    return Err(precondition(
                        "Retained copies do not cover the replacement membership",
                    ));
                }
                snapshot.redundancy = Redundancy::Full;
                draft.put(&key, &snapshot)?;
            }
            let retired_key = format!(
                "{RETIRED}{}/{}",
                disk.uid, repair.new.intended.membership_revision
            );
            draft.entry(&retired_key).await?;
            draft.put(&retired_key, &retired)?;
            disk.redundancy = Redundancy::Full;
            disk.observed_replicas = observed.ok_or_else(internal)?;
            state.active_operation = None;
            state.repair_operation = None;
        }
        if done && repair.writer_rebooted() {
            // Publish the surviving topology with the outgoing authority's
            // frozen boot. M6.5 fences that identity before promoting anyone.
            let admitted = repo
                .read_intent(claim.operation_id(), ADMITTED_STEP)
                .await?;
            let original = &admitted
                .transition
                .disks
                .first()
                .ok_or_else(internal)?
                .placement;
            let writer = &disk.primary.as_ref().ok_or_else(internal)?.node;
            if let Some(member) = state
                .placement
                .members
                .iter_mut()
                .find(|member| member.boot.node_id == writer.node_id)
            {
                *member = original
                    .members
                    .iter()
                    .find(|member| member.boot == *writer)
                    .ok_or_else(internal)?
                    .clone();
            }
            if state
                .placement
                .consumer
                .as_ref()
                .is_some_and(|consumer| consumer.boot.node_id == writer.node_id)
            {
                state.placement.consumer.clone_from(&original.consumer);
            }
        }
        draft.put(&key, &repair)?;
        draft.put(&state_key, &state)?;
        draft.put(&disk_key, &disk)?;
        let intent = if repair.exclusion.is_some() {
            repair.new
        } else {
            repair.old
        };
        let step = CommittedStep {
            operation_id: step.operation_id.clone(),
            step_id: format!("repair-{}", Uuid::new_v4().simple()),
            reissue: None,
            primary_recovery: None,
            kind: MutationKind::Repair,
            transition: StepTransition {
                phase: next,
                disks: vec![intent],
                required_evidence: vec![],
            },
            snapshot: None,
            vm: None,
            observed_disks: vec![disk],
            observed_snapshot: None,
            receipts: vec![],
        };
        let update = if cleaning {
            OperationUpdate::Failed(precondition("Repair was fenced and cleaned up"))
        } else if done {
            OperationUpdate::Succeeded(json!({"target": journal.target}))
        } else {
            OperationUpdate::Running
        };
        repo.persist_step(draft, claim, journal, step, done, update)
            .await?;
        Ok(())
    }

    async fn fence_boots(&self, draft: &mut Draft<'_>, repair: &Repair) -> Result<(), ApiError> {
        let registry = RegistryRepo::new(
            self.worker.repo.store.clone(),
            &repair.retiring.record.region,
        )
        .map_err(|_| internal())?;
        for boot in repair
            .new
            .placement
            .members
            .iter()
            .map(|member| &member.boot)
            .chain(
                repair
                    .new
                    .intended
                    .attachment
                    .as_ref()
                    .filter(|a| a.is_diskless())
                    .map(|a| {
                        repair
                            .new
                            .placement
                            .consumer
                            .as_ref()
                            .map_or(&a.compute, |c| &c.boot)
                    }),
            )
        {
            let evidence = registry
                .registered_node(&boot.node_id)
                .await
                .map_err(|_| conflict())?
                .ok_or_else(conflict)?;
            if evidence
                .status
                .inventory
                .and_then(|inventory| inventory.boot_id)
                != Some(boot.boot_id)
            {
                return Err(conflict());
            }
            draft.compares.extend(evidence.compares);
        }
        Ok(())
    }
}

pub(crate) async fn validate_repair_read(
    draft: &mut Draft<'_>,
    step: &CommittedStep,
    read: &CopyRead,
) -> Result<SnapshotRecord, ApiError> {
    let repair: Repair = draft.require(&repair_key(&step.operation_id)).await?;
    let name = repair
        .snapshots
        .iter()
        .find_map(|(name, uid)| (*uid == read.volume.snapshot_uid).then_some(name))
        .ok_or_else(denied)?;
    let snapshot: SnapshotRecord = draft.require(&snapshot_key(name)).await?;
    let saved: SnapshotState = draft.require(&snapshot_state_key(snapshot.uid)).await?;
    let rebuilt: Option<Rebuilt> = draft
        .read(&rebuilt_key(&step.operation_id, snapshot.uid))
        .await?;
    if step.kind != MutationKind::Repair
        || step.transition.phase != StepPhase::Copy
        || snapshot.disk_uid != read.volume.disk_uid
        || snapshot.uid != read.volume.snapshot_uid
        || snapshot.barrier_id != read.volume.barrier_id
        || snapshot.lifecycle != SnapshotLifecycle::Ready
        || read.luks_uuid.is_some()
        || !saved.pins.is_empty()
        || read.copy.node_id == repair.retiring.boot.node_id
        || !(snapshot.copies.contains(&read.copy)
            || rebuilt.is_some_and(|rebuilt| rebuilt.copy == read.copy))
    {
        return Err(denied());
    }
    Ok(snapshot)
}

async fn commit_draft(repo: &crate::StorageRepo, draft: Draft<'_>) -> Result<(), ApiError> {
    let plan = draft.finish(cv_api::MutationPlan {
        compares: vec![],
        ops: vec![],
        result: (),
    });
    if !repo
        .store
        .txn(plan.compares, plan.ops, vec![])
        .await?
        .succeeded
    {
        return Err(conflict());
    }
    Ok(())
}
