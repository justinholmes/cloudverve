#[path = "common/admission_race.rs"]
mod admission_race;
mod common;
#[path = "common/lifecycle.rs"]
mod harness;

use std::{sync::Arc, time::Duration};

use admission_race::PausedAdmission;
use common::*;
use cv_meta::MetaStore;
use cv_registry::Role;
use cv_storage::{
    fabric::{IntentAuthority, StorageAction, StorageFailure},
    lifecycle::{LifecycleConfig, LifecycleWorker},
    model::{Redundancy, SnapshotRecord},
    operation::{CommittedStep, StepPhase},
    repair::RepairWorker,
    snapshot::SnapshotWorker,
};
use cv_storage::{StorageMutation, StorageRepo};
use harness::{storage_worker, work, worker, Config};
use serde_json::json;

async fn create_disk(f: &Fixture, lifecycle: &LifecycleWorker) -> CommittedStep {
    let disk = f
        .repo
        .admit(
            &f.owner,
            &request(DISK, StorageMutation::Create { disk: create(1) }),
            &Checks,
        )
        .await
        .unwrap();
    work(f, lifecycle, &disk.name).await.unwrap();
    f.repo.current_step(&disk.name).await.unwrap()
}

async fn capture_snapshot(f: &Fixture, lifecycle: &LifecycleWorker) -> SnapshotRecord {
    let capture = f
        .repo
        .admit(
            &f.owner,
            &request(SNAPSHOT, StorageMutation::CreateSnapshot),
            &Checks,
        )
        .await
        .unwrap();
    let claim = f.repo.claim(&capture.name).await.unwrap();
    SnapshotWorker::new(lifecycle.clone())
        .reconcile(&claim)
        .await
        .unwrap();
    f.repo.release_claim(claim).await.unwrap();
    f.repo
        .current_step(&capture.name)
        .await
        .unwrap()
        .observed_snapshot
        .unwrap()
}

#[tokio::test]
async fn repair_and_last_copy_removal_share_a_revision_fence() {
    for (tiebreaker, delete_first) in [(false, false), (false, true), (true, false)] {
        let f = Fixture::new().await;
        f.storage_nodes().await;
        let (lifecycle, transport) = worker(&f);
        let op = f
            .repo
            .admit(
                &f.owner,
                &request(DISK, StorageMutation::Create { disk: create(1) }),
                &Checks,
            )
            .await
            .unwrap();
        work(&f, &lifecycle, &op.name).await.unwrap();
        let disk = f.repo.current_step(&op.name).await.unwrap();
        let retiring = disk.transition.disks[0]
            .placement
            .members
            .iter()
            .find(|member| member.record.backing.is_none() == tiebreaker)
            .unwrap()
            .boot
            .clone();
        let op = f
            .repo
            .admit(
                &f.owner,
                &request(SNAPSHOT, StorageMutation::CreateSnapshot),
                &Checks,
            )
            .await
            .unwrap();
        let claim = f.repo.claim(&op.name).await.unwrap();
        SnapshotWorker::new(lifecycle.as_ref().clone())
            .reconcile(&claim)
            .await
            .unwrap();
        f.repo.release_claim(claim).await.unwrap();
        f.node("store-d", Role::Storage, |_, _| {}).await;
        let repairs = RepairWorker::new(lifecycle);
        let caller = storage_worker(&f).await;
        let delete = request(SNAPSHOT, StorageMutation::DeleteSnapshot);
        if delete_first {
            // A deletion whose admission is committed makes the retained
            // copy unavailable to a subsequent replacement plan.
            f.repo.admit(&f.owner, &delete, &Checks).await.unwrap();
            assert!(repairs
                .admit(&caller, DISK, &retiring, &Checks)
                .await
                .is_err());
            continue;
        }
        let pause = Arc::new(PausedAdmission::new(
            f.meta.clone(),
            format!("/storage/snapshots/{SNAPSHOT}"),
        ));
        let delayed = StorageRepo::new(pause.clone());
        let owner = f.owner.clone();
        let deleting = delete.clone();
        let losing = tokio::spawn(async move { delayed.admit(&owner, &deleting, &Checks).await });
        pause.planned.notified().await;
        let op = repairs
            .admit(&caller, DISK, &retiring, &Checks)
            .await
            .unwrap();
        pause.resume.notify_one();
        assert!(losing.await.unwrap().is_err());
        let claim = f.repo.claim(&op).await.unwrap();
        {
            let mut host = transport.host.lock().unwrap();
            host.lost_primary = Some(retiring.node_id.clone());
            host.stale_receipt = true;
        }
        assert!(repairs.reconcile(&claim).await.is_err());
        assert_eq!(
            f.repo.current_step(&op).await.unwrap().transition.phase,
            StepPhase::Fence
        );
        {
            let mut host = transport.host.lock().unwrap();
            host.stale_receipt = false;
            if tiebreaker {
                host.missing_tiebreaker = true;
            } else {
                host.corrupt_copy = true;
            }
        }
        assert!(repairs.reconcile(&claim).await.is_err());
        assert_eq!(
            f.repo.current_step(&op).await.unwrap().transition.phase,
            if tiebreaker {
                StepPhase::Initialize
            } else {
                StepPhase::Copy
            }
        );
        assert_eq!(
            f.repo.get_disk(&f.owner, DISK).await.unwrap().redundancy,
            Redundancy::Degraded
        );
        assert_eq!(
            f.repo
                .get_snapshot(&f.owner, SNAPSHOT)
                .await
                .unwrap()
                .redundancy,
            Redundancy::Degraded
        );
        assert!(f.repo.admit(&f.owner, &delete, &Checks).await.is_err());
        if tiebreaker {
            transport.host.lock().unwrap().missing_tiebreaker = false;
            repairs.reconcile(&claim).await.unwrap();
            assert_eq!(
                f.repo.get_disk(&f.owner, DISK).await.unwrap().redundancy,
                Redundancy::Full
            );
            assert_eq!(
                f.repo
                    .get_snapshot(&f.owner, SNAPSHOT)
                    .await
                    .unwrap()
                    .redundancy,
                Redundancy::Full
            );
        }
    }
}

#[tokio::test]
async fn repair_rebinds_replacement_and_reconciles_retired_charges() {
    let f = Fixture::new().await;
    f.storage_nodes().await;
    let (lifecycle, transport) = worker(&f);
    let op = f
        .repo
        .admit(
            &f.owner,
            &request(DISK, StorageMutation::Create { disk: create(1) }),
            &Checks,
        )
        .await
        .unwrap();
    work(&f, &lifecycle, &op.name).await.unwrap();
    let step = f.repo.current_step(&op.name).await.unwrap();
    let retiring = step.transition.disks[0]
        .placement
        .members
        .iter()
        .find(|member| member.record.backing.is_some())
        .unwrap()
        .boot
        .clone();
    let survivor = step.transition.disks[0]
        .placement
        .members
        .iter()
        .find(|member| member.boot != retiring && member.record.backing.is_some())
        .unwrap()
        .boot
        .clone();
    let retired_budget = format!("/storage/budgets/pools/{REGION}/{}/", retiring.node_id);
    let (before, _) = f
        .meta
        .range(retired_budget.as_bytes(), usize::MAX)
        .await
        .unwrap();
    assert!(before.iter().any(
        |entry| serde_json::from_slice::<serde_json::Value>(&entry.value)
            .unwrap()
            .as_object()
            .unwrap()
            .values()
            .any(|value| value.as_u64().unwrap() > 0)
    ));
    f.node("store-d", Role::Storage, |_, _| {}).await;
    let repairs = RepairWorker::new(lifecycle);
    let caller = storage_worker(&f).await;
    let op = repairs
        .admit(&caller, DISK, &retiring, &Checks)
        .await
        .unwrap();
    let claim = f.repo.claim(&op).await.unwrap();
    {
        let mut host = transport.host.lock().unwrap();
        host.lost_primary = Some(retiring.node_id.clone());
        host.failed.insert("repair-drbd");
    }
    assert!(repairs.reconcile(&claim).await.is_err());
    let initializing = f.repo.current_step(&op).await.unwrap();
    assert_eq!(initializing.transition.phase, StepPhase::Initialize);
    transport.host.lock().unwrap().pin_version = 2;
    let configured = Config(transport.clone())
        .replication(&initializing.transition.disks[0], None)
        .await
        .unwrap();
    assert!(configured
        .resource
        .peers
        .iter()
        .all(|peer| peer.credential.version.get() == 2));
    let rebooted = reboot_node(&f, "store-d").await;
    let survivor = reboot_node(&f, &survivor.node_id).await;
    {
        let mut host = transport.host.lock().unwrap();
        host.failed.clear();
        host.failed.insert("remove-backing");
    }
    repairs.reconcile(&claim).await.unwrap();
    assert_eq!(
        f.repo.get_disk(&f.owner, DISK).await.unwrap().redundancy,
        Redundancy::Full
    );
    assert!(transport
        .host
        .lock()
        .unwrap()
        .actions
        .iter()
        .any(|command| {
            command.action.name() == "repair-drbd"
                && command.binding.recipient == rebooted
                && command.step != initializing.step_id
        }));
    {
        let host = transport.host.lock().unwrap();
        let (resource, previous) = host
            .actions
            .iter()
            .find_map(|command| match &command.action {
                StorageAction::RepairDrbd {
                    resource, previous, ..
                } => Some((resource, previous)),
                _ => None,
            })
            .unwrap();
        assert!(resource.peers.iter().chain(&previous.peers).all(|peer| peer
            .credential
            .version
            .get()
            == 1));
    }
    assert!(transport
        .host
        .lock()
        .unwrap()
        .actions
        .iter()
        .any(|command| {
            command.node_effect_id() == "repair-rebind-membership"
                && command.binding.recipient == survivor
        }));
    let (held, _) = f
        .meta
        .range(retired_budget.as_bytes(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(held[0].value, before[0].value);
    assert!(repairs.reconcile_retired().await.is_err());
    transport.host.lock().unwrap().pin_version = 3;
    {
        let mut host = transport.host.lock().unwrap();
        host.failed.clear();
        host.failed.insert("retire");
        host.lost_primary = None;
    }
    assert!(repairs.reconcile_retired().await.is_err());
    assert_eq!(
        f.meta.get(&before[0].key).await.unwrap().unwrap().value,
        before[0].value
    );
    let returned = reboot_node(&f, &retiring.node_id).await;
    let saved_rows = remove_rows(&*f.meta, &[b"/storage/drbd-", b"/secrets/"]).await;
    let (rows, _) = f.meta.range(b"/storage/retired/", 1).await.unwrap();
    let queued = &rows[0];
    let mut legacy: serde_json::Value = serde_json::from_slice(&queued.value).unwrap();
    legacy.as_object_mut().unwrap().remove("outgoing_topology");
    let update = |value| cv_meta::Op::Put {
        key: queued.key.clone(),
        value,
        lease: None,
    };
    f.meta
        .txn(
            vec![],
            vec![update(serde_json::to_vec(&legacy).unwrap())],
            vec![],
        )
        .await
        .unwrap();
    assert!(matches!(repairs.reconcile_retired().await,
        Err(cv_api::ApiError::FailedPrecondition(message))
            if message == StorageFailure::DrbdTopologyUnavailable.status().message()));
    f.meta
        .txn(vec![], vec![update(queued.value.clone())], vec![])
        .await
        .unwrap();
    transport.host.lock().unwrap().failed.clear();
    repairs.reconcile_retired().await.unwrap();
    repairs.reconcile_retired().await.unwrap();
    {
        let host = transport.host.lock().unwrap();
        for action in ["remove-drbd", "remove-backing", "retire"] {
            assert!(host.actions.iter().any(|command| {
                command.action.name() == action && command.binding.recipient == returned
            }));
        }
        assert!(host.actions.iter().any(|command| {
            command.binding.recipient == returned
                && matches!(&command.action, StorageAction::RemoveDrbd(resource)
                    if resource.peers.iter().all(|peer| peer.credential.version.get() == 1))
        }));
    }
    assert!(f
        .meta
        .range(b"/storage/retired/", usize::MAX)
        .await
        .unwrap()
        .0
        .is_empty());
    let (released, _) = f
        .meta
        .range(retired_budget.as_bytes(), usize::MAX)
        .await
        .unwrap();
    assert!(released.iter().all(
        |entry| serde_json::from_slice::<serde_json::Value>(&entry.value)
            .unwrap()
            .as_object()
            .unwrap()
            .values()
            .all(|value| value.as_u64() == Some(0))
    ));

    // The retired host is registered and has capacity again, but the
    // surviving agents have permanently excluded its kernel endpoint.
    f.meta.txn(vec![], saved_rows, vec![]).await.unwrap();
    f.node("store-e", Role::Storage, |_, _| {}).await;
    let final_step = f.repo.current_step(&op).await.unwrap();
    let next_retiring = final_step.transition.disks[0]
        .placement
        .members
        .iter()
        .find(|member| member.record.backing.is_some() && member.boot != rebooted)
        .unwrap()
        .boot
        .clone();
    let second = repairs
        .admit(&caller, DISK, &next_retiring, &Checks)
        .await
        .unwrap();
    let repair = f
        .meta
        .get(format!("/storage/repair/{second}").as_bytes())
        .await
        .unwrap()
        .unwrap();
    let record: serde_json::Value = serde_json::from_slice(&repair.value).unwrap();
    assert_eq!(record["replacement"]["boot"]["node_id"], "store-e");
}

#[tokio::test]
async fn repair_replays_a_fence_through_dispatch_with_outgoing_metadata_removed() {
    let f = Fixture::new().await;
    f.storage_nodes().await;
    let (lifecycle, transport) = worker(&f);
    let placed = create_disk(&f, &lifecycle).await;
    let retiring = placed.transition.disks[0].placement.members[0].boot.clone();
    f.node("store-d", Role::Storage, |_, _| {}).await;
    let repairs = RepairWorker::new(lifecycle);
    let operation = repairs
        .admit(&storage_worker(&f).await, DISK, &retiring, &Checks)
        .await
        .unwrap();
    let claim = f.repo.claim(&operation).await.unwrap();
    transport.host.lock().unwrap().fail_after_one_exclusion = true;
    assert!(repairs.reconcile(&claim).await.is_err());
    let prior = transport
        .host
        .lock()
        .unwrap()
        .actions
        .iter()
        .find(|command| command.operation == operation && command.action.name() == "exclude-drbd")
        .cloned()
        .unwrap();

    remove_rows(
        &*f.meta,
        &[
            b"/storage/drbd-pin/",
            b"/storage/drbd-resource/",
            b"/secrets/",
        ],
    )
    .await;
    let key = format!("/storage/repair/{operation}").into_bytes();
    let saved = f.meta.get(&key).await.unwrap().unwrap();
    let writing = |value| cv_meta::Op::Put {
        key: key.clone(),
        value,
        lease: None,
    };
    let mut legacy: serde_json::Value = serde_json::from_slice(&saved.value).unwrap();
    legacy.as_object_mut().unwrap().remove("outgoing_topology");
    remove_rows(&*f.meta, &[b"/storage/drbd-topology/"]).await;
    f.meta
        .txn(
            vec![],
            vec![writing(serde_json::to_vec(&legacy).unwrap())],
            vec![],
        )
        .await
        .unwrap();
    assert!(matches!(repairs.reconcile(&claim).await,
        Err(cv_api::ApiError::FailedPrecondition(message))
            if message == StorageFailure::DrbdTopologyUnavailable.status().message()));
    f.meta
        .txn(vec![], vec![writing(saved.value)], vec![])
        .await
        .unwrap();
    transport.host.lock().unwrap().fail_after_one_exclusion = false;
    assert!(repairs.reconcile(&claim).await.is_err());
    let replayed = transport
        .host
        .lock()
        .unwrap()
        .actions
        .iter()
        .filter(|command| {
            command.action == prior.action
                && command.binding == prior.binding
                && command.step == prior.step
        })
        .count();
    assert_eq!(replayed, 2);
    assert_eq!(
        f.repo
            .current_step(&operation)
            .await
            .unwrap()
            .transition
            .phase,
        StepPhase::Initialize
    );
}

#[tokio::test]
async fn failed_repair_cleans_up_the_rebuild_and_keeps_the_last_potentially_intact_copy_pinned() {
    let f = Fixture::new().await;
    f.storage_nodes().await;
    let (lifecycle, transport) = worker(&f);
    let placed = create_disk(&f, &lifecycle).await;
    let captured = capture_snapshot(&f, &lifecycle).await;
    let retiring = placed.transition.disks[0]
        .placement
        .members
        .iter()
        .find(|member| member.boot.node_id == captured.copies[0].node_id)
        .unwrap()
        .boot
        .clone();
    let survivor = captured.copies[1].node_id.clone();
    f.node("store-d", Role::Storage, |_, _| {}).await;
    let repair = RepairWorker::new(lifecycle);
    let caller = storage_worker(&f).await;
    let operation = repair
        .admit(&caller, DISK, &retiring, &Checks)
        .await
        .unwrap();
    {
        let mut host = transport.host.lock().unwrap();
        host.lost_primary = Some(retiring.node_id.clone());
        host.unavailable_copy_sources.insert(survivor);
    }
    let claim = f.repo.claim(&operation).await.unwrap();
    repair.reconcile(&claim).await.unwrap();
    assert!(f.repo.pending_operations().await.unwrap().is_empty());
    assert_eq!(
        f.repo.get_disk(&f.owner, DISK).await.unwrap().redundancy,
        Redundancy::Degraded
    );
    let snapshot: SnapshotRecord = serde_json::from_slice(
        &f.meta
            .get(format!("/storage/snapshots/{SNAPSHOT}").as_bytes())
            .await
            .unwrap()
            .unwrap()
            .value,
    )
    .unwrap();
    assert_eq!(snapshot.redundancy, Redundancy::Degraded);
    assert_eq!(snapshot.copies, captured.copies);
    let pin = f
        .meta
        .get(format!("/storage/snapshot-state/{}", snapshot.uid).as_bytes())
        .await
        .unwrap()
        .unwrap();
    let pin: serde_json::Value = serde_json::from_slice(&pin.value).unwrap();
    assert_eq!(pin["pins"], json!([operation]));
    assert!(transport
        .host
        .lock()
        .unwrap()
        .actions
        .iter()
        .any(|command| {
            command.action.name() == "remove-snapshot"
                && command.binding.recipient.node_id == "store-d"
        }));
    assert!(f
        .meta
        .range(b"/storage/retired/", usize::MAX)
        .await
        .unwrap()
        .0
        .is_empty());
    transport.host.lock().unwrap().lost_primary = None;
    reboot_node(&f, &retiring.node_id).await;
    repair.reconcile_retired().await.unwrap();
    assert!(transport
        .host
        .lock()
        .unwrap()
        .actions
        .iter()
        .all(|command| {
            command.action.name() != "remove-snapshot"
                || command.binding.recipient.node_id != retiring.node_id
        }));
    assert!(matches!(
        f.repo
            .admit(
                &f.owner,
                &request(SNAPSHOT, StorageMutation::DeleteSnapshot),
                &Checks,
            )
            .await,
        Err(cv_api::ApiError::FailedPrecondition(_))
    ));
}

#[tokio::test]
async fn repair_replacement_reboot_after_sealing_runs_fenced_cleanup() {
    let f = Fixture::new().await;
    f.storage_nodes().await;
    let (lifecycle, transport) = worker(&f);
    let placed = create_disk(&f, &lifecycle).await;
    let snapshot = capture_snapshot(&f, &lifecycle).await;
    let retiring = &placed.transition.disks[0]
        .placement
        .members
        .iter()
        .find(|member| member.boot.node_id == snapshot.copies[0].node_id)
        .unwrap()
        .boot;
    let replacement = f.node("store-d", Role::Storage, |_, _| {}).await.1;
    let old_boot = cv_storage::model::NodeBoot {
        node_id: "store-d".into(),
        boot_id: replacement.boot_id.unwrap(),
    };
    let repairs = RepairWorker::new(lifecycle);
    let operation = repairs
        .admit(&storage_worker(&f).await, DISK, retiring, &Checks)
        .await
        .unwrap();
    let extent = snapshot.copies[1].length_bytes;
    // Resume just before the final chunk so the test only transfers 512 bytes.
    f.meta
        .put(
            format!("/storage/copy-progress/{operation}/{}", snapshot.uid).into_bytes(),
            serde_json::to_vec(&json!({
                "source": snapshot.copies[1], "recipient": old_boot,
                "extent_bytes": extent, "verified_bytes": extent - 512,
            }))
            .unwrap(),
            None,
        )
        .await
        .unwrap();
    {
        let mut host = transport.host.lock().unwrap();
        host.lost_primary = Some(retiring.node_id.clone());
        host.unavailable_copy_sources
            .insert(old_boot.node_id.clone());
    }
    let claim = f.repo.claim(&operation).await.unwrap();
    assert!(matches!(
        repairs.reconcile(&claim).await,
        Err(cv_api::ApiError::Unavailable(_))
    ));
    let copying = f.repo.current_step(&operation).await.unwrap();
    assert_eq!(copying.transition.phase, StepPhase::Copy);
    let sealed = transport
        .host
        .lock()
        .unwrap()
        .actions
        .iter()
        .find(|command| {
            command.action.name() == "seal-copy" && command.binding.recipient == old_boot
        })
        .unwrap()
        .clone();
    assert!(f
        .meta
        .get(format!("/storage/rebuilt/{operation}/{}", snapshot.uid).as_bytes())
        .await
        .unwrap()
        .is_some());
    let new_boot = reboot_node(&f, &old_boot.node_id).await;
    transport
        .host
        .lock()
        .unwrap()
        .unavailable_copy_sources
        .clear();
    repairs.reconcile(&claim).await.unwrap();
    assert!(f.repo.pending_operations().await.unwrap().is_empty());
    let completed = f.repo.current_step(&operation).await.unwrap();
    assert_eq!(completed.transition.phase, StepPhase::Finalize);
    assert_eq!(completed.observed_disks[0].redundancy, Redundancy::Degraded);
    let state = f
        .meta
        .get(format!("/storage/disk-state/{}", snapshot.disk_uid).as_bytes())
        .await
        .unwrap()
        .unwrap();
    let state: serde_json::Value = serde_json::from_slice(&state.value).unwrap();
    assert_eq!(state["repair_operation"], serde_json::Value::Null);
    let cleanup = transport
        .host
        .lock()
        .unwrap()
        .actions
        .iter()
        .find(|command| {
            command.action.name() == "remove-snapshot" && command.binding.recipient == new_boot
        })
        .unwrap()
        .clone();
    let cleanup_step = f.repo.read_intent(&operation, &cleanup.step).await.unwrap();
    assert_eq!(cleanup_step.transition.phase, StepPhase::Cleanup);
    assert_eq!(
        cleanup_step.reissue.unwrap().previous_step_id,
        copying.step_id
    );
    assert!(f.repo.validate(&sealed).await.is_err());
}

#[tokio::test(start_paused = true)]
async fn retired_sweep_retries_on_endpoint_return_and_periodically() {
    let f = Fixture::new().await;
    f.storage_nodes().await;
    let (lifecycle, transport) = worker(&f);
    let placed = create_disk(&f, &lifecycle).await;
    let retiring = &placed.transition.disks[0]
        .placement
        .members
        .iter()
        .find(|member| member.record.backing.is_some())
        .unwrap()
        .boot;
    f.node("store-d", Role::Storage, |_, _| {}).await;
    let repairs = RepairWorker::new(lifecycle);
    let operation = repairs
        .admit(&storage_worker(&f).await, DISK, retiring, &Checks)
        .await
        .unwrap();
    transport.host.lock().unwrap().lost_primary = Some(retiring.node_id.clone());
    let claim = f.repo.claim(&operation).await.unwrap();
    repairs.reconcile(&claim).await.unwrap();
    assert!(f.repo.pending_operations().await.unwrap().is_empty());
    tokio::task::yield_now().await;
    let budget = format!("/storage/budgets/pools/{REGION}/{}/", retiring.node_id);
    let (charged, _) = f.meta.range(budget.as_bytes(), usize::MAX).await.unwrap();
    {
        let mut host = transport.host.lock().unwrap();
        host.lost_primary = None;
        host.failed.insert("remove-backing");
    }
    let returned = reboot_node(&f, &retiring.node_id).await;
    tokio::time::timeout(Duration::from_secs(1), async {
        while !transport
            .host
            .lock()
            .unwrap()
            .actions
            .iter()
            .any(|command| {
                command.action.name() == "remove-drbd" && command.binding.recipient == returned
            })
        {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        f.meta.get(&charged[0].key).await.unwrap().unwrap().value,
        charged[0].value
    );
    transport.host.lock().unwrap().failed.clear();
    tokio::time::advance(Duration::from_secs(30)).await;
    tokio::time::timeout(Duration::from_secs(1), async {
        while !f
            .meta
            .range(b"/storage/retired/", 1)
            .await
            .unwrap()
            .0
            .is_empty()
        {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    let released = f.meta.get(&charged[0].key).await.unwrap().unwrap();
    let released: serde_json::Value = serde_json::from_slice(&released.value).unwrap();
    assert!(released
        .as_object()
        .unwrap()
        .values()
        .all(|value| value.as_u64() == Some(0)));
}

#[tokio::test]
async fn repair_releases_guard_for_m65_takeover_after_writer_reboot() {
    use cv_storage::fence::FenceCoordinator;

    let f = Fixture::new().await;
    f.storage_nodes().await;
    let compute = f.compute().await;
    let (lifecycle, transport) = worker(&f);
    let disk = f
        .repo
        .admit(
            &f.owner,
            &request(DISK, StorageMutation::Create { disk: create(1) }),
            &Checks,
        )
        .await
        .unwrap();
    work(&f, &lifecycle, &disk.name).await.unwrap();
    ready_vm(&f, VM, compute).await;
    let attach = f
        .repo
        .admit(
            &f.owner,
            &request(DISK, StorageMutation::Attach { vm: VM.into() }),
            &Checks,
        )
        .await
        .unwrap();
    work(&f, &lifecycle, &attach.name).await.unwrap();
    let attached = f.repo.current_step(&attach.name).await.unwrap();
    let disk = &attached.observed_disks[0];
    let writer = disk.primary.as_ref().unwrap().node.clone();
    let other = attached.transition.disks[0]
        .placement
        .members
        .iter()
        .find(|member| member.boot != writer && member.record.backing.is_some())
        .unwrap()
        .boot
        .clone();
    let repairs = RepairWorker::new(lifecycle.clone());
    let caller = storage_worker(&f).await;
    f.node("store-d", Role::Storage, |_, _| {}).await;
    let op = repairs.admit(&caller, DISK, &other, &Checks).await.unwrap();
    reboot_node(&f, &writer.node_id).await;
    let claim = f.repo.claim(&op).await.unwrap();
    repairs.reconcile(&claim).await.unwrap();
    assert!(f.repo.pending_operations().await.unwrap().is_empty());
    let completed = f.repo.current_step(&op).await.unwrap();
    assert_eq!(completed.observed_disks[0].primary, disk.primary);
    let before = transport.host.lock().unwrap().actions.len();
    {
        let mut host = transport.host.lock().unwrap();
        host.lost_primary = Some(writer.node_id);
        host.quorum_loss = true;
    }
    let proof = FenceCoordinator::new(lifecycle)
        .promote_storage(&caller, disk.uid, other)
        .await
        .unwrap();
    assert_eq!(proof.old.primary, disk.primary);
    assert_eq!(proof.intended.primary_epoch, proof.old.primary_epoch + 1);
    assert!(transport.host.lock().unwrap().actions[before..]
        .iter()
        .all(|command| command.action.name() != "promote"));
}
