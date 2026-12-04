#[path = "common/admission_race.rs"]
mod admission_race;
mod common;
#[path = "common/lifecycle.rs"]
mod harness;

use std::sync::Arc;

use admission_race::PausedAdmission;
use common::*;
use cv_api::ApiError;
use cv_meta::MetaStore;
use cv_storage::{
    clone::CloneWorker, model::DiskLifecycle, operation::StepPhase, snapshot::SnapshotWorker,
};
use cv_storage::{StorageMutation, StorageRepo};
use harness::{work, worker};

#[tokio::test]
async fn clone_pin_and_snapshot_delete_are_mutually_exclusive() {
    for delete_first in [false, true] {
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
        let snapshot = f
            .repo
            .admit(
                &f.owner,
                &request(SNAPSHOT, StorageMutation::CreateSnapshot),
                &Checks,
            )
            .await
            .unwrap();
        let claim = f.repo.claim(&snapshot.name).await.unwrap();
        let snapshots = SnapshotWorker::new(lifecycle.as_ref().clone());
        snapshots.reconcile(&claim).await.unwrap();
        let dest = format!("{DISK}-clone");
        let clone = request(
            &dest,
            StorageMutation::Clone {
                disk: create(1),
                source: SNAPSHOT.into(),
            },
        );
        let delete = request(SNAPSHOT, StorageMutation::DeleteSnapshot);
        let pause = Arc::new(PausedAdmission::new(
            f.meta.clone(),
            if delete_first {
                format!("/storage/disks/{dest}")
            } else {
                format!("/storage/snapshots/{SNAPSHOT}")
            },
        ));
        let delayed = StorageRepo::new(pause.clone());
        let request = if delete_first {
            clone.clone()
        } else {
            delete.clone()
        };
        let owner = f.owner.clone();
        let losing = tokio::spawn(async move { delayed.admit(&owner, &request, &Checks).await });
        pause.planned.notified().await;
        let winner = if delete_first { &delete } else { &clone };
        let op = f.repo.admit(&f.owner, winner, &Checks).await.unwrap();
        pause.resume.notify_one();
        assert!(matches!(
            losing.await.unwrap(),
            Err(ApiError::FailedPrecondition(_))
        ));
        if delete_first {
            continue;
        }
        let clones = CloneWorker::new(lifecycle.as_ref().clone());
        let claim = f.repo.claim(&op.name).await.unwrap();
        transport.host.lock().unwrap().copy_write_failure = Some(1);
        assert!(clones.reconcile(&claim).await.is_err());
        let copying = f.repo.current_step(&op.name).await.unwrap();
        assert_eq!(copying.transition.phase, StepPhase::Copy);
        let disk = &copying.observed_disks[0];
        let source = copying.observed_snapshot.unwrap();
        assert_eq!(disk.lifecycle, DiskLifecycle::Creating);
        assert_ne!(disk.uid, source.disk_uid);
        assert_ne!(disk.luks_uuid, source.luks_uuid);
        assert_ne!(disk.envelope.as_ref(), Some(&source.envelope));
        assert_eq!(transport.host.lock().unwrap().copy_offsets, [0]);
        f.repo.release_claim(claim).await.unwrap();

        let claim = f.repo.claim(&op.name).await.unwrap();
        // A terminal source failure enters the journaled cleanup. Deny source
        // deletion while destination removal is still uncertain.
        transport
            .host
            .lock()
            .unwrap()
            .failed
            .extend(["read-copy", "remove-backing"]);
        assert!(clones.reconcile(&claim).await.is_err());
        assert_eq!(
            f.repo
                .current_step(&op.name)
                .await
                .unwrap()
                .transition
                .phase,
            StepPhase::Cleanup
        );
        assert!(f.repo.admit(&f.owner, &delete, &Checks).await.is_err());
        transport.host.lock().unwrap().failed.clear();
        clones.reconcile(&claim).await.unwrap();
        assert!(f.repo.get_disk(&f.owner, &dest).await.is_err());
        f.repo.admit(&f.owner, &delete, &Checks).await.unwrap();
    }
}

#[tokio::test]
async fn clone_replaces_an_unreachable_source_and_unpins_on_total_loss() {
    let f = Fixture::new().await;
    f.storage_nodes().await;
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
    let snapshot = f
        .repo
        .admit(
            &f.owner,
            &request(SNAPSHOT, StorageMutation::CreateSnapshot),
            &Checks,
        )
        .await
        .unwrap();
    let claim = f.repo.claim(&snapshot.name).await.unwrap();
    SnapshotWorker::new(lifecycle.as_ref().clone())
        .reconcile(&claim)
        .await
        .unwrap();
    f.repo.release_claim(claim).await.unwrap();
    let sources = f
        .repo
        .current_step(&snapshot.name)
        .await
        .unwrap()
        .observed_snapshot
        .unwrap()
        .copies;
    let destination = format!("{DISK}-clone");
    let quota = format!("/storage/budgets/quota/{PROJECT}");
    let initial = f.meta.get(quota.as_bytes()).await.unwrap().unwrap();
    let op = f
        .repo
        .admit(
            &f.owner,
            &request(
                &destination,
                StorageMutation::Clone {
                    source: SNAPSHOT.into(),
                    disk: create(1),
                },
            ),
            &Checks,
        )
        .await
        .unwrap();
    let worker = CloneWorker::new(lifecycle.as_ref().clone());
    let claim = f.repo.claim(&op.name).await.unwrap();
    transport.host.lock().unwrap().copy_write_failure = Some(1);
    assert!(worker.reconcile(&claim).await.is_err());
    let before = f.repo.current_step(&op.name).await.unwrap();
    assert_eq!(before.transition.phase, StepPhase::Copy);
    transport
        .host
        .lock()
        .unwrap()
        .unavailable_copy_sources
        .insert(sources[0].node_id.clone());
    assert!(worker.reconcile(&claim).await.is_err());
    let rebound = f.repo.current_step(&op.name).await.unwrap();
    assert_eq!(rebound.reissue.unwrap().previous_step_id, before.step_id);
    assert_eq!(transport.host.lock().unwrap().copy_offsets, [0, 0]);
    {
        let mut host = transport.host.lock().unwrap();
        assert!(host
            .actions
            .iter()
            .any(|command| command.step == rebound.step_id
                && command.action.name() == "read-copy"
                && command.binding.recipient.node_id == sources[1].node_id));
        host.unavailable_copy_sources
            .insert(sources[1].node_id.clone());
    }
    worker.reconcile(&claim).await.unwrap();
    assert!(f.repo.get_disk(&f.owner, &destination).await.is_err());
    assert_eq!(
        f.meta.get(quota.as_bytes()).await.unwrap().unwrap().value,
        initial.value
    );
    assert!(f.repo.pending_operations().await.unwrap().is_empty());
    f.repo
        .admit(
            &f.owner,
            &request(SNAPSHOT, StorageMutation::DeleteSnapshot),
            &Checks,
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn clone_range_timeout_fails_over_even_when_geometry_is_readable() {
    use cv_storage::fabric::StorageAction;

    let f = Fixture::new().await;
    f.storage_nodes().await;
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
    SnapshotWorker::new(lifecycle.as_ref().clone())
        .reconcile(&claim)
        .await
        .unwrap();
    f.repo.release_claim(claim).await.unwrap();
    let copies = f
        .repo
        .current_step(&capture.name)
        .await
        .unwrap()
        .observed_snapshot
        .unwrap()
        .copies;
    let destination = format!("{DISK}-clone");
    let quota = format!("/storage/budgets/quota/{PROJECT}");
    let before = f.meta.get(quota.as_bytes()).await.unwrap().unwrap().value;
    let op = f
        .repo
        .admit(
            &f.owner,
            &request(
                &destination,
                StorageMutation::Clone {
                    disk: create(1),
                    source: SNAPSHOT.into(),
                },
            ),
            &Checks,
        )
        .await
        .unwrap();
    let claim = f.repo.claim(&op.name).await.unwrap();
    let clone = CloneWorker::new(lifecycle.as_ref().clone());
    {
        let mut host = transport.host.lock().unwrap();
        host.range_timeout_sources.insert(copies[0].node_id.clone());
        host.copy_write_failure = Some(0);
    }
    assert!(matches!(
        clone.reconcile(&claim).await,
        Err(ApiError::Unavailable(_))
    ));
    let rebound = f.repo.current_step(&op.name).await.unwrap();
    assert!(rebound.reissue.is_some());
    {
        let mut host = transport.host.lock().unwrap();
        assert!(host.actions.iter().any(|command| {
            command.binding.recipient.node_id == copies[0].node_id
                && matches!(&command.action, StorageAction::ReadCopy(read) if read.bytes == 0)
        }));
        assert!(host.actions.iter().any(|command| {
            command.step == rebound.step_id
                && command.binding.recipient.node_id == copies[1].node_id
                && matches!(&command.action, StorageAction::ReadCopy(read) if read.bytes > 0)
        }));
        host.range_timeout_sources.insert(copies[1].node_id.clone());
    }
    clone.reconcile(&claim).await.unwrap();
    assert!(f.repo.get_disk(&f.owner, &destination).await.is_err());
    assert_eq!(
        f.meta.get(quota.as_bytes()).await.unwrap().unwrap().value,
        before
    );
    f.repo
        .admit(
            &f.owner,
            &request(SNAPSHOT, StorageMutation::DeleteSnapshot),
            &Checks,
        )
        .await
        .unwrap();
}
