mod common;
#[path = "common/lifecycle.rs"]
mod harness;

use common::*;
use cv_storage::StorageMutation;
use cv_storage::{
    model::{Redundancy, SnapshotLifecycle},
    operation::StepPhase,
    snapshot::SnapshotWorker,
};
use harness::{work, worker};

#[tokio::test]
async fn capture_requires_one_resumed_barrier_and_verified_partial_removal() {
    for stale in [false, true] {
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
        let worker = SnapshotWorker::new(lifecycle.as_ref().clone());
        {
            let mut host = transport.host.lock().unwrap();
            host.timeout_capture = !stale;
            host.bad_capture = stale;
            host.unavailable_remove = true;
        }
        assert!(worker.reconcile(&claim).await.is_err());
        let pending = f.repo.current_step(&op.name).await.unwrap();
        let snapshot = pending.observed_snapshot.unwrap();
        assert_eq!(pending.transition.phase, StepPhase::Cleanup);
        assert_eq!(snapshot.lifecycle, SnapshotLifecycle::Creating);
        assert_eq!(snapshot.redundancy, Redundancy::Degraded);
        assert!(snapshot.copies.is_empty());
        f.repo.release_claim(claim).await.unwrap();
        let claim = f.repo.claim(&op.name).await.unwrap();
        transport.host.lock().unwrap().unavailable_remove = false;
        worker.reconcile(&claim).await.unwrap();
        assert!(f.repo.get_snapshot(&f.owner, SNAPSHOT).await.is_err());
    }
}

#[tokio::test]
async fn snapshot_and_clone_denials_match_absent_resources() {
    use cv_api::ApiError;
    use cv_iam::Binding;

    let f = Fixture::new().await;
    f.storage_nodes().await;
    let (worker, _) = worker(&f);
    let disk = f
        .repo
        .admit(
            &f.owner,
            &request(DISK, StorageMutation::Create { disk: create(1) }),
            &Checks,
        )
        .await
        .unwrap();
    work(&f, &worker, &disk.name).await.unwrap();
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
    SnapshotWorker::new(worker.as_ref().clone())
        .reconcile(&claim)
        .await
        .unwrap();
    let source_only = identity("source-only");
    let mut policy = f.iam.get_iam_policy(DISK).await.unwrap();
    let binding = Binding {
        role: "compute.disk-admin".into(),
        members: vec![source_only.member().clone()],
        import_pair: None,
    };
    policy.bindings.push(binding.clone());
    f.iam.set_iam_policy(DISK, policy).await.unwrap();
    let destination_only = identity("destination-only");
    let mut project = f
        .iam
        .get_iam_policy(&format!("projects/{PROJECT}"))
        .await
        .unwrap();
    project.bindings.push(Binding {
        role: "project.editor".into(),
        members: vec![destination_only.member().clone()],
        import_pair: None,
    });
    f.iam
        .set_iam_policy(&format!("projects/{PROJECT}"), project)
        .await
        .unwrap();

    let nobody = identity("outsider");
    let missing = format!("{SNAPSHOT}-missing");
    let expected = f.repo.get_snapshot(&f.owner, &missing).await.unwrap_err();
    assert!(matches!(expected, ApiError::NotFound(_)));
    assert_eq!(
        f.repo
            .get_snapshot(&nobody, SNAPSHOT)
            .await
            .unwrap_err()
            .detail(),
        expected.detail()
    );
    assert_eq!(
        f.repo
            .get_snapshot(&nobody, &missing)
            .await
            .unwrap_err()
            .detail(),
        expected.detail()
    );
    let missing_disk = format!("{DISK}-missing");
    assert_eq!(
        f.repo
            .list_snapshots(&nobody, DISK)
            .await
            .unwrap_err()
            .detail(),
        f.repo
            .list_snapshots(&f.owner, &missing_disk)
            .await
            .unwrap_err()
            .detail()
    );
    for caller in [&source_only, &destination_only, &nobody] {
        for source in [SNAPSHOT, &missing, &format!("{missing_disk}/snapshots/s")] {
            let cloning = request(
                &format!("{DISK}-clone"),
                StorageMutation::Clone {
                    source: source.into(),
                    disk: create(1),
                },
            );
            assert_eq!(
                f.repo.admit(caller, &cloning, &Checks).await.unwrap_err(),
                expected
            );
        }
    }
    let mut policy = f.iam.get_iam_policy(DISK).await.unwrap();
    policy.bindings.push(Binding {
        members: vec![destination_only.member().clone()],
        ..binding
    });
    let mut policy = f.iam.set_iam_policy(DISK, policy).await.unwrap();
    let cloning = request(
        &format!("{DISK}-clone"),
        StorageMutation::Clone {
            source: SNAPSHOT.into(),
            disk: create(1),
        },
    );
    f.repo
        .admit(&destination_only, &cloning, &Checks)
        .await
        .unwrap();
    policy
        .bindings
        .retain(|entry| !entry.members.contains(destination_only.member()));
    f.iam.set_iam_policy(DISK, policy).await.unwrap();
    assert_eq!(
        f.repo
            .admit(&destination_only, &cloning, &Checks)
            .await
            .unwrap_err(),
        expected
    );
}
