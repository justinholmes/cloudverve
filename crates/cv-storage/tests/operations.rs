mod common;

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use async_trait::async_trait;
use common::*;
use cv_api::{ApiError, OperationUpdate, Operations};
use cv_iam::{Binding, Member, Principal, Provenance};
use cv_meta::{
    Compare, KeyValue, LeaseId, MemStore, MetaError, MetaStore, Op, Revision, TxnResult,
    WatchStream,
};
use cv_storage::{
    model::RequestedLimits,
    operation::{
        EvidenceBinding, ReceiptOutcome, ReservationDelta, StepPhase, StepReceipt, ADMITTED_STEP,
    },
    StorageMutation, StorageRepo,
};
use serde_json::json;

async fn account(f: &Fixture, name: &str) -> Principal {
    let account = f.iam.create_service_account(PROJECT, name).await.unwrap();
    let identity = Principal::new(
        Member::ServiceAccount {
            account: account.id(),
            uid: Some(account.uid),
        },
        vec![],
        Provenance::Native,
    )
    .unwrap();
    let mut policy = f.iam.get_iam_policy(SCOPE).await.unwrap();
    policy.bindings.push(Binding {
        role: "compute.disk-admin".into(),
        members: vec![identity.member().clone()],
        import_pair: None,
    });
    f.iam.set_iam_policy(SCOPE, policy).await.unwrap();
    identity
}

#[tokio::test]
async fn storage_replay_returns_original_operation_and_rejects_changed_args() {
    let f = Fixture::new().await;
    f.storage_nodes().await;
    let caller = account(&f, "writer").await;
    let transport = Arc::new(LostReply {
        store: f.meta.clone(),
        drop_reply: AtomicBool::new(true),
    });
    let repo = StorageRepo::new(transport.clone());
    let initial = request(DISK, StorageMutation::Create { disk: create(2) });
    let operation = repo.admit(&caller, &initial, &Checks).await.unwrap();
    assert!(!transport.drop_reply.load(Ordering::SeqCst));

    let mut same = initial.clone();
    let StorageMutation::Create { disk } = &mut same.mutation else {
        unreachable!()
    };
    disk.layout = Some(cv_api::values::ReplicaLayout::TwoDiskful);
    disk.limits = RequestedLimits {
        iops: Some(1_000),
        mbps: Some(125),
    };
    assert_eq!(
        repo.admit(&caller, &same, &Checks).await.unwrap(),
        operation
    );

    let mut changed = same.clone();
    if let StorageMutation::Create { disk } = &mut changed.mutation {
        disk.size_gib = 3;
    }
    assert!(matches!(
        repo.admit(&caller, &changed, &Checks).await,
        Err(ApiError::Aborted(_))
    ));
    assert!(matches!(
        repo.admit(&f.owner, &initial, &Checks).await,
        Err(ApiError::AlreadyExists(_))
    ));
    assert!(matches!(
        repo.admit(&identity("outsider"), &initial, &Checks).await,
        Err(ApiError::PermissionDenied(_))
    ));
    let disk = mark_ready(&repo, &operation.name).await;
    let delete = request(DISK, StorageMutation::Delete);
    let deletion = repo.admit(&caller, &delete, &Checks).await.unwrap();
    complete_removal(&repo, &deletion.name).await;
    assert_eq!(
        repo.admit(&caller, &delete, &Checks).await.unwrap(),
        deletion
    );
    assert!(matches!(
        repo.admit(&f.owner, &delete, &Checks).await,
        Err(ApiError::NotFound(_))
    ));
    assert!(f
        .meta
        .get(format!("/iam/disk-policies/{}", disk.uid).as_bytes())
        .await
        .unwrap()
        .is_none());
    let finished = Operations::new(f.meta.clone())
        .get(&deletion.name)
        .await
        .unwrap();
    assert_eq!(finished.response, Some(json!({"target": DISK})));

    f.iam
        .delete_service_account("tenant-one/writer")
        .await
        .unwrap();
    let replacement = account(&f, "writer").await;
    assert_ne!(caller.stable_identity(), replacement.stable_identity());
    assert!(matches!(
        repo.admit(&caller, &delete, &Checks).await,
        Err(ApiError::Unauthenticated(_))
    ));
    assert!(matches!(
        repo.admit(&replacement, &delete, &Checks).await,
        Err(ApiError::NotFound(_))
    ));
    let restored = repo.admit(&replacement, &initial, &Checks).await.unwrap();
    assert_ne!(restored, operation);
    assert_ne!(
        repo.read_intent(&restored.name, ADMITTED_STEP)
            .await
            .unwrap()
            .observed_disks[0]
            .uid,
        disk.uid
    );
}

#[tokio::test]
async fn worker_lease_and_disk_revision_fence_every_step() {
    let f = Fixture::new().await;
    f.storage_nodes().await;
    let operation = f
        .repo
        .admit(
            &f.owner,
            &request(DISK, StorageMutation::Create { disk: create(10) }),
            &Checks,
        )
        .await
        .unwrap();
    let disk = mark_ready(&f.repo, &operation.name).await;
    let deletion = f
        .repo
        .admit(&f.owner, &request(DISK, StorageMutation::Delete), &Checks)
        .await
        .unwrap();
    let op = &deletion.name;
    let first = f.repo.claim(op).await.unwrap();
    let revision = plan_remove(&f.repo, &first).await;
    let requirements = f
        .repo
        .current_step(op)
        .await
        .unwrap()
        .transition
        .required_evidence;
    assert_eq!(first.disk_revisions()[DISK], revision);
    assert!(matches!(f.repo.claim(op).await, Err(ApiError::Aborted(_))));

    f.advance_with_live_storage(31).await;
    let second = f.repo.claim(op).await.unwrap();
    let step = f.repo.current_step(op).await.unwrap();
    assert_eq!(step.step_id, "remove");
    assert_eq!(step.transition.required_evidence, requirements);
    let expired = advance(&f.repo, op, "expired", StepPhase::Verify).await;
    assert!(matches!(
        f.repo.commit_step(&first, expired).await,
        Err(ApiError::Aborted(_))
    ));

    let mut stale_claim = advance(&f.repo, op, "stale-claim", StepPhase::Verify).await;
    stale_claim.receipts.push(StepReceipt {
        claim_id: first.id(),
        operation_id: op.clone(),
        step_id: "remove".into(),
        evidence: requirements[0].clone(),
        outcome: ReceiptOutcome::Verified,
        proof: json!({"object_absent": true}),
    });
    assert!(matches!(
        f.repo.commit_step(&second, stale_claim).await,
        Err(ApiError::FailedPrecondition(_))
    ));

    let mut stale = advance(&f.repo, op, "stale", StepPhase::Verify).await;
    let mut old = requirements[0].clone();
    let EvidenceBinding::Disk(binding) = &mut old.binding else {
        panic!("disk removal evidence")
    };
    binding.attachment_generation += 1;
    stale.receipts.push(StepReceipt {
        claim_id: second.id(),
        operation_id: op.clone(),
        step_id: "remove".into(),
        evidence: old,
        outcome: ReceiptOutcome::Verified,
        proof: json!({"object_absent": true}),
    });
    assert!(matches!(
        f.repo.commit_step(&second, stale).await,
        Err(ApiError::FailedPrecondition(_))
    ));

    let ledger = f
        .meta
        .range(b"/storage/budgets/", usize::MAX)
        .await
        .unwrap()
        .0;
    let mut uncertain = following(&f.repo, &second, "uncertain", StepPhase::Verify).await;
    uncertain.receipts.pop();
    assert!(matches!(
        f.repo.commit_step(&second, uncertain).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    assert_eq!(
        f.meta
            .range(b"/storage/budgets/", usize::MAX)
            .await
            .unwrap()
            .0,
        ledger
    );
    assert_eq!(f.repo.pending_operations().await.unwrap(), vec![op.clone()]);

    let key = format!("/storage/disks/{DISK}").into_bytes();
    let entry = f.meta.get(&key).await.unwrap().unwrap();
    f.meta.put(key, entry.value, None).await.unwrap();
    let old_revision = advance(&f.repo, op, "old-revision", StepPhase::Verify).await;
    assert!(matches!(
        f.repo.commit_step(&second, old_revision).await,
        Err(ApiError::Aborted(_))
    ));
    f.repo.release_claim(second).await.unwrap();
    let recovered = f.repo.claim(op).await.unwrap();
    commit_phase(&f.repo, &recovered, "verified", StepPhase::Verify).await;
    let mut done = following(&f.repo, &recovered, "done", StepPhase::Finalize).await;
    done.reservations
        .push(ReservationDelta::ReleaseDisk(disk.uid));
    done.operation = OperationUpdate::Succeeded(json!(null));
    f.repo.commit_step(&recovered, done).await.unwrap();
    assert!(f.repo.pending_operations().await.unwrap().is_empty());
    assert_eq!(
        f.repo
            .read_intent(op, "verified")
            .await
            .unwrap()
            .receipts
            .len(),
        3
    );
    assert!(matches!(
        f.repo.get_disk(&f.owner, DISK).await,
        Err(ApiError::NotFound(_))
    ));
}

struct LostReply {
    store: Arc<MemStore>,
    drop_reply: AtomicBool,
}

#[async_trait]
impl MetaStore for LostReply {
    async fn get(&self, key: &[u8]) -> Result<Option<KeyValue>, MetaError> {
        self.store.get(key).await
    }
    async fn range(
        &self,
        prefix: &[u8],
        limit: usize,
    ) -> Result<(Vec<KeyValue>, Revision), MetaError> {
        self.store.range(prefix, limit).await
    }
    async fn put(
        &self,
        key: Vec<u8>,
        value: Vec<u8>,
        lease: Option<LeaseId>,
    ) -> Result<Revision, MetaError> {
        self.store.put(key, value, lease).await
    }
    async fn delete(&self, key: Vec<u8>) -> Result<Revision, MetaError> {
        self.store.delete(key).await
    }
    async fn txn(
        &self,
        compares: Vec<Compare>,
        success: Vec<Op>,
        failure: Vec<Op>,
    ) -> Result<TxnResult, MetaError> {
        let storage_commit = success
            .iter()
            .any(|op| matches!(op, Op::Put { key, .. } if key.starts_with(b"/api/idem/")));
        let result = self.store.txn(compares, success, failure).await?;
        if storage_commit && result.succeeded && self.drop_reply.swap(false, Ordering::SeqCst) {
            return Err(MetaError::Unavailable("lost reply".into()));
        }
        Ok(result)
    }
    async fn lease_grant(&self, ttl_s: u32) -> Result<LeaseId, MetaError> {
        self.store.lease_grant(ttl_s).await
    }
    async fn lease_keepalive(&self, id: LeaseId) -> Result<u32, MetaError> {
        self.store.lease_keepalive(id).await
    }
    async fn lease_keepalive_if(
        &self,
        id: LeaseId,
        compare: Compare,
    ) -> Result<Option<u32>, MetaError> {
        self.store.lease_keepalive_if(id, compare).await
    }
    async fn lease_revoke(&self, id: LeaseId) -> Result<(), MetaError> {
        self.store.lease_revoke(id).await
    }
    async fn watch(&self, prefix: &[u8], from: Revision) -> Result<WatchStream, MetaError> {
        self.store.watch(prefix, from).await
    }
}

#[tokio::test]
async fn clone_pins_the_ready_snapshot_and_preserves_tenant_views() {
    use cv_storage::model::{BackingVolume, Redundancy, SnapshotCopy, SnapshotLifecycle};

    let f = Fixture::new().await;
    f.storage_nodes().await;
    let disk_op = f
        .repo
        .admit(
            &f.owner,
            &request(DISK, StorageMutation::Create { disk: create(10) }),
            &Checks,
        )
        .await
        .unwrap();
    let disk = mark_ready(&f.repo, &disk_op.name).await;
    let capture = f
        .repo
        .admit(
            &f.owner,
            &request(SNAPSHOT, StorageMutation::CreateSnapshot),
            &Checks,
        )
        .await
        .unwrap();
    let mut snapshot = f
        .repo
        .current_step(&capture.name)
        .await
        .unwrap()
        .observed_snapshot
        .unwrap();
    snapshot.copies = disk
        .membership
        .replicas
        .iter()
        .filter_map(|replica| {
            replica.backing.as_ref().map(|backing| SnapshotCopy {
                node_id: replica.node_id.clone(),
                backing: BackingVolume {
                    pool_id: backing.pool_id.clone(),
                    volume_id: String::from("internal-copy"),
                },
                offset_bytes: 0,
                length_bytes: 10 * GIB,
            })
        })
        .collect();
    snapshot.lifecycle = SnapshotLifecycle::Ready;
    snapshot.redundancy = Redundancy::Full;
    let claim = f.repo.claim(&capture.name).await.unwrap();
    commit_phase(&f.repo, &claim, "prepare", StepPhase::Prepare).await;
    commit_phase(&f.repo, &claim, "capture", StepPhase::Capture).await;
    commit_phase(&f.repo, &claim, "verify", StepPhase::Verify).await;
    let mut complete = following(&f.repo, &claim, "captured", StepPhase::Finalize).await;
    complete.snapshot = Some(snapshot);
    complete.operation = OperationUpdate::Succeeded(json!(null));
    f.repo.commit_step(&claim, complete).await.unwrap();

    let snapshot_view = f.repo.get_snapshot(&f.owner, SNAPSHOT).await.unwrap();
    assert_eq!(snapshot_view.redundancy, Redundancy::Full);
    assert_eq!(
        f.repo.list_snapshots(&f.owner, DISK).await.unwrap(),
        vec![snapshot_view.clone()]
    );
    let view = f.repo.get_disk(&f.owner, DISK).await.unwrap();
    assert_eq!(
        f.repo.list_disks(&f.owner, PROJECT, ZONE).await.unwrap(),
        vec![view.clone()]
    );
    assert!(!serde_json::to_string(&snapshot_view)
        .unwrap()
        .contains("internal-copy"));
    assert!(!serde_json::to_string(&view)
        .unwrap()
        .contains("wrapped-fixture"));
    assert!(matches!(
        f.repo.get_snapshot(&identity("outsider"), SNAPSHOT).await,
        Err(ApiError::PermissionDenied(_))
    ));

    let deleting = request(SNAPSHOT, StorageMutation::DeleteSnapshot);
    let cloned = f
        .repo
        .admit(
            &f.owner,
            &request(
                &format!("{DISK}-clone"),
                StorageMutation::Clone {
                    source: SNAPSHOT.into(),
                    disk: create(10),
                },
            ),
            &Checks,
        )
        .await
        .unwrap();
    let step = f.repo.current_step(&cloned.name).await.unwrap();
    assert_eq!(step.snapshot.unwrap().disk_uid, disk.uid);
    assert_ne!(step.observed_disks[0].uid, disk.uid);
    assert!(matches!(
        f.repo.admit(&f.owner, &deleting, &Checks).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    mark_ready(&f.repo, &cloned.name).await;
    f.repo.admit(&f.owner, &deleting, &Checks).await.unwrap();
    let after_delete = request(
        &format!("{DISK}-later"),
        StorageMutation::Clone {
            source: SNAPSHOT.into(),
            disk: create(10),
        },
    );
    assert!(matches!(
        f.repo.admit(&f.owner, &after_delete, &Checks).await,
        Err(ApiError::FailedPrecondition(_))
    ));
}

#[tokio::test]
async fn transfer_requires_complete_durable_fence_before_promotion() {
    let f = Fixture::new().await;
    f.storage_nodes().await;
    let host = f.compute().await;
    let other = format!("{VM}-next");
    ready_vm(&f, VM, host.clone()).await;
    ready_vm(&f, &other, host).await;
    create_ready(&f, DISK, 10).await;
    attach_disk(&f, DISK, VM).await;
    let transfer = f
        .repo
        .admit(
            &f.owner,
            &request(
                DISK,
                StorageMutation::Transfer {
                    destination_vm: other,
                },
            ),
            &Checks,
        )
        .await
        .unwrap();
    let claim = f.repo.claim(&transfer.name).await.unwrap();
    commit_phase(&f.repo, &claim, "prepare", StepPhase::Prepare).await;
    let early = promote_step(&f.repo, &claim, "skipped-fence").await;
    assert!(matches!(
        f.repo.commit_step(&claim, early).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    commit_phase(&f.repo, &claim, "fence", StepPhase::Fence).await;

    let fence = f.repo.current_step(&transfer.name).await.unwrap();
    assert_eq!(fence.transition.required_evidence.len(), 2);
    for proof in [
        json!({"durable": false, "access_closed": true, "revoked_through": 1}),
        json!({"durable": true, "access_closed": false, "revoked_through": 1}),
        json!({"durable": true, "access_closed": true, "revoked_through": 0}),
        json!({"verified": true}),
    ] {
        let mut forged = promote_step(&f.repo, &claim, "bad-proof").await;
        forged.receipts[0].proof = proof;
        assert!(matches!(
            f.repo.commit_step(&claim, forged).await,
            Err(ApiError::FailedPrecondition(_))
        ));
    }
    let mut missing = promote_step(&f.repo, &claim, "partial-fence").await;
    missing.receipts.pop();
    assert!(matches!(
        f.repo.commit_step(&claim, missing).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    assert_eq!(f.repo.current_step(&transfer.name).await.unwrap(), fence);

    let promote = promote_step(&f.repo, &claim, "promote").await;
    let verified = promote.receipts.clone();
    f.repo.commit_step(&claim, promote).await.unwrap();
    let committed = f.repo.current_step(&transfer.name).await.unwrap();
    assert_eq!(committed.receipts, verified);
    assert_ne!(
        committed.observed_disks[0].attachment,
        committed.transition.disks[0].intended.attachment
    );
}

#[tokio::test]
async fn failed_vm_rolls_back_only_after_fenced_cleanup() {
    use cv_storage::{admission::VmDiskRequest, model::DiskLifecycle, operation::EvidenceKind};

    let f = Fixture::new().await;
    f.storage_nodes().await;
    let host = f.compute().await;
    let existing = format!("{DISK}-existing");
    let prior = create_ready(&f, &existing, 10).await;
    let (op, vm) = allocate_vm(
        &f,
        VM,
        host,
        vec![
            VmDiskRequest::Create {
                name: DISK.into(),
                disk: create(10),
            },
            VmDiskRequest::Existing {
                name: existing.clone(),
            },
        ],
    )
    .await;
    let claim = f.repo.claim(&op.name).await.unwrap();
    let new_uid = f
        .repo
        .current_step(&op.name)
        .await
        .unwrap()
        .transition
        .disks
        .iter()
        .find(|disk| disk.old.is_none())
        .unwrap()
        .intended
        .uid;
    commit_phase(&f.repo, &claim, "prepare", StepPhase::Prepare).await;
    commit_phase(&f.repo, &claim, "initialize", StepPhase::Initialize).await;
    let skip = advance(&f.repo, &op.name, "skip-failure-proof", StepPhase::Cleanup).await;
    assert!(matches!(
        f.repo.commit_step(&claim, skip).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    let mut cleanup = following(&f.repo, &claim, "cleanup", StepPhase::Cleanup).await;
    cleanup.receipts.truncate(1);
    cleanup.receipts[0].outcome = ReceiptOutcome::Failed;
    f.repo.commit_step(&claim, cleanup).await.unwrap();

    let vm_key = format!("/storage/vms/{VM}");
    let uid_key = format!("/storage/vm-uids/{}", vm.uid);
    let reservation_key = format!("/storage/vm-reservations/{}", vm.uid);
    let ledger = f
        .meta
        .range(b"/storage/budgets/", usize::MAX)
        .await
        .unwrap()
        .0;
    let mut missing_proof =
        following(&f.repo, &claim, "missing-removal", StepPhase::Finalize).await;
    missing_proof
        .receipts
        .retain(|receipt| receipt.evidence.kind != EvidenceKind::VmRemoved);
    missing_proof
        .reservations
        .push(ReservationDelta::ReleaseDisk(new_uid));
    missing_proof.operation =
        OperationUpdate::Failed(ApiError::Internal("private host failure".into()));
    assert!(matches!(
        f.repo.commit_step(&claim, missing_proof).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    f.advance_with_live_nodes(
        31,
        &[cv_registry::Role::Storage, cv_registry::Role::Compute],
    )
    .await;
    let recovery = f.repo.claim(&op.name).await.unwrap();
    let mut expired = following(&f.repo, &claim, "expired", StepPhase::Finalize).await;
    expired.operation = OperationUpdate::Failed(ApiError::Internal("private host failure".into()));
    assert!(matches!(
        f.repo.commit_step(&claim, expired).await,
        Err(ApiError::Aborted(_))
    ));
    assert_eq!(
        f.meta
            .range(b"/storage/budgets/", usize::MAX)
            .await
            .unwrap()
            .0,
        ledger
    );
    for key in [&vm_key, &uid_key, &reservation_key] {
        assert!(f.meta.get(key.as_bytes()).await.unwrap().is_some());
    }

    let mut finish = following(&f.repo, &recovery, "failed", StepPhase::Finalize).await;
    let mut kept = f
        .repo
        .current_step(&op.name)
        .await
        .unwrap()
        .observed_disks
        .into_iter()
        .find(|disk| disk.uid == prior.uid)
        .unwrap();
    kept.lifecycle = DiskLifecycle::Detached;
    finish.disks.push(kept);
    finish
        .reservations
        .push(ReservationDelta::ReleaseDisk(new_uid));
    finish.operation = OperationUpdate::Failed(ApiError::Internal("private host failure".into()));
    let revision = f.repo.commit_step(&recovery, finish).await.unwrap();
    for key in [&vm_key, &uid_key, &reservation_key] {
        assert!(f.meta.get(key.as_bytes()).await.unwrap().is_none());
    }
    for (key, zero) in [
        (
            b"/storage/budgets/hosts/region-one/compute-a".as_slice(),
            json!({"ram": 0, "vcpu": 0}),
        ),
        (
            b"/storage/budgets/quota/tenant-one".as_slice(),
            json!({"disk-count": 1, "disk-gib": 10, "vm-count": 0}),
        ),
    ] {
        let entry = f.meta.get(key).await.unwrap().unwrap();
        assert_eq!(entry.mod_revision, revision);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&entry.value).unwrap(),
            zero
        );
    }
    assert!(f.repo.pending_operations().await.unwrap().is_empty());
    assert!(matches!(
        f.repo.get_disk(&f.owner, DISK).await,
        Err(ApiError::NotFound(_))
    ));
    assert_eq!(
        f.repo.get_disk(&f.owner, &existing).await.unwrap().status,
        DiskLifecycle::Detached
    );
    let public = Operations::new(f.meta.clone()).get(&op.name).await.unwrap();
    assert_eq!(public.error.unwrap().message, "Storage operation failed");
}

#[tokio::test]
async fn partial_grow_retains_reservations_and_stays_pending_until_geometry_converges() {
    let f = Fixture::new().await;
    f.storage_nodes().await;
    let before = create_ready(&f, DISK, 10).await;
    let op = f
        .repo
        .admit(
            &f.owner,
            &request(DISK, StorageMutation::Grow { size_gib: 20 }),
            &Checks,
        )
        .await
        .unwrap();
    let claim = f.repo.claim(&op.name).await.unwrap();
    commit_phase(&f.repo, &claim, "prepare", StepPhase::Prepare).await;
    commit_phase(&f.repo, &claim, "grow", StepPhase::Grow).await;
    let mut failed = following(&f.repo, &claim, "failed", StepPhase::Finalize).await;
    failed.operation = OperationUpdate::Failed(ApiError::Internal("partial grow".into()));
    assert!(matches!(
        f.repo.commit_step(&claim, failed).await,
        Err(ApiError::FailedPrecondition(_))
    ));

    let mut partial = following(&f.repo, &claim, "partial", StepPhase::Verify).await;
    partial.receipts.pop();
    assert!(matches!(
        f.repo.commit_step(&claim, partial).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    commit_phase(&f.repo, &claim, "verify", StepPhase::Verify).await;

    let mut finish = following(&f.repo, &claim, "premature", StepPhase::Finalize).await;
    finish.operation = OperationUpdate::Succeeded(json!(null));
    assert!(matches!(
        f.repo.commit_step(&claim, finish).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    let view = f.repo.get_disk(&f.owner, DISK).await.unwrap();
    assert_eq!(view.applied, before.applied);
    assert_eq!(view.desired.size_gib, 20);
    assert_eq!(
        f.repo.pending_operations().await.unwrap(),
        vec![op.name.clone()]
    );
    let quota = f
        .meta
        .get(b"/storage/budgets/quota/tenant-one")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&quota.value).unwrap()["disk-gib"],
        20
    );

    let mut finish = following(&f.repo, &claim, "converged", StepPhase::Finalize).await;
    let mut disk = f
        .repo
        .current_step(&op.name)
        .await
        .unwrap()
        .observed_disks
        .remove(0);
    disk.applied = Some(disk.desired);
    finish.disks.push(disk);
    finish.operation = OperationUpdate::Succeeded(json!(null));
    f.repo.commit_step(&claim, finish).await.unwrap();
    let view = f.repo.get_disk(&f.owner, DISK).await.unwrap();
    assert_eq!(view.applied, Some(view.desired));
    assert!(f.repo.pending_operations().await.unwrap().is_empty());
}

#[tokio::test]
async fn performance_replay_uses_original_admitted_size() {
    let f = Fixture::new().await;
    f.storage_nodes().await;
    let disk = create_ready(&f, DISK, 2).await;
    let mut req = request(
        DISK,
        StorageMutation::Performance {
            class: Default::default(),
            limits: RequestedLimits::default(),
        },
    );
    let original = f.repo.admit(&f.owner, &req, &Checks).await.unwrap();
    let omitted = req.clone();
    req.mutation = StorageMutation::Performance {
        class: Default::default(),
        limits: RequestedLimits {
            iops: Some(1_000),
            mbps: Some(125),
        },
    };
    assert_eq!(
        f.repo.admit(&f.owner, &req, &Checks).await.unwrap(),
        original
    );
    let claim = f.repo.claim(&original.name).await.unwrap();
    commit_phase(&f.repo, &claim, "prepare", StepPhase::Prepare).await;
    commit_phase(&f.repo, &claim, "limits", StepPhase::ApplyLimits).await;
    commit_phase(&f.repo, &claim, "verify", StepPhase::Verify).await;
    let mut finish = following(&f.repo, &claim, "applied", StepPhase::Finalize).await;
    finish
        .reservations
        .push(ReservationDelta::SettleLimits(disk.uid));
    finish.operation = OperationUpdate::Succeeded(json!(null));
    f.repo.commit_step(&claim, finish).await.unwrap();

    let grow = f
        .repo
        .admit(
            &f.owner,
            &request(DISK, StorageMutation::Grow { size_gib: 8 }),
            &Checks,
        )
        .await
        .unwrap();
    let claim = f.repo.claim(&grow.name).await.unwrap();
    commit_phase(&f.repo, &claim, "prepare", StepPhase::Prepare).await;
    commit_phase(&f.repo, &claim, "grow", StepPhase::Grow).await;
    let mut verify = following(&f.repo, &claim, "verify", StepPhase::Verify).await;
    let mut disk = f
        .repo
        .current_step(&grow.name)
        .await
        .unwrap()
        .observed_disks
        .remove(0);
    disk.applied = Some(disk.desired);
    verify.disks.push(disk);
    f.repo.commit_step(&claim, verify).await.unwrap();
    let mut finish = following(&f.repo, &claim, "applied", StepPhase::Finalize).await;
    finish.operation = OperationUpdate::Succeeded(json!(null));
    f.repo.commit_step(&claim, finish).await.unwrap();

    assert_eq!(
        f.repo.admit(&f.owner, &req, &Checks).await.unwrap(),
        original
    );
    assert_eq!(
        f.repo.admit(&f.owner, &omitted, &Checks).await.unwrap(),
        original
    );
    // Pre-context receipts used different hashes for omitted and explicit IOPS.
    // Both forms must still resolve using the original journal's admitted size.
    let scope = cv_api::IdemScope {
        method: "storage.mutate",
        principal: f.owner.stable_identity(),
    };
    let idem = cv_api::Idempotency::new(f.meta.clone());
    let operations = Operations::new(f.meta.clone());
    for (legacy_iops, equivalent) in [(json!(null), &req), (json!(1_000), &omitted)] {
        let request_id = uuid::Uuid::new_v4();
        let legacy = cv_api::CanonicalRequest::new(
            request_id,
            DISK,
            json!({"kind":"performance", "class":"standard", "iops":legacy_iops, "mbps":125}),
        )
        .unwrap();
        let (legacy_result, _) = idem
            .execute_with_revision(
                &scope,
                &legacy,
                ApiError::Aborted("legacy receipt conflict".into()),
                || operations.plan_reference(&original.name),
            )
            .await
            .unwrap();
        let equivalent = cv_storage::MutationRequest {
            request_id,
            ..equivalent.clone()
        };
        assert_eq!(
            f.repo.admit(&f.owner, &equivalent, &Checks).await.unwrap(),
            legacy_result
        );
    }

    req.mutation = StorageMutation::Performance {
        class: Default::default(),
        limits: RequestedLimits {
            iops: Some(3_000),
            mbps: Some(125),
        },
    };
    assert!(matches!(
        f.repo.admit(&f.owner, &req, &Checks).await,
        Err(ApiError::Aborted(_))
    ));
}

async fn reboot_node(f: &Fixture, node_id: &str) -> cv_storage::model::NodeBoot {
    let status = f.registry.get(node_id).await.unwrap().unwrap();
    let mut inventory = status.inventory.unwrap();
    let boot_id = uuid::Uuid::new_v4();
    inventory.boot_id = Some(boot_id);
    let old = status.record.agent.unwrap();
    f.registry
        .register(
            &status.record.assignment,
            &cv_registry::RegistrationRequest {
                expected_generation: old.generation,
                request_id: uuid::Uuid::new_v4(),
                agent: old.fields,
                inventory,
            },
        )
        .await
        .unwrap();
    cv_storage::model::NodeBoot {
        node_id: node_id.into(),
        boot_id,
    }
}

async fn replica_reboot_reissues_phase(phase: StepPhase) {
    let f = Fixture::new().await;
    f.storage_nodes().await;
    let disk = create_ready(&f, DISK, 10).await;
    let mutation = if phase == StepPhase::Grow {
        StorageMutation::Grow { size_gib: 20 }
    } else {
        StorageMutation::Delete
    };
    let op = f
        .repo
        .admit(&f.owner, &request(DISK, mutation), &Checks)
        .await
        .unwrap();
    let claim = f.repo.claim(&op.name).await.unwrap();
    if phase == StepPhase::Grow {
        commit_phase(&f.repo, &claim, "prepare", StepPhase::Prepare).await;
        commit_phase(&f.repo, &claim, "grow", StepPhase::Grow).await;
    } else {
        plan_remove(&f.repo, &claim).await;
    }
    let original = f.repo.current_step(&op.name).await.unwrap();
    let old = original.transition.required_evidence[0].node.clone();

    assert!(matches!(
        f.repo
            .reissue_step(&claim, &original.step_id, &old.node_id)
            .await,
        Err(ApiError::FailedPrecondition(_))
    ));
    let unguarded = following(&f.repo, &claim, "unguarded", phase).await;
    assert!(matches!(
        f.repo.commit_step(&claim, unguarded).await,
        Err(ApiError::FailedPrecondition(_))
    ));

    // The replica completes its owned-object effect before the controller sees
    // the receipt. On the replacement boot the node uses the same effect key
    // to inspect the existing result while producing a boot-bound receipt.
    let mut applied_effects = std::collections::BTreeSet::new();
    let effect = |step: &cv_storage::operation::CommittedStep| {
        (
            step.operation_id.clone(),
            step.effect_step_id().to_owned(),
            disk.uid,
            old.node_id.clone(),
        )
    };
    assert!(applied_effects.insert(effect(&original)));
    f.registry.cordon(&old.node_id).await.unwrap();
    let replacement = reboot_node(&f, &old.node_id).await;
    let stale = following(&f.repo, &claim, "stale", StepPhase::Verify).await;
    assert!(matches!(
        f.repo.commit_step(&claim, stale).await,
        Err(ApiError::FailedPrecondition(_))
    ));

    f.advance_with_live_storage(31).await;
    assert!(matches!(
        f.repo
            .reissue_step(&claim, &original.step_id, &old.node_id)
            .await,
        Err(ApiError::Aborted(_))
    ));
    let recovery = f.repo.claim(&op.name).await.unwrap();

    let ledger = f
        .meta
        .range(b"/storage/budgets/", usize::MAX)
        .await
        .unwrap()
        .0;
    let refreshed = f
        .repo
        .reissue_step(&recovery, &original.step_id, &old.node_id)
        .await
        .unwrap();
    assert_eq!(f.repo.current_step(&op.name).await.unwrap(), refreshed);
    assert_eq!(
        f.repo
            .read_intent(&op.name, &original.step_id)
            .await
            .unwrap(),
        original
    );
    assert_eq!(refreshed.transition.phase, phase);
    assert_eq!(
        refreshed.reissue.as_ref().unwrap().previous_step_id,
        original.step_id
    );
    assert_eq!(
        refreshed.transition.disks[0].old,
        original.transition.disks[0].old
    );
    assert_eq!(
        refreshed.transition.disks[0].intended,
        original.transition.disks[0].intended
    );
    assert_eq!(refreshed.observed_disks, original.observed_disks);
    assert_eq!(refreshed.receipts, original.receipts);
    let members = &refreshed.transition.disks[0].placement.members;
    assert!(members
        .iter()
        .any(|member| member.boot == replacement && member.registration_generation == 2));
    assert!(refreshed
        .transition
        .required_evidence
        .iter()
        .any(|evidence| evidence.node == replacement));
    for requirement in original
        .transition
        .required_evidence
        .iter()
        .filter(|evidence| evidence.node != old)
    {
        assert!(refreshed.transition.required_evidence.contains(requirement));
    }
    assert!(!applied_effects.insert(effect(&refreshed)));
    assert_eq!(applied_effects.len(), 1);
    assert!(matches!(
        f.repo
            .reissue_step(&recovery, &original.step_id, &old.node_id)
            .await,
        Err(ApiError::Aborted(_))
    ));
    assert_eq!(
        f.meta
            .range(b"/storage/budgets/", usize::MAX)
            .await
            .unwrap()
            .0,
        ledger
    );

    // Even relabelling receipts with the new attempt cannot rescue an old
    // boot, and another reboot invalidates the replacement attempt as well.
    let mut stale = following(&f.repo, &recovery, "wrong-boot", StepPhase::Verify).await;
    stale
        .receipts
        .iter_mut()
        .find(|receipt| receipt.evidence.node == replacement)
        .unwrap()
        .evidence
        .node = old.clone();
    assert!(matches!(
        f.repo.commit_step(&recovery, stale).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    let last_boot = reboot_node(&f, &replacement.node_id).await;
    let last = f
        .repo
        .reissue_step(&recovery, &refreshed.step_id, &last_boot.node_id)
        .await
        .unwrap();
    assert_eq!(last.effect_step_id(), original.effect_step_id());
    assert!(last
        .transition
        .required_evidence
        .iter()
        .any(|evidence| evidence.node == last_boot));
    assert!(!applied_effects.insert(effect(&last)));

    let mut verify = following(&f.repo, &recovery, "verified", StepPhase::Verify).await;
    if phase == StepPhase::Grow {
        let mut observed = last.observed_disks[0].clone();
        observed.applied = Some(observed.desired);
        verify.disks.push(observed);
    }
    f.repo.commit_step(&recovery, verify).await.unwrap();
    let mut finish = following(&f.repo, &recovery, "done", StepPhase::Finalize).await;
    if phase == StepPhase::Remove {
        finish
            .reservations
            .push(ReservationDelta::ReleaseDisk(disk.uid));
    }
    finish.operation = OperationUpdate::Succeeded(json!(null));
    f.repo.commit_step(&recovery, finish).await.unwrap();
    assert!(f.repo.pending_operations().await.unwrap().is_empty());
    let view = f.repo.get_disk(&f.owner, DISK).await;
    if phase == StepPhase::Grow {
        assert_eq!(view.unwrap().applied.unwrap().size_gib, 20);
    } else {
        assert!(matches!(view, Err(ApiError::NotFound(_))));
    }
}

#[tokio::test]
async fn grow_reissues_after_replica_reboot_without_repeating_the_effect() {
    replica_reboot_reissues_phase(StepPhase::Grow).await;
}

#[tokio::test]
async fn delete_reissues_after_replica_reboot_without_releasing_early() {
    replica_reboot_reissues_phase(StepPhase::Remove).await;
}

#[tokio::test]
async fn diskless_detach_clears_primary_after_fence_and_demotion_evidence() {
    use cv_storage::{
        model::{DiskLifecycle, NodeBoot},
        operation::EvidenceKind,
    };

    let f = Fixture::new().await;
    f.storage_nodes().await;
    let (assignment, inventory, _) = f
        .node(
            "compute-diskless",
            cv_registry::Role::Compute,
            |_, config| {
                config.attachment = Some(cv_registry::AttachmentCapability::DrbdDiskless);
            },
        )
        .await;
    let host = NodeBoot {
        node_id: assignment.node_id().into(),
        boot_id: inventory.boot_id.unwrap(),
    };
    ready_vm(&f, VM, host.clone()).await;
    create_ready(&f, DISK, 10).await;
    attach_disk(&f, DISK, VM).await;
    f.advance_with_live_storage(16).await;
    assert!(!f.registry.get(&host.node_id).await.unwrap().unwrap().alive);

    let op = f
        .repo
        .admit(&f.owner, &request(DISK, StorageMutation::Detach), &Checks)
        .await
        .unwrap();
    let admitted = f.repo.current_step(&op.name).await.unwrap();
    let outgoing = &admitted.transition.disks[0]
        .old
        .as_ref()
        .unwrap()
        .primary
        .as_ref()
        .unwrap();
    let epoch = outgoing.epoch;
    assert_eq!(outgoing.node, host);
    assert!(admitted.transition.disks[0].intended.primary.is_none());
    let claim = f.repo.claim(&op.name).await.unwrap();
    commit_phase(&f.repo, &claim, "prepare", StepPhase::Prepare).await;
    let skipping_fence = following(&f.repo, &claim, "skip-fence", StepPhase::Demote).await;
    assert!(matches!(
        f.repo.commit_step(&claim, skipping_fence).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    commit_phase(&f.repo, &claim, "fence", StepPhase::Fence).await;
    let skipping_demote = following(&f.repo, &claim, "skip-demote", StepPhase::Verify).await;
    assert!(matches!(
        f.repo.commit_step(&claim, skipping_demote).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    let mut unfenced = following(&f.repo, &claim, "unfenced", StepPhase::Demote).await;
    unfenced.receipts.pop();
    assert!(matches!(
        f.repo.commit_step(&claim, unfenced).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    commit_phase(&f.repo, &claim, "demote", StepPhase::Demote).await;

    let step = f.repo.current_step(&op.name).await.unwrap();
    assert_eq!(step.observed_disks[0].primary.as_ref(), Some(*outgoing));
    assert_eq!(step.transition.required_evidence.len(), 3);
    assert!(step.transition.required_evidence.iter().all(|evidence| {
        evidence.kind == EvidenceKind::DisklessPrimaryExcluded
            && evidence.node != host
            && matches!(&evidence.binding, EvidenceBinding::Disk(identity) if identity.primary.as_ref() == Some(*outgoing))
    }));
    let mut cleared = step.observed_disks[0].clone();
    cleared.primary = None;
    let mut invalid = following(&f.repo, &claim, "uncertain", StepPhase::Verify).await;
    invalid.disks.push(cleared.clone());
    invalid.receipts[0].proof["last_member_quorum_excluded"] = json!(false);
    assert!(matches!(
        f.repo.commit_step(&claim, invalid).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    let mut partial = following(&f.repo, &claim, "missing-peer", StepPhase::Verify).await;
    partial.disks.push(cleared.clone());
    partial.receipts.pop();
    assert!(matches!(
        f.repo.commit_step(&claim, partial).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    let not_cleared = following(&f.repo, &claim, "not-cleared", StepPhase::Verify).await;
    assert!(matches!(
        f.repo.commit_step(&claim, not_cleared).await,
        Err(ApiError::FailedPrecondition(_))
    ));

    let mut verified = following(&f.repo, &claim, "verify", StepPhase::Verify).await;
    verified.disks.push(cleared.clone());
    f.repo.commit_step(&claim, verified).await.unwrap();
    assert!(
        f.repo.current_step(&op.name).await.unwrap().observed_disks[0]
            .primary
            .is_none()
    );
    let mut finished = following(&f.repo, &claim, "detached", StepPhase::Finalize).await;
    cleared.lifecycle = DiskLifecycle::Detached;
    cleared.attachment = None;
    finished.disks.push(cleared);
    finished.operation = OperationUpdate::Succeeded(json!(null));
    f.repo.commit_step(&claim, finished).await.unwrap();
    let step = f.repo.current_step(&op.name).await.unwrap();
    assert_eq!(step.transition.disks[0].intended.primary_epoch, epoch);
    assert_eq!(step.observed_disks[0].lifecycle, DiskLifecycle::Detached);
    assert!(
        step.observed_disks[0].attachment.is_none() && step.observed_disks[0].primary.is_none()
    );
    assert!(f.repo.pending_operations().await.unwrap().is_empty());
}

#[tokio::test]
async fn reissued_replica_promotion_binds_fresh_epoch_without_publishing_early() {
    let f = Fixture::new().await;
    f.storage_nodes().await;
    let compute = f.compute().await;
    ready_vm(&f, VM, compute).await;
    create_ready(&f, DISK, 10).await;
    let op = f
        .repo
        .admit(
            &f.owner,
            &request(DISK, StorageMutation::Attach { vm: VM.into() }),
            &Checks,
        )
        .await
        .unwrap();
    let claim = f.repo.claim(&op.name).await.unwrap();
    commit_phase(&f.repo, &claim, "prepare", StepPhase::Prepare).await;
    let promote = promote_step(&f.repo, &claim, "promote").await;
    f.repo.commit_step(&claim, promote).await.unwrap();
    let original = f.repo.current_step(&op.name).await.unwrap();
    let primary = original.transition.disks[0]
        .intended
        .primary
        .as_ref()
        .unwrap();
    let replacement = reboot_node(&f, &primary.node.node_id).await;
    let reissued = f
        .repo
        .reissue_step(&claim, &original.step_id, &replacement.node_id)
        .await
        .unwrap();
    let intended = &reissued.transition.disks[0].intended;
    let rebound = intended.primary.as_ref().unwrap();
    assert_eq!(rebound.node, replacement);
    assert_eq!(rebound.epoch, primary.epoch + 1);
    assert_eq!(
        intended.attachment,
        original.transition.disks[0].intended.attachment
    );
    assert!(reissued.observed_disks[0].primary.is_none());
    assert_eq!(reissued.effect_step_id(), original.effect_step_id());

    let mut stale = following(&f.repo, &claim, "stale-epoch", StepPhase::Map).await;
    let EvidenceBinding::Disk(binding) = &mut stale.receipts[0].evidence.binding else {
        panic!("disk primary evidence")
    };
    binding.primary_epoch = primary.epoch;
    assert!(matches!(
        f.repo.commit_step(&claim, stale).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    let mut generic = following(&f.repo, &claim, "generic-proof", StepPhase::Map).await;
    generic.receipts[0].proof = json!({"verified": true});
    assert!(matches!(
        f.repo.commit_step(&claim, generic).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    let mut stale_kernel = following(&f.repo, &claim, "stale-kernel", StepPhase::Map).await;
    stale_kernel.receipts[0].proof["binding"]["primary_epoch"] = json!(primary.epoch);
    assert!(matches!(
        f.repo.commit_step(&claim, stale_kernel).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    let mut mapped = following(&f.repo, &claim, "map", StepPhase::Map).await;
    let mut disk = reissued.observed_disks[0].clone();
    disk.primary = Some(rebound.clone());
    mapped.disks.push(disk);
    f.repo.commit_step(&claim, mapped).await.unwrap();
    assert_eq!(
        f.repo.current_step(&op.name).await.unwrap().observed_disks[0]
            .primary
            .as_ref(),
        Some(rebound)
    );
}

async fn reissue_compute_effect(
    f: &Fixture,
    claim: &cv_storage::operation::WorkerClaim,
    original: &cv_storage::operation::CommittedStep,
    host: &cv_storage::model::NodeBoot,
    following_phase: StepPhase,
) -> cv_storage::operation::CommittedStep {
    let replacement = reboot_node(f, &host.node_id).await;
    let old = following(&f.repo, claim, "old-boot", following_phase).await;
    assert!(matches!(
        f.repo.commit_step(claim, old).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    let reissued = f
        .repo
        .reissue_step(claim, &original.step_id, &host.node_id)
        .await
        .unwrap();
    assert_ne!(reissued.step_id, original.step_id);
    assert_eq!(reissued.operation_id, original.operation_id);
    assert_eq!(reissued.effect_step_id(), original.effect_step_id());
    assert_eq!(reissued.transition.phase, original.transition.phase);
    assert_eq!(reissued.observed_disks, original.observed_disks);
    let before = &original.transition.disks[0];
    let after = &reissued.transition.disks[0];
    assert_eq!(&after.old, &before.old);
    assert_eq!(after.intended.primary, before.intended.primary);
    assert_eq!(after.intended.primary_epoch, before.intended.primary_epoch);
    assert_eq!(
        after.intended.attachment_generation,
        before.intended.attachment_generation
    );
    let attachment = after.intended.attachment.as_ref().unwrap();
    assert_eq!(
        attachment.vm_uid,
        before.intended.attachment.as_ref().unwrap().vm_uid
    );
    assert_eq!(attachment.compute, replacement);
    assert_eq!(after.placement.consumer.as_ref().unwrap().boot, replacement);
    assert_eq!(
        after
            .placement
            .consumer
            .as_ref()
            .unwrap()
            .registration_generation,
        2
    );
    assert!(reissued.transition.required_evidence.iter().any(|evidence| {
        evidence.node == replacement && matches!(&evidence.binding, EvidenceBinding::Disk(binding) if binding == &after.intended)
    }));

    let mut superseded = advance(
        &f.repo,
        claim.operation_id(),
        "old-attempt",
        following_phase,
    )
    .await;
    superseded.receipts = receipts(claim, original);
    assert!(matches!(
        f.repo.commit_step(claim, superseded).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    let mut wrong_boot = following(&f.repo, claim, "wrong-boot", following_phase).await;
    wrong_boot.receipts[0].evidence.node = host.clone();
    assert!(matches!(
        f.repo.commit_step(claim, wrong_boot).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    reissued
}

#[tokio::test]
async fn reboot_reissues_map_on_colocated_replica() {
    use cv_registry::Role;
    use cv_storage::model::{DiskLifecycle, NodeBoot};

    let f = Fixture::new().await;
    let (assignment, inventory, _) = f
        .node_with_roles("store-c", vec![Role::Storage, Role::Compute], |_, _| {})
        .await;
    let host = NodeBoot {
        node_id: assignment.node_id().into(),
        boot_id: inventory.boot_id.unwrap(),
    };
    for name in ["store-a", "store-b"] {
        f.node(name, Role::Storage, |_, _| {}).await;
    }
    let disk = create_ready(&f, DISK, 10).await;
    assert!(disk
        .membership
        .replicas
        .iter()
        .any(|replica| replica.node_id == host.node_id && replica.backing.is_some()));
    ready_vm(&f, VM, host.clone()).await;

    let op = f
        .repo
        .admit(
            &f.owner,
            &request(DISK, StorageMutation::Attach { vm: VM.into() }),
            &Checks,
        )
        .await
        .unwrap();
    let claim = f.repo.claim(&op.name).await.unwrap();
    commit_phase(&f.repo, &claim, "prepare", StepPhase::Prepare).await;
    let promote = promote_step(&f.repo, &claim, "promote").await;
    f.repo.commit_step(&claim, promote).await.unwrap();
    let promotion = f.repo.current_step(&op.name).await.unwrap();
    let mut map = following(&f.repo, &claim, "map", StepPhase::Map).await;
    let mut disk = promotion.observed_disks[0].clone();
    disk.primary
        .clone_from(&promotion.transition.disks[0].intended.primary);
    map.disks.push(disk);
    f.repo.commit_step(&claim, map).await.unwrap();
    let original = f.repo.current_step(&op.name).await.unwrap();
    let reissued =
        reissue_compute_effect(&f, &claim, &original, &host, StepPhase::ApplyLimits).await;
    let attachment = reissued.transition.disks[0]
        .intended
        .attachment
        .clone()
        .unwrap();
    assert!(reissued.transition.disks[0]
        .placement
        .members
        .iter()
        .any(|member| {
            member.boot == attachment.compute && member.registration_generation == 2
        }));
    commit_phase(&f.repo, &claim, "apply", StepPhase::ApplyLimits).await;
    commit_phase(&f.repo, &claim, "verify", StepPhase::Verify).await;
    let mut disk = f
        .repo
        .current_step(&op.name)
        .await
        .unwrap()
        .observed_disks
        .remove(0);
    let mut finish = following(&f.repo, &claim, "finish", StepPhase::Finalize).await;
    disk.attachment = Some(attachment.clone());
    disk.lifecycle = DiskLifecycle::Attached;
    finish.disks.push(disk);
    finish.operation = OperationUpdate::Succeeded(json!(null));
    f.repo.commit_step(&claim, finish).await.unwrap();
    let result = f.repo.current_step(&op.name).await.unwrap();
    assert_eq!(result.observed_disks[0].attachment, Some(attachment));
    assert!(f.repo.pending_operations().await.unwrap().is_empty());
}

#[tokio::test]
async fn reboot_reissues_apply_limits() {
    let f = Fixture::new().await;
    f.storage_nodes().await;
    let host = f.compute().await;
    ready_vm(&f, VM, host.clone()).await;
    let disk = create_ready(&f, DISK, 10).await;
    attach_disk(&f, DISK, VM).await;
    let op = f
        .repo
        .admit(
            &f.owner,
            &request(
                DISK,
                StorageMutation::Performance {
                    class: Default::default(),
                    limits: RequestedLimits {
                        iops: Some(1_000),
                        mbps: None,
                    },
                },
            ),
            &Checks,
        )
        .await
        .unwrap();
    let claim = f.repo.claim(&op.name).await.unwrap();
    commit_phase(&f.repo, &claim, "prepare", StepPhase::Prepare).await;
    commit_phase(&f.repo, &claim, "limits", StepPhase::ApplyLimits).await;
    let original = f.repo.current_step(&op.name).await.unwrap();
    let reissued = reissue_compute_effect(&f, &claim, &original, &host, StepPhase::Verify).await;
    assert!(reissued.transition.disks[0]
        .placement
        .members
        .iter()
        .all(|member| member.boot.node_id != host.node_id));
    let mut observed = reissued.observed_disks[0].clone();
    observed.applied = Some(observed.desired);
    let mut verify = following(&f.repo, &claim, "verify", StepPhase::Verify).await;
    verify.disks.push(observed.clone());
    f.repo.commit_step(&claim, verify).await.unwrap();
    let mut finish = following(&f.repo, &claim, "finish", StepPhase::Finalize).await;
    observed
        .attachment
        .clone_from(&reissued.transition.disks[0].intended.attachment);
    finish.disks.push(observed);
    finish
        .reservations
        .push(ReservationDelta::SettleLimits(disk.uid));
    finish.operation = OperationUpdate::Succeeded(json!(null));
    f.repo.commit_step(&claim, finish).await.unwrap();
    let result = f.repo.current_step(&op.name).await.unwrap();
    assert_eq!(result.observed_disks[0].applied.unwrap().limits.iops, 1_000);
    assert_eq!(
        result.observed_disks[0].attachment,
        reissued.transition.disks[0].intended.attachment
    );
    assert!(f.repo.pending_operations().await.unwrap().is_empty());
}

#[tokio::test]
async fn reboot_reissues_vm_readiness_and_cleanup_effects() {
    use cv_storage::{operation::EvidenceKind, repo::VmRecord};

    for (phase, kind) in [
        (StepPhase::Verify, EvidenceKind::VmReady),
        (StepPhase::Cleanup, EvidenceKind::VmRemoved),
    ] {
        let f = Fixture::new().await;
        let host = f.compute().await;
        let (op, vm) = allocate_vm(&f, VM, host.clone(), vec![]).await;
        let claim = f.repo.claim(&op.name).await.unwrap();
        commit_phase(&f.repo, &claim, "prepare", StepPhase::Prepare).await;
        commit_phase(&f.repo, &claim, "host", phase).await;
        let initial = f.repo.current_step(&op.name).await.unwrap();
        let replacement = reboot_node(&f, &host.node_id).await;
        let outcome = || {
            if phase == StepPhase::Verify {
                OperationUpdate::Succeeded(json!(null))
            } else {
                OperationUpdate::Failed(ApiError::Internal("fixture rollback".into()))
            }
        };
        let mut stale = following(&f.repo, &claim, "stale", StepPhase::Finalize).await;
        stale.operation = outcome();
        assert!(matches!(
            f.repo.commit_step(&claim, stale).await,
            Err(ApiError::FailedPrecondition(_))
        ));

        let attempt = f
            .repo
            .reissue_step(&claim, &initial.step_id, &host.node_id)
            .await
            .unwrap();
        assert_eq!(attempt.effect_step_id(), initial.effect_step_id());
        assert_eq!(attempt.vm.unwrap().compute, replacement);
        assert_eq!(attempt.transition.required_evidence[0].kind, kind);
        assert_eq!(attempt.transition.required_evidence[0].node, replacement);
        let mut finish = following(&f.repo, &claim, "done", StepPhase::Finalize).await;
        finish.operation = outcome();
        f.repo.commit_step(&claim, finish).await.unwrap();
        let entry = f
            .meta
            .get(format!("/storage/vms/{VM}").as_bytes())
            .await
            .unwrap();
        if phase == StepPhase::Verify {
            let record: VmRecord = serde_json::from_slice(&entry.unwrap().value).unwrap();
            assert_eq!(record.uid, vm.uid);
            assert_eq!(record.compute, replacement);
        } else {
            assert!(entry.is_none());
        }
        assert!(f.repo.pending_operations().await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn primary_reboot_during_map_repromotes() {
    use cv_registry::Role;
    use cv_storage::{
        model::{DiskLifecycle, NodeBoot},
        operation::EvidenceKind,
    };

    for interrupted in [StepPhase::Map, StepPhase::ApplyLimits, StepPhase::Verify] {
        let f = Fixture::new().await;
        let (assignment, inventory, _) = f
            .node_with_roles("store-b", vec![Role::Storage, Role::Compute], |_, _| {})
            .await;
        let primary_host = NodeBoot {
            node_id: assignment.node_id().into(),
            boot_id: inventory.boot_id.unwrap(),
        };
        for name in ["store-a", "store-c"] {
            f.node(name, Role::Storage, |_, _| {}).await;
        }
        // In Verify the NVMe primary is remote and absent from the current
        // phase's requirements. Its registration must still fence progress.
        let compute = if interrupted == StepPhase::Verify {
            f.compute().await
        } else {
            primary_host.clone()
        };
        create_ready(&f, DISK, 10).await;
        ready_vm(&f, VM, compute).await;
        let op = f
            .repo
            .admit(
                &f.owner,
                &request(DISK, StorageMutation::Attach { vm: VM.into() }),
                &Checks,
            )
            .await
            .unwrap();
        let claim = f.repo.claim(&op.name).await.unwrap();
        commit_phase(&f.repo, &claim, "prepare", StepPhase::Prepare).await;
        let promote = promote_step(&f.repo, &claim, "promote").await;
        f.repo.commit_step(&claim, promote).await.unwrap();
        let promotion = f.repo.current_step(&op.name).await.unwrap();
        let old = promotion.transition.disks[0]
            .intended
            .primary
            .clone()
            .unwrap();
        assert_eq!(old.node, primary_host);
        let mut map = following(&f.repo, &claim, "map", StepPhase::Map).await;
        let mut disk = promotion.observed_disks[0].clone();
        disk.primary = Some(old.clone());
        map.disks.push(disk);
        f.repo.commit_step(&claim, map).await.unwrap();
        let original_map = f.repo.current_step(&op.name).await.unwrap();
        if interrupted != StepPhase::Map {
            commit_phase(&f.repo, &claim, "limits", StepPhase::ApplyLimits).await;
            if interrupted == StepPhase::Verify {
                commit_phase(&f.repo, &claim, "verify", StepPhase::Verify).await;
            }
        }

        let paused = f.repo.current_step(&op.name).await.unwrap();
        assert_eq!(paused.transition.phase, interrupted);
        let mut replacement = reboot_node(&f, &primary_host.node_id).await;
        let next_phase = match interrupted {
            StepPhase::Map => StepPhase::ApplyLimits,
            StepPhase::ApplyLimits => StepPhase::Verify,
            _ => StepPhase::Finalize,
        };
        let mut stale = following(&f.repo, &claim, "stale", next_phase).await;
        if next_phase == StepPhase::Finalize {
            stale.operation = OperationUpdate::Succeeded(json!(null));
        }
        assert!(matches!(
            f.repo.commit_step(&claim, stale).await,
            Err(ApiError::FailedPrecondition(_))
        ));
        let shortcut = advance(&f.repo, &op.name, "shortcut", StepPhase::Promote).await;
        assert!(matches!(
            f.repo.commit_step(&claim, shortcut).await,
            Err(ApiError::FailedPrecondition(_))
        ));
        let fence = f
            .repo
            .reissue_step(&claim, &paused.step_id, &replacement.node_id)
            .await
            .unwrap();
        assert_eq!(fence.transition.phase, StepPhase::Fence);
        assert_eq!(fence.observed_disks[0].primary.as_ref(), Some(&old));
        let mut rebound = fence.transition.disks[0].intended.primary.clone().unwrap();
        assert_eq!(rebound.node, replacement);
        assert_eq!(rebound.epoch, old.epoch + 1);
        assert_eq!(
            fence.transition.disks[0].intended.attachment_generation,
            paused.transition.disks[0].intended.attachment_generation
        );
        assert_eq!(
            fence.transition.required_evidence[0].kind,
            EvidenceKind::PrimaryBootFenced
        );
        assert!(matches!(&fence.transition.required_evidence[0].binding,
            EvidenceBinding::Disk(binding) if binding.primary.as_ref() == Some(&old)));
        let mut bad_fence = following(&f.repo, &claim, "bad-fence", StepPhase::Promote).await;
        bad_fence.receipts[0].proof["access_closed"] = json!(false);
        assert!(matches!(
            f.repo.commit_step(&claim, bad_fence).await,
            Err(ApiError::FailedPrecondition(_))
        ));
        commit_phase(&f.repo, &claim, "re-promote", StepPhase::Promote).await;

        if interrupted == StepPhase::Map {
            let pending = f.repo.current_step(&op.name).await.unwrap();
            replacement = reboot_node(&f, &primary_host.node_id).await;
            let refence = f
                .repo
                .reissue_step(&claim, &pending.step_id, &replacement.node_id)
                .await
                .unwrap();
            assert_eq!(refence.transition.phase, StepPhase::Fence);
            assert!(matches!(&refence.transition.required_evidence[0].binding,
                EvidenceBinding::Disk(binding) if binding.primary.as_ref() == Some(&rebound)));
            let next = refence.transition.disks[0]
                .intended
                .primary
                .clone()
                .unwrap();
            assert_eq!(next.epoch, rebound.epoch + 1);
            assert_eq!(next.node, replacement);
            rebound = next;
            commit_phase(&f.repo, &claim, "promote-again", StepPhase::Promote).await;
        }
        let promoting = f.repo.current_step(&op.name).await.unwrap();
        assert_eq!(
            promoting.transition.required_evidence[0].kind,
            EvidenceKind::Promoted
        );
        assert_eq!(promoting.transition.required_evidence[0].node, replacement);
        let mut bad_promotion = following(&f.repo, &claim, "bad-promotion", StepPhase::Map).await;
        let EvidenceBinding::Disk(binding) = &mut bad_promotion.receipts[0].evidence.binding else {
            panic!("promotion disk binding")
        };
        binding.primary_epoch = old.epoch;
        assert!(matches!(
            f.repo.commit_step(&claim, bad_promotion).await,
            Err(ApiError::FailedPrecondition(_))
        ));
        let mut resumed = following(&f.repo, &claim, "remap", StepPhase::Map).await;
        let mut observed = promoting.observed_disks[0].clone();
        observed.primary = Some(rebound.clone());
        resumed.disks.push(observed);
        f.repo.commit_step(&claim, resumed).await.unwrap();
        let map = f.repo.current_step(&op.name).await.unwrap();
        assert_eq!(map.effect_step_id(), original_map.effect_step_id());
        assert_eq!(map.observed_disks[0].primary.as_ref(), Some(&rebound));
        assert!(matches!(&map.transition.required_evidence[0].binding,
            EvidenceBinding::Disk(binding) if binding.primary.as_ref() == Some(&rebound)));
        let mut old_mapping = advance(&f.repo, &op.name, "old-map", StepPhase::ApplyLimits).await;
        old_mapping.receipts = receipts(&claim, &original_map);
        old_mapping.receipts[0].step_id.clone_from(&map.step_id);
        assert!(matches!(
            f.repo.commit_step(&claim, old_mapping).await,
            Err(ApiError::FailedPrecondition(_))
        ));
        commit_phase(&f.repo, &claim, "reapply", StepPhase::ApplyLimits).await;
        let limits = f.repo.current_step(&op.name).await.unwrap();
        if interrupted != StepPhase::Map {
            assert_eq!(limits.effect_step_id(), "limits");
        }
        commit_phase(&f.repo, &claim, "reverify", StepPhase::Verify).await;
        let verified = f.repo.current_step(&op.name).await.unwrap();
        let mut finish = following(&f.repo, &claim, "finish", StepPhase::Finalize).await;
        let mut disk = verified.observed_disks[0].clone();
        disk.attachment
            .clone_from(&verified.transition.disks[0].intended.attachment);
        disk.lifecycle = DiskLifecycle::Attached;
        finish.disks.push(disk);
        finish.operation = OperationUpdate::Succeeded(json!(null));
        f.repo.commit_step(&claim, finish).await.unwrap();
        assert!(f.repo.pending_operations().await.unwrap().is_empty());
        assert_eq!(
            f.repo.current_step(&op.name).await.unwrap().observed_disks[0]
                .primary
                .as_ref(),
            Some(&rebound)
        );
    }
}
