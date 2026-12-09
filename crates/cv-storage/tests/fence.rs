mod common;
#[path = "common/lifecycle.rs"]
mod harness;

use common::*;
use cv_storage::{fence::FenceCoordinator, operation::StepPhase, StorageMutation};
use harness::*;

#[tokio::test]
async fn fence_requires_positive_kernel_or_peer_evidence() {
    let f = Fixture::new().await;
    f.storage_nodes().await;
    let compute = f.compute().await;
    let (worker, transport) = worker(&f);
    let create_op = f
        .repo
        .admit(
            &f.owner,
            &request(DISK, StorageMutation::Create { disk: create(2) }),
            &Checks,
        )
        .await
        .unwrap();
    work(&f, &worker, &create_op.name).await.unwrap();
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
    work(&f, &worker, &attach.name).await.unwrap();
    let attached = f.repo.current_step(&attach.name).await.unwrap();
    let record = &attached.observed_disks[0];
    let old = &record.primary.as_ref().unwrap().node;
    let destination = attached.transition.disks[0]
        .placement
        .members
        .iter()
        .find(|member| member.boot != *old && member.record.backing.is_some())
        .unwrap()
        .boot
        .clone();
    transport.host.lock().unwrap().lost_primary = Some(old.node_id.clone());

    let coordinator = FenceCoordinator::new(worker.clone());
    let caller = storage_worker(&f).await;
    assert!(coordinator
        .promote_storage(&caller, record.uid, destination.clone())
        .await
        .is_err());
    transport.host.lock().unwrap().quorum_loss = true;
    transport.host.lock().unwrap().outgoing_primary = true;
    assert!(coordinator
        .promote_storage(&caller, record.uid, destination.clone())
        .await
        .is_err());
    transport.host.lock().unwrap().outgoing_primary = false;
    transport.host.lock().unwrap().lost_original_quorum = true;
    assert!(coordinator
        .promote_storage(&caller, record.uid, destination.clone())
        .await
        .is_err());
    transport.host.lock().unwrap().lost_original_quorum = false;
    transport.host.lock().unwrap().stale_survivor = true;
    assert!(coordinator
        .promote_storage(&caller, record.uid, destination.clone())
        .await
        .is_err());
    transport.host.lock().unwrap().stale_survivor = false;
    transport.host.lock().unwrap().missing_tiebreaker = true;
    assert!(coordinator
        .promote_storage(&caller, record.uid, destination.clone())
        .await
        .is_err());
    transport.host.lock().unwrap().missing_tiebreaker = false;
    transport.host.lock().unwrap().missing_exclusion = true;
    assert!(coordinator
        .promote_storage(&caller, record.uid, destination.clone())
        .await
        .is_err());
    transport.host.lock().unwrap().missing_exclusion = false;
    transport.host.lock().unwrap().stale_receipt = true;
    assert!(coordinator
        .promote_storage(&caller, record.uid, destination.clone())
        .await
        .is_err());
    transport.host.lock().unwrap().stale_receipt = false;
    assert!(!transport
        .host
        .lock()
        .unwrap()
        .actions
        .iter()
        .any(|cmd| { cmd.binding.recipient == destination && cmd.action.name() == "promote" }));

    let proof = coordinator
        .promote_storage(&caller, record.uid, destination.clone())
        .await
        .unwrap();
    assert!(proof.committed_revision > 0);
    assert_eq!(proof.old.attachment, proof.intended.attachment);
    assert_eq!(
        proof.old.attachment_generation,
        proof.intended.attachment_generation
    );
    assert_eq!(proof.intended.primary_epoch, proof.old.primary_epoch + 1);
    assert_eq!(proof.endpoint_exclusions.len(), 2);
    transport.host.lock().unwrap().lose_quorum_before_export = true;
    let before = transport.host.lock().unwrap().actions.len();
    assert!(work(&f, &worker, &proof.operation).await.is_err());
    assert_eq!(
        f.repo
            .current_step(&proof.operation)
            .await
            .unwrap()
            .transition
            .phase,
        StepPhase::Map
    );
    assert!(!transport.host.lock().unwrap().actions[before..]
        .iter()
        .any(|cmd| cmd.action.name() == "export-path"));
    transport.host.lock().unwrap().lose_quorum_before_export = false;
    work(&f, &worker, &proof.operation).await.unwrap();
}

#[tokio::test]
async fn same_vm_recovery_can_fence_an_unreachable_primary_in_its_own_journal() {
    use cv_api::values::AttachMethod;
    use cv_meta::MetaStore;
    use cv_registry::Role;
    use cv_storage::{
        fence::{FenceRequest, WriterFenceEvidence},
        model::NodeBoot,
    };
    let f = Fixture::new().await;
    f.storage_nodes().await;
    let original_compute = f.compute().await;
    let (assignment, inventory, _) = f.node("compute-b", Role::Compute, |_, _| {}).await;
    let new_compute = NodeBoot {
        node_id: assignment.node_id().into(),
        boot_id: inventory.boot_id.unwrap(),
    };
    let (worker, transport) = worker(&f);
    let create_op = f
        .repo
        .admit(
            &f.owner,
            &request(DISK, StorageMutation::Create { disk: create(2) }),
            &Checks,
        )
        .await
        .unwrap();
    work(&f, &worker, &create_op.name).await.unwrap();
    ready_vm(&f, VM, original_compute).await;
    let attach = f
        .repo
        .admit(
            &f.owner,
            &request(DISK, StorageMutation::Attach { vm: VM.into() }),
            &Checks,
        )
        .await
        .unwrap();
    work(&f, &worker, &attach.name).await.unwrap();
    let attached = f
        .repo
        .current_step(&attach.name)
        .await
        .unwrap()
        .observed_disks
        .remove(0);
    let old = &attached.primary.as_ref().unwrap().node;
    let caller = storage_worker(&f).await;
    let coordinator = FenceCoordinator::new(worker.clone());
    let recovery = FenceRequest {
        disk_uid: attached.uid,
        vm_uid: attached.attachment.as_ref().unwrap().vm_uid,
        destination: new_compute.clone(),
        method: AttachMethod::NvmeTcp,
    };

    // First admit the recovery with the original registry placement. Then
    // lose the original target before the worker can commit its fence.
    transport.host.lock().unwrap().failed.insert("fence-path");
    assert!(coordinator
        .fence_for_recovery(&caller, recovery.clone())
        .await
        .is_err());
    let operation = f.repo.pending_operations().await.unwrap().pop().unwrap();
    {
        let mut host = transport.host.lock().unwrap();
        host.failed.clear();
        host.lost_primary = Some(old.node_id.clone());
    }
    assert!(coordinator
        .fence_for_recovery(&caller, recovery.clone())
        .await
        .is_err());
    assert_eq!(
        f.repo
            .current_step(&operation)
            .await
            .unwrap()
            .transition
            .phase,
        StepPhase::Fence
    );

    transport.host.lock().unwrap().independent_isolation = true;
    let proof = coordinator
        .fence_for_recovery(&caller, recovery)
        .await
        .unwrap();
    assert_eq!(proof.operation, operation);
    assert!(matches!(
        proof.writer_fence,
        Some(WriterFenceEvidence::Isolated(_))
    ));
    assert_ne!(proof.intended.primary.unwrap().node.node_id, old.node_id);
    let destination = proof.intended.attachment.unwrap();
    assert_eq!(destination.vm_uid, attached.attachment.unwrap().vm_uid);
    assert_eq!(destination.compute, new_compute);
    let entry = f
        .meta
        .get(format!("/storage/journals/{operation}").as_bytes())
        .await
        .unwrap()
        .unwrap();
    let audit: serde_json::Value = serde_json::from_slice(&entry.value).unwrap();
    assert_eq!(audit["initiator"]["principal"], caller.member().to_string());
    assert_eq!(
        audit["initiator"]["credential_epoch"],
        caller.credential_epoch()
    );
    work(&f, &worker, &operation).await.unwrap();
}

#[tokio::test]
async fn diskless_demotion_requires_layout_qualification_and_outgoing_retirement() {
    use cv_registry::{AttachmentCapability, Role};
    use cv_storage::model::NodeBoot;
    let f = Fixture::new().await;
    f.storage_nodes().await;
    let (assignment, inventory, _) = f
        .node("compute-a", Role::Compute, |_, config| {
            config.attachment = Some(AttachmentCapability::DrbdDiskless);
        })
        .await;
    let compute = NodeBoot {
        node_id: assignment.node_id().into(),
        boot_id: inventory.boot_id.unwrap(),
    };
    let (worker, transport) = worker(&f);
    let create_op = f
        .repo
        .admit(
            &f.owner,
            &request(DISK, StorageMutation::Create { disk: create(2) }),
            &Checks,
        )
        .await
        .unwrap();
    work(&f, &worker, &create_op.name).await.unwrap();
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
    work(&f, &worker, &attach.name).await.unwrap();
    let detach = f
        .repo
        .admit(&f.owner, &request(DISK, StorageMutation::Detach), &Checks)
        .await
        .unwrap();
    assert!(work(&f, &worker, &detach.name).await.is_err());
    {
        let mut host = transport.host.lock().unwrap();
        host.diskless_qualified = true;
        host.failed.insert("retire-drbd-writer");
    }
    assert!(work(&f, &worker, &detach.name).await.is_err());
    {
        let mut host = transport.host.lock().unwrap();
        assert!(!host
            .actions
            .iter()
            .any(|cmd| cmd.operation == detach.name && cmd.action.name() == "exclude-drbd"));
        host.failed.clear();
    }
    work(&f, &worker, &detach.name).await.unwrap();
    let retired = f
        .repo
        .current_step(&detach.name)
        .await
        .unwrap()
        .observed_disks
        .remove(0);
    assert!(retired.primary.is_none() && retired.attachment.is_none());
}
