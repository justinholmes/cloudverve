mod common;
#[path = "common/lifecycle.rs"]
mod harness;

use std::collections::BTreeSet;

use async_trait::async_trait;
use common::*;
use cv_api::{
    values::{AttachMethod, DiskType},
    ApiError,
};
use cv_iam::Binding;
use cv_kms::KeyRef;
use cv_meta::MetaStore;
use cv_node_inventory::storage::ReplicationMode;
use cv_registry::Role;
use cv_storage::{
    fabric::{IntentAuthority, StorageAction},
    fence::{FenceCoordinator, FenceRequest},
    model::{DeploymentProfile, DiskLifecycle, NodeBoot},
    operation::StepPhase,
    placement::Placement,
    AdmissionChecks, StorageMutation,
};
use harness::*;
use uuid::Uuid;

struct Evaluation;
#[async_trait]
impl AdmissionChecks for Evaluation {
    fn region(&self) -> &str {
        REGION
    }
    fn deployment_profile(&self) -> DeploymentProfile {
        DeploymentProfile::Evaluation
    }
    async fn validate_placement(&self, _: &Placement) -> Result<(), ApiError> {
        Ok(())
    }
    async fn diskless_quorum(
        &self,
        placement: &Placement,
        revision: u64,
    ) -> Result<Vec<cv_storage::admission::QuorumObservation>, ApiError> {
        Checks.diskless_quorum(placement, revision).await
    }
    async fn key_preconditions(
        &self,
        disk: &str,
        key: &KeyRef,
    ) -> Result<Vec<cv_meta::Compare>, ApiError> {
        Checks.key_preconditions(disk, key).await
    }
}

#[tokio::test]
async fn lifecycle_reconciles_initialization_and_uncertain_removal() {
    let f = Fixture::new().await;
    f.storage_nodes().await;
    let (worker, transport) = worker(&f);
    let zonal = f
        .repo
        .admit(
            &f.owner,
            &request(DISK, StorageMutation::Create { disk: create(2) }),
            &Checks,
        )
        .await
        .unwrap();
    assert!(transport.host.lock().unwrap().actions.is_empty());
    transport.host.lock().unwrap().failed.insert("demote");
    assert!(work(&f, &worker, &zonal.name).await.is_err());
    assert_eq!(
        f.repo
            .current_step(&zonal.name)
            .await
            .unwrap()
            .transition
            .phase,
        StepPhase::Verify
    );
    remove_rows(&*f.meta, &[b"/storage/drbd-", b"/secrets/"]).await;
    {
        let mut host = transport.host.lock().unwrap();
        host.skip_pin_registration = true;
        host.failed.clear();
    }
    work(&f, &worker, &zonal.name).await.unwrap();
    assert!(transport
        .host
        .lock()
        .unwrap()
        .actions
        .iter()
        .any(|c| c.action.name() == "demote"));
    let step = f.repo.current_step(&zonal.name).await.unwrap();
    let record = &step.observed_disks[0];
    assert_eq!(record.lifecycle, DiskLifecycle::Detached);
    assert!(record.envelope.is_some());
    assert_eq!(
        transport.host.lock().unwrap().seed,
        BTreeSet::from([record.uid])
    );
    let previous = transport
        .host
        .lock()
        .unwrap()
        .actions
        .last()
        .unwrap()
        .clone();
    assert!(transport.repo.validate(&previous).await.is_err());

    f.node("store-local", Role::Storage, |inventory, placement| {
        inventory.storage.as_mut().unwrap().pools[0]
            .profile
            .replication = ReplicationMode::Local;
        placement
            .pools
            .get_mut("pool-a")
            .unwrap()
            .profile
            .replication = ReplicationMode::Local;
    })
    .await;
    let local = "projects/tenant-one/zones/zone-one/disks/local-disk";
    let mut settings = create(2);
    settings.disk_type = DiskType::Local;
    let create_local = request(local, StorageMutation::Create { disk: settings });
    assert!(f
        .repo
        .admit(&f.owner, &create_local, &Checks)
        .await
        .is_err());
    let admitted = f
        .repo
        .admit(&f.owner, &create_local, &Evaluation)
        .await
        .unwrap();
    work(&f, &worker, &admitted.name).await.unwrap();
    assert_eq!(transport.host.lock().unwrap().seed.len(), 1);

    let delete = f
        .repo
        .admit(&f.owner, &request(DISK, StorageMutation::Delete), &Checks)
        .await
        .unwrap();
    transport
        .host
        .lock()
        .unwrap()
        .failed
        .insert("remove-backing");
    assert!(work(&f, &worker, &delete.name).await.is_err());
    let policy = format!("/iam/disk-policies/{}", record.uid);
    assert!(f.meta.get(policy.as_bytes()).await.unwrap().is_some());
    assert_eq!(
        f.repo
            .current_step(&delete.name)
            .await
            .unwrap()
            .transition
            .phase,
        StepPhase::Remove
    );
    transport.host.lock().unwrap().failed.clear();
    work(&f, &worker, &delete.name).await.unwrap();
    assert!(transport
        .host
        .lock()
        .unwrap()
        .actions
        .iter()
        .any(|c| c.action.name() == "remove-drbd"));
    assert!(f
        .meta
        .range(b"/storage/drbd-", 1)
        .await
        .unwrap()
        .0
        .is_empty());
    assert!(f.meta.range(b"/secrets/", 1).await.unwrap().0.is_empty());
    assert!(f.meta.get(policy.as_bytes()).await.unwrap().is_none());
}

#[tokio::test]
async fn attachment_handoff_requires_old_writer_fenced_and_source_authorized() {
    let f = Fixture::new().await;
    f.storage_nodes().await;
    let compute = f.compute().await;
    let (worker, transport) = worker(&f);
    let zonal = f
        .repo
        .admit(
            &f.owner,
            &request(DISK, StorageMutation::Create { disk: create(2) }),
            &Checks,
        )
        .await
        .unwrap();
    work(&f, &worker, &zonal.name).await.unwrap();
    ready_vm(&f, VM, compute.clone()).await;
    let op = f
        .repo
        .admit(
            &f.owner,
            &request(DISK, StorageMutation::Attach { vm: VM.into() }),
            &Checks,
        )
        .await
        .unwrap();
    transport.host.lock().unwrap().failed.insert("set-limits");
    assert!(work(&f, &worker, &op.name).await.is_err());
    let pending = f.repo.current_step(&op.name).await.unwrap();
    assert_eq!(pending.transition.phase, StepPhase::ApplyLimits);
    assert!(pending.observed_disks[0].attachment.is_none());
    transport.host.lock().unwrap().failed.clear();
    work(&f, &worker, &op.name).await.unwrap();

    let attached = f
        .repo
        .current_step(&op.name)
        .await
        .unwrap()
        .observed_disks
        .remove(0);
    let coordinator = FenceCoordinator::new(worker.clone());
    let caller = storage_worker(&f).await;
    let recovery = FenceRequest {
        disk_uid: attached.uid,
        vm_uid: Uuid::new_v4(),
        destination: compute,
        method: AttachMethod::NvmeTcp,
    };
    assert!(matches!(
        coordinator.fence_for_recovery(&caller, recovery).await,
        Err(ApiError::FailedPrecondition(_))
    ));

    let vm_two = "projects/tenant-one/zones/zone-one/vms/vm-two";
    ready_vm(
        &f,
        vm_two,
        attached.attachment.as_ref().unwrap().compute.clone(),
    )
    .await;
    let competing = request(DISK, StorageMutation::Attach { vm: vm_two.into() });
    assert!(matches!(
        f.repo.admit(&f.owner, &competing, &Checks).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    let destination_only = identity("destination-only");
    for (target, role) in [(DISK, "compute.disk-user"), (vm_two, "compute.vm-admin")] {
        let mut policy = f.iam.get_iam_policy(target).await.unwrap();
        policy.bindings.push(Binding {
            role: role.into(),
            members: vec![destination_only.member().clone()],
            import_pair: None,
        });
        f.iam.set_iam_policy(target, policy).await.unwrap();
    }
    let transfer = request(
        DISK,
        StorageMutation::Transfer {
            destination_vm: vm_two.into(),
        },
    );
    assert!(matches!(
        f.repo.admit(&destination_only, &transfer, &Checks).await,
        Err(ApiError::NotFound(_))
    ));

    coordinator
        .stop_attachment(
            &caller,
            attached.uid,
            attached.attachment.as_ref().unwrap().vm_uid,
        )
        .await
        .unwrap();
    assert_eq!(
        transport
            .host
            .lock()
            .unwrap()
            .actions
            .last()
            .unwrap()
            .action
            .name(),
        "unmap"
    );

    let detach = f
        .repo
        .admit(&f.owner, &request(DISK, StorageMutation::Detach), &Checks)
        .await
        .unwrap();
    transport.host.lock().unwrap().failed.insert("fence-path");
    assert!(work(&f, &worker, &detach.name).await.is_err());
    let pending = f.repo.current_step(&detach.name).await.unwrap();
    assert_eq!(pending.transition.phase, StepPhase::Fence);
    assert!(pending.observed_disks[0].attachment.is_some());
    transport.host.lock().unwrap().failed.clear();
    work(&f, &worker, &detach.name).await.unwrap();
    assert!(f
        .repo
        .current_step(&detach.name)
        .await
        .unwrap()
        .observed_disks[0]
        .attachment
        .is_none());

    let attach_again = f
        .repo
        .admit(
            &f.owner,
            &request(DISK, StorageMutation::Attach { vm: VM.into() }),
            &Checks,
        )
        .await
        .unwrap();
    {
        let mut host = transport.host.lock().unwrap();
        host.failed.insert("map");
        host.failed.insert("unmap");
    }
    assert!(work(&f, &worker, &attach_again.name).await.is_err());
    let cleanup = f.repo.current_step(&attach_again.name).await.unwrap();
    assert_eq!(cleanup.transition.phase, StepPhase::Cleanup);
    assert!(transport
        .host
        .lock()
        .unwrap()
        .actions
        .iter()
        .any(|action| { action.step == cleanup.step_id && action.action.name() == "fence-path" }));
    transport.host.lock().unwrap().failed.clear();
    work(&f, &worker, &attach_again.name).await.unwrap();
    let finished = f.repo.current_step(&attach_again.name).await.unwrap();
    assert_eq!(
        finished.observed_disks[0].lifecycle,
        DiskLifecycle::Detached
    );
    assert!(finished.observed_disks[0].attachment.is_none());
}

#[tokio::test]
async fn diskless_exclusion_replays_after_pin_changes_without_topology_or_secrets() {
    let f = Fixture::new().await;
    f.storage_nodes().await;
    let (assignment, inventory, _) = f
        .node("compute-diskless", Role::Compute, |_, config| {
            config.attachment = Some(cv_registry::AttachmentCapability::DrbdDiskless);
        })
        .await;
    let compute = NodeBoot {
        node_id: assignment.node_id().into(),
        boot_id: inventory.boot_id.unwrap(),
    };
    let (worker, transport) = worker(&f);
    transport.host.lock().unwrap().diskless_qualified = true;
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
    ready_vm(&f, VM, compute.clone()).await;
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
    assert!(transport
        .host
        .lock()
        .unwrap()
        .primary
        .contains(&compute.node_id));

    let detach = f
        .repo
        .admit(&f.owner, &request(DISK, StorageMutation::Detach), &Checks)
        .await
        .unwrap();
    assert!(!remove_rows(&*f.meta, &[b"/storage/drbd-"]).await.is_empty());
    assert!(!remove_rows(&*f.meta, &[b"/secrets/"]).await.is_empty());
    {
        let mut host = transport.host.lock().unwrap();
        host.skip_pin_registration = true;
        host.fail_after_one_exclusion = true;
    }
    let interruption = work(&f, &worker, &detach.name).await.unwrap_err();
    let pending = f.repo.current_step(&detach.name).await.unwrap();
    assert_eq!(pending.transition.phase, StepPhase::Fence);
    let excluded = {
        let host = transport.host.lock().unwrap();
        assert!(!host.primary.contains(&compute.node_id), "{interruption:?}");
        assert!(host.actions.iter().any(|cmd| {
            cmd.operation == detach.name
                && cmd.binding.recipient == compute
                && matches!(cmd.action, StorageAction::Demote(_))
        }));
        host.actions
            .iter()
            .find(|cmd| {
                cmd.operation == detach.name
                    && matches!(&cmd.action, StorageAction::ExcludeDrbd { writer, .. }
                        if writer.node == compute && writer.attachment.is_some())
            })
            .unwrap()
            .clone()
    };
    assert!(excluded
        .action
        .drbd_resources()
        .all(|(resource, _)| resource.peers.is_empty()));

    {
        let mut host = transport.host.lock().unwrap();
        host.pin_version = 2;
        host.fail_after_one_exclusion = false;
    }
    work(&f, &worker, &detach.name).await.unwrap();
    assert!(
        transport
            .host
            .lock()
            .unwrap()
            .actions
            .iter()
            .filter(|cmd| {
                cmd.operation == excluded.operation
                    && cmd.step == excluded.step
                    && cmd.node_effect_id() == excluded.node_effect_id()
                    && cmd.binding == excluded.binding
                    && cmd.action == excluded.action
            })
            .count()
            >= 2
    );
    let finished = f.repo.current_step(&detach.name).await.unwrap();
    assert_eq!(
        finished.observed_disks[0].lifecycle,
        DiskLifecycle::Detached
    );
    assert!(finished.observed_disks[0].primary.is_none());
    assert!(f
        .meta
        .range(b"/storage/drbd-", 1)
        .await
        .unwrap()
        .0
        .is_empty());
}

#[tokio::test]
async fn deleting_after_failed_attach_advances_the_target_fence() {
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
    transport.host.lock().unwrap().failed.insert("map");
    work(&f, &worker, &attach.name).await.unwrap();
    transport.host.lock().unwrap().failed.clear();
    let delete = f
        .repo
        .admit(&f.owner, &request(DISK, StorageMutation::Delete), &Checks)
        .await
        .unwrap();
    work(&f, &worker, &delete.name).await.unwrap();
    let host = transport.host.lock().unwrap();
    for cmd in host
        .actions
        .iter()
        .filter(|cmd| cmd.operation == delete.name)
    {
        let cv_storage::fabric::StorageAction::FencePath { generation, .. } = cmd.action else {
            continue;
        };
        let cleanup = host
            .actions
            .iter()
            .rev()
            .find_map(|previous| {
                if previous.operation == attach.name
                    && previous.binding.recipient == cmd.binding.recipient
                {
                    if let cv_storage::fabric::StorageAction::FencePath { generation, .. } =
                        previous.action
                    {
                        return Some(generation);
                    }
                }
                None
            })
            .unwrap();
        assert!(generation > cleanup);
    }
}
