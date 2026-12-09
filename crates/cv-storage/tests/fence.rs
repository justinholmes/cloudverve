mod common;
#[path = "common/lifecycle.rs"]
mod harness;

use std::sync::Arc;

use common::*;
use cv_api::values::AttachMethod;
use cv_registry::Role;
use cv_storage::{
    fabric::{
        decode_command, wire::StorageFailureReason, AttachmentPath, IntentAuthority, StorageAction,
        StorageCommand,
    },
    fence::{EndpointExclusion, FenceCoordinator, FenceProof, FenceRequest, WriterFenceEvidence},
    lifecycle::{LifecycleConfig, LifecycleTransport, LifecycleWorker},
    model::NodeBoot,
    operation::{CommittedStep, StepPhase},
    StorageMutation,
};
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
    let caller = controller(&f).await;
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
    use cv_meta::MetaStore;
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
    let caller = controller(&f).await;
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

struct RetainedRecovery {
    fixture: Fixture,
    worker: Arc<LifecycleWorker>,
    transport: Arc<Transport>,
    fence: FenceProof,
    interrupted_export: Option<StorageCommand>,
}

impl RetainedRecovery {
    async fn at(phase: StepPhase) -> Self {
        let fixture = Fixture::new().await;
        fixture.storage_nodes().await;
        let original_compute = fixture.compute().await;
        let (assignment, inventory, _) = fixture.node("compute-b", Role::Compute, |_, _| {}).await;
        let destination = NodeBoot {
            node_id: assignment.node_id().into(),
            boot_id: inventory.boot_id.unwrap(),
        };
        let (worker, transport) = worker(&fixture);
        let create_op = fixture
            .repo
            .admit(
                &fixture.owner,
                &request(DISK, StorageMutation::Create { disk: create(2) }),
                &Checks,
            )
            .await
            .unwrap();
        work(&fixture, &worker, &create_op.name).await.unwrap();
        ready_vm(&fixture, VM, original_compute).await;
        let attach = fixture
            .repo
            .admit(
                &fixture.owner,
                &request(DISK, StorageMutation::Attach { vm: VM.into() }),
                &Checks,
            )
            .await
            .unwrap();
        work(&fixture, &worker, &attach.name).await.unwrap();
        let attached = fixture.repo.current_step(&attach.name).await.unwrap();
        let disk = &attached.observed_disks[0];
        let caller = controller(&fixture).await;
        let fence = FenceCoordinator::new(worker.clone())
            .fence_for_recovery(
                &caller,
                FenceRequest {
                    disk_uid: disk.uid,
                    vm_uid: disk.attachment.as_ref().unwrap().vm_uid,
                    destination,
                    method: AttachMethod::NvmeTcp,
                },
            )
            .await
            .unwrap();
        assert_eq!(fence.old.primary, fence.intended.primary);
        assert!(fence.endpoint_exclusions.is_empty());
        let mut trial = Self {
            fixture,
            worker,
            transport,
            fence,
            interrupted_export: None,
        };
        let pause = match phase {
            StepPhase::Promote | StepPhase::Map => None,
            StepPhase::ApplyLimits => Some("set-limits"),
            StepPhase::Verify => Some("present-vm"),
            _ => panic!("unsupported recovery checkpoint"),
        };
        if phase == StepPhase::Map {
            trial
                .transport
                .host
                .lock()
                .unwrap()
                .lose_serving_export_reply_once = true;
            assert!(trial.run().await.is_err());
            let host = trial.transport.host.lock().unwrap();
            assert_eq!(
                host.serving_exports[&trial.fence.intended.uid],
                trial.outgoing().node_id
            );
            trial.interrupted_export = host
                .actions
                .iter()
                .rev()
                .find(|cmd| {
                    cmd.operation == trial.fence.operation
                        && cmd.binding.recipient == *trial.outgoing()
                        && matches!(&cmd.action, StorageAction::ExportPath { change, .. }
                        if change.serving_device.is_some())
                })
                .cloned();
            assert!(trial.interrupted_export.is_some());
        } else if let Some(action) = pause {
            trial.transport.host.lock().unwrap().failed.insert(action);
            assert!(trial.run().await.is_err());
            trial.transport.host.lock().unwrap().failed.clear();
        }
        assert_eq!(trial.step().await.transition.phase, phase);
        let mut host = trial.transport.host.lock().unwrap();
        assert!(host.actions.iter().any(|cmd| {
            cmd.operation == trial.fence.operation
                && cmd.binding.recipient == *trial.outgoing()
                && matches!(cmd.action, StorageAction::FencePath { .. })
        }));
        host.lost_primary = Some(trial.outgoing().node_id.clone());
        host.actions.clear();
        drop(host);
        trial
    }

    fn outgoing(&self) -> &NodeBoot {
        &self.fence.intended.primary.as_ref().unwrap().node
    }

    async fn run(&self) -> Result<(), cv_api::ApiError> {
        work(&self.fixture, &self.worker, &self.fence.operation).await
    }

    async fn step(&self) -> CommittedStep {
        self.fixture
            .repo
            .current_step(&self.fence.operation)
            .await
            .unwrap()
    }

    async fn assert_recovered(&self, isolated: bool) {
        let step = self.step().await;
        assert_eq!(step.transition.phase, StepPhase::Finalize);
        let intended = &step.transition.disks[0].intended;
        assert_eq!(intended.attachment, self.fence.intended.attachment);
        assert_eq!(
            intended.membership_revision,
            self.fence.intended.membership_revision
        );
        assert_eq!(
            intended.primary_epoch,
            self.fence.intended.primary_epoch + 1
        );
        let primary = &intended.primary.as_ref().unwrap().node;
        assert_ne!(primary, self.outgoing());
        let proof = &step.receipts[0].proof;
        let exclusions: Vec<EndpointExclusion> =
            serde_json::from_value(proof["kernel"].clone()).unwrap();
        assert_eq!(exclusions.len(), 2);
        assert!(exclusions
            .iter()
            .all(|e| e.writer.node == *self.outgoing() && e.original.quorum));
        let witness = serde_json::from_value(proof["writer_fence"].clone()).unwrap();
        assert!(match witness {
            WriterFenceEvidence::Isolated(evidence) =>
                isolated && evidence.scope.writer.node == *self.outgoing(),
            WriterFenceEvidence::Kernel { state, writer, .. } =>
                !isolated
                    && writer.node == *self.outgoing()
                    && !state.primary
                    && !state.quorum
                    && !state.io_suspended,
        });
        let host = self.transport.host.lock().unwrap();
        let promote = host
            .actions
            .iter()
            .position(|cmd| matches!(cmd.action, StorageAction::Promote(_)))
            .unwrap();
        let excluded = host
            .actions
            .iter()
            .rposition(|cmd| matches!(cmd.action, StorageAction::ExcludeDrbd { .. }))
            .unwrap();
        assert!(excluded < promote);
        assert_eq!(host.actions[promote].binding.recipient, *primary);
        assert!(host
            .actions
            .iter()
            .any(|cmd| matches!(cmd.action, StorageAction::ExportPath { .. })
                && cmd.binding.recipient == *primary));
        assert!(!host.actions.iter().any(|cmd| {
            cmd.binding.recipient == *self.outgoing()
                && matches!(
                    cmd.action,
                    StorageAction::Promote(_) | StorageAction::ExportPath { .. }
                )
        }));
    }
}

#[tokio::test]
async fn same_vm_recovery_takes_over_when_retained_primary_dies_during_promote() {
    let trial = RetainedRecovery::at(StepPhase::Promote).await;
    trial.transport.host.lock().unwrap().independent_isolation = true;
    trial.run().await.unwrap();
    trial.assert_recovered(true).await;
}

#[tokio::test]
async fn same_vm_recovery_requires_typed_evidence_of_a_stopped_drbd_resource() {
    let trial = RetainedRecovery::at(StepPhase::Promote).await;
    {
        let mut host = trial.transport.host.lock().unwrap();
        host.lost_primary = None;
        host.failed.insert("inspect-drbd");
    }
    assert!(trial.run().await.is_err());
    assert_eq!(trial.step().await.transition.phase, StepPhase::Promote);

    {
        let mut host = trial.transport.host.lock().unwrap();
        host.failed.clear();
        host.stopped_drbd = Some(trial.outgoing().node_id.clone());
        host.primary.remove(&trial.outgoing().node_id);
    }
    assert!(trial.run().await.is_err());
    assert_eq!(
        trial.step().await.transition.phase,
        StepPhase::TakeoverFence
    );
    trial.transport.host.lock().unwrap().independent_isolation = true;
    trial.run().await.unwrap();
    trial.assert_recovered(true).await;
}

#[tokio::test]
async fn committed_takeover_fences_a_returned_primary_before_excluding_it() {
    for isolated in [false, true] {
        let trial = RetainedRecovery::at(StepPhase::Map).await;
        assert!(trial.run().await.is_err());
        assert_eq!(
            trial.step().await.transition.phase,
            StepPhase::TakeoverFence
        );
        {
            let mut host = trial.transport.host.lock().unwrap();
            host.lost_primary = None;
            assert!(host.primary.contains(&trial.outgoing().node_id));
            assert_eq!(
                host.serving_exports[&trial.fence.intended.uid],
                trial.outgoing().node_id
            );
            if isolated {
                host.failed.insert("demote");
                host.independent_isolation = true;
            }
        }
        trial.run().await.unwrap();
        trial.assert_recovered(isolated).await;
        let host = trial.transport.host.lock().unwrap();
        let actions = &host.actions;
        let fenced = actions
            .iter()
            .position(|cmd| {
                cmd.binding.recipient == *trial.outgoing()
                    && matches!(cmd.action, StorageAction::FencePath { .. })
            })
            .unwrap();
        let excluded = actions
            .iter()
            .position(|cmd| matches!(cmd.action, StorageAction::ExcludeDrbd { .. }))
            .unwrap();
        assert!(fenced < excluded);
        if !isolated {
            let retired = actions
                .iter()
                .position(|cmd| matches!(cmd.action, StorageAction::RetireDrbdWriter { .. }))
                .unwrap();
            assert!(fenced < retired && retired < excluded);
        }
    }
}

#[tokio::test]
async fn same_vm_recovery_takes_over_when_retained_primary_dies_during_map() {
    let trial = RetainedRecovery::at(StepPhase::Map).await;
    trial.transport.host.lock().unwrap().independent_isolation = true;
    trial.run().await.unwrap();
    trial.assert_recovered(true).await;
}

#[tokio::test]
async fn same_vm_recovery_takes_over_during_limits_and_verify() {
    for phase in [StepPhase::ApplyLimits, StepPhase::Verify] {
        let trial = RetainedRecovery::at(phase).await;
        trial.transport.host.lock().unwrap().independent_isolation = true;
        trial.run().await.unwrap();
        trial.assert_recovered(true).await;
    }
}

#[tokio::test]
async fn post_fence_remap_preserves_the_multipath_device_from_partial_and_completed_maps() {
    for partial in [true, false] {
        let trial = RetainedRecovery::at(if partial {
            StepPhase::Map
        } else {
            StepPhase::ApplyLimits
        })
        .await;
        if partial {
            {
                let mut host = trial.transport.host.lock().unwrap();
                host.lost_primary = None;
                host.lose_map_reply_once = true;
            }
            assert!(trial.run().await.is_err());
            assert_eq!(trial.step().await.transition.phase, StepPhase::Map);
        }
        let attachment = trial.fence.intended.attachment.as_ref().unwrap();
        let key = (attachment.disk_uid, attachment.compute.node_id.clone());
        let old_endpoint = endpoint(&trial.outgoing().node_id);
        let old_head = {
            let mut host = trial.transport.host.lock().unwrap();
            let nvme = host.nvme.get_mut(&key).unwrap();
            let head = nvme.controllers[&old_endpoint].unwrap();
            assert_eq!(nvme.mapped_head, (!partial).then_some(head));
            // The target fence left the old controller with the last namespace
            // path. A passive controller may still exist without a namespace.
            for (endpoint, namespace) in &mut nvme.controllers {
                if *endpoint != old_endpoint {
                    *namespace = None;
                }
            }
            host.lost_primary = Some(trial.outgoing().node_id.clone());
            host.independent_isolation = true;
            host.actions.clear();
            head
        };
        trial.run().await.unwrap();
        trial.assert_recovered(true).await;
        let host = trial.transport.host.lock().unwrap();
        let nvme = &host.nvme[&key];
        assert!(!nvme.controllers.contains_key(&old_endpoint));
        assert_eq!(nvme.mapped_head, Some(old_head));
        assert!(nvme
            .controllers
            .values()
            .all(|head| *head == Some(old_head)));
        let survivor_export = host.actions.iter().position(|cmd| {
            matches!(&cmd.action, StorageAction::ExportPath { change, .. } if change.serving_device.is_some())
        }).unwrap();
        let replacement = host
            .actions
            .iter()
            .position(|cmd| matches!(cmd.action, StorageAction::DisconnectNvme { .. }))
            .unwrap();
        assert!(survivor_export < replacement);
        let mut effects = host
            .actions
            .iter()
            .filter(|cmd| cmd.binding.recipient == attachment.compute);
        let disconnect = effects
            .find(|cmd| matches!(cmd.action, StorageAction::DisconnectNvme { .. }))
            .unwrap();
        let StorageAction::DisconnectNvme {
            paths, endpoints, ..
        } = &disconnect.action
        else {
            unreachable!()
        };
        assert_eq!(endpoints, &[old_endpoint]);
        let remap = effects
            .find_map(|cmd| match &cmd.action {
                StorageAction::Map(request) => Some(request),
                _ => None,
            })
            .unwrap();
        let AttachmentPath::NvmeTcp(reduced) = &remap.path else {
            unreachable!()
        };
        assert_eq!(paths.host_nqn, reduced.host_nqn);
        assert_eq!(paths.host_id, reduced.host_id);
        assert_eq!(paths.targets.len(), reduced.targets.len() + 1);
    }
}

#[tokio::test]
async fn post_fence_remap_keeps_the_last_path_when_the_survivor_cannot_connect() {
    let trial = RetainedRecovery::at(StepPhase::ApplyLimits).await;
    let attachment = trial.fence.intended.attachment.as_ref().unwrap();
    let uid = attachment.disk_uid;
    let key = (uid, attachment.compute.node_id.clone());
    let old_endpoint = endpoint(&trial.outgoing().node_id);
    let head = {
        let mut host = trial.transport.host.lock().unwrap();
        let nvme = host.nvme.get_mut(&key).unwrap();
        let head = nvme.mapped_head.unwrap();
        assert_eq!(nvme.controllers[&old_endpoint], Some(head));
        let survivor = *nvme
            .controllers
            .keys()
            .find(|ep| **ep != old_endpoint)
            .unwrap();
        nvme.controllers.insert(survivor, None);
        host.unavailable_nvme_paths.insert(survivor);
        host.independent_isolation = true;
        head
    };

    let error = trial.run().await.unwrap_err();
    assert!(
        matches!(error, cv_api::ApiError::FailedPrecondition(message)
        if message == "Live survivor NVMe path could not be verified")
    );
    assert_eq!(trial.step().await.transition.phase, StepPhase::Map);
    {
        let mut host = trial.transport.host.lock().unwrap();
        assert_ne!(host.serving_exports[&uid], trial.outgoing().node_id);
        assert_eq!(host.nvme[&key].controllers[&old_endpoint], Some(head));
        assert_eq!(host.nvme[&key].mapped_head, Some(head));
        assert!(!host.actions.iter().any(|cmd| matches!(
            cmd.action,
            StorageAction::Map(_) | StorageAction::Unmap(_) | StorageAction::WithdrawVm { .. }
        )));
        host.unavailable_nvme_paths.clear();
    }
    trial.run().await.unwrap();
    trial.assert_recovered(true).await;
    let host = trial.transport.host.lock().unwrap();
    assert!(!host.nvme[&key].controllers.contains_key(&old_endpoint));
    assert_eq!(host.nvme[&key].mapped_head, Some(head));
}

#[tokio::test]
async fn worker_first_rollout_retries_takeover_after_compute_upgrade() {
    let trial = RetainedRecovery::at(StepPhase::Map).await;
    {
        let mut host = trial.transport.host.lock().unwrap();
        host.independent_isolation = true;
        host.nvme_takeover_check_error = Some(tonic::Status::unimplemented("unknown method"));
    }
    assert!(matches!(
        trial.run().await,
        Err(cv_api::ApiError::VersionMismatch(_))
    ));
    let pending = trial.step().await;
    assert_eq!(pending.transition.phase, StepPhase::Map);
    let uid = trial.fence.intended.uid;
    let action_count = {
        let host = trial.transport.host.lock().unwrap();
        assert!(!host.serving_exports.contains_key(&uid));
        assert!(!host.actions.iter().any(|cmd| matches!(
            cmd.action,
            StorageAction::ExportPath { .. }
                | StorageAction::DisconnectNvme { .. }
                | StorageAction::Map(_)
        )));
        host.actions.len()
    };
    assert!(matches!(
        trial.run().await,
        Err(cv_api::ApiError::VersionMismatch(_))
    ));
    assert_eq!(trial.step().await.step_id, pending.step_id);
    {
        let mut host = trial.transport.host.lock().unwrap();
        assert_eq!(host.actions.len(), action_count);
        host.nvme_takeover_check_error = None;
    }
    trial.run().await.unwrap();
    trial.assert_recovered(true).await;
}

#[tokio::test]
async fn compute_first_rollout_rejects_legacy_disconnect_until_worker_upgrade() {
    let trial = RetainedRecovery::at(StepPhase::Map).await;
    {
        let mut host = trial.transport.host.lock().unwrap();
        host.independent_isolation = true;
        // Pause at the takeover's Map boundary before delivering the legacy command.
        host.nvme_takeover_check_error = Some(tonic::Status::unavailable("pause at Map"));
    }
    assert!(matches!(
        trial.run().await,
        Err(cv_api::ApiError::Unavailable(_))
    ));
    let pending = trial.step().await;
    assert_eq!(pending.transition.phase, StepPhase::Map);
    let disk = &pending.observed_disks[0];
    let identity = &pending.transition.disks[0].intended;
    let attachment = identity.attachment.as_ref().unwrap();
    let config = Config(trial.transport.clone());
    let mapping = config.mapping(disk, attachment, &[]).await.unwrap();
    // The previous worker sent this command before opening any exports.
    let legacy = serde_json::json!({
        "operation": pending.operation_id,
        "step": pending.step_id,
        "node_effect_id": "disconnect-excluded-nvme",
        "binding": {
            "disk_uid": identity.uid,
            "membership_revision": identity.membership_revision,
            "attachment_generation": attachment.generation,
            "primary_epoch": identity.primary_epoch,
            "recipient": attachment.compute,
        },
        "deadline_unix_ms": u64::MAX,
        "action": { "disconnect-nvme": {
            "paths": match mapping.path {
                AttachmentPath::NvmeTcp(paths) => paths,
                _ => unreachable!(),
            },
            "endpoints": [endpoint(&trial.outgoing().node_id)],
        }},
    });
    let bytes = serde_json::to_vec(&legacy).unwrap();
    let action_count = trial.transport.host.lock().unwrap().actions.len();
    for _ in 0..2 {
        let error = match decode_command(&bytes) {
            Ok(command) => trial.transport.execute(command).await.unwrap_err(),
            Err(error) => error,
        };
        assert!(StorageFailureReason::NvmeTakeoverVersionMismatch.matches(&error));
        assert_eq!(trial.step().await.step_id, pending.step_id);
        let host = trial.transport.host.lock().unwrap();
        assert_eq!(host.actions.len(), action_count);
        assert!(!host.serving_exports.contains_key(&disk.uid));
    }
    trial
        .transport
        .host
        .lock()
        .unwrap()
        .nvme_takeover_check_error = None;
    trial.run().await.unwrap();
    trial.assert_recovered(true).await;
}

#[tokio::test]
async fn post_fence_takeover_stalls_without_original_quorum_or_durable_writer_fence() {
    for (original_quorum, durable_fence) in [(false, true), (true, false)] {
        let trial = RetainedRecovery::at(StepPhase::Map).await;
        {
            let mut host = trial.transport.host.lock().unwrap();
            host.lost_original_quorum = !original_quorum;
            host.independent_isolation = durable_fence;
        }
        assert!(trial.run().await.is_err());
        let pending = trial.step().await;
        assert_eq!(pending.transition.phase, StepPhase::TakeoverFence);
        assert_eq!(pending.transition.disks[0].intended, trial.fence.intended);
        let host = trial.transport.host.lock().unwrap();
        assert!(!host.actions.iter().any(|cmd| matches!(
            cmd.action,
            StorageAction::Promote(_)
                | StorageAction::ExportPath { .. }
                | StorageAction::Map(_)
                | StorageAction::PresentVm { .. }
        )));
    }
}

#[tokio::test]
async fn post_fence_takeover_replays_after_losing_an_exclusion_reply() {
    let trial = RetainedRecovery::at(StepPhase::Map).await;
    {
        let mut host = trial.transport.host.lock().unwrap();
        host.independent_isolation = true;
        host.lose_exclusion_reply_once = true;
    }
    let interrupted = trial
        .fixture
        .repo
        .claim(&trial.fence.operation)
        .await
        .unwrap();
    assert!(trial.worker.reconcile(&interrupted).await.is_err());
    let pending = trial.step().await;
    assert_eq!(pending.transition.phase, StepPhase::TakeoverFence);
    let late = trial.interrupted_export.as_ref().unwrap();
    assert_ne!(late.step, pending.step_id);
    assert_eq!(
        trial
            .transport
            .execute(late.clone())
            .await
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );
    assert_eq!(
        trial.step().await.transition.phase,
        StepPhase::TakeoverFence
    );
    assert!(!trial
        .transport
        .host
        .lock()
        .unwrap()
        .serving_exports
        .contains_key(&late.binding.disk_uid));
    let first = trial
        .transport
        .host
        .lock()
        .unwrap()
        .actions
        .last()
        .unwrap()
        .clone();
    assert!(matches!(first.action, StorageAction::ExcludeDrbd { .. }));
    assert_eq!(first.step, pending.step_id);

    // The interrupted worker leaves its lease behind after the host effect.
    trial
        .fixture
        .advance_with_live_nodes(31, &[Role::Storage, Role::Compute])
        .await;
    let replay = trial
        .fixture
        .repo
        .claim(&trial.fence.operation)
        .await
        .unwrap();
    assert_ne!(interrupted.id(), replay.id());
    assert_eq!(
        trial
            .transport
            .repo
            .validate(&first)
            .await
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );
    trial.worker.reconcile(&replay).await.unwrap();
    trial.fixture.repo.release_claim(replay).await.unwrap();
    trial.assert_recovered(true).await;
    let step = trial.step().await;
    let host = trial.transport.host.lock().unwrap();
    let original = host.original_exclusions
        [&(first.step.clone(), first.binding.recipient.node_id.clone())]
        .clone();
    let replays: Vec<_> = host
        .actions
        .iter()
        .filter(|cmd| {
            cmd.binding.recipient == first.binding.recipient
                && matches!(cmd.action, StorageAction::ExcludeDrbd { .. })
        })
        .collect();
    assert_eq!(replays.len(), 2);
    assert_eq!(replays[1].step, first.step);
    assert_eq!(replays[1].effect_step_id(), first.effect_step_id());
    assert_eq!(replays[1].node_effect_id(), first.node_effect_id());
    assert_eq!(replays[1].binding, first.binding);
    assert_eq!(replays[1].action, first.action);
    let replay_index = host
        .actions
        .iter()
        .position(|cmd| cmd == replays[1])
        .unwrap();
    let regenerated = format!("observation-{replay_index}");
    assert!(original
        .peers
        .iter()
        .filter_map(|peer| peer.generation.as_ref())
        .any(|generation| generation != &regenerated));
    let proofs: Vec<EndpointExclusion> =
        serde_json::from_value(step.receipts[0].proof["kernel"].clone()).unwrap();
    assert_eq!(
        proofs
            .iter()
            .find(|proof| proof.binding == first.binding)
            .unwrap()
            .original,
        original
    );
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
