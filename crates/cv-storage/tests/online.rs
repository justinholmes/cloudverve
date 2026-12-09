mod common;

use std::sync::{Arc, Mutex};

use common::*;
use cv_api::values::PerformanceClass;
use cv_meta::MetaStore;
use cv_storage::{
    fabric::{
        AttachmentPath, BackingGrow, BackingVolume, MapRequest, MappedDisk, NvmePaths,
        StorageAction, StorageCommand, StorageObservation, StorageReceipt, TargetChange,
    },
    model::{DiskRecord, IoLimits, NodeBoot, RequestedLimits},
    online::{GrowPlan, GrowReplica, OnlineHost, OnlineTransport, OnlineWorker},
    operation::{CommittedStep, DiskIntent, EvidenceRequirement, StepPhase, WorkerClaim},
    StorageMutation, StorageRepo,
};
use cv_storage_model::{
    DrbdResource, ExportEvidence, Geometry, Namespace, NamespaceBacking, NamespaceEvidence,
    NvmetConfig, OnNoQuorum, Protocol, Quorum, SecretRef, Subsystem,
};

struct Host;

#[async_trait::async_trait]
impl OnlineHost for Host {
    async fn grow_plan(
        &self,
        intent: &DiskIntent,
        disk: &DiskRecord,
    ) -> Result<GrowPlan, cv_api::ApiError> {
        let old = disk.applied.unwrap().size_gib * GIB;
        let visible = disk.desired.size_gib * GIB;
        let data_bytes = visible + (16 << 20);
        let geometry = Geometry {
            size_bytes: data_bytes,
            logical_block_size: 512,
        };
        let resource = simulated_resource(intent);
        let nqn = format!("nqn.2026-01.test:{}", disk.uid);
        let replicas = intent
            .placement
            .members
            .iter()
            .filter(|member| member.record.backing.is_some())
            .map(|member| {
                let serving = intent.intended.primary.as_ref().unwrap().node == member.boot;
                let device = format!("/dev/mapper/{}", disk.uid);
                GrowReplica {
                    node: member.boot.clone(),
                    backing: BackingGrow {
                        previous_bytes: old + (32 << 20),
                        target: BackingVolume {
                            volume_group: "fixture".into(),
                            thin_pool: "pool-a".into(),
                            size_bytes: visible + (32 << 20),
                        },
                        drbd: Some(resource.clone()),
                    },
                    target: Some(TargetChange {
                        config: NvmetConfig {
                            ports: vec![],
                            subsystems: vec![Subsystem {
                                allow_any_host: false,
                                nqn: nqn.clone(),
                                fence_generation: intent.intended.attachment_generation,
                                hosts: vec![],
                                namespaces: vec![Namespace {
                                    nsid: 1,
                                    disk_uid: disk.uid,
                                    device_path: device.into(),
                                    geometry,
                                    ana_group: 1,
                                    enabled: true,
                                    backing: if serving {
                                        NamespaceBacking::Serving
                                    } else {
                                        NamespaceBacking::Passive
                                    },
                                }],
                            }],
                        },
                        subsystem_nqn: nqn.clone(),
                        serving_device: serving.then(|| "/dev/drbd1".into()),
                        drbd_resource: Some(resource.clone()),
                    }),
                }
            })
            .collect();
        Ok(GrowPlan {
            replicas,
            data_bytes,
            attachment: Some(MapRequest {
                luks_uuid: disk.luks_uuid,
                envelope: disk.envelope.clone().unwrap(),
                visible_bytes: visible,
                path: AttachmentPath::NvmeTcp(NvmePaths {
                    subsystem_nqn: nqn,
                    namespace_uuid: disk.uid,
                    nsid: 1,
                    geometry,
                    host_nqn: "nqn.2026-01.test:host".into(),
                    host_id: disk.uid,
                    host_secret: SecretRef("fixture".into()),
                    tls_required: false,
                    targets: vec![],
                }),
            }),
        })
    }

    async fn fence_rebooted_primary(
        &self,
        _: &CommittedStep,
        evidence: &EvidenceRequirement,
    ) -> Result<cv_storage::operation::PrimaryBootFenceProof, cv_api::ApiError> {
        let cv_storage::operation::EvidenceBinding::Disk(identity) = &evidence.binding else {
            panic!("disk fence")
        };
        Ok(cv_storage::operation::PrimaryBootFenceProof {
            access_closed: true,
            non_serving: true,
            durable: true,
            fenced_epoch: identity.primary_epoch,
        })
    }

    async fn promotion_resource(
        &self,
        step: &CommittedStep,
        _: &EvidenceRequirement,
    ) -> Result<DrbdResource, cv_api::ApiError> {
        Ok(simulated_resource(&step.transition.disks[0]))
    }

    async fn primary_export(
        &self,
        _: &CommittedStep,
        intent: &DiskIntent,
        disk: &DiskRecord,
    ) -> Result<TargetChange, cv_api::ApiError> {
        let primary = &intent.intended.primary.as_ref().unwrap().node;
        Ok(self
            .grow_plan(intent, disk)
            .await?
            .replicas
            .into_iter()
            .find(|r| r.node == *primary)
            .unwrap()
            .target
            .unwrap())
    }

    async fn restored_mapping(
        &self,
        intent: &DiskIntent,
        disk: &DiskRecord,
    ) -> Result<MapRequest, cv_api::ApiError> {
        Ok(self.grow_plan(intent, disk).await?.attachment.unwrap())
    }
}

fn simulated_resource(intent: &DiskIntent) -> DrbdResource {
    DrbdResource {
        name: format!("cv-{}", intent.intended.uid.simple()),
        port: 7788,
        protocol: Protocol::C,
        quorum: Quorum::Majority,
        on_no_quorum: OnNoQuorum::IoError,
        nodes: intent
            .placement
            .members
            .iter()
            .enumerate()
            .map(|(id, member)| cv_storage_model::DrbdNode {
                host: member.boot.node_id.clone(),
                node_id: id as u8,
                address: ([192, 0, 2, 1 + id as u8], 7788).into(),
                role: if member.record.backing.is_some() {
                    cv_storage_model::DrbdRole::Diskful
                } else {
                    cv_storage_model::DrbdRole::Tiebreaker
                },
                backing: Default::default(),
            })
            .collect(),
        volumes: vec![],
        peers: vec![],
    }
}

#[derive(Default)]
struct Simulation {
    commands: Vec<StorageCommand>,
    fail_action: Option<&'static str>,
    fail_occurrence: usize,
    guest_bytes: u64,
    limits: Option<IoLimits>,
    missing_observation: Option<&'static str>,
}

#[derive(Default)]
struct Transport(Mutex<Simulation>);

#[async_trait::async_trait]
impl OnlineTransport for Transport {
    async fn execute(&self, command: StorageCommand) -> Result<StorageReceipt, tonic::Status> {
        use StorageAction as A;
        use StorageObservation as O;
        let mut host = self.0.lock().unwrap();
        host.commands.push(command.clone());
        if host.fail_action == Some(command.action.name()) {
            host.fail_occurrence -= 1;
            if host.fail_occurrence == 0 {
                host.fail_action = None;
                return Err(tonic::Status::unavailable("injected host failure"));
            }
        }
        let (action, checking) = match &command.action {
            A::ObserveOnline(action) => (action.as_ref(), true),
            action => (action, false),
        };
        if checking && host.missing_observation == Some(action.name()) {
            return Err(tonic::Status::failed_precondition("host state drifted"));
        }
        let observation = match action {
            A::CheckGrow(_) => O::GrowHealthy,
            A::GrowBacking(grow) => O::OwnedBacking(Some(grow.target.size_bytes)),
            A::ResizeDrbd(grow) => O::DrbdGeometry(grow.size_bytes),
            A::AdjustDrbd(resource) | A::Promote(resource) => {
                let local = resource
                    .nodes
                    .iter()
                    .find(|node| node.host == command.binding.recipient.node_id)
                    .unwrap();
                O::Drbd(cv_storage::fabric::DrbdObservation {
                    local_node_id: Some(local.node_id),
                    primary: matches!(command.action, A::Promote(_)),
                    quorum: true,
                    io_suspended: false,
                    local_disk_state: "UpToDate".into(),
                    peers: vec![],
                })
            }
            A::Export(change) | A::ResizeExport(change) => {
                let ns = &change.config.subsystems[0].namespaces[0];
                O::Exported {
                    subsystem_nqn: change.subsystem_nqn.clone(),
                    generation: command.binding.attachment_generation,
                    evidence: Some(ExportEvidence {
                        namespace: NamespaceEvidence {
                            disk_uid: ns.disk_uid,
                            nsid: ns.nsid,
                            geometry: ns.geometry,
                        },
                        allowed_hosts: vec![],
                    }),
                }
            }
            A::Map(mapping)
            | A::GrowMapping(cv_storage::fabric::GrowMapping { mapping, .. })
            | A::ReconnectGrowNvme(cv_storage::fabric::GrowMapping { mapping, .. }) => {
                O::Mapped(MappedDisk {
                    device: "/dev/mapper/disk".into(),
                    visible_bytes: mapping.visible_bytes,
                    binding: command.binding.clone(),
                })
            }
            A::PresentVm { vm_uid, .. } => O::VmDeviceReady { vm_uid: *vm_uid },
            A::NotifyResize {
                vm_uid,
                visible_bytes,
            } => {
                if !checking {
                    host.guest_bytes = *visible_bytes;
                }
                O::GuestGeometry {
                    vm_uid: *vm_uid,
                    visible_bytes: host.guest_bytes,
                }
            }
            A::SetLimits(limits) => {
                if !checking {
                    host.limits = Some(*limits);
                }
                O::LimitsApplied(host.limits.unwrap_or(IoLimits { iops: 0, mbps: 0 }))
            }
            action => panic!("unexpected action {action:?}"),
        };
        Ok(StorageReceipt {
            binding: command.binding,
            operation: command.operation,
            step: command.step,
            observation,
        })
    }
}

struct RegisteredTransport {
    registry: cv_registry::RegistryRepo<cv_meta::MemStore>,
    host: Transport,
    stale_probe: Mutex<Option<NodeBoot>>,
}

#[async_trait::async_trait]
impl OnlineTransport for RegisteredTransport {
    async fn execute(&self, command: StorageCommand) -> Result<StorageReceipt, tonic::Status> {
        let recipient = &command.binding.recipient;
        let current = self
            .registry
            .registered_node(&recipient.node_id)
            .await
            .unwrap()
            .unwrap();
        if current.status.inventory.unwrap().boot_id != Some(recipient.boot_id) {
            return Err(tonic::Status::permission_denied(
                "storage node boot changed",
            ));
        }
        let probe = matches!(command.action, StorageAction::ObserveOnline(_));
        let mut receipt = self.host.execute(command).await?;
        if probe {
            if let Some(stale) = self
                .stale_probe
                .lock()
                .unwrap()
                .as_ref()
                .filter(|stale| stale.node_id == receipt.binding.recipient.node_id)
            {
                receipt.binding.recipient.clone_from(stale);
            }
        }
        Ok(receipt)
    }
}

#[tokio::test]
async fn online_changes_hold_reservations_until_observed() {
    let f = Fixture::new().await;
    f.storage_nodes().await;
    ready_vm(&f, VM, f.compute().await).await;
    let initial = create_ready(&f, DISK, 10).await;
    attach_disk(&f, DISK, VM).await;
    let quota = b"/storage/budgets/quota/tenant-one";
    let replica = initial
        .membership
        .replicas
        .iter()
        .find(|r| r.backing.is_some())
        .unwrap();
    let budget = format!(
        "/storage/budgets/pools/{}/{}/{}",
        replica.region,
        replica.node_id,
        replica.backing.as_ref().unwrap().pool_id
    );
    let budget = budget.as_bytes();
    let grow = f
        .repo
        .admit(
            &f.owner,
            &request(DISK, StorageMutation::Grow { size_gib: 20 }),
            &Checks,
        )
        .await
        .unwrap();
    let reserved = f.meta.get(quota).await.unwrap().unwrap().value;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&reserved).unwrap()["disk-gib"],
        20
    );
    let claim = f.repo.claim(&grow.name).await.unwrap();
    let transport = Arc::new(Transport(Mutex::new(Simulation {
        guest_bytes: 10 * GIB,
        limits: Some(initial.desired.limits),
        fail_action: Some("grow-backing"),
        fail_occurrence: 2,
        ..Simulation::default()
    })));
    let worker = OnlineWorker::new(
        Arc::new(StorageRepo::new(f.meta.clone())),
        Arc::new(Host),
        transport.clone(),
    );
    assert!(worker.reconcile(&claim).await.is_err());
    let step = f.repo.current_step(&grow.name).await.unwrap();
    assert_eq!(step.transition.phase, StepPhase::Grow);
    assert_eq!(step.observed_disks[0].applied, initial.applied);
    assert_eq!(f.meta.get(quota).await.unwrap().unwrap().value, reserved);
    let (completed, pending) = {
        let mut host = transport.0.lock().unwrap();
        assert_eq!(host.guest_bytes, 10 * GIB);
        assert_eq!(
            host.commands
                .iter()
                .map(|c| c.action.name())
                .collect::<Vec<_>>(),
            ["check-grow", "check-grow", "grow-backing", "grow-backing"]
        );
        host.fail_action = Some("resize-export");
        host.fail_occurrence = 2;
        (host.commands[2].clone(), host.commands[3].clone())
    };
    f.repo.authorize_online_effect(&pending).await.unwrap();
    assert!(f.repo.authorize_online_effect(&completed).await.is_err());
    let mut substituted = pending.clone();
    substituted.action = StorageAction::SetLimits(initial.desired.limits);
    assert!(f.repo.authorize_online_effect(&substituted).await.is_err());
    f.repo.release_claim(claim).await.unwrap();
    let claim = f.repo.claim(&grow.name).await.unwrap();
    assert!(f.repo.authorize_online_effect(&pending).await.is_err());
    assert!(worker.reconcile(&claim).await.is_err());
    assert_eq!(transport.0.lock().unwrap().guest_bytes, 10 * GIB);
    assert_eq!(
        f.repo.get_disk(&f.owner, DISK).await.unwrap().applied,
        initial.applied
    );
    worker.reconcile(&claim).await.unwrap();
    f.repo.release_claim(claim).await.unwrap();
    assert_eq!(transport.0.lock().unwrap().guest_bytes, 20 * GIB);
    assert_eq!(
        f.repo
            .get_disk(&f.owner, DISK)
            .await
            .unwrap()
            .applied
            .unwrap()
            .size_gib,
        20
    );
    assert!(transport
        .0
        .lock()
        .unwrap()
        .commands
        .iter()
        .filter(|c| !matches!(c.action, StorageAction::ObserveOnline(_)))
        .all(|c| c.step == step.step_id));
    assert!(matches!(
        f.repo
            .admit(
                &f.owner,
                &request(DISK, StorageMutation::Grow { size_gib: 19 }),
                &Checks
            )
            .await,
        Err(cv_api::ApiError::InvalidArgument(_))
    ));

    let change = f
        .repo
        .admit(
            &f.owner,
            &request(
                DISK,
                StorageMutation::Performance {
                    class: PerformanceClass::Standard,
                    limits: RequestedLimits {
                        iops: Some(1000),
                        mbps: Some(99),
                    },
                },
            ),
            &Checks,
        )
        .await
        .unwrap();
    let charged = f.meta.get(budget).await.unwrap().unwrap().value;
    let claim = f.repo.claim(&change.name).await.unwrap();
    {
        let mut host = transport.0.lock().unwrap();
        host.fail_action = Some("set-limits");
        host.fail_occurrence = 1;
    }
    assert!(worker.reconcile(&claim).await.is_err());
    assert_eq!(f.meta.get(budget).await.unwrap().unwrap().value, charged);
    let view = f.repo.get_disk(&f.owner, DISK).await.unwrap();
    assert_ne!(view.applied.unwrap().limits, view.desired.limits);
    transport.0.lock().unwrap().missing_observation = Some("set-limits");
    assert!(worker.reconcile(&claim).await.is_err());
    assert_eq!(
        f.repo
            .current_step(&change.name)
            .await
            .unwrap()
            .transition
            .phase,
        StepPhase::Verify
    );
    assert_eq!(f.meta.get(budget).await.unwrap().unwrap().value, charged);
    assert_eq!(
        f.repo.get_disk(&f.owner, DISK).await.unwrap().applied,
        view.applied
    );
    transport.0.lock().unwrap().missing_observation = None;
    worker.reconcile(&claim).await.unwrap();
    let view = f.repo.get_disk(&f.owner, DISK).await.unwrap();
    assert_eq!(
        view.applied.unwrap().limits,
        IoLimits {
            iops: 1000,
            mbps: 99
        }
    );
    assert_ne!(f.meta.get(budget).await.unwrap().unwrap().value, charged);
}

#[tokio::test]
async fn stale_online_receipts_block_resume_and_publication_until_host_converges() {
    let f = Fixture::new().await;
    f.storage_nodes().await;
    ready_vm(&f, VM, f.compute().await).await;
    let initial = create_ready(&f, DISK, 10).await;
    attach_disk(&f, DISK, VM).await;
    let grow = f
        .repo
        .admit(
            &f.owner,
            &request(DISK, StorageMutation::Grow { size_gib: 20 }),
            &Checks,
        )
        .await
        .unwrap();
    let transport = Arc::new(Transport(Mutex::new(Simulation {
        guest_bytes: 10 * GIB,
        limits: Some(initial.desired.limits),
        fail_action: Some("grow-backing"),
        fail_occurrence: 2,
        ..Simulation::default()
    })));
    let worker = OnlineWorker::new(
        Arc::new(StorageRepo::new(f.meta.clone())),
        Arc::new(Host),
        transport.clone(),
    );
    let claim = f.repo.claim(&grow.name).await.unwrap();
    assert!(worker.reconcile(&claim).await.is_err());
    f.repo.release_claim(claim).await.unwrap();

    let claim = f.repo.claim(&grow.name).await.unwrap();
    transport.0.lock().unwrap().missing_observation = Some("grow-backing");
    assert!(worker.reconcile(&claim).await.is_err());
    assert_eq!(
        f.repo
            .current_step(&grow.name)
            .await
            .unwrap()
            .transition
            .phase,
        StepPhase::Grow
    );
    assert_eq!(transport.0.lock().unwrap().guest_bytes, 10 * GIB);

    // Let the grow effects finish, then lose a postcondition before publication.
    transport.0.lock().unwrap().missing_observation = Some("resize-export");
    assert!(worker.reconcile(&claim).await.is_err());
    assert_eq!(
        f.repo
            .current_step(&grow.name)
            .await
            .unwrap()
            .transition
            .phase,
        StepPhase::Verify
    );
    f.repo.release_claim(claim).await.unwrap();
    let claim = f.repo.claim(&grow.name).await.unwrap();
    assert!(worker.reconcile(&claim).await.is_err());
    assert_eq!(
        f.repo.get_disk(&f.owner, DISK).await.unwrap().applied,
        initial.applied
    );

    {
        let mut host = transport.0.lock().unwrap();
        host.missing_observation = None;
        host.limits = Some(IoLimits { iops: 1, mbps: 1 });
    }
    assert!(worker.reconcile(&claim).await.is_err());
    assert_eq!(
        f.repo.get_disk(&f.owner, DISK).await.unwrap().applied,
        initial.applied
    );
    transport.0.lock().unwrap().limits = Some(initial.desired.limits);
    worker.reconcile(&claim).await.unwrap();
    let view = f.repo.get_disk(&f.owner, DISK).await.unwrap();
    assert_eq!(view.applied, Some(view.desired));
}

async fn interrupted_online_change_at_verify(
    mutation: StorageMutation,
    blocked_probe: &'static str,
) -> (Fixture, WorkerClaim, OnlineWorker, Arc<RegisteredTransport>) {
    let f = Fixture::new().await;
    f.storage_nodes().await;
    ready_vm(&f, VM, f.compute().await).await;
    let initial = create_ready(&f, DISK, 10).await;
    attach_disk(&f, DISK, VM).await;
    let operation = f
        .repo
        .admit(&f.owner, &request(DISK, mutation), &Checks)
        .await
        .unwrap();
    let claim = f.repo.claim(&operation.name).await.unwrap();
    let transport = Arc::new(RegisteredTransport {
        registry: cv_registry::RegistryRepo::new(f.meta.clone(), REGION).unwrap(),
        host: Transport(Mutex::new(Simulation {
            guest_bytes: initial.desired.size_gib * GIB,
            limits: Some(initial.desired.limits),
            missing_observation: Some(blocked_probe),
            ..Simulation::default()
        })),
        stale_probe: Mutex::new(None),
    });
    let worker = OnlineWorker::new(
        Arc::new(StorageRepo::new(f.meta.clone())),
        Arc::new(Host),
        transport.clone(),
    );
    assert!(worker.reconcile(&claim).await.is_err());
    let verify = f.repo.current_step(&operation.name).await.unwrap();
    assert_eq!(verify.transition.phase, StepPhase::Verify);
    assert_eq!(verify.observed_disks[0].applied, initial.applied);
    {
        let mut host = transport.host.0.lock().unwrap();
        host.missing_observation = None;
        host.commands.clear();
    }
    (f, claim, worker, transport)
}

async fn interrupted_grow_at_verify(
) -> (Fixture, WorkerClaim, OnlineWorker, Arc<RegisteredTransport>) {
    interrupted_online_change_at_verify(StorageMutation::Grow { size_gib: 20 }, "resize-export")
        .await
}

#[tokio::test]
async fn primary_reboot_at_verify_reissues_and_restores_the_export_before_finalizing_grow() {
    let (f, claim, worker, transport) = interrupted_grow_at_verify().await;
    let prior = f.repo.current_step(claim.operation_id()).await.unwrap();
    let primary = prior.observed_disks[0].primary.as_ref().unwrap();
    let boot = reboot_node(&f, &primary.node.node_id).await.boot_id;

    worker.reconcile(&claim).await.unwrap();
    let finished = f.repo.current_step(claim.operation_id()).await.unwrap();
    let accepted = finished.observed_disks[0].primary.as_ref().unwrap();
    assert_eq!(accepted.node.boot_id, boot);
    assert_eq!(accepted.epoch, primary.epoch + 1);
    assert_eq!(finished.observed_disks[0].applied.unwrap().size_gib, 20);
    let simulated = transport.host.0.lock().unwrap();
    let (promote, export) = simulated
        .commands
        .iter()
        .position(|c| matches!(c.action, StorageAction::Promote(_)))
        .zip(
            simulated
                .commands
                .iter()
                .position(|c| matches!(c.action, StorageAction::Export(_))),
        )
        .unwrap();
    let reconnect = simulated
        .commands
        .iter()
        .position(|c| matches!(c.action, StorageAction::ReconnectGrowNvme(_)))
        .unwrap();
    let grow_mapping = simulated
        .commands
        .iter()
        .position(|c| matches!(c.action, StorageAction::GrowMapping(_)))
        .unwrap();
    assert!(promote < export && export < reconnect && reconnect < grow_mapping);
    assert_eq!(
        simulated.commands[reconnect].binding.recipient,
        finished.observed_disks[0]
            .attachment
            .as_ref()
            .unwrap()
            .compute
    );
    assert_eq!(
        simulated.commands[promote].binding.primary_epoch,
        accepted.epoch
    );
    assert_eq!(simulated.commands[export].binding.recipient.boot_id, boot);
    assert!(simulated.commands.iter().any(|c| {
        c.binding.recipient == accepted.node && matches!(c.action, StorageAction::ObserveOnline(_))
    }));
}

#[tokio::test]
async fn secondary_reboot_at_verify_replays_grow_and_probes_the_new_boot() {
    let (f, claim, worker, transport) = interrupted_grow_at_verify().await;
    let prior = f.repo.current_step(claim.operation_id()).await.unwrap();
    let intent = &prior.transition.disks[0];
    let primary = intent.intended.primary.as_ref().unwrap();
    let secondary = intent
        .placement
        .members
        .iter()
        .find(|member| member.record.backing.is_some() && member.boot != primary.node)
        .unwrap();
    let boot = reboot_node(&f, &secondary.boot.node_id).await;
    // A reboot after probing this replica must also block publication.
    let mut finish = advance(
        &f.repo,
        claim.operation_id(),
        "stale-boot",
        StepPhase::Finalize,
    )
    .await;
    let mut disk = prior.observed_disks[0].clone();
    disk.applied = Some(disk.desired);
    finish.disks.push(disk);
    finish.operation = cv_api::OperationUpdate::Succeeded(serde_json::Value::Null);
    assert!(matches!(
        f.repo.commit_step(&claim, finish).await,
        Err(cv_api::ApiError::FailedPrecondition(_))
    ));

    worker.reconcile(&claim).await.unwrap();
    let finished = f.repo.current_step(claim.operation_id()).await.unwrap();
    assert_eq!(finished.transition.phase, StepPhase::Finalize);
    assert_eq!(finished.observed_disks[0].applied.unwrap().size_gib, 20);
    assert_eq!(finished.observed_disks[0].primary.as_ref(), Some(primary));
    let host = transport.host.0.lock().unwrap();
    let replay = host
        .commands
        .iter()
        .find(|c| c.binding.recipient == boot && matches!(c.action, StorageAction::GrowBacking(_)))
        .unwrap();
    assert_eq!(replay.effect_step_id(), prior.receipts[0].step_id);
    assert!(host.commands.iter().any(|c| {
        c.binding.recipient == boot && matches!(&c.action, StorageAction::ObserveOnline(action) if matches!(**action, StorageAction::GrowBacking(_)))
    }));
}

#[tokio::test]
async fn compute_reboot_at_verify_replays_performance_limits() {
    let (f, claim, worker, transport) = interrupted_online_change_at_verify(
        StorageMutation::Performance {
            class: PerformanceClass::Standard,
            limits: RequestedLimits {
                iops: Some(1000),
                mbps: Some(99),
            },
        },
        "set-limits",
    )
    .await;
    let prior = f.repo.current_step(claim.operation_id()).await.unwrap();
    let attachment = prior.observed_disks[0].attachment.as_ref().unwrap();
    let boot = reboot_node(&f, &attachment.compute.node_id).await;

    worker.reconcile(&claim).await.unwrap();
    let finished = f.repo.current_step(claim.operation_id()).await.unwrap();
    let disk = &finished.observed_disks[0];
    assert_eq!(finished.transition.phase, StepPhase::Finalize);
    assert_eq!(disk.applied, Some(disk.desired));
    assert_eq!(disk.attachment.as_ref().unwrap().compute, boot);
    let host = transport.host.0.lock().unwrap();
    let replay = host
        .commands
        .iter()
        .find(|c| c.binding.recipient == boot && matches!(c.action, StorageAction::SetLimits(_)))
        .unwrap();
    assert_eq!(replay.effect_step_id(), prior.receipts[0].step_id);
}

#[tokio::test]
async fn compute_reboot_at_verify_replays_grow_and_rejects_a_stale_probe_receipt() {
    let (f, claim, worker, transport) = interrupted_grow_at_verify().await;
    let prior = f.repo.current_step(claim.operation_id()).await.unwrap();
    let attachment = prior.observed_disks[0].attachment.as_ref().unwrap();
    let boot = reboot_node(&f, &attachment.compute.node_id).await;
    *transport.stale_probe.lock().unwrap() = Some(attachment.compute.clone());

    assert!(worker.reconcile(&claim).await.is_err());
    let pending = f.repo.current_step(claim.operation_id()).await.unwrap();
    assert_eq!(pending.transition.phase, StepPhase::Verify);
    assert_ne!(pending.step_id, prior.step_id);
    assert_eq!(
        pending.observed_disks[0].applied,
        prior.observed_disks[0].applied
    );
    let replay = f
        .repo
        .read_intent(claim.operation_id(), &pending.receipts[0].step_id)
        .await
        .unwrap();
    assert_eq!(replay.effect_step_id(), prior.receipts[0].step_id);
    assert_eq!(
        replay.transition.disks[0]
            .intended
            .attachment
            .as_ref()
            .unwrap()
            .compute,
        boot
    );

    *transport.stale_probe.lock().unwrap() = None;
    worker.reconcile(&claim).await.unwrap();
    let finished = f.repo.current_step(claim.operation_id()).await.unwrap();
    assert_eq!(finished.transition.phase, StepPhase::Finalize);
    assert_eq!(finished.observed_disks[0].applied.unwrap().size_gib, 20);
    assert_eq!(
        finished.observed_disks[0]
            .attachment
            .as_ref()
            .unwrap()
            .compute,
        boot
    );
    let host = transport.host.0.lock().unwrap();
    let map = host
        .commands
        .iter()
        .position(|c| c.binding.recipient == boot && matches!(c.action, StorageAction::Map(_)))
        .unwrap();
    let probe = host.commands.iter().position(|c| {
        c.binding.recipient == boot && matches!(&c.action, StorageAction::ObserveOnline(action) if matches!(**action, StorageAction::GrowMapping(_)))
    }).unwrap();
    assert!(map < probe);
}

#[tokio::test]
async fn journal_requires_every_grow_effect_and_rejects_missing_checkpoints() {
    let f = Fixture::new().await;
    f.storage_nodes().await;
    create_ready(&f, DISK, 10).await;
    let grow = f
        .repo
        .admit(
            &f.owner,
            &request(DISK, StorageMutation::Grow { size_gib: 20 }),
            &Checks,
        )
        .await
        .unwrap();
    let claim = f.repo.claim(&grow.name).await.unwrap();
    commit_phase(&f.repo, &claim, "prepare", StepPhase::Prepare).await;
    commit_phase(&f.repo, &claim, "grow", StepPhase::Grow).await;
    let current = f.repo.current_step(&grow.name).await.unwrap();
    let mut transition = advance(&f.repo, &grow.name, "no-effects", StepPhase::Verify).await;
    transition.receipts = receipts(&claim, &current);
    assert!(matches!(
        f.repo.commit_step(&claim, transition).await,
        Err(cv_api::ApiError::FailedPrecondition(_))
    ));

    let transition = following(&f.repo, &claim, "partial-effects", StepPhase::Verify).await;
    let key = format!(
        "/storage/online-effects/{}/{}",
        current.operation_id, current.step_id
    );
    let entry = f.meta.get(key.as_bytes()).await.unwrap().unwrap();
    let mut effects: serde_json::Value = serde_json::from_slice(&entry.value).unwrap();
    effects["completed"].as_array_mut().unwrap().pop().unwrap();
    f.meta
        .put(
            key.into_bytes(),
            serde_json::to_vec(&effects).unwrap(),
            None,
        )
        .await
        .unwrap();
    assert!(matches!(
        f.repo.commit_step(&claim, transition).await,
        Err(cv_api::ApiError::FailedPrecondition(_))
    ));
}

#[tokio::test]
async fn plausible_promotion_proof_must_match_the_journaled_node_receipt() {
    let f = Fixture::new().await;
    f.storage_nodes().await;
    ready_vm(&f, VM, f.compute().await).await;
    create_ready(&f, DISK, 10).await;
    let attach = f
        .repo
        .admit(
            &f.owner,
            &request(DISK, StorageMutation::Attach { vm: VM.into() }),
            &Checks,
        )
        .await
        .unwrap();
    let claim = f.repo.claim(&attach.name).await.unwrap();
    commit_phase(&f.repo, &claim, "prepare", StepPhase::Prepare).await;
    let planned = promote_step(&f.repo, &claim, "promote").await;
    f.repo.commit_step(&claim, planned).await.unwrap();
    let current = f.repo.current_step(&attach.name).await.unwrap();
    let mut forged = advance(&f.repo, &attach.name, "fabricated", StepPhase::Map).await;
    forged.receipts = receipts(&claim, &current);
    assert!(matches!(
        f.repo.commit_step(&claim, forged).await,
        Err(cv_api::ApiError::FailedPrecondition(_))
    ));

    let mut substituted = following(&f.repo, &claim, "changed-observation", StepPhase::Map).await;
    substituted.receipts[0].proof["observation"]["drbd"]["local_node_id"] = serde_json::json!(2);
    assert!(matches!(
        f.repo.commit_step(&claim, substituted).await,
        Err(cv_api::ApiError::FailedPrecondition(_))
    ));
    commit_phase(&f.repo, &claim, "mapped", StepPhase::Map).await;
}
