mod common;

use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    },
    time::Duration,
};

use async_trait::async_trait;
use common::*;
use cv_api::{ApiError, CanonicalRequest, IdemScope, Idempotency};
use cv_kms::KeyRef;
use cv_meta::{Compare, MetaStore};
use cv_node_inventory::storage::{MeasuredIo, PoolUsage};
use cv_registry::Role;
use cv_storage::{
    admission::VmDiskRequest,
    model::{DeploymentProfile, IoLimits, RequestedLimits},
    operation::ADMITTED_STEP,
    placement::Placement,
    AdmissionChecks, StorageMutation, VmAllocation,
};
use serde_json::json;
use uuid::Uuid;

#[derive(Clone, Copy, Debug)]
enum Race {
    Policy,
    Cordon,
    Publish,
    Lease,
    Recreate,
    Cmek,
}

struct RaceChecks<'a> {
    fixture: &'a Fixture,
    race: Mutex<Option<Race>>,
    calls: AtomicUsize,
}

#[async_trait]
impl AdmissionChecks for RaceChecks<'_> {
    fn region(&self) -> &str {
        REGION
    }
    fn deployment_profile(&self) -> DeploymentProfile {
        DeploymentProfile::Production
    }
    async fn validate_placement(&self, placement: &Placement) -> Result<(), ApiError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let race = self.race.lock().unwrap().take();
        let f = self.fixture;
        let node = &placement.members[0].boot.node_id;
        match race {
            Some(Race::Policy) => {
                let mut policy = f.iam.get_iam_policy(SCOPE).await.unwrap();
                policy.bindings.clear();
                f.iam.set_iam_policy(SCOPE, policy).await.unwrap();
            }
            Some(Race::Cordon) => f.registry.cordon(node).await.unwrap(),
            Some(Race::Publish) => {
                let status = f.registry.get(node).await.unwrap().unwrap();
                let mut inventory = status.inventory.unwrap();
                inventory.boot_id = Some(Uuid::new_v4());
                f.registry
                    .publish_inventory(&status.record.assignment, 1, &inventory)
                    .await
                    .unwrap();
            }
            Some(Race::Lease) => f.clock.advance(Duration::from_secs(16)),
            Some(Race::Recreate) => {
                let delete = f
                    .repo
                    .admit(&f.owner, &request(DISK, StorageMutation::Delete), &Checks)
                    .await
                    .unwrap();
                complete_removal(&f.repo, &delete.name).await;
                let replacement = f
                    .repo
                    .admit(
                        &f.owner,
                        &request(DISK, StorageMutation::Create { disk: create(10) }),
                        &Checks,
                    )
                    .await
                    .unwrap();
                let replacement = mark_ready(&f.repo, &replacement.name).await;
                assert_ne!(placement.disk_uid, replacement.uid);
            }
            Some(Race::Cmek) => {
                f.meta
                    .put(b"/test/cmek".to_vec(), b"revoked".to_vec(), None)
                    .await
                    .unwrap();
            }
            None => {}
        }
        Ok(())
    }

    async fn diskless_quorum(
        &self,
        placement: &Placement,
        revision: u64,
    ) -> Result<Vec<cv_storage::admission::QuorumObservation>, ApiError> {
        Checks.diskless_quorum(placement, revision).await
    }
    async fn key_preconditions(&self, disk: &str, key: &KeyRef) -> Result<Vec<Compare>, ApiError> {
        assert_eq!(disk, DISK);
        assert!(matches!(key, KeyRef::Cmek { .. }));
        let entry = self.fixture.meta.get(b"/test/cmek").await.unwrap().unwrap();
        if entry.value != b"enabled" {
            return Err(ApiError::PermissionDenied("CMEK grant revoked".into()));
        }
        Ok(vec![Compare::ModRevision(entry.key, entry.mod_revision)])
    }
}

#[tokio::test]
async fn admission_races_reauthorize_and_replan() {
    for race in [
        Race::Policy,
        Race::Cordon,
        Race::Publish,
        Race::Lease,
        Race::Recreate,
        Race::Cmek,
    ] {
        let f = Fixture::new().await;
        f.storage_nodes().await;
        let mut disk = create(10);
        let mut caller = f.owner.clone();
        let req = if matches!(race, Race::Recreate) {
            let creation = f
                .repo
                .admit(
                    &f.owner,
                    &request(DISK, StorageMutation::Create { disk: disk.clone() }),
                    &Checks,
                )
                .await
                .unwrap();
            mark_ready(&f.repo, &creation.name).await;
            caller = identity("disk-user");
            let mut policy = f.iam.get_iam_policy(DISK).await.unwrap();
            policy.bindings.push(cv_iam::Binding {
                role: "compute.disk-admin".into(),
                members: vec![caller.member().clone()],
                import_pair: None,
            });
            f.iam.set_iam_policy(DISK, policy).await.unwrap();
            request(
                DISK,
                StorageMutation::Performance {
                    class: Default::default(),
                    limits: RequestedLimits {
                        iops: Some(3_100),
                        mbps: Some(125),
                    },
                },
            )
        } else {
            if matches!(race, Race::Cmek) {
                f.meta
                    .put(b"/test/cmek".to_vec(), b"enabled".to_vec(), None)
                    .await
                    .unwrap();
                disk.cmek = Some(
                    "projects/tenant-one/regions/region-one/kms/key-rings/ring/keys/key".into(),
                );
            }
            request(DISK, StorageMutation::Create { disk })
        };
        let before = f
            .meta
            .range(b"/storage/budgets/", usize::MAX)
            .await
            .unwrap()
            .0;
        let checks = RaceChecks {
            fixture: &f,
            race: Mutex::new(Some(race)),
            calls: AtomicUsize::new(0),
        };
        let admitted = f.repo.admit(&caller, &req, &checks).await;
        if matches!(race, Race::Publish) {
            let operation = admitted.unwrap();
            assert_eq!(checks.calls.load(Ordering::SeqCst), 2);
            let record = f
                .repo
                .read_intent(&operation.name, ADMITTED_STEP)
                .await
                .unwrap();
            let node = &record.transition.disks[0].placement.members[0].boot;
            let inventory = f
                .registry
                .get(&node.node_id)
                .await
                .unwrap()
                .unwrap()
                .inventory
                .unwrap();
            assert_eq!(inventory.boot_id, Some(node.boot_id));
        } else {
            match race {
                Race::Policy | Race::Cmek | Race::Recreate => assert!(
                    matches!(admitted, Err(ApiError::PermissionDenied(_))),
                    "{race:?}: {admitted:?}"
                ),
                Race::Cordon | Race::Lease => assert!(
                    matches!(admitted, Err(ApiError::InsufficientCapacity(_))),
                    "{race:?}: {admitted:?}"
                ),
                Race::Publish => unreachable!(),
            }
            let after = f
                .meta
                .range(b"/storage/budgets/", usize::MAX)
                .await
                .unwrap()
                .0;
            if matches!(race, Race::Recreate) {
                let data = |entries: Vec<cv_meta::KeyValue>| {
                    entries
                        .into_iter()
                        .map(|entry| (entry.key, entry.value))
                        .collect::<Vec<_>>()
                };
                assert_eq!(data(after), data(before));
            } else {
                assert_eq!(after, before);
            }
            assert!(f.repo.pending_operations().await.unwrap().is_empty());
            assert_eq!(checks.calls.load(Ordering::SeqCst), 1);
        }
    }
}

struct Rendezvous {
    barrier: tokio::sync::Barrier,
}

#[async_trait]
impl AdmissionChecks for Rendezvous {
    fn region(&self) -> &str {
        REGION
    }
    fn deployment_profile(&self) -> DeploymentProfile {
        DeploymentProfile::Production
    }
    async fn validate_placement(&self, _: &Placement) -> Result<(), ApiError> {
        self.barrier.wait().await;
        Ok(())
    }
    async fn diskless_quorum(
        &self,
        placement: &Placement,
        revision: u64,
    ) -> Result<Vec<cv_storage::admission::QuorumObservation>, ApiError> {
        Checks.diskless_quorum(placement, revision).await
    }
    async fn key_preconditions(&self, name: &str, key: &KeyRef) -> Result<Vec<Compare>, ApiError> {
        Checks.key_preconditions(name, key).await
    }
}

#[tokio::test]
async fn vm_and_replica_reservations_commit_as_one() {
    let f = Fixture::new().await;
    f.storage_nodes().await;
    let compute = f.compute().await;
    let checks = Rendezvous {
        barrier: tokio::sync::Barrier::new(2),
    };
    let vm = VmAllocation {
        name: VM.into(),
        uid: Uuid::new_v4(),
        compute: compute.clone(),
        ram_bytes: 8 * GIB,
        vcpus: 8,
        disks: vec![VmDiskRequest::Create {
            name: DISK.into(),
            disk: create(55),
        }],
    };
    let competitor = format!("{DISK}-competing");
    let competing = request(&competitor, StorageMutation::Create { disk: create(55) });
    let idem = Idempotency::new(f.meta.clone());
    let scope = IdemScope {
        method: "vm.create",
        principal: f.owner.stable_identity(),
    };
    let canonical = CanonicalRequest::new(
        Uuid::new_v4(),
        VM,
        json!({"ram": vm.ram_bytes, "vcpus": vm.vcpus}),
    )
    .unwrap();
    let (vm_result, disk_result) = tokio::join!(
        idem.execute_with_revision(
            &scope,
            &canonical,
            ApiError::Aborted("VM admission lost".into()),
            || f.repo.plan_vm_admission(&f.owner, &vm, &checks)
        ),
        f.repo.admit(&f.owner, &competing, &checks),
    );
    assert_ne!(vm_result.is_ok(), disk_result.is_ok());
    let (op, revision) = match vm_result {
        Ok(commit) => {
            assert!(matches!(
                disk_result,
                Err(ApiError::InsufficientCapacity(_))
            ));
            assert!(f
                .meta
                .get(format!("/storage/disks/{competitor}").as_bytes())
                .await
                .unwrap()
                .is_none());
            commit
        }
        Err(ApiError::Aborted(_)) => {
            for prefix in [
                "/storage/vms/",
                "/storage/vm-uids/",
                "/storage/budgets/hosts/",
            ] {
                assert!(f
                    .meta
                    .range(prefix.as_bytes(), usize::MAX)
                    .await
                    .unwrap()
                    .0
                    .is_empty());
            }
            // Remove the winning standalone disk, then retry the full outer plan.
            let disk_op = disk_result.unwrap();
            mark_ready(&f.repo, &disk_op.name).await;
            let deleting = f
                .repo
                .admit(
                    &f.owner,
                    &request(&competitor, StorageMutation::Delete),
                    &Checks,
                )
                .await
                .unwrap();
            complete_removal(&f.repo, &deleting.name).await;
            idem.execute_with_revision(
                &scope,
                &canonical,
                ApiError::Aborted("VM admission lost".into()),
                || f.repo.plan_vm_admission(&f.owner, &vm, &Checks),
            )
            .await
            .unwrap()
        }
        Err(error) => panic!("Unexpected VM admission failure: {error}"),
    };
    let record = f
        .meta
        .get(format!("/storage/vms/{VM}").as_bytes())
        .await
        .unwrap()
        .unwrap();
    let host = f
        .meta
        .get(b"/storage/budgets/hosts/region-one/compute-a")
        .await
        .unwrap()
        .unwrap();
    let uid = f
        .meta
        .get(format!("/storage/vm-uids/{}", vm.uid).as_bytes())
        .await
        .unwrap()
        .unwrap();
    let quota = f
        .meta
        .get(b"/storage/budgets/quota/tenant-one")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (host.mod_revision, uid.mod_revision, quota.mod_revision),
        (
            record.mod_revision,
            record.mod_revision,
            record.mod_revision
        )
    );
    assert_eq!(record.mod_revision, revision);
    for prefix in [
        "/storage/budgets/pools/",
        "/storage/budgets/io/",
        "/storage/budgets/links/",
        "/storage/budgets/ports/",
        "/storage/vm-reservations/",
        "/iam/disk-policies/",
    ] {
        let entries = f.meta.range(prefix.as_bytes(), usize::MAX).await.unwrap().0;
        assert!(!entries.is_empty());
        assert!(
            entries.iter().all(|entry| entry.mod_revision == revision),
            "{prefix}"
        );
    }
    let receipt = f
        .meta
        .range(b"/api/idem/", usize::MAX)
        .await
        .unwrap()
        .0
        .into_iter()
        .find(|entry| {
            entry
                .key
                .split(|&byte| byte == b'/')
                .any(|segment| segment == b"vm.create")
        })
        .unwrap();
    assert_eq!(receipt.mod_revision, revision);
    for key in [
        format!("/api/operations/{}", op.name),
        format!("/storage/journals/{}", op.name),
        format!("/storage/disks/{DISK}"),
    ] {
        assert_eq!(
            f.meta
                .get(key.as_bytes())
                .await
                .unwrap()
                .unwrap()
                .mod_revision,
            revision
        );
    }
    let step = f.repo.read_intent(&op.name, ADMITTED_STEP).await.unwrap();
    assert_eq!(step.observed_disks.len(), 1);
    assert_eq!(
        step.transition.disks[0]
            .intended
            .attachment
            .as_ref()
            .unwrap()
            .vm_uid,
        vm.uid
    );
    assert_eq!(step.vm.unwrap().uid, vm.uid);

    for constraint in [
        "headroom",
        "metadata",
        "joint",
        "port",
        "seventy",
        "profile",
        "reference",
    ] {
        let f = Fixture::new().await;
        for node in ["store-a", "store-b", "store-c"] {
            f.node(node, Role::Storage, |inv, cfg| {
                if node != "store-b" {
                    return;
                }
                let pool = &mut inv.storage.as_mut().unwrap().pools[0];
                match constraint {
                    "headroom" => {
                        cfg.pools.get_mut("pool-a").unwrap().data_headroom_bytes = 95 * GIB
                    }
                    "metadata" => {
                        pool.thin_pool.metadata = PoolUsage {
                            total_bytes: GIB,
                            used_bytes: GIB,
                        }
                    }
                    "joint" => {
                        let base = pool.mixed_workload[0].clone();
                        pool.mixed_workload = vec![
                            cv_node_inventory::storage::WorkloadMeasurement {
                                read: MeasuredIo {
                                    iops: 100_000,
                                    mbps: 150,
                                },
                                ..base.clone()
                            },
                            cv_node_inventory::storage::WorkloadMeasurement {
                                read: MeasuredIo {
                                    iops: 4_000,
                                    mbps: 1_000,
                                },
                                ..base
                            },
                        ];
                    }
                    "port" => cfg.nvme_port = None,
                    "seventy" => {
                        pool.sustained_write = MeasuredIo {
                            iops: 4_000,
                            mbps: 2_000,
                        }
                    }
                    "profile" => pool.profile.data_path_configuration = "changed".into(),
                    "reference" => {}
                    _ => unreachable!(),
                }
            })
            .await;
        }
        let disk = if constraint == "reference" {
            cv_storage::admission::CreateDisk {
                layout: Some(cv_api::values::ReplicaLayout::ThreeDiskful),
                class: cv_api::values::PerformanceClass::Performance,
                limits: RequestedLimits {
                    iops: None,
                    mbps: Some(551),
                },
                ..create(10)
            }
        } else {
            cv_storage::admission::CreateDisk {
                layout: Some(cv_api::values::ReplicaLayout::ThreeDiskful),
                ..create(10)
            }
        };
        let result = f
            .repo
            .admit(
                &f.owner,
                &request(DISK, StorageMutation::Create { disk }),
                &Checks,
            )
            .await;
        assert!(
            matches!(result, Err(ApiError::InsufficientCapacity(_))),
            "{constraint}: {result:?}"
        );
        assert!(f
            .meta
            .range(b"/storage/budgets/", usize::MAX)
            .await
            .unwrap()
            .0
            .is_empty());
    }

    // Port groups are finite and independent per port.
    let f = Fixture::new().await;
    for name in ["store-a", "store-b", "store-c"] {
        f.node(name, Role::Storage, |_, cfg| {
            cfg.nvme_port.as_mut().unwrap().ana_groups = 1
        })
        .await;
    }
    let first = f
        .repo
        .admit(
            &f.owner,
            &request(DISK, StorageMutation::Create { disk: create(10) }),
            &Checks,
        )
        .await
        .unwrap();
    let intent = f
        .repo
        .read_intent(&first.name, ADMITTED_STEP)
        .await
        .unwrap();
    assert_eq!(
        intent.observed_disks[0].desired.limits,
        IoLimits {
            iops: 3000,
            mbps: 125
        }
    );
    let second = f
        .repo
        .admit(
            &f.owner,
            &request(
                &format!("{DISK}-two"),
                StorageMutation::Create { disk: create(10) },
            ),
            &Checks,
        )
        .await;
    assert!(matches!(second, Err(ApiError::InsufficientCapacity(_))));
}

#[tokio::test]
async fn unauthorized_attachment_mutations_return_one_not_found() {
    let f = Fixture::new().await;
    f.storage_nodes().await;
    let host = f.compute().await;
    ready_vm(&f, VM, host).await;
    let busy = format!("{DISK}-busy");
    let attached = format!("{DISK}-attached");
    let absent = format!("{DISK}-absent");
    let vm_missing = format!("{VM}-absent");
    create_ready(&f, DISK, 10).await;
    create_ready(&f, &attached, 10).await;
    attach_disk(&f, &attached, VM).await;
    f.repo
        .admit(
            &f.owner,
            &request(&busy, StorageMutation::Create { disk: create(10) }),
            &Checks,
        )
        .await
        .unwrap();

    let none = identity("outsider");
    let vm_only = identity("vm-only");
    let disk_only = identity("disk-only");
    let grant = |role: &str, who: &cv_iam::Principal| cv_iam::Binding {
        role: role.into(),
        members: vec![who.member().clone()],
        import_pair: None,
    };
    let mut policy = f.iam.get_iam_policy(VM).await.unwrap();
    policy.bindings.push(grant("compute.vm-admin", &vm_only));
    f.iam.set_iam_policy(VM, policy).await.unwrap();
    for disk in [DISK, attached.as_str(), busy.as_str()] {
        let mut policy = f.iam.get_iam_policy(disk).await.unwrap();
        policy.bindings.push(grant("compute.disk-user", &disk_only));
        f.iam.set_iam_policy(disk, policy).await.unwrap();
    }

    let expected = ApiError::NotFound("Storage resource not found".into());
    for disk in [DISK, attached.as_str(), busy.as_str(), absent.as_str()] {
        for caller in [&none, &disk_only] {
            let detach = f
                .repo
                .admit(caller, &request(disk, StorageMutation::Detach), &Checks)
                .await;
            assert_eq!(detach.unwrap_err(), expected, "detach {disk}");
        }
        for caller in [&none, &disk_only, &vm_only] {
            for dest in [VM, vm_missing.as_str()] {
                for mutation in [
                    StorageMutation::Attach { vm: dest.into() },
                    StorageMutation::Transfer {
                        destination_vm: dest.into(),
                    },
                ] {
                    let result = f
                        .repo
                        .admit(caller, &request(disk, mutation), &Checks)
                        .await;
                    assert_eq!(result.unwrap_err(), expected, "attach {disk} to {dest}");
                }
            }
        }
    }

    // The source VM update grant alone authorizes detach.
    f.repo
        .admit(
            &vm_only,
            &request(&attached, StorageMutation::Detach),
            &Checks,
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn cmek_adapter_details_are_redacted_at_admission() {
    let f = Fixture::new().await;
    let mut disk = create(10);
    disk.cmek = Some("projects/tenant-one/regions/region-one/kms/key-rings/ring/keys/key".into());
    let result = f
        .repo
        .admit(
            &f.owner,
            &request(DISK, StorageMutation::Create { disk }),
            &Checks,
        )
        .await;
    let error = result.unwrap_err();
    assert_eq!(
        error,
        ApiError::PermissionDenied("Storage key validation failed".into())
    );
    let body = serde_json::to_string(&error.detail()).unwrap();
    assert!(!body.contains("sensitive-cmek-detail"));
    assert!(!body.contains("internal-key-service"));
    assert!(f.repo.pending_operations().await.unwrap().is_empty());
    assert!(f
        .meta
        .range(b"/storage/budgets/", usize::MAX)
        .await
        .unwrap()
        .0
        .is_empty());
}

struct QuorumChecks(&'static str);

#[async_trait]
impl AdmissionChecks for QuorumChecks {
    fn region(&self) -> &str {
        REGION
    }
    fn deployment_profile(&self) -> DeploymentProfile {
        DeploymentProfile::Production
    }
    async fn validate_placement(&self, placement: &Placement) -> Result<(), ApiError> {
        Checks.validate_placement(placement).await
    }
    async fn diskless_quorum(
        &self,
        placement: &Placement,
        revision: u64,
    ) -> Result<Vec<cv_storage::admission::QuorumObservation>, ApiError> {
        let mut evidence = Checks.diskless_quorum(placement, revision).await?;
        match self.0 {
            "stale" => {
                evidence[0].observed_at_unix_ms =
                    evidence[0].observed_at_unix_ms.saturating_sub(6_000)
            }
            "quorum" => evidence[0].replica.quorum = false,
            "boot" => evidence[0].node.boot_id = Uuid::new_v4(),
            "revision" => evidence[0].replica.membership_revision += 1,
            "state" => evidence[0].replica.state = cv_storage::model::ReplicaState::Stale,
            "connection" => evidence[0].replica.connected = false,
            "disk" => evidence[0].disk_uid = Uuid::new_v4(),
            "topology" => {
                evidence.pop();
            }
            "peer" => {
                evidence[0].storage_peers.pop_first();
                evidence[0].storage_peers.insert("transient-compute".into());
            }
            _ => unreachable!(),
        }
        Ok(evidence)
    }
    async fn key_preconditions(&self, name: &str, key: &KeyRef) -> Result<Vec<Compare>, ApiError> {
        Checks.key_preconditions(name, key).await
    }
}

#[tokio::test]
async fn existing_diskless_attachment_requires_current_kernel_quorum() {
    use cv_registry::AttachmentCapability;
    use cv_storage::admission::VmDiskRequest;

    let f = Fixture::new().await;
    f.storage_nodes().await;
    let disk = create_ready(&f, DISK, 10).await;
    let (assignment, inventory, _) = f
        .node("compute-diskless", Role::Compute, |_, config| {
            config.attachment = Some(AttachmentCapability::DrbdDiskless);
        })
        .await;
    let compute = cv_storage::model::NodeBoot {
        node_id: assignment.node_id().into(),
        boot_id: inventory.boot_id.unwrap(),
    };
    ready_vm(&f, VM, compute.clone()).await;
    let req = request(DISK, StorageMutation::Attach { vm: VM.into() });
    let budget = f
        .meta
        .range(b"/storage/budgets/", usize::MAX)
        .await
        .unwrap()
        .0;
    for fault in [
        "stale",
        "quorum",
        "boot",
        "revision",
        "state",
        "connection",
        "disk",
        "topology",
        "peer",
    ] {
        let result = f.repo.admit(&f.owner, &req, &QuorumChecks(fault)).await;
        assert!(
            matches!(result, Err(ApiError::FailedPrecondition(_))),
            "{fault}: {result:?}"
        );
    }
    let allocation = VmAllocation {
        name: format!("{VM}-second"),
        uid: Uuid::new_v4(),
        compute,
        ram_bytes: GIB,
        vcpus: 1,
        disks: vec![VmDiskRequest::Existing { name: DISK.into() }],
    };
    assert!(matches!(
        f.repo
            .plan_vm_admission(&f.owner, &allocation, &QuorumChecks("quorum"))
            .await,
        Err(ApiError::FailedPrecondition(_))
    ));
    assert!(f.repo.pending_operations().await.unwrap().is_empty());
    assert_eq!(
        f.meta
            .range(b"/storage/budgets/", usize::MAX)
            .await
            .unwrap()
            .0,
        budget
    );
    let op = f.repo.admit(&f.owner, &req, &Checks).await.unwrap();
    let step = f.repo.current_step(&op.name).await.unwrap();
    assert_eq!(step.transition.disks[0].intended.uid, disk.uid);
    assert_eq!(
        step.transition.disks[0]
            .intended
            .attachment
            .as_ref()
            .unwrap()
            .method,
        cv_api::values::AttachMethod::DrbdDiskless
    );
}
