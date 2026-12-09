#![allow(dead_code)]

use std::{collections::BTreeMap, net::Ipv4Addr, sync::Arc, time::SystemTime};

use cv_api::{
    values::{DiskType, PerformanceClass},
    ApiError,
};
use cv_iam::{Binding, IamRepo, Principal, Provenance};
use cv_kms::KeyRef;
use cv_meta::{Compare, ManualClock, MemStore, MetaStore};
use cv_node_inventory::{
    storage::{
        DataPathProfile, DiskfulMedia, MeasuredIo, MediaKind, PoolQualification, PoolUsage,
        ReplicationMode, StorageInventory, ThinPoolUsage, WorkloadMeasurement,
    },
    Component, ComponentStatus, Cpu, InterfaceAddress, Inventory, Memory, NetworkInterface,
    NetworkReadiness,
};
use cv_registry::{
    AgentFields, ApprovedPool, AttachmentCapability, DrainState, NodeAssignment, NvmePort,
    OperatorFields, PlacementConfig, RegistrationRequest, RegistryRepo, Role, StorageLink,
    UnderlayConfig,
};
use cv_storage::{
    admission::{CreateDisk, QuorumObservation},
    model::{DeploymentProfile, NodeBoot, RequestedLimits},
    placement::Placement,
    repo::ProjectQuota,
    AdmissionChecks, MutationRequest, StorageMutation, StorageRepo,
};
use tonic::async_trait;
use uuid::Uuid;

pub const PROJECT: &str = "tenant-one";
pub const SCOPE: &str = "projects/tenant-one";
pub const REGION: &str = "region-one";
pub const ZONE: &str = "zone-one";
pub const DISK: &str = "projects/tenant-one/zones/zone-one/disks/disk";
pub const SNAPSHOT: &str = "projects/tenant-one/zones/zone-one/disks/disk/snapshots/capture";
pub const VM: &str = "projects/tenant-one/zones/zone-one/vms/vm-one";
pub const GIB: u64 = 1 << 30;
const UNDERLAY_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);

pub fn identity(email: &str) -> Principal {
    Principal::new(
        format!("user:{email}@example.test").parse().unwrap(),
        vec![],
        Provenance::Native,
    )
    .unwrap()
}

pub fn create(size_gib: u64) -> CreateDisk {
    CreateDisk {
        size_gib,
        disk_type: DiskType::Zonal,
        layout: None,
        class: PerformanceClass::Standard,
        limits: RequestedLimits::default(),
        cmek: None,
    }
}

pub fn request(target: &str, mutation: StorageMutation) -> MutationRequest {
    MutationRequest {
        request_id: Uuid::new_v4(),
        target: target.into(),
        mutation,
    }
}

pub struct Fixture {
    pub clock: ManualClock,
    pub meta: Arc<MemStore>,
    pub repo: FixtureStorage,
    pub iam: IamRepo<MemStore>,
    pub registry: RegistryRepo<MemStore>,
    pub owner: Principal,
}

pub struct FixtureStorage {
    repo: StorageRepo,
    meta: Arc<MemStore>,
}

impl std::ops::Deref for FixtureStorage {
    type Target = StorageRepo;
    fn deref(&self) -> &StorageRepo {
        &self.repo
    }
}

pub trait StepFixture {
    fn repo(&self) -> &StorageRepo;
    fn effects_store(&self) -> Option<&MemStore> {
        None
    }
}

impl StepFixture for StorageRepo {
    fn repo(&self) -> &StorageRepo {
        self
    }
}

impl StepFixture for FixtureStorage {
    fn repo(&self) -> &StorageRepo {
        self
    }
    fn effects_store(&self) -> Option<&MemStore> {
        Some(&self.meta)
    }
}

impl Fixture {
    pub async fn new() -> Self {
        let clock = ManualClock::new();
        let meta = Arc::new(MemStore::with_clock(clock.clone()));
        let repo = FixtureStorage {
            repo: StorageRepo::new(meta.clone()),
            meta: meta.clone(),
        };
        let registry = RegistryRepo::new(meta.clone(), REGION).unwrap();
        let iam = IamRepo::from_shared(meta.clone());
        let owner = identity("owner");
        iam.create_project(PROJECT).await.unwrap();
        let mut policy = iam.get_iam_policy(SCOPE).await.unwrap();
        policy.bindings.push(Binding {
            role: "project.owner".into(),
            members: vec![owner.member().clone()],
            import_pair: None,
        });
        iam.set_iam_policy(SCOPE, policy).await.unwrap();
        repo.set_project_quota(
            PROJECT,
            ProjectQuota {
                disks: 64,
                disk_gib: 1_024,
                snapshots: 64,
                snapshot_gib: 1_024,
                vms: 64,
            },
        )
        .await
        .unwrap();
        Self {
            clock,
            meta,
            repo,
            iam,
            registry,
            owner,
        }
    }

    pub async fn storage_nodes(&self) -> Vec<(NodeAssignment, Inventory, PlacementConfig)> {
        let mut nodes = Vec::new();
        for name in ["store-a", "store-b", "store-c"] {
            nodes.push(self.node(name, Role::Storage, |_, _| {}).await);
        }
        nodes
    }

    pub async fn node(
        &self,
        name: &str,
        role: Role,
        tune: impl FnOnce(&mut Inventory, &mut PlacementConfig),
    ) -> (NodeAssignment, Inventory, PlacementConfig) {
        self.node_with_roles(name, vec![role], tune).await
    }

    pub async fn node_with_roles(
        &self,
        name: &str,
        roles: Vec<Role>,
        tune: impl FnOnce(&mut Inventory, &mut PlacementConfig),
    ) -> (NodeAssignment, Inventory, PlacementConfig) {
        let mut inventory = inventory();
        let mut settings = placement();
        settings.failure_domain = format!("rack-{name}");
        tune(&mut inventory, &mut settings);
        let underlay = roles.contains(&Role::Compute).then(|| UnderlayConfig {
            interface: "fabric".into(),
            endpoint: UNDERLAY_IP,
            ingress_path: "fabric".into(),
            path_mtu: 9_000,
        });
        let assignment = NodeAssignment::new(REGION, name, Uuid::new_v4()).unwrap();
        self.registry
            .admit(
                &assignment,
                OperatorFields {
                    zone: ZONE.into(),
                    roles,
                    labels: BTreeMap::new(),
                    schedulable: true,
                    drain: DrainState::None,
                    underlay,
                },
            )
            .await
            .unwrap();
        self.registry
            .configure_placement(name, settings.clone())
            .await
            .unwrap();
        self.registry
            .register(
                &assignment,
                &RegistrationRequest {
                    expected_generation: 0,
                    request_id: Uuid::new_v4(),
                    agent: AgentFields {
                        fabric_address: format!("{name}:1000"),
                        version: "1".into(),
                    },
                    inventory: inventory.clone(),
                },
            )
            .await
            .unwrap();
        (assignment, inventory, settings)
    }

    pub async fn advance_with_live_storage(&self, seconds: u64) {
        self.advance_with_live_nodes(seconds, &[Role::Storage])
            .await;
    }

    pub async fn advance_with_live_nodes(&self, seconds: u64, roles: &[Role]) {
        let mut remaining = seconds;
        while remaining > 0 {
            let interval = remaining.min(10);
            self.clock.advance(std::time::Duration::from_secs(interval));
            remaining -= interval;
            for node in self.registry.list().await.unwrap() {
                if node.alive
                    && roles
                        .iter()
                        .any(|role| node.record.operator.roles.contains(role))
                {
                    let generation = node.record.agent.unwrap().generation;
                    self.registry
                        .renew(&node.record.assignment, generation)
                        .await
                        .unwrap();
                }
            }
        }
    }

    pub async fn compute(&self) -> NodeBoot {
        let (assignment, inventory, _) = self.node("compute-a", Role::Compute, |_, _| {}).await;
        NodeBoot {
            node_id: assignment.node_id().into(),
            boot_id: inventory.boot_id.unwrap(),
        }
    }
}

fn evidence() -> PoolQualification {
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let io = MeasuredIo {
        iops: 100_000,
        mbps: 2_000,
    };
    let point = WorkloadMeasurement {
        fio_version: "test-fixture".into(),
        io_engine: "io_uring".into(),
        direct_io: true,
        block_size_bytes: 4096,
        io_depth: 64,
        jobs: 4,
        working_set_bytes: GIB,
        read_percent: 50,
        warmup_seconds: 20,
        duration_seconds: 60,
        read: io,
        write: io,
    };
    PoolQualification {
        pool_id: "pool-a".into(),
        media: DiskfulMedia {
            kind: MediaKind::Nvme,
            power_loss_protection: true,
        },
        profile: profile(),
        thin_pool: ThinPoolUsage {
            data: PoolUsage {
                total_bytes: 100 * GIB,
                used_bytes: 0,
            },
            metadata: PoolUsage {
                total_bytes: GIB,
                used_bytes: 0,
            },
        },
        measured_at_unix_ms: now.saturating_sub(1_000),
        valid_until_unix_ms: now + 600_000,
        sustained_read: io,
        sustained_write: io,
        random_4k: vec![point.clone()],
        sequential: vec![WorkloadMeasurement {
            block_size_bytes: 1024 * 1024,
            ..point.clone()
        }],
        mixed_workload: vec![point],
        rebuild: io,
        copy: io,
    }
}

fn inventory() -> Inventory {
    Inventory {
        boot_id: Some(Uuid::new_v4()),
        cpu: Cpu {
            model: None,
            sockets: 1,
            cores: 8,
            threads: 8,
            numa_nodes: 1,
            flags: Default::default(),
        },
        memory: Memory {
            total_bytes: 10 * GIB,
            allocatable_bytes: 8 * GIB,
        },
        block_devices: vec![],
        network_interfaces: vec![NetworkInterface {
            name: "fabric".into(),
            mac: String::new(),
            mtu: 9_000,
            speed_mbps: Some(10_000),
            addresses: vec![InterfaceAddress {
                address: UNDERLAY_IP.into(),
                prefix_len: 24,
            }],
        }],
        kernel_version: "test-kernel".into(),
        components: [
            Component::Nftables,
            Component::CloudHypervisor,
            Component::Drbd,
            Component::Drbdadm,
            Component::Nvmet,
        ]
        .into_iter()
        .map(|component| (component, ComponentStatus::Present { version: None }))
        .collect(),
        storage: Some(StorageInventory {
            drbd_ready: true,
            nvme_tcp_target: true,
            nvme_tcp_initiator: true,
            nvme_tcp_tls: true,
            drbd_diskless_consumer: true,
            pools: vec![evidence()],
        }),
        network: Some(NetworkReadiness {
            ready: true,
            interface: "fabric".into(),
            endpoint: UNDERLAY_IP,
            min_usable_underlay_mtu: 9_000,
        }),
    }
}

fn profile() -> DataPathProfile {
    DataPathProfile {
        kernel_version: "test-kernel".into(),
        pool_configuration: "thin".into(),
        data_path_configuration: "qualified".into(),
        link_interface: "fabric".into(),
        link_mbps: 10_000,
        link_mtu: 9_000,
        replication: ReplicationMode::DrbdProtocolC,
        flush: true,
        fua: true,
    }
}

fn placement() -> PlacementConfig {
    let approved = ApprovedPool {
        profile: profile(),
        volume_overhead_bytes: 32 << 20,
        volume_metadata_bytes: 1 << 20,
        data_headroom_bytes: GIB,
        metadata_headroom_bytes: 32 << 20,
        copy_headroom: MeasuredIo { iops: 10, mbps: 1 },
        rebuild_headroom: MeasuredIo { iops: 10, mbps: 1 },
        per_volume_ceiling: None,
    };
    PlacementConfig {
        attachment: Some(AttachmentCapability::NvmeTcp),
        vcpu_per_thread: Some(1),
        failure_domain: "rack-a".into(),
        storage_link: Some(StorageLink {
            interface: "fabric".into(),
            mbps: 10_000,
            mtu: 9_000,
            headroom_mbps: 100,
        }),
        nvme_port: Some(NvmePort {
            id: 1,
            ana_groups: 128,
        }),
        pools: [("pool-a".into(), approved)].into(),
    }
}

pub struct Checks;

#[async_trait]
impl AdmissionChecks for Checks {
    fn region(&self) -> &str {
        REGION
    }
    fn deployment_profile(&self) -> DeploymentProfile {
        DeploymentProfile::Production
    }
    async fn validate_placement(&self, _: &Placement) -> Result<(), ApiError> {
        Ok(())
    }
    async fn diskless_quorum(
        &self,
        placement: &Placement,
        membership_revision: u64,
    ) -> Result<Vec<QuorumObservation>, ApiError> {
        use cv_storage::model::{ReplicaObservation, ReplicaState};

        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        Ok(placement
            .members
            .iter()
            .map(|member| QuorumObservation {
                disk_uid: placement.disk_uid,
                node: member.boot.clone(),
                observed_at_unix_ms: now,
                storage_peers: placement
                    .members
                    .iter()
                    .filter(|peer| peer.boot != member.boot)
                    .map(|peer| peer.boot.node_id.clone())
                    .collect(),
                replica: ReplicaObservation {
                    boot_id: member.boot.boot_id,
                    membership_revision,
                    state: if member.record.backing.is_some() {
                        ReplicaState::Current
                    } else {
                        ReplicaState::Diskless
                    },
                    connected: true,
                    quorum: true,
                },
            })
            .collect())
    }
    async fn key_preconditions(&self, _: &str, _: &KeyRef) -> Result<Vec<Compare>, ApiError> {
        Err(ApiError::PermissionDenied(
            "sensitive-cmek-detail internal-key-service:1234".into(),
        ))
    }
}

use cv_api::OperationUpdate;
use cv_storage::{
    model::{DiskLifecycle, DiskRecord},
    operation::{
        CommittedStep, EvidenceBinding, EvidenceKind, ReceiptOutcome, ReservationDelta,
        StepAdvance, StepPhase, StepReceipt, WorkerClaim, ADMITTED_STEP,
    },
};
use serde_json::json;

pub async fn advance(repo: &StorageRepo, op: &str, id: &str, phase: StepPhase) -> StepAdvance {
    let mut transition = repo.current_step(op).await.unwrap().transition;
    transition.phase = phase;
    transition.required_evidence.clear();
    StepAdvance {
        step_id: id.into(),
        transition,
        receipts: vec![],
        disks: vec![],
        snapshot: None,
        reservations: vec![],
        operation: OperationUpdate::Running,
    }
}

pub fn receipts(claim: &WorkerClaim, step: &CommittedStep) -> Vec<StepReceipt> {
    step.transition.required_evidence.iter().map(|evidence| {
        let proof = match (&evidence.kind, &evidence.binding) {
            (EvidenceKind::Promoted, EvidenceBinding::Disk(binding)) => {
                let members = &step.transition.disks.iter().find(|disk| disk.intended.uid == binding.uid).unwrap().placement.members;
                let diskless = binding.attachment.as_ref().is_some_and(|attachment| {
                    attachment.method == cv_api::values::AttachMethod::DrbdDiskless
                });
                let peers = if diskless {
                    members.iter().enumerate().map(|(i, member)| json!({
                        "node_id": i + 1, "connected": true, "primary": false,
                        "disk_state": if member.record.backing.is_some() { "UpToDate" } else { "Diskless" },
                    })).collect::<Vec<_>>()
                } else { vec![] };
                json!({
                    "operation": step.operation_id,
                    "step": step.step_id,
                    "binding": {
                        "disk_uid": binding.uid,
                        "membership_revision": binding.membership_revision,
                        "attachment_generation": binding.attachment_generation,
                        "primary_epoch": binding.primary_epoch,
                        "recipient": evidence.node,
                    },
                    "observation": {"drbd": {
                        "local_node_id": 0, "primary": true, "quorum": true, "io_suspended": false,
                        "local_disk_state": if diskless { "Diskless" } else { "UpToDate" },
                        "peers": peers,
                    }},
                })
            }
            (EvidenceKind::Fence, EvidenceBinding::Disk(binding)) => {
                json!({"durable": true, "access_closed": true, "revoked_through": binding.attachment_generation})
            }
            (EvidenceKind::PrimaryBootFenced, EvidenceBinding::Disk(binding)) => {
                json!({"durable": true, "access_closed": true, "non_serving": true, "fenced_epoch": binding.primary_epoch})
            }
            (EvidenceKind::DiskRemoved | EvidenceKind::SnapshotRemoved(_) | EvidenceKind::VmRemoved, _) => json!({"object_absent": true}),
            (EvidenceKind::DisklessPrimaryExcluded, _) => json!({
                "peer_disconnected": true, "reconnect_blocked_durably": true,
                "storage_membership_unchanged": true, "storage_quorum": true,
                "last_member_quorum_excluded": true,
            }),
            _ => json!({"verified": true}),
        };
        StepReceipt {
            claim_id: claim.id(),
            operation_id: step.operation_id.clone(),
            step_id: step.step_id.clone(),
            evidence: evidence.clone(),
            outcome: ReceiptOutcome::Verified,
            proof,
        }
    }).collect()
}

pub async fn following(
    repo: &impl StepFixture,
    claim: &WorkerClaim,
    id: &str,
    phase: StepPhase,
) -> StepAdvance {
    let op = claim.operation_id();
    let mut next = advance(repo.repo(), op, id, phase).await;
    let current = repo.repo().current_step(op).await.unwrap();
    next.receipts = receipts(claim, &current);
    if let Some(meta) = repo.effects_store() {
        fixture_node_effects(meta, &current, &next.receipts).await;
    }
    next
}

// Supply the node side of a transition in journal-specific integration fixtures.
// The production API only checkpoints observations returned by its transport.
pub async fn fixture_node_effects(meta: &MemStore, step: &CommittedStep, proofs: &[StepReceipt]) {
    use cv_storage::fabric::*;
    use cv_storage_model::*;

    if !matches!(
        step.transition.phase,
        StepPhase::Grow | StepPhase::Promote | StepPhase::ApplyLimits
    ) {
        return;
    }
    let key = format!(
        "/storage/online-effects/{}/{}",
        step.operation_id, step.step_id
    )
    .into_bytes();
    if meta.get(&key).await.unwrap().is_some() {
        return;
    }
    let mut commands = Vec::new();
    let mut completed = Vec::new();
    for proof in proofs {
        let EvidenceBinding::Disk(id) = &proof.evidence.binding else {
            panic!("disk evidence")
        };
        let intent = step
            .transition
            .disks
            .iter()
            .find(|i| i.intended.uid == id.uid)
            .unwrap();
        let recipient = &proof.evidence.node;
        let binding = CommandBinding {
            disk_uid: id.uid,
            membership_revision: id.membership_revision,
            attachment_generation: id.attachment_generation,
            primary_epoch: id.primary_epoch,
            recipient: recipient.clone(),
        };
        let mut record = |action, observation| {
            commands.push(StorageCommand {
                operation: step.operation_id.clone(),
                step: step.step_id.clone(),
                effect_step_id: step.reissue.as_ref().map(|r| r.effect_step_id.clone()),
                node_effect_id: None,
                binding: binding.clone(),
                deadline_unix_ms: 0,
                worker_claim_id: None,
                action,
            });
            completed.push(StorageReceipt {
                operation: step.operation_id.clone(),
                step: step.step_id.clone(),
                binding: binding.clone(),
                observation,
            });
        };
        let resource =
            |diskless| {
                let role = |member: &cv_storage::placement::PlacedReplica| {
                    if member.record.backing.is_some() {
                        DrbdRole::Diskful
                    } else {
                        DrbdRole::Tiebreaker
                    }
                };
                let local_role = if diskless {
                    DrbdRole::Consumer
                } else {
                    DrbdRole::Diskful
                };
                let mut nodes = vec![DrbdNode {
                    host: recipient.node_id.clone(),
                    node_id: 0,
                    address: ([192, 0, 2, 1], 7788).into(),
                    role: local_role,
                    backing: Default::default(),
                }];
                if diskless {
                    nodes.extend(intent.placement.members.iter().enumerate().map(|(i, m)| {
                        DrbdNode {
                            host: m.boot.node_id.clone(),
                            node_id: i as u8 + 1,
                            address: ([192, 0, 2, 2 + i as u8], 7788).into(),
                            role: role(m),
                            backing: Default::default(),
                        }
                    }));
                }
                DrbdResource {
                    name: format!("cv-{}", id.uid.simple()),
                    port: 7788,
                    protocol: Protocol::C,
                    quorum: Quorum::Majority,
                    on_no_quorum: OnNoQuorum::IoError,
                    nodes,
                    volumes: vec![],
                    peers: vec![],
                }
            };
        match proof.evidence.kind {
            EvidenceKind::Promoted => {
                let kernel: StorageReceipt = serde_json::from_value(proof.proof.clone()).unwrap();
                let diskless = id
                    .attachment
                    .as_ref()
                    .is_some_and(|a| a.method == cv_api::values::AttachMethod::DrbdDiskless);
                record(
                    StorageAction::Promote(resource(diskless)),
                    kernel.observation,
                );
            }
            EvidenceKind::LimitsApplied(settings) => record(
                StorageAction::SetLimits(settings.limits),
                StorageObservation::LimitsApplied(settings.limits),
            ),
            EvidenceKind::GeometryApplied(settings) => {
                let bytes = settings.size_gib * GIB;
                let path_bytes = bytes + (16 << 20);
                let geometry = Geometry {
                    size_bytes: path_bytes,
                    logical_block_size: 512,
                };
                let nqn = format!("nqn.2026-01.test:{}", id.uid);
                let zonal = intent.placement.layout != cv_api::values::ReplicaLayout::Single;
                let drbd = zonal.then(|| resource(false));
                let consumer = id.attachment.as_ref();
                let nvme =
                    consumer.is_some_and(|a| a.method == cv_api::values::AttachMethod::NvmeTcp);
                if intent
                    .placement
                    .members
                    .iter()
                    .any(|m| m.boot == *recipient && m.record.backing.is_some())
                {
                    let grow = BackingGrow {
                        previous_bytes: GIB,
                        target: BackingVolume {
                            volume_group: "vg".into(),
                            thin_pool: "pool".into(),
                            size_bytes: path_bytes,
                        },
                        drbd: drbd.clone(),
                    };
                    record(
                        StorageAction::CheckGrow(grow.clone()),
                        StorageObservation::GrowHealthy,
                    );
                    record(
                        StorageAction::GrowBacking(grow),
                        StorageObservation::OwnedBacking(Some(path_bytes)),
                    );
                    if let Some(resource) = drbd.clone() {
                        record(
                            StorageAction::ResizeDrbd(DrbdGrow {
                                resource,
                                size_bytes: path_bytes,
                                initiate: true,
                            }),
                            StorageObservation::DrbdGeometry(path_bytes),
                        );
                    }
                    if nvme {
                        let change = TargetChange {
                            config: NvmetConfig {
                                ports: vec![],
                                subsystems: vec![Subsystem {
                                    nqn: nqn.clone(),
                                    fence_generation: id.attachment_generation,
                                    allow_any_host: false,
                                    hosts: vec![],
                                    namespaces: vec![Namespace {
                                        nsid: 1,
                                        device_path: "/dev/mapper/fixture".into(),
                                        ana_group: 1,
                                        enabled: true,
                                        disk_uid: id.uid,
                                        geometry,
                                        backing: NamespaceBacking::Serving,
                                    }],
                                }],
                            },
                            subsystem_nqn: nqn.clone(),
                            drbd_resource: drbd.clone(),
                            serving_device: None,
                        };
                        record(
                            StorageAction::ResizeExport(change),
                            StorageObservation::Exported {
                                subsystem_nqn: nqn.clone(),
                                generation: id.attachment_generation,
                                evidence: Some(ExportEvidence {
                                    allowed_hosts: vec![],
                                    namespace: NamespaceEvidence {
                                        disk_uid: id.uid,
                                        nsid: 1,
                                        geometry,
                                    },
                                }),
                            },
                        );
                    }
                }
                if let Some(attachment) = consumer.filter(|a| a.compute == *recipient) {
                    let disk = step
                        .observed_disks
                        .iter()
                        .find(|disk| disk.uid == id.uid)
                        .unwrap();
                    let mapping = MapRequest {
                        luks_uuid: disk.luks_uuid,
                        envelope: disk.envelope.clone().unwrap(),
                        visible_bytes: bytes,
                        path: if nvme {
                            AttachmentPath::NvmeTcp(NvmePaths {
                                subsystem_nqn: nqn,
                                namespace_uuid: id.uid,
                                nsid: 1,
                                geometry,
                                host_nqn: "fixture".into(),
                                host_id: id.uid,
                                host_secret: SecretRef("fixture".into()),
                                tls_required: false,
                                targets: vec![],
                            })
                        } else {
                            AttachmentPath::DrbdDiskless(resource(true))
                        },
                    };
                    record(
                        StorageAction::GrowMapping(GrowMapping {
                            mapping,
                            previous_visible_bytes: GIB,
                            path_bytes,
                        }),
                        StorageObservation::Mapped(MappedDisk {
                            device: "/dev/mapper/fixture".into(),
                            visible_bytes: bytes,
                            binding: binding.clone(),
                        }),
                    );
                    record(
                        StorageAction::NotifyResize {
                            vm_uid: attachment.vm_uid,
                            visible_bytes: bytes,
                        },
                        StorageObservation::GuestGeometry {
                            vm_uid: attachment.vm_uid,
                            visible_bytes: bytes,
                        },
                    );
                }
            }
            _ => panic!("unexpected effect fixture"),
        }
    }
    meta.put(
        key,
        serde_json::to_vec(&json!({"commands": commands, "completed": completed})).unwrap(),
        None,
    )
    .await
    .unwrap();
}

pub async fn commit_phase(
    repo: &impl StepFixture,
    claim: &WorkerClaim,
    id: &str,
    phase: StepPhase,
) -> cv_meta::Revision {
    let next = following(repo, claim, id, phase).await;
    repo.repo().commit_step(claim, next).await.unwrap()
}

pub async fn mark_ready(repo: &StorageRepo, op: &str) -> DiskRecord {
    use cv_storage::model::{Redundancy, ReplicaObservation, ReplicaRole, ReplicaState};

    let mut initial = repo.read_intent(op, ADMITTED_STEP).await.unwrap();
    let mut disk = initial.observed_disks.remove(0);
    disk.lifecycle = DiskLifecycle::Detached;
    disk.applied = Some(disk.desired);
    disk.redundancy = Redundancy::Full;
    disk.envelope = Some(cv_kms::WrappedDek {
        key_version: "test-version".into(),
        ciphertext: "wrapped-fixture".into(),
    });
    for member in &initial.transition.disks[0].placement.members {
        disk.observed_replicas.insert(
            member.record.node_id.clone(),
            ReplicaObservation {
                boot_id: member.boot.boot_id,
                membership_revision: disk.membership.revision,
                state: if member.record.role == ReplicaRole::Diskful {
                    ReplicaState::Current
                } else {
                    ReplicaState::Diskless
                },
                connected: true,
                quorum: true,
            },
        );
    }
    let claim = repo.claim(op).await.unwrap();
    commit_phase(repo, &claim, "prepare", StepPhase::Prepare).await;
    commit_phase(repo, &claim, "initialize", StepPhase::Initialize).await;
    if initial.kind == cv_storage::operation::MutationKind::Clone {
        commit_phase(repo, &claim, "copy", StepPhase::Copy).await;
    }
    commit_phase(repo, &claim, "verify", StepPhase::Verify).await;
    let mut ready = following(repo, &claim, "ready", StepPhase::Finalize).await;
    ready.disks.push(disk.clone());
    ready.operation = OperationUpdate::Succeeded(json!(null));
    repo.commit_step(&claim, ready).await.unwrap();
    repo.release_claim(claim).await.unwrap();
    disk
}

pub async fn plan_remove(repo: &StorageRepo, claim: &WorkerClaim) -> cv_meta::Revision {
    commit_phase(repo, claim, "prepare", StepPhase::Prepare).await;
    commit_phase(repo, claim, "fence", StepPhase::Fence).await;
    commit_phase(repo, claim, "remove", StepPhase::Remove).await
}

pub async fn complete_removal(repo: &StorageRepo, op: &str) {
    let claim = repo.claim(op).await.unwrap();
    plan_remove(repo, &claim).await;
    let uid = repo.current_step(op).await.unwrap().transition.disks[0]
        .intended
        .uid;
    commit_phase(repo, &claim, "verify", StepPhase::Verify).await;
    let mut finish = following(repo, &claim, "removed", StepPhase::Finalize).await;
    finish.reservations.push(ReservationDelta::ReleaseDisk(uid));
    finish.operation = OperationUpdate::Succeeded(json!({"address": "internal-host"}));
    repo.commit_step(&claim, finish).await.unwrap();
    repo.release_claim(claim).await.unwrap();
}

pub async fn allocate_vm(
    f: &Fixture,
    name: &str,
    compute: NodeBoot,
    disks: Vec<cv_storage::admission::VmDiskRequest>,
) -> (cv_api::Operation, cv_storage::VmAllocation) {
    let allocation = cv_storage::VmAllocation {
        name: name.into(),
        uid: Uuid::new_v4(),
        compute,
        ram_bytes: GIB,
        vcpus: 1,
        disks,
    };
    let canonical =
        cv_api::CanonicalRequest::new(Uuid::new_v4(), name, json!({"ram": GIB})).unwrap();
    let scope = cv_api::IdemScope {
        method: "vm.create",
        principal: f.owner.stable_identity(),
    };
    let (op, _) = cv_api::Idempotency::new(f.meta.clone())
        .execute_with_revision(
            &scope,
            &canonical,
            ApiError::Aborted("VM admission conflict".into()),
            || f.repo.plan_vm_admission(&f.owner, &allocation, &Checks),
        )
        .await
        .unwrap();
    (op, allocation)
}

pub async fn ready_vm(f: &Fixture, name: &str, compute: NodeBoot) {
    let (op, _) = allocate_vm(f, name, compute, vec![]).await;
    let claim = f.repo.claim(&op.name).await.unwrap();
    commit_phase(&f.repo, &claim, "prepare", StepPhase::Prepare).await;
    commit_phase(&f.repo, &claim, "verify", StepPhase::Verify).await;
    let mut finish = following(&f.repo, &claim, "finish", StepPhase::Finalize).await;
    finish.operation = OperationUpdate::Succeeded(json!(null));
    f.repo.commit_step(&claim, finish).await.unwrap();
    f.repo.release_claim(claim).await.unwrap();
}

pub async fn create_ready(f: &Fixture, name: &str, size: u64) -> DiskRecord {
    let op = f
        .repo
        .admit(
            &f.owner,
            &request(name, StorageMutation::Create { disk: create(size) }),
            &Checks,
        )
        .await
        .unwrap();
    mark_ready(&f.repo, &op.name).await
}

pub async fn promote_step(repo: &impl StepFixture, claim: &WorkerClaim, id: &str) -> StepAdvance {
    let mut promote = following(repo, claim, id, StepPhase::Promote).await;
    for disk in &mut promote.transition.disks {
        let consumer = disk.intended.attachment.as_ref().unwrap();
        let node = if consumer.method == cv_api::values::AttachMethod::DrbdDiskless {
            consumer.compute.clone()
        } else {
            disk.placement
                .members
                .iter()
                .find(|member| member.record.backing.is_some())
                .unwrap()
                .boot
                .clone()
        };
        let epoch = disk.intended.primary_epoch + 1;
        disk.intended.primary_epoch = epoch;
        disk.intended.primary = Some(cv_storage::model::ServingPrimary { node, epoch });
    }
    promote
}

pub async fn attach_disk(f: &Fixture, disk: &str, vm: &str) {
    let op = f
        .repo
        .admit(
            &f.owner,
            &request(disk, StorageMutation::Attach { vm: vm.into() }),
            &Checks,
        )
        .await
        .unwrap();
    let claim = f.repo.claim(&op.name).await.unwrap();
    commit_phase(&f.repo, &claim, "prepare", StepPhase::Prepare).await;
    let promote = promote_step(&f.repo, &claim, "promote").await;
    f.repo.commit_step(&claim, promote).await.unwrap();
    let step = f.repo.current_step(&op.name).await.unwrap();
    let mut mapped = following(&f.repo, &claim, "map", StepPhase::Map).await;
    let mut disk = step.observed_disks[0].clone();
    disk.primary
        .clone_from(&step.transition.disks[0].intended.primary);
    mapped.disks.push(disk);
    f.repo.commit_step(&claim, mapped).await.unwrap();
    commit_phase(&f.repo, &claim, "apply", StepPhase::ApplyLimits).await;
    commit_phase(&f.repo, &claim, "verify", StepPhase::Verify).await;
    let step = f.repo.current_step(&op.name).await.unwrap();
    let mut disk = step.observed_disks[0].clone();
    disk.lifecycle = DiskLifecycle::Attached;
    disk.attachment
        .clone_from(&step.transition.disks[0].intended.attachment);
    let mut finish = following(&f.repo, &claim, "finish", StepPhase::Finalize).await;
    finish.disks.push(disk);
    finish.operation = OperationUpdate::Succeeded(json!(null));
    f.repo.commit_step(&claim, finish).await.unwrap();
    f.repo.release_claim(claim).await.unwrap();
}

pub async fn reboot_node(f: &Fixture, node_id: &str) -> cv_storage::model::NodeBoot {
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

pub fn drbd_pin(
    uid: Uuid,
    mut pair: [u8; 2],
    generation: u64,
    version: u64,
) -> cv_storage_model::DrbdCredentialRef {
    use sha2::{Digest, Sha256};
    pair.sort_unstable();
    let mut hash = Sha256::new();
    hash.update(uid.as_bytes());
    hash.update(pair);
    hash.update(generation.to_be_bytes());
    let mut id: [u8; 16] = hash.finalize()[..16].try_into().unwrap();
    id[6] = (id[6] & 0xf) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    cv_storage_model::DrbdCredentialRef {
        id: Uuid::from_bytes(id),
        version: version.try_into().unwrap(),
    }
}

/// Fixture metadata only. Secrets payload access is exercised separately against Secrets.
pub async fn register_drbd_pins(
    store: &dyn MetaStore,
    disk: &cv_storage::operation::DiskIntent,
    resource: &cv_storage_model::DrbdResource,
) {
    register_fixture_pins(store, disk, resource, false).await;
}

pub async fn register_fixture_pins(
    store: &dyn MetaStore,
    disk: &cv_storage::operation::DiskIntent,
    resource: &cv_storage_model::DrbdResource,
    unrelated: bool,
) {
    for peer in &resource.peers {
        let pin = peer.credential;
        if cv_secrets::registered_version(store, pin.id, pin.version)
            .await
            .is_ok()
        {
            continue;
        }
        let nodes = peer.node_ids.map(|id| {
            resource
                .nodes
                .iter()
                .find(|node| node.node_id == id)
                .unwrap()
        });
        let consumer_generation = disk
            .intended
            .attachment
            .as_ref()
            .filter(|attachment| {
                nodes.iter().any(|node| {
                    node.host == attachment.compute.node_id
                        && node.role == cv_storage_model::DrbdRole::Consumer
                })
            })
            .map(|attachment| attachment.generation);
        let name = if unrelated {
            format!("projects/{PROJECT}/secrets/unrelated-{}", pin.id.simple())
        } else {
            cv_storage::drbd_peer_secret_name(
                &disk.name,
                disk.intended.uid,
                nodes.map(|node| node.host.as_str()),
                consumer_generation,
            )
            .unwrap()
        };
        let registration = format!("/secrets/generations/{}", pin.id);
        let record = format!("/secrets/records/{name}");
        let version = format!(
            "/secrets/versions/{name}/{}/{:020}",
            pin.id,
            u64::MAX - pin.version.get()
        );
        store
            .txn(vec![], vec![
                (registration, serde_json::json!(name)),
                (record, serde_json::json!({
                    "secret": {
                        "name": name, "labels": {}, "annotations": {}, "expire_time": null,
                        "rotation": null, "replication": { "type": "automatic" }, "cmek": null,
                        "version_aliases": {},
                    },
                    "generation": pin.id, "last_version": pin.version, "deleting": false,
                })),
                (version, serde_json::json!("Enabled")),
            ].into_iter().map(|(key, value)| cv_meta::Op::Put {
                key: key.into_bytes(), value: serde_json::to_vec(&value).unwrap(), lease: None,
            }).collect(), vec![]).await.unwrap();
    }
}

pub async fn remove_rows(store: &dyn MetaStore, prefixes: &[&[u8]]) -> Vec<cv_meta::Op> {
    let mut removed = Vec::new();
    let mut deletes = Vec::new();
    for prefix in prefixes {
        for entry in store.range(prefix, usize::MAX).await.unwrap().0 {
            deletes.push(cv_meta::Op::Delete {
                key: entry.key.clone(),
            });
            removed.push(cv_meta::Op::Put {
                key: entry.key,
                value: entry.value,
                lease: entry.lease,
            });
        }
    }
    store.txn(vec![], deletes, vec![]).await.unwrap();
    removed
}
