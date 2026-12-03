use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{Arc, Mutex},
};

use crate::common::*;
use async_trait::async_trait;
use cv_api::ApiError;
use cv_kms::{KeyRef, WrappedDek};
use cv_storage::{
    fabric::{
        AttachmentPath, BackingVolume, CommandBinding, DrbdObservation, DrbdPeerObservation,
        IntentAuthority, MapRequest, MappedDisk, NvmePaths, NvmeTarget, StorageAction,
        StorageCommand, StorageObservation, StorageReceipt, TargetChange,
    },
    fence::{IsolatedWriter, Replication, WriterFenceScope},
    keys::DiskKeyBinding,
    lifecycle::{LifecycleConfig, LifecycleTransport, LifecycleWorker, TargetMode},
    model::{Attachment, DiskRecord, ReplicaRole},
    operation::{DiskIntent, StepPhase},
    placement::PlacedReplica,
    StorageRepo,
};
use cv_storage_model::{
    AdrFam, AnaState, DrbdBacking, DrbdNode, DrbdPeer, DrbdPeerSecret, DrbdResource, DrbdRole,
    DrbdVolume, ExportEvidence, Geometry, HostNqn, Namespace, NamespaceBacking, NamespaceEvidence,
    NvmetConfig, OnNoQuorum, Port, Protocol, Quorum, SecretRef, Subsystem, TrType,
};
use tonic::Status;
use uuid::Uuid;

#[derive(Default)]
pub(crate) struct Host {
    pub(crate) actions: Vec<StorageCommand>,
    pub(crate) failed: BTreeSet<&'static str>,
    pub(crate) primary: BTreeSet<String>,
    pub(crate) seed: BTreeSet<Uuid>,
    pub(crate) sizes: BTreeMap<Uuid, u64>,
    pub(crate) lost_primary: Option<String>,
    pub(crate) quorum_loss: bool,
    pub(crate) outgoing_primary: bool,
    pub(crate) lost_original_quorum: bool,
    pub(crate) lose_quorum_before_export: bool,
    pub(crate) stale_survivor: bool,
    pub(crate) missing_exclusion: bool,
    pub(crate) stale_receipt: bool,
    pub(crate) missing_tiebreaker: bool,
    pub(crate) independent_isolation: bool,
    pub(crate) diskless_qualified: bool,
    consumer_resources: BTreeMap<Uuid, DrbdResource>,
}

pub(crate) struct Transport {
    pub(crate) repo: Arc<StorageRepo>,
    pub(crate) host: Mutex<Host>,
}

fn state(resource: &DrbdResource, command: &StorageCommand, host: &Host) -> DrbdObservation {
    let id = &command.binding.recipient.node_id;
    let local = resource.nodes.iter().find(|node| &node.host == id).unwrap();
    let data = |node: &DrbdNode| {
        if node.role == DrbdRole::Diskful {
            "UpToDate"
        } else {
            "Diskless"
        }
    };
    let mut state = DrbdObservation {
        local_node_id: Some(local.node_id),
        primary: host.primary.contains(id),
        quorum: true,
        io_suspended: false,
        local_disk_state: data(local).into(),
        peers: resource
            .nodes
            .iter()
            .filter(|node| node.node_id != local.node_id)
            .map(|node| DrbdPeerObservation {
                node_id: node.node_id,
                connected: true,
                primary: host.primary.contains(&node.host),
                disk_state: data(node).into(),
                generation: Some("a".into()),
            })
            .collect(),
    };
    if let Some(lost) = &host.lost_primary {
        let missing = resource
            .nodes
            .iter()
            .find(|node| &node.host == lost)
            .map(|node| node.node_id);
        if &command.binding.recipient.node_id == lost {
            state.primary = host.outgoing_primary;
            state.quorum = false;
        } else {
            state.peers.retain(|peer| Some(peer.node_id) != missing);
        }
        if host.missing_tiebreaker {
            state.peers.retain(|peer| {
                !resource
                    .nodes
                    .iter()
                    .any(|node| node.node_id == peer.node_id && node.role == DrbdRole::Tiebreaker)
            });
        }
        if host.stale_survivor && local.role == DrbdRole::Diskful {
            state.local_disk_state = "Outdated".into();
        }
        if host.lose_quorum_before_export && command.node_effect_id() == "before-export" {
            state.quorum = false;
        }
    }
    state
}

#[async_trait]
impl LifecycleTransport for Transport {
    async fn execute(&self, command: StorageCommand) -> Result<StorageReceipt, Status> {
        use StorageAction as A;
        use StorageObservation as O;
        self.repo.validate(&command).await?;
        let mut host = self.host.lock().unwrap();
        if host.failed.contains(command.action.name()) {
            return Err(Status::failed_precondition(
                "injected postcondition failure",
            ));
        }
        if matches!(command.action, A::FencePath { .. })
            && host.lost_primary.as_ref() == Some(&command.binding.recipient.node_id)
        {
            return Err(Status::deadline_exceeded("old target unavailable"));
        }
        if matches!(command.action, A::InspectDrbd(_))
            && host.lost_primary.as_ref() == Some(&command.binding.recipient.node_id)
            && !host.quorum_loss
        {
            return Err(Status::unavailable("old kernel unavailable"));
        }
        let uid = command.binding.disk_uid;
        let observed = match &command.action {
            A::PrepareBacking(volume) | A::PrepareQualifiedBacking { volume, .. } => {
                host.sizes.insert(uid, volume.size_bytes);
                O::OwnedBacking(Some(volume.size_bytes))
            }
            A::Inspect { .. } => O::OwnedBacking(host.sizes.get(&uid).copied()),
            A::InitializeDrbd(resource) | A::InspectDrbd(resource) | A::AdjustDrbd(resource) => {
                O::Drbd(state(resource, &command, &host))
            }
            A::SeedDrbd(resource) => {
                assert!(host.seed.insert(uid), "selected an initial source twice");
                O::Drbd(state(resource, &command, &host))
            }
            A::VerifyQuorumLoss(resource) => {
                if !host.quorum_loss {
                    return Err(Status::unavailable("old kernel unavailable"));
                }
                let mut observed = state(resource, &command, &host);
                observed.quorum = false;
                host.primary.remove(&command.binding.recipient.node_id);
                O::Drbd(observed)
            }
            A::ExcludeDrbd {
                resource,
                writer,
                peer_id,
            } => {
                if host.missing_exclusion {
                    return Err(Status::unavailable("peer exclusion unavailable"));
                }
                let mut post = state(resource, &command, &host);
                post.peers.retain(|peer| peer.node_id != *peer_id);
                let mut original = post.clone();
                original.quorum = !host.lost_original_quorum;
                original.peers.push(DrbdPeerObservation {
                    node_id: *peer_id,
                    connected: false,
                    primary: false,
                    disk_state: "DUnknown".into(),
                    generation: None,
                });
                O::DrbdExcluded {
                    writer: writer.clone(),
                    original,
                    state: post,
                }
            }
            A::RetireDrbdWriter {
                resource, writer, ..
            } => {
                let observed = state(resource, &command, &host);
                if observed.primary {
                    return Err(Status::failed_precondition("writer remains Primary"));
                }
                host.primary.remove(&writer.node.node_id);
                O::DrbdWriterRetired {
                    writer: writer.clone(),
                    state: observed,
                }
            }
            A::ConfigureDrbdConsumer { resource, .. } => {
                host.consumer_resources.insert(uid, resource.clone());
                O::Drbd(state(resource, &command, &host))
            }
            A::Demote(resource) | A::Promote(resource) => {
                let id = command.binding.recipient.node_id.clone();
                if matches!(&command.action, A::Promote(_)) {
                    assert!(host.primary.is_empty() || host.primary.contains(&id));
                    host.primary.insert(id);
                } else {
                    host.primary.remove(&id);
                }
                O::Drbd(state(resource, &command, &host))
            }
            A::Format { volume, .. } => O::Formatted {
                luks_uuid: volume.luks_uuid,
            },
            A::FencePath { change, generation } => O::Fenced {
                subsystem_nqn: change.subsystem_nqn.clone(),
                generation: *generation,
            },
            A::ExportPath { change, generation } => {
                let sub = &change.config.subsystems[0];
                let ns = &sub.namespaces[0];
                O::Exported {
                    subsystem_nqn: change.subsystem_nqn.clone(),
                    generation: *generation,
                    evidence: Some(ExportEvidence {
                        allowed_hosts: sub.hosts.iter().map(|host| host.nqn.clone()).collect(),
                        namespace: NamespaceEvidence {
                            disk_uid: ns.disk_uid,
                            nsid: ns.nsid,
                            geometry: ns.geometry,
                        },
                    }),
                }
            }
            A::Map(request) => O::Mapped(MappedDisk {
                device: "/dev/mapper/test".into(),
                visible_bytes: request.visible_bytes,
                binding: command.binding.clone(),
            }),
            A::SetLimits(limits) => O::LimitsApplied(*limits),
            A::PresentVm { vm_uid, .. } => O::VmDeviceReady { vm_uid: *vm_uid },
            A::WithdrawVm { vm_uid } => O::VmDeviceWithdrawn { vm_uid: *vm_uid },
            A::Unmap(_) => O::Unmapped,
            A::RemoveDrbd(_) => O::DrbdAbsent,
            A::RemoveBacking(_) | A::RemoveQualifiedBacking { .. } => O::OwnedBacking(None),
            A::Retire => O::Retired,
            _ => panic!("unexpected effect {}", command.action.name()),
        };
        host.actions.push(command.clone());
        Ok(StorageReceipt {
            operation: command.operation,
            step: command.step,
            binding: if host.stale_receipt && matches!(command.action, A::ExcludeDrbd { .. }) {
                CommandBinding {
                    membership_revision: 0,
                    ..command.binding
                }
            } else {
                command.binding
            },
            observation: observed,
        })
    }
}

struct Config(Arc<Transport>);

fn nqn(uid: Uuid) -> String {
    format!("nqn.2014-08.org.nvmexpress:uuid:{uid}")
}

fn host_nqn(attachment: &Attachment) -> String {
    format!(
        "nqn.2014-08.org.nvmexpress:uuid:{}:{}",
        attachment.disk_uid, attachment.generation
    )
}

fn octet(node: &str) -> u8 {
    match node {
        "store-a" => 1,
        "store-b" => 2,
        "store-c" => 3,
        _ => 4,
    }
}

fn endpoint(node: &str) -> std::net::SocketAddr {
    ([192, 0, 2, octet(node)], 4420).into()
}

fn geometry(size_gib: u64) -> Geometry {
    Geometry {
        size_bytes: size_gib * GIB + 16 * 1024 * 1024,
        logical_block_size: 512,
    }
}

#[async_trait]
impl LifecycleConfig for Config {
    async fn backing(
        &self,
        disk: &DiskIntent,
        _: &PlacedReplica,
    ) -> Result<BackingVolume, ApiError> {
        Ok(BackingVolume {
            volume_group: "test".into(),
            thin_pool: "thin".into(),
            size_bytes: disk.placement.settings.size_gib * GIB + 32 * 1024 * 1024,
        })
    }

    async fn replication(
        &self,
        disk: &DiskIntent,
        consumer: Option<&Attachment>,
    ) -> Result<Replication, ApiError> {
        let nodes: Vec<_> = disk
            .placement
            .members
            .iter()
            .map(|member| {
                let role = if member.record.role == ReplicaRole::Diskful {
                    DrbdRole::Diskful
                } else {
                    DrbdRole::Tiebreaker
                };
                (member.boot.node_id.clone(), role)
            })
            .chain(consumer.map(|a| (a.compute.node_id.clone(), DrbdRole::Consumer)))
            .map(|(host, role)| DrbdNode {
                node_id: octet(&host),
                address: ([192, 0, 2, octet(&host)], 7789).into(),
                host,
                role,
                backing: if role == DrbdRole::Diskful {
                    [(
                        0,
                        DrbdBacking {
                            data: format!("/dev/test/cv-{}", disk.intended.uid.simple()).into(),
                            metadata: None,
                        },
                    )]
                    .into()
                } else {
                    BTreeMap::new()
                },
            })
            .collect();
        let peers = nodes
            .iter()
            .enumerate()
            .flat_map(|(index, left)| {
                nodes[index + 1..].iter().map(move |right| DrbdPeer {
                    node_ids: [left.node_id, right.node_id],
                    secret: DrbdPeerSecret(format!("test-peer-{}-{}", left.node_id, right.node_id)),
                })
            })
            .collect();
        Ok(Replication {
            nodes: nodes
                .iter()
                .map(|node| (node.host.clone(), node.node_id))
                .collect(),
            resource: DrbdResource {
                name: format!("cv-{}", disk.intended.uid.simple()),
                port: 7789,
                protocol: Protocol::C,
                quorum: Quorum::Majority,
                on_no_quorum: OnNoQuorum::IoError,
                volumes: vec![DrbdVolume {
                    number: 0,
                    minor: 7,
                }],
                nodes,
                peers,
            },
        })
    }

    async fn target(
        &self,
        disk: &DiskIntent,
        binding: &CommandBinding,
        fence_generation: u64,
        attachment: Option<&Attachment>,
        mode: TargetMode,
    ) -> Result<TargetChange, ApiError> {
        let nqn = nqn(disk.intended.uid);
        let config = if mode == TargetMode::Remove {
            NvmetConfig::default()
        } else {
            let port = endpoint(&binding.recipient.node_id);
            let host = attachment.map(|attachment| HostNqn {
                nqn: host_nqn(attachment),
                dhchap_key: Some(SecretRef("initiator".into())),
                dhchap_ctrl_key: Some(SecretRef(format!(
                    "controller-{}",
                    binding.recipient.node_id
                ))),
            });
            NvmetConfig {
                subsystems: vec![Subsystem {
                    nqn: nqn.clone(),
                    fence_generation,
                    allow_any_host: false,
                    hosts: host.into_iter().collect(),
                    namespaces: vec![Namespace {
                        nsid: 1,
                        device_path: "/dev/mapper/test-namespace".into(),
                        ana_group: 1,
                        enabled: attachment.is_some(),
                        disk_uid: disk.intended.uid,
                        geometry: geometry(disk.placement.settings.size_gib),
                        backing: if mode == TargetMode::Serving {
                            NamespaceBacking::Serving
                        } else {
                            NamespaceBacking::Passive
                        },
                    }],
                }],
                ports: if attachment.is_some() {
                    vec![Port {
                        id: 1,
                        trtype: TrType::Tcp,
                        adrfam: AdrFam::Ipv4,
                        traddr: port.ip(),
                        trsvcid: port.port(),
                        tls_psks: None,
                        subsystems: vec![nqn.clone()],
                        ana_groups: [(
                            1,
                            if mode == TargetMode::Serving {
                                AnaState::Optimized
                            } else {
                                AnaState::Inaccessible
                            },
                        )]
                        .into(),
                    }]
                } else {
                    vec![]
                },
            }
        };
        Ok(TargetChange {
            config,
            subsystem_nqn: nqn,
            drbd_resource: None,
            serving_device: (mode == TargetMode::Serving).then(|| PathBuf::from("/dev/drbd7")),
        })
    }

    async fn mapping(
        &self,
        disk: &DiskRecord,
        attachment: &Attachment,
        _excluded: &[cv_storage::model::NodeBoot],
    ) -> Result<MapRequest, ApiError> {
        if attachment.is_diskless() {
            let resource = self.0.host.lock().unwrap().consumer_resources[&disk.uid].clone();
            return Ok(MapRequest {
                luks_uuid: disk.luks_uuid,
                envelope: disk.envelope.clone().unwrap(),
                visible_bytes: disk.desired.size_gib * GIB,
                path: AttachmentPath::DrbdDiskless(resource),
            });
        }
        Ok(MapRequest {
            luks_uuid: disk.luks_uuid,
            envelope: disk.envelope.clone().unwrap(),
            visible_bytes: disk.desired.size_gib * GIB,
            path: AttachmentPath::NvmeTcp(NvmePaths {
                subsystem_nqn: nqn(disk.uid),
                namespace_uuid: disk.uid,
                nsid: 1,
                geometry: geometry(disk.desired.size_gib),
                host_nqn: host_nqn(attachment),
                host_id: Uuid::from_u128(u128::from(attachment.generation)),
                host_secret: SecretRef("initiator".into()),
                tls_required: false,
                targets: disk
                    .membership
                    .replicas
                    .iter()
                    .filter(|member| member.role == ReplicaRole::Diskful)
                    .map(|member| NvmeTarget {
                        endpoint: endpoint(&member.node_id),
                        controller_secret: SecretRef(format!("controller-{}", member.node_id)),
                        tls_psk: None,
                    })
                    .collect(),
            }),
        })
    }

    async fn wrap(&self, binding: &DiskKeyBinding) -> Result<WrappedDek, ApiError> {
        assert_eq!(
            binding.key,
            KeyRef::PlatformManaged {
                project: PROJECT.into()
            }
        );
        Ok(WrappedDek { key_version: format!("projects/{PROJECT}/regions/global/kms/key-rings/platform-managed/keys/envelope/versions/1"), ciphertext: "wrapped".into() })
    }

    fn diskless_fence_qualified(&self, scope: &WriterFenceScope, _: &Replication) -> bool {
        scope.layout == cv_api::values::ReplicaLayout::TwoDiskful
            && self.0.host.lock().unwrap().diskless_qualified
    }

    async fn isolate_writer(
        &self,
        scope: &WriterFenceScope,
    ) -> Result<Option<IsolatedWriter>, ApiError> {
        let mut host = self.0.host.lock().unwrap();
        if !host.independent_isolation {
            return Ok(None);
        }
        host.primary.remove(&scope.writer.node.node_id);
        Ok(Some(IsolatedWriter {
            scope: scope.clone(),
            attestation_id: Uuid::new_v4(),
        }))
    }

    fn pending(&self, _: &str, _: StepPhase) {}
}

pub(crate) fn worker(f: &Fixture) -> (Arc<LifecycleWorker>, Arc<Transport>) {
    let repo = Arc::new(StorageRepo::new(f.meta.clone()));
    let transport = Arc::new(Transport {
        repo: repo.clone(),
        host: Mutex::default(),
    });
    (
        Arc::new(LifecycleWorker::new(
            repo,
            transport.clone(),
            Arc::new(Config(transport.clone())),
        )),
        transport,
    )
}

pub(crate) async fn work(f: &Fixture, worker: &LifecycleWorker, op: &str) -> Result<(), ApiError> {
    let claim = f.repo.claim(op).await.unwrap();
    let result = worker.reconcile(&claim).await;
    f.repo.release_claim(claim).await.unwrap();
    result
}

pub(crate) async fn controller(f: &Fixture) -> cv_iam::Principal {
    use cv_iam::{
        ComponentKind, InstanceIdentity, InstanceSpec, ServiceResource, SystemBootstrap,
        SystemControlSeed, TrustIdentity,
    };
    let issuer = "https://issuer.example.internal";
    let client = "storage-controller";
    let trust = TrustIdentity {
        region: REGION.into(),
        component: ComponentKind::Control,
        issuer_sha256: "a".repeat(64),
    };
    let identity = InstanceIdentity {
        trust: trust.clone(),
        node_id: "controller-one".into(),
        instance_id: Uuid::new_v4().to_string(),
        assignment_id: Uuid::new_v4().to_string(),
    };
    f.iam
        .bootstrap_system_identity(
            &SystemBootstrap {
                issuer: issuer.into(),
                trust: [trust].into(),
            },
            &[SystemControlSeed {
                account: client.into(),
                instance: InstanceSpec {
                    client_id: client.into(),
                    tls_client_auth_san_dns: identity.node_id.clone(),
                    identity: identity.clone(),
                    resources: [ServiceResource::Control].into(),
                },
            }],
        )
        .await
        .unwrap();
    f.iam
        .authenticate_system_instance(client, &identity, ServiceResource::Control, issuer)
        .await
        .unwrap()
}
