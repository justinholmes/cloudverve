#![allow(dead_code)]

use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
};

use crate::common::*;
use cv_api::ApiError;
use cv_kms::{KeyRef, WrappedDek};
use cv_meta::{MemStore, MetaStore};
use cv_storage::{
    fabric::{
        wire::StorageFailureReason, AttachmentPath, BackingVolume, CommandBinding, DrbdObservation,
        DrbdPeerObservation, IntentAuthority, MapRequest, MappedDisk, NvmePaths, NvmeTarget,
        StorageAction, StorageCommand, StorageObservation, StorageReceipt, TargetChange,
    },
    fence::{IsolatedWriter, Replication, WriterFenceScope},
    keys::DiskKeyBinding,
    lifecycle::{LifecycleConfig, LifecycleTransport, LifecycleWorker, TargetMode},
    model::{Attachment, DiskRecord, NodeBoot, ReplicaRole, SnapshotCopy},
    operation::{DiskIntent, StepPhase},
    placement::PlacedReplica,
    snapshot::{BarrierObservation, CaptureReceipt},
    StorageRepo,
};
use cv_storage_model::{
    AdrFam, AnaState, DrbdBacking, DrbdNode, DrbdPeer, DrbdResource, DrbdRole, DrbdVolume,
    ExportEvidence, Geometry, HostNqn, Namespace, NamespaceBacking, NamespaceEvidence, NvmetConfig,
    OnNoQuorum, Port, Protocol, Quorum, SecretRef, Subsystem, TrType,
};
use tonic::{async_trait, Status};
use uuid::Uuid;

const PEER_SECRET: &str = "cv129-distinctive-lifecycle-credential";

#[derive(Default)]
pub(crate) struct Host {
    pub(crate) actions: Vec<StorageCommand>,
    pub(crate) failed: BTreeSet<&'static str>,
    pub(crate) pin_version: u64,
    pub(crate) skip_pin_registration: bool,
    pub(crate) primary: BTreeSet<String>,
    pub(crate) seed: BTreeSet<Uuid>,
    pub(crate) sizes: BTreeMap<Uuid, u64>,
    pub(crate) lost_primary: Option<String>,
    pub(crate) stopped_drbd: Option<String>,
    pub(crate) quorum_loss: bool,
    pub(crate) outgoing_primary: bool,
    pub(crate) lost_original_quorum: bool,
    pub(crate) lose_quorum_before_export: bool,
    pub(crate) stale_survivor: bool,
    pub(crate) missing_exclusion: bool,
    pub(crate) fail_after_one_exclusion: bool,
    pub(crate) lose_exclusion_reply_once: bool,
    pub(crate) lose_serving_export_reply_once: bool,
    pub(crate) lose_map_reply_once: bool,
    pub(crate) original_exclusions: BTreeMap<(String, String), DrbdObservation>,
    pub(crate) serving_exports: BTreeMap<Uuid, String>,
    pub(crate) nvme: BTreeMap<(Uuid, String), NvmeHost>,
    pub(crate) unavailable_nvme_paths: BTreeSet<SocketAddr>,
    pub(crate) nvme_takeover_check_error: Option<Status>,
    isolated_primaries: BTreeSet<String>,
    retired_writers: BTreeSet<(Uuid, String)>,
    pub(crate) stale_receipt: bool,
    pub(crate) missing_tiebreaker: bool,
    pub(crate) independent_isolation: bool,
    pub(crate) diskless_qualified: bool,
    consumer_resources: BTreeMap<Uuid, DrbdResource>,
    pub(crate) barriers: BTreeMap<Uuid, BarrierObservation>,
    pub(crate) timeout_capture: bool,
    pub(crate) bad_capture: bool,
    pub(crate) unavailable_remove: bool,
    pub(crate) copy_write_failure: Option<u64>,
    pub(crate) unavailable_copy_sources: BTreeSet<String>,
    pub(crate) range_timeout_sources: BTreeSet<String>,
    pub(crate) corrupt_copy: bool,
    pub(crate) copy_offsets: Vec<u64>,
}

#[derive(Default)]
pub(crate) struct NvmeHost {
    // A controller can remain present without a namespace. A namespace keeps
    // the current multipath block device registered until its last path goes.
    pub(crate) controllers: BTreeMap<SocketAddr, Option<u64>>,
    pub(crate) mapped_head: Option<u64>,
    head_generation: u64,
}

impl NvmeHost {
    fn connect(&mut self, endpoint: SocketAddr) {
        if self.controllers.values().all(Option::is_none) {
            self.head_generation += 1;
        }
        self.controllers
            .insert(endpoint, Some(self.head_generation));
    }

    fn map(&mut self) -> Result<(), Status> {
        if self
            .mapped_head
            .is_some_and(|head| head != self.head_generation)
        {
            return Err(Status::failed_precondition(
                "dm-crypt holds the old multipath device",
            ));
        }
        self.mapped_head = Some(self.head_generation);
        Ok(())
    }
}

pub(crate) struct Transport {
    pub(crate) repo: Arc<StorageRepo>,
    pub(crate) host: Mutex<Host>,
    pub(crate) meta: Arc<MemStore>,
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
    if host.isolated_primaries.contains(id) {
        state.primary = true;
    }
    if host
        .retired_writers
        .contains(&(command.binding.disk_uid, id.clone()))
    {
        state.quorum = false;
        for peer in &mut state.peers {
            peer.connected = false;
        }
    }
    state
}

#[async_trait]
impl LifecycleTransport for Transport {
    async fn check_nvme_takeover(&self, _: &NodeBoot) -> Result<(), Status> {
        self.host
            .lock()
            .unwrap()
            .nvme_takeover_check_error
            .clone()
            .map_or(Ok(()), Err)
    }

    async fn execute(&self, command: StorageCommand) -> Result<StorageReceipt, Status> {
        use StorageAction as A;
        use StorageObservation as O;
        self.repo.validate(&command).await?;
        if let A::InitializeDrbd(resource) = &command.action {
            assert!(resource
                .resolve(None, |peer| {
                    let [a, b] = peer.node_ids;
                    Ok::<_, cv_storage_model::StorageError>(zeroize::Zeroizing::new(format!(
                        "{PEER_SECRET}-{a}-{b}"
                    )))
                })
                .unwrap()
                .render()
                .contains(PEER_SECRET));
        }
        if matches!(command.action, A::InitializeDrbd(_) | A::RemoveDrbd(_)) {
            let prefix = if command.step.starts_with("retired-objects-") {
                "retirement-dispatch"
            } else {
                "dispatch"
            };
            let key = format!("/storage/{prefix}/{}", command.operation);
            let record = self.meta.get(key.as_bytes()).await.unwrap().unwrap();
            let stored = std::str::from_utf8(&record.value).unwrap();
            assert!(stored.contains("\"digest\""));
            assert!(!stored.contains(PEER_SECRET));
        }
        let mut host = self.host.lock().unwrap();
        if host.failed.contains(command.action.name()) {
            let message = if matches!(command.action, A::InspectDrbd(_)) {
                "DRBD resource is stopped"
            } else {
                "injected postcondition failure"
            };
            return Err(Status::failed_precondition(message));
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
        if matches!(command.action, A::InspectDrbd(_))
            && host.stopped_drbd.as_ref() == Some(&command.binding.recipient.node_id)
        {
            return Err(
                cv_storage::fabric::wire::StorageFailureReason::DrbdResourceAbsent
                    .status("DRBD resource is stopped"),
            );
        }
        let uid = command.binding.disk_uid;
        let recipient = &command.binding.recipient.node_id;
        let mut lost_reply = false;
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
                if host.actions.iter().any(|prior| {
                    prior.operation == command.operation
                        && prior.effect_step_id() == command.effect_step_id()
                        && prior.node_effect_id() == command.node_effect_id()
                        && prior.binding.recipient == command.binding.recipient
                        && prior.action.name() == command.action.name()
                        && prior.action != command.action
                }) {
                    return Err(Status::already_exists(
                        "idempotency key reused with different arguments",
                    ));
                }
                if host.missing_exclusion
                    || (host.fail_after_one_exclusion
                        && host.actions.iter().any(|prior| {
                            prior.step == command.step
                                && prior.operation == command.operation
                                && prior.action.name() == "exclude-drbd"
                        }))
                {
                    return Err(Status::unavailable("peer exclusion unavailable"));
                }
                let mut post = state(resource, &command, &host);
                post.peers.retain(|peer| peer.node_id != *peer_id);
                let key = (command.step.clone(), recipient.clone());
                let original = if let Some(original) = host.original_exclusions.get(&key) {
                    original.clone()
                } else {
                    let mut original = post.clone();
                    original.quorum = !host.lost_original_quorum;
                    // A fresh pre-exclusion observation is distinguishable
                    // from the evidence persisted by the first host effect.
                    for peer in &mut original.peers {
                        peer.generation = Some(format!("observation-{}", host.actions.len()));
                    }
                    original.peers.push(DrbdPeerObservation {
                        node_id: *peer_id,
                        connected: false,
                        primary: false,
                        disk_state: "DUnknown".into(),
                        generation: None,
                    });
                    if std::mem::take(&mut host.lose_exclusion_reply_once) {
                        host.original_exclusions.insert(key, original.clone());
                        lost_reply = true;
                    }
                    original
                };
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
                if writer.attachment.is_none() {
                    if host.serving_exports.get(&uid) == Some(recipient) {
                        assert_eq!(host.lost_primary.as_ref(), Some(recipient));
                        assert!(host.quorum_loss);
                        host.serving_exports.remove(&uid);
                    }
                    host.retired_writers.insert((uid, recipient.clone()));
                }
                host.primary.remove(&writer.node.node_id);
                O::DrbdWriterRetired {
                    writer: writer.clone(),
                    state: state(resource, &command, &host),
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
                    assert_ne!(host.serving_exports.get(&uid), Some(recipient));
                    host.primary.remove(&id);
                }
                O::Drbd(state(resource, &command, &host))
            }
            A::Format { volume, .. } => O::Formatted {
                luks_uuid: volume.luks_uuid,
            },
            A::FencePath { change, generation } => {
                if host.serving_exports.get(&uid) == Some(recipient) {
                    host.serving_exports.remove(&uid);
                }
                O::Fenced {
                    subsystem_nqn: change.subsystem_nqn.clone(),
                    generation: *generation,
                }
            }
            A::ExportPath { change, generation } => {
                if change.serving_device.is_some() {
                    if let Some(old) = host.serving_exports.insert(uid, recipient.clone()) {
                        assert_eq!(old, *recipient, "two serving targets");
                    }
                    lost_reply = std::mem::take(&mut host.lose_serving_export_reply_once);
                }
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
            A::Map(request) => {
                if let AttachmentPath::NvmeTcp(paths) = &request.path {
                    let wanted: BTreeSet<_> =
                        paths.targets.iter().map(|target| target.endpoint).collect();
                    let partial = std::mem::take(&mut host.lose_map_reply_once);
                    let old_endpoint = host.serving_exports.get(&uid).map(|node| endpoint(node));
                    let nvme = host.nvme.entry((uid, recipient.clone())).or_default();
                    if nvme
                        .controllers
                        .keys()
                        .any(|endpoint| !wanted.contains(endpoint))
                    {
                        return Err(Status::failed_precondition("unexpected NVMe controller"));
                    }
                    if partial {
                        nvme.connect(old_endpoint.expect("serving export"));
                        lost_reply = true;
                    } else {
                        for endpoint in wanted {
                            nvme.connect(endpoint);
                        }
                        nvme.map()?;
                    }
                }
                O::Mapped(MappedDisk {
                    device: "/dev/mapper/test".into(),
                    visible_bytes: request.visible_bytes,
                    binding: command.binding.clone(),
                })
            }
            A::DisconnectNvme {
                paths, endpoints, ..
            } => {
                assert_eq!(paths.namespace_uuid, uid);
                let survivor = host.serving_exports.get(&uid).map(|node| endpoint(node));
                let survivor = survivor.filter(|survivor| {
                    !endpoints.contains(survivor)
                        && !host.unavailable_nvme_paths.contains(survivor)
                        && paths
                            .targets
                            .iter()
                            .any(|target| target.endpoint == *survivor)
                });
                host.actions.push(command.clone());
                let survivor = survivor.ok_or_else(|| {
                    StorageFailureReason::NvmeSurvivorUnverified
                        .status("Live survivor NVMe path could not be verified")
                })?;
                let nvme = host.nvme.entry((uid, recipient.clone())).or_default();
                nvme.connect(survivor);
                if nvme
                    .mapped_head
                    .is_some_and(|head| head != nvme.head_generation)
                {
                    return Err(StorageFailureReason::NvmeSurvivorUnverified
                        .status("Live survivor NVMe path could not be verified"));
                }
                for endpoint in endpoints {
                    assert!(paths
                        .targets
                        .iter()
                        .any(|target| target.endpoint == *endpoint));
                    nvme.controllers.remove(endpoint);
                }
                O::NvmeDisconnected
            }
            A::SetLimits(limits) => O::LimitsApplied(*limits),
            A::PresentVm { vm_uid, .. } => O::VmDeviceReady { vm_uid: *vm_uid },
            A::WithdrawVm { vm_uid } => O::VmDeviceWithdrawn { vm_uid: *vm_uid },
            A::Unmap(_) => {
                host.nvme.remove(&(uid, recipient.clone()));
                O::Unmapped
            }
            A::RemoveDrbd(_) => O::DrbdAbsent,
            A::RemoveBacking(_) | A::RemoveQualifiedBacking { .. } => O::OwnedBacking(None),
            A::InspectBarrier(request) => host
                .barriers
                .get(&request.barrier.id)
                .cloned()
                .map_or(O::BarrierAbsent, O::Barrier),
            A::HoldBarrier(request) => {
                let state = BarrierObservation::Held {
                    length_bytes: request.visible_bytes + (16 << 20),
                };
                host.barriers.insert(request.barrier.id, state.clone());
                O::Barrier(state)
            }
            A::FinishBarrier { request, captures } => {
                let result = if host.timeout_capture {
                    BarrierObservation::Aborted
                } else {
                    BarrierObservation::Completed {
                        captures: captures.clone(),
                    }
                };
                host.barriers.insert(request.barrier.id, result.clone());
                O::Barrier(result)
            }
            A::AbortBarrier(request) => {
                host.barriers
                    .insert(request.barrier.id, BarrierObservation::Aborted);
                O::Barrier(BarrierObservation::Aborted)
            }
            A::CaptureSnapshot {
                barrier,
                volume,
                length_bytes,
            } => {
                let mut capture = CaptureReceipt {
                    barrier: barrier.clone(),
                    snapshot_uid: volume.snapshot_uid,
                    binding: command.binding.clone(),
                    copy: SnapshotCopy {
                        node_id: command.binding.recipient.node_id.clone(),
                        backing: cv_storage::model::BackingVolume {
                            pool_id: volume.pool_id.clone(),
                            volume_id: format!(
                                "cv-{}@012345-6789-0123-4567-8901-2345-678901",
                                volume.snapshot_uid.simple()
                            ),
                        },
                        offset_bytes: 0,
                        length_bytes: *length_bytes,
                    },
                };
                if host.bad_capture {
                    capture.barrier.id = Uuid::new_v4();
                }
                O::SnapshotCaptured(capture)
            }
            A::RemoveSnapshot { volume, .. } => {
                if host.unavailable_remove {
                    return Err(Status::unavailable("capture removal uncertain"));
                }
                O::SnapshotRemoved(volume.snapshot_uid)
            }
            A::ReadCopy(read) => {
                if host
                    .unavailable_copy_sources
                    .contains(&command.binding.recipient.node_id)
                {
                    return Err(Status::unavailable(
                        "snapshot source has stopped responding",
                    ));
                }
                if read.bytes != 0
                    && host
                        .range_timeout_sources
                        .contains(&command.binding.recipient.node_id)
                {
                    return Err(Status::deadline_exceeded("snapshot range read timed out"));
                }
                let mut chunk = cv_storage::clone::CopyChunk::new(
                    read.volume.snapshot_uid,
                    read.offset,
                    read.extent_bytes,
                    vec![7; read.bytes as usize],
                );
                if host.corrupt_copy {
                    chunk.proof.digest[0] ^= 1;
                }
                O::CopyRead(chunk)
            }
            A::WriteCopy(write) => {
                let offset = write.chunk.proof.offset;
                if host
                    .copy_write_failure
                    .is_some_and(|failure| offset >= failure)
                {
                    return Err(Status::unavailable("injected lost copy response"));
                }
                host.copy_offsets.push(offset);
                O::CopyWritten(write.chunk.proof.clone())
            }
            A::SealCopy { volume, bytes } => O::CopySealed(SnapshotCopy {
                node_id: command.binding.recipient.node_id.clone(),
                backing: cv_storage::model::BackingVolume {
                    pool_id: volume.pool_id.clone(),
                    volume_id: format!(
                        "cv-{}@012345-6789-0123-4567-8901-2345-678901",
                        volume.snapshot_uid.simple()
                    ),
                },
                offset_bytes: 0,
                length_bytes: *bytes,
            }),
            A::CloseCopySource(read) => {
                if host
                    .unavailable_copy_sources
                    .contains(&command.binding.recipient.node_id)
                {
                    return Err(Status::unavailable(
                        "snapshot source has stopped responding",
                    ));
                }
                O::CopySourceClosed(read.volume.snapshot_uid)
            }
            A::CloseClone { luks_uuid } => O::CloneClosed(*luks_uuid),
            A::RepairDrbd { resource, .. } => O::Drbd(state(resource, &command, &host)),
            A::Retire => O::Retired,
            _ => panic!("unexpected effect {}", command.action.name()),
        };
        if !matches!(command.action, A::WriteCopy(_) | A::DisconnectNvme { .. }) {
            host.actions.push(command.clone());
        }
        if lost_reply {
            return Err(Status::unavailable(
                "reply lost after applying storage command",
            ));
        }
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

pub(crate) struct Config(pub(crate) Arc<Transport>);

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
        "store-d" => 5,
        _ => 4,
    }
}

pub(crate) fn endpoint(node: &str) -> std::net::SocketAddr {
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
        let (version, register) = {
            let host = self.0.host.lock().unwrap();
            (host.pin_version.max(1), !host.skip_pin_registration)
        };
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
                nodes[index + 1..].iter().map(move |right| {
                    let mut node_ids = [left.node_id, right.node_id];
                    node_ids.sort_unstable();
                    let generation =
                        if left.role == DrbdRole::Consumer || right.role == DrbdRole::Consumer {
                            consumer.unwrap().generation
                        } else {
                            0
                        };
                    DrbdPeer {
                        node_ids,
                        credential: drbd_pin(disk.intended.uid, node_ids, generation, version),
                    }
                })
            })
            .collect();
        let topology = Replication {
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
        };
        if register {
            let mut assignment = disk.clone();
            assignment.intended.attachment = consumer.cloned();
            register_drbd_pins(&*self.0.meta, &assignment, &topology.resource).await;
        }
        Ok(topology)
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
        excluded: &[cv_storage::model::NodeBoot],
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
                    .filter(|member| !excluded.iter().any(|node| node.node_id == member.node_id))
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
        Ok(WrappedDek { key_version: format!("projects/{PROJECT}/regions/global/kms/key-rings/platform-managed/keys/envelope/versions/1"), ciphertext: format!("wrapped-{}", binding.disk_uid) })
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
        let node = &scope.writer.node.node_id;
        if host.primary.remove(node) {
            host.isolated_primaries.insert(node.clone());
        }
        if host.serving_exports.get(&scope.disk_uid) == Some(node) {
            host.serving_exports.remove(&scope.disk_uid);
        }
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
        meta: f.meta.clone(),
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
                    meta_grants: Vec::new(),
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
