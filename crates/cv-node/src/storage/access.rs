//! DRBD source selection and peer fences under the storage agent access lock.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
    process::Command,
};

use cv_storage::{
    fabric::{DrbdObservation, DrbdWriter},
    model::DiskUid,
};
use cv_storage_model::{DrbdResource, DrbdRole};
use serde::{Deserialize, Serialize};
use tonic::Status;
use uuid::Uuid;

use super::{drbd::Drbd, host_command, load_json, persist_json};

fn seed_path(drbd: &Drbd, uid: DiskUid) -> PathBuf {
    drbd.state_dir.join(format!("drbd-source-{uid}.json"))
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum SeedRecord {
    Attempt {
        source: u8,
        initial: DrbdObservation,
    },
    Legacy(u8),
}

impl SeedRecord {
    fn source(&self) -> u8 {
        match self {
            Self::Attempt { source, .. } | Self::Legacy(source) => *source,
        }
    }
}

#[derive(Deserialize, Serialize)]
struct RemovedPeers {
    boot: Uuid,
    #[serde(default)]
    nodes: BTreeSet<u8>,
    #[serde(default)]
    proofs: BTreeMap<u8, OriginalPeer>,
}

#[derive(Deserialize, Serialize)]
struct OriginalPeer {
    writer: DrbdWriter,
    state: DrbdObservation,
}

fn excluded_path(drbd: &Drbd, uid: DiskUid) -> PathBuf {
    drbd.state_dir.join(format!("drbd-peer-fence-{uid}.json"))
}

#[allow(clippy::result_large_err)]
fn boot_id() -> Result<Uuid, Status> {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .ok_or_else(unverified)
}

#[allow(clippy::result_large_err)]
pub(super) fn after_peer_fence(
    drbd: &Drbd,
    resource: &DrbdResource,
    uid: DiskUid,
) -> Result<Option<DrbdObservation>, Status> {
    let Some(removed) = load_json::<RemovedPeers>(&excluded_path(drbd, uid))? else {
        return Ok(None);
    };
    if removed.boot != boot_id()? || removed.nodes.is_empty() {
        return Ok(None);
    }
    let local = drbd.local(resource)?;
    let expected: BTreeSet<_> = resource
        .nodes
        .iter()
        .filter(|node| node.node_id != local.node_id && !removed.nodes.contains(&node.node_id))
        .map(|node| node.node_id)
        .collect();
    Ok(drbd.inspect(resource, uid)?.filter(|state| {
        state
            .peers
            .iter()
            .map(|peer| peer.node_id)
            .collect::<BTreeSet<_>>()
            == expected
            && resource
                .nodes
                .iter()
                .filter(|node| expected.contains(&node.node_id) && node.role != DrbdRole::Consumer)
                .all(|node| {
                    state.peers.iter().any(|peer| {
                        peer.node_id == node.node_id
                            && peer.connected
                            && peer.disk_state
                                == match node.role {
                                    DrbdRole::Diskful => "UpToDate",
                                    DrbdRole::Tiebreaker => "Diskless",
                                    DrbdRole::Consumer => unreachable!(),
                                }
                    })
                })
    }))
}

#[allow(clippy::result_large_err)]
pub(super) fn seed_observed(
    drbd: &Drbd,
    resource: &DrbdResource,
    uid: DiskUid,
) -> Result<Option<DrbdObservation>, Status> {
    let local = drbd.local(resource)?;
    if load_json::<SeedRecord>(&seed_path(drbd, uid))?
        .is_none_or(|record| record.source() != local.node_id)
    {
        return Ok(None);
    }
    Ok(drbd
        .configured(resource, uid)?
        .filter(|state| state.local_disk_state == "UpToDate"))
}

#[allow(clippy::result_large_err)]
pub(super) fn seed(drbd: &Drbd, resource: &DrbdResource, uid: DiskUid) -> Result<(), Status> {
    let local = drbd.local(resource)?;
    let marker = seed_path(drbd, uid);
    let state = drbd.configured(resource, uid)?.ok_or_else(unverified)?;
    if local.role != DrbdRole::Diskful
        || load_json::<bool>(&drbd.state_dir.join(format!("drbd-md-{uid}.json")))? != Some(true)
        || state.primary
        || state.local_disk_state != "Inconsistent"
        || resource
            .nodes
            .iter()
            .filter(|peer| peer.node_id != local.node_id)
            .any(|peer| {
                peer.role == DrbdRole::Consumer
                    || !state.peers.iter().any(|seen| {
                        seen.node_id == peer.node_id
                            && seen.connected
                            && !seen.primary
                            && (peer.role != DrbdRole::Diskful || seen.generation.is_some())
                            && seen.disk_state
                                == match peer.role {
                                    DrbdRole::Diskful => "Inconsistent",
                                    DrbdRole::Tiebreaker => "Diskless",
                                    DrbdRole::Consumer => unreachable!(),
                                }
                    })
            })
    {
        return Err(unverified());
    }
    match load_json::<SeedRecord>(&marker)? {
        None => persist_json(
            &marker,
            &SeedRecord::Attempt {
                source: local.node_id,
                initial: state,
            },
        )?,
        // The connected replicas still report their exact pre-selection data
        // generations and inconsistent state. A successful selection changes
        // both the source generation and its disk state.
        Some(SeedRecord::Attempt { source, initial })
            if source == local.node_id && initial == state => {}
        Some(_) => return Err(unverified()),
    }
    host_command(
        Command::new("drbdsetup").args([
            "new-current-uuid",
            &resource.volumes[0].minor.to_string(),
            "--force-resync",
        ]),
        "could not select the initial DRBD source",
    )?;
    Ok(())
}

#[allow(clippy::result_large_err)]
pub(super) fn excluded(
    drbd: &Drbd,
    resource: &DrbdResource,
    uid: DiskUid,
    peer_id: u8,
    writer: &DrbdWriter,
) -> Result<Option<(DrbdObservation, DrbdObservation)>, Status> {
    if drbd.local(resource)?.node_id == peer_id
        || !resource.nodes.iter().any(|node| node.node_id == peer_id)
    {
        return Err(unverified());
    }
    let boot = boot_id()?;
    let Some(removed) = load_json::<RemovedPeers>(&excluded_path(drbd, uid))?
        .filter(|removed| removed.boot == boot && removed.nodes.contains(&peer_id))
    else {
        return Ok(None);
    };
    let Some(original) = removed
        .proofs
        .get(&peer_id)
        .filter(|proof| &proof.writer == writer)
    else {
        return Ok(None);
    };
    Ok(drbd
        .inspect(resource, uid)?
        .filter(|state| state.peers.iter().all(|peer| peer.node_id != peer_id))
        .map(|state| (original.state.clone(), state)))
}

#[allow(clippy::result_large_err)]
pub(super) fn has_excluded_peer(drbd: &Drbd, uid: DiskUid, peer_id: u8) -> Result<bool, Status> {
    let current_boot = boot_id()?;
    Ok(load_json::<RemovedPeers>(&excluded_path(drbd, uid))?
        .is_some_and(|removed| removed.boot == current_boot && removed.nodes.contains(&peer_id)))
}

/// Re-establish a permanent member exclusion from its durable proof.
#[allow(clippy::result_large_err)]
pub(super) fn rebind_exclusion(
    drbd: &Drbd,
    previous: &DrbdResource,
    uid: DiskUid,
    peer_id: u8,
    state: Option<&DrbdObservation>,
) -> Result<(), Status> {
    let boot = boot_id()?;
    let path = excluded_path(drbd, uid);
    let removed = load_json::<RemovedPeers>(&path)?
        .filter(|removed| removed.boot != boot && removed.nodes.contains(&peer_id))
        .ok_or_else(unverified)?;
    let proof = removed
        .proofs
        .into_iter()
        .find_map(|(id, proof)| {
            (id == peer_id
                && proof.writer.attachment.is_none()
                && proof
                    .state
                    .peers
                    .iter()
                    .any(|peer| peer.node_id == peer_id && !peer.connected))
            .then_some(proof)
        })
        .ok_or_else(unverified)?;
    if state.is_some_and(|state| state.peers.iter().any(|peer| peer.node_id == peer_id)) {
        return exclude(drbd, previous, uid, peer_id, &proof.writer);
    }
    persist_json(
        &path,
        &RemovedPeers {
            boot,
            nodes: BTreeSet::from([peer_id]),
            proofs: BTreeMap::from([(peer_id, proof)]),
        },
    )
}

#[allow(clippy::result_large_err)]
pub(super) fn exclude(
    drbd: &Drbd,
    resource: &DrbdResource,
    uid: DiskUid,
    peer_id: u8,
    writer: &DrbdWriter,
) -> Result<(), Status> {
    let local = drbd.local(resource)?;
    let peer = resource
        .nodes
        .iter()
        .find(|node| node.node_id == peer_id && node.node_id != local.node_id)
        .ok_or_else(unverified)?;
    let boot = boot_id()?;
    let marker = excluded_path(drbd, uid);
    let mut removed = load_json::<RemovedPeers>(&marker)?
        .filter(|state| state.boot == boot)
        .unwrap_or(RemovedPeers {
            boot,
            nodes: BTreeSet::new(),
            proofs: BTreeMap::new(),
        });
    let before = drbd.inspect(resource, uid)?.ok_or_else(unverified)?;
    if !before.quorum
        || before.io_suspended
        || (peer.role == DrbdRole::Consumer && before.primary)
        || (peer.role != DrbdRole::Consumer
            && before
                .peers
                .iter()
                .any(|seen| seen.node_id == peer_id && seen.connected))
    {
        return Err(unverified());
    }
    if let Some(recorded) = removed.proofs.get_mut(&peer_id) {
        if recorded.writer.node == writer.node
            && recorded.writer.membership_revision == writer.membership_revision
            && recorded.writer.attachment.is_none()
            && writer.attachment.is_none()
            && recorded.writer.primary_epoch < writer.primary_epoch
            && before
                .peers
                .iter()
                .all(|endpoint| endpoint.node_id != peer_id)
        {
            recorded.writer = writer.clone();
            persist_json(&marker, &removed)?;
        }
    }
    if !removed
        .proofs
        .get(&peer_id)
        .is_some_and(|proof| &proof.writer == writer)
    {
        let original = drbd
            .configured(resource, uid)?
            .filter(|state| {
                state == &before && state.peers.iter().any(|seen| seen.node_id == peer_id)
            })
            .ok_or_else(unverified)?;
        removed.nodes.insert(peer_id);
        removed.proofs.insert(
            peer_id,
            OriginalPeer {
                writer: writer.clone(),
                state: original,
            },
        );
        persist_json(&marker, &removed)?;
    }
    if before.peers.iter().any(|seen| seen.node_id == peer_id) {
        let id = peer_id.to_string();
        if peer.role == DrbdRole::Consumer {
            host_command(
                Command::new("drbdsetup").args(["disconnect", &resource.name, &id]),
                "could not disconnect the fenced DRBD peer",
            )?;
        }
        host_command(
            Command::new("drbdsetup").args(["del-peer", &resource.name, &id]),
            "could not remove the fenced DRBD peer paths",
        )?;
    }
    let (_, after) = excluded(drbd, resource, uid, peer_id, writer)?.ok_or_else(unverified)?;
    if !after.quorum {
        return Err(unverified());
    }
    Ok(())
}

#[allow(clippy::result_large_err)]
pub(super) fn consumer_needs_reconciliation(
    drbd: &Drbd,
    uid: DiskUid,
    consumer: u8,
) -> Result<bool, Status> {
    Ok(load_json::<RemovedPeers>(&excluded_path(drbd, uid))?
        .is_some_and(|removed| removed.nodes.contains(&consumer)))
}

#[allow(clippy::result_large_err)]
pub(super) fn reconcile_consumer(
    drbd: &Drbd,
    resource: &DrbdResource,
    uid: DiskUid,
    consumer: u8,
    volumes: &super::lvm::ThinVolumes,
) -> Result<(), Status> {
    let file = excluded_path(drbd, uid);
    let mut removed = load_json::<RemovedPeers>(&file)?;
    if let Some(fence) = removed
        .as_ref()
        .filter(|fence| fence.nodes.contains(&consumer))
    {
        if fence
            .proofs
            .get(&consumer)
            .is_none_or(|proof| proof.writer.attachment.is_none())
        {
            return Err(unverified());
        }
        if drbd
            .inspect(resource, uid)?
            .is_some_and(|state| state.peers.iter().any(|peer| peer.node_id == consumer))
            && drbd.configured(resource, uid)?.is_none()
        {
            return Err(unverified());
        }
    }
    drbd.adjust(resource, uid, volumes, false)?;
    if let Some(fence) = removed.as_mut() {
        if fence.nodes.remove(&consumer) {
            fence.proofs.remove(&consumer);
            persist_json(&file, fence)?;
        }
    }
    Ok(())
}

fn unverified() -> Status {
    Status::failed_precondition("DRBD access postconditions are unverified")
}
