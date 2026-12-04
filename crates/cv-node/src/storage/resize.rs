//! Kernel postconditions for finish-forward online growth.

use std::process::Command;

use cv_storage::{
    fabric::{BackingGrow, DrbdGrow},
    model::DiskUid,
};
use cv_storage_model::{DrbdResource, DrbdRole};
use tonic::Status;

use super::{crypt::block_bytes, drbd::Drbd, host_command, lvm::ThinVolumes};

#[allow(clippy::result_large_err)]
pub(super) fn healthy_backing(
    volumes: &ThinVolumes,
    drbd: &Drbd,
    grow: &BackingGrow,
    uid: DiskUid,
) -> Result<bool, Status> {
    Ok(
        volumes.healthy_for_grow(&grow.target, uid, grow.previous_bytes)?
            && match &grow.drbd {
                Some(resource) => healthy_drbd(drbd, resource, uid)?,
                None => true,
            },
    )
}

#[allow(clippy::result_large_err)]
fn healthy_drbd(drbd: &Drbd, resource: &DrbdResource, uid: DiskUid) -> Result<bool, Status> {
    let local = drbd.local(resource)?;
    let Some(state) = drbd.configured(resource, uid)? else {
        return Ok(false);
    };
    Ok(local.role == DrbdRole::Diskful
        && state.local_disk_state == "UpToDate"
        && state.quorum
        && !state.io_suspended
        && resource
            .nodes
            .iter()
            .filter(|node| node.node_id != local.node_id)
            .all(|node| {
                state.peers.iter().any(|peer| {
                    peer.node_id == node.node_id
                        && peer.connected
                        && match node.role {
                            DrbdRole::Diskful => peer.disk_state == "UpToDate",
                            DrbdRole::Consumer | DrbdRole::Tiebreaker => {
                                peer.disk_state == "Diskless"
                            }
                        }
                })
            }))
}

#[allow(clippy::result_large_err)]
pub(super) fn drbd_size(drbd: &Drbd, grow: &DrbdGrow, uid: DiskUid) -> Result<Option<u64>, Status> {
    if !healthy_drbd(drbd, &grow.resource, uid)? {
        return Ok(None);
    }
    Ok(Some(block_bytes(&drbd.device(&grow.resource, uid)?)?))
}

#[allow(clippy::result_large_err)]
pub(super) fn grow_drbd(drbd: &Drbd, grow: &DrbdGrow, uid: DiskUid) -> Result<(), Status> {
    let size = drbd_size(drbd, grow, uid)?
        .ok_or_else(|| Status::failed_precondition("DRBD peers must be healthy before resize"))?;
    if grow.size_bytes == 0 || !grow.size_bytes.is_multiple_of(512) || size > grow.size_bytes {
        return Err(Status::failed_precondition("invalid DRBD growth geometry"));
    }
    if grow.initiate && size < grow.size_bytes {
        host_command(
            Command::new("drbdsetup")
                .arg("resize")
                .arg(grow.resource.volumes[0].minor.to_string())
                .arg("--size")
                .arg((grow.size_bytes / 512).to_string()),
            "could not grow DRBD volume",
        )?;
    }
    Ok(())
}
