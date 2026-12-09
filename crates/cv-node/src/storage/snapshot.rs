//! Verify the capture origin and bind the kernel gates to the watchdog.

use cv_storage::{
    fabric::{StorageAction, StorageCommand, StorageObservation},
    snapshot::{BarrierRequest, CaptureReceipt, SubmissionGate},
};
use tonic::Status;

use super::{
    copy::PinnedBlock,
    host::LinuxHost,
    nvme,
    watchdog::{self, Device, Hold, Watchdog},
};

#[allow(clippy::result_large_err)]
impl LinuxHost {
    pub(super) fn snapshot_effect(
        &self,
        cmd: &StorageCommand,
    ) -> Result<Option<StorageObservation>, Status> {
        use StorageAction as A;
        use StorageObservation as O;
        let uid = cmd.binding.disk_uid;
        let state = match &cmd.action {
            A::InspectBarrier(request) => {
                return Ok(Some(
                    self.watchdog(cmd, request)?
                        .inspect(&request.barrier)?
                        .map_or(O::BarrierAbsent, O::Barrier),
                ));
            }
            A::HoldBarrier(request) => {
                let watchdog = self.watchdog(cmd, request)?;
                if let Some(state) = watchdog.inspect(&request.barrier)? {
                    state
                } else {
                    watchdog.hold(&request.barrier, self.capture_gate(cmd, request)?)?
                }
            }
            A::FinishBarrier { request, captures } => self
                .watchdog(cmd, request)?
                .decide(&request.barrier, Some(captures.clone()))?,
            A::AbortBarrier(request) => self
                .watchdog(cmd, request)?
                .decide(&request.barrier, None)?,
            A::CaptureSnapshot {
                barrier,
                volume,
                length_bytes,
            } => {
                if !barrier.matches(&cmd.binding)
                    || volume.disk_uid != uid
                    || volume.barrier_id != barrier.id
                    || watchdog::now()? >= barrier.deadline_unix_ms
                {
                    return Err(Status::failed_precondition(
                        "snapshot capture authority expired",
                    ));
                }
                let copy =
                    self.volumes
                        .capture(volume, &cmd.binding.recipient.node_id, *length_bytes)?;
                if watchdog::now()? >= barrier.deadline_unix_ms {
                    return Err(Status::failed_precondition(
                        "snapshot capture authority expired",
                    ));
                }
                return Ok(Some(O::SnapshotCaptured(CaptureReceipt {
                    barrier: barrier.clone(),
                    snapshot_uid: volume.snapshot_uid,
                    binding: cmd.binding.clone(),
                    copy,
                })));
            }
            A::RemoveSnapshot { volume, copy } => {
                if volume.disk_uid != uid {
                    return Err(Status::permission_denied(
                        "snapshot belongs to another disk",
                    ));
                }
                self.close_copy_source(volume, copy.as_ref())?;
                self.volumes.remove_copy(volume, copy.as_ref())?;
                return Ok(Some(O::SnapshotRemoved(volume.snapshot_uid)));
            }
            _ => return Ok(None),
        };
        Ok(Some(O::Barrier(state)))
    }

    fn watchdog(&self, cmd: &StorageCommand, request: &BarrierRequest) -> Result<Watchdog, Status> {
        if !request.barrier.matches(&cmd.binding) {
            return Err(Status::permission_denied(
                "incorrect snapshot barrier binding",
            ));
        }
        Watchdog::new(&self.state_dir, request.barrier.id)
    }

    fn capture_gate(&self, cmd: &StorageCommand, request: &BarrierRequest) -> Result<Hold, Status> {
        let uid = cmd.binding.disk_uid;
        let (raw, drbd) = match &request.resource {
            Some(resource) => {
                let state = self
                    .drbd
                    .configured(resource, uid)?
                    .filter(|state| {
                        state.quorum && !state.io_suspended && state.can_serve(resource)
                    })
                    .ok_or_else(unsafe_capture)?;
                if state.primary {
                    let path = self.drbd.device(resource, uid)?;
                    (
                        PinnedBlock::open(&path, false)?,
                        Some((resource.name.clone(), resource.volumes[0].minor)),
                    )
                } else {
                    if request.gate != SubmissionGate::Detached {
                        return Err(unsafe_capture());
                    }
                    let local = request
                        .local
                        .as_ref()
                        .filter(|volume| volume.disk_uid == uid)
                        .ok_or_else(unsafe_capture)?;
                    (
                        self.volumes
                            .pin_backing(&local.volume, &local.pool_id, uid)?,
                        None,
                    )
                }
            }
            None => {
                let local = request
                    .local
                    .as_ref()
                    .filter(|volume| volume.disk_uid == uid)
                    .ok_or_else(unsafe_capture)?;
                let raw = self
                    .volumes
                    .pin_backing(&local.volume, &local.pool_id, uid)?;
                (raw, None)
            }
        };
        let offset = super::crypt::Crypt::data_offset(&raw.descriptor_path(), request.luks_uuid)?;
        let bytes = offset
            .checked_add(request.visible_bytes)
            .filter(|bytes| {
                *bytes <= raw.bytes
                    && request.visible_bytes.is_multiple_of(4096)
                    && request.visible_bytes != 0
            })
            .ok_or_else(unsafe_capture)?;
        let gate = match request.gate {
            SubmissionGate::Detached => {
                self.target.verify_inaccessible(uid)?;
                None
            }
            SubmissionGate::Nvme => {
                let path = nvme::mapper_path(uid);
                let uuid = nvme::mapper_name(uid);
                let gate = PinnedBlock::dm(&path, &uuid, false)?;
                if nvme::mapper_table(uid)? != nvme::mapping_table(raw.bytes, Some(&raw.path))? {
                    return Err(unsafe_capture());
                }
                Some(device(gate))
            }
            SubmissionGate::Diskless { luks_uuid } => {
                let path = self
                    .existing_mapping(&cmd.binding)?
                    .ok_or_else(unsafe_capture)?
                    .device;
                let name = super::crypt::Crypt::name(uid);
                let gate = PinnedBlock::dm(
                    &path,
                    &format!("CRYPT-LUKS2-{}-{name}", luks_uuid.simple()),
                    false,
                )?;
                gate.verify_slave(&raw)?;
                Some(device(gate))
            }
        };
        Ok(Hold {
            bytes,
            raw: device(raw),
            gate,
            drbd,
            snapshot_uid: request.snapshot_uid,
            replicas: request.replicas.clone(),
        })
    }
}

fn device(block: PinnedBlock) -> Device {
    Device {
        path: block.path,
        number: block.number,
        dm_uuid: block.uuid,
    }
}

fn unsafe_capture() -> Status {
    Status::failed_precondition("capture requires a verified block submission gate")
}
