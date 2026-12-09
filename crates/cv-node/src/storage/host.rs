//! Linux storage host implementation shared by local and fabric dispatch.

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use cv_kms::WrappedDek;
use cv_storage::{
    fabric::{
        remaining, AttachmentPath, CommandBinding, CryptVolume, GrowMapping, MapRequest,
        MappedDisk, StorageAction, StorageCommand, StorageObservation, TargetChange,
    },
    keys::{KeyClient, KeyPurpose, KeyRequest},
    model::{DiskUid, IoLimits},
};
use cv_storage_model::{DrbdResource, DrbdRole};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tonic::Status;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{
    access,
    commands::StorageHost,
    crypt::{block_bytes, block_number, Crypt},
    drbd::{CredentialFingerprint, Drbd},
    load_json,
    lvm::ThinVolumes,
    nvme::{Initiator, Target},
    persist_json, resize, HostDeadline,
};

#[tonic::async_trait]
pub trait NodeKeys: Send + Sync {
    async fn release(
        &self,
        request: &KeyRequest,
        deadline_unix_ms: u64,
    ) -> Result<Zeroizing<[u8; 32]>, Status>;
}

#[tonic::async_trait]
impl NodeKeys for KeyClient {
    async fn release(
        &self,
        request: &KeyRequest,
        deadline_unix_ms: u64,
    ) -> Result<Zeroizing<[u8; 32]>, Status> {
        self.release(request, remaining(deadline_unix_ms)?).await
    }
}

/// Workload adapters supply the VM device and limiter mechanisms. They return an observation after inspecting their
/// respective owned objects, including after a process restart.
#[tonic::async_trait]
pub trait Workloads: Send + Sync {
    async fn observe(
        &self,
        command: &StorageCommand,
        disk: Option<&MappedDisk>,
        deadline: HostDeadline,
    ) -> Result<Option<StorageObservation>, Status>;
    async fn apply(
        &self,
        command: &StorageCommand,
        disk: Option<&MappedDisk>,
        deadline: HostDeadline,
    ) -> Result<(), Status>;

    /// Verify the applied limiter for this exact mapping before VM presentation.
    async fn limits(&self, disk: &MappedDisk, deadline: HostDeadline) -> Result<IoLimits, Status>;
}

pub struct LinuxStorage {
    inner: Arc<LinuxHost>,
}

pub(super) struct LinuxHost {
    #[cfg(test)]
    test_root: Option<PathBuf>,
    kernel: Mutex<()>,
    pub(super) state_dir: PathBuf,
    pub(super) volumes: ThinVolumes,
    pub(super) drbd: Drbd,
    pub(super) target: Target,
    initiator: Initiator,
    crypt: Crypt,
    keys: Arc<dyn NodeKeys>,
    workloads: Arc<dyn Workloads>,
}

#[derive(Deserialize, Serialize)]
struct Mapping {
    request_digest: [u8; 32],
    path: PathBuf,
    luks_uuid: Uuid,
    envelope: WrappedDek,
    visible_bytes: u64,
    host_nqn: Option<String>,
    binding: CommandBinding,
}

impl LinuxStorage {
    pub fn new(
        state_dir: PathBuf,
        volumes: ThinVolumes,
        drbd: Drbd,
        target: Target,
        initiator: Initiator,
        keys: Arc<dyn NodeKeys>,
        workloads: Arc<dyn Workloads>,
    ) -> Self {
        let crypt = Crypt::new(state_dir.clone());
        Self {
            inner: Arc::new(LinuxHost {
                #[cfg(test)]
                test_root: None,
                kernel: Mutex::new(()),
                state_dir,
                volumes,
                drbd,
                target,
                initiator,
                crypt,
                keys,
                workloads,
            }),
        }
    }
}

impl LinuxStorage {
    async fn blocking<T: Send + 'static>(
        &self,
        deadline: HostDeadline,
        action: impl FnOnce(&LinuxHost) -> Result<T, Status> + Send + 'static,
    ) -> Result<T, Status> {
        let host = self.inner.clone();
        deadline
            .run(async move {
                tokio::task::spawn_blocking(move || {
                    // A kernel syscall already in flight may outlive the RPC.
                    // Reconciliation waits for it before admitting another mutation.
                    let _kernel = host.kernel.lock().map_err(|_| uncertain())?;
                    #[cfg(test)]
                    if let Some(root) = host.test_root.clone() {
                        return super::test_host::with_root(root, || {
                            deadline.with_sync(|| action(&host))
                        });
                    }
                    deadline.with_sync(|| action(&host))
                })
                .await
                .map_err(|_| uncertain())?
            })
            .await
    }
}

#[tonic::async_trait]
impl StorageHost for LinuxStorage {
    async fn validate_drbd(
        &self,
        candidate: &DrbdResource,
        deadline: HostDeadline,
    ) -> Result<(), Status> {
        let candidate = candidate.clone();
        self.blocking(deadline, move |host| host.drbd.validate(&candidate))
            .await
    }

    async fn drbd_peer_credentials(
        &self,
        command: &StorageCommand,
        deadline: HostDeadline,
    ) -> Result<BTreeSet<CredentialFingerprint>, Status> {
        let command = command.clone();
        self.blocking(deadline, move |host| match &command.action {
            StorageAction::ConfigureDrbdConsumer {
                resource,
                consumer_id,
                ..
            } => host
                .drbd
                .candidate_peer_credentials(resource, &command.binding, *consumer_id),
            StorageAction::ExcludeDrbd {
                resource,
                peer_id,
                writer,
            } => super::access::exclusion_credentials(
                &host.drbd,
                resource,
                command.binding.disk_uid,
                *peer_id,
                writer,
            ),
            _ => Ok(BTreeSet::new()),
        })
        .await
    }

    async fn observe(
        &self,
        command: &StorageCommand,
        deadline: HostDeadline,
    ) -> Result<Option<StorageObservation>, Status> {
        let purpose = match command.action {
            StorageAction::Format { .. } => Some(KeyPurpose::Format),
            StorageAction::Map(_) => Some(KeyPurpose::Attach),
            _ => None,
        };
        let key = if let Some(purpose) = purpose {
            Some(deadline.run(self.inner.key(command, purpose)).await?)
        } else {
            None
        };
        let owned = command.clone();
        let result = self
            .blocking(deadline, move |host| host.inspect(&owned, key.as_deref()))
            .await?;
        match result {
            Observation::Node(observed) => Ok(observed),
            Observation::Workload(disk) => {
                self.verify_presentation_limits(command, disk.as_ref(), deadline)
                    .await?;
                deadline
                    .run(
                        self.inner
                            .workloads
                            .observe(command, disk.as_ref(), deadline),
                    )
                    .await
            }
        }
    }

    async fn apply(&self, command: &StorageCommand, deadline: HostDeadline) -> Result<(), Status> {
        self.apply_with_observation(command, deadline)
            .await
            .map(|_| ())
    }

    async fn apply_with_observation(
        &self,
        command: &StorageCommand,
        deadline: HostDeadline,
    ) -> Result<Option<StorageObservation>, Status> {
        let key = match command.action {
            StorageAction::Format { .. } => Some(
                deadline
                    .run(self.inner.key(command, KeyPurpose::Format))
                    .await?,
            ),
            StorageAction::Map(_) => Some(
                deadline
                    .run(self.inner.key(command, KeyPurpose::Attach))
                    .await?,
            ),
            StorageAction::ReadCopy(ref request) if request.luks_uuid.is_some() => Some(
                deadline
                    .run(self.inner.key(command, KeyPurpose::CloneSource))
                    .await?,
            ),
            StorageAction::WriteCopy(ref request) if request.destination.is_clone() => Some(
                deadline
                    .run(self.inner.key(command, KeyPurpose::CloneDestination))
                    .await?,
            ),
            _ => None,
        };
        let owned = command.clone();
        let (result, observed) = self
            .blocking(deadline, move |host| {
                if let Some(observed) = host.snapshot_effect(&owned)? {
                    return Ok((Convergence::Node, Some(observed)));
                }
                if let Some(observed) = host.copy_effect(&owned, key.as_deref())? {
                    return Ok((Convergence::Node, Some(observed)));
                }
                let result = host.converge(&owned, key.as_deref())?;
                let observed = if let StorageAction::Map(request) = &owned.action {
                    // Convergence just verified the released key and persisted
                    // this mapping. Recheck its live path without another unlock.
                    host.mapped(&owned.binding, request, |_| Ok(()))?
                        .map(StorageObservation::Mapped)
                } else {
                    None
                };
                Ok((result, observed))
            })
            .await?;
        if let Convergence::Workload(disk) = result {
            self.verify_presentation_limits(command, disk.as_ref(), deadline)
                .await?;
            if let StorageAction::NotifyResize { visible_bytes, .. } = command.action {
                if disk
                    .as_ref()
                    .is_none_or(|mapped| mapped.visible_bytes != visible_bytes)
                {
                    return Err(Status::failed_precondition(
                        "LUKS geometry has not converged",
                    ));
                }
            }
            deadline
                .run(self.inner.workloads.apply(command, disk.as_ref(), deadline))
                .await?;
        }
        Ok(observed)
    }
}

impl LinuxStorage {
    async fn verify_presentation_limits(
        &self,
        command: &StorageCommand,
        disk: Option<&MappedDisk>,
        deadline: HostDeadline,
    ) -> Result<(), Status> {
        if let StorageAction::PresentVm { limits, .. } = command.action {
            let disk = disk.ok_or_else(uncertain)?;
            if deadline
                .run(self.inner.workloads.limits(disk, deadline))
                .await?
                != limits
            {
                return Err(Status::failed_precondition(
                    "VM device limiter has not converged",
                ));
            }
        }
        Ok(())
    }
}

enum Observation {
    Node(Option<StorageObservation>),
    Workload(Option<MappedDisk>),
}

enum Convergence {
    Node,
    Workload(Option<MappedDisk>),
}

#[allow(clippy::result_large_err)]
impl LinuxHost {
    async fn key(
        &self,
        cmd: &StorageCommand,
        purpose: KeyPurpose,
    ) -> Result<Zeroizing<[u8; 32]>, Status> {
        self.keys
            .release(
                &KeyRequest {
                    operation: cmd.operation.clone(),
                    step: cmd.step.clone(),
                    binding: cmd.binding.clone(),
                    purpose,
                },
                cmd.deadline_unix_ms,
            )
            .await
    }

    fn mapping_path(&self, uid: DiskUid) -> PathBuf {
        self.state_dir.join(format!("mapping-{uid}.json"))
    }

    fn inspect(&self, cmd: &StorageCommand, key: Option<&[u8; 32]>) -> Result<Observation, Status> {
        use StorageAction::*;
        use StorageObservation as O;
        let uid = cmd.binding.disk_uid;
        let observed = match &cmd.action {
            Inspect { volume_group } => {
                Some(O::OwnedBacking(self.volumes.inspect(volume_group, uid)?))
            }
            PrepareBacking(spec) | ResizeBacking(spec) => self
                .volumes
                .prepared(spec, uid)?
                .then_some(O::OwnedBacking(Some(spec.size_bytes))),
            PrepareQualifiedBacking { pool_id, volume } => {
                self.volumes.verify_qualified(pool_id, volume, uid)?;
                self.volumes
                    .prepared(volume, uid)?
                    .then_some(O::OwnedBacking(Some(volume.size_bytes)))
            }
            RemoveQualifiedBacking { pool_id, volume } => {
                self.volumes.verify_qualified(pool_id, volume, uid)?;
                self.volumes
                    .removed(volume, uid)?
                    .then_some(O::OwnedBacking(None))
            }
            GrowBacking(grow) => self
                .volumes
                .prepared(&grow.target, uid)?
                .then_some(O::OwnedBacking(Some(grow.target.size_bytes))),
            CheckGrow(grow) => resize::healthy_backing(&self.volumes, &self.drbd, grow, uid)?
                .then_some(O::GrowHealthy),
            ResizeDrbd(grow) => resize::drbd_size(&self.drbd, grow, uid)?
                .filter(|size| *size == grow.size_bytes)
                .map(O::DrbdGeometry),
            RemoveBacking(spec) => self
                .volumes
                .removed(spec, uid)?
                .then_some(O::OwnedBacking(None)),
            InitializeDrbd(resource) | AdjustDrbd(resource) => {
                self.drbd.configured(resource, uid)?.map(O::Drbd)
            }
            RepairDrbd {
                resource,
                retired_id,
                replacement_id,
                ..
            } => self
                .drbd
                .replacement_observed(resource, uid, *retired_id, *replacement_id)?
                .map(O::Drbd),
            InspectDrbd(resource) => Some(O::Drbd(self.drbd.inspect(resource, uid)?.ok_or_else(
                || {
                    cv_storage::fabric::wire::StorageFailureReason::DrbdResourceAbsent
                        .status("DRBD resource is stopped")
                },
            )?)),
            VerifyQuorumLoss(resource) => self
                .drbd
                .configured(resource, uid)?
                .filter(|state| !state.quorum && !state.io_suspended)
                .map(O::Drbd),
            SeedDrbd(resource) => access::seed_observed(&self.drbd, resource, uid)?.map(O::Drbd),
            ExcludeDrbd {
                resource,
                writer,
                peer_id,
            } => access::excluded(&self.drbd, resource, uid, *peer_id, writer)?.map(
                |(original, state)| O::DrbdExcluded {
                    writer: writer.clone(),
                    original,
                    state,
                },
            ),
            ConfigureDrbdConsumer {
                resource,
                consumer_id,
                ..
            } => {
                if access::consumer_needs_reconciliation(&self.drbd, uid, *consumer_id)? {
                    None
                } else {
                    self.drbd.configured(resource, uid)?.map(O::Drbd)
                }
            }
            RetireDrbdWriter {
                resource,
                writer,
                luks_uuid,
            } => {
                self.target.verify_inaccessible(uid)?;
                if Crypt::absent(uid, *luks_uuid)? {
                    self.drbd
                        .inspect(resource, uid)?
                        .filter(|state| {
                            !state.primary
                                && (writer.attachment.is_some()
                                    || (!state.quorum
                                        && !state.io_suspended
                                        && state.peers.iter().all(|peer| !peer.connected)))
                        })
                        .map(|state| O::DrbdWriterRetired {
                            writer: writer.clone(),
                            state,
                        })
                } else {
                    None
                }
            }
            Promote(resource) => {
                self.drbd.verify_promotion_pin(resource, &cmd.binding)?;
                if self.drbd.can_serve(resource, uid, true)? {
                    self.drbd
                        .inspect(resource, uid)?
                        .filter(|status| status.primary && status.can_serve(resource))
                        .map(O::Drbd)
                } else {
                    None
                }
            }
            Demote(resource) => {
                self.target.verify_inaccessible(uid)?;
                self.drbd
                    .inspect(resource, uid)?
                    .filter(|status| !status.primary)
                    .map(O::Drbd)
            }
            RemoveDrbd(resource) => self
                .drbd
                .inspect(resource, uid)?
                .is_none()
                .then_some(O::DrbdAbsent),
            Fence(_) | Export(_) | FencePath { .. } | ExportPath { .. } | ResizeExport(_) => {
                let (change, generation, fence) =
                    cmd.action.target(&cmd.binding).ok_or_else(uncertain)?;
                let mut binding = cmd.binding.clone();
                binding.attachment_generation = generation;
                self.verify_target_source(change, uid, fence)?;
                if matches!(cmd.action, ResizeExport(_)) {
                    self.target.verify_resize(change, &binding)?;
                }
                self.target.observed(change, &binding, fence)?
            }
            Format {
                volume,
                drbd_resource,
            } => {
                self.verify_format_device(uid, volume, drbd_resource.as_ref())?;
                self.crypt
                    .formatted(uid, volume, key.ok_or_else(uncertain)?)?
                    .then_some(O::Formatted {
                        luks_uuid: volume.luks_uuid,
                    })
            }
            Map(request) => self
                .mapped(&cmd.binding, request, |device| {
                    Crypt::verify_released_key(
                        device,
                        request.luks_uuid,
                        key.ok_or_else(uncertain)?,
                    )
                })?
                .map(O::Mapped),
            Resize(request) => self
                .mapped(&cmd.binding, request, |_| Ok(()))?
                .map(O::Mapped),
            ReconnectGrowNvme(grow) => {
                let paths = self.checked_grow_nvme(&cmd.binding, grow)?;
                self.initiator
                    .inspect(paths, uid)?
                    .map(|path| self.reconnected(&cmd.binding, grow, &path))
                    .transpose()?
                    .flatten()
                    .map(O::Mapped)
            }
            GrowMapping(grow) => {
                if self.grow_source(&cmd.binding, grow)?.is_some() {
                    self.mapped(&cmd.binding, &grow.mapping, |_| Ok(()))?
                        .map(O::Mapped)
                } else {
                    None
                }
            }
            Unmap(request) => {
                let disconnected = match &request.path {
                    AttachmentPath::NvmeTcp(paths) => self.initiator.disconnected(paths, uid)?,
                    AttachmentPath::DrbdDiskless(_) => true,
                };
                (disconnected && Crypt::absent(uid, request.luks_uuid)?).then_some(O::Unmapped)
            }
            DisconnectNvme {
                paths,
                endpoints,
                luks_uuid,
            } => self
                .initiator
                .endpoints_disconnected(paths, uid, endpoints, |device| {
                    Crypt::inspect(uid, device, *luks_uuid).map(|_| ())
                })?
                .then_some(O::NvmeDisconnected),
            Measure => {
                let disk = self.existing_mapping(&cmd.binding)?.ok_or_else(uncertain)?;
                Some(measure(&disk.device)?)
            }
            SetLimits(_) => {
                return Ok(match self.existing_mapping(&cmd.binding)? {
                    Some(disk) => Observation::Workload(Some(disk)),
                    None => Observation::Node(None),
                });
            }
            PresentVm { .. } | NotifyResize { .. } | MeasureQos => {
                return Ok(Observation::Workload(Some(
                    self.existing_mapping(&cmd.binding)?.ok_or_else(uncertain)?,
                )))
            }
            InspectBarrier(_) => self.snapshot_effect(cmd)?,
            HoldBarrier(_)
            | FinishBarrier { .. }
            | AbortBarrier(_)
            | CaptureSnapshot { .. }
            | RemoveSnapshot { .. }
            | ReadCopy(_)
            | WriteCopy(_)
            | SealCopy { .. }
            | CloseCopySource(_)
            | CloseClone { .. } => None,
            ObserveOnline(_) => return Err(uncertain()),
            Retire => {
                self.target.verify_inaccessible(uid)?;
                Some(O::Retired)
            }
            Exclude { .. } | WithdrawVm { .. } => return Ok(Observation::Workload(None)),
        };
        Ok(Observation::Node(observed))
    }

    fn converge(
        &self,
        cmd: &StorageCommand,
        key: Option<&[u8; 32]>,
    ) -> Result<Convergence, Status> {
        use StorageAction::*;
        let uid = cmd.binding.disk_uid;
        match &cmd.action {
            Inspect { .. } | InspectDrbd(_) | VerifyQuorumLoss(_) | CheckGrow(_) | Measure => {}
            ResizeDrbd(grow) => resize::grow_drbd(&self.drbd, grow, uid)?,
            PrepareBacking(spec) => self.volumes.prepare(spec, uid)?,
            RemoveBacking(spec) => self.volumes.remove(spec, uid)?,
            PrepareQualifiedBacking { pool_id, volume } => {
                self.volumes.verify_qualified(pool_id, volume, uid)?;
                self.volumes.prepare(volume, uid)?;
            }
            RemoveQualifiedBacking { pool_id, volume } => {
                self.volumes.verify_qualified(pool_id, volume, uid)?;
                self.volumes.remove(volume, uid)?;
            }
            ResizeBacking(spec) => self.volumes.grow(spec, uid)?,
            GrowBacking(grow) => {
                if !resize::healthy_backing(&self.volumes, &self.drbd, grow, uid)? {
                    return Err(Status::failed_precondition(
                        "Storage replicas must be healthy before growth",
                    ));
                }
                self.volumes.grow(&grow.target, uid)?;
            }
            InitializeDrbd(resource) | AdjustDrbd(resource) => self.drbd.adjust(
                resource,
                &cmd.binding,
                &self.volumes,
                matches!(cmd.action, InitializeDrbd(_)),
            )?,
            RepairDrbd {
                resource,
                previous,
                retired_id,
                replacement_id,
            } => {
                self.drbd.replace(
                    resource,
                    previous,
                    &cmd.binding,
                    &self.volumes,
                    (*retired_id, *replacement_id),
                )?;
            }
            SeedDrbd(resource) => {
                self.target.verify_inaccessible(uid)?;
                access::seed(&self.drbd, resource, uid)?;
            }
            ExcludeDrbd {
                resource,
                writer,
                peer_id,
            } => access::exclude(&self.drbd, resource, uid, *peer_id, writer)?,
            ConfigureDrbdConsumer {
                resource,
                consumer_id,
                ..
            } => access::reconcile_consumer(
                &self.drbd,
                resource,
                &cmd.binding,
                *consumer_id,
                &self.volumes,
            )?,
            Promote(resource) => self.drbd.promote(resource, &cmd.binding)?,
            Demote(resource) => {
                self.target.verify_inaccessible(uid)?;
                self.drbd.demote(resource, uid)?;
            }
            RetireDrbdWriter {
                resource,
                writer,
                luks_uuid,
            } => {
                self.target.verify_inaccessible(uid)?;
                if writer.attachment.is_none() && Crypt::absent(uid, *luks_uuid)? {
                    self.drbd.disconnect_retired_writer(resource, uid)?;
                }
            }
            RemoveDrbd(resource) => self.drbd.remove(resource, uid)?,
            Fence(_) | Export(_) | FencePath { .. } | ExportPath { .. } | ResizeExport(_) => {
                let (change, generation, fence) =
                    cmd.action.target(&cmd.binding).ok_or_else(uncertain)?;
                let mut binding = cmd.binding.clone();
                binding.attachment_generation = generation;
                if matches!(cmd.action, ResizeExport(_)) {
                    self.target.verify_resize(change, &binding)?;
                }
                self.verify_target_source(change, uid, fence)?;
                self.target.apply(change, &binding, fence, || {
                    self.verify_target_source(change, uid, fence)
                })?;
            }
            Format {
                volume,
                drbd_resource,
            } => {
                self.verify_format_device(uid, volume, drbd_resource.as_ref())?;
                let pin = if drbd_resource.is_some() {
                    super::copy::PinnedBlock::identity(&volume.device)?
                } else {
                    self.volumes.pin_owned(&volume.device, uid)?
                };
                pin.verify_path()?;
                self.verify_format_device(uid, volume, drbd_resource.as_ref())?;
                self.crypt.format_on(
                    uid,
                    volume,
                    &pin.descriptor_path(),
                    key.ok_or_else(uncertain)?,
                )?;
            }
            Map(request) => {
                self.check_mapping_change(&cmd.binding, request)?;
                if let AttachmentPath::NvmeTcp(paths) = &request.path {
                    if let Some(record) = load_json::<Mapping>(&self.mapping_path(uid))? {
                        if record.binding.attachment_generation < cmd.binding.attachment_generation
                            && record.host_nqn.as_deref() == Some(&paths.host_nqn)
                        {
                            return Err(Status::failed_precondition(
                                "NVMe attachment reused its host identity",
                            ));
                        }
                    }
                }
                let mapping_open = !Crypt::absent(uid, request.luks_uuid)?;
                let device = match &request.path {
                    AttachmentPath::NvmeTcp(paths) if mapping_open => {
                        self.initiator.connect_preserving(paths, uid, |device| {
                            Crypt::inspect(uid, device, request.luks_uuid)?
                                .ok_or_else(uncertain)?;
                            Ok(())
                        })?
                    }
                    _ => self
                        .data_path(uid, &request.path, true)?
                        .ok_or_else(uncertain)?,
                };
                let unlocked = || {
                    let key = key.ok_or_else(uncertain)?;
                    if mapping_open {
                        Crypt::verify_released_key(&device, request.luks_uuid, key)?;
                    } else {
                        Crypt::open(uid, &device, request.luks_uuid, key)?;
                    }
                    Crypt::inspect(uid, &device, request.luks_uuid)?
                        .filter(|(_, visible)| *visible == request.visible_bytes)
                        .ok_or_else(|| {
                            Status::failed_precondition("LUKS mapping size differs from request")
                        })?;
                    self.record_mapping(&cmd.binding, request, device)
                };
                if let Err(error) = unlocked() {
                    if !mapping_open {
                        Crypt::close(uid, request.luks_uuid)?;
                        if let AttachmentPath::NvmeTcp(paths) = &request.path {
                            self.initiator.disconnect(paths, uid)?;
                        }
                    }
                    return Err(error);
                }
            }
            Unmap(request) => {
                self.check_mapping_change(&cmd.binding, request)?;
                Crypt::close(uid, request.luks_uuid)?;
                if let AttachmentPath::NvmeTcp(paths) = &request.path {
                    self.initiator.disconnect(paths, uid)?;
                }
            }
            DisconnectNvme {
                paths,
                endpoints,
                luks_uuid,
            } => {
                self.initiator
                    .disconnect_endpoints(paths, uid, endpoints, |device| {
                        Crypt::inspect(uid, device, *luks_uuid).map(|_| ())
                    })?;
            }
            Resize(request) => {
                self.check_mapping_change(&cmd.binding, request)?;
                let device = self
                    .data_path(uid, &request.path, false)?
                    .ok_or_else(uncertain)?;
                Crypt::grow(uid, &device, request.luks_uuid, request.visible_bytes)?;
                self.record_mapping(&cmd.binding, request, device)?;
            }
            ReconnectGrowNvme(grow) => {
                let paths = self.checked_grow_nvme(&cmd.binding, grow)?;
                self.initiator.connect_checked(paths, uid, |path| {
                    self.reconnected(&cmd.binding, grow, path)?
                        .ok_or_else(uncertain)
                        .map(|_| ())
                })?;
            }
            GrowMapping(grow) => {
                let request = &grow.mapping;
                let device = self
                    .grow_source(&cmd.binding, grow)?
                    .ok_or_else(uncertain)?;
                Crypt::grow(uid, &device, request.luks_uuid, request.visible_bytes)?;
                self.record_mapping(&cmd.binding, request, device)?;
            }
            SetLimits(_) => {
                return Ok(Convergence::Workload(Some(
                    self.rebind_qos_mapping(&cmd.binding)?,
                )));
            }
            PresentVm { .. } | NotifyResize { .. } | MeasureQos => {
                return Ok(Convergence::Workload(Some(
                    self.existing_mapping(&cmd.binding)?.ok_or_else(uncertain)?,
                )))
            }
            InspectBarrier(_)
            | HoldBarrier(_)
            | FinishBarrier { .. }
            | AbortBarrier(_)
            | CaptureSnapshot { .. }
            | RemoveSnapshot { .. }
            | ReadCopy(_)
            | WriteCopy(_)
            | SealCopy { .. }
            | CloseCopySource(_)
            | CloseClone { .. }
            | ObserveOnline(_) => return Err(uncertain()),
            Retire => self.target.verify_inaccessible(uid)?,
            Exclude { .. } | WithdrawVm { .. } => return Ok(Convergence::Workload(None)),
        }
        Ok(Convergence::Node)
    }

    fn checked_grow_nvme<'a>(
        &self,
        binding: &CommandBinding,
        grow: &'a GrowMapping,
    ) -> Result<&'a cv_storage::fabric::NvmePaths, Status> {
        self.checked_grow_record(binding, grow)?;
        match &grow.mapping.path {
            AttachmentPath::NvmeTcp(paths) if paths.geometry.size_bytes == grow.path_bytes => {
                Ok(paths)
            }
            _ => Err(uncertain()),
        }
    }

    fn reconnected(
        &self,
        binding: &CommandBinding,
        grow: &GrowMapping,
        path: &Path,
    ) -> Result<Option<MappedDisk>, Status> {
        if block_bytes(path)? != grow.path_bytes || grow.path_bytes <= grow.mapping.visible_bytes {
            return Ok(None);
        }
        Ok(
            Crypt::inspect(binding.disk_uid, path, grow.mapping.luks_uuid)?
                .filter(|(_, bytes)| {
                    [grow.previous_visible_bytes, grow.mapping.visible_bytes].contains(bytes)
                })
                .map(|(device, visible_bytes)| MappedDisk {
                    device,
                    visible_bytes,
                    binding: binding.clone(),
                }),
        )
    }

    fn grow_source(
        &self,
        binding: &CommandBinding,
        grow: &GrowMapping,
    ) -> Result<Option<PathBuf>, Status> {
        self.checked_grow_record(binding, grow)?;
        let Some(path) = self.data_path(binding.disk_uid, &grow.mapping.path, false)? else {
            return Ok(None);
        };
        Ok(self
            .reconnected(binding, grow, &path)?
            .is_some()
            .then_some(path))
    }

    fn checked_grow_record(
        &self,
        binding: &CommandBinding,
        grow: &GrowMapping,
    ) -> Result<(), Status> {
        let request = &grow.mapping;
        let uid = binding.disk_uid;
        let record = load_json::<Mapping>(&self.mapping_path(uid))?.ok_or_else(uncertain)?;
        self.check_mapping_change(binding, request)?;
        if record.binding.disk_uid != uid
            || record.binding.recipient != binding.recipient
            || record.binding.membership_revision != binding.membership_revision
            || record.binding.attachment_generation != binding.attachment_generation
            || record.binding.primary_epoch > binding.primary_epoch
            || record.host_nqn.as_deref()
                != match &request.path {
                    AttachmentPath::NvmeTcp(paths) => Some(paths.host_nqn.as_str()),
                    AttachmentPath::DrbdDiskless(_) => None,
                }
            || grow.previous_visible_bytes == 0
            || grow.previous_visible_bytes >= request.visible_bytes
            || ![grow.previous_visible_bytes, request.visible_bytes].contains(&record.visible_bytes)
        {
            return Err(uncertain());
        }
        Ok(())
    }

    fn rebind_qos_mapping(&self, binding: &CommandBinding) -> Result<MappedDisk, Status> {
        let uid = binding.disk_uid;
        let path = self.mapping_path(uid);
        let mut record = load_json::<Mapping>(&path)?.ok_or_else(uncertain)?;
        if record.binding.disk_uid != uid
            || record.binding.recipient != binding.recipient
            || record.binding.membership_revision != binding.membership_revision
            || record.binding.attachment_generation != binding.attachment_generation
            || record.binding.primary_epoch > binding.primary_epoch
        {
            return Err(uncertain());
        }
        let (device, visible_bytes) = Crypt::inspect(uid, &record.path, record.luks_uuid)?
            .filter(|(_, visible)| *visible == record.visible_bytes)
            .ok_or_else(uncertain)?;
        if record.binding.primary_epoch != binding.primary_epoch {
            record.binding.clone_from(binding);
            persist_json(&path, &record)?;
        }
        Ok(MappedDisk {
            device,
            visible_bytes,
            binding: binding.clone(),
        })
    }

    pub(super) fn existing_mapping(
        &self,
        binding: &CommandBinding,
    ) -> Result<Option<MappedDisk>, Status> {
        let Some(mapping) = load_json::<Mapping>(&self.mapping_path(binding.disk_uid))? else {
            return Ok(None);
        };
        if mapping.binding != *binding {
            return Ok(None);
        }
        Ok(
            Crypt::inspect(binding.disk_uid, &mapping.path, mapping.luks_uuid)?
                .filter(|(_, visible)| *visible == mapping.visible_bytes)
                .map(|(device, visible_bytes)| MappedDisk {
                    device,
                    visible_bytes,
                    binding: binding.clone(),
                }),
        )
    }

    fn mapped(
        &self,
        binding: &CommandBinding,
        request: &MapRequest,
        verify: impl FnOnce(&Path) -> Result<(), Status>,
    ) -> Result<Option<MappedDisk>, Status> {
        let uid = binding.disk_uid;
        let Some(mapping) = load_json::<Mapping>(&self.mapping_path(uid))? else {
            return Ok(None);
        };
        if mapping.binding != *binding || mapping.request_digest != mapping_digest(request)? {
            return Ok(None);
        }
        let Some(device) = self.data_path(uid, &request.path, false)? else {
            return Ok(None);
        };
        let Some((mapped, visible_bytes)) = Crypt::inspect(uid, &device, request.luks_uuid)?
            .filter(|(_, visible)| *visible == request.visible_bytes)
        else {
            return Ok(None);
        };
        verify(&device)?;
        Ok(Some(MappedDisk {
            device: mapped,
            visible_bytes,
            binding: binding.clone(),
        }))
    }

    fn record_mapping(
        &self,
        binding: &CommandBinding,
        request: &MapRequest,
        path: PathBuf,
    ) -> Result<(), Status> {
        persist_json(
            &self.mapping_path(binding.disk_uid),
            &Mapping {
                request_digest: mapping_digest(request)?,
                path,
                luks_uuid: request.luks_uuid,
                envelope: request.envelope.clone(),
                visible_bytes: request.visible_bytes,
                host_nqn: match &request.path {
                    AttachmentPath::NvmeTcp(paths) => Some(paths.host_nqn.clone()),
                    AttachmentPath::DrbdDiskless(_) => None,
                },
                binding: binding.clone(),
            },
        )
    }

    fn check_mapping_change(
        &self,
        binding: &CommandBinding,
        request: &MapRequest,
    ) -> Result<(), Status> {
        if let Some(record) = load_json::<Mapping>(&self.mapping_path(binding.disk_uid))? {
            if record.luks_uuid != request.luks_uuid || record.envelope != request.envelope {
                return Err(Status::failed_precondition(
                    "storage mapping identity changed",
                ));
            }
        }
        Ok(())
    }

    fn data_path(
        &self,
        uid: DiskUid,
        path: &AttachmentPath,
        connect: bool,
    ) -> Result<Option<PathBuf>, Status> {
        match path {
            AttachmentPath::NvmeTcp(paths) if connect => {
                self.initiator.connect(paths, uid).map(Some)
            }
            AttachmentPath::NvmeTcp(paths) => self.initiator.inspect(paths, uid),
            AttachmentPath::DrbdDiskless(resource) => {
                if self.drbd.local(resource)?.role == DrbdRole::Consumer
                    && self.drbd.can_serve(resource, uid, true)?
                {
                    self.target.verify_inaccessible(uid)?;
                    self.drbd.device(resource, uid).map(Some)
                } else {
                    Ok(None)
                }
            }
        }
    }

    pub(super) fn verify_format_device(
        &self,
        uid: DiskUid,
        volume: &CryptVolume,
        drbd: Option<&DrbdResource>,
    ) -> Result<(), Status> {
        if let Some(drbd) = drbd {
            if self.drbd.device(drbd, uid)? != volume.device
                || !self.drbd.can_serve(drbd, uid, true)?
            {
                return Err(Status::failed_precondition(
                    "format device is not the quorate DRBD primary",
                ));
            }
            self.target.verify_inaccessible(uid)?;
            Ok(())
        } else {
            self.target.verify_inaccessible(uid)?;
            self.volumes.verify_device(&volume.device, uid)
        }
    }

    fn verify_target_source(
        &self,
        change: &TargetChange,
        uid: DiskUid,
        fence: bool,
    ) -> Result<(), Status> {
        if fence {
            return Ok(());
        }
        let Some(source) = change.serving_device.as_ref() else {
            return Ok(());
        };
        if let Some(resource) = &change.drbd_resource {
            if self.drbd.local(resource)?.role != DrbdRole::Diskful
                || self.drbd.device(resource, uid)? != *source
                || !self.drbd.can_serve(resource, uid, true)?
            {
                return Err(Status::failed_precondition(
                    "NVMe export requires the quorate diskful primary",
                ));
            }
        } else {
            self.volumes.verify_device(source, uid)?;
        }
        Ok(())
    }
}

#[allow(clippy::result_large_err)]
fn mapping_digest(request: &MapRequest) -> Result<[u8; 32], Status> {
    let encoded = Zeroizing::new(cv_storage::fabric::encode(request)?);
    Ok(Sha256::digest(encoded.as_slice()).into())
}

#[allow(clippy::result_large_err)]
fn measure(device: &Path) -> Result<StorageObservation, Status> {
    let stat = Path::new("/sys/dev/block")
        .join(block_number(device)?)
        .join("stat");
    let text = fs::read_to_string(stat).map_err(|_| uncertain())?;
    let fields: Vec<_> = text
        .split_ascii_whitespace()
        .map(str::parse::<u64>)
        .collect();
    let field = |index| {
        fields
            .get(index)
            .and_then(|value: &Result<u64, _>| value.as_ref().ok())
            .copied()
            .ok_or_else(uncertain)
    };
    Ok(StorageObservation::Measured {
        read_ios: field(0)?,
        read_bytes: field(2)?.checked_mul(512).ok_or_else(uncertain)?,
        write_ios: field(4)?,
        write_bytes: field(6)?.checked_mul(512).ok_or_else(uncertain)?,
    })
}

fn uncertain() -> Status {
    Status::failed_precondition("storage host state is unverified")
}

#[cfg(test)]
#[path = "../../tests/common/storage_peer.rs"]
mod storage_peer;

#[cfg(test)]
pub(super) mod tests {
    use std::{
        net::SocketAddr,
        os::unix::fs::{symlink, PermissionsExt},
        time::Duration,
    };

    use cv_storage::{
        fabric::{
            wire::StorageFailureReason, AuthorizedCaller, IntentAuthority, NvmePaths, NvmeTarget,
            ServiceAuthority, ServiceCall, ServiceRequest, StorageReceipt, VerifiedCallerContext,
        },
        model::NodeBoot,
    };
    use cv_storage_model::{Geometry, OnNoQuorum, Protocol, Quorum, SecretRef, SecretSource};
    use tokio::time::Instant;

    use super::*;
    use crate::storage::{
        commands::StorageAgent,
        drbd::{AssignedDrbdHost, StorageNetwork},
        nvme::{subsystem_nqn, Credentials},
    };

    #[derive(Default)]
    pub(in crate::storage) struct Fixture {
        nvme: bool,
    }

    #[tonic::async_trait]
    impl NodeKeys for Fixture {
        async fn release(
            &self,
            request: &KeyRequest,
            _: u64,
        ) -> Result<Zeroizing<[u8; 32]>, Status> {
            assert_eq!(request.purpose, KeyPurpose::Attach);
            if self.nvme {
                return Ok(Zeroizing::new([0; 32]));
            }
            Err(Status::permission_denied("test key release denied"))
        }
    }

    #[tonic::async_trait]
    impl Workloads for Fixture {
        async fn observe(
            &self,
            _: &StorageCommand,
            _: Option<&MappedDisk>,
            _: HostDeadline,
        ) -> Result<Option<StorageObservation>, Status> {
            unreachable!("fixture does not use workload observation")
        }

        async fn apply(
            &self,
            _: &StorageCommand,
            _: Option<&MappedDisk>,
            _: HostDeadline,
        ) -> Result<(), Status> {
            unreachable!("fixture does not apply workload changes")
        }

        async fn limits(&self, _: &MappedDisk, _: HostDeadline) -> Result<IoLimits, Status> {
            unreachable!("fixture does not use workload limits")
        }
    }

    impl StorageNetwork for Fixture {
        fn verify_drbd(&self, _: SocketAddr, _: &[SocketAddr]) -> Result<(), Status> {
            unreachable!("fixture does not invoke DRBD")
        }

        fn verify_nvmet(&self, _: SocketAddr) -> Result<(), Status> {
            unreachable!("fixture does not apply NVMe changes")
        }
    }

    impl super::super::drbd::DrbdCredentials for Fixture {
        fn release(
            &self,
            _: super::super::drbd::DrbdRelease<'_>,
        ) -> Result<Zeroizing<String>, Status> {
            Err(cv_storage::fabric::StorageFailure::DrbdCredentialUnavailable.status())
        }
    }

    impl SecretSource for Fixture {
        fn resolve(&self, reference: &SecretRef) -> Option<String> {
            self.nvme.then(|| {
                let symbol = match reference.0.as_str() {
                    "host" => "A",
                    "old" => "B",
                    "survivor" => "C",
                    _ => panic!("unexpected fixture secret"),
                };
                format!("DHHC-1:00:{}:", symbol.repeat(48))
            })
        }
    }

    impl Credentials for Fixture {
        fn tls_psk(
            &self,
            _: &SecretRef,
            _: &cv_storage::fabric::NvmePaths,
            _: &cv_storage::fabric::NvmeTarget,
        ) -> Option<u32> {
            None
        }

        fn mutually_authenticated(
            &self,
            _: &Path,
            _: &cv_storage::fabric::NvmePaths,
            _: &cv_storage::fabric::NvmeTarget,
        ) -> bool {
            self.nvme
        }
    }

    fn host(dir: &Path) -> LinuxStorage {
        linux_host(dir, Arc::new(Fixture::default()))
    }

    fn linux_host(dir: &Path, fixture: Arc<Fixture>) -> LinuxStorage {
        let hostname = fs::read_to_string("/proc/sys/kernel/hostname")
            .unwrap()
            .trim()
            .into();
        let drbd = Drbd::new(
            dir.into(),
            [(
                hostname,
                AssignedDrbdHost {
                    node_id: "test".into(),
                    storage_address: "192.0.2.10".parse().unwrap(),
                    storage: true,
                    diskless_compute: false,
                },
            )]
            .into(),
            fixture.clone(),
            fixture.clone(),
        )
        .unwrap();
        host_with_fixture(
            dir,
            drbd,
            ThinVolumes::new(Default::default()).unwrap(),
            fixture,
        )
    }

    pub(in crate::storage) fn fixture_host(
        dir: &Path,
        drbd: Drbd,
        volumes: ThinVolumes,
    ) -> LinuxStorage {
        host_with_fixture(dir, drbd, volumes, Arc::new(Fixture::default()))
    }

    fn host_with_fixture(
        dir: &Path,
        drbd: Drbd,
        volumes: ThinVolumes,
        fixture: Arc<Fixture>,
    ) -> LinuxStorage {
        LinuxStorage::new(
            dir.into(),
            volumes,
            drbd,
            Target::new(
                dir.into(),
                dir.into(),
                Default::default(),
                fixture.clone(),
                fixture.clone(),
            ),
            Initiator::new(fixture.clone()),
            fixture.clone(),
            fixture,
        )
    }

    fn resource() -> DrbdResource {
        DrbdResource {
            name: "fixture".into(),
            port: 7789,
            protocol: Protocol::C,
            quorum: Quorum::Majority,
            on_no_quorum: OnNoQuorum::IoError,
            nodes: Vec::new(),
            volumes: Vec::new(),
            peers: Vec::new(),
        }
    }

    fn command(action: StorageAction) -> StorageCommand {
        StorageCommand {
            operation: "projects/tenant-one/operations/e682f28d-ecef-4326-80ba-8db1b9570e74".into(),
            step: "step".into(),
            effect_step_id: None,
            node_effect_id: None,
            binding: CommandBinding {
                disk_uid: Uuid::new_v4(),
                membership_revision: 1,
                attachment_generation: 2,
                primary_epoch: 3,
                recipient: NodeBoot {
                    node_id: "node-a".into(),
                    boot_id: Uuid::new_v4(),
                },
            },
            deadline_unix_ms: u64::MAX,
            worker_claim_id: None,
            action,
        }
    }

    fn deadline() -> HostDeadline {
        let budget = Duration::from_secs(2);
        HostDeadline::new(budget, Instant::now() + budget)
    }

    #[tokio::test]
    async fn map_reconciliation_requires_key_release() {
        let dir = tempfile::tempdir().unwrap();
        let cmd = command(StorageAction::Map(MapRequest {
            luks_uuid: Uuid::new_v4(),
            envelope: WrappedDek {
                key_version: "fixture".into(),
                ciphertext: "fixture".into(),
            },
            visible_bytes: 4096,
            path: AttachmentPath::DrbdDiskless(resource()),
        }));
        let error = host(dir.path())
            .observe(&cmd, deadline())
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::PermissionDenied);
        assert_eq!(error.message(), "test key release denied");
    }

    #[tokio::test]
    async fn demote_reconciliation_checks_a_linked_nvme_export_before_certifying_role() {
        let dir = tempfile::tempdir().unwrap();
        let cmd = command(StorageAction::Demote(resource()));
        let nqn = subsystem_nqn(cmd.binding.disk_uid);
        let links = dir.path().join("ports/1/subsystems");
        fs::create_dir_all(&links).unwrap();
        // A still-linked subsystem blocks demotion even before a namespace
        // is found, including when the port link has an alias.
        symlink(
            Path::new("../../../subsystems").join(nqn),
            links.join("alias"),
        )
        .unwrap();

        let error = host(dir.path())
            .observe(&cmd, deadline())
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        assert_eq!(error.message(), "NVMe transport or namespace is unverified");
    }

    struct CommandAuthority {
        command: StorageCommand,
        caller: AuthorizedCaller,
    }

    #[tonic::async_trait]
    impl IntentAuthority for CommandAuthority {
        async fn validate(&self, command: &StorageCommand) -> Result<(), Status> {
            assert_eq!(*command, self.command);
            Ok(())
        }
    }

    #[tonic::async_trait]
    impl ServiceAuthority for CommandAuthority {
        async fn authorize(&self, call: ServiceCall<'_>) -> Result<AuthorizedCaller, Status> {
            assert_eq!(call.token, "bound-token");
            assert_eq!(call.delegation, Some("delegated-operation"));
            assert!(matches!(call.request, ServiceRequest::Execute(cmd) if *cmd == self.command));
            Ok(self.caller.clone())
        }
    }

    struct NvmeFixture {
        dir: tempfile::TempDir,
        paths: NvmePaths,
        luks_uuid: Uuid,
    }

    const OLD_CONTROLLER: &str = "sys/class/nvme/nvme6";
    const SURVIVOR_CONTROLLER: &str = "sys/class/nvme/nvme7";
    const SURVIVOR_NAMESPACE: &str = "sys/class/nvme/nvme7/nvme2c7n1";

    impl NvmeFixture {
        fn new() -> Self {
            let uid = Uuid::new_v4();
            let dir = tempfile::tempdir().unwrap();
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let fixture = Self {
                dir,
                luks_uuid: Uuid::new_v4(),
                paths: NvmePaths {
                    subsystem_nqn: subsystem_nqn(uid),
                    namespace_uuid: uid,
                    nsid: 1,
                    geometry: Geometry {
                        size_bytes: 8192,
                        logical_block_size: 512,
                    },
                    host_nqn: "nqn.2026-01.example.internal:node-a".into(),
                    host_id: Uuid::new_v4(),
                    host_secret: SecretRef("host".into()),
                    tls_required: false,
                    targets: [("192.0.2.6:4420", "old"), ("192.0.2.7:4420", "survivor")]
                        .into_iter()
                        .map(|(address, secret)| NvmeTarget {
                            endpoint: address.parse().unwrap(),
                            controller_secret: SecretRef(secret.into()),
                            tls_psk: None,
                        })
                        .collect(),
                },
            };
            fixture.write("sys/module/nvme_core/parameters/multipath", "Y");
            fixture.write("dev/nvme2n1", "259:2");
            fixture.write("sys/dev/block/259:2/queue/logical_block_size", "512");
            let name = Crypt::name(uid);
            fixture.write(&format!("dev/mapper/{name}"), "253:0");
            fixture.write(
                "sys/dev/block/253:0/dm/uuid",
                &format!("CRYPT-LUKS2-{}-{name}", fixture.luks_uuid.simple()),
            );
            fixture.write("sys/dev/block/253:0/slaves/nvme2n1/dev", "259:2");
            let subsystem = "sys/class/nvme-subsystem/nvme-subsys2";
            fixture.write(
                &format!("{subsystem}/subsysnqn"),
                &fixture.paths.subsystem_nqn,
            );
            fixture.namespace(&format!("{subsystem}/nvme2n1"));
            let secrets = Fixture { nvme: true };
            for ((controller, name), target) in
                [(OLD_CONTROLLER, "nvme6"), (SURVIVOR_CONTROLLER, "nvme7")]
                    .into_iter()
                    .zip(&fixture.paths.targets)
            {
                fixture.write(&format!("{subsystem}/{name}"), "");
                for (file, value) in [
                    ("subsysnqn", fixture.paths.subsystem_nqn.clone()),
                    ("transport", "tcp".into()),
                    ("hostnqn", fixture.paths.host_nqn.clone()),
                    ("hostid", fixture.paths.host_id.to_string()),
                    (
                        "address",
                        format!(
                            "traddr={},trsvcid={}",
                            target.endpoint.ip(),
                            target.endpoint.port()
                        ),
                    ),
                    ("state", "live".into()),
                    ("ctrl_loss_tmo", "0".into()),
                    (
                        "dhchap_secret",
                        secrets.resolve(&fixture.paths.host_secret).unwrap(),
                    ),
                    (
                        "dhchap_ctrl_secret",
                        secrets.resolve(&target.controller_secret).unwrap(),
                    ),
                    ("delete_controller", "0".into()),
                ] {
                    fixture.write(&format!("{controller}/{file}"), &value);
                }
            }
            fixture.namespace(SURVIVOR_NAMESPACE);
            fixture.write(&format!("{SURVIVOR_NAMESPACE}/ana_state"), "optimized");
            fixture.tool(
                "blockdev",
                r#"root=${0%/bin/*}
case "$2" in
  */dev/mapper/*)
    printf 'mapping\n' >> "$root/blockdev.calls"
    survivor="$root/sys/class/nvme/nvme7/nvme2c7n1"
    if [ -f "$root/change-ana" ]; then
      printf inaccessible > "$survivor/ana_state"
      rm "$root/change-ana"
    fi
    if [ -f "$root/change-head" ]; then
      mv "$survivor" "$root/sys/class/nvme/nvme7/nvme3c7n1"
      rm "$root/change-head"
    fi
    printf '4096\n'
    ;;
  */dev/nvme2n1) printf '8192\n' ;;
  *) exit 1 ;;
esac"#,
            );
            fixture.write("luks-uuid", &fixture.luks_uuid.to_string());
            fixture.tool(
                "cryptsetup",
                r#"root=${0%/bin/*}
case "$1:${4-}" in
  luksUUID:*)
    printf 'luksUUID\n' >> "$root/cryptsetup.calls"
    cat "$root/luks-uuid"
    ;;
  open:--test-passphrase)
    cat >/dev/null
    printf 'verify-key\n' >> "$root/cryptsetup.calls"
    [ -f "$root/correct-key" ] || exit 2
    ;;
  *)
    printf '%s\n' "$1" >> "$root/cryptsetup.calls"
    exit 5
    ;;
esac"#,
            );
            fixture
        }

        fn write(&self, path: &str, contents: &str) {
            let path = self.dir.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, contents).unwrap();
        }

        fn read(&self, path: &str) -> String {
            fs::read_to_string(self.dir.path().join(path)).unwrap()
        }

        fn tool(&self, name: &str, script: &str) {
            let path = format!("bin/{name}");
            self.write(&path, &format!("#!/bin/sh\nset -eu\n{script}\n"));
            fs::set_permissions(
                self.dir.path().join(path),
                fs::Permissions::from_mode(0o700),
            )
            .unwrap();
        }

        fn namespace(&self, path: &str) {
            self.write(&format!("{path}/nsid"), "1");
            self.write(
                &format!("{path}/uuid"),
                &self.paths.namespace_uuid.to_string(),
            );
            self.write(&format!("{path}/size"), "16");
            self.write(&format!("{path}/queue/logical_block_size"), "512");
        }

        fn command(&self, action: StorageAction) -> StorageCommand {
            let mut command = command(action);
            command.binding.disk_uid = self.paths.namespace_uuid;
            command
        }

        async fn agent(
            &self,
            command: &StorageCommand,
        ) -> (StorageAgent, Arc<VerifiedCallerContext>) {
            let mut host = linux_host(self.dir.path(), Arc::new(Fixture { nvme: true }));
            Arc::get_mut(&mut host.inner).unwrap().test_root = Some(self.dir.path().into());
            let assignment = Uuid::new_v4();
            let authority = Arc::new(CommandAuthority {
                command: command.clone(),
                caller: AuthorizedCaller {
                    account_uid: Uuid::new_v4(),
                    instance_id: Uuid::new_v4(),
                    assignment_id: assignment,
                },
            });
            let agent = StorageAgent::open(
                command.binding.recipient.clone(),
                self.dir.path(),
                8,
                authority.clone(),
                Arc::new(host),
                authority,
            )
            .unwrap();
            let caller = storage_peer::verified_context(
                &command.binding.recipient.node_id,
                assignment,
                Duration::from_secs(5),
            )
            .await;
            (agent, caller)
        }
    }

    #[tokio::test]
    async fn disconnect_command_rechecks_the_live_survivor_on_the_same_head_before_deletion() {
        for change in ["change-ana", "change-head"] {
            let fixture = NvmeFixture::new();
            let cmd = fixture.command(StorageAction::DisconnectNvme {
                paths: fixture.paths.clone(),
                endpoints: vec![fixture.paths.targets[0].endpoint],
                luks_uuid: fixture.luks_uuid,
            });
            // Change the path after the initial connection and dm-crypt
            // verification, before the separate check at controller deletion.
            fixture.write(change, "");
            let (agent, caller) = fixture.agent(&cmd).await;
            let error = agent.execute(caller, cmd).await.unwrap_err();
            assert_eq!(fixture.read("blockdev.calls"), "mapping\n");
            assert!(!fixture.dir.path().join(change).exists());
            assert_eq!(
                fixture.read(&format!("{OLD_CONTROLLER}/delete_controller")),
                "0"
            );
            assert_eq!(
                fixture.read(&format!("{SURVIVOR_CONTROLLER}/delete_controller")),
                "0"
            );
            assert!(
                StorageFailureReason::NvmeSurvivorUnverified.matches(&error),
                "{error}"
            );
        }
    }

    #[tokio::test]
    async fn map_command_preserves_the_open_mapping_on_key_failure_and_retry() {
        let fixture = NvmeFixture::new();
        // Takeover Map carries only the retained paths after controller removal.
        fs::remove_dir_all(fixture.dir.path().join(OLD_CONTROLLER)).unwrap();
        fs::remove_file(
            fixture
                .dir
                .path()
                .join("sys/class/nvme-subsystem/nvme-subsys2/nvme6"),
        )
        .unwrap();
        let mut paths = fixture.paths.clone();
        paths.targets.remove(0);
        let cmd = fixture.command(StorageAction::Map(MapRequest {
            path: AttachmentPath::NvmeTcp(paths),
            luks_uuid: fixture.luks_uuid,
            envelope: WrappedDek {
                key_version: "fixture".into(),
                ciphertext: "fixture".into(),
            },
            visible_bytes: 4096,
        }));
        let (agent, caller) = fixture.agent(&cmd).await;
        let error = agent
            .execute(caller.clone(), cmd.clone())
            .await
            .unwrap_err();
        assert_eq!(fixture.read("cryptsetup.calls"), "luksUUID\nverify-key\n");
        assert_eq!(
            error.message(),
            "unexpected LUKS header or key; volume quarantined"
        );
        fixture.write("correct-key", "");
        let StorageReceipt {
            observation: StorageObservation::Mapped(mapped),
            ..
        } = agent.execute(caller, cmd).await.unwrap()
        else {
            panic!("retry should certify the original mapping");
        };
        let mapping = format!("dev/mapper/{}", Crypt::name(fixture.paths.namespace_uuid));
        assert_eq!(mapped.device, fixture.dir.path().join(&mapping));
        assert_eq!(fixture.read(&mapping), "253:0");
        assert_eq!(
            fixture.read("cryptsetup.calls"),
            "luksUUID\nverify-key\nluksUUID\nverify-key\n"
        );
        assert_eq!(
            fixture.read(&format!("{SURVIVOR_CONTROLLER}/delete_controller")),
            "0"
        );
    }
}
