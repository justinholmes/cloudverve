//! Bounded direct-I/O qualification of an owned disposable volume.

use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use cv_hostcmd::{args, HostCommand, Tool};
use cv_node_inventory::storage::{
    DataPathProfile, DiskfulMedia, MeasuredIo, MediaKind, PoolQualification, ReplicationMode,
    StorageInventory, ThinPoolUsage, WorkloadMeasurement,
};
use cv_storage::{
    fabric::{BackingVolume, NvmePaths},
    qos::ThinPoolAlerts,
};
use cv_storage_model::{DrbdResource, DrbdRole, Protocol, StorageError};
use rustix::fs::{flock, open, FlockOperation, Mode, OFlags};
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::{
    crypt::block_number, drbd::Drbd, host_command, lvm::ThinVolumes, nvme::Initiator, persist_json,
};

const WORKING_SET: u64 = 4 << 30;
const PUBLICATION_VALID_MS: u64 = 90_000;
const VALID_MS: u64 = 24 * 60 * 60 * 1000;
const WARMUP: u64 = 5;
const WINDOW: u64 = 30;

mod descriptor;
pub use descriptor::{worker as qualification_worker, WORKER_FLAG};
use descriptor::{PinnedDevice, Sample, VolumeIdentity, Workload};

pub struct PoolIdentity {
    pub id: String,
    pub media: DiskfulMedia,
    pub path: Arc<LinuxQualificationPath>,
}

/// Real Linux data paths available for pool commissioning.
pub enum QualificationMapping {
    /// Allocate a fresh, tagged LV and exercise it directly.
    Local,
    /// Measure through the authenticated namespace of a commissioned
    /// replicated test disk. The local replica must have the disposable tag
    /// and exact UID. The controller owns the remote allocations and exports.
    Replicated(Box<ReplicatedQualification>),
}

pub struct ReplicatedQualification {
    pub uid: Uuid,
    /// Reserved replica size, including the commissioned DRBD metadata.
    pub backing_bytes: u64,
    pub drbd: Drbd,
    pub resource: DrbdResource,
    pub initiator: Initiator,
    pub paths: NvmePaths,
}

struct MappingProfile {
    configuration: String,
    replication: ReplicationMode,
}

pub struct LinuxQualificationPath {
    volumes: ThinVolumes,
    pool: BackingVolume,
    thin_pool: ThinPoolDevice,
    link: String,
    /// Explicit PLP attestations keyed by the actual NVMe namespace's stable WWID.
    protected_media: BTreeSet<String>,
    mapping: QualificationMapping,
    disposable: Mutex<BTreeSet<Uuid>>,
    qualification: Mutex<()>,
    #[cfg(test)]
    fixture: Option<PathBuf>,
}

impl LinuxQualificationPath {
    pub fn new(
        volume_group: String,
        thin_pool: String,
        link: String,
        protected_media: BTreeSet<String>,
        mapping: QualificationMapping,
    ) -> Result<Self, StorageError> {
        let volumes = ThinVolumes::new([(volume_group.clone(), thin_pool.clone())].into())
            .map_err(|_| invalid_device())?;
        if link.is_empty()
            || !link
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            || matches!(link.as_str(), "." | "..")
        {
            return Err(StorageError::Invalid(
                "invalid qualification link interface",
            ));
        }
        let backing_bytes = match &mapping {
            QualificationMapping::Local => WORKING_SET,
            QualificationMapping::Replicated(volume)
                if volume.paths.geometry.size_bytes >= WORKING_SET
                    && volume.paths.geometry.size_bytes <= volume.backing_bytes
                    && volume.backing_bytes.is_multiple_of(512) =>
            {
                volume.backing_bytes
            }
            _ => return Err(invalid_device()),
        };
        let dm = format!(
            "{}-{}-tpool",
            volume_group.replace('-', "--"),
            thin_pool.replace('-', "--")
        );
        Ok(Self {
            volumes,
            pool: BackingVolume {
                volume_group,
                thin_pool,
                size_bytes: backing_bytes,
            },
            thin_pool: ThinPoolDevice::new(Path::new("/dev/mapper").join(dm))?,
            link,
            protected_media,
            mapping,
            disposable: Mutex::new(BTreeSet::new()),
            qualification: Mutex::new(()),
            #[cfg(test)]
            fixture: None,
        })
    }

    fn media_devices(&self) -> Result<Vec<MediaDevice>, StorageError> {
        let path = self.thin_pool.block_sys_path()?;
        let devices = Path::new("/sys/devices");
        #[cfg(test)]
        let fixture_devices = self.fixture.as_ref().map(|root| root.join("devices"));
        #[cfg(test)]
        let devices = fixture_devices.as_deref().unwrap_or(devices);
        let mut visited = BTreeSet::new();
        let mut leaves = Vec::new();
        read_media_leaves(
            &path,
            devices,
            &self.protected_media,
            &mut visited,
            &mut leaves,
        )?;
        if leaves.is_empty() {
            return Err(invalid_device());
        }
        leaves.sort_unstable_by(|a, b| a.identity.cmp(&b.identity));
        Ok(leaves)
    }
}

impl LinuxQualificationPath {
    pub fn current_profile(&self) -> Result<DataPathProfile, StorageError> {
        let (pool, _) = self.thin_pool.sample()?;
        let mapping = self.mapping_profile()?;
        let mut fingerprint = Sha256::new();
        fingerprint.update(pool);
        for device in self.media_devices()? {
            fingerprint.update(device.identity.len().to_le_bytes());
            fingerprint.update(device.identity);
            fingerprint.update([
                device.media.kind as u8,
                u8::from(device.media.power_loss_protection),
            ]);
        }
        let link = Path::new("/sys/class/net").join(&self.link);
        #[cfg(test)]
        let link = self
            .fixture
            .as_ref()
            .map_or(link, |root| root.join(&self.link));
        let number = |field| -> Result<u64, StorageError> {
            let value = fs::read_to_string(link.join(field)).map_err(|_| invalid_device())?;
            value
                .trim()
                .parse()
                .ok()
                .filter(|n| *n > 0)
                .ok_or_else(invalid_device)
        };
        Ok(DataPathProfile {
            kernel_version: read_identity("/proc/sys/kernel/osrelease")?,
            pool_configuration: format!("{:x}", fingerprint.finalize()),
            data_path_configuration: mapping.configuration,
            link_interface: self.link.clone(),
            link_mbps: number("speed")?,
            link_mtu: number("mtu")?.try_into().map_err(|_| invalid_device())?,
            replication: mapping.replication,
            flush: true,
            fua: true,
        })
    }

    pub fn current_media(&self) -> Result<DiskfulMedia, StorageError> {
        let devices = self.media_devices()?;
        let kind = devices[0].media.kind;
        Ok(DiskfulMedia {
            kind: if devices.iter().all(|d| d.media.kind == kind) {
                kind
            } else {
                MediaKind::Unknown
            },
            power_loss_protection: devices.iter().all(|d| d.media.power_loss_protection),
        })
    }

    fn commissioned_lock(&self, uid: Uuid) -> Result<Option<fs::File>, StorageError> {
        if matches!(self.mapping, QualificationMapping::Local) {
            return Ok(None);
        }
        let dir = Path::new("/run/cloudverve");
        let owner = 0;
        #[cfg(test)]
        let (dir, owner) = self.fixture.as_ref().map_or((dir, owner), |root| {
            (root.as_path(), rustix::process::geteuid().as_raw())
        });
        let dir_metadata = fs::symlink_metadata(dir).map_err(|_| invalid_device())?;
        if !dir_metadata.is_dir() || dir_metadata.uid() != owner || dir_metadata.mode() & 0o022 != 0
        {
            return Err(invalid_device());
        }
        let file = fs::File::from(
            open(
                dir.join(format!("qualification-{}.lock", uid.simple())),
                OFlags::RDWR | OFlags::CREATE | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::RUSR | Mode::WUSR,
            )
            .map_err(|_| invalid_device())?,
        );
        let metadata = file.metadata().map_err(|_| invalid_device())?;
        if !metadata.is_file() || metadata.uid() != owner || metadata.mode() & 0o077 != 0 {
            return Err(invalid_device());
        }
        flock(&file, FlockOperation::NonBlockingLockExclusive).map_err(|_| StorageError::Busy)?;
        Ok(Some(file))
    }

    fn trial_uid(&self) -> Uuid {
        match &self.mapping {
            QualificationMapping::Local => Uuid::new_v4(),
            QualificationMapping::Replicated(volume) => volume.uid,
        }
    }

    /// Allocate the tagged local replica before the controller commissions its
    /// replicated disposable namespace. A tenant LV cannot be adopted.
    pub fn prepare_replica(&self, uid: Uuid) -> Result<(), StorageError> {
        self.volumes
            .prepare_qualification(&self.pool, uid)
            .map_err(|_| invalid_device())
    }

    fn mapping_profile(&self) -> Result<MappingProfile, StorageError> {
        match &self.mapping {
            QualificationMapping::Local => Ok(MappingProfile {
                configuration: "local-thin-lv-v1".into(),
                replication: ReplicationMode::Local,
            }),
            QualificationMapping::Replicated(volume) => {
                self.checked_replica(volume)?;
                let local = volume
                    .drbd
                    .local(&volume.resource)
                    .map_err(|_| invalid_device())?;
                let state = volume
                    .drbd
                    .configured(&volume.resource, volume.uid)
                    .map_err(|_| invalid_device())?
                    .ok_or_else(invalid_device)?;
                let healthy_peers = volume
                    .resource
                    .nodes
                    .iter()
                    .filter(|node| node.node_id != local.node_id)
                    .all(|node| {
                        state.peers.iter().any(|peer| {
                            peer.node_id == node.node_id
                                && peer.connected
                                && match node.role {
                                    DrbdRole::Diskful => peer.disk_state == "UpToDate",
                                    DrbdRole::Tiebreaker | DrbdRole::Consumer => {
                                        peer.disk_state == "Diskless"
                                    }
                                }
                        })
                    });
                if !state.quorum
                    || state.io_suspended
                    || state.local_disk_state != "UpToDate"
                    || !healthy_peers
                {
                    return Err(invalid_device());
                }
                let mut fingerprint = Sha256::new();
                fingerprint
                    .update(serde_json::to_vec(&volume.resource).map_err(|_| invalid_device())?);
                fingerprint
                    .update(serde_json::to_vec(&volume.paths).map_err(|_| invalid_device())?);
                Ok(MappingProfile {
                    configuration: format!("replicated-nvme-{:x}", fingerprint.finalize()),
                    replication: ReplicationMode::DrbdProtocolC,
                })
            }
        }
    }

    fn checked_replica(&self, volume: &ReplicatedQualification) -> Result<(), StorageError> {
        let local = volume
            .drbd
            .local(&volume.resource)
            .map_err(|_| invalid_device())?;
        let expected = ThinVolumes::device(&self.pool.volume_group, volume.uid);
        if volume.uid.is_nil()
            || volume.paths.namespace_uuid != volume.uid
            || volume.resource.protocol != Protocol::C
            || local.role != DrbdRole::Diskful
            || local.backing.len() != 1
            || local
                .backing
                .values()
                .any(|backing| backing.data != expected)
            || self
                .volumes
                .qualification_identity(&self.pool, volume.uid)
                .map_err(|_| invalid_device())?
                .is_none()
        {
            return Err(invalid_device());
        }
        Ok(())
    }

    fn create(&self, uid: Uuid) -> Result<PinnedDevice, StorageError> {
        match &self.mapping {
            QualificationMapping::Local => self.create_local(uid),
            QualificationMapping::Replicated(volume) if volume.uid == uid => {
                self.checked_replica(volume)?;
                let mut disposable = self.disposable.lock().map_err(|_| invalid_device())?;
                if disposable.contains(&uid) || !self.namespace_disconnected(volume)? {
                    return Err(invalid_device());
                }
                disposable.insert(uid);
                #[cfg(test)]
                if let Some(root) = &self.fixture {
                    fs::write(root.join("namespace-connected"), uid.to_string())
                        .map_err(|_| invalid_device())?;
                    return PinnedDevice::fixture_descriptor(root, VolumeIdentity::Namespace(uid));
                }
                let path = volume
                    .initiator
                    .connect(&volume.paths, uid)
                    .map_err(|_| invalid_device())?;
                let dev = block_number(&path).map_err(|_| invalid_device())?;
                let (major, minor) = dev.split_once(':').ok_or_else(invalid_device)?;
                PinnedDevice::open(
                    major.parse().map_err(|_| invalid_device())?,
                    minor.parse().map_err(|_| invalid_device())?,
                    VolumeIdentity::Namespace(uid),
                )
            }
            _ => Err(invalid_device()),
        }
    }

    fn namespace_disconnected(
        &self,
        volume: &ReplicatedQualification,
    ) -> Result<bool, StorageError> {
        #[cfg(test)]
        if let Some(root) = &self.fixture {
            return Ok(!root.join("namespace-connected").exists());
        }
        volume
            .initiator
            .disconnected(&volume.paths, volume.uid)
            .map_err(|_| invalid_device())
    }

    fn disconnect_namespace(&self, volume: &ReplicatedQualification) -> Result<(), StorageError> {
        #[cfg(test)]
        if let Some(root) = &self.fixture {
            return match fs::remove_file(root.join("namespace-connected")) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(_) => Err(invalid_device()),
            };
        }
        volume
            .initiator
            .disconnect(&volume.paths, volume.uid)
            .map_err(|_| invalid_device())
    }

    fn create_local(&self, uid: Uuid) -> Result<PinnedDevice, StorageError> {
        let mut disposable = self.disposable.lock().map_err(|_| invalid_device())?;
        if uid.is_nil()
            || disposable.contains(&uid)
            || self
                .volumes
                .inspect(&self.pool.volume_group, uid)
                .map_err(|_| invalid_device())?
                .is_some()
        {
            return Err(invalid_device());
        }
        disposable.insert(uid);
        self.prepare_replica(uid)?;
        let identity = self
            .volumes
            .qualification_identity(&self.pool, uid)
            .map_err(|_| invalid_device())?
            .ok_or_else(invalid_device)?;
        PinnedDevice::open(
            identity.major,
            identity.minor,
            VolumeIdentity::ThinLv(identity.dm_uuid),
        )
    }

    fn remove(&self, uid: Uuid) -> Result<(), StorageError> {
        let mut disposable = self.disposable.lock().map_err(|_| invalid_device())?;
        if !disposable.contains(&uid) {
            return Ok(());
        }
        match &self.mapping {
            QualificationMapping::Local => self
                .volumes
                .remove_qualification(&self.pool, uid)
                .map_err(|_| invalid_device())?,
            QualificationMapping::Replicated(volume) => {
                self.disconnect_namespace(volume)?;
                if !self.namespace_disconnected(volume)? {
                    return Err(invalid_device());
                }
            }
        }
        disposable.remove(&uid);
        Ok(())
    }

    fn pool_usage(&self) -> Result<ThinPoolUsage, StorageError> {
        self.thin_pool.sample().map(|(_, usage)| usage)
    }
}

struct MediaDevice {
    identity: String,
    media: DiskfulMedia,
}

fn read_media_leaves(
    path: &Path,
    devices: &Path,
    protected: &BTreeSet<String>,
    visited: &mut BTreeSet<PathBuf>,
    leaves: &mut Vec<MediaDevice>,
) -> Result<(), StorageError> {
    let path = path.canonicalize().map_err(|_| invalid_device())?;
    if !path.starts_with(devices) || visited.len() >= 128 {
        return Err(invalid_device());
    }
    if !visited.insert(path.clone()) {
        return Ok(());
    }
    if path.join("partition").exists() {
        return read_media_leaves(
            path.parent().ok_or_else(invalid_device)?,
            devices,
            protected,
            visited,
            leaves,
        );
    }
    let children = fs::read_dir(path.join("slaves")).map_err(|_| invalid_device())?;
    let children = children
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid_device())?;
    if !children.is_empty() {
        for child in children {
            read_media_leaves(&child.path(), devices, protected, visited, leaves)?;
        }
        return Ok(());
    }
    let wwid = fs::read_to_string(path.join("wwid"))
        .or_else(|_| fs::read_to_string(path.join("device/wwid")))
        .map_err(|_| invalid_device())?;
    let wwid = wwid.trim().to_owned();
    if wwid.is_empty() {
        return Err(invalid_device());
    }
    let kind = if path.components().any(|part| part.as_os_str() == "nvme") {
        MediaKind::Nvme
    } else {
        match fs::read_to_string(path.join("queue/rotational"))
            .map_err(|_| invalid_device())?
            .trim()
        {
            "0" => MediaKind::Ssd,
            "1" => MediaKind::Rotational,
            _ => return Err(invalid_device()),
        }
    };
    let power_loss_protection = kind == MediaKind::Nvme && protected.contains(&wwid);
    leaves.push(MediaDevice {
        identity: wwid,
        media: DiskfulMedia {
            kind,
            power_loss_protection,
        },
    });
    Ok(())
}

pub fn qualify_pool(
    pool: &PoolIdentity,
    profile: &DataPathProfile,
) -> Result<PoolQualification, StorageError> {
    let _trial = pool
        .path
        .qualification
        .try_lock()
        .map_err(|_| StorageError::Busy)?;
    let check_profile = || {
        if pool.path.current_profile()? != *profile
            || pool.path.current_media()? != pool.media
            || !profile.flush
            || !profile.fua
        {
            return Err(StorageError::Invalid("pool qualification profile changed"));
        }
        Ok(())
    };
    check_profile()?;
    let measured_at_unix_ms = now_ms()?;
    let uid = pool.path.trial_uid();
    let _commissioned = pool.path.commissioned_lock(uid)?;
    if !pool
        .path
        .disposable
        .lock()
        .map_err(|_| invalid_device())?
        .is_empty()
    {
        return Err(StorageError::Busy);
    }
    let mut pin = match pool.path.create(uid) {
        Ok(pin) => pin,
        Err(error) => {
            pool.path.remove(uid)?;
            return Err(error);
        }
    };
    let measured = measure(|workload| pin.run(workload));
    let settled = pin.settled;
    drop(pin);
    if settled {
        pool.path.remove(uid)?;
    }
    let measurements = measured?;
    check_profile()?;
    let thin_pool = pool.path.pool_usage()?;
    Ok(PoolQualification {
        pool_id: pool.id.clone(),
        media: pool.media,
        profile: profile.clone(),
        thin_pool,
        measured_at_unix_ms,
        valid_until_unix_ms: measured_at_unix_ms + VALID_MS,
        sustained_read: MeasuredIo {
            iops: measurements.random_4k[0].read.iops,
            mbps: measurements.sequential[0].read.mbps,
        },
        sustained_write: MeasuredIo {
            iops: measurements.random_4k[1].write.iops,
            mbps: measurements.sequential[1].write.mbps,
        },
        random_4k: measurements.random_4k,
        sequential: measurements.sequential,
        mixed_workload: measurements.mixed,
        rebuild: measurements.rebuild,
        copy: measurements.copy,
    })
}

struct Measurements {
    random_4k: Vec<WorkloadMeasurement>,
    sequential: Vec<WorkloadMeasurement>,
    mixed: Vec<WorkloadMeasurement>,
    copy: MeasuredIo,
    rebuild: MeasuredIo,
}

fn measure(
    mut run: impl FnMut(Workload) -> Result<Sample, StorageError>,
) -> Result<Measurements, StorageError> {
    run(Workload {
        block: 1 << 20,
        jobs: 1,
        read_percent: 0,
        random: false,
        prepare: true,
    })?;
    let mut trial = |random, block, jobs, read_percent| {
        let sample = run(Workload {
            block,
            jobs,
            read_percent,
            random,
            prepare: false,
        })?;
        let read = Sample::rate(sample.read, block);
        let write = Sample::rate(sample.written, block);
        if (read_percent != 0 && read.iops == 0) || (read_percent != 100 && write.iops == 0) {
            return Err(StorageError::Invalid("incomplete qualification workload"));
        }
        Ok(WorkloadMeasurement {
            fio_version: Sample::ENGINE.into(),
            io_engine: "direct-pread-pwrite".into(),
            direct_io: true,
            block_size_bytes: block,
            io_depth: 1,
            jobs,
            working_set_bytes: WORKING_SET,
            read_percent,
            warmup_seconds: WARMUP,
            duration_seconds: WINDOW,
            read,
            write,
        })
    };
    let random_4k = vec![trial(true, 4096, 1, 100)?, trial(true, 4096, 1, 0)?];
    let sequential = vec![trial(false, 1 << 20, 1, 100)?, trial(false, 1 << 20, 1, 0)?];
    let mixed = [4096, 16384, 65536, 262144, 1 << 20]
        .into_iter()
        .map(|block| trial(true, block, 4, 50))
        .collect::<Result<_, _>>()?;
    let copy = background_budget(&trial(false, 256 << 10, 1, 50)?);
    let rebuild = background_budget(&trial(false, 1 << 20, 1, 50)?);
    Ok(Measurements {
        random_4k,
        sequential,
        mixed,
        copy,
        rebuild,
    })
}

fn background_budget(workload: &WorkloadMeasurement) -> MeasuredIo {
    MeasuredIo {
        iops: workload.read.iops.min(workload.write.iops),
        mbps: workload.read.mbps.min(workload.write.mbps),
    }
}

#[derive(Serialize)]
struct Publication<'a> {
    boot_id: &'a str,
    kernel_version: &'a str,
    inventory: StorageInventory,
}

/// Stage the current report for the node's existing leased inventory
/// publication. Refresh pool utilization and compare live profiles each time.
pub fn publish_qualification(
    pools: &[PoolIdentity],
    mut inventory: StorageInventory,
) -> Result<(), StorageError> {
    let boot_id = read_identity("/proc/sys/kernel/random/boot_id")?;
    let kernel_version = read_identity("/proc/sys/kernel/osrelease")?;
    let now = now_ms()?;
    inventory.pools.retain_mut(|evidence| {
        let Some(pool) = pools.iter().find(|pool| pool.id == evidence.pool_id) else {
            return false;
        };
        let (Ok(profile), Ok(media), Ok(usage)) = (pool.path.current_profile(), pool.path.current_media(), pool.path.pool_usage()) else {
            return false;
        };
        if !evidence.is_current(&pool.id, &profile, now) || profile.kernel_version != kernel_version
            || evidence.media != media || pool.media != media {
            return false;
        }
        evidence.thin_pool = usage;
        evidence.valid_until_unix_ms = evidence.valid_until_unix_ms.min(now.saturating_add(PUBLICATION_VALID_MS));
        let alerts = ThinPoolAlerts::from(usage);
        for (dimension, alert) in [("data", alerts.data), ("metadata", alerts.metadata)] {
            if let Some(level) = alert {
                tracing::warn!(pool = %pool.id, dimension, ?level, "Thin pool usage threshold reached");
            }
        }
        true
    });
    let path = Path::new("/run/cloudverve/storage-qualification.json");
    persist_json(
        path,
        &Publication {
            boot_id: &boot_id,
            kernel_version: &kernel_version,
            inventory,
        },
    )
    .map_err(|_| StorageError::Invalid("cannot stage storage qualification"))
}

fn read_identity(path: &str) -> Result<String, StorageError> {
    fs::read_to_string(path)
        .map(|value| value.trim().to_owned())
        .map_err(|_| StorageError::Invalid("cannot read qualification host identity"))
}

fn now_ms() -> Result<u64, StorageError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|elapsed| elapsed.as_millis())
        .and_then(|ms| u64::try_from(ms).ok())
        .ok_or(StorageError::Invalid("invalid qualification clock"))
}

fn invalid_device() -> StorageError {
    StorageError::Invalid("qualification volume is not an eligible block device")
}

/// Read the active thin-pool target through the documented device-mapper ABI.
/// The assigned path is the pool target, distinct from its thin volumes.
pub struct ThinPoolDevice {
    path: PathBuf,
    #[cfg(test)]
    block_fixture: Option<PathBuf>,
}

impl ThinPoolDevice {
    pub fn new(path: PathBuf) -> Result<Self, StorageError> {
        if !path.starts_with("/dev/mapper") || path.file_name().is_none() {
            return Err(StorageError::Invalid("invalid thin-pool target"));
        }
        Ok(Self {
            path,
            #[cfg(test)]
            block_fixture: None,
        })
    }

    fn block_sys_path(&self) -> Result<PathBuf, StorageError> {
        #[cfg(test)]
        if let Some(path) = &self.block_fixture {
            return Ok(path.clone());
        }
        let number = block_number(&self.path).map_err(|_| invalid_device())?;
        Ok(Path::new("/sys/dev/block").join(number))
    }

    pub fn sample(&self) -> Result<(String, ThinPoolUsage), StorageError> {
        let uuid = fs::read_to_string(self.block_sys_path()?.join("dm/uuid"))
            .map_err(|_| invalid_device())?;
        let table = self.dm("table")?;
        let status = self.dm("status")?;
        let usage = pool_usage(&table, &status)?;
        let mut hash = Sha256::new();
        hash.update(uuid.as_bytes());
        hash.update(table.as_bytes());
        Ok((format!("{:x}", hash.finalize()), usage))
    }

    fn dm(&self, verb: &str) -> Result<String, StorageError> {
        let output = host_command(
            HostCommand::new(Tool::Dmsetup)
                .args(args![verb, "--target", "thin-pool"])
                .arg(&self.path),
            "could not inspect thin-pool target",
        )
        .map_err(|_| invalid_device())?;
        String::from_utf8(output.stdout).map_err(|_| invalid_device())
    }
}

fn pool_usage(table: &str, status: &str) -> Result<ThinPoolUsage, StorageError> {
    use cv_node_inventory::storage::PoolUsage;

    let invalid = || StorageError::Invalid("unhealthy or unrecognized thin-pool target");
    let table: Vec<_> = table.split_ascii_whitespace().collect();
    let status: Vec<_> = status.split_ascii_whitespace().collect();
    let (
        ["0", length, "thin-pool", _, _, block, ..],
        ["0", observed, "thin-pool", _, metadata, data, _, "rw", _, _, "-", ..],
    ) = (table.as_slice(), status.as_slice())
    else {
        return Err(invalid());
    };
    if length != observed {
        return Err(invalid());
    }
    let block_bytes = block
        .parse::<u64>()
        .ok()
        .filter(|sectors| (128..=2_097_152).contains(sectors))
        .ok_or_else(invalid)?
        * 512;
    let usage = |blocks: &str, unit| {
        let (used, total) = blocks.split_once('/').ok_or_else(invalid)?;
        let bytes = |count: &str| {
            count
                .parse::<u64>()
                .ok()
                .and_then(|n| n.checked_mul(unit))
                .ok_or_else(invalid)
        };
        let usage = PoolUsage {
            total_bytes: bytes(total)?,
            used_bytes: bytes(used)?,
        };
        if usage.total_bytes == 0 || usage.used_bytes > usage.total_bytes {
            return Err(invalid());
        }
        Ok(usage)
    };
    Ok(ThinPoolUsage {
        data: usage(data, block_bytes)?,
        metadata: usage(metadata, 4096)?,
    })
}

/// Use the original fio evidence on every refresh so a short publication
/// deadline cannot extend the underlying qualification. The node's leased
/// reporter consumes the staged file through its standard inventory path.
pub async fn maintain_qualification(
    pools: Arc<[PoolIdentity]>,
    evidence: StorageInventory,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<(), StorageError> {
    let mut refresh = tokio::time::interval(std::time::Duration::from_secs(20));
    refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    while !*shutdown.borrow() {
        tokio::select! {
            _ = refresh.tick() => {
                let pools = pools.clone();
                let evidence = evidence.clone();
                tokio::task::spawn_blocking(move || publish_qualification(&pools, evidence))
                    .await.map_err(|_| StorageError::Invalid("qualification publisher stopped"))??;
            }
            changed = shutdown.changed() => if changed.is_err() { break; }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    mod drbd;

    #[test]
    fn thin_pool_status_uses_separate_data_and_metadata_block_sizes() {
        let table = "0 409600 thin-pool 253:1 253:2 128 1 0";
        let status =
            "0 409600 thin-pool 7 35/50 50/500 - rw discard_passdown queue_if_no_space - 1";
        let observed = pool_usage(table, status).unwrap();
        assert_eq!(observed.data.used_bytes, 50 * 65_536);
        assert_eq!(observed.metadata.used_bytes, 35 * 4096);
        assert!(pool_usage(table, &status.replace("rw", "ro")).is_err());
        assert!(pool_usage(table, &status.replace("35/50", "51/50")).is_err());
    }

    #[test]
    #[ignore = "Controller: needs an operator-assigned disposable LVM thin pool"]
    fn kernel_linux_provider_allocates_pins_and_removes_a_disposable_thin_volume() {
        let config = |var| std::env::var(var).expect("set the qualification fixture pool");
        let path = LinuxQualificationPath::new(
            config("CV_QUALIFICATION_VG"),
            config("CV_QUALIFICATION_THIN_POOL"),
            config("CV_QUALIFICATION_LINK"),
            BTreeSet::new(),
            QualificationMapping::Local,
        )
        .unwrap();
        let uid = path.trial_uid();
        let result = path.create_local(uid);
        if let Ok(pin) = &result {
            assert!(pin.settled);
            assert!(path
                .volumes
                .qualification_identity(&path.pool, uid)
                .unwrap()
                .is_some());
        }
        let success = result.is_ok();
        drop(result);
        path.remove(uid).unwrap();
        assert!(path
            .volumes
            .inspect(&path.pool.volume_group, uid)
            .unwrap()
            .is_none());
        assert!(success);
    }

    #[test]
    fn linux_provider_constructs_a_real_local_disposable_recipe() {
        let path = LinuxQualificationPath::new(
            "fixture-vg".into(),
            "fixture-pool".into(),
            "eth0".into(),
            BTreeSet::new(),
            QualificationMapping::Local,
        )
        .unwrap();
        assert_eq!(path.pool.size_bytes, WORKING_SET);
        assert_eq!(
            path.thin_pool.path,
            Path::new("/dev/mapper/fixture--vg-fixture--pool-tpool")
        );
        assert_ne!(path.trial_uid(), path.trial_uid());
        assert_eq!(
            path.mapping_profile().unwrap().replication,
            ReplicationMode::Local
        );
    }
}
