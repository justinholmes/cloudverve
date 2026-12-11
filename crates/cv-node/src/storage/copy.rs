//! Pinned block I/O for clone payload and retained ciphertext extents.

use std::{
    fs::{self, File, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, FileTypeExt, MetadataExt},
    },
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use cv_hostcmd::{args, HostCommand, Tool};
use cv_storage::{
    clone::{CopyChunk, CopyDestination, CopyRead, CopyWrite, COPY_CHUNK_BYTES},
    fabric::{StorageAction, StorageCommand, StorageObservation},
    model::{IoLimits, SnapshotCopy},
    snapshot::SnapshotVolume,
};
use sha2::{Digest, Sha256};
use tonic::Status;
use zeroize::Zeroizing;

use super::{
    before_mutation,
    crypt::{block_number, Crypt},
    host::LinuxHost,
    host_command, sync_deadline,
};

pub(super) struct PinnedBlock {
    file: File,
    pub path: PathBuf,
    pub number: String,
    pub bytes: u64,
    pub uuid: Option<String>,
}

#[allow(clippy::result_large_err)]
impl PinnedBlock {
    pub fn open(path: &Path, writable: bool) -> Result<Self, Status> {
        let expected = block_number(path)?;
        let file = OpenOptions::new()
            .read(true)
            .write(writable)
            .open(path)
            .map_err(|_| unverified())?;
        Self::from_fd(path, file, expected)
    }

    pub fn identity(path: &Path) -> Result<Self, Status> {
        use rustix::fs::{Mode, OFlags};
        let expected = block_number(path)?;
        let fd = rustix::fs::open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty())
            .map_err(|_| unverified())?;
        Self::from_fd(path, fd.into(), expected)
    }

    fn from_fd(path: &Path, file: File, expected: String) -> Result<Self, Status> {
        let metadata = file.metadata().map_err(|_| unverified())?;
        if !metadata.file_type().is_block_device() {
            return Err(unverified());
        }
        let number = format!(
            "{}:{}",
            rustix::fs::major(metadata.rdev()),
            rustix::fs::minor(metadata.rdev())
        );
        if expected != number {
            return Err(unverified());
        }
        let bytes = fs::read_to_string(Path::new("/sys/dev/block").join(&number).join("size"))
            .map_err(|_| unverified())?
            .trim()
            .parse::<u64>()
            .ok()
            .and_then(|sectors| sectors.checked_mul(512))
            .filter(|bytes| *bytes > 0)
            .ok_or_else(unverified)?;
        Ok(Self {
            file,
            path: path.to_owned(),
            number,
            bytes,
            uuid: None,
        })
    }

    pub fn dm(path: &Path, uuid: &str, writable: bool) -> Result<Self, Status> {
        let mut pin = Self::open(path, writable)?;
        pin.verify_dm_uuid(uuid)?;
        Ok(pin)
    }

    pub fn verify_dm_uuid(&mut self, uuid: &str) -> Result<(), Status> {
        if self.field("dm/uuid")? != uuid {
            return Err(unverified());
        }
        self.uuid = Some(uuid.into());
        self.verify_path()
    }

    fn field(&self, field: &str) -> Result<String, Status> {
        fs::read_to_string(Path::new("/sys/dev/block").join(&self.number).join(field))
            .map(|text| text.trim().into())
            .map_err(|_| unverified())
    }

    pub fn readonly(&self) -> Result<bool, Status> {
        self.flag("ro")
    }

    pub fn suspended(&self) -> Result<bool, Status> {
        self.flag("dm/suspended")
    }

    fn flag(&self, field: &str) -> Result<bool, Status> {
        match self.field(field)?.as_str() {
            "0" => Ok(false),
            "1" => Ok(true),
            _ => Err(unverified()),
        }
    }

    pub fn verify_path(&self) -> Result<(), Status> {
        if block_number(&self.path)? != self.number {
            return Err(unverified());
        }
        if let Some(id) = &self.uuid {
            if self.field("dm/uuid")? != *id {
                return Err(unverified());
            }
        }
        Ok(())
    }

    pub fn verify_slave(&self, raw: &Self) -> Result<(), Status> {
        self.verify_path()?;
        raw.verify_path()?;
        let mut slaves = fs::read_dir(
            Path::new("/sys/dev/block")
                .join(&self.number)
                .join("slaves"),
        )
        .map_err(|_| unverified())?;
        let slave = slaves
            .next()
            .ok_or_else(unverified)?
            .map_err(|_| unverified())?;
        if slaves.next().is_some()
            || fs::read_to_string(slave.path().join("dev"))
                .map_err(|_| unverified())?
                .trim()
                != raw.number
        {
            return Err(unverified());
        }
        Ok(())
    }

    pub(super) fn descriptor_path(&self) -> PathBuf {
        PathBuf::from(format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            self.file.as_raw_fd()
        ))
    }

    pub fn sync(&self) -> Result<(), Status> {
        before_mutation()?;
        self.file.sync_all().map_err(|_| unverified())
    }

    fn read(&self, offset: u64, bytes: &mut [u8]) -> Result<(), Status> {
        before_mutation()?;
        if offset
            .checked_add(bytes.len() as u64)
            .is_none_or(|end| end > self.bytes)
        {
            return Err(unverified());
        }
        self.file
            .read_exact_at(bytes, offset)
            .map_err(|_| unverified())
    }

    fn write(&self, offset: u64, bytes: &[u8]) -> Result<(), Status> {
        before_mutation()?;
        if self.readonly()?
            || offset
                .checked_add(bytes.len() as u64)
                .is_none_or(|end| end > self.bytes)
        {
            return Err(unverified());
        }
        self.file
            .write_all_at(bytes, offset)
            .map_err(|_| unverified())
    }
}

#[allow(clippy::result_large_err)]
impl LinuxHost {
    pub(super) fn copy_effect(
        &self,
        cmd: &StorageCommand,
        key: Option<&[u8; 32]>,
    ) -> Result<Option<StorageObservation>, Status> {
        use StorageAction as A;
        use StorageObservation as O;
        Ok(Some(match &cmd.action {
            A::ReadCopy(request) => O::CopyRead(self.read_copy(cmd, request, key)?),
            A::WriteCopy(request) => {
                self.write_copy(cmd, request, key)?;
                O::CopyWritten(request.chunk.proof.clone())
            }
            A::SealCopy { volume, bytes } => {
                if volume.disk_uid != cmd.binding.disk_uid || *bytes != volume.volume.size_bytes {
                    return Err(unverified());
                }
                O::CopySealed(
                    self.volumes
                        .seal(volume, &cmd.binding.recipient.node_id, *bytes)?,
                )
            }
            A::CloseCopySource(request) => {
                if request.copy.node_id != cmd.binding.recipient.node_id {
                    return Err(unverified());
                }
                self.close_copy_source(&request.volume, Some(&request.copy))?;
                O::CopySourceClosed(request.volume.snapshot_uid)
            }
            A::CloseClone { luks_uuid } => {
                self.target.verify_inaccessible(cmd.binding.disk_uid)?;
                Crypt::close(cmd.binding.disk_uid, *luks_uuid)?;
                if !Crypt::absent(cmd.binding.disk_uid, *luks_uuid)? {
                    return Err(unverified());
                }
                O::CloneClosed(*luks_uuid)
            }
            _ => return Ok(None),
        }))
    }

    fn read_copy(
        &self,
        cmd: &StorageCommand,
        request: &CopyRead,
        key: Option<&[u8; 32]>,
    ) -> Result<CopyChunk, Status> {
        if request.copy.node_id != cmd.binding.recipient.node_id
            || !request.volume.accepts(&request.copy)
            || !request.offset.is_multiple_of(512)
            || !request.bytes.is_multiple_of(512)
            || request.bytes > COPY_CHUNK_BYTES
        {
            return Err(unverified());
        }
        let raw = self.volumes.pin_copy(&request.volume, &request.copy)?;
        let data = if let Some(uuid) = request.luks_uuid {
            let extent = source_extent(&request.volume, &request.copy, &raw)?;
            pin_crypt(
                request.volume.snapshot_uid,
                &extent,
                uuid,
                key.ok_or_else(unverified)?,
                true,
            )?
        } else {
            raw
        };
        let extent_bytes = request.copy.length_bytes.min(data.bytes);
        if request
            .offset
            .checked_add(request.bytes)
            .is_none_or(|end| end > extent_bytes)
        {
            return Err(unverified());
        }
        let mut bytes = Zeroizing::new(vec![0; request.bytes as usize]);
        let began = Instant::now();
        for (index, chunk) in bytes.chunks_mut(4096).enumerate() {
            throttle(
                began,
                request.limits,
                index as u64 + 1,
                (index * 4096 + chunk.len()) as u64,
            )?;
            data.read(request.offset + (index * 4096) as u64, chunk)?;
        }
        Ok(CopyChunk::new(
            request.volume.snapshot_uid,
            request.offset,
            extent_bytes,
            std::mem::take(&mut *bytes),
        ))
    }

    fn write_copy(
        &self,
        cmd: &StorageCommand,
        request: &CopyWrite,
        key: Option<&[u8; 32]>,
    ) -> Result<(), Status> {
        let uid = cmd.binding.disk_uid;
        let chunk = &request.chunk;
        if !chunk.valid() || chunk.proof.bytes == 0 {
            return Err(unverified());
        }
        let (data, _raw) = match &request.destination {
            CopyDestination::Repair(volume) => {
                if volume.disk_uid != uid
                    || volume.snapshot_uid != chunk.proof.snapshot_uid
                    || volume.volume.size_bytes != chunk.proof.extent_bytes
                {
                    return Err(unverified());
                }
                (self.volumes.rebuild(volume)?, None)
            }
            CopyDestination::Clone {
                volume,
                drbd,
                local_pool,
            } => {
                self.verify_format_device(uid, volume, drbd.as_ref())?;
                let raw = match (drbd, local_pool) {
                    (Some(resource), None) if self.drbd.device(resource, uid)? == volume.device => {
                        PinnedBlock::open(&volume.device, false)?
                    }
                    (None, Some((pool_id, backing))) => {
                        let verified = self.volumes.pin_backing(backing, pool_id, uid)?;
                        if verified.path != volume.device {
                            return Err(unverified());
                        }
                        verified
                    }
                    _ => return Err(unverified()),
                };
                let data = pin_crypt(
                    uid,
                    &raw,
                    volume.luks_uuid,
                    key.ok_or_else(unverified)?,
                    false,
                )?;
                (data, Some(raw))
            }
        };
        if chunk.proof.extent_bytes > data.bytes {
            return Err(unverified());
        }
        let began = Instant::now();
        for (index, bytes) in chunk.data.chunks(4096).enumerate() {
            throttle(
                began,
                request.limits,
                index as u64 + 1,
                (index * 4096 + bytes.len()) as u64,
            )?;
            data.write(chunk.proof.offset + (index * 4096) as u64, bytes)?;
        }
        data.sync()?;
        rustix::fs::fadvise(
            &data.file,
            chunk.proof.offset,
            std::num::NonZeroU64::new(chunk.proof.bytes),
            rustix::fs::Advice::DontNeed,
        )
        .map_err(|_| unverified())?;
        let mut verified = Zeroizing::new(vec![0; chunk.data.len()]);
        let began = Instant::now();
        for (index, bytes) in verified.chunks_mut(4096).enumerate() {
            throttle(
                began,
                request.limits,
                index as u64 + 1,
                (index * 4096 + bytes.len()) as u64,
            )?;
            data.read(chunk.proof.offset + (index * 4096) as u64, bytes)?;
        }
        if <[u8; 32]>::from(Sha256::digest(verified.as_slice())) != chunk.proof.digest {
            return Err(Status::data_loss("copied extent failed verification"));
        }
        Ok(())
    }

    pub(super) fn close_copy_source(
        &self,
        volume: &SnapshotVolume,
        copy: Option<&SnapshotCopy>,
    ) -> Result<(), Status> {
        let name = extent_name(volume);
        let path = Path::new("/dev/mapper").join(&name);
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(unverified()),
            Ok(_) => {}
        }
        let copy = copy.ok_or_else(unverified)?;
        let raw = self.volumes.pin_copy(volume, copy)?;
        let extent = existing_extent(volume, copy, &raw)?;
        Crypt::close_source(volume.snapshot_uid, &extent.descriptor_path())?;
        drop(extent);
        host_command(
            HostCommand::new(Tool::Dmsetup).args(args!["remove", "--uuid", &name]),
            "could not remove the capture extent mapping",
        )?;
        Ok(())
    }
}

#[allow(clippy::result_large_err)]
fn pin_crypt(
    uid: uuid::Uuid,
    raw: &PinnedBlock,
    uuid: uuid::Uuid,
    key: &[u8; 32],
    readonly: bool,
) -> Result<PinnedBlock, Status> {
    let device = raw.descriptor_path();
    let path = Crypt::open_copy(uid, &device, uuid, key, readonly)?;
    let name = Crypt::name(uid);
    let pin = PinnedBlock::dm(
        &path,
        &format!("CRYPT-LUKS2-{}-{name}", uuid.simple()),
        !readonly,
    )?;
    pin.verify_slave(raw)?;
    if pin.readonly()? != readonly {
        return Err(unverified());
    }
    Ok(pin)
}

fn extent_name(volume: &SnapshotVolume) -> String {
    format!(
        "cv-capture-{}-{}",
        volume.snapshot_uid.simple(),
        volume.barrier_id.simple()
    )
}

#[allow(clippy::result_large_err)]
fn source_extent(
    volume: &SnapshotVolume,
    copy: &SnapshotCopy,
    raw: &PinnedBlock,
) -> Result<PinnedBlock, Status> {
    let name = extent_name(volume);
    let path = Path::new("/dev/mapper").join(&name);
    if fs::symlink_metadata(&path).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    {
        let table = format!("0 {} linear {} 0", copy.length_bytes / 512, raw.number);
        host_command(
            HostCommand::new(Tool::Dmsetup).args(args![
                "create",
                &name,
                "--uuid",
                &name,
                "--readonly",
                "--table",
                &table,
            ]),
            "could not open a read-only capture extent",
        )?;
    }
    existing_extent(volume, copy, raw)
}

#[allow(clippy::result_large_err)]
fn existing_extent(
    volume: &SnapshotVolume,
    copy: &SnapshotCopy,
    raw: &PinnedBlock,
) -> Result<PinnedBlock, Status> {
    let name = extent_name(volume);
    let path = Path::new("/dev/mapper").join(&name);
    let extent = PinnedBlock::dm(&path, &name, false)?;
    extent.verify_slave(raw)?;
    let table = host_command(
        HostCommand::new(Tool::Dmsetup).args(args!["table", "--uuid", &name]),
        "could not verify captured extent table",
    )?;
    let expected = format!("0 {} linear {} 0", copy.length_bytes / 512, raw.number);
    if !extent.readonly()?
        || extent.bytes != copy.length_bytes
        || std::str::from_utf8(&table.stdout).ok().map(str::trim) != Some(expected.as_str())
    {
        return Err(unverified());
    }
    Ok(extent)
}

#[allow(clippy::result_large_err)]
fn throttle(start: Instant, limits: IoLimits, operations: u64, bytes: u64) -> Result<(), Status> {
    if limits.iops == 0 || limits.mbps == 0 {
        return Err(unverified());
    }
    let nanos = (operations * 1_000_000_000)
        .div_ceil(limits.iops)
        .max((bytes * 1_000).div_ceil(limits.mbps));
    let due = start + Duration::from_nanos(nanos);
    if sync_deadline().is_some_and(|deadline| due >= deadline) {
        return Err(Status::deadline_exceeded(
            "copy range exceeds its I/O budget",
        ));
    }
    thread::sleep(due.saturating_duration_since(Instant::now()));
    before_mutation()
}

fn unverified() -> Status {
    Status::failed_precondition("copy block identity or extent is unverified")
}
