//! UID-owned thin logical volumes in operator-assigned pools.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

use cv_hostcmd::{args, HostCommand, Tool};
use cv_storage::{fabric::BackingVolume, model::DiskUid};
use serde::Deserialize;
use tonic::Status;

use super::host_command;

#[derive(Clone)]
pub struct ThinVolumes {
    pools: BTreeSet<(String, String)>,
    qualified: BTreeMap<String, (String, String)>,
}

#[derive(Deserialize)]
struct Report {
    report: Vec<Volumes>,
}

#[derive(Deserialize)]
struct Volumes {
    lv: Vec<Volume>,
}

#[derive(Deserialize)]
struct Volume {
    vg_name: String,
    lv_name: String,
    pool_lv: String,
    lv_size: String,
    lv_tags: String,
    lv_active: String,
    vg_uuid: String,
    lv_uuid: String,
    lv_kernel_major: String,
    lv_kernel_minor: String,
    origin_uuid: String,
    lv_attr: String,
}

#[allow(clippy::result_large_err)]
impl ThinVolumes {
    pub fn new(pools: BTreeSet<(String, String)>) -> Result<Self, Status> {
        if pools
            .iter()
            .any(|(vg, pool)| !valid_name(vg) || !valid_name(pool))
        {
            return Err(Status::invalid_argument("invalid storage pool"));
        }
        Ok(Self {
            pools,
            qualified: BTreeMap::new(),
        })
    }

    pub fn with_qualified_pools(
        qualified: BTreeMap<String, (String, String)>,
    ) -> Result<Self, Status> {
        let pools = qualified.values().cloned().collect();
        let mut volumes = Self::new(pools)?;
        if qualified.keys().any(|id| !valid_name(id)) || qualified.len() != volumes.pools.len() {
            return Err(Status::invalid_argument(
                "invalid qualified pool assignment",
            ));
        }
        volumes.qualified = qualified;
        Ok(volumes)
    }

    pub(super) fn verify_qualified(
        &self,
        id: &str,
        spec: &BackingVolume,
        uid: DiskUid,
    ) -> Result<(), Status> {
        self.verify_pool(id, spec)?;
        if let Some(volume) = self.inspect_assigned(spec, uid)? {
            if size(&volume)? != spec.size_bytes {
                return Err(Status::failed_precondition(
                    "thin volume size differs from reservation",
                ));
            }
        }
        Ok(())
    }

    fn verify_pool(&self, id: &str, spec: &BackingVolume) -> Result<(), Status> {
        if self.qualified.get(id) != Some(&(spec.volume_group.clone(), spec.thin_pool.clone())) {
            return Err(Status::permission_denied(
                "thin pool differs from the qualified reservation",
            ));
        }
        self.assigned(spec)
    }

    pub fn name(uid: DiskUid) -> String {
        format!("cv-{}", uid.simple())
    }

    pub fn device(volume_group: &str, uid: DiskUid) -> PathBuf {
        PathBuf::from("/dev")
            .join(volume_group)
            .join(Self::name(uid))
    }

    fn volume(&self, volume_group: &str, uid: DiskUid) -> Result<Option<Volume>, Status> {
        if !self.pools.iter().any(|(vg, _)| vg == volume_group) {
            return Err(Status::permission_denied("unassigned storage volume group"));
        }
        let name = Self::name(uid);
        let output = host_command(
            HostCommand::new(Tool::Lvs).args(args![
                "--reportformat",
                "json",
                "--units",
                "b",
                "--nosuffix",
                "-o",
                "vg_name,lv_name,pool_lv,lv_size,lv_tags,lv_active,vg_uuid,lv_uuid,lv_kernel_major,lv_kernel_minor,origin_uuid,lv_attr",
                volume_group,
            ]),
            "could not inspect thin volumes",
        )?;
        let report: Report = serde_json::from_slice(&output.stdout)
            .map_err(|_| Status::failed_precondition("invalid logical volume report"))?;
        let mut volumes = report
            .report
            .into_iter()
            .flat_map(|report| report.lv)
            .filter(|volume| volume.vg_name == volume_group && volume.lv_name == name);
        let Some(volume) = volumes.next() else {
            return Ok(None);
        };
        if volumes.next().is_some()
            || !volume.lv_tags.split(',').any(|tag| tag == name)
            || !self
                .pools
                .contains(&(volume_group.into(), volume.pool_lv.clone()))
        {
            return Err(Status::failed_precondition(
                "logical volume ownership is unverified",
            ));
        }
        Ok(Some(volume))
    }

    pub fn inspect(&self, volume_group: &str, uid: DiskUid) -> Result<Option<u64>, Status> {
        self.volume(volume_group, uid)?
            .map(|volume| size(&volume))
            .transpose()
    }

    pub fn verify_device(&self, path: &std::path::Path, uid: DiskUid) -> Result<(), Status> {
        for (vg, _) in &self.pools {
            if Self::device(vg, uid) == path
                && self
                    .volume(vg, uid)?
                    .is_some_and(|lv| lv.lv_active == "active")
            {
                return Ok(());
            }
        }
        Err(Status::failed_precondition(
            "backing device ownership is unverified",
        ))
    }

    fn assigned(&self, spec: &BackingVolume) -> Result<(), Status> {
        if !self
            .pools
            .contains(&(spec.volume_group.clone(), spec.thin_pool.clone()))
        {
            return Err(Status::permission_denied("unassigned thin pool"));
        }
        if spec.size_bytes == 0 || !spec.size_bytes.is_multiple_of(512) {
            return Err(Status::invalid_argument("invalid thin volume size"));
        }
        Ok(())
    }

    fn inspect_assigned(
        &self,
        spec: &BackingVolume,
        uid: DiskUid,
    ) -> Result<Option<Volume>, Status> {
        self.assigned(spec)?;
        let existing = self.volume(&spec.volume_group, uid)?;
        if existing
            .as_ref()
            .is_some_and(|volume| volume.pool_lv != spec.thin_pool)
        {
            return Err(Status::failed_precondition(
                "logical volume uses another pool",
            ));
        }
        Ok(existing)
    }

    pub(super) fn healthy_for_grow(
        &self,
        spec: &BackingVolume,
        uid: DiskUid,
        previous_bytes: u64,
    ) -> Result<bool, Status> {
        let Some(volume) = self.inspect_assigned(spec, uid)? else {
            return Ok(false);
        };
        Ok(volume.lv_active == "active"
            && previous_bytes != 0
            && (previous_bytes..=spec.size_bytes).contains(&size(&volume)?))
    }

    pub fn prepared(&self, spec: &BackingVolume, uid: DiskUid) -> Result<bool, Status> {
        let Some(volume) = self.inspect_assigned(spec, uid)? else {
            return Ok(false);
        };
        Ok(size(&volume)? == spec.size_bytes && volume.lv_active == "active")
    }

    pub fn removed(&self, spec: &BackingVolume, uid: DiskUid) -> Result<bool, Status> {
        Ok(self.inspect_assigned(spec, uid)?.is_none())
    }

    pub fn prepare(&self, spec: &BackingVolume, uid: DiskUid) -> Result<(), Status> {
        self.prepare_volume(spec, uid, None)
    }

    pub(super) fn prepare_qualification(
        &self,
        spec: &BackingVolume,
        uid: DiskUid,
    ) -> Result<(), Status> {
        if uid.is_nil() || self.inspect_assigned(spec, uid)?.is_some() {
            return Err(Status::failed_precondition(
                "qualification requires a fresh volume",
            ));
        }
        self.prepare_volume(spec, uid, Some(qualification_tag(uid)))
    }

    fn prepare_volume(
        &self,
        spec: &BackingVolume,
        uid: DiskUid,
        tag: Option<String>,
    ) -> Result<(), Status> {
        let current = self.inspect_assigned(spec, uid)?;
        let name = Self::name(uid);
        match current {
            Some(volume)
                if tag.is_none()
                    && !disposable_tagged(&volume, uid)
                    && size(&volume)? == spec.size_bytes =>
            {
                if volume.lv_active != "active" {
                    host_command(
                        HostCommand::new(Tool::Lvchange)
                            .args(args!["--activate", "y"])
                            .arg(Self::device(&spec.volume_group, uid)),
                        "could not activate thin volume",
                    )?;
                }
            }
            Some(_) => {
                return Err(Status::failed_precondition(
                    "thin volume size differs from reservation",
                ))
            }
            None => {
                let pool = format!("{}/{}", spec.volume_group, spec.thin_pool);
                let bytes = format!("{}b", spec.size_bytes);
                let mut command = HostCommand::new(Tool::Lvcreate);
                command.args(args![
                    "--yes",
                    "--type",
                    "thin",
                    "--thinpool",
                    &pool,
                    "--virtualsize",
                    &bytes,
                    "--name",
                    &name,
                    "--addtag",
                    &name,
                ]);
                if let Some(tag) = &tag {
                    command.args(args!["--addtag", tag]);
                }
                host_command(&command, "could not create thin volume")?;
            }
        }
        Ok(())
    }

    pub(super) fn qualification_identity(
        &self,
        spec: &BackingVolume,
        uid: DiskUid,
    ) -> Result<Option<QualificationLv>, Status> {
        self.inspect_assigned(spec, uid)?
            .map(|volume| {
                if !disposable_tagged(&volume, uid)
                    || volume.lv_active != "active"
                    || size(&volume)? != spec.size_bytes
                {
                    return Err(Status::failed_precondition("unverified disposable LV"));
                }
                let vg_id = lvm_id(&volume.vg_uuid)?;
                let lv_id = lvm_id(&volume.lv_uuid)?;
                Ok(QualificationLv {
                    major: volume
                        .lv_kernel_major
                        .parse()
                        .map_err(|_| bad_qualification_lv())?,
                    minor: volume
                        .lv_kernel_minor
                        .parse()
                        .map_err(|_| bad_qualification_lv())?,
                    dm_uuid: format!("LVM-{vg_id}{lv_id}"),
                })
            })
            .transpose()
    }

    pub(super) fn remove_qualification(
        &self,
        spec: &BackingVolume,
        uid: DiskUid,
    ) -> Result<(), Status> {
        let Some(volume) = self.inspect_assigned(spec, uid)? else {
            return Ok(());
        };
        if !disposable_tagged(&volume, uid) || size(&volume)? != spec.size_bytes {
            return Err(bad_qualification_lv());
        }
        lvm_id(&volume.lv_uuid)?;
        let selector = format!(
            "lv_uuid={} && lv_tags={}",
            volume.lv_uuid,
            qualification_tag(uid)
        );
        host_command(
            HostCommand::new(Tool::Lvremove).args(args!["--yes", "--select", &selector]),
            "could not remove disposable thin volume",
        )?;
        if self.inspect_assigned(spec, uid)?.is_some() {
            return Err(bad_qualification_lv());
        }
        Ok(())
    }

    pub fn remove(&self, spec: &BackingVolume, uid: DiskUid) -> Result<(), Status> {
        if let Some(lv) = self.inspect_assigned(spec, uid)? {
            host_command(
                HostCommand::new(Tool::Lvremove).args(args![
                    "--yes",
                    "--select",
                    &Self::selector(&lv)?
                ]),
                "could not remove thin volume",
            )?;
        }
        if !self.removed(spec, uid)? {
            return Err(Status::failed_precondition(
                "owned thin volume still exists",
            ));
        }
        Ok(())
    }

    pub fn grow(&self, spec: &BackingVolume, uid: DiskUid) -> Result<(), Status> {
        let current = self
            .inspect_assigned(spec, uid)?
            .ok_or_else(|| Status::failed_precondition("thin volume is absent"))?;
        match size(&current)?.cmp(&spec.size_bytes) {
            std::cmp::Ordering::Less => {
                host_command(
                    HostCommand::new(Tool::Lvextend)
                        .args(args!["--size", &format!("{}b", spec.size_bytes)])
                        .arg(Self::device(&spec.volume_group, uid)),
                    "could not grow thin volume",
                )?;
            }
            std::cmp::Ordering::Equal => {}
            std::cmp::Ordering::Greater => {
                return Err(Status::failed_precondition(
                    "thin volume shrink is forbidden",
                ))
            }
        }
        Ok(())
    }
}

pub(super) struct QualificationLv {
    pub major: u32,
    pub minor: u32,
    pub dm_uuid: String,
}

fn qualification_tag(uid: DiskUid) -> String {
    format!("cv-qualification-{}", uid.simple())
}

fn disposable_tagged(volume: &Volume, uid: DiskUid) -> bool {
    let tag = qualification_tag(uid);
    volume.lv_tags.split(',').any(|value| value == tag)
}

#[allow(clippy::result_large_err)]
fn lvm_id(value: &str) -> Result<String, Status> {
    let id = value.replace('-', "");
    if id.len() != 32 || !id.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return Err(bad_qualification_lv());
    }
    Ok(id)
}

fn bad_qualification_lv() -> Status {
    Status::failed_precondition("unverified disposable LV")
}

fn valid_name(value: &str) -> bool {
    (1..=63).contains(&value.len())
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-+".contains(&byte))
}

#[allow(clippy::result_large_err)]
fn size(volume: &Volume) -> Result<u64, Status> {
    volume
        .lv_size
        .trim()
        .parse()
        .map_err(|_| Status::failed_precondition("invalid logical volume size"))
}

use cv_storage::{model::SnapshotCopy, snapshot::SnapshotVolume};
use std::path::Path;

use super::copy::PinnedBlock;

#[allow(clippy::result_large_err)]
impl ThinVolumes {
    fn copy_tags(spec: &SnapshotVolume) -> [String; 3] {
        [
            Self::name(spec.snapshot_uid),
            format!("cv-parent-{}", spec.disk_uid.simple()),
            format!("cv-barrier-{}", spec.barrier_id.simple()),
        ]
    }

    fn copy_volume(
        &self,
        spec: &SnapshotVolume,
        expected: Option<&SnapshotCopy>,
    ) -> Result<Option<Volume>, Status> {
        if spec.snapshot_uid.is_nil()
            || spec.disk_uid.is_nil()
            || spec.barrier_id.is_nil()
            || spec.disk_uid == spec.snapshot_uid
        {
            return Err(Status::invalid_argument("invalid capture identity"));
        }
        self.verify_pool(&spec.pool_id, &spec.volume)?;
        let Some(volume) = self.inspect_assigned(&spec.volume, spec.snapshot_uid)? else {
            return Ok(None);
        };
        let tags: BTreeSet<_> = volume.lv_tags.split(',').collect();
        if Self::copy_tags(spec)
            .iter()
            .any(|tag| !tags.contains(tag.as_str()))
            || expected.is_some_and(|copy| {
                Self::copy_id(spec, &volume) != copy.backing.volume_id || !spec.accepts(copy)
            })
        {
            return Err(Status::failed_precondition(
                "capture LV identity is unverified",
            ));
        }
        Ok(Some(volume))
    }

    fn copy_id(spec: &SnapshotVolume, lv: &Volume) -> String {
        format!("{}@{}", Self::name(spec.snapshot_uid), lv.lv_uuid)
    }

    fn readonly(lv: &Volume) -> bool {
        lv.lv_attr.as_bytes().get(1) == Some(&b'r')
    }

    fn selector(lv: &Volume) -> Result<String, Status> {
        if [&lv.lv_uuid, &lv.vg_uuid]
            .into_iter()
            .any(|id| id.len() != 38 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        {
            return Err(Status::failed_precondition("invalid LVM UUID"));
        }
        Ok(format!("lv_uuid={} && vg_uuid={}", lv.lv_uuid, lv.vg_uuid))
    }

    fn pin_volume(path: &Path, lv: &Volume, writable: bool) -> Result<PinnedBlock, Status> {
        Self::selector(lv)?;
        let uuid = format!(
            "LVM-{}{}",
            lv.vg_uuid.replace('-', ""),
            lv.lv_uuid.replace('-', "")
        );
        PinnedBlock::dm(path, &uuid, writable)
    }

    pub(super) fn pin_owned(&self, path: &Path, uid: DiskUid) -> Result<PinnedBlock, Status> {
        for (vg, _) in &self.pools {
            if Self::device(vg, uid) == path {
                let volume = self
                    .volume(vg, uid)?
                    .ok_or_else(|| Status::failed_precondition("owned LV is absent"))?;
                Self::selector(&volume)?;
                let dm_uuid = format!(
                    "LVM-{}{}",
                    volume.vg_uuid.replace('-', ""),
                    volume.lv_uuid.replace('-', "")
                );
                let mut verified = PinnedBlock::identity(path)?;
                verified.verify_dm_uuid(&dm_uuid)?;
                return Ok(verified);
            }
        }
        Err(Status::failed_precondition(
            "LV is outside the assigned pools",
        ))
    }

    pub(super) fn pin_backing(
        &self,
        spec: &BackingVolume,
        pool_id: &str,
        uid: DiskUid,
    ) -> Result<PinnedBlock, Status> {
        self.verify_qualified(pool_id, spec, uid)?;
        let origin = self
            .inspect_assigned(spec, uid)?
            .ok_or_else(|| Status::failed_precondition("capture origin is absent"))?;
        Self::pin_volume(&Self::device(&spec.volume_group, uid), &origin, false)
    }

    pub(super) fn capture(
        &self,
        spec: &SnapshotVolume,
        node: &str,
        bytes: u64,
    ) -> Result<SnapshotCopy, Status> {
        let origin = self.pin_backing(&spec.volume, &spec.pool_id, spec.disk_uid)?;
        if bytes == 0 || !bytes.is_multiple_of(512) || bytes > origin.bytes {
            return Err(Status::failed_precondition("invalid capture extent"));
        }
        let origin_lv = self
            .inspect_assigned(&spec.volume, spec.disk_uid)?
            .ok_or_else(|| Status::failed_precondition("capture origin is absent"))?;
        let tags = Self::copy_tags(spec);
        if self.copy_volume(spec, None)?.is_none() {
            origin.verify_path()?;
            host_command(
                HostCommand::new(Tool::Lvcreate)
                    .args(args![
                        "--snapshot",
                        "--permission",
                        "r",
                        "--activate",
                        "y",
                        "--name",
                        &tags[0],
                    ])
                    .args(args![
                        "--addtag", &tags[0], "--addtag", &tags[1], "--addtag", &tags[2],
                    ])
                    .arg(Self::device(&spec.volume.volume_group, spec.disk_uid)),
                "could not create read-only thin capture",
            )?;
        }
        let actual = self
            .copy_volume(spec, None)?
            .filter(|lv| lv.origin_uuid == origin_lv.lv_uuid)
            .ok_or_else(|| Status::failed_precondition("capture origin differs"))?;
        self.attest_copy(spec, node, bytes, &actual)
    }

    fn attest_copy(
        &self,
        spec: &SnapshotVolume,
        node: &str,
        bytes: u64,
        lv: &Volume,
    ) -> Result<SnapshotCopy, Status> {
        if !Self::readonly(lv) {
            return Err(Status::failed_precondition("capture LV is writable"));
        }
        let copy = SnapshotCopy {
            node_id: node.into(),
            backing: cv_storage::model::BackingVolume {
                pool_id: spec.pool_id.clone(),
                volume_id: Self::copy_id(spec, lv),
            },
            offset_bytes: 0,
            length_bytes: bytes,
        };
        self.pin_copy(spec, &copy)?;
        Ok(copy)
    }

    pub(super) fn pin_copy(
        &self,
        spec: &SnapshotVolume,
        copy: &SnapshotCopy,
    ) -> Result<PinnedBlock, Status> {
        let lv = self
            .copy_volume(spec, Some(copy))?
            .ok_or_else(|| Status::not_found("capture LV is absent"))?;
        if !Self::readonly(&lv) {
            return Err(Status::failed_precondition("capture LV is not read-only"));
        }
        if lv.lv_active != "active" {
            host_command(
                HostCommand::new(Tool::Lvchange).args(args![
                    "--activate",
                    "y",
                    "--ignoreactivationskip",
                    "--select",
                    &Self::selector(&lv)?,
                ]),
                "could not activate capture LV",
            )?;
        }
        let file = Self::pin_volume(
            &Self::device(&spec.volume.volume_group, spec.snapshot_uid),
            &lv,
            false,
        )?;
        if file.bytes < copy.length_bytes || !file.readonly()? {
            return Err(Status::failed_precondition("capture extent is unverified"));
        }
        Ok(file)
    }

    pub(super) fn remove_copy(
        &self,
        spec: &SnapshotVolume,
        expected: Option<&SnapshotCopy>,
    ) -> Result<(), Status> {
        if let Some(lv) = self.copy_volume(spec, expected)? {
            host_command(
                HostCommand::new(Tool::Lvremove).args(args![
                    "--yes",
                    "--select",
                    &Self::selector(&lv)?
                ]),
                "could not remove captured LV",
            )?;
        }
        if self.copy_volume(spec, expected)?.is_some() {
            return Err(Status::failed_precondition("captured LV still exists"));
        }
        Ok(())
    }

    pub(super) fn rebuild(&self, spec: &SnapshotVolume) -> Result<PinnedBlock, Status> {
        let tags = Self::copy_tags(spec);
        if self.copy_volume(spec, None)?.is_none() {
            let pool = format!("{}/{}", spec.volume.volume_group, spec.volume.thin_pool);
            host_command(
                HostCommand::new(Tool::Lvcreate)
                    .args(args!["--yes", "--type", "thin", "--thinpool", &pool])
                    .args(args![
                        "--virtualsize",
                        &format!("{}b", spec.volume.size_bytes),
                        "--name",
                        &tags[0],
                    ])
                    .args(args![
                        "--addtag", &tags[0], "--addtag", &tags[1], "--addtag", &tags[2],
                    ]),
                "could not reserve rebuilt capture LV",
            )?;
        }
        let lv = self
            .copy_volume(spec, None)?
            .filter(|lv| lv.origin_uuid.is_empty() && !Self::readonly(lv))
            .ok_or_else(|| Status::failed_precondition("rebuild LV is absent or sealed"))?;
        if lv.lv_active != "active" {
            host_command(
                HostCommand::new(Tool::Lvchange).args(args![
                    "--activate",
                    "y",
                    "--ignoreactivationskip",
                    "--select",
                    &Self::selector(&lv)?,
                ]),
                "could not activate rebuild LV",
            )?;
        }
        let pinned = Self::pin_volume(
            &Self::device(&spec.volume.volume_group, spec.snapshot_uid),
            &lv,
            true,
        )?;
        if pinned.bytes != spec.volume.size_bytes {
            return Err(Status::failed_precondition("rebuild LV extent changed"));
        }
        Ok(pinned)
    }

    pub(super) fn seal(
        &self,
        spec: &SnapshotVolume,
        node: &str,
        bytes: u64,
    ) -> Result<SnapshotCopy, Status> {
        let lv = self
            .copy_volume(spec, None)?
            .filter(|lv| lv.origin_uuid.is_empty())
            .ok_or_else(|| Status::failed_precondition("rebuild LV is absent"))?;
        if !Self::readonly(&lv) {
            self.rebuild(spec)?.sync()?;
            host_command(
                HostCommand::new(Tool::Lvchange).args(args![
                    "--permission",
                    "r",
                    "--select",
                    &Self::selector(&lv)?,
                ]),
                "could not seal rebuild LV",
            )?;
        }
        let actual = self
            .copy_volume(spec, None)?
            .filter(|current| current.lv_uuid == lv.lv_uuid)
            .ok_or_else(|| Status::failed_precondition("rebuild LV changed identity"))?;
        self.attest_copy(spec, node, bytes, &actual)
    }
}
