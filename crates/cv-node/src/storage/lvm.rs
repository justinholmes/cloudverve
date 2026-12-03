//! UID-owned thin logical volumes in operator-assigned pools.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    process::Command,
};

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
        if self.qualified.get(id) != Some(&(spec.volume_group.clone(), spec.thin_pool.clone())) {
            return Err(Status::permission_denied(
                "thin pool differs from the qualified reservation",
            ));
        }
        if let Some(volume) = self.inspect_assigned(spec, uid)? {
            if size(&volume)? != spec.size_bytes {
                return Err(Status::failed_precondition(
                    "thin volume size differs from reservation",
                ));
            }
        }
        Ok(())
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
            Command::new("lvs").args([
                "--reportformat",
                "json",
                "--units",
                "b",
                "--nosuffix",
                "-o",
                "vg_name,lv_name,pool_lv,lv_size,lv_tags,lv_active",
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
        let current = self.inspect_assigned(spec, uid)?;
        let name = Self::name(uid);
        match current {
            Some(volume) if size(&volume)? == spec.size_bytes => {
                if volume.lv_active != "active" {
                    host_command(
                        Command::new("lvchange")
                            .args(["--activate", "y"])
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
                host_command(
                    Command::new("lvcreate").args([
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
                    ]),
                    "could not create thin volume",
                )?;
            }
        }
        Ok(())
    }

    pub fn remove(&self, spec: &BackingVolume, uid: DiskUid) -> Result<(), Status> {
        if self.inspect_assigned(spec, uid)?.is_some() {
            host_command(
                Command::new("lvremove")
                    .arg("--yes")
                    .arg(Self::device(&spec.volume_group, uid)),
                "could not remove thin volume",
            )?;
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
                    Command::new("lvextend")
                        .args(["--size", &format!("{}b", spec.size_bytes)])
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
