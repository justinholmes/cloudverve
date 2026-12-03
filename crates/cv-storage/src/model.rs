use std::collections::{BTreeMap, BTreeSet};

use cv_api::{
    values::{AttachMethod, DiskType, PerformanceClass, ReplicaLayout},
    ApiError,
};
use cv_iam::{ResourceKind, ResourceName};
use cv_kms::WrappedDek;
use cv_node_inventory::storage::{DiskfulMedia, MediaKind};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub type DiskUid = Uuid;
pub type SnapshotUid = Uuid;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IoLimits {
    pub iops: u64,
    /// Decimal megabytes per second.
    pub mbps: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiskSettings {
    pub size_gib: u64,
    pub class: PerformanceClass,
    pub limits: IoLimits,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RequestedLimits {
    pub iops: Option<u64>,
    pub mbps: Option<u64>,
}

impl RequestedLimits {
    /// Normalize defaults before hashing requests, independently of selected nodes.
    pub fn normalize(self, class: PerformanceClass, size_gib: u64) -> IoLimits {
        let baseline = match class {
            PerformanceClass::Standard => IoLimits {
                iops: 3_000.min(standard_size_ceiling(size_gib)),
                mbps: 125,
            },
            PerformanceClass::Performance => IoLimits {
                iops: 6_000,
                mbps: 250,
            },
        };
        IoLimits {
            iops: self.iops.unwrap_or(baseline.iops),
            mbps: self.mbps.unwrap_or(baseline.mbps),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PerformancePlacement {
    pub layout: ReplicaLayout,
    pub diskful_media: Vec<DiskfulMedia>,
    pub reference_10_gbe: bool,
    /// The most restrictive confirmed per-volume ceiling across the placement.
    pub profile_ceiling: Option<IoLimits>,
}

pub fn effective_limits(
    class: PerformanceClass,
    size_gib: u64,
    requested: RequestedLimits,
    placement: &PerformancePlacement,
) -> Result<IoLimits, ApiError> {
    if size_gib == 0 {
        return Err(invalid("Disk size must be positive"));
    }
    if placement.diskful_media.len() != layout_roles(placement.layout).0 {
        return Err(invalid("Each diskful replica requires qualified media"));
    }

    let mut ceiling = match class {
        PerformanceClass::Standard => IoLimits {
            iops: 16_000.min(standard_size_ceiling(size_gib)),
            mbps: 500,
        },
        PerformanceClass::Performance => {
            if placement
                .diskful_media
                .iter()
                .any(|media| media.kind != MediaKind::Nvme || !media.power_loss_protection)
            {
                return Err(invalid("Performance disks require NVMe with power-loss protection on every diskful replica"));
            }
            IoLimits {
                iops: 50_000,
                mbps: 1_000,
            }
        }
    };
    if placement.reference_10_gbe && placement.layout == ReplicaLayout::ThreeDiskful {
        ceiling.mbps = ceiling.mbps.min(550);
    }
    if let Some(profile) = placement.profile_ceiling {
        ceiling.iops = ceiling.iops.min(profile.iops);
        ceiling.mbps = ceiling.mbps.min(profile.mbps);
    }
    let limits = requested.normalize(class, size_gib);
    if !(1..=ceiling.iops).contains(&limits.iops) || !(1..=ceiling.mbps).contains(&limits.mbps) {
        return Err(invalid(
            "Disk performance limits are outside the allowed range",
        ));
    }
    Ok(limits)
}

fn standard_size_ceiling(size_gib: u64) -> u64 {
    size_gib.saturating_mul(500)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeploymentProfile {
    Evaluation,
    Production,
}

pub fn resolve_layout(
    disk_type: DiskType,
    layout: Option<ReplicaLayout>,
    profile: DeploymentProfile,
) -> Result<ReplicaLayout, ApiError> {
    match (disk_type, layout, profile) {
        (DiskType::Local, _, DeploymentProfile::Production) => {
            Err(invalid("Local disks require the evaluation profile"))
        }
        (DiskType::Local, None | Some(ReplicaLayout::Single), _) => Ok(ReplicaLayout::Single),
        (DiskType::Zonal, None, _) => Ok(ReplicaLayout::TwoDiskful),
        (
            DiskType::Zonal,
            Some(layout @ (ReplicaLayout::TwoDiskful | ReplicaLayout::ThreeDiskful)),
            _,
        ) => Ok(layout),
        _ => Err(invalid("Replica layout is incompatible with disk type")),
    }
}

pub fn validate_attachment_method(
    disk_type: DiskType,
    method: AttachMethod,
) -> Result<(), ApiError> {
    if disk_type == DiskType::Local && method != AttachMethod::NvmeTcp {
        return Err(invalid("Local disks require nvme-tcp"));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Redundancy {
    Full,
    Degraded,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReplicaRole {
    Diskful,
    Tiebreaker,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BackingVolume {
    pub pool_id: String,
    pub volume_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReplicaRecord {
    pub node_id: String,
    pub region: String,
    pub zone: String,
    pub failure_domain: String,
    pub role: ReplicaRole,
    pub backing: Option<BackingVolume>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Membership {
    pub revision: u64,
    pub replicas: Vec<ReplicaRecord>,
}

impl Membership {
    pub fn validate(&self, name: ResourceName<'_>, layout: ReplicaLayout) -> Result<(), ApiError> {
        if name.kind() != ResourceKind::Disk {
            return Err(invalid("Invalid disk name"));
        }
        let zone = name
            .as_str()
            .split('/')
            .nth(3)
            .expect("canonical disk zone");
        let (diskful, tiebreakers) = layout_roles(layout);
        if self.replicas.len() != diskful + tiebreakers
            || self
                .replicas
                .iter()
                .filter(|replica| replica.role == ReplicaRole::Diskful)
                .count()
                != diskful
        {
            return Err(invalid("Membership does not match the replica layout"));
        }
        let region = &self.replicas[0].region;
        let mut nodes = BTreeSet::new();
        for replica in &self.replicas {
            if replica.zone != zone
                || &replica.region != region
                || !nodes.insert(&replica.node_id)
                || (replica.role == ReplicaRole::Diskful) != replica.backing.is_some()
            {
                return Err(invalid("Invalid disk replica membership"));
            }
        }
        Ok(())
    }
}

fn layout_roles(layout: ReplicaLayout) -> (usize, usize) {
    match layout {
        ReplicaLayout::Single => (1, 0),
        ReplicaLayout::TwoDiskful => (2, 1),
        ReplicaLayout::ThreeDiskful => (3, 0),
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReplicaObservation {
    pub boot_id: Uuid,
    pub membership_revision: u64,
    pub state: ReplicaState,
    pub connected: bool,
    pub quorum: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReplicaState {
    Unknown,
    Syncing,
    Current,
    Stale,
    Diskless,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeBoot {
    pub node_id: String,
    pub boot_id: Uuid,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Attachment {
    pub disk_uid: DiskUid,
    pub vm_uid: Uuid,
    pub compute: NodeBoot,
    pub method: AttachMethod,
    pub generation: u64,
}

impl Attachment {
    pub fn is_diskless(&self) -> bool {
        self.method == AttachMethod::DrbdDiskless
    }

    pub fn validate_for(&self, disk: &DiskRecord) -> Result<(), ApiError> {
        validate_attachment_method(disk.disk_type, self.method)?;
        if self.disk_uid != disk.uid {
            return Err(invalid(
                "Attachment disk identity differs from the live disk",
            ));
        }
        if self.method == AttachMethod::DrbdDiskless
            && disk
                .membership
                .replicas
                .iter()
                .any(|replica| replica.node_id == self.compute.node_id)
        {
            return Err(invalid(
                "A diskless attachment requires a separate compute node",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServingPrimary {
    pub node: NodeBoot,
    pub epoch: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiskLifecycle {
    Creating,
    Detached,
    Attaching,
    Attached,
    Detaching,
    Deleting,
}

/// Internal disk metadata. Tenant responses use `DiskView`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiskRecord {
    pub name: String,
    pub uid: DiskUid,
    pub disk_type: DiskType,
    pub layout: ReplicaLayout,
    pub desired: DiskSettings,
    pub applied: Option<DiskSettings>,
    pub lifecycle: DiskLifecycle,
    pub redundancy: Redundancy,
    /// Populated from the committed formatting intent before the header is written.
    pub envelope: Option<WrappedDek>,
    pub luks_uuid: Uuid,
    pub membership: Membership,
    pub observed_replicas: BTreeMap<String, ReplicaObservation>,
    pub attachment: Option<Attachment>,
    pub primary: Option<ServingPrimary>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SnapshotLifecycle {
    Creating,
    Ready,
    Deleting,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SnapshotCopy {
    pub node_id: String,
    pub backing: BackingVolume,
    pub offset_bytes: u64,
    pub length_bytes: u64,
}

/// Each copy is a verified read-only LV belonging to the recorded capture.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SnapshotRecord {
    pub name: String,
    pub uid: SnapshotUid,
    pub disk_uid: DiskUid,
    pub size_gib: u64,
    pub envelope: WrappedDek,
    pub luks_uuid: Uuid,
    pub redundancy: Redundancy,
    pub lifecycle: SnapshotLifecycle,
    pub barrier_id: Uuid,
    pub copies: Vec<SnapshotCopy>,
}

fn invalid(message: &str) -> ApiError {
    ApiError::InvalidArgument(message.into())
}
