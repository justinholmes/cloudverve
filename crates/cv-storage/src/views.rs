//! Tenant-visible disk and snapshot metadata.

use cv_api::values::{DiskType, ReplicaLayout};
use serde::{Deserialize, Serialize};

use crate::model::{
    DiskLifecycle, DiskRecord, DiskSettings, Redundancy, SnapshotLifecycle, SnapshotRecord,
};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiskView {
    pub name: String,
    pub disk_type: DiskType,
    pub layout: ReplicaLayout,
    pub desired: DiskSettings,
    pub applied: Option<DiskSettings>,
    pub status: DiskLifecycle,
    pub redundancy: Redundancy,
}

impl DiskView {
    pub fn from_record(record: &DiskRecord) -> Self {
        Self {
            name: record.name.clone(),
            disk_type: record.disk_type,
            layout: record.layout,
            desired: record.desired,
            applied: record.applied,
            status: record.lifecycle,
            redundancy: record.redundancy,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SnapshotView {
    pub name: String,
    pub size_gib: u64,
    pub status: SnapshotLifecycle,
    pub redundancy: Redundancy,
}

impl SnapshotView {
    pub fn from_record(record: &SnapshotRecord) -> Self {
        Self {
            name: record.name.clone(),
            size_gib: record.size_gib,
            status: record.lifecycle,
            redundancy: record.redundancy,
        }
    }
}
