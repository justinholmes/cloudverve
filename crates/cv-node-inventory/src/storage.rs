//! Storage qualification evidence carried by the leased node inventory.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StorageInventory {
    pub drbd_ready: bool,
    pub nvme_tcp_target: bool,
    pub nvme_tcp_initiator: bool,
    pub nvme_tcp_tls: bool,
    pub drbd_diskless_consumer: bool,
    pub pools: Vec<PoolQualification>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PoolQualification {
    pub pool_id: String,
    pub media: DiskfulMedia,
    pub profile: DataPathProfile,
    pub thin_pool: ThinPoolUsage,
    pub measured_at_unix_ms: u64,
    pub valid_until_unix_ms: u64,
    pub sustained_read: MeasuredIo,
    pub sustained_write: MeasuredIo,
    pub random_4k: Vec<WorkloadMeasurement>,
    pub sequential: Vec<WorkloadMeasurement>,
    /// Together these points bound the joint IOPS and bandwidth budget.
    pub mixed_workload: Vec<WorkloadMeasurement>,
    pub rebuild: MeasuredIo,
    pub copy: MeasuredIo,
}

impl PoolQualification {
    pub fn is_current(&self, pool_id: &str, profile: &DataPathProfile, now_unix_ms: u64) -> bool {
        self.pool_id == pool_id
            && self.profile == *profile
            && (self.measured_at_unix_ms..self.valid_until_unix_ms).contains(&now_unix_ms)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ThinPoolUsage {
    pub data: PoolUsage,
    pub metadata: PoolUsage,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PoolUsage {
    pub total_bytes: u64,
    pub used_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiskfulMedia {
    pub kind: MediaKind,
    pub power_loss_protection: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MediaKind {
    Nvme,
    Ssd,
    Rotational,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DataPathProfile {
    pub kernel_version: String,
    /// Identifies the pool configuration covered by this qualification.
    pub pool_configuration: String,
    /// Identifies the qualified data path, including driver and transport settings.
    pub data_path_configuration: String,
    pub link_interface: String,
    pub link_mbps: u64,
    pub link_mtu: u32,
    pub replication: ReplicationMode,
    pub flush: bool,
    pub fua: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReplicationMode {
    Local,
    DrbdProtocolC,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MeasuredIo {
    pub iops: u64,
    pub mbps: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WorkloadMeasurement {
    pub fio_version: String,
    pub io_engine: String,
    pub direct_io: bool,
    pub block_size_bytes: u64,
    pub io_depth: u32,
    pub jobs: u32,
    pub working_set_bytes: u64,
    pub read_percent: u8,
    pub warmup_seconds: u64,
    pub duration_seconds: u64,
    pub read: MeasuredIo,
    pub write: MeasuredIo,
}
