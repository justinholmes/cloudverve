//! Pool capacity and per-disk rate units shared by admission and enforcement.

use cv_node_inventory::storage::{MeasuredIo, PoolUsage, ThinPoolUsage, WorkloadMeasurement};

use crate::model::IoLimits;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rate {
    pub iops: u64,
    pub bytes_per_second: u64,
}

impl TryFrom<IoLimits> for Rate {
    type Error = &'static str;

    fn try_from(limits: IoLimits) -> Result<Self, Self::Error> {
        let bytes_per_second = limits
            .mbps
            .checked_mul(1_000_000)
            .filter(|bytes| *bytes > 0 && limits.iops > 0)
            .ok_or("invalid storage rate")?;
        Ok(Self {
            iops: limits.iops,
            bytes_per_second,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PoolAlert {
    Warning,
    Critical,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ThinPoolAlerts {
    pub data: Option<PoolAlert>,
    pub metadata: Option<PoolAlert>,
}

impl From<ThinPoolUsage> for ThinPoolAlerts {
    fn from(pool: ThinPoolUsage) -> Self {
        Self {
            data: alert(pool.data),
            metadata: alert(pool.metadata),
        }
    }
}

fn alert(usage: PoolUsage) -> Option<PoolAlert> {
    let used = u128::from(usage.used_bytes) * 100;
    let total = u128::from(usage.total_bytes);
    if total == 0 || used >= total * 85 {
        Some(PoolAlert::Critical)
    } else if used >= total * 70 {
        Some(PoolAlert::Warning)
    } else {
        None
    }
}

pub fn reproducible(test: &WorkloadMeasurement) -> bool {
    test.direct_io
        && !test.fio_version.is_empty()
        && !test.io_engine.is_empty()
        && test.block_size_bytes > 0
        && test.io_depth > 0
        && test.jobs > 0
        && test.working_set_bytes >= test.block_size_bytes
        && test.duration_seconds > 0
        && test.read_percent <= 100
}

pub fn mixed(test: &WorkloadMeasurement) -> bool {
    reproducible(test)
        && (test.jobs > 1 || test.io_depth > 1)
        && (1..100).contains(&test.read_percent)
}

pub fn within_qualified_capacity(reserved: MeasuredIo, measured: MeasuredIo) -> bool {
    let within = |requested, available| u128::from(requested) * 100 <= u128::from(available) * 70;
    within(reserved.iops, measured.iops) && within(reserved.mbps, measured.mbps)
}

pub fn within_mixed_envelope(reserved: MeasuredIo, tests: &[WorkloadMeasurement]) -> bool {
    tests.iter().filter(|test| mixed(test)).any(|point| {
        within_qualified_capacity(reserved, point.read)
            && within_qualified_capacity(reserved, point.write)
    })
}

pub fn physical_headroom(usage: PoolUsage, reserve: u64) -> u64 {
    usage
        .total_bytes
        .saturating_sub(usage.used_bytes)
        .saturating_sub(reserve)
}

/// Per-disk counters since the limiter was created. Latency buckets contain
/// noncumulative counts with inclusive upper bounds in microseconds.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
pub struct QosMetrics {
    pub window_micros: u64,
    pub read_ios: u64,
    pub write_ios: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub iops: u64,
    pub bytes_per_second: u64,
    pub latency_micros: Vec<(u64, u64)>,
    pub throttle_micros: u64,
    pub throttle_count: u64,
}
