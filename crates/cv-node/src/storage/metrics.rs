//! Per-device accounting at the shared submission boundary.

use std::time::Duration;

use cv_storage::qos::QosMetrics;
use tokio::time::Instant;

const BUCKETS: [u64; 12] = [
    50,
    100,
    200,
    400,
    800,
    1_000,
    2_000,
    5_000,
    10_000,
    50_000,
    100_000,
    u64::MAX,
];

#[derive(Clone, Copy)]
pub enum Direction {
    Read,
    Write,
}

pub(super) struct Counters {
    started: Instant,
    read: (u64, u64),
    write: (u64, u64),
    latency: [u64; BUCKETS.len()],
    throttled: (u64, u64),
}

impl Default for Counters {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            read: (0, 0),
            write: (0, 0),
            latency: [0; BUCKETS.len()],
            throttled: (0, 0),
        }
    }
}

impl Counters {
    pub fn throttle(&mut self, duration: Duration) {
        self.throttled.0 = self.throttled.0.saturating_add(micros(duration));
        self.throttled.1 = self.throttled.1.saturating_add(1);
    }

    pub fn complete(&mut self, direction: Direction, bytes: u64, latency: Duration) {
        let (ios, total) = match direction {
            Direction::Read => &mut self.read,
            Direction::Write => &mut self.write,
        };
        *ios = ios.saturating_add(1);
        *total = total.saturating_add(bytes);
        let bucket = BUCKETS.partition_point(|&limit| limit < micros(latency));
        self.latency[bucket] = self.latency[bucket].saturating_add(1);
    }

    pub fn snapshot(&self) -> QosMetrics {
        let window = micros(self.started.elapsed());
        let rate = |value: u64| {
            (u128::from(value) * 1_000_000 / u128::from(window.max(1))).min(u128::from(u64::MAX))
                as u64
        };
        QosMetrics {
            window_micros: window,
            read_ios: self.read.0,
            write_ios: self.write.0,
            read_bytes: self.read.1,
            write_bytes: self.write.1,
            iops: rate(self.read.0.saturating_add(self.write.0)),
            bytes_per_second: rate(self.read.1.saturating_add(self.write.1)),
            latency_micros: BUCKETS.into_iter().zip(self.latency).collect(),
            throttle_micros: self.throttled.0,
            throttle_count: self.throttled.1,
        }
    }
}

fn micros(duration: Duration) -> u64 {
    duration.as_micros().min(u128::from(u64::MAX)) as u64
}
