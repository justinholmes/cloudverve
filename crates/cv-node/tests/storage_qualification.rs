#[path = "storage_qualification/driver.rs"]
mod driver;

use std::{sync::Arc, time::Duration};

use cv_node::storage::{
    metrics::Direction,
    qos::{apply_limits, ConsumerKind, DiskLimiter},
};
use cv_storage::{
    fabric::{CommandBinding, MappedDisk},
    model::{IoLimits, NodeBoot},
    qos::QosMetrics,
};
use serde::Deserialize;
use tokio::time::Instant;
use uuid::Uuid;

fn mapping() -> MappedDisk {
    MappedDisk {
        device: "/dev/mapper/qualification".into(),
        visible_bytes: 1 << 30,
        binding: CommandBinding {
            disk_uid: Uuid::new_v4(),
            membership_revision: 1,
            attachment_generation: 1,
            primary_epoch: 1,
            recipient: NodeBoot {
                node_id: "test-node".into(),
                boot_id: Uuid::new_v4(),
            },
        },
    }
}

#[tokio::test(start_paused = true)]
async fn limiter_shares_directions_paths_and_preserves_metrics_on_update() {
    let disk = mapping();
    let qos = Arc::new(DiskLimiter::default());
    let limits = IoLimits { iops: 100, mbps: 1 };
    assert_eq!(
        apply_limits(&disk, limits, ConsumerKind::Vm(&qos))
            .unwrap()
            .binding,
        disk.binding,
    );
    let started = Instant::now();
    let submit = |direction, bytes| {
        let qos = qos.clone();
        let disk = disk.clone();
        async move {
            qos.submit(&disk, direction, bytes, async { Ok(bytes) })
                .await
                .unwrap()
        }
    };
    assert_eq!(submit(Direction::Read, 30_000).await, 30_000);
    tokio::join!(
        submit(Direction::Write, 32_000),
        submit(Direction::Read, 40_000)
    );
    assert!(started.elapsed() >= Duration::from_millis(60));

    let updated = IoLimits { iops: 10, mbps: 10 };
    let metrics = apply_limits(&disk, updated, ConsumerKind::Vm(&qos))
        .unwrap()
        .metrics;
    assert_eq!(metrics.read_ios, 2);
    assert_eq!(metrics.write_ios, 1);
    assert_eq!(metrics.read_bytes, 70_000);
    assert_eq!(metrics.write_bytes, 32_000);
    assert_eq!(
        metrics
            .latency_micros
            .iter()
            .map(|(_, count)| count)
            .sum::<u64>(),
        3
    );
    assert_eq!(metrics.throttle_count, 2);
    assert!(metrics.throttle_micros >= 90_000);
    let started = Instant::now();
    submit(Direction::Read, 4096).await;
    submit(Direction::Write, 4096).await;
    assert!(started.elapsed() >= Duration::from_millis(100));

    let mut failover = disk.clone();
    failover.binding.primary_epoch += 1;
    apply_limits(&failover, updated, ConsumerKind::Vm(&qos)).unwrap();
    assert!(qos.observed(&disk).unwrap().is_none());
    assert_eq!(
        qos.observed(&failover).unwrap().unwrap().metrics.write_ios,
        2
    );
    let mut stale = disk;
    stale.binding.attachment_generation -= 1;
    assert!(apply_limits(&stale, limits, ConsumerKind::Vm(&qos)).is_err());
}

#[derive(Deserialize)]
struct GeometryTrace {
    before: u64,
    requested: u64,
    all_backing_bytes: Vec<u64>,
    drbd_bytes: Vec<u64>,
    enabled_namespace_bytes: Vec<u64>,
    expected_path_bytes: u64,
    consumer_path_bytes: u64,
    luks_bytes: u64,
    guest_before_paths_ready: u64,
    guest_after_notification: u64,
    published_size: u64,
    completed_ios_before: u64,
    completed_ios_after: u64,
    io_errors: u64,
}

#[test]
#[ignore = "Controller: needs disposable replicated NVMe disks and a qualified writer fence"]
fn kernel_same_vm_recovery_takes_over_when_retained_primary_dies_after_fence() {
    for layout in ["two-diskful", "three-diskful"] {
        driver::same_vm_recovery(layout);
    }
}

#[test]
#[ignore = "Controller: needs attached disposable disks, both DRBD layouts and a running guest"]
fn kernel_online_grow_keeps_geometry_consistent() {
    for layout in ["two-diskful", "three-diskful", "single"] {
        let methods: &[_] = if layout == "single" {
            &["nvme-tcp"]
        } else {
            &["nvme-tcp", "drbd-diskless"]
        };
        let replicas = match layout {
            "two-diskful" => 2,
            "three-diskful" => 3,
            "single" => 1,
            _ => unreachable!(),
        };
        for method in methods {
            let trace = driver::grow(layout, method);
            assert!(trace.requested > trace.before);
            assert_eq!(trace.guest_before_paths_ready, trace.before);
            assert_eq!(trace.all_backing_bytes.len(), replicas);
            assert!(trace
                .all_backing_bytes
                .iter()
                .all(|&bytes| bytes >= trace.expected_path_bytes));
            let replicated = layout != "single";
            assert_eq!(
                trace.drbd_bytes.len(),
                if replicated { replicas } else { 0 }
            );
            assert!(trace
                .drbd_bytes
                .iter()
                .all(|&bytes| bytes == trace.expected_path_bytes));
            assert_eq!(
                trace.enabled_namespace_bytes.len(),
                if *method == "nvme-tcp" { replicas } else { 0 }
            );
            assert!(trace
                .enabled_namespace_bytes
                .iter()
                .all(|&bytes| bytes == trace.expected_path_bytes));
            assert_eq!(trace.consumer_path_bytes, trace.expected_path_bytes);
            assert_eq!(trace.luks_bytes, trace.requested);
            assert_eq!(trace.guest_after_notification, trace.requested);
            assert_eq!(trace.published_size, trace.requested);
            assert!(trace.completed_ios_after > trace.completed_ios_before);
            assert!(trace.completed_ios_before > 0);
            assert_eq!(trace.io_errors, 0);
        }
    }
}

#[derive(Deserialize)]
struct RateSample {
    read_ios: u64,
    write_ios: u64,
    read_bytes: u64,
    write_bytes: u64,
    window_micros: u64,
    limits: IoLimits,
    observed_metrics_before: QosMetrics,
    observed_metrics_after: QosMetrics,
    directional_limits: Option<[u64; 4]>,
    io_errors: u64,
}

#[test]
#[ignore = "Controller: needs a qualified VM path and a dedicated cgroup v2 consumer"]
fn kernel_vm_and_non_vm_qos_meet_binding_limit() {
    for consumer in ["vm", "non-vm"] {
        for (block, workload, binding_limit) in [
            (4096, "randread", "iops"),
            (1048576, "write", "throughput"),
            (65536, "randrw", "throughput"),
        ] {
            for sample in driver::qos(consumer, block, workload, 10, 30) {
                assert!((29_500_000..=30_500_000).contains(&sample.window_micros));
                assert_eq!(sample.io_errors, 0);
                let seconds = sample.window_micros as f64 / 1_000_000.0;
                let iops = (sample.read_ios + sample.write_ios) as f64 / seconds;
                let mbps = (sample.read_bytes + sample.write_bytes) as f64 / seconds / 1_000_000.0;
                let check = |rate: f64, limit: u64, binds: bool| {
                    let ratio = rate / limit as f64;
                    assert!(
                        ratio <= 1.05 && (!binds || ratio >= 0.95),
                        "{rate} versus {limit}"
                    );
                };
                check(iops, sample.limits.iops, binding_limit == "iops");
                check(mbps, sample.limits.mbps, binding_limit == "throughput");
                if workload == "randrw" {
                    assert!(sample.read_ios > 0 && sample.write_ios > 0);
                }
                if consumer == "non-vm" {
                    assert_eq!(
                        sample.directional_limits,
                        Some([
                            sample.limits.iops,
                            sample.limits.iops,
                            sample.limits.mbps * 1_000_000,
                            sample.limits.mbps * 1_000_000,
                        ])
                    );
                }
                let before = sample.observed_metrics_before;
                let after = sample.observed_metrics_after;
                assert!(after.throttle_count > before.throttle_count);
                assert!(after.throttle_micros > before.throttle_micros);
                assert!(after.read_ios + after.write_ios > before.read_ios + before.write_ios);
                assert!(
                    after.read_bytes + after.write_bytes > before.read_bytes + before.write_bytes
                );
                let completed = after
                    .latency_micros
                    .iter()
                    .map(|(_, count)| count)
                    .sum::<u64>();
                assert_eq!(completed, after.read_ios + after.write_ios);
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn independent_budgets_reach_the_cap_with_mixed_request_sizes() {
    let disk = mapping();
    let limiter = DiskLimiter::default();
    let limits = IoLimits {
        iops: 1000,
        mbps: 100,
    };
    apply_limits(&disk, limits, ConsumerKind::Vm(&limiter)).unwrap();
    let start = Instant::now();
    let mut transferred = 0;
    for _ in 0..1000 {
        for (direction, bytes) in [(Direction::Read, 4096), (Direction::Write, 192 * 1024)] {
            transferred += limiter
                .submit(&disk, direction, bytes, async { Ok(bytes) })
                .await
                .unwrap();
        }
    }
    let elapsed = start.elapsed().as_secs_f64();
    let bandwidth = transferred as f64 / elapsed / 1_000_000.0;
    let iops = 2000.0 / elapsed;
    assert!((95.0..=105.0).contains(&bandwidth), "{bandwidth} MB/s");
    assert!((950.0..=1050.0).contains(&iops), "{iops} IOPS");
}
