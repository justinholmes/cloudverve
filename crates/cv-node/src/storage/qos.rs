//! Shared total rate enforcement for VM and cgroup-backed consumers.

use std::{
    collections::BTreeMap,
    fs,
    future::Future,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use cv_storage::{
    fabric::{CommandBinding, MappedDisk, StorageAction, StorageCommand, StorageObservation},
    model::IoLimits,
    qos::{QosMetrics, Rate},
};
use cv_storage_model::StorageError;
use tokio::{
    sync::watch,
    time::{sleep_until, Instant},
};
use tonic::Status;
use uuid::Uuid;

use super::{
    crypt::block_number,
    host::Workloads,
    metrics::{Counters, Direction},
    HostDeadline,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppliedQos {
    pub binding: CommandBinding,
    pub observed: IoLimits,
    pub metrics: QosMetrics,
}

/// The front end owns one limiter per mapped disk. All requests, including
/// those retried after a path failure, pass through this submission boundary.
pub struct DiskLimiter {
    state: Mutex<State>,
    changed: watch::Sender<()>,
}

#[derive(Default)]
struct State {
    applied: Option<(MappedDisk, IoLimits, Rate)>,
    budgets: Budgets,
    reconciling: bool,
    counters: Counters,
}

impl Default for DiskLimiter {
    fn default() -> Self {
        Self {
            state: Mutex::new(State::default()),
            changed: watch::channel(()).0,
        }
    }
}

pub enum ConsumerKind<'a> {
    Vm(&'a DiskLimiter),
    NonVm(&'a CgroupConsumer),
}

pub fn apply_limits(
    disk: &MappedDisk,
    limits: IoLimits,
    consumer: ConsumerKind<'_>,
) -> Result<AppliedQos, StorageError> {
    let rate = Rate::try_from(limits).map_err(StorageError::Invalid)?;
    match consumer {
        ConsumerKind::Vm(limiter) => limiter.install(disk, limits, rate, || Ok(())),
        ConsumerKind::NonVm(consumer) => consumer
            .limiter
            .install(disk, limits, rate, || consumer.install(disk, rate)),
    }
}

impl DiskLimiter {
    fn install(
        &self,
        disk: &MappedDisk,
        limits: IoLimits,
        rate: Rate,
        install: impl FnOnce() -> Result<(), StorageError>,
    ) -> Result<AppliedQos, StorageError> {
        let mut state = self.state.lock().map_err(|_| unavailable())?;
        if state.applied.as_ref().is_some_and(|(old, _, _)| {
            old.device != disk.device
                || !same_attachment(&old.binding, &disk.binding)
                || old.binding.primary_epoch > disk.binding.primary_epoch
        }) {
            return Err(unavailable());
        }
        state.reconciling = true;
        self.changed.send_replace(());
        install()?;
        state.reconciling = false;
        state.applied = Some((disk.clone(), limits, rate));
        self.changed.send_replace(());
        Ok(AppliedQos {
            binding: disk.binding.clone(),
            observed: limits,
            metrics: state.counters.snapshot(),
        })
    }

    pub fn observed(&self, disk: &MappedDisk) -> Result<Option<AppliedQos>, StorageError> {
        let state = self.state.lock().map_err(|_| unavailable())?;
        if state.reconciling {
            return Ok(None);
        }
        Ok(state
            .applied
            .as_ref()
            .filter(|(bound, _, _)| bound.binding == disk.binding && bound.device == disk.device)
            .map(|(_, limits, _)| AppliedQos {
                binding: disk.binding.clone(),
                observed: *limits,
                metrics: state.counters.snapshot(),
            }))
    }

    /// Queue one I/O at the shared rate. The callback submits it on any serving
    /// path, and returns the number of successfully completed bytes.
    pub async fn submit(
        &self,
        disk: &MappedDisk,
        direction: Direction,
        bytes: u64,
        io: impl Future<Output = Result<u64, StorageError>>,
    ) -> Result<u64, StorageError> {
        let queued = Instant::now();
        let mut changed = self.changed.subscribe();
        let mut delayed = false;
        let started = loop {
            let next = {
                let mut state = self.state.lock().map_err(|_| unavailable())?;
                if state.reconciling {
                    return Err(unavailable());
                }
                let (_, _, rate) = state
                    .applied
                    .as_ref()
                    .filter(|(bound, _, _)| {
                        bound.binding == disk.binding && bound.device == disk.device
                    })
                    .ok_or_else(unavailable)?;
                let now = Instant::now();
                let rate = *rate;
                let wait = state.budgets.wait(rate, bytes, now);
                if wait.is_zero() {
                    state.budgets.consume(bytes);
                    if delayed {
                        state.counters.throttle(queued.elapsed());
                    }
                    break now;
                }
                now.checked_add(wait).ok_or_else(unavailable)?
            };
            delayed = true;
            tokio::select! {
                () = sleep_until(next) => {}
                update = changed.changed() => update.map_err(|_| unavailable())?,
            }
        };
        let completed = io.await?;
        if completed > bytes {
            return Err(StorageError::Invalid("I/O exceeded its scheduled size"));
        }
        self.state
            .lock()
            .map_err(|_| unavailable())?
            .counters
            .complete(direction, completed, started.elapsed());
        Ok(completed)
    }
}

const TOKEN: u128 = 1_000_000_000;
// Admit a small burst to absorb timer jitter without averaging away the limits.
const BURST_NS: u128 = 2_000_000;

#[derive(Default)]
struct Budgets {
    sampled: Option<(Instant, Rate)>,
    requests: u128,
    bytes: u128,
    largest_request: u64,
}

impl Budgets {
    fn wait(&mut self, rate: Rate, bytes: u64, now: Instant) -> Duration {
        self.largest_request = self.largest_request.max(bytes);
        let iops = u128::from(rate.iops);
        let bps = u128::from(rate.bytes_per_second);
        let request_capacity = TOKEN.max(iops * BURST_NS);
        let byte_capacity = u128::from(self.largest_request) * TOKEN + bps * BURST_NS;
        if let Some((previous, previous_rate)) = self.sampled.replace((now, rate)) {
            let elapsed = now.saturating_duration_since(previous).as_nanos();
            self.requests = self
                .requests
                .saturating_add(elapsed.saturating_mul(u128::from(previous_rate.iops)))
                .min(request_capacity);
            self.bytes = self
                .bytes
                .saturating_add(elapsed.saturating_mul(u128::from(previous_rate.bytes_per_second)))
                .min(byte_capacity);
        } else {
            self.requests = request_capacity;
            self.bytes = byte_capacity;
        }
        let requests = TOKEN.saturating_sub(self.requests).div_ceil(iops);
        let bytes = (u128::from(bytes) * TOKEN)
            .saturating_sub(self.bytes)
            .div_ceil(bps);
        Duration::from_nanos(requests.max(bytes).min(u128::from(u64::MAX)) as u64)
    }

    fn consume(&mut self, bytes: u64) {
        self.requests -= TOKEN;
        self.bytes -= u128::from(bytes) * TOKEN;
    }
}

fn same_attachment(first: &CommandBinding, second: &CommandBinding) -> bool {
    first.disk_uid == second.disk_uid
        && first.recipient == second.recipient
        && first.membership_revision == second.membership_revision
        && first.attachment_generation == second.attachment_generation
}

pub struct CgroupConsumer {
    directory: PathBuf,
    accounting_device: String,
    mapped_device: String,
    worker: u32,
    binding: CommandBinding,
    limiter: DiskLimiter,
}

impl CgroupConsumer {
    /// Qualify the actual accounting device with direct read and write probes
    /// through the mapped disk, before giving the worker a data path. The
    /// probe runs on the single dedicated process already placed in the group.
    pub fn qualify(
        disk: &MappedDisk,
        directory: &Path,
        worker: u32,
        probe: impl FnOnce() -> Result<(), StorageError>,
    ) -> Result<Self, StorageError> {
        let directory = directory.canonicalize().map_err(|_| unavailable())?;
        if directory == Path::new("/sys/fs/cgroup") || !directory.starts_with("/sys/fs/cgroup") {
            return Err(unavailable());
        }
        check_worker(&directory, worker)?;
        let mapped_device = block_number(&disk.device).map_err(|_| unavailable())?;
        let before = accounting(&directory)?;
        probe()?;
        check_worker(&directory, worker)?;
        let after = accounting(&directory)?;
        // Require both directions on the mapping itself. A lower path's
        // counters cannot establish accounting after native multipath failover.
        let old = before.get(&mapped_device).copied().unwrap_or_default();
        if !after
            .get(&mapped_device)
            .is_some_and(|now| now.0 > old.0 && now.1 > old.1)
        {
            return Err(StorageError::Invalid(
                "cgroup accounting was not observed on the mapped disk",
            ));
        }
        Ok(Self {
            directory,
            accounting_device: mapped_device.clone(),
            mapped_device,
            worker,
            binding: disk.binding.clone(),
            limiter: DiskLimiter::default(),
        })
    }

    fn io_max_line(&self, rate: Rate) -> String {
        format!(
            "{} rbps={} wbps={} riops={} wiops={}",
            self.accounting_device,
            rate.bytes_per_second,
            rate.bytes_per_second,
            rate.iops,
            rate.iops
        )
    }

    fn kernel_limits_match(&self, rate: Rate) -> Result<bool, StorageError> {
        let expected = self.io_max_line(rate);
        let actual =
            fs::read_to_string(self.directory.join("io.max")).map_err(|_| unavailable())?;
        let mut expected = expected.split_whitespace();
        let device = expected.next().ok_or_else(unavailable)?;
        Ok(actual.lines().any(|line| {
            let mut fields = line.split_whitespace();
            fields.next() == Some(device)
                && expected
                    .clone()
                    .all(|field| fields.clone().any(|found| found == field))
        }))
    }

    fn install(&self, disk: &MappedDisk, rate: Rate) -> Result<(), StorageError> {
        self.verify(disk)?;
        if !self.kernel_limits_match(rate)? {
            fs::write(self.directory.join("io.max"), self.io_max_line(rate))
                .map_err(|_| unavailable())?;
        }
        if !self.kernel_limits_match(rate)? {
            return Err(unavailable());
        }
        Ok(())
    }

    pub fn observed(&self, disk: &MappedDisk) -> Result<Option<AppliedQos>, StorageError> {
        self.verify(disk)?;
        let Some(applied) = self.limiter.observed(disk)? else {
            return Ok(None);
        };
        let rate = Rate::try_from(applied.observed).map_err(StorageError::Invalid)?;
        Ok(self.kernel_limits_match(rate)?.then_some(applied))
    }

    fn verify(&self, disk: &MappedDisk) -> Result<(), StorageError> {
        check_worker(&self.directory, self.worker)?;
        if !same_attachment(&self.binding, &disk.binding)
            || self.binding.primary_epoch > disk.binding.primary_epoch
            || block_number(&disk.device).ok().as_ref() != Some(&self.mapped_device)
        {
            return Err(unavailable());
        }
        Ok(())
    }

    /// Called in the process with the dedicated cgroup for every request.
    pub async fn submit(
        &self,
        disk: &MappedDisk,
        direction: Direction,
        bytes: u64,
        io: impl Future<Output = Result<u64, StorageError>>,
    ) -> Result<u64, StorageError> {
        self.verify(disk)?;
        if self.worker != std::process::id() {
            return Err(unavailable());
        }
        self.limiter.submit(disk, direction, bytes, io).await
    }
}

fn check_worker(directory: &Path, worker: u32) -> Result<(), StorageError> {
    let text = fs::read_to_string(directory.join("cgroup.procs")).map_err(|_| unavailable())?;
    if worker == 0 || !text.split_whitespace().map(str::parse).eq([Ok(worker)]) {
        return Err(unavailable());
    }
    Ok(())
}

fn accounting(directory: &Path) -> Result<BTreeMap<String, (u64, u64)>, StorageError> {
    let text = fs::read_to_string(directory.join("io.stat")).map_err(|_| unavailable())?;
    text.lines()
        .map(|line| {
            let mut values = line.split_whitespace();
            let device = values.next().ok_or_else(unavailable)?;
            let read = values
                .clone()
                .find_map(|field| field.strip_prefix("rbytes="))
                .and_then(|value| value.parse().ok())
                .ok_or_else(unavailable)?;
            let write = values
                .find_map(|field| field.strip_prefix("wbytes="))
                .and_then(|value| value.parse().ok())
                .ok_or_else(unavailable)?;
            Ok((device.to_owned(), (read, write)))
        })
        .collect()
}

/// The VM block adapter owns the live per-disk submission limiter and the
/// virtio capacity notification. Inspect the running device for both.
#[tonic::async_trait]
pub trait VmBlockDevice: Send + Sync {
    async fn resize(&self, disk: &MappedDisk, vm_uid: Uuid) -> Result<(), Status>;
    async fn visible_bytes(&self, disk: &MappedDisk, vm_uid: Uuid) -> Result<u64, Status>;
}

pub enum QosTarget {
    Vm(Arc<DiskLimiter>),
    NonVm(Arc<CgroupConsumer>),
}

impl QosTarget {
    fn observed(&self, disk: &MappedDisk) -> Result<Option<AppliedQos>, StorageError> {
        match self {
            Self::Vm(limiter) => limiter.observed(disk),
            Self::NonVm(consumer) => consumer.observed(disk),
        }
    }

    fn consumer(&self) -> ConsumerKind<'_> {
        match self {
            Self::Vm(limiter) => ConsumerKind::Vm(limiter),
            Self::NonVm(consumer) => ConsumerKind::NonVm(consumer),
        }
    }
}

/// Resolve the actual front end for this attachment. For a cgroup-backed
/// consumer this is the dedicated worker that owns both enforcement layers.
#[tonic::async_trait]
pub trait QosTargets: Send + Sync {
    async fn target(&self, disk: &MappedDisk) -> Result<QosTarget, Status>;
}

pub struct QosWorkloads {
    pub vm: Arc<dyn VmBlockDevice>,
    pub targets: Arc<dyn QosTargets>,
    pub other: Arc<dyn Workloads>,
}

#[tonic::async_trait]
impl Workloads for QosWorkloads {
    async fn observe(
        &self,
        command: &StorageCommand,
        disk: Option<&MappedDisk>,
        deadline: HostDeadline,
    ) -> Result<Option<StorageObservation>, Status> {
        match command.action {
            StorageAction::SetLimits(expected) => {
                let disk = disk.ok_or_else(unobserved)?;
                let applied = self
                    .targets
                    .target(disk)
                    .await?
                    .observed(disk)
                    .map_err(|_| unobserved())?;
                Ok(applied
                    .filter(|applied| applied.observed == expected)
                    .map(|applied| StorageObservation::LimitsApplied(applied.observed)))
            }
            StorageAction::NotifyResize {
                vm_uid,
                visible_bytes,
            } => {
                let disk = disk.ok_or_else(unobserved)?;
                let observed = self.vm.visible_bytes(disk, vm_uid).await?;
                Ok(
                    (disk.visible_bytes == visible_bytes && observed == visible_bytes).then_some(
                        StorageObservation::GuestGeometry {
                            vm_uid,
                            visible_bytes,
                        },
                    ),
                )
            }
            StorageAction::MeasureQos => {
                let disk = disk.ok_or_else(unobserved)?;
                let applied = self
                    .targets
                    .target(disk)
                    .await?
                    .observed(disk)
                    .map_err(|_| unobserved())?;
                Ok(applied.map(|applied| StorageObservation::QosMeasured(applied.metrics)))
            }
            _ => self.other.observe(command, disk, deadline).await,
        }
    }

    async fn apply(
        &self,
        command: &StorageCommand,
        disk: Option<&MappedDisk>,
        deadline: HostDeadline,
    ) -> Result<(), Status> {
        match command.action {
            StorageAction::SetLimits(limits) => {
                let disk = disk.ok_or_else(unobserved)?;
                let target = self.targets.target(disk).await?;
                deadline.check()?;
                apply_limits(disk, limits, target.consumer())
                    .map(|_| ())
                    .map_err(|_| unobserved())
            }
            StorageAction::NotifyResize { vm_uid, .. } => {
                self.vm.resize(disk.ok_or_else(unobserved)?, vm_uid).await
            }
            StorageAction::MeasureQos => Err(unobserved()),
            _ => self.other.apply(command, disk, deadline).await,
        }
    }

    async fn limits(&self, disk: &MappedDisk, _: HostDeadline) -> Result<IoLimits, Status> {
        let QosTarget::Vm(limiter) = self.targets.target(disk).await? else {
            return Err(unobserved());
        };
        limiter
            .observed(disk)
            .map_err(|_| unobserved())?
            .map(|applied| applied.observed)
            .ok_or_else(unobserved)
    }
}

fn unavailable() -> StorageError {
    StorageError::Invalid("storage rate limiter is unverified")
}

fn unobserved() -> Status {
    Status::failed_precondition("storage rate limiter is unverified")
}

#[cfg(test)]
mod tests {
    use super::*;
    use cv_storage::model::NodeBoot;

    #[tokio::test]
    async fn failed_kernel_readback_blocks_shared_submission_until_both_layers_converge() {
        let disk = MappedDisk {
            device: "/dev/mapper/disposable".into(),
            visible_bytes: 1 << 30,
            binding: CommandBinding {
                disk_uid: Uuid::new_v4(),
                membership_revision: 1,
                attachment_generation: 1,
                primary_epoch: 1,
                recipient: NodeBoot {
                    node_id: "compute-a".into(),
                    boot_id: Uuid::new_v4(),
                },
            },
        };
        let limiter = DiskLimiter::default();
        let old = IoLimits {
            iops: 100,
            mbps: 100,
        };
        let desired = IoLimits { iops: 50, mbps: 50 };
        apply_limits(&disk, old, ConsumerKind::Vm(&limiter)).unwrap();
        let rate = Rate::try_from(desired).unwrap();
        let mut kernel = old;
        let result = limiter.install(&disk, desired, rate, || {
            kernel = desired;
            Err(unavailable())
        });
        assert!(result.is_err());
        assert_eq!(kernel, desired);
        assert!(limiter.observed(&disk).unwrap().is_none());
        assert!(limiter
            .submit(&disk, Direction::Read, 4096, async {
                panic!("submission reached an incompletely applied limiter")
            })
            .await
            .is_err());

        limiter
            .install(&disk, desired, rate, || {
                assert_eq!(kernel, desired);
                Ok(())
            })
            .unwrap();
        assert_eq!(limiter.observed(&disk).unwrap().unwrap().observed, desired);
        assert_eq!(
            limiter
                .submit(&disk, Direction::Read, 4096, async { Ok(4096) })
                .await
                .unwrap(),
            4096
        );
    }
}
