//! Linux lab harness. Fixtures identify disposable devices and authenticated
//! controller operations. Observations and workload measurements come from
//! the device, guest or command receipt queried here.

use std::{
    collections::BTreeMap,
    env, fs,
    io::Write,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use cv_storage::{
    fabric::{StorageObservation, StorageReceipt},
    fence::{EndpointExclusion, WriterFenceEvidence},
    model::IoLimits,
    operation::{CommittedStep, MutationKind, StepPhase},
};
use serde::Deserialize;

use super::{GeometryTrace, RateSample};

type Argv = Vec<String>;

#[derive(Deserialize)]
struct Lab {
    #[serde(default)]
    grows: BTreeMap<String, Grow>,
    #[serde(default)]
    qos: BTreeMap<String, Qos>,
    #[serde(default)]
    recoveries: BTreeMap<String, Recovery>,
}

#[derive(Deserialize)]
struct Device {
    /// Optional command prefix that runs a command on this host or guest.
    #[serde(default)]
    runner: Argv,
    device: String,
}

#[derive(Deserialize)]
struct Recovery {
    old: Device,
    recovered: Device,
    /// Return the committed Promote or Map step with the retained primary.
    begin: Argv,
    /// Isolate the retained primary while the controller remains paused.
    fault: Argv,
    /// Resume the controller and return the same operation's Finalize step.
    finish: Argv,
}

#[derive(Deserialize)]
struct Grow {
    guest: Device,
    backing: Vec<Device>,
    drbd: Vec<Device>,
    namespaces: Vec<Device>,
    consumer: Device,
    luks: Device,
    delta_bytes: u64,
    /// Start a real grow and return at the controller's pause before paths converge.
    begin: Argv,
    /// Resume the worker and return after its operation completes.
    finish: Argv,
    /// Read the applied size in bytes from the storage operation/resource.
    applied_bytes: Argv,
}

#[derive(Deserialize)]
struct Qos {
    // Use the provisioned VM block front end or the dedicated non-VM worker's
    // rate-limited front end. The runner can target either host or guest.
    consumer: Device,
    initial: Limit,
    updated: Limit,
    failover: Argv,
    /// Call the live node's MeasureQos action and return its StorageReceipt.
    measure: Argv,
    cgroup_io_max: Option<Argv>,
    cgroup_accounting_device: Option<String>,
}

#[derive(Deserialize)]
struct Limit {
    /// Apply SetLimits through the controller and await its matching receipt.
    apply: Argv,
    expected: IoLimits,
}

#[derive(Deserialize)]
struct Fio {
    jobs: Vec<Job>,
}

#[derive(Deserialize)]
struct Job {
    error: u64,
    read: Io,
    write: Io,
}

#[derive(Deserialize)]
struct Io {
    total_ios: u64,
    io_bytes: u64,
    runtime: u64,
}

fn lab() -> Lab {
    let path = env::var_os("CV_STORAGE_QUALIFICATION_LAB")
        .expect("set CV_STORAGE_QUALIFICATION_LAB to the lab fixture JSON");
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

pub(super) fn same_vm_recovery(layout: &str) {
    let lab = lab();
    let trial = &lab.recoveries[layout];
    let acknowledged = [0x4b; 4096];
    let stale = [0xff; 4096];
    assert!(trial.old.write_block(&acknowledged));

    let paused: CommittedStep = serde_json::from_slice(&run(&trial.begin)).unwrap();
    assert_eq!(paused.kind, MutationKind::Recover);
    assert!(matches!(
        paused.transition.phase,
        StepPhase::Promote | StepPhase::Map
    ));
    let disk = &paused.transition.disks[0];
    let old = disk.old.as_ref().unwrap();
    let outgoing = disk.intended.primary.as_ref().unwrap();
    assert_eq!(old.primary.as_ref(), Some(outgoing));
    let old_attachment = old.attachment.as_ref().unwrap();
    let destination = disk.intended.attachment.as_ref().unwrap();
    assert_eq!(old_attachment.vm_uid, destination.vm_uid);
    assert_ne!(old_attachment.compute, destination.compute);
    assert!(!trial.old.write_block(&stale));
    run(&trial.fault);

    let completed: CommittedStep = serde_json::from_slice(&run(&trial.finish)).unwrap();
    assert_eq!(completed.operation_id, paused.operation_id);
    assert_eq!(completed.transition.phase, StepPhase::Finalize);
    let current = &completed.observed_disks[0];
    assert_eq!(current.attachment, disk.intended.attachment);
    assert_eq!(
        current.membership.revision,
        disk.intended.membership_revision
    );
    let primary = current.primary.as_ref().unwrap();
    assert_ne!(primary.node, outgoing.node);
    assert_eq!(primary.epoch, outgoing.epoch + 1);
    let proof = &completed.receipts[0].proof;
    let exclusions: Vec<EndpointExclusion> =
        serde_json::from_value(proof["kernel"].clone()).unwrap();
    assert_eq!(exclusions.len(), disk.placement.members.len() - 1);
    assert!(exclusions
        .iter()
        .all(|e| e.writer.node == outgoing.node && e.original.quorum));
    let fence: WriterFenceEvidence = serde_json::from_value(proof["writer_fence"].clone()).unwrap();
    assert!(
        matches!(fence, WriterFenceEvidence::Isolated(fence) if fence.scope.writer.node == outgoing.node && !fence.attestation_id.is_nil())
    );

    assert!(!trial.old.write_block(&stale));
    assert_eq!(trial.recovered.read_block(), acknowledged);
    let next = [0x71; 4096];
    assert!(trial.recovered.write_block(&next));
    assert_eq!(trial.recovered.read_block(), next);
}

pub(super) fn grow(layout: &str, method: &str) -> GeometryTrace {
    let lab = lab();
    let trial = &lab.grows[&format!("{layout}/{method}")];
    let before = trial.guest.bytes();
    let requested = before.checked_add(trial.delta_bytes).unwrap();
    let path_before = trial.consumer.bytes();

    let load = trial
        .guest
        .fio("randrw", 4096, 0, 75, Some(before.min(1 << 30)));
    let mut active = Running::spawn(load);
    let initial_ios = trial.guest.completed_ios();
    let deadline = Instant::now() + Duration::from_secs(15);
    let completed_ios_before = loop {
        let completed = trial.guest.completed_ios();
        if completed > initial_ios {
            break completed;
        }
        assert!(Instant::now() < deadline, "guest fio generated no I/O");
        thread::sleep(Duration::from_millis(100));
    };

    run(&trial.begin);
    let guest_before_paths_ready = trial.guest.bytes();
    assert_eq!(guest_before_paths_ready, before);
    assert!(trial.consumer.bytes() < path_before + trial.delta_bytes);
    run(&trial.finish);
    assert!(
        active.child.as_mut().unwrap().try_wait().unwrap().is_none(),
        "guest fio exited before grow converged"
    );

    let trace = GeometryTrace {
        before,
        requested,
        all_backing_bytes: trial.backing.iter().map(Device::bytes).collect(),
        drbd_bytes: trial.drbd.iter().map(Device::bytes).collect(),
        enabled_namespace_bytes: trial.namespaces.iter().map(Device::bytes).collect(),
        expected_path_bytes: path_before + trial.delta_bytes,
        consumer_path_bytes: trial.consumer.bytes(),
        luks_bytes: trial.luks.bytes(),
        guest_before_paths_ready,
        guest_after_notification: trial.guest.bytes(),
        published_size: number(&run(&trial.applied_bytes)),
        completed_ios_before,
        completed_ios_after: trial.guest.completed_ios(),
        io_errors: active.finish().error,
    };
    trace
}

pub(super) fn qos(
    consumer: &str,
    block: u64,
    mode: &str,
    warmup: u64,
    window: u64,
) -> Vec<RateSample> {
    let lab = lab();
    let trial = &lab.qos[consumer];
    assert_ne!(trial.initial.expected, trial.updated.expected);
    [
        (&trial.initial.apply, trial.initial.expected),
        (&trial.updated.apply, trial.updated.expected),
        (&trial.failover, trial.updated.expected),
    ]
    .into_iter()
    .enumerate()
    .map(|(stage, (change, limits))| {
        let applied = run(change);
        if stage < 2 {
            let receipt: StorageReceipt = serde_json::from_slice(&applied).unwrap();
            assert_eq!(
                receipt.observation,
                StorageObservation::LimitsApplied(limits)
            );
        }
        let measure = || {
            let receipt: StorageReceipt = serde_json::from_slice(&run(&trial.measure)).unwrap();
            let StorageObservation::QosMeasured(metrics) = receipt.observation else {
                panic!("MeasureQos returned a different observation");
            };
            (receipt.binding, metrics)
        };
        let (binding, observed_metrics_before) = measure();
        let mut fio = trial.consumer.fio(mode, block, warmup, window, None);
        let output = fio.output().unwrap();
        assert!(output.status.success(), "fio did not finish");
        let report = fio_job(&output.stdout);
        let (observed_binding, observed_metrics_after) = measure();
        assert_eq!(
            observed_binding, binding,
            "attachment moved during the sample"
        );
        let directional_limits = trial.cgroup_io_max.as_ref().map(|command| {
            let device = trial.cgroup_accounting_device.as_deref().unwrap();
            let output = run(command);
            let text = std::str::from_utf8(&output).unwrap();
            let fields: BTreeMap<_, _> = text
                .lines()
                .find_map(|line| {
                    let mut fields = line.split_ascii_whitespace();
                    (fields.next() == Some(device))
                        .then(|| fields.map(|field| field.split_once('=').unwrap()).collect())
                })
                .expect("accounting device missing from io.max");
            ["riops", "wiops", "rbps", "wbps"].map(|field| fields[field].parse().unwrap())
        });
        RateSample {
            read_ios: report.read.total_ios,
            write_ios: report.write.total_ios,
            read_bytes: report.read.io_bytes,
            write_bytes: report.write.io_bytes,
            window_micros: report
                .read
                .runtime
                .max(report.write.runtime)
                .checked_mul(1_000)
                .unwrap(),
            limits,
            observed_metrics_before,
            observed_metrics_after,
            directional_limits,
            io_errors: report.error,
        }
    })
    .collect()
}

impl Device {
    fn write_block(&self, block: &[u8; 4096]) -> bool {
        assert!(self.device.starts_with("/dev/"));
        let mut argv = self.runner.clone();
        argv.extend([
            "dd".into(),
            format!("of={}", self.device),
            "bs=4096".into(),
            "seek=256".into(),
            "count=1".into(),
            "iflag=fullblock".into(),
            "oflag=direct".into(),
            "conv=fdatasync,notrunc".into(),
        ]);
        let mut child = bounded(&argv, 15).stdin(Stdio::piped()).spawn().unwrap();
        let sent = child.stdin.take().unwrap().write_all(block);
        child.wait().unwrap().success() && sent.is_ok()
    }

    fn read_block(&self) -> Vec<u8> {
        self.output(
            "dd",
            &[
                &format!("if={}", self.device),
                "bs=4096",
                "skip=256",
                "count=1",
                "iflag=direct",
            ],
        )
    }

    fn output(&self, command: &str, args: &[&str]) -> Vec<u8> {
        let mut argv = self.runner.clone();
        argv.push(command.into());
        argv.extend(args.iter().map(|arg| (*arg).to_owned()));
        run(&argv)
    }

    fn bytes(&self) -> u64 {
        number(&self.output("blockdev", &["--getsize64", &self.device]))
    }

    fn completed_ios(&self) -> u64 {
        let dev = self.output(
            "lsblk",
            &[
                "--nodeps",
                "--noheadings",
                "--output",
                "MAJ:MIN",
                &self.device,
            ],
        );
        let dev = std::str::from_utf8(&dev).unwrap().trim();
        let data = self.output("cat", &[&format!("/sys/dev/block/{dev}/stat")]);
        let fields: Vec<u64> = std::str::from_utf8(&data)
            .unwrap()
            .split_ascii_whitespace()
            .map(|n| n.parse().unwrap())
            .collect();
        fields[0] + fields[4]
    }

    fn fio(
        &self,
        mode: &str,
        block: u64,
        warmup: u64,
        window: u64,
        extent: Option<u64>,
    ) -> Command {
        assert!(self.device.starts_with("/dev/"));
        let mut argv = self.runner.clone();
        argv.extend([
            "fio".into(),
            "--name=storage-qualification".into(),
            "--direct=1".into(),
            "--ioengine=libaio".into(),
            "--iodepth=32".into(),
            "--allow_file_create=0".into(),
            "--output-format=json".into(),
            "--group_reporting=1".into(),
            "--time_based=1".into(),
            "--rwmixread=50".into(),
            format!("--rw={mode}"),
            format!("--bs={block}"),
            format!("--ramp_time={warmup}"),
            format!("--runtime={window}"),
            format!("--filename={}", self.device),
        ]);
        if let Some(extent) = extent {
            argv.push(format!("--size={extent}"));
        }
        bounded(&argv, warmup + window + 20)
    }
}

struct Running {
    child: Option<Child>,
}

impl Running {
    fn spawn(mut command: Command) -> Self {
        Self {
            child: Some(command.stdout(Stdio::piped()).spawn().unwrap()),
        }
    }

    fn finish(mut self) -> Job {
        let output = self.child.take().unwrap().wait_with_output().unwrap();
        assert!(output.status.success(), "guest fio did not finish");
        fio_job(&output.stdout)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn fio_job(output: &[u8]) -> Job {
    let mut report: Fio = serde_json::from_slice(output).unwrap();
    assert_eq!(report.jobs.len(), 1);
    report.jobs.remove(0)
}

fn run(argv: &[String]) -> Vec<u8> {
    let output = bounded(argv, 120).output().unwrap();
    assert!(
        output.status.success(),
        "controller or observation command failed"
    );
    output.stdout
}

fn bounded(argv: &[String], seconds: u64) -> Command {
    assert!(!argv.is_empty());
    let mut command = Command::new("timeout");
    command
        .args(["--signal=TERM", "--kill-after=5", "--"])
        .arg(seconds.to_string())
        .args(argv)
        .stdin(Stdio::null());
    command
}

fn number(data: &[u8]) -> u64 {
    std::str::from_utf8(data).unwrap().trim().parse().unwrap()
}
