//! Independent Linux process that owns suspension and the resume decision.

use std::{
    fs::{self, File, OpenOptions},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use cv_hostcmd::{args, HostCommand, Input, Tool, ToolPaths};
use cv_storage::snapshot::{BarrierObservation, CaptureBarrier, CaptureReceipt};
use serde::{Deserialize, Serialize};
use tonic::Status;
use uuid::Uuid;

use super::{
    before_mutation, command_error, copy::PinnedBlock, host_command, load_json, persist_json,
    spawn_command, HostDeadline,
};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(super) struct Device {
    pub path: PathBuf,
    pub number: String,
    pub dm_uuid: Option<String>,
}

impl Device {
    fn pin(&self) -> Result<PinnedBlock, Status> {
        let device = if let Some(uuid) = &self.dm_uuid {
            PinnedBlock::dm(&self.path, uuid, false)?
        } else {
            PinnedBlock::open(&self.path, false)?
        };
        if device.number != self.number {
            return Err(unverified());
        }
        Ok(device)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(super) struct Hold {
    pub raw: Device,
    pub gate: Option<Device>,
    pub drbd: Option<(String, u32)>,
    pub bytes: u64,
    pub snapshot_uid: Uuid,
    pub replicas: Vec<cv_storage::model::NodeBoot>,
}

#[derive(Clone, Serialize, Deserialize)]
enum Phase {
    Armed(Hold),
    Applying(Hold),
    Held(Hold),
    Resume {
        hold: Hold,
        captures: Option<Vec<CaptureReceipt>>,
    },
    Complete(Vec<CaptureReceipt>),
    Aborted,
}

#[derive(Serialize, Deserialize)]
struct State {
    barrier: CaptureBarrier,
    boot: Uuid,
    phase: Phase,
}

pub(super) struct Watchdog {
    path: PathBuf,
    boot: Uuid,
}

#[allow(clippy::result_large_err)]
impl Watchdog {
    pub fn new(dir: &Path, id: Uuid) -> Result<Self, Status> {
        let boot = boot()?;
        Ok(Self {
            path: dir.join(format!("capture-{id}.json")),
            boot,
        })
    }

    fn lock(&self, suffix: &str) -> Result<File, Status> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(self.path.with_extension(suffix))
            .map_err(|_| unverified())?;
        file.lock().map_err(|_| unverified())?;
        Ok(file)
    }

    fn state(&self, barrier: &CaptureBarrier) -> Result<Option<State>, Status> {
        let mut state = load_json::<State>(&self.path)?;
        if let Some(current) = &mut state {
            if current.barrier != *barrier {
                return Err(unverified());
            }
            if current.boot != self.boot {
                // Kernel DM/DRBD suspend state belongs to the recorded boot.
                // Preserve final decisions, but never finish an interrupted hold.
                if !matches!(current.phase, Phase::Complete(_) | Phase::Aborted) {
                    current.phase = Phase::Aborted;
                    current.boot = self.boot;
                    persist_json(&self.path, &current)?;
                }
            }
        }
        Ok(state)
    }

    pub fn inspect(&self, barrier: &CaptureBarrier) -> Result<Option<BarrierObservation>, Status> {
        let _lock = self.lock("lock")?;
        self.observe(barrier)
    }

    fn observe(&self, barrier: &CaptureBarrier) -> Result<Option<BarrierObservation>, Status> {
        Ok(self.state(barrier)?.and_then(|state| match state.phase {
            Phase::Complete(captures) => Some(BarrierObservation::Completed { captures }),
            Phase::Aborted => Some(BarrierObservation::Aborted),
            Phase::Held(hold) if now().is_ok_and(|now| now < barrier.deadline_unix_ms) => {
                Some(BarrierObservation::Held {
                    length_bytes: hold.bytes,
                })
            }
            _ => None,
        }))
    }

    pub fn hold(&self, barrier: &CaptureBarrier, hold: Hold) -> Result<BarrierObservation, Status> {
        {
            let _lock = self.lock("lock")?;
            if self.state(barrier)?.is_none() {
                let now = now()?;
                if barrier.deadline_unix_ms.saturating_sub(now) > cv_storage::snapshot::BARRIER_MS
                    || now >= barrier.deadline_unix_ms
                {
                    return Err(unverified());
                }
                persist_json(
                    &self.path,
                    &State {
                        barrier: barrier.clone(),
                        boot: self.boot,
                        phase: Phase::Armed(hold),
                    },
                )?;
            }
            self.spawn()?;
        }
        self.wait(barrier, false)
    }

    pub fn decide(
        &self,
        barrier: &CaptureBarrier,
        captures: Option<Vec<CaptureReceipt>>,
    ) -> Result<BarrierObservation, Status> {
        {
            let _lock = self.lock("lock")?;
            let mut state = self.state(barrier)?.unwrap_or_else(|| State {
                barrier: barrier.clone(),
                boot: self.boot,
                phase: Phase::Aborted,
            });
            state.phase = match state.phase {
                Phase::Held(hold) if now()? < barrier.deadline_unix_ms => {
                    let captures = captures.filter(|captures| {
                        !hold.replicas.is_empty()
                            && hold.replicas.len() == captures.len()
                            && hold.replicas.iter().zip(captures).all(|(node, capture)| {
                                capture.barrier == *barrier
                                    && capture.snapshot_uid == hold.snapshot_uid
                                    && capture.binding.recipient == *node
                                    && barrier.matches(&capture.binding)
                                    && capture.copy.node_id == node.node_id
                                    && capture.copy.offset_bytes == 0
                                    && capture.copy.length_bytes == hold.bytes
                            })
                    });
                    Phase::Resume { hold, captures }
                }
                Phase::Armed(hold) | Phase::Applying(hold) | Phase::Held(hold) => Phase::Resume {
                    hold,
                    captures: None,
                },
                other => other,
            };
            persist_json(&self.path, &state)?;
            if matches!(state.phase, Phase::Resume { .. }) {
                self.spawn()?;
            }
        }
        self.wait(barrier, true)
    }

    fn wait(&self, barrier: &CaptureBarrier, terminal: bool) -> Result<BarrierObservation, Status> {
        loop {
            before_mutation()?;
            if let Some(observation) = self.inspect(barrier)? {
                if !terminal || !matches!(observation, BarrierObservation::Held { .. }) {
                    return Ok(observation);
                }
            }
            thread::sleep(Duration::from_millis(15));
        }
    }

    fn spawn(&self) -> Result<(), Status> {
        const WATCHDOG_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);
        let paths = serde_json::to_vec(ToolPaths::configured()).map_err(|_| unverified())?;
        let input = Input::seekable(&paths).map_err(|_| unverified())?;
        let child = HostCommand::current_exe()
            .map_err(|_| unverified())?
            .flag("--storage-watchdog")
            .arg(&self.path)
            .spawn(WATCHDOG_TIMEOUT, input)
            .map_err(|_| unverified())?;
        // The helper keeps ownership of the persisted recovery decision if
        // the agent exits. Its monitor reaps it while the agent stays alive.
        thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
}

#[allow(clippy::result_large_err)]
pub(super) fn boot() -> Result<Uuid, Status> {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|_| unverified())?
        .trim()
        .parse()
        .map_err(|_| unverified())
}

#[allow(clippy::result_large_err)]
pub fn run(path: PathBuf) -> Result<(), Status> {
    let watchdog = Watchdog {
        path,
        boot: boot()?,
    };
    run_with(watchdog, apply_hold, resume_dm, resume_drbd)
}

type ResumeGate = fn(&Hold) -> Result<(), Status>;

#[allow(clippy::result_large_err)]
fn run_with(
    watchdog: Watchdog,
    apply_hold: impl FnOnce(&Watchdog, &CaptureBarrier, &Hold) -> Result<(), Status> + Send + 'static,
    resume_dm: ResumeGate,
    resume_drbd: ResumeGate,
) -> Result<(), Status> {
    // A second helper can be launched on replay. Only one may touch I/O.
    let _process = watchdog.lock("process")?;
    let state: State = load_json(&watchdog.path)?.ok_or_else(unverified)?;
    let barrier = state.barrier;
    let budget = Duration::from_millis(
        barrier
            .deadline_unix_ms
            .saturating_sub(now()?)
            .min(cv_storage::snapshot::BARRIER_MS),
    );
    let expiry = Instant::now() + budget;
    let mut apply_hold = Some(apply_hold);
    let mut applying = None;
    loop {
        let _lock = watchdog.lock("lock")?;
        let mut state = watchdog.state(&barrier)?.ok_or_else(unverified)?;
        let expired = Instant::now() >= expiry || now()? >= barrier.deadline_unix_ms;
        match state.phase {
            Phase::Armed(hold) if !expired => {
                state.phase = Phase::Applying(hold.clone());
                persist_json(&watchdog.path, &state)?;
                let path = watchdog.path.clone();
                let barrier = barrier.clone();
                let apply_hold = apply_hold.take().ok_or_else(unverified)?;
                applying = Some(thread::spawn(move || {
                    let watchdog = Watchdog {
                        path,
                        boot: boot()?,
                    };
                    let remaining = expiry.saturating_duration_since(Instant::now());
                    let deadline =
                        HostDeadline::new(remaining, tokio::time::Instant::now() + remaining);
                    deadline.with_sync(|| apply_hold(&watchdog, &barrier, &hold))
                }));
            }
            Phase::Applying(hold)
                if !expired && applying.as_ref().is_some_and(|task| task.is_finished()) =>
            {
                state.phase = if applying
                    .take()
                    .unwrap()
                    .join()
                    .is_ok_and(|result| result.is_ok())
                    && Instant::now() < expiry
                    && now()? < barrier.deadline_unix_ms
                {
                    Phase::Held(hold)
                } else {
                    Phase::Resume {
                        hold,
                        captures: None,
                    }
                };
                persist_json(&watchdog.path, &state)?;
            }
            Phase::Applying(_) if !expired && applying.is_some() => {}
            Phase::Held(_) if !expired => {}
            Phase::Armed(hold) | Phase::Applying(hold) | Phase::Held(hold) => {
                state.phase = Phase::Resume {
                    hold,
                    captures: None,
                };
                persist_json(&watchdog.path, &state)?;
            }
            Phase::Resume { hold, captures } => {
                state.phase = Phase::Resume {
                    hold: hold.clone(),
                    captures: captures.filter(|_| !expired),
                };
                persist_json(&watchdog.path, &state)?;
                drop(_lock);
                return recover(&watchdog, &barrier, hold, expiry, resume_dm, resume_drbd);
            }
            Phase::Complete(_) | Phase::Aborted => return Ok(()),
        }
        drop(_lock);
        thread::sleep(Duration::from_millis(15));
    }
}

#[allow(clippy::result_large_err)]
fn start_suspend<T>(
    watchdog: &Watchdog,
    barrier: &CaptureBarrier,
    start: impl FnOnce() -> Result<T, Status>,
) -> Result<T, Status> {
    let _lock = watchdog.lock("lock")?;
    if now()? >= barrier.deadline_unix_ms
        || !matches!(
            watchdog.state(barrier)?.ok_or_else(unverified)?.phase,
            Phase::Applying(_)
        )
    {
        return Err(unverified());
    }
    before_mutation()?;
    start()
}

#[allow(clippy::result_large_err)]
fn suspend_command(
    watchdog: &Watchdog,
    barrier: &CaptureBarrier,
    command: HostCommand,
) -> Result<(), Status> {
    // The state lock orders launch against invalidation. The per-gate
    // lock orders that command's completion against its own resume.
    const OPERATION: &str = "could not suspend the snapshot gate";
    let child = start_suspend(watchdog, barrier, || {
        spawn_command(&command, Input::Null, OPERATION)
    })?;
    let status = child
        .wait()
        .map_err(|error| command_error(error, OPERATION))?
        .status;
    before_mutation()?;
    if !status.success() {
        return Err(unverified());
    }
    Ok(())
}

#[allow(clippy::result_large_err)]
fn apply_hold(watchdog: &Watchdog, barrier: &CaptureBarrier, hold: &Hold) -> Result<(), Status> {
    let raw = hold.raw.pin()?;
    if let Some(gate) = &hold.gate {
        let _gate = watchdog.lock("dm")?;
        let pinned = gate.pin()?;
        if pinned.suspended()? {
            return Err(unverified());
        }
        suspend_command(watchdog, barrier, dm_command(gate, "suspend")?)?;
        if !pinned.suspended()? {
            return Err(unverified());
        }
    }
    if hold.drbd.is_some() || hold.gate.is_some() {
        raw.sync()?;
    }
    if let Some((name, minor)) = &hold.drbd {
        let _gate = watchdog.lock("drbd")?;
        if drbd_state(name, *minor)? != Some(false) {
            return Err(unverified());
        }
        suspend_command(watchdog, barrier, drbd_command(*minor, "suspend-io"))?;
        if drbd_state(name, *minor)? != Some(true) {
            return Err(unverified());
        }
    }
    Ok(())
}

#[allow(clippy::result_large_err)]
fn recover(
    watchdog: &Watchdog,
    barrier: &CaptureBarrier,
    hold: Hold,
    expiry: Instant,
    resume_dm: ResumeGate,
    resume_drbd: ResumeGate,
) -> Result<(), Status> {
    let release = |name, resume: ResumeGate| {
        let watchdog = Watchdog {
            path: watchdog.path.clone(),
            boot: watchdog.boot,
        };
        let hold = hold.clone();
        thread::spawn(move || loop {
            if watchdog.lock(name).and_then(|_gate| resume(&hold)).is_ok() {
                return;
            }
            thread::sleep(Duration::from_millis(25));
        })
    };
    let dm = release("dm", resume_dm);
    let drbd = release("drbd", resume_drbd);
    loop {
        let _lock = watchdog.lock("lock")?;
        let mut state = watchdog.state(barrier)?.ok_or_else(unverified)?;
        let Phase::Resume { hold, captures } = state.phase else {
            return Err(unverified());
        };
        let expired = Instant::now() >= expiry || now()? >= barrier.deadline_unix_ms;
        if dm.is_finished() && drbd.is_finished() {
            dm.join().map_err(|_| unverified())?;
            drbd.join().map_err(|_| unverified())?;
            state.phase = captures
                .filter(|_| !expired)
                .map_or(Phase::Aborted, Phase::Complete);
            return persist_json(&watchdog.path, &state);
        }
        if expired && captures.is_some() {
            state.phase = Phase::Resume {
                hold,
                captures: None,
            };
            persist_json(&watchdog.path, &state)?;
        }
        drop(_lock);
        thread::sleep(Duration::from_millis(15));
    }
}

#[allow(clippy::result_large_err)]
fn resume_dm(hold: &Hold) -> Result<(), Status> {
    if let Some(gate) = &hold.gate {
        let pinned = gate.pin()?;
        if pinned.suspended()? {
            host_command(
                &dm_command(gate, "resume")?,
                "could not resume the snapshot submission gate",
            )?;
        }
        if pinned.suspended()? {
            return Err(unverified());
        }
    }
    Ok(())
}

#[allow(clippy::result_large_err)]
fn resume_drbd(hold: &Hold) -> Result<(), Status> {
    if let Some((name, minor)) = &hold.drbd {
        if drbd_state(name, *minor)? != Some(true) {
            return Ok(());
        }
        host_command(
            &drbd_command(*minor, "resume-io"),
            "could not resume the DRBD capture gate",
        )?;
        if drbd_state(name, *minor)? == Some(true) {
            return Err(unverified());
        }
    }
    Ok(())
}

#[allow(clippy::result_large_err)]
fn dm_command(device: &Device, action: &str) -> Result<HostCommand, Status> {
    let pinned = device.pin()?;
    pinned.verify_path()?;
    let mut command = HostCommand::new(Tool::Dmsetup);
    command.args(args![
        action,
        "--nolockfs",
        "--uuid",
        device.dm_uuid.as_deref().ok_or_else(unverified)?,
    ]);
    Ok(command)
}

fn drbd_command(minor: u32, action: &str) -> HostCommand {
    let mut command = HostCommand::new(Tool::DrbdSetup);
    command.args(args![action, &minor.to_string()]);
    command
}

#[allow(clippy::result_large_err)]
fn drbd_state(name: &str, minor: u32) -> Result<Option<bool>, Status> {
    let status = host_command(
        HostCommand::new(Tool::DrbdSetup).args(args!["events2", "--now", "--full", "all"]),
        "could not verify the DRBD capture gate",
    )?;
    let text = std::str::from_utf8(&status.stdout).map_err(|_| unverified())?;
    drbd_state_from_events(text, name, minor)
}

#[allow(clippy::result_large_err)]
fn drbd_state_from_events(text: &str, name: &str, minor: u32) -> Result<Option<bool>, Status> {
    let mut present = false;
    let mut suspended = None;
    let mut volume = false;
    let mut complete = false;
    let minor = minor.to_string();
    for line in text.lines() {
        if line.trim_end() == "exists -" {
            complete = true;
            break;
        }
        let mut words = line.split_ascii_whitespace();
        if let (Some("exists"), Some(kind)) = (words.next(), words.next()) {
            let fields: std::collections::BTreeMap<_, _> =
                words.filter_map(|word| word.split_once(':')).collect();
            if fields.get("name") != Some(&name) {
                continue;
            }
            present = true;
            if kind == "resource" {
                suspended = fields.get("suspended").map(|value| *value != "no");
            }
            if kind == "device" {
                volume = fields.get("volume") == Some(&"0")
                    && fields.get("minor") == Some(&minor.as_str());
            }
        }
    }
    if complete && !present {
        return Ok(None);
    }
    suspended
        .filter(|_| volume && complete)
        .map(Some)
        .ok_or_else(unverified)
}

#[allow(clippy::result_large_err)]
pub(super) fn now() -> Result<u64, Status> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| unverified())?
        .as_millis()
        .try_into()
        .map_err(|_| unverified())
}

fn unverified() -> Status {
    Status::failed_precondition("snapshot watchdog state is unverified")
}

#[cfg(test)]
#[allow(clippy::result_large_err)]
mod tests {
    use super::*;
    use cv_storage::{
        fabric::CommandBinding,
        model::{BackingVolume, NodeBoot, SnapshotCopy},
    };

    fn fixture(dir: &Path, duration: Duration) -> (Watchdog, CaptureBarrier) {
        let barrier = CaptureBarrier {
            id: Uuid::new_v4(),
            disk_uid: Uuid::new_v4(),
            membership_revision: 1,
            attachment_generation: 0,
            primary_epoch: 0,
            deadline_unix_ms: now().unwrap() + duration.as_millis() as u64,
        };
        let watchdog = Watchdog::new(dir, barrier.id).unwrap();
        let hold = Hold {
            raw: Device {
                path: dir.into(),
                number: String::new(),
                dm_uuid: None,
            },
            gate: None,
            drbd: None,
            bytes: 4096,
            snapshot_uid: Uuid::new_v4(),
            replicas: vec![NodeBoot {
                node_id: "node-a".into(),
                boot_id: watchdog.boot,
            }],
        };
        persist_json(
            &watchdog.path,
            &State {
                barrier: barrier.clone(),
                boot: watchdog.boot,
                phase: Phase::Armed(hold),
            },
        )
        .unwrap();
        (watchdog, barrier)
    }

    fn resume_submission(hold: &Hold) -> Result<(), Status> {
        let directory = hold.raw.path.read_dir().unwrap();
        let state = directory
            .filter_map(Result::ok)
            .find(|entry| entry.path().extension().is_some_and(|ext| ext == "json"))
            .unwrap()
            .path();
        let state: State = load_json(&state)?.ok_or_else(unverified)?;
        assert!(matches!(state.phase, Phase::Resume { captures: None, .. }));
        fs::write(hold.raw.path.join("resumed"), "").unwrap();
        Ok(())
    }

    #[test]
    fn stalled_flush_cannot_hold_recovery_or_suspend_late() {
        let dir = tempfile::tempdir().unwrap();
        let (watchdog, barrier) = fixture(dir.path(), Duration::from_secs(2));
        let state = Watchdog::new(dir.path(), barrier.id).unwrap();
        let Phase::Armed(hold) = state.state(&barrier).unwrap().unwrap().phase else {
            panic!("expected armed capture");
        };
        let delayed = CaptureReceipt {
            barrier: barrier.clone(),
            snapshot_uid: hold.snapshot_uid,
            binding: CommandBinding {
                disk_uid: barrier.disk_uid,
                membership_revision: barrier.membership_revision,
                attachment_generation: barrier.attachment_generation,
                primary_epoch: barrier.primary_epoch,
                recipient: hold.replicas[0].clone(),
            },
            copy: SnapshotCopy {
                node_id: hold.replicas[0].node_id.clone(),
                backing: BackingVolume {
                    pool_id: "pool-a".into(),
                    volume_id: format!(
                        "cv-{}@012345-6789-0123-4567-8901-2345-678901",
                        hold.snapshot_uid.simple()
                    ),
                },
                offset_bytes: 0,
                length_bytes: hold.bytes,
            },
        };
        let (flushing, started) = std::sync::mpsc::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let (late, fenced) = std::sync::mpsc::channel();
        let (recovered, recovery) = std::sync::mpsc::channel();
        let helper = thread::spawn(move || {
            let result = run_with(
                watchdog,
                move |watchdog, barrier, _| {
                    {
                        let _gate = watchdog.lock("dm")?;
                        start_suspend(watchdog, barrier, || Ok(()))?;
                    }
                    flushing.send(()).unwrap();
                    blocked.recv().unwrap();
                    late.send(start_suspend::<()>(watchdog, barrier, || {
                        panic!("late suspend")
                    }))
                    .unwrap();
                    Ok(())
                },
                resume_submission,
                |_| Ok(()),
            );
            recovered.send(result).unwrap();
        });
        started.recv_timeout(Duration::from_secs(10)).unwrap();
        recovery
            .recv_timeout(Duration::from_secs(10))
            .unwrap()
            .unwrap();
        helper.join().unwrap();
        assert!(dir.path().join("resumed").exists());
        assert_eq!(
            state.decide(&barrier, Some(vec![delayed])).unwrap(),
            BarrierObservation::Aborted
        );
        assert_eq!(
            state.inspect(&barrier).unwrap(),
            Some(BarrierObservation::Aborted)
        );
        release.send(()).unwrap();
        assert!(fenced
            .recv_timeout(Duration::from_secs(3))
            .unwrap()
            .is_err());
    }

    #[test]
    fn drbd_recovery_does_not_block_submission_resume() {
        let dir = tempfile::tempdir().unwrap();
        let (watchdog, _) = fixture(dir.path(), Duration::ZERO);
        let helper = thread::spawn(move || {
            run_with(
                watchdog,
                |_, _, _| panic!("expired hold"),
                resume_submission,
                |hold| {
                    if hold.raw.path.join("allow-drbd").exists() {
                        Ok(())
                    } else {
                        Err(unverified())
                    }
                },
            )
        });
        let max = Instant::now() + Duration::from_secs(10);
        while !dir.path().join("resumed").exists() {
            assert!(Instant::now() < max);
            thread::sleep(Duration::from_millis(10));
        }
        assert!(!helper.is_finished());
        fs::write(dir.path().join("allow-drbd"), "").unwrap();
        helper.join().unwrap().unwrap();
        assert_eq!(
            drbd_state_from_events("exists -\n", "gone", 7).unwrap(),
            None
        );
        assert!(drbd_state_from_events("exists\n", "gone", 7).is_err());
        assert!(drbd_state_from_events(
            "exists resource name:gone suspended:no\nexists -\n",
            "gone",
            7
        )
        .is_err());
    }
}
