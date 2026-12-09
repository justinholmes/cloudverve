//! Qualification I/O on one verified open file description.

use std::{
    fs::{self, File},
    io::{self, Seek},
    os::unix::fs::{FileExt, FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use cv_node_inventory::storage::MeasuredIo;
use cv_storage_model::StorageError;
use rustix::{
    fs::{open, Mode, OFlags},
    ioctl::{ioctl, opcode, Getter},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{invalid_device, WARMUP, WINDOW, WORKING_SET};

const ENGINE: &str = "cv-node-descriptor-v1";
pub const WORKER_FLAG: &str = "--storage-qualification-io";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(super) enum VolumeIdentity {
    ThinLv(String),
    Namespace(Uuid),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct Pin {
    major: u32,
    minor: u32,
    sequence: u64,
    volume: VolumeIdentity,
}

pub(super) struct PinnedDevice {
    file: File,
    pin: Pin,
    /// An unreaped kernel I/O retains the disposable allocation.
    pub(super) settled: bool,
    #[cfg(test)]
    worker_fixture: Option<PathBuf>,
}

impl PinnedDevice {
    pub(super) fn open(
        major: u32,
        minor: u32,
        volume: VolumeIdentity,
    ) -> Result<Self, StorageError> {
        let dev = format!("{major}:{minor}");
        let sys = Path::new("/sys/dev/block").join(&dev);
        let sequence = disk_sequence(&sys)?;
        let pin = Pin {
            major,
            minor,
            sequence,
            volume,
        };
        pin.check_metadata(&sys)?;
        let file = File::from(
            open(
                Path::new("/dev/block").join(dev),
                OFlags::RDWR | OFlags::DIRECT | OFlags::EXCL | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| invalid_device())?,
        );
        pin.verify(&file, &sys)?;
        Ok(Self {
            file,
            pin,
            settled: true,
            #[cfg(test)]
            worker_fixture: None,
        })
    }

    pub(super) fn run(&mut self, workload: Workload) -> Result<Sample, StorageError> {
        #[cfg(test)]
        if let Some(exe) = self.worker_fixture.clone() {
            return self.run_worker(&exe, workload);
        }
        let exe = std::env::current_exe().map_err(|_| invalid_device())?;
        self.run_worker(&exe, workload)
    }

    pub(super) fn run_worker(
        &mut self,
        exe: &Path,
        workload: Workload,
    ) -> Result<Sample, StorageError> {
        if !self.settled {
            return Err(StorageError::Deadline);
        }
        let payload =
            serde_json::to_string(&(&self.pin, workload)).map_err(|_| invalid_device())?;
        let log = tempfile::tempfile().map_err(|_| invalid_device())?;
        let out = log.try_clone().map_err(|_| invalid_device())?;
        // dup preserves the opened block device. The worker never receives its path.
        let input = self.file.try_clone().map_err(|_| invalid_device())?;
        let child = Command::new(exe)
            .args([WORKER_FLAG, &payload])
            .stdin(Stdio::from(input))
            .stdout(Stdio::from(out))
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| invalid_device())?;
        let mut child = TrialChild(Some(child));
        self.settled = false;
        let duration = if workload.prepare {
            120
        } else {
            WARMUP + WINDOW + 15
        };
        let deadline = Instant::now() + Duration::from_secs(duration);
        let status = loop {
            match child
                .0
                .as_mut()
                .expect("running qualification child")
                .try_wait()
            {
                Ok(Some(status)) => break Some(status),
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
                _ => break None,
            }
        };
        let Some(status) = status else {
            return Err(StorageError::Deadline);
        };
        child.0.take();
        self.settled = true;
        if !status.success() || Instant::now() >= deadline {
            return Err(StorageError::Invalid("descriptor qualification I/O failed"));
        }
        let mut log = log;
        log.rewind().map_err(|_| invalid_device())?;
        serde_json::from_reader(log).map_err(|_| invalid_device())
    }

    #[cfg(test)]
    pub(super) fn fixture_descriptor(
        directory: &Path,
        volume: VolumeIdentity,
    ) -> Result<Self, StorageError> {
        Ok(Self {
            file: tempfile::tempfile_in(directory).map_err(|_| invalid_device())?,
            pin: Pin {
                major: 259,
                minor: 7,
                sequence: 1,
                volume,
            },
            settled: true,
            worker_fixture: Some(directory.join("benchmark-worker")),
        })
    }
}

struct TrialChild(Option<Child>);

impl Drop for TrialChild {
    fn drop(&mut self) {
        let Some(mut child) = self.0.take() else {
            return;
        };
        let _ = child.kill();
        // A stalled block syscall can outlive SIGKILL. Never wait in the
        // caller or remove the volume while the child may still have it open.
        let _ = thread::Builder::new()
            .name("qualification-reaper".into())
            .spawn(move || {
                let _ = child.wait();
            });
    }
}

impl Pin {
    fn sys_path(&self) -> PathBuf {
        Path::new("/sys/dev/block").join(format!("{}:{}", self.major, self.minor))
    }

    fn check_metadata(&self, sys: &Path) -> Result<(), StorageError> {
        let (attribute, expected) = match &self.volume {
            VolumeIdentity::ThinLv(serial) if serial.starts_with("LVM-") && serial.len() == 68 => {
                ("dm/uuid", serial.clone())
            }
            VolumeIdentity::Namespace(uid) if !uid.is_nil() => ("uuid", uid.to_string()),
            _ => return Err(invalid_device()),
        };
        if fs::read_to_string(sys.join(attribute))
            .ok()
            .as_deref()
            .map(str::trim)
            != Some(expected.as_str())
        {
            return Err(invalid_device());
        }
        Ok(())
    }

    fn verify(&self, file: &File, sys: &Path) -> Result<(), StorageError> {
        let meta = file.metadata().map_err(|_| invalid_device())?;
        if !meta.file_type().is_block_device()
            || !self.matches_device(
                rustix::fs::major(meta.rdev()),
                rustix::fs::minor(meta.rdev()),
            )
        {
            return Err(invalid_device());
        }
        // Linux BLKGETDISKSEQ and BLKGETSIZE64 return two independent u64
        // values for this already-open block device.
        // SAFETY: both ioctl opcodes are read-only and use an initialized u64 result.
        let sequence = unsafe {
            ioctl(
                file,
                Getter::<{ opcode::read::<u64>(0x12, 128) }, u64>::new(),
            )
        }
        .map_err(|_| invalid_device())?;
        // SAFETY: BLKGETSIZE64 writes the device capacity to a u64.
        let bytes = unsafe {
            ioctl(
                file,
                Getter::<{ opcode::read::<u64>(0x12, 114) }, u64>::new(),
            )
        }
        .map_err(|_| invalid_device())?;
        if sequence != self.sequence || disk_sequence(sys)? != sequence || bytes < WORKING_SET {
            return Err(invalid_device());
        }
        self.check_metadata(sys)?;
        if disk_sequence(sys)? != sequence {
            return Err(invalid_device());
        }
        Ok(())
    }

    fn matches_device(&self, major: u32, minor: u32) -> bool {
        (major, minor) == (self.major, self.minor)
    }
}

fn disk_sequence(sys: &Path) -> Result<u64, StorageError> {
    fs::read_to_string(sys.join("diskseq"))
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .filter(|&value| value != 0)
        .ok_or_else(invalid_device)
}

#[derive(Clone, Copy, Serialize, Deserialize)]
pub(super) struct Workload {
    pub block: u64,
    pub jobs: u32,
    pub read_percent: u8,
    pub random: bool,
    pub prepare: bool,
}

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
pub(super) struct Sample {
    pub read: u64,
    pub written: u64,
}

impl Sample {
    pub(super) fn rate(ops: u64, block: u64) -> MeasuredIo {
        MeasuredIo {
            iops: ops / WINDOW,
            mbps: (u128::from(ops) * u128::from(block) / u128::from(WINDOW * 1_000_000)) as u64,
        }
    }

    pub(super) const ENGINE: &str = ENGINE;
}

/// Called only by the internal cv-node subprocess with a passed block FD.
pub fn worker(payload: &str) -> Result<(), StorageError> {
    let (pin, workload): (Pin, Workload) =
        serde_json::from_str(payload).map_err(|_| invalid_device())?;
    let file = File::from(rustix::io::dup(io::stdin()).map_err(|_| invalid_device())?);
    pin.verify(&file, &pin.sys_path())?;
    let sample = workload
        .execute(&file)
        .map_err(|_| StorageError::Invalid("descriptor qualification I/O failed"))?;
    serde_json::to_writer(io::stdout().lock(), &sample).map_err(|_| invalid_device())
}

#[repr(align(4096))]
#[derive(Clone)]
struct Page {
    _bytes: [u8; 4096],
}

impl Workload {
    fn execute(self, file: &File) -> io::Result<Sample> {
        if ![4096, 16384, 65536, 262144, 1048576].contains(&self.block)
            || ![1, 4].contains(&self.jobs)
            || self.read_percent > 100
            || (self.prepare && (self.jobs != 1 || self.random || self.read_percent != 0))
        {
            return Err(io::Error::other("invalid qualification workload"));
        }
        let measured = Instant::now() + Duration::from_secs(WARMUP);
        let until = measured + Duration::from_secs(WINDOW);
        thread::scope(|scope| {
            let workers: Vec<_> = (0..self.jobs)
                .map(|job| scope.spawn(move || self.run_job(file, job, measured, until)))
                .collect();
            let mut sample = Sample::default();
            for worker in workers {
                let count = worker
                    .join()
                    .map_err(|_| io::Error::other("qualification worker stopped"))??;
                sample.read += count.read;
                sample.written += count.written;
            }
            Ok(sample)
        })
    }

    fn run_job(
        self,
        file: &File,
        job: u32,
        measured: Instant,
        until: Instant,
    ) -> io::Result<Sample> {
        let mut pages = vec![
            Page {
                _bytes: [0x6f; 4096]
            };
            (self.block / 4096) as usize
        ];
        // SAFETY: Page has alignment and size 4096. Its contiguous storage
        // has exactly block initialized bytes and is exclusively borrowed.
        let bytes = unsafe {
            std::slice::from_raw_parts_mut(pages.as_mut_ptr().cast::<u8>(), self.block as usize)
        };
        let extent = WORKING_SET / u64::from(self.jobs);
        let base = u64::from(job) * extent;
        let mut extent_offset = 0;
        let mut seed = 0x4252_6813_u64 + u64::from(job);
        let mut sample = Sample::default();
        let mut flush = 0;
        while if self.prepare {
            extent_offset < extent
        } else {
            Instant::now() < until
        } {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let read = seed % 100 < u64::from(self.read_percent);
            let offset = if self.random {
                (seed.rotate_left(31) % (extent / self.block)) * self.block
            } else {
                extent_offset
            };
            let started = Instant::now();
            if read {
                file.read_exact_at(bytes, base + offset)?;
            } else {
                file.write_all_at(bytes, base + offset)?;
                flush += 1;
                if !self.prepare && flush == 32 {
                    file.sync_data()?;
                    flush = 0;
                }
            }
            if !self.prepare && started >= measured && Instant::now() <= until {
                if read {
                    sample.read += 1;
                } else {
                    sample.written += 1;
                }
            }
            extent_offset += self.block;
            if !self.prepare && extent_offset == extent {
                extent_offset = 0;
            }
        }
        if flush != 0 {
            file.sync_data()?;
        }
        Ok(sample)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swapped_device_alias_cannot_redirect_a_write_and_wrong_identity_is_rejected() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("volume");
        let renamed = root.path().join("old");
        fs::write(&path, b"original").unwrap();
        let open = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        fs::rename(&path, &renamed).unwrap();
        fs::write(&path, b"replacement").unwrap();
        open.try_clone()
            .unwrap()
            .write_all_at(b"verified", 0)
            .unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"replacement");
        assert_eq!(fs::read(&renamed).unwrap(), b"verified");

        let uid = Uuid::new_v4();
        fs::write(root.path().join("uuid"), Uuid::new_v4().to_string()).unwrap();
        let pin = Pin {
            major: 259,
            minor: 7,
            sequence: 11,
            volume: VolumeIdentity::Namespace(uid),
        };
        assert!(!pin.matches_device(259, 8));
        assert!(pin.check_metadata(root.path()).is_err());
        fs::write(root.path().join("uuid"), uid.to_string()).unwrap();
        pin.check_metadata(root.path()).unwrap();
        assert!(pin.verify(&open, root.path()).is_err());
    }
}
