//! Storage commands executed by the node agent.

mod access;
pub mod benchmark;
pub mod commands;
mod copy;
pub mod crypt;
pub mod drbd;
mod drbd_netlink;
pub mod host;
pub mod lvm;
pub mod metrics;
pub mod nvme;
pub mod qos;
pub mod resize;
mod snapshot;
#[doc(hidden)]
pub mod watchdog;

use std::{
    borrow::Cow,
    cell::Cell,
    fs::{self, File},
    future::Future,
    io::{self, BufWriter, Read, Write},
    path::Path,
    process::{Command, ExitStatus, Output, Stdio},
    time::Duration,
};

use tokio::time::{timeout_at, Instant};
use tonic::Status;

/// One monotonic budget shared across preflight, execution and postconditions.
#[derive(Clone, Copy)]
pub struct HostDeadline(Instant);

thread_local! {
    static SYNC_DEADLINE: Cell<Option<HostDeadline>> = const { Cell::new(None) };
}

fn host_path(path: &str) -> Cow<'_, Path> {
    #[cfg(test)]
    if let Some(path) = test_host::path(Path::new(path.trim_start_matches('/'))) {
        return Cow::Owned(path);
    }
    Cow::Borrowed(Path::new(path))
}

#[allow(clippy::result_large_err)]
impl HostDeadline {
    pub(super) fn new(budget: Duration, rpc: Instant) -> Self {
        Self(rpc.min(Instant::now().checked_add(budget).unwrap_or(rpc)))
    }

    pub fn from_budget(budget: Duration) -> Self {
        Self(Instant::now() + budget)
    }

    pub fn remaining(self) -> Result<Duration, Status> {
        self.0
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(expired)
    }

    pub fn check(self) -> Result<(), Status> {
        self.remaining().map(|_| ())
    }

    pub async fn run<T>(
        self,
        future: impl Future<Output = Result<T, Status>>,
    ) -> Result<T, Status> {
        self.check()?;
        let result = timeout_at(self.0, future).await.map_err(|_| expired())??;
        self.check()?;
        Ok(result)
    }

    fn with_sync<T>(self, operation: impl FnOnce() -> Result<T, Status>) -> Result<T, Status> {
        struct Reset(Option<HostDeadline>);
        impl Drop for Reset {
            fn drop(&mut self) {
                SYNC_DEADLINE.set(self.0);
            }
        }
        let _reset = Reset(SYNC_DEADLINE.replace(Some(self)));
        self.check()?;
        operation()
    }
}

fn expired() -> Status {
    Status::deadline_exceeded("storage host deadline elapsed")
}

#[allow(clippy::result_large_err)]
fn before_mutation() -> Result<(), Status> {
    SYNC_DEADLINE.get().map_or(Ok(()), HostDeadline::check)
}

fn sync_deadline() -> Option<std::time::Instant> {
    SYNC_DEADLINE.get().map(|deadline| deadline.0.into_std())
}

/// Limit the subprocess and its children to the remaining budget. The wrapper
/// receives only command arguments. Cryptographic material uses pipes/memfds.
#[allow(clippy::result_large_err)]
fn bounded_command(command: &Command) -> Result<Command, Status> {
    let budget = SYNC_DEADLINE
        .get()
        .map(HostDeadline::remaining)
        .transpose()?
        .unwrap_or(Duration::from_secs(120));
    let mut bounded = Command::new("timeout");
    let time = format!("{}.{:09}", budget.as_secs(), budget.subsec_nanos());
    bounded
        .args(["--signal=KILL", "--", &time])
        .env("LC_ALL", "C");
    #[cfg(test)]
    if let Some(bin) = test_host::path(Path::new("bin")) {
        bounded
            .arg(bin.join(command.get_program()))
            .args(command.get_args());
        return Ok(bounded);
    }
    bounded.arg(command.get_program()).args(command.get_args());
    Ok(bounded)
}

#[allow(clippy::result_large_err)]
fn check_exit(status: ExitStatus) -> Result<(), Status> {
    if matches!(status.code(), Some(124 | 137))
        || std::os::unix::process::ExitStatusExt::signal(&status) == Some(9)
    {
        return Err(expired());
    }
    before_mutation()
}

#[allow(clippy::result_large_err)]
fn host_command(command: &mut Command, operation: &'static str) -> Result<Output, Status> {
    let output = bounded_command(command)?
        .stdin(Stdio::null())
        .output()
        .map_err(|_| Status::unavailable(operation))?;
    check_exit(output.status)?;
    if !output.status.success() {
        return Err(Status::failed_precondition(operation));
    }
    Ok(output)
}

#[allow(clippy::result_large_err)]
fn persist_json(path: &Path, value: &impl serde::Serialize) -> Result<(), Status> {
    before_mutation()?;
    let save = || -> io::Result<()> {
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("state has no parent"))?;
        let mut staged = tempfile::NamedTempFile::new_in(parent)?;
        check_sync_deadline()?;
        {
            let mut writer = BufWriter::new(staged.as_file_mut());
            serde_json::to_writer(&mut writer, value)?;
            writer.flush()?;
        }
        check_sync_deadline()?;
        staged.as_file().sync_all()?;
        check_sync_deadline()?;
        staged.persist(path).map_err(|error| error.error)?;
        let parent = File::open(parent)?;
        check_sync_deadline()?;
        parent.sync_all()?;
        check_sync_deadline()
    };
    save().map_err(|error| {
        if error.kind() == io::ErrorKind::TimedOut {
            expired()
        } else {
            Status::unavailable("could not persist storage state")
        }
    })
}

fn check_sync_deadline() -> io::Result<()> {
    before_mutation().map_err(|_| io::ErrorKind::TimedOut.into())
}

#[allow(clippy::result_large_err)]
fn load_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>, Status> {
    use std::os::unix::fs::MetadataExt;
    let unreadable = || Status::unavailable("could not read storage state");
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(unreadable()),
    };
    if !metadata.is_file() || metadata.mode() & 0o077 != 0 {
        return Err(unreadable());
    }
    let reader = File::open(path).map_err(|_| unreadable())?;
    let mut bytes = Vec::new();
    reader
        .take(4 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| unreadable())?;
    if bytes.len() > 4 * 1024 * 1024 {
        return Err(unreadable());
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| unreadable())
}

#[cfg(test)]
mod test_host {
    use std::{cell::RefCell, path::PathBuf};

    thread_local! {
        static ROOT: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
    }

    pub(super) fn with_root<T>(root: PathBuf, run: impl FnOnce() -> T) -> T {
        struct Reset(Option<PathBuf>);
        impl Drop for Reset {
            fn drop(&mut self) {
                ROOT.replace(self.0.take());
            }
        }
        let _reset = Reset(ROOT.replace(Some(root)));
        run()
    }

    pub(super) fn path(relative: &std::path::Path) -> Option<PathBuf> {
        ROOT.with_borrow(|root| root.as_ref().map(|root| root.join(relative)))
    }
}
