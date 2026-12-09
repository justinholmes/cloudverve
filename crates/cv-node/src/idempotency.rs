use std::{
    collections::{BTreeMap, HashMap},
    ffi::{OsStr, OsString},
    fs::{self, File, OpenOptions, TryLockError},
    future::Future,
    io::{self, BufReader, BufWriter, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{sync::watch, task::spawn_blocking};
use tonic::{Code, Status};

use crate::storage::state::descriptor_path;

/// The identity and method established by command authorization.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct Scope {
    pub caller: String,
    pub target: String,
    pub method: String,
}

type Key = (Scope, String);
type AttemptResult<T> = Option<Result<T, Status>>;
type ResultWatch<T> = watch::Receiver<AttemptResult<T>>;

/// A command can report a confirmed outcome or leave the entry pending.
pub enum Execution<T> {
    Completed(Result<T, Status>),
    Uncertain(Status),
}

/// A pending command can run again only after the hook confirms it was never
/// applied. Errors from the hook leave the pending entry intact.
pub enum Reconciliation<T> {
    Completed(Result<T, Status>),
    NotApplied,
}

/// Information retained by the journal before an effect is reconciled.
pub enum EffectState<T> {
    New,
    Pending,
    Completed(T),
}

#[derive(Serialize, Deserialize)]
struct Record<T> {
    arguments: [u8; 32],
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    drbd_pins: bool,
    outcome: Outcome<T>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Outcome<T> {
    Pending,
    Done(T),
    Failed(Failure),
}

#[derive(Serialize, Deserialize)]
struct Failure {
    code: i32,
    message: String,
    details: Vec<u8>,
}

impl Failure {
    fn from_status(status: &Status) -> Self {
        Self {
            code: status.code() as i32,
            message: status.message().into(),
            details: status.details().to_vec(),
        }
    }

    fn replay(&self) -> Status {
        Status::with_details(
            Code::from_i32(self.code),
            self.message.clone(),
            self.details.clone().into(),
        )
    }
}

struct Journal<T> {
    path: PathBuf,
    parent: File,
    _lock: File,
    records: BTreeMap<Key, Record<T>>,
    attempts: HashMap<Key, ResultWatch<T>>,
    capacity: usize,
    write_failed: bool,
    retry_uncertain: bool,
}

/// A durable local journal for one command result schema and one agent process
/// at a time. The journal retains used keys across agent restarts.
pub struct Idempotency<T> {
    journal: Arc<Mutex<Journal<T>>>,
}

impl<T: Clone + DeserializeOwned + Serialize + Send + Sync + 'static> Idempotency<T> {
    /// Opens the journal in an existing trusted directory. Store the directory
    /// on local storage that supports atomic rename, file locks and fsync.
    pub fn open(path: &Path, capacity: usize) -> io::Result<Self> {
        Self::open_with_reconciliation(path, capacity, false)
    }

    /// Recheck pending outcomes after uncertain attempts without restarting the agent.
    /// Every attempt must provide a reconciliation hook that establishes safe retry.
    pub fn open_reconciling(path: &Path, capacity: usize) -> io::Result<Self> {
        Self::open_with_reconciliation(path, capacity, true)
    }

    pub(crate) fn open_reconciling_in(
        parent: File,
        name: &OsStr,
        capacity: usize,
    ) -> io::Result<Self> {
        Self::open_in(descriptor_path(&parent), parent, name, capacity, true)
    }

    fn open_with_reconciliation(
        path: &Path,
        capacity: usize,
        retry_uncertain: bool,
    ) -> io::Result<Self> {
        let name = path.file_name().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "journal file name is required")
        })?;
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()?;
        let parent = File::open(&dir)?;
        if parent.metadata()?.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "journal directory allows group or other writes",
            ));
        }

        Self::open_in(dir, parent, name, capacity, retry_uncertain)
    }

    fn open_in(
        dir: PathBuf,
        parent: File,
        name: &OsStr,
        capacity: usize,
        retry_uncertain: bool,
    ) -> io::Result<Self> {
        let mut lock_name = OsString::from(name);
        lock_name.push(".lock");
        let lock_path = dir.join(lock_name);
        check_file(&lock_path)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(lock_path)?;
        match lock.try_lock() {
            Ok(()) => (),
            Err(TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "command journal is already open",
                ))
            }
            Err(TryLockError::Error(error)) => return Err(error),
        }

        let path = dir.join(name);
        check_file(&path)?;
        let records = match File::open(&path) {
            Ok(file) => {
                let entries: Vec<(Key, Record<T>)> = serde_json::from_reader(BufReader::new(file))?;
                let len = entries.len();
                let records = entries.into_iter().collect::<BTreeMap<_, _>>();
                if records.len() != len {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "duplicate keys in command journal",
                    ));
                }
                records
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(error),
        };
        parent.sync_all()?;
        Ok(Self {
            journal: Arc::new(Mutex::new(Journal {
                path,
                parent,
                _lock: lock,
                records,
                attempts: HashMap::new(),
                capacity,
                write_failed: false,
                retry_uncertain,
            })),
        })
    }

    /// Call after authorizing each request. Use deterministic argument bytes.
    /// The execution owns its result independently of request cancellation.
    /// The reconcile hook must consult authoritative workload state for this
    /// scoped key and its arguments before permitting a replay of a pending entry.
    pub async fn execute<R, E>(
        &self,
        scope: Scope,
        key: &str,
        arguments: &[u8],
        reconcile: impl FnOnce() -> R + Send + 'static,
        execute: impl FnOnce() -> E + Send + 'static,
    ) -> Result<T, Status>
    where
        R: Future<Output = Result<Reconciliation<T>, Status>> + Send,
        E: Future<Output = Execution<T>> + Send,
    {
        self.execute_inner(
            scope,
            key,
            arguments,
            EffectMode::Command,
            move |_| reconcile(),
            execute,
        )
        .await
    }

    /// Inspect durable effects before every dispatch, including completed
    /// commands whose reply may need rebinding to a new authorized attempt.
    pub async fn execute_effect<R, E>(
        &self,
        scope: Scope,
        key: &str,
        arguments: (&[u8], bool),
        reconcile: impl FnOnce(EffectState<T>) -> R + Send + 'static,
        execute: impl FnOnce() -> E + Send + 'static,
    ) -> Result<T, Status>
    where
        R: Future<Output = Result<Reconciliation<T>, Status>> + Send,
        E: Future<Output = Execution<T>> + Send,
    {
        self.execute_inner(
            scope,
            key,
            arguments.0,
            EffectMode::Storage {
                drbd_pins: arguments.1,
            },
            reconcile,
            execute,
        )
        .await
    }

    async fn execute_inner<R, E>(
        &self,
        scope: Scope,
        key: &str,
        arguments: &[u8],
        mode: EffectMode,
        reconcile: impl FnOnce(EffectState<T>) -> R + Send + 'static,
        execute: impl FnOnce() -> E + Send + 'static,
    ) -> Result<T, Status>
    where
        R: Future<Output = Result<Reconciliation<T>, Status>> + Send,
        E: Future<Output = Execution<T>> + Send,
    {
        if key.is_empty() || key.len() > 128 {
            return Err(Status::invalid_argument("invalid command idempotency key"));
        }
        let key = (scope, key.to_owned());
        let arguments = Sha256::digest(arguments).into();
        let shared = self.journal.clone();
        let mut result = spawn_blocking(move || {
            let start = shared
                .lock()
                .expect("command journal lock poisoned")
                .start(&key, arguments, mode)?;
            Ok::<_, Status>(match start {
                Start::Watch(result) => result,
                Start::Execute {
                    output,
                    result,
                    previous,
                } => {
                    tokio::spawn(async move {
                        let execution = if matches!(mode, EffectMode::Storage { .. })
                            || !matches!(previous, EffectState::New)
                        {
                            match reconcile(previous).await {
                                Ok(Reconciliation::Completed(outcome)) => {
                                    Execution::Completed(outcome)
                                }
                                Ok(Reconciliation::NotApplied) => execute().await,
                                Err(error) => Execution::Uncertain(error),
                            }
                        } else {
                            execute().await
                        };
                        let outcome = match execution {
                            Execution::Uncertain(error) => {
                                let mut journal =
                                    shared.lock().expect("command journal lock poisoned");
                                if journal.retry_uncertain {
                                    journal.attempts.remove(&key);
                                }
                                drop(journal);
                                drop(shared);
                                Err(error)
                            }
                            Execution::Completed(outcome) => spawn_blocking(move || {
                                shared
                                    .lock()
                                    .expect("command journal lock poisoned")
                                    .finish(&key, outcome)
                            })
                            .await
                            .unwrap_or_else(|_| Err(uncertain())),
                        };
                        output.send_replace(Some(outcome));
                    });
                    result
                }
            })
        })
        .await
        .map_err(|_| uncertain())??;
        let result = result
            .wait_for(Option::is_some)
            .await
            .map_err(|_| uncertain())?;
        result.clone().expect("recorded command result")
    }
}

enum Start<T> {
    Watch(ResultWatch<T>),
    Execute {
        output: watch::Sender<AttemptResult<T>>,
        result: ResultWatch<T>,
        previous: EffectState<T>,
    },
}

#[derive(Clone, Copy)]
enum EffectMode {
    Command,
    Storage { drbd_pins: bool },
}

#[allow(clippy::result_large_err)]
impl<T: Clone + Serialize> Journal<T> {
    fn start(
        &mut self,
        key: &Key,
        arguments: [u8; 32],
        mode: EffectMode,
    ) -> Result<Start<T>, Status> {
        let previous = if let Some(record) = self.records.get(key) {
            if matches!(mode, EffectMode::Storage { drbd_pins: true }) && !record.drbd_pins {
                return Err(cv_storage::fabric::StorageFailure::LegacyDrbdJournal.status());
            }
            if record.arguments != arguments {
                return Err(Status::already_exists(
                    "idempotency key reused with different arguments",
                ));
            }
            match &record.outcome {
                Outcome::Done(value) if matches!(mode, EffectMode::Command) => {
                    return Ok(Start::Watch(watch::channel(Some(Ok(value.clone()))).1))
                }
                Outcome::Failed(error) => {
                    return Ok(Start::Watch(watch::channel(Some(Err(error.replay()))).1))
                }
                Outcome::Done(value) => EffectState::Completed(value.clone()),
                Outcome::Pending => EffectState::Pending,
            }
        } else {
            if self.records.len() >= self.capacity {
                return Err(Status::resource_exhausted("command journal is full"));
            }
            EffectState::New
        };
        if self.write_failed {
            return Err(uncertain());
        }
        if let Some(result) = self.attempts.get(key) {
            return Ok(Start::Watch(result.clone()));
        }
        if matches!(previous, EffectState::New) {
            self.records.insert(
                key.clone(),
                Record {
                    arguments,
                    drbd_pins: matches!(mode, EffectMode::Storage { drbd_pins: true }),
                    outcome: Outcome::Pending,
                },
            );
            self.persist()?;
        }
        let (output, result) = watch::channel(None);
        self.attempts.insert(key.clone(), result.clone());
        Ok(Start::Execute {
            output,
            result,
            previous,
        })
    }

    fn finish(&mut self, key: &Key, result: Result<T, Status>) -> Result<T, Status> {
        if self.write_failed {
            return Err(uncertain());
        }
        let record = self.records.get_mut(key).expect("pending command");
        record.outcome = match &result {
            Ok(value) => Outcome::Done(value.clone()),
            Err(error) => Outcome::Failed(Failure::from_status(error)),
        };
        if let Err(error) = self.persist() {
            self.records.get_mut(key).expect("pending command").outcome = Outcome::Pending;
            return Err(error);
        }
        self.attempts.remove(key);
        result
    }

    fn persist(&mut self) -> Result<(), Status> {
        let write = || -> io::Result<()> {
            let entries: Vec<_> = self.records.iter().collect();
            let mut staged = tempfile::NamedTempFile::new_in(
                self.path.parent().expect("absolute journal path"),
            )?;
            {
                let mut writer = BufWriter::new(staged.as_file_mut());
                serde_json::to_writer(&mut writer, &entries)?;
                writer.flush()?;
            }
            staged.as_file().sync_all()?;
            staged.persist(&self.path).map_err(|error| error.error)?;
            self.parent.sync_all()
        };
        if let Err(error) = write() {
            // A failed directory sync can leave either version after a crash.
            // Preserve the pending entry and stop new execution in this process.
            self.write_failed = true;
            tracing::error!(%error, "Could not persist the command journal");
            return Err(uncertain());
        }
        Ok(())
    }
}

fn check_file(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && meta.mode() & 0o077 == 0 => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "journal files must be owner-only regular files",
        )),
    }
}

fn uncertain() -> Status {
    Status::failed_precondition("command outcome is uncertain")
}

#[cfg(test)]
mod tests;
