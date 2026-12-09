//! Durable, single-writer floors and pending host intent.

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read},
    os::unix::fs::{FileExt, MetadataExt},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    kernel::NetError,
    model::{
        AttachVmNetworkRequest, Attachment, AttachmentKey, FirewallSnapshot, ProjectSnapshot,
        SnapshotDigest, WithdrawalProof,
    },
};

const LOCK_VERSION: &[u8] = b"cloudverve-network-lock v1\n";

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub(crate) struct Floor {
    pub revision: u64,
    pub digest: SnapshotDigest,
}

impl Floor {
    pub fn check(self, next: Self) -> Result<(), NetError> {
        if next.revision < self.revision {
            return Err(NetError::Stale(
                "network revision is below its durable floor".into(),
            ));
        }
        if next.revision == self.revision && next.digest != self.digest {
            return Err(NetError::Conflict(
                "network revision has different contents".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct AttachmentRecord {
    pub key: AttachmentKey,
    pub floor: Floor,
    pub binding: Attachment,
    pub staged_session: Option<crate::model::NodeSession>,
    pub intent: Option<AttachVmNetworkRequest>,
    pub proof: Option<WithdrawalProof>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct ProjectRecord {
    pub vni: u32,
    pub zone: u16,
    pub topology_floor: Floor,
    pub topology: Option<ProjectSnapshot>,
    #[serde(default)]
    pub installed_topology: Option<SnapshotDigest>,
    pub policy: Option<FirewallSnapshot>,
    pub installed_policy: Option<FirewallSnapshot>,
    pub endpoint_generations: BTreeMap<String, u64>,
    pub attachments: Vec<AttachmentRecord>,
    pub pending: bool,
    #[serde(default)]
    pub pending_effect: Option<PendingEffect>,
    pub pending_activation: Option<AttachmentKey>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) enum PendingEffect {
    Topology,
    Attach(AttachmentKey),
    Withdraw(AttachmentKey),
    Remove,
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct State {
    pub node: String,
    pub boot: String,
    pub projects: BTreeMap<String, ProjectRecord>,
}

pub(crate) struct Journal {
    lock: File,
    directory: File,
    path: PathBuf,
    pub state: State,
    failed: bool,
}

pub(crate) fn digest(value: &impl Serialize) -> Result<SnapshotDigest, NetError> {
    Ok(Sha256::digest(serde_json::to_vec(value).map_err(NetError::journal)?).into())
}

impl Journal {
    pub fn open(
        directory: &Path,
        node: &str,
        boot: &str,
        fence_unjournaled: impl FnOnce() -> Result<bool, NetError>,
    ) -> Result<Self, NetError> {
        let mut fence = Some(fence_unjournaled);
        let mut fence_once = || fence.take().map_or(Ok(false), |fence| fence());
        match Self::load(directory, node, boot, &mut fence_once) {
            Err(NetError::Journal(error)) => match fence_once() {
                Ok(_) => Err(NetError::Journal(error)),
                Err(failure) => Err(NetError::journal(format!(
                    "{error}; fencing failed: {failure}"
                ))),
            },
            result => result,
        }
    }

    fn load(
        directory: &Path,
        node: &str,
        boot: &str,
        fence_unjournaled: &mut impl FnMut() -> Result<bool, NetError>,
    ) -> Result<Self, NetError> {
        let directory = directory.canonicalize().map_err(NetError::journal)?;
        let dir = File::open(&directory).map_err(NetError::journal)?;
        if dir.metadata().map_err(NetError::journal)?.mode() & 0o022 != 0 {
            return Err(NetError::Journal(
                "network journal directory is writable by other users".into(),
            ));
        }
        let path = directory.join("network.json");
        let initialized_path = directory.join("network.initialized");
        let lock = lock_writer(&directory, &dir)?;
        let mut version = Vec::new();
        (&lock)
            .take(LOCK_VERSION.len() as u64 + 1)
            .read_to_end(&mut version)
            .map_err(NetError::journal)?;
        let initialized = journal_file_exists(&initialized_path)?;
        let exists = journal_file_exists(&path)?;
        let state = if exists {
            let file = File::open(&path).map_err(NetError::journal)?;
            serde_json::from_reader(file).map_err(NetError::journal)?
        } else {
            let found = fence_unjournaled()?;
            if !initialized && version != LOCK_VERSION {
                return Err(NetError::UnversionedJournalLock);
            }
            if initialized || found {
                return Err(NetError::Journal("network journal is missing".into()));
            }
            State {
                node: node.to_owned(),
                boot: boot.to_owned(),
                projects: BTreeMap::new(),
            }
        };
        if state.node != node {
            return Err(NetError::Journal(
                "network journal belongs to a different node".into(),
            ));
        }
        let mut journal = Self {
            lock,
            directory: dir,
            path,
            state,
            failed: false,
        };
        if !exists {
            journal.persist(journal.state.clone())?;
        }
        if !initialized {
            // Record completion only after the first journal (or an existing
            // journal written by an older version) is durable.
            let staged = tempfile::NamedTempFile::new_in(&directory).map_err(NetError::journal)?;
            staged.as_file().sync_all().map_err(NetError::journal)?;
            staged
                .persist(initialized_path)
                .map_err(NetError::journal)?;
            journal.directory.sync_all().map_err(NetError::journal)?;
        }
        if version != LOCK_VERSION {
            // A legacy lock can be stamped after initialization is durable.
            // Leave ambiguous locks untouched so every retry stays fail closed.
            stamp_lock(&journal.lock)?;
        }
        Ok(journal)
    }

    pub fn check(&self) -> Result<(), NetError> {
        if self.failed {
            return Err(NetError::Journal(
                "network journal requires recovery".into(),
            ));
        }
        Ok(())
    }

    pub fn persist(&mut self, next: State) -> Result<(), NetError> {
        self.check()?;
        let write = || -> io::Result<()> {
            let mut staged = tempfile::NamedTempFile::new_in(
                self.path.parent().expect("absolute journal path"),
            )?;
            serde_json::to_writer(staged.as_file_mut(), &next)?;
            staged.as_file().sync_all()?;
            staged.persist(&self.path).map_err(|error| error.error)?;
            self.directory.sync_all()
        };
        if let Err(error) = write() {
            self.failed = true;
            return Err(NetError::journal(error));
        }
        self.state = next;
        Ok(())
    }
}

fn stamp_lock(lock: &File) -> Result<(), NetError> {
    lock.write_all_at(LOCK_VERSION, 0)
        .map_err(NetError::journal)?;
    lock.set_len(LOCK_VERSION.len() as u64)
        .map_err(NetError::journal)?;
    lock.sync_all().map_err(NetError::journal)
}

fn lock_writer(directory: &Path, dir: &File) -> Result<File, NetError> {
    let path = directory.join("network.lock");
    if !journal_file_exists(&path)? {
        // Publish a stamped inode so a crash cannot leave an empty fresh lock.
        let staged = tempfile::NamedTempFile::new_in(directory).map_err(NetError::journal)?;
        stamp_lock(staged.as_file())?;
        match staged.persist_noclobber(&path) {
            Ok(_) => dir.sync_all().map_err(NetError::journal)?,
            Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
                journal_file_exists(&path)?;
            }
            Err(error) => return Err(NetError::journal(error)),
        }
    }
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(NetError::journal)?;
    lock.try_lock().map_err(|error| {
        NetError::Conflict(format!("could not acquire network journal writer: {error}"))
    })?;
    Ok(lock)
}

fn journal_file_exists(path: &Path) -> Result<bool, NetError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && meta.mode() & 0o077 == 0 => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(NetError::journal(error)),
        Ok(_) => Err(NetError::Journal("unsafe network journal file".into())),
    }
}
