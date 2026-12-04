//! Durable, single-writer floors and pending host intent.

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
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
    _lock: File,
    directory: File,
    path: PathBuf,
    pub state: State,
    failed: bool,
}

pub(crate) fn digest(value: &impl Serialize) -> Result<SnapshotDigest, NetError> {
    Ok(Sha256::digest(serde_json::to_vec(value).map_err(NetError::journal)?).into())
}

impl Journal {
    pub fn open(directory: &Path, node: &str, boot: &str) -> Result<Self, NetError> {
        let directory = directory.canonicalize().map_err(NetError::journal)?;
        let dir = File::open(&directory).map_err(NetError::journal)?;
        if dir.metadata().map_err(NetError::journal)?.mode() & 0o022 != 0 {
            return Err(NetError::Journal(
                "network journal directory is writable by other users".into(),
            ));
        }
        let lock_path = directory.join("network.lock");
        let path = directory.join("network.json");
        for file in [&lock_path, &path] {
            match fs::symlink_metadata(file) {
                Ok(meta) if meta.is_file() && meta.mode() & 0o077 == 0 => (),
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(NetError::journal(error)),
                Ok(_) => return Err(NetError::Journal("unsafe network journal file".into())),
            }
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(lock_path)
            .map_err(NetError::journal)?;
        lock.try_lock().map_err(NetError::journal)?;
        let state = match File::open(&path) {
            Ok(file) => serde_json::from_reader(file).map_err(NetError::journal)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => State {
                node: node.to_owned(),
                boot: boot.to_owned(),
                projects: BTreeMap::new(),
            },
            Err(error) => return Err(NetError::journal(error)),
        };
        if state.node != node {
            return Err(NetError::Journal(
                "network journal belongs to a different node".into(),
            ));
        }
        Ok(Self {
            _lock: lock,
            directory: dir,
            path,
            state,
            failed: false,
        })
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
