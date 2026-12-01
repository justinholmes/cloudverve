//! Durable ownership and fencing state outside configfs.

use std::{
    collections::BTreeMap,
    fs::{self, DirBuilder, File, Metadata, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use crate::{nvmet::valid_nqn, StorageError};

const VERSION: &str = "cv-nvmet-state-v2";

#[derive(Clone, Copy)]
pub(crate) enum Lifecycle {
    Creating,
    Owned { device: u64, inode: u64 },
    Removing { device: u64, inode: u64 },
}

impl Lifecycle {
    pub fn owns(self, dir: &Metadata) -> bool {
        dir.is_dir()
            && match self {
                Self::Creating => true,
                Self::Owned { device, inode } | Self::Removing { device, inode } => {
                    dir.dev() == device && dir.ino() == inode
                }
            }
    }

    pub fn owned(dir: &Metadata) -> Self {
        Self::Owned {
            device: dir.dev(),
            inode: dir.ino(),
        }
    }

    pub fn removing(dir: &Metadata) -> Self {
        Self::Removing {
            device: dir.dev(),
            inode: dir.ino(),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct SubsystemRecord {
    pub lifecycle: Lifecycle,
    pub generation: u64,
    pub pending_generation: Option<u64>,
}

impl SubsystemRecord {
    pub fn creating(generation: u64) -> Self {
        Self {
            lifecycle: Lifecycle::Creating,
            generation,
            pending_generation: None,
        }
    }
}

pub(crate) struct State {
    path: PathBuf,
    pub subsystems: BTreeMap<String, SubsystemRecord>,
    _lock: File,
}

impl State {
    pub fn open(dir: &Path) -> Result<Self, StorageError> {
        let open = || {
            create_dir_durable(dir)?;
            if fs::symlink_metadata(dir)?.mode() & 0o022 != 0 {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            // Also covers a previous process dying just after creating the directory.
            sync_parent(dir)?;
            let lock_path = dir.join("nvmet.lock");
            check_state_file(&lock_path)?;
            let lock = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(lock_path)?;
            lock.lock()?;
            let path = dir.join("nvmet-state");
            // Make any rename left visible by an interrupted writer durable
            // before relying on the generations it published.
            sync_parent(&path)?;
            check_state_file(&path)?;
            let subsystems = match fs::read_to_string(&path) {
                Ok(contents) => decode(&contents)?,
                Err(err) if err.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
                Err(err) => return Err(err),
            };
            Ok(Self {
                path,
                subsystems,
                _lock: lock,
            })
        };
        open().map_err(|source| StorageError::State {
            path: dir.into(),
            source,
        })
    }

    pub fn save(&self) -> Result<(), StorageError> {
        self.write_atomic().map_err(|source| StorageError::State {
            path: self.path.clone(),
            source,
        })
    }

    fn write_atomic(&self) -> io::Result<()> {
        let temp = self.path.with_extension("tmp");
        // The lock excludes other writers. This can be left by a crash.
        match fs::remove_file(&temp) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        writeln!(file, "{VERSION}")?;
        for (nqn, record) in &self.subsystems {
            let (status, device, inode) = match record.lifecycle {
                Lifecycle::Creating => ("creating", "-".into(), "-".into()),
                Lifecycle::Owned { device, inode } => {
                    ("owned", device.to_string(), inode.to_string())
                }
                Lifecycle::Removing { device, inode } => {
                    ("removing", device.to_string(), inode.to_string())
                }
            };
            writeln!(
                file,
                "{nqn}\t{status}\t{device}\t{inode}\t{}\t{}",
                record.generation,
                record
                    .pending_generation
                    .map_or_else(|| "-".into(), |generation| generation.to_string())
            )?;
        }
        file.sync_all()?;
        sync_parent(&temp)?;
        fs::rename(&temp, &self.path)?;
        sync_parent(&self.path)
    }
}

fn check_state_file(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && meta.mode() & 0o022 == 0 => Ok(()),
        Ok(_) => Err(io::ErrorKind::PermissionDenied.into()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn decode(contents: &str) -> io::Result<BTreeMap<String, SubsystemRecord>> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid nvmet state file");
    let mut lines = contents.lines();
    let legacy = match lines.next() {
        Some("cv-nvmet-state-v1") => true,
        Some(VERSION) => false,
        _ => return Err(invalid()),
    };
    if !contents.ends_with('\n') {
        return Err(invalid());
    }
    let mut records = BTreeMap::new();
    for line in lines {
        let fields: Vec<_> = line.split('\t').collect();
        let (nqn, status, device, inode, generation, pending) = match *fields.as_slice() {
            [nqn, device, inode, generation, pending] if legacy => {
                (nqn, "owned", device, inode, generation, pending)
            }
            [nqn, status, device, inode, generation, pending] if !legacy => {
                (nqn, status, device, inode, generation, pending)
            }
            _ => return Err(invalid()),
        };
        if !valid_nqn(nqn) {
            return Err(invalid());
        }
        let lifecycle = match status {
            "creating" if device == "-" && inode == "-" => Lifecycle::Creating,
            "owned" | "removing" => {
                let device = device.parse().map_err(|_| invalid())?;
                let inode = inode.parse().map_err(|_| invalid())?;
                if status == "owned" {
                    Lifecycle::Owned { device, inode }
                } else {
                    Lifecycle::Removing { device, inode }
                }
            }
            _ => return Err(invalid()),
        };
        let record = SubsystemRecord {
            lifecycle,
            generation: generation.parse().map_err(|_| invalid())?,
            pending_generation: match pending {
                "-" => None,
                value => Some(value.parse().map_err(|_| invalid())?),
            },
        };
        if record
            .pending_generation
            .is_some_and(|pending| pending < record.generation)
        {
            return Err(invalid());
        }
        if records.insert(nqn.to_owned(), record).is_some() {
            return Err(invalid());
        }
    }
    Ok(records)
}

fn create_dir_durable(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => return Ok(()),
        Ok(_) => return Err(io::ErrorKind::NotADirectory.into()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    if let Some(parent) = path.parent() {
        create_dir_durable(parent)?;
    }
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(err)
            if err.kind() == io::ErrorKind::AlreadyExists
                && fs::symlink_metadata(path)?.is_dir() => {}
        Err(err) => return Err(err),
    }
    sync_parent(path)
}

fn sync_parent(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    File::open(parent)?.sync_all()
}
