//! Durable ownership and fencing state outside configfs.

use std::{
    collections::BTreeMap,
    fs::{self, DirBuilder, File, Metadata, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use crate::{nvmet::valid_nqn, StorageError};

const VERSION: &str = "cv-nvmet-state-v1";

#[derive(Clone, Copy)]
pub(crate) struct OwnedSubsystem {
    device: u64,
    inode: u64,
    pub generation: u64,
    pub pending_generation: Option<u64>,
}

impl OwnedSubsystem {
    pub fn new(dir: &Metadata, generation: u64) -> Self {
        Self {
            device: dir.dev(),
            inode: dir.ino(),
            generation,
            pending_generation: None,
        }
    }

    pub fn matches(self, dir: &Metadata) -> bool {
        dir.is_dir() && dir.dev() == self.device && dir.ino() == self.inode
    }
}

pub(crate) struct State {
    path: PathBuf,
    pub subsystems: BTreeMap<String, OwnedSubsystem>,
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
            writeln!(
                file,
                "{nqn}\t{}\t{}\t{}\t{}",
                record.device,
                record.inode,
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

fn decode(contents: &str) -> io::Result<BTreeMap<String, OwnedSubsystem>> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid nvmet state file");
    let mut lines = contents.lines();
    if lines.next() != Some(VERSION) || !contents.ends_with('\n') {
        return Err(invalid());
    }
    let mut records = BTreeMap::new();
    for line in lines {
        let fields: Vec<_> = line.split('\t').collect();
        let [nqn, device, inode, generation, pending] = fields.as_slice() else {
            return Err(invalid());
        };
        if !valid_nqn(nqn) {
            return Err(invalid());
        }
        let record = OwnedSubsystem {
            device: device.parse().map_err(|_| invalid())?,
            inode: inode.parse().map_err(|_| invalid())?,
            generation: generation.parse().map_err(|_| invalid())?,
            pending_generation: match *pending {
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
        if records.insert((*nqn).to_owned(), record).is_some() {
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
