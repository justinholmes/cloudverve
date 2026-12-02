//! Durable ownership and fencing state outside configfs.

use std::{
    collections::BTreeMap,
    fs::{self, DirBuilder, File, Metadata, OpenOptions, TryLockError},
    io::{self, BufWriter, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use uuid::Uuid;

use crate::{
    nvmet::{valid_nqn, Geometry},
    StorageError,
};

const VERSION: &str = "cv-nvmet-state-v4";

pub(crate) type AclDigest = [u8; 32];

#[derive(Clone, Copy)]
pub(crate) enum Lifecycle {
    Creating,
    Retired,
    Owned { device: u64, inode: u64 },
    Removing { device: u64, inode: u64 },
}

impl Lifecycle {
    pub fn owns(self, dir: &Metadata) -> bool {
        dir.is_dir()
            && match self {
                Self::Creating => true,
                Self::Retired => false,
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
    /// Binds the highest accepted generation, including a pending fence.
    pub acl_digest: Option<AclDigest>,
    pub disk_uid: Option<Uuid>,
    /// Last verified geometry, retained while the namespace is offline.
    pub geometry: Option<Geometry>,
}

impl SubsystemRecord {
    pub fn creating(generation: u64, acl_digest: AclDigest) -> Self {
        Self {
            lifecycle: Lifecycle::Creating,
            generation,
            pending_generation: None,
            acl_digest: Some(acl_digest),
            disk_uid: None,
            geometry: None,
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
        let state_error = |source| StorageError::State {
            path: dir.into(),
            source,
        };
        let open_lock = || {
            create_dir_durable(dir, &mut sync_directory)?;
            if fs::symlink_metadata(dir)?.mode() & 0o022 != 0 {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let lock_path = dir.join(".lock");
            check_state_file(&lock_path)?;
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(lock_path)
        };
        let lock = open_lock().map_err(state_error)?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(StorageError::Busy),
            Err(TryLockError::Error(error)) => return Err(state_error(error)),
        }
        let load = || {
            // Sync visible entries left by interrupted mkdir or rename, up
            // through the root of the configured state's absolute path.
            sync_directory_chain(&dir.canonicalize()?, &mut sync_directory)?;
            let path = dir.join("nvmet-state");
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
        load().map_err(state_error)
    }

    pub fn save(&self) -> Result<(), StorageError> {
        self.write_atomic().map_err(|source| StorageError::State {
            path: self.path.clone(),
            source,
        })
    }

    fn write_atomic(&self) -> io::Result<()> {
        #[cfg(test)]
        crate::apply::failpoints::check("persist", &self.path)?;
        let temp = self.path.with_extension("tmp");
        // The lock excludes other writers. This can be left by a crash.
        match fs::remove_file(&temp) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        let mut file = BufWriter::new(file);
        writeln!(file, "{VERSION}")?;
        for (nqn, record) in &self.subsystems {
            let (status, device, inode) = match record.lifecycle {
                Lifecycle::Retired => ("retired", "-".into(), "-".into()),
                Lifecycle::Creating => ("creating", "-".into(), "-".into()),
                Lifecycle::Owned { device, inode } => {
                    ("owned", device.to_string(), inode.to_string())
                }
                Lifecycle::Removing { device, inode } => {
                    ("removing", device.to_string(), inode.to_string())
                }
            };
            write!(file, "{nqn}\t{status}\t{device}\t{inode}\t")?;
            if let Some(digest) = record.acl_digest {
                for byte in digest {
                    write!(file, "{byte:02x}")?;
                }
            } else {
                write!(file, "-")?;
            }
            write!(
                file,
                "\t{}\t",
                record
                    .disk_uid
                    .map_or_else(|| "-".into(), |uid| uid.to_string())
            )?;
            if let Some(geometry) = record.geometry {
                write!(
                    file,
                    "{}:{}",
                    geometry.size_bytes, geometry.logical_block_size
                )?;
            } else {
                write!(file, "-")?;
            }
            writeln!(
                file,
                "\t{}\t{}",
                record.generation,
                record
                    .pending_generation
                    .map_or_else(|| "-".into(), |generation| generation.to_string())
            )?;
        }
        file.flush()?;
        file.get_ref().sync_all()?;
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
    let version = match lines.next() {
        Some("cv-nvmet-state-v1") => 1,
        Some("cv-nvmet-state-v2") => 2,
        Some("cv-nvmet-state-v3") => 3,
        Some(VERSION) => 4,
        _ => return Err(invalid()),
    };
    if !contents.ends_with('\n') {
        return Err(invalid());
    }
    let mut records = BTreeMap::new();
    for line in lines {
        let fields: Vec<_> = line.split('\t').collect();
        let (nqn, status, device, inode, digest, uid, geometry, generation, pending) =
            match *fields.as_slice() {
                [nqn, device, inode, generation, pending] if version == 1 => (
                    nqn, "owned", device, inode, "-", "-", "-", generation, pending,
                ),
                [nqn, status, device, inode, generation, pending] if version == 2 => (
                    nqn, status, device, inode, "-", "-", "-", generation, pending,
                ),
                [nqn, status, device, inode, digest, generation, pending] if version == 3 => (
                    nqn, status, device, inode, digest, "-", "-", generation, pending,
                ),
                [nqn, status, device, inode, digest, uid, geometry, generation, pending]
                    if version == 4 =>
                {
                    (
                        nqn, status, device, inode, digest, uid, geometry, generation, pending,
                    )
                }
                _ => return Err(invalid()),
            };
        if !valid_nqn(nqn) {
            return Err(invalid());
        }
        let lifecycle = match status {
            "retired" if version == 4 && device == "-" && inode == "-" => Lifecycle::Retired,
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
            acl_digest: match digest {
                "-" => None,
                value => Some(decode_digest(value).ok_or_else(invalid)?),
            },
            disk_uid: match uid {
                "-" => None,
                value => Some(
                    value
                        .parse::<Uuid>()
                        .ok()
                        .filter(|uid| !uid.is_nil())
                        .ok_or_else(invalid)?,
                ),
            },
            geometry: match geometry {
                "-" => None,
                value => {
                    let (size, block) = value.split_once(':').ok_or_else(invalid)?;
                    let geometry = Geometry {
                        size_bytes: size.parse().map_err(|_| invalid())?,
                        logical_block_size: block.parse().map_err(|_| invalid())?,
                    };
                    if !geometry.valid() {
                        return Err(invalid());
                    }
                    Some(geometry)
                }
            },
            pending_generation: match pending {
                "-" => None,
                value => Some(value.parse().map_err(|_| invalid())?),
            },
        };
        if (matches!(record.lifecycle, Lifecycle::Retired) && record.pending_generation.is_some())
            || (record.geometry.is_some() && record.disk_uid.is_none())
            || record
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

fn decode_digest(hex: &str) -> Option<AclDigest> {
    let mut digest = [0; 32];
    if hex.len() != digest.len() * 2 || !hex.is_ascii() {
        return None;
    }
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(digest)
}

fn create_dir_durable(
    path: &Path,
    sync: &mut impl FnMut(&Path) -> io::Result<()>,
) -> io::Result<()> {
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
        create_dir_durable(parent, sync)?;
    }
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(err)
            if err.kind() == io::ErrorKind::AlreadyExists
                && fs::symlink_metadata(path)?.is_dir() => {}
        Err(err) => return Err(err),
    }
    sync(parent_dir(path))
}

fn sync_directory_chain(
    path: &Path,
    sync: &mut impl FnMut(&Path) -> io::Result<()>,
) -> io::Result<()> {
    for dir in path.ancestors() {
        sync(dir)?;
    }
    Ok(())
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn sync_directory(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

fn sync_parent(path: &Path) -> io::Result<()> {
    sync_directory(parent_dir(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_state_creation_syncs_every_new_parent() {
        let tmp = tempfile::tempdir().unwrap();
        let parent = tmp.path().join("one");
        let child = parent.join("two");
        let leaf = child.join("state");
        let mut synced = Vec::new();

        create_dir_durable(&leaf, &mut |dir| {
            synced.push(dir.to_owned());
            sync_directory(dir)
        })
        .unwrap();

        assert_eq!(synced, [tmp.path().to_owned(), parent, child]);
        assert!(leaf.is_dir());
    }

    #[test]
    fn retry_syncs_existing_ancestors_left_by_interrupted_creation() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let parent = root.join("one");
        let leaf = parent.join("state");
        let error =
            create_dir_durable(&leaf, &mut |_| Err(io::Error::other("interrupted"))).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert!(parent.is_dir());
        assert!(!leaf.exists());

        let mut created_parents = Vec::new();
        create_dir_durable(&leaf, &mut |dir| {
            created_parents.push(dir.to_owned());
            sync_directory(dir)
        })
        .unwrap();
        assert_eq!(created_parents, [parent]);

        let mut synced = Vec::new();
        sync_directory_chain(&leaf, &mut |dir| {
            synced.push(dir.to_owned());
            sync_directory(dir)
        })
        .unwrap();
        assert_eq!(synced, leaf.ancestors().collect::<Vec<_>>());
    }
}
