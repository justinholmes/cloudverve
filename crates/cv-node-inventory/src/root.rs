use std::{
    fs::{self, File},
    io::{self, Read},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
};

use rustix::{
    fd::OwnedFd,
    fs::{self as linux, Dir, FileType, Mode, OFlags, ResolveFlags, Stat},
    io::Errno,
};

use crate::Error;

pub(super) const MAX_ATTRIBUTE_BYTES: usize = 64 * 1024;
pub(super) const MAX_ENTRIES: usize = 4096;

pub(super) struct Root {
    path: PathBuf,
    fd: OwnedFd,
}

impl Root {
    pub(super) fn new(path: &Path) -> Result<Self, Error> {
        let canonical = fs::canonicalize(path).map_err(|source| read_error(path, source))?;
        Self::from_canonical(&canonical)
    }

    pub(super) fn from_canonical(path: &Path) -> Result<Self, Error> {
        if !path.is_absolute() {
            return Err(invalid(path, "absolute inventory root"));
        }
        let fd = linux::openat2(
            linux::CWD,
            path,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )
        .map_err(|source| read_error(path, source))?;
        Ok(Self {
            path: path.to_owned(),
            fd,
        })
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    fn open(&self, path: &Path) -> Result<OwnedFd, Error> {
        let confined = ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS;
        let open = |relative: &Path, resolve| {
            linux::openat2(
                &self.fd,
                relative,
                OFlags::PATH | OFlags::CLOEXEC,
                Mode::empty(),
                resolve,
            )
        };
        let relative = path
            .strip_prefix(&self.path)
            .map_err(|_| invalid(path, "path outside inventory root"))?;
        let relative = if relative.as_os_str().is_empty() {
            Path::new(".")
        } else {
            relative
        };
        match open(relative, confined) {
            // BENEATH rejects absolute symlinks. Accept canonical targets inside
            // the root and open them without following any newly substituted links.
            Err(Errno::XDEV) => {
                let target = fs::canonicalize(path).map_err(|_| {
                    invalid(
                        path,
                        "symlink target outside or unresolved within inventory root",
                    )
                })?;
                let relative = target
                    .strip_prefix(&self.path)
                    .map_err(|_| invalid(path, "path outside inventory root"))?;
                let relative = if relative.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    relative
                };
                open(relative, confined | ResolveFlags::NO_SYMLINKS)
            }
            result => result,
        }
        .map_err(|source| read_error(path, source))
    }

    pub(super) fn stat(&self, path: &Path) -> Result<Stat, Error> {
        linux::fstat(self.open(path)?).map_err(|source| read_error(path, source))
    }

    pub(super) fn read(&self, path: &Path) -> Result<String, Error> {
        self.read_bounded(path, MAX_ATTRIBUTE_BYTES)
    }

    pub(super) fn read_bounded(&self, path: &Path, limit: usize) -> Result<String, Error> {
        let fd = self.open(path)?;
        let stat = linux::fstat(&fd).map_err(|source| read_error(path, source))?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(invalid(path, "file type (expected a regular file)"));
        }

        // Open the pinned regular file for reading after checking its type.
        let file = File::open(format!("/proc/self/fd/{}", fd.as_raw_fd()))
            .map_err(|source| read_error(path, source))?;
        let mut bytes = Vec::new();
        file.take((limit + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|source| read_error(path, source))?;
        if bytes.len() > limit {
            return Err(invalid(path, "file size (read limit exceeded)"));
        }
        String::from_utf8(bytes)
            .map_err(|source| read_error(path, io::Error::new(io::ErrorKind::InvalidData, source)))
    }

    pub(super) fn optional_read(&self, path: &Path) -> Result<Option<String>, Error> {
        optional(self.read(path))
    }

    pub(super) fn entries(&self, path: &Path) -> Result<Vec<String>, Error> {
        let fd = self.open(path)?;
        let dir = linux::openat(
            fd,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .and_then(Dir::new)
        .map_err(|source| read_error(path, source))?;
        let mut entries = Vec::new();
        for entry in dir {
            let entry = entry.map_err(|source| read_error(path, source))?;
            let name = entry.file_name().to_bytes();
            if matches!(name, b"." | b"..") {
                continue;
            }
            if entries.len() == MAX_ENTRIES {
                return Err(invalid(path, "directory entry limit"));
            }
            let name =
                std::str::from_utf8(name).map_err(|_| invalid(path, "directory entry name"))?;
            entries.push(name.to_owned());
        }
        entries.sort_unstable();
        Ok(entries)
    }
}

pub(super) fn optional<T>(result: Result<T, Error>) -> Result<Option<T>, Error> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(Error::Read { source, .. }) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) fn invalid(path: &Path, field: &'static str) -> Error {
    Error::Invalid {
        path: path.to_owned(),
        field,
    }
}

fn read_error(path: &Path, source: impl Into<io::Error>) -> Error {
    Error::Read {
        path: path.to_owned(),
        source: source.into(),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn follows_internal_symlinks_and_rejects_escapes() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("root");
        fs::create_dir(&path).unwrap();
        fs::write(temp.path().join("outside"), "outside").unwrap();
        fs::write(path.join("inside"), "inside").unwrap();
        let root = Root::new(&path).unwrap();
        fs::create_dir(path.join("devices")).unwrap();
        fs::write(path.join("devices/attribute"), "sysfs").unwrap();
        fs::create_dir(path.join("class")).unwrap();
        symlink("../devices", path.join("class/device")).unwrap();
        assert_eq!(
            root.read(&root.path().join("class/device/attribute"))
                .unwrap(),
            "sysfs"
        );
        symlink("inside", path.join("relative")).unwrap();
        symlink(root.path().join("inside"), path.join("absolute")).unwrap();
        symlink("../outside", path.join("escape")).unwrap();
        symlink("../missing", path.join("dangling-escape")).unwrap();
        for link in ["relative", "absolute"] {
            assert_eq!(root.read(&root.path().join(link)).unwrap(), "inside");
        }
        for link in ["escape", "dangling-escape"] {
            assert!(matches!(
                root.optional_read(&root.path().join(link)),
                Err(Error::Invalid { .. })
            ));
        }
    }

    #[test]
    fn bounds_regular_file_reads_and_rejects_special_files() {
        let temp = tempfile::tempdir().unwrap();
        let root = Root::new(temp.path()).unwrap();
        let data = root.path().join("data");
        fs::write(&data, vec![b'a'; MAX_ATTRIBUTE_BYTES]).unwrap();
        assert_eq!(root.read(&data).unwrap().len(), MAX_ATTRIBUTE_BYTES);
        fs::write(&data, vec![b'a'; MAX_ATTRIBUTE_BYTES + 1]).unwrap();
        assert!(matches!(root.read(&data), Err(Error::Invalid { .. })));

        let fifo = root.path().join("fifo");
        linux::mkfifoat(linux::CWD, &fifo, Mode::RUSR).unwrap();
        assert!(matches!(root.read(&fifo), Err(Error::Invalid { .. })));
        let host = Root::new(Path::new("/")).unwrap();
        assert!(matches!(
            host.read(Path::new("/dev/null")),
            Err(Error::Invalid { .. })
        ));
    }

    #[test]
    fn bounds_directory_entry_count() {
        let temp = tempfile::tempdir().unwrap();
        let root = Root::new(temp.path()).unwrap();
        for id in 0..MAX_ENTRIES {
            File::create(root.path().join(id.to_string())).unwrap();
        }
        assert_eq!(root.entries(root.path()).unwrap().len(), MAX_ENTRIES);
        File::create(root.path().join("extra")).unwrap();
        assert!(matches!(
            root.entries(root.path()),
            Err(Error::Invalid { .. })
        ));
    }
}
