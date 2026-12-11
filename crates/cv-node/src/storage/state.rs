use std::{
    ffi::OsStr,
    fs::File,
    io,
    os::fd::{AsRawFd, OwnedFd},
    path::{Component, Path, PathBuf},
};

use rustix::{
    fs::{fchmod, fstat, fsync, mkdirat, open, openat, Mode, OFlags},
    io::Errno,
    process::{geteuid, Uid},
};

const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

pub(crate) fn open_state_directory(path: &Path, create: bool) -> io::Result<File> {
    open_for_owner(path, create, geteuid())
}

pub(crate) const DEFAULT_STATE_DIRECTORY: &str = "/var/lib/cv-node/storage";

pub(crate) fn prepare_state_directory(path: &Path) -> io::Result<File> {
    if path == Path::new(DEFAULT_STATE_DIRECTORY) {
        open_default_state_directory(Path::new("/var/lib"), Uid::ROOT)
    } else {
        open_state_directory(path, true)
    }
}

fn open_default_state_directory(var_lib: &Path, owner: Uid) -> io::Result<File> {
    let var_lib = open_directory_path(var_lib)?;
    let parent_error =
        "storage state parent must have a trusted owner and prohibit group or other writes";
    check_directory(&var_lib, owner, 0o022, parent_error)?;
    let parent_mode = Mode::from_raw_mode(0o755);
    let (parent, created) = open_child(
        &var_lib,
        OsStr::new("cv-node"),
        (geteuid() == owner).then_some(parent_mode),
    )?;
    check_directory(&parent, owner, 0o022, parent_error)?;
    if created {
        finish_creation(&var_lib, &parent, parent_mode)?;
    }
    open_state_child(&parent, OsStr::new("storage"), true, geteuid())
}

fn open_for_owner(path: &Path, create: bool, owner: Uid) -> io::Result<File> {
    let name = path.file_name().ok_or_else(invalid_path)?;
    let parent = open_directory_path(path.parent().ok_or_else(invalid_path)?)?;
    open_state_child(&parent, name, create, owner)
}

fn invalid_path() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "storage state requires an absolute directory without parent traversal",
    )
}

fn open_directory_path(path: &Path) -> io::Result<OwnedFd> {
    let mut parts = path.components();
    if parts.next() != Some(Component::RootDir)
        || parts
            .clone()
            .any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err(invalid_path());
    }
    let mut directory = open("/", DIRECTORY, Mode::empty())?;
    for name in parts {
        directory = openat(&directory, name.as_os_str(), DIRECTORY, Mode::empty())?;
    }
    Ok(directory)
}

fn open_state_child(parent: &OwnedFd, name: &OsStr, create: bool, owner: Uid) -> io::Result<File> {
    let mode = Mode::RWXU;
    let (directory, created) = open_child(parent, name, create.then_some(mode))?;
    check_directory(
        &directory,
        owner,
        0o077,
        "storage state directory must be owned by the agent and accessible only to its owner",
    )?;
    if created {
        finish_creation(parent, &directory, mode)?;
    }
    Ok(directory.into())
}

fn open_child(parent: &OwnedFd, name: &OsStr, mode: Option<Mode>) -> io::Result<(OwnedFd, bool)> {
    let created = if let Some(mode) = mode {
        match mkdirat(parent, name, mode) {
            Ok(()) => true,
            Err(Errno::EXIST) => false,
            Err(error) => return Err(error.into()),
        }
    } else {
        false
    };
    let directory = openat(parent, name, DIRECTORY, Mode::empty())?;
    Ok((directory, created))
}

fn check_directory(
    directory: &OwnedFd,
    owner: Uid,
    forbidden_mode: u32,
    message: &'static str,
) -> io::Result<()> {
    let stat = fstat(directory)?;
    if stat.st_uid != owner.as_raw() || stat.st_mode & forbidden_mode != 0 {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, message));
    }
    Ok(())
}

fn finish_creation(parent: &OwnedFd, directory: &OwnedFd, mode: Mode) -> io::Result<()> {
    // Apply the requested mode even when the process has a restrictive umask.
    fchmod(directory, mode)?;
    fsync(directory)?;
    fsync(parent)?;
    Ok(())
}

// Path-based storage APIs stay rooted at this descriptor across renames. Use
// the agent PID so paths also work when passed to a storage subprocess.
pub(crate) fn descriptor_path(directory: &File) -> PathBuf {
    PathBuf::from(format!(
        "/proc/{}/fd/{}",
        std::process::id(),
        directory.as_raw_fd()
    ))
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        os::unix::fs::{symlink, MetadataExt, PermissionsExt},
    };

    use super::*;

    #[test]
    fn creates_the_default_parent_and_private_state() {
        let var_lib = tempfile::tempdir().unwrap();
        let parent = var_lib.path().join("cv-node");
        let owner = geteuid();
        assert!(!parent.exists());

        let directory = open_default_state_directory(var_lib.path(), owner).unwrap();
        let parent_metadata = parent.metadata().unwrap();
        assert_eq!(parent_metadata.uid(), owner.as_raw());
        assert_eq!(parent_metadata.permissions().mode() & 0o7777, 0o755);
        let metadata = directory.metadata().unwrap();
        assert_eq!(metadata.uid(), owner.as_raw());
        assert_eq!(metadata.permissions().mode() & 0o7777, 0o700);
        assert_eq!(
            metadata.ino(),
            parent.join("storage").metadata().unwrap().ino()
        );

        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        open_default_state_directory(var_lib.path(), owner).unwrap();
        assert_eq!(
            parent.metadata().unwrap().permissions().mode() & 0o7777,
            0o700
        );
    }

    #[test]
    fn refuses_an_unsafe_default_parent() {
        let var_lib = tempfile::tempdir().unwrap();
        let parent = var_lib.path().join("cv-node");
        fs::create_dir(&parent).unwrap();
        for mode in [0o775, 0o757] {
            fs::set_permissions(&parent, fs::Permissions::from_mode(mode)).unwrap();
            let error = open_default_state_directory(var_lib.path(), geteuid()).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(
                parent.metadata().unwrap().permissions().mode() & 0o7777,
                mode
            );
            assert!(!parent.join("storage").exists());
        }
    }

    #[test]
    fn refuses_symlinked_state_and_parent_directories() {
        let temp = tempfile::tempdir().unwrap();
        let link = temp.path().join("link");
        symlink(temp.path(), &link).unwrap();
        assert!(open_state_directory(&link, true).is_err());
        assert!(open_state_directory(&link.join("state"), true).is_err());
        assert!(!temp.path().join("state").exists());
    }

    #[test]
    fn refuses_state_directory_with_wrong_owner() {
        let temp = tempfile::tempdir().unwrap();
        // Supply a different agent UID so the check runs without chown privileges.
        let different_uid = Uid::from_raw(geteuid().as_raw() ^ 1);
        let error = open_for_owner(temp.path(), true, different_uid).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn refuses_group_and_world_access() {
        let temp = tempfile::tempdir().unwrap();
        for mode in [0o710, 0o704] {
            fs::set_permissions(temp.path(), fs::Permissions::from_mode(mode)).unwrap();
            let error = open_state_directory(temp.path(), true).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        }
    }

    #[test]
    fn refuses_relative_state_directory() {
        let error = open_state_directory(Path::new("storage"), true).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn state_access_stays_on_the_open_directory_after_rename() {
        let temp = tempfile::tempdir().unwrap();
        let state = temp.path().join("state");
        let directory = open_state_directory(&state, true).unwrap();
        let renamed = temp.path().join("renamed");
        fs::rename(&state, &renamed).unwrap();
        fs::create_dir(&state).unwrap();

        fs::write(descriptor_path(&directory).join("record"), b"state").unwrap();
        assert_eq!(fs::read(renamed.join("record")).unwrap(), b"state");
        assert!(!state.join("record").exists());
    }
}
