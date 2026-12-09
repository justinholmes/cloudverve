use std::{
    fs::File,
    io,
    os::fd::AsRawFd,
    path::{Component, Path, PathBuf},
};

use rustix::{
    fs::{fstat, mkdirat, open, openat, Mode, OFlags},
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

fn open_for_owner(path: &Path, create: bool, owner: Uid) -> io::Result<File> {
    let invalid_path = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "storage state requires an absolute directory without parent traversal",
        )
    };
    let mut parts = path.components().peekable();
    if parts.next() != Some(Component::RootDir)
        || parts.peek().is_none()
        || parts
            .clone()
            .any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err(invalid_path());
    }
    let mut directory = open("/", DIRECTORY, Mode::empty())?;
    while let Some(Component::Normal(name)) = parts.next() {
        if create && parts.peek().is_none() {
            match mkdirat(&directory, name, Mode::RWXU) {
                Ok(()) => rustix::fs::fsync(&directory)?,
                Err(Errno::EXIST) => {}
                Err(error) => return Err(error.into()),
            }
        }
        directory = openat(&directory, name, DIRECTORY, Mode::empty())?;
    }
    let stat = fstat(&directory)?;
    if stat.st_uid != owner.as_raw() || stat.st_mode & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "storage state directory must be owned by the agent and accessible only to its owner",
        ));
    }
    Ok(directory.into())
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
        os::unix::fs::{symlink, PermissionsExt},
    };

    use super::*;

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
