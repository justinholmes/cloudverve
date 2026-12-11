use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fmt,
    fs::{self, Metadata},
    io,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
    sync::OnceLock,
};

use serde::{Deserialize, Serialize};

macro_rules! tools {
    ($($variant:ident => ($name:literal, $path:literal)),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
        pub enum Tool {
            $(#[serde(rename = $name)] $variant),+
        }

        impl Tool {
            const ALL: &[Self] = &[$(Self::$variant),+];

            pub const fn name(self) -> &'static str {
                match self { $(Self::$variant => $name),+ }
            }

            pub fn default_path(self) -> &'static Path {
                Path::new(match self { $(Self::$variant => $path),+ })
            }
        }
    };
}

tools! {
    DrbdAdm => ("drbdadm", "/usr/sbin/drbdadm"),
    DrbdSetup => ("drbdsetup", "/usr/sbin/drbdsetup"),
    DrbdMeta => ("drbdmeta", "/usr/sbin/drbdmeta"),
    Cryptsetup => ("cryptsetup", "/usr/sbin/cryptsetup"),
    Blockdev => ("blockdev", "/usr/sbin/blockdev"),
    Lvs => ("lvs", "/usr/sbin/lvs"),
    Lvcreate => ("lvcreate", "/usr/sbin/lvcreate"),
    Lvchange => ("lvchange", "/usr/sbin/lvchange"),
    Lvremove => ("lvremove", "/usr/sbin/lvremove"),
    Lvextend => ("lvextend", "/usr/sbin/lvextend"),
    Dmsetup => ("dmsetup", "/usr/sbin/dmsetup"),
    Ip => ("ip", "/usr/sbin/ip"),
    Bridge => ("bridge", "/usr/sbin/bridge"),
    Nft => ("nft", "/usr/sbin/nft"),
    Conntrack => ("conntrack", "/usr/sbin/conntrack"),
    Ethtool => ("ethtool", "/usr/sbin/ethtool"),
    Ping => ("ping", "/usr/bin/ping"),
    Sysctl => ("sysctl", "/usr/sbin/sysctl"),
    Bpftool => ("bpftool", "/usr/sbin/bpftool"),
    CloudHypervisor => ("cloud-hypervisor", "/usr/bin/cloud-hypervisor"),
}

impl fmt::Display for Tool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The node's tool overrides. Install these once before starting workers.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(transparent)]
pub struct ToolPaths(BTreeMap<Tool, PathBuf>);

static DEFAULTS: ToolPaths = ToolPaths(BTreeMap::new());
static CONFIGURED: OnceLock<ToolPaths> = OnceLock::new();

impl ToolPaths {
    pub fn configured() -> &'static Self {
        CONFIGURED.get().unwrap_or(&DEFAULTS)
    }

    pub fn init(self) -> io::Result<()> {
        self.validate()?;
        CONFIGURED.set(self).map_err(|_| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "host tools already configured",
            )
        })
    }

    pub fn set_if_unconfigured(&mut self, tool: Tool, path: PathBuf) {
        if path.as_os_str() != tool.default_path().as_os_str() {
            self.0.entry(tool).or_insert(path);
        }
    }

    pub fn path(&self, tool: Tool) -> &Path {
        self.0
            .get(&tool)
            .map_or(tool.default_path(), PathBuf::as_path)
    }

    pub fn require(&self, tool: Tool) -> io::Result<&Path> {
        let path = self.path(tool);
        validate_path(path).map_err(|err| io::Error::new(err.kind(), format!("{tool}: {err}")))?;
        Ok(path)
    }

    pub fn validate(&self) -> io::Result<()> {
        for &tool in Tool::ALL {
            match self.require(tool) {
                Ok(_) => {}
                // Tools for other node roles can be absent. Explicit overrides
                // must exist, and a missing default still fails at execution.
                Err(err)
                    if err.kind() == io::ErrorKind::NotFound && !self.0.contains_key(&tool) => {}
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    pub fn drbd_plan_tool(&self, program: &OsStr) -> io::Result<Tool> {
        [Tool::DrbdSetup, Tool::DrbdMeta]
            .into_iter()
            .find(|&tool| self.path(tool).is_absolute() && self.path(tool).as_os_str() == program)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "unrecognized DRBD plan tool")
            })
    }
}

fn validate_path(path: &Path) -> io::Result<()> {
    if !path.is_absolute() || path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "tool path must be absolute and NUL-free",
        ));
    }
    validate_under(path, Path::new("/"), 0)
}

fn validate_under(path: &Path, root: &Path, owner: u32) -> io::Result<()> {
    let relative = |path: &Path| {
        path.strip_prefix(root)
            .map(Path::to_owned)
            .map_err(|source| io::Error::new(io::ErrorKind::InvalidInput, source))
    };
    let mut resolved = root.to_owned();
    verify_permissions(&fs::symlink_metadata(root)?, false, owner)?;
    let mut pending: Vec<_> = relative(path)?
        .components()
        .rev()
        .map(|component| component.as_os_str().to_owned())
        .collect();
    let mut links = 0;
    while let Some(component) = pending.pop() {
        match Path::new(&component).components().next() {
            Some(Component::ParentDir) => {
                if resolved != root {
                    resolved.pop();
                }
            }
            Some(Component::CurDir) => {}
            _ => {
                resolved.push(component);
                let metadata = fs::symlink_metadata(&resolved)?;
                let symlink = metadata.is_symlink();
                verify_permissions(&metadata, symlink, owner)?;
                if symlink {
                    links += 1;
                    if links > 40 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "too many symlinks in tool path",
                        ));
                    }
                    let mut target = fs::read_link(&resolved)?;
                    resolved.pop();
                    if target.is_absolute() {
                        target = relative(&target)?;
                        resolved = root.to_owned();
                    }
                    pending.extend(target.components().rev().map(|c| c.as_os_str().to_owned()));
                } else if !pending.is_empty() && !metadata.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "tool parent must be a directory",
                    ));
                }
            }
        }
    }
    let metadata = fs::metadata(path)?;
    if !metadata.is_file() || metadata.mode() & 0o111 == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "tool must be an executable file",
        ));
    }
    Ok(())
}

fn verify_permissions(metadata: &Metadata, symlink: bool, owner: u32) -> io::Result<()> {
    if metadata.uid() != owner || (!symlink && metadata.mode() & 0o022 != 0) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "tool path must be root-owned and writable only by root",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn refuses_group_writable_binary_and_ancestors_through_symlinks() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path();
        let owner = root.metadata().unwrap().uid();
        let directory = root.join("bin");
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
        let binary = directory.join("tool");
        fs::write(&binary, b"").unwrap();
        let link = root.join("linked-tool");
        symlink(&binary, &link).unwrap();
        let executable =
            |mode| fs::set_permissions(&binary, fs::Permissions::from_mode(mode)).unwrap();
        executable(0o755);
        assert!(validate_under(&link, root, owner).is_ok());

        executable(0o775);
        assert_eq!(
            validate_under(&link, root, owner).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );

        executable(0o755);
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o775)).unwrap();
        assert_eq!(
            validate_under(&link, root, owner).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn drbd_plan_accepts_only_exact_configured_paths() {
        let mut paths = ToolPaths::default();
        paths.set_if_unconfigured(Tool::DrbdSetup, "/opt/drbd/drbdsetup".into());
        assert_eq!(
            paths
                .drbd_plan_tool(OsStr::new("/opt/drbd/drbdsetup"))
                .unwrap(),
            Tool::DrbdSetup
        );
        for rejected in [
            "/tmp/drbdsetup",
            "drbdsetup",
            "/opt/drbd//drbdsetup",
            "/usr/sbin/drbdsetup",
            "/bin/sh",
        ] {
            assert_eq!(
                paths
                    .drbd_plan_tool(OsStr::new(rejected))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }
}
