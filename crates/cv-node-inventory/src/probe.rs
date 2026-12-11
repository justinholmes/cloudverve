use std::{collections::BTreeMap, io, path::Path};

use cv_hostcmd::{args, Argument, Tool};
use rustix::fs::FileType;
use serde::Deserialize;

use crate::{
    root::{invalid, optional, Root},
    storage::StorageInventory,
    CommandRunner, Component, ComponentStatus, Error, InterfaceAddress, Role,
};

pub trait NetlinkProbe {
    fn addresses(&self) -> Result<BTreeMap<String, Vec<InterfaceAddress>>, Error>;
}

pub struct IpNetlinkProbe<'a> {
    runner: &'a dyn CommandRunner,
}

impl<'a> IpNetlinkProbe<'a> {
    pub fn new(runner: &'a dyn CommandRunner) -> Self {
        Self { runner }
    }
}

impl NetlinkProbe for IpNetlinkProbe<'_> {
    fn addresses(&self) -> Result<BTreeMap<String, Vec<InterfaceAddress>>, Error> {
        #[derive(Deserialize)]
        struct Interface {
            ifname: String,
            #[serde(default)]
            addr_info: Vec<IpAddress>,
        }

        #[derive(Deserialize)]
        #[serde(try_from = "RawAddress")]
        struct IpAddress(InterfaceAddress);

        #[derive(Deserialize)]
        struct RawAddress {
            local: std::net::IpAddr,
            prefixlen: u8,
        }

        impl TryFrom<RawAddress> for IpAddress {
            type Error = &'static str;

            fn try_from(raw: RawAddress) -> Result<Self, Self::Error> {
                let max_prefix = if raw.local.is_ipv4() { 32 } else { 128 };
                if raw.prefixlen > max_prefix {
                    return Err("invalid IP prefix length");
                }
                Ok(Self(InterfaceAddress {
                    address: raw.local,
                    prefix_len: raw.prefixlen,
                }))
            }
        }

        let output = self
            .runner
            .run(Tool::Ip, &args!["-j", "addr"])
            .map_err(|source| Error::Command {
                program: "ip",
                source,
            })?
            .ok_or(Error::CommandFailed("ip"))?;
        let interfaces: Vec<Interface> =
            serde_json::from_slice(&output).map_err(|source| Error::CommandJson {
                program: "ip",
                source,
            })?;
        let mut addresses: BTreeMap<String, Vec<InterfaceAddress>> = BTreeMap::new();
        for interface in interfaces {
            addresses
                .entry(interface.ifname)
                .or_default()
                .extend(interface.addr_info.into_iter().map(|address| address.0));
        }
        Ok(addresses)
    }
}

pub trait ComponentProbe {
    /// The collector supplies the canonical inventory root.
    fn probe(
        &self,
        component: Component,
        root: &Path,
        kernel_version: &str,
    ) -> Result<ComponentStatus, Error>;

    /// Returns storage qualification observed on this host, when available.
    fn storage(
        &self,
        _roles: &[Role],
        _root: &Path,
        _kernel_version: &str,
    ) -> Result<Option<StorageInventory>, Error> {
        Ok(None)
    }
}

pub struct SystemComponentProbe<'a> {
    runner: &'a dyn CommandRunner,
}

impl<'a> SystemComponentProbe<'a> {
    pub fn new(runner: &'a dyn CommandRunner) -> Self {
        Self { runner }
    }

    fn output(&self, tool: Tool, args: &[Argument]) -> Result<Option<Vec<u8>>, Error> {
        match self.runner.run(tool, args) {
            Ok(output) => Ok(output),
            Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(Error::Command {
                program: tool.name(),
                source,
            }),
        }
    }

    fn version(&self, tool: Tool) -> Result<ComponentStatus, Error> {
        let Some(output) = self.output(tool, &args!["--version"])? else {
            return Ok(ComponentStatus::Missing);
        };
        let output = String::from_utf8_lossy(&output);
        let version = if tool == Tool::DrbdAdm {
            output
                .lines()
                .find_map(|line| line.strip_prefix("DRBDADM_VERSION="))
        } else {
            output.lines().find(|line| !line.trim().is_empty())
        };
        Ok(ComponentStatus::Present {
            version: version
                .map(|line| line.trim().to_owned())
                .filter(|line| !line.is_empty()),
        })
    }

    fn xdp(&self, kernel_version: &str) -> Result<ComponentStatus, Error> {
        let Some(output) =
            self.output(Tool::Bpftool, &args!["-j", "feature", "probe", "kernel"])?
        else {
            return Ok(ComponentStatus::Missing);
        };
        let features: serde_json::Value =
            serde_json::from_slice(&output).map_err(|source| Error::CommandJson {
                program: "bpftool",
                source,
            })?;
        if features
            .pointer("/program_types/have_xdp_prog_type")
            .and_then(|value| value.as_bool())
            == Some(true)
        {
            Ok(ComponentStatus::Present {
                version: Some(kernel_version.to_owned()),
            })
        } else {
            Ok(ComponentStatus::Missing)
        }
    }
}

fn module(root: &Path, name: &str) -> Result<ComponentStatus, Error> {
    let root = Root::from_canonical(root)?;
    let path = root.path().join("sys/module").join(name);
    let Some(stat) = optional(root.stat(&path))? else {
        return Ok(ComponentStatus::Missing);
    };
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Err(invalid(&path, "module directory type"));
    }
    let version = root
        .optional_read(&path.join("version"))?
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    Ok(ComponentStatus::Present { version })
}

impl ComponentProbe for SystemComponentProbe<'_> {
    fn probe(
        &self,
        component: Component,
        root: &Path,
        kernel_version: &str,
    ) -> Result<ComponentStatus, Error> {
        match component {
            Component::CloudHypervisor => self.version(Tool::CloudHypervisor),
            Component::Drbd => module(root, "drbd"),
            Component::Drbdadm => self.version(Tool::DrbdAdm),
            Component::Nvmet => module(root, "nvmet"),
            Component::Xdp => self.xdp(kernel_version),
            Component::Nftables => self.version(Tool::Nft),
        }
    }

    fn storage(
        &self,
        roles: &[Role],
        root: &Path,
        kernel_version: &str,
    ) -> Result<Option<StorageInventory>, Error> {
        if !roles
            .iter()
            .any(|role| matches!(role, Role::Compute | Role::Storage))
        {
            return Ok(None);
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Qualification {
            boot_id: String,
            kernel_version: String,
            inventory: StorageInventory,
        }

        let root = Root::from_canonical(root)?;
        let path = root
            .path()
            .join("run/cloudverve/storage-qualification.json");
        let Some(stat) = optional(root.stat(&path))? else {
            return Ok(None);
        };
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
            || stat.st_uid != 0
            || stat.st_mode & 0o022 != 0
            || stat.st_size < 0
            || stat.st_size as usize > crate::MAX_INVENTORY_BYTES
        {
            return Err(invalid(&path, "storage qualification file"));
        }
        let qualification: Qualification =
            serde_json::from_str(&root.read_bounded(&path, crate::MAX_INVENTORY_BYTES)?)
                .map_err(|_| invalid(&path, "storage qualification"))?;
        let boot = root.read(&root.path().join("proc/sys/kernel/random/boot_id"))?;
        if qualification.boot_id != boot.trim() || qualification.kernel_version != kernel_version {
            return Ok(None);
        }
        let mut storage = qualification.inventory;
        let present = |name| {
            module(root.path(), name)
                .map(|status| matches!(status, ComponentStatus::Present { .. }))
        };
        let drbd9 = matches!(module(root.path(), "drbd")?, ComponentStatus::Present { version: Some(version) }
            if version.starts_with("9."));
        let multipath = root
            .optional_read(
                &root
                    .path()
                    .join("sys/module/nvme_core/parameters/multipath"),
            )?
            .is_some_and(|value| value.trim() == "Y");
        storage.drbd_ready &= roles.contains(&Role::Storage)
            && drbd9
            && matches!(
                self.version(Tool::DrbdAdm)?,
                ComponentStatus::Present { .. }
            );
        storage.nvme_tcp_target &= roles.contains(&Role::Storage) && present("nvmet_tcp")?;
        storage.nvme_tcp_initiator &=
            roles.contains(&Role::Compute) && multipath && present("nvme_tcp")?;
        storage.nvme_tcp_tls &= storage.nvme_tcp_target || storage.nvme_tcp_initiator;
        storage.drbd_diskless_consumer &= roles.contains(&Role::Compute) && drbd9;
        if !roles.contains(&Role::Storage) {
            storage.pools.clear();
        }
        Ok(Some(storage))
    }
}
