use std::{collections::BTreeMap, io, path::Path, process::Command};

use serde::Deserialize;

use crate::{host::optional_read, Component, ComponentStatus, Error, InterfaceAddress};

/// Successful commands return stdout. Nonzero exit status is represented by
/// `None`, and process launch or I/O failures are returned as errors.
pub trait CommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<Option<Vec<u8>>>;
}

pub struct SystemCommandRunner;

impl CommandRunner for SystemCommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<Option<Vec<u8>>> {
        let output = Command::new(program)
            .args(args)
            .env("LC_ALL", "C")
            .output()?;
        Ok(output.status.success().then_some(output.stdout))
    }
}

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
            .run("ip", &["-j", "addr"])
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
    fn probe(
        &self,
        component: Component,
        root: &Path,
        kernel_version: &str,
    ) -> Result<ComponentStatus, Error>;
}

pub struct SystemComponentProbe<'a> {
    runner: &'a dyn CommandRunner,
}

impl<'a> SystemComponentProbe<'a> {
    pub fn new(runner: &'a dyn CommandRunner) -> Self {
        Self { runner }
    }

    fn output(&self, program: &'static str, args: &[&str]) -> Result<Option<Vec<u8>>, Error> {
        match self.runner.run(program, args) {
            Ok(output) => Ok(output),
            Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(Error::Command { program, source }),
        }
    }

    fn version(&self, program: &'static str) -> Result<ComponentStatus, Error> {
        let Some(output) = self.output(program, &["--version"])? else {
            return Ok(ComponentStatus::Missing);
        };
        let output = String::from_utf8_lossy(&output);
        let version = if program == "drbdadm" {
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
        let Some(output) = self.output("bpftool", &["-j", "feature", "probe", "kernel"])? else {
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
    let path = root.join("sys/module").join(name);
    match path.try_exists() {
        Ok(true) => {
            let version = optional_read(&path.join("version"))?
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty());
            Ok(ComponentStatus::Present { version })
        }
        Ok(false) => Ok(ComponentStatus::Missing),
        Err(source) => Err(Error::Read { path, source }),
    }
}

impl ComponentProbe for SystemComponentProbe<'_> {
    fn probe(
        &self,
        component: Component,
        root: &Path,
        kernel_version: &str,
    ) -> Result<ComponentStatus, Error> {
        match component {
            Component::CloudHypervisor => self.version("cloud-hypervisor"),
            Component::Drbd => module(root, "drbd"),
            Component::Drbdadm => self.version("drbdadm"),
            Component::Nvmet => module(root, "nvmet"),
            Component::Xdp => self.xdp(kernel_version),
            Component::Nftables => self.version("nft"),
        }
    }
}
