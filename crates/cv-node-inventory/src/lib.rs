//! Linux node inventory collection with injectable command and host probes.

mod command;
mod host;
mod probe;
mod root;
pub mod storage;

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

pub use command::{CommandRunner, ProbeCommands, SystemCommandRunner};
pub use probe::{ComponentProbe, IpNetlinkProbe, NetlinkProbe, SystemComponentProbe};

pub const MAX_INVENTORY_BYTES: usize = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("reading {path}: {source}")]
    Read { path: PathBuf, source: io::Error },
    #[error("invalid {field} in {path}")]
    Invalid { path: PathBuf, field: &'static str },
    #[error("running {program}: {source}")]
    Command {
        program: &'static str,
        source: io::Error,
    },
    #[error("{0} exited unsuccessfully")]
    CommandFailed(&'static str),
    #[error("decoding {program} JSON: {source}")]
    CommandJson {
        program: &'static str,
        source: serde_json::Error,
    },
    #[error("encoding inventory JSON: {0}")]
    Encode(#[from] serde_json::Error),
    #[error("inventory is {size} bytes, exceeding the {MAX_INVENTORY_BYTES}-byte limit")]
    Oversized { size: usize },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Inventory {
    /// Linux boot identity, carried under the same lease as the inventory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_id: Option<uuid::Uuid>,
    pub cpu: Cpu,
    pub memory: Memory,
    pub block_devices: Vec<BlockDevice>,
    pub network_interfaces: Vec<NetworkInterface>,
    pub kernel_version: String,
    pub components: BTreeMap<Component, ComponentStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<storage::StorageInventory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkReadiness>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkReadiness {
    pub ready: bool,
    pub interface: String,
    pub endpoint: Ipv4Addr,
    pub min_usable_underlay_mtu: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Cpu {
    pub model: Option<String>,
    pub sockets: usize,
    pub cores: usize,
    pub threads: usize,
    pub numa_nodes: usize,
    /// Flags supported by every logical CPU represented in this snapshot.
    pub flags: BTreeSet<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Memory {
    pub total_bytes: u64,
    pub allocatable_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BlockDevice {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub rotational: bool,
    pub model: Option<String>,
    pub reserved: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NetworkInterface {
    pub name: String,
    pub mac: String,
    pub mtu: u32,
    pub speed_mbps: Option<u32>,
    pub addresses: Vec<InterfaceAddress>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct InterfaceAddress {
    pub address: IpAddr,
    pub prefix_len: u8,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    Control,
    Compute,
    Storage,
    Lb,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Component {
    CloudHypervisor,
    Drbd,
    Drbdadm,
    Nvmet,
    Xdp,
    Nftables,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum ComponentStatus {
    Missing,
    Present { version: Option<String> },
}

#[derive(Clone, Debug)]
pub struct InventoryConfig {
    pub root: PathBuf,
    pub memory_reserve_bytes: u64,
    /// Absolute device paths as seen by the node, for example `/dev/vda`.
    pub reserved_block_devices: BTreeSet<PathBuf>,
    /// Trusted host executables and the maximum time for each command.
    pub commands: ProbeCommands,
}

impl Default for InventoryConfig {
    fn default() -> Self {
        Self {
            root: PathBuf::from("/"),
            memory_reserve_bytes: 0,
            reserved_block_devices: BTreeSet::new(),
            commands: ProbeCommands::default(),
        }
    }
}

impl InventoryConfig {
    /// Collects with the system probes. Commands run in the current host namespace.
    pub fn collect(&self, roles: &[Role]) -> Result<Inventory, Error> {
        let runner = SystemCommandRunner::new(&self.commands);
        collect_with_probes(
            self,
            roles,
            &IpNetlinkProbe::new(&runner),
            &SystemComponentProbe::new(&runner),
        )
    }
}

fn required_components(role: Role) -> &'static [Component] {
    match role {
        Role::Control => &[],
        Role::Compute => &[Component::CloudHypervisor],
        Role::Storage => &[Component::Drbd, Component::Drbdadm, Component::Nvmet],
        Role::Lb => &[Component::Xdp],
    }
}

impl Inventory {
    /// Tests the reported component requirements for a role. Admission and liveness
    /// are checked by the registry.
    pub fn role_ready(&self, role: Role) -> bool {
        std::iter::once(&Component::Nftables)
            .chain(required_components(role))
            .all(|component| {
                matches!(
                    self.components.get(component),
                    Some(ComponentStatus::Present { .. })
                )
            })
    }

    /// Returns the compact JSON size in bytes without allocating a JSON buffer.
    pub fn serialized_size(&self) -> Result<usize, Error> {
        #[derive(Default)]
        struct Counter(usize);

        impl Write for Counter {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0 += bytes.len();
                Ok(bytes.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let mut counter = Counter::default();
        serde_json::to_writer(&mut counter, self)?;
        Ok(counter.0)
    }

    pub fn validate_size(&self) -> Result<(), Error> {
        let size = self.serialized_size()?;
        if size > MAX_INVENTORY_BYTES {
            return Err(Error::Oversized { size });
        }
        Ok(())
    }

    /// Encodes a snapshot for publication, returning an error before producing any
    /// payload if its compact JSON exceeds the inventory limit.
    pub fn to_json(&self) -> Result<Vec<u8>, Error> {
        self.validate_size()?;
        Ok(serde_json::to_vec(self)?)
    }
}

/// Reads procfs and sysfs under `root` with a zero reserve and no reserved disks.
/// System commands run in the current host namespace. Use
/// [`collect_with_probes`] with a filesystem snapshot from another host.
pub fn collect(root: &Path, roles: &[Role]) -> Result<Inventory, Error> {
    InventoryConfig {
        root: root.to_owned(),
        ..InventoryConfig::default()
    }
    .collect(roles)
}

pub fn collect_with_probes(
    config: &InventoryConfig,
    roles: &[Role],
    netlink: &dyn NetlinkProbe,
    component_probe: &dyn ComponentProbe,
) -> Result<Inventory, Error> {
    let root = root::Root::new(&config.root)?;
    let cpu = host::cpu(&root)?;
    let memory = host::memory(&root, config.memory_reserve_bytes)?;
    let block_devices = host::block_devices(&root, &config.reserved_block_devices)?;
    let network_interfaces = host::network_interfaces(&root, netlink)?;
    let kernel_version = host::kernel_version(&root)?;
    let required: BTreeSet<_> = std::iter::once(Component::Nftables)
        .chain(
            roles
                .iter()
                .flat_map(|&role| required_components(role).iter().copied()),
        )
        .collect();
    let components = required
        .into_iter()
        .map(|component| {
            let status = component_probe.probe(component, root.path(), &kernel_version)?;
            Ok((component, status))
        })
        .collect::<Result<_, Error>>()?;
    let inventory = Inventory {
        boot_id: host::boot_id(&root)?,
        cpu,
        memory,
        block_devices,
        network_interfaces,
        storage: component_probe.storage(roles, root.path(), &kernel_version)?,
        kernel_version,
        components,
        network: None,
    };
    inventory.validate_size()?;
    Ok(inventory)
}
