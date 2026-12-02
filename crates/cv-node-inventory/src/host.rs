use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Path, PathBuf},
};

use crate::{BlockDevice, Cpu, Error, InventoryConfig, Memory, NetlinkProbe, NetworkInterface};

pub(super) fn read(path: &Path) -> Result<String, Error> {
    fs::read_to_string(path).map_err(|source| Error::Read {
        path: path.to_owned(),
        source,
    })
}

pub(super) fn optional_read(path: &Path) -> Result<Option<String>, Error> {
    match read(path) {
        Ok(value) => Ok(Some(value)),
        Err(Error::Read { source, .. }) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn invalid(path: &Path, field: &'static str) -> Error {
    Error::Invalid {
        path: path.to_owned(),
        field,
    }
}

fn read_number<T: std::str::FromStr>(path: &Path, field: &'static str) -> Result<T, Error> {
    read(path)?.trim().parse().map_err(|_| invalid(path, field))
}

fn entries(path: &Path) -> Result<Vec<(String, PathBuf)>, Error> {
    let read_error = |source| Error::Read {
        path: path.to_owned(),
        source,
    };
    let mut entries = fs::read_dir(path)
        .map_err(read_error)?
        .map(|entry| {
            let entry = entry.map_err(read_error)?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| invalid(path, "directory entry name"))?;
            Ok((name, entry.path()))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    entries.sort_unstable();
    Ok(entries)
}

fn numbered_entry(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(|suffix| {
        !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
    })
}

fn topology_id(
    topology: &Path,
    field: &'static str,
    cpuinfo_value: Option<&&str>,
) -> Result<Option<u32>, Error> {
    let path = topology.join(field);
    let sysfs = optional_read(&path)?;
    for value in sysfs
        .as_deref()
        .map(str::trim)
        .into_iter()
        .chain(cpuinfo_value.copied())
    {
        if value != "-1" {
            return value.parse().map(Some).map_err(|_| invalid(&path, field));
        }
    }
    Ok(None)
}

pub(super) fn cpu(root: &Path) -> Result<Cpu, Error> {
    let path = root.join("proc/cpuinfo");
    let data = read(&path)?;
    let mut model = None;
    let mut fallback_model = None;
    let mut flags: Option<BTreeSet<String>> = None;
    let mut sockets = BTreeSet::new();
    let mut cores = BTreeSet::new();
    let mut threads = BTreeSet::new();
    for section in data.split("\n\n") {
        let fields: BTreeMap<_, _> = section
            .lines()
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.trim(), value.trim()))
            .collect();
        if fallback_model.is_none() {
            fallback_model = fields
                .get("Hardware")
                .copied()
                .filter(|name| !name.is_empty());
        }
        let Some(processor) = fields.get("processor") else {
            continue;
        };
        let id: u32 = processor
            .parse()
            .map_err(|_| invalid(&path, "processor ID"))?;
        if !threads.insert(id) {
            return Err(invalid(&path, "duplicate processor ID"));
        }
        if model.is_none() {
            model = fields
                .get("model name")
                .or_else(|| fields.get("Processor"))
                .copied()
                .filter(|name| !name.is_empty());
        }
        let supported = fields.get("flags").or_else(|| fields.get("Features"));
        let supported = supported
            .copied()
            .unwrap_or_default()
            .split_ascii_whitespace();
        match &mut flags {
            Some(common) => {
                let supported: BTreeSet<_> = supported.collect();
                common.retain(|flag| supported.contains(flag.as_str()));
            }
            None => flags = Some(supported.map(str::to_owned).collect()),
        }

        let topology = root.join(format!("sys/devices/system/cpu/cpu{id}/topology"));
        let socket = topology_id(&topology, "physical_package_id", fields.get("physical id"))?
            .unwrap_or_default();
        let die = topology_id(&topology, "die_id", None)?.unwrap_or_default();
        let core = topology_id(&topology, "core_id", fields.get("core id"))?;
        sockets.insert(socket);
        // Unidentified cores count separately without colliding with known core IDs.
        cores.insert((socket, die, core.ok_or(id)));
    }
    if threads.is_empty() {
        return Err(invalid(&path, "processor entries"));
    }

    let numa_nodes = match entries(&root.join("sys/devices/system/node")) {
        Ok(nodes) => nodes
            .iter()
            .filter(|(name, _)| numbered_entry(name, "node"))
            .count(),
        Err(Error::Read { source, .. }) if source.kind() == io::ErrorKind::NotFound => 0,
        Err(error) => return Err(error),
    };
    Ok(Cpu {
        model: model.or(fallback_model).map(str::to_owned),
        sockets: sockets.len(),
        cores: cores.len(),
        threads: threads.len(),
        numa_nodes,
        flags: flags.unwrap_or_default(),
    })
}

pub(super) fn memory(root: &Path, reserve: u64) -> Result<Memory, Error> {
    let path = root.join("proc/meminfo");
    let data = read(&path)?;
    let total = data
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .ok_or_else(|| invalid(&path, "MemTotal"))?;
    let mut fields = total.split_ascii_whitespace();
    let total_bytes = fields
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|_| fields.next() == Some("kB") && fields.next().is_none())
        .and_then(|value| value.checked_mul(1024))
        .ok_or_else(|| invalid(&path, "MemTotal"))?;
    Ok(Memory {
        total_bytes,
        allocatable_bytes: total_bytes.saturating_sub(reserve),
    })
}

pub(super) fn block_devices(config: &InventoryConfig) -> Result<Vec<BlockDevice>, Error> {
    entries(&config.root.join("sys/block"))?
        .into_iter()
        .filter(|(name, _)| {
            !["loop", "ram", "zram"]
                .iter()
                .any(|prefix| numbered_entry(name, prefix))
        })
        .map(|(name, sysfs)| {
            // The sysfs size attribute is always expressed in 512-byte sectors.
            let size = sysfs.join("size");
            let size_bytes = read_number::<u64>(&size, "sector count")?
                .checked_mul(512)
                .ok_or_else(|| invalid(&size, "sector count"))?;
            let rotational_path = sysfs.join("queue/rotational");
            let rotational = match read(&rotational_path)?.trim() {
                "0" => false,
                "1" => true,
                _ => return Err(invalid(&rotational_path, "rotational flag")),
            };
            let model = optional_read(&sysfs.join("device/model"))?
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty());
            let path = Path::new("/dev").join(name);
            let reserved = config.reserved_block_devices.contains(&path);
            Ok(BlockDevice {
                path,
                size_bytes,
                rotational,
                model,
                reserved,
            })
        })
        .collect()
}

pub(super) fn network_interfaces(
    root: &Path,
    netlink: &dyn NetlinkProbe,
) -> Result<Vec<NetworkInterface>, Error> {
    let mut addresses_by_interface = netlink.addresses()?;
    entries(&root.join("sys/class/net"))?
        .into_iter()
        .map(|(name, sysfs)| {
            let mac = read(&sysfs.join("address"))?.trim().to_owned();
            let mtu = read_number(&sysfs.join("mtu"), "MTU")?;
            let path = sysfs.join("speed");
            let speed_mbps = match read(&path) {
                Ok(value) => match value.trim() {
                    "-1" | "0" | "65535" | "4294967295" => None,
                    value => Some(value.parse().map_err(|_| invalid(&path, "link speed"))?),
                },
                Err(Error::Read { source, .. })
                    if matches!(
                        source.kind(),
                        io::ErrorKind::NotFound
                            | io::ErrorKind::InvalidInput
                            | io::ErrorKind::Unsupported
                    ) =>
                {
                    None
                }
                Err(error) => return Err(error),
            };
            let mut addresses = addresses_by_interface.remove(&name).unwrap_or_default();
            addresses.sort_unstable();
            addresses.dedup();
            Ok(NetworkInterface {
                name,
                mac,
                mtu,
                speed_mbps,
                addresses,
            })
        })
        .collect()
}

pub(super) fn kernel_version(root: &Path) -> Result<String, Error> {
    let path = root.join("proc/sys/kernel/osrelease");
    let version = read(&path)?;
    let version = version.trim();
    if version.is_empty() {
        return Err(invalid(&path, "kernel release"));
    }
    Ok(version.to_owned())
}
