use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::{Path, PathBuf},
};

use rustix::fs::{major, minor, FileType};

use crate::{
    root::{invalid, Root, MAX_ENTRIES},
    BlockDevice, Cpu, Error, Memory, NetlinkProbe, NetworkInterface,
};

// /proc/cpuinfo repeats the full feature list for each logical CPU.
const MAX_CPUINFO_BYTES: usize = 16 * 1024 * 1024;

pub(super) fn boot_id(root: &Root) -> Result<Option<uuid::Uuid>, Error> {
    let path = root.path().join("proc/sys/kernel/random/boot_id");
    root.optional_read(&path)?
        .map(|value| value.trim().parse().map_err(|_| invalid(&path, "boot ID")))
        .transpose()
}

fn read_number<T: std::str::FromStr>(
    root: &Root,
    path: &Path,
    field: &'static str,
) -> Result<T, Error> {
    root.read(path)?
        .trim()
        .parse()
        .map_err(|_| invalid(path, field))
}

fn numbered_entry(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(|suffix| {
        !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
    })
}

fn id_list(path: &Path, value: &str) -> Result<BTreeSet<u32>, Error> {
    let mut ids = BTreeSet::new();
    let value = value.trim();
    if value.is_empty() {
        return Ok(ids);
    }
    let invalid_list = || invalid(path, "CPU or node list");
    for item in value.split(',') {
        let (first, last) = item.split_once('-').unwrap_or((item, item));
        let first: u32 = first.parse().map_err(|_| invalid_list())?;
        let last: u32 = last.parse().map_err(|_| invalid_list())?;
        if last < first || u64::from(last) - u64::from(first) >= MAX_ENTRIES as u64 {
            return Err(invalid_list());
        }
        for id in first..=last {
            if !ids.insert(id) || ids.len() > MAX_ENTRIES {
                return Err(invalid_list());
            }
        }
    }
    Ok(ids)
}

type CpuFields<'a> = BTreeMap<&'a str, &'a str>;

fn topology(cpu_root: &Path, id: u32) -> PathBuf {
    cpu_root.join(format!("cpu{id}/topology"))
}

fn topology_groups(
    root: &Root,
    cpu_root: &Path,
    online: &BTreeSet<u32>,
    list_attributes: &[&str],
) -> Result<(usize, BTreeSet<u32>), Error> {
    let mut ungrouped = online.clone();
    let mut groups = 0;
    for &id in online {
        if !ungrouped.contains(&id) {
            continue;
        }
        let topology = topology(cpu_root, id);
        for attr in list_attributes {
            let path = topology.join(attr);
            let Some(value) = root.optional_read(&path)? else {
                continue;
            };
            let members = id_list(&path, &value)?;
            if !members.contains(&id) {
                return Err(invalid(&path, "topology group missing its CPU"));
            }
            for member in members.intersection(online) {
                if !ungrouped.remove(member) {
                    return Err(invalid(&path, "overlapping topology groups"));
                }
            }
            groups += 1;
            break;
        }
    }
    Ok((groups, ungrouped))
}

pub(super) fn cpu(root: &Root) -> Result<Cpu, Error> {
    let path = root.path().join("proc/cpuinfo");
    let data = root.read_bounded(&path, MAX_CPUINFO_BYTES)?;
    let mut processors = BTreeMap::new();
    let mut fallback_model = None;
    for section in data.split("\n\n") {
        let fields: CpuFields<'_> = section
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
        if let Some(processor) = fields.get("processor") {
            let id: u32 = processor
                .parse()
                .map_err(|_| invalid(&path, "processor ID"))?;
            if processors.insert(id, fields).is_some() || processors.len() > MAX_ENTRIES {
                return Err(invalid(&path, "processor entries"));
            }
        }
    }

    let cpu_root = root.path().join("sys/devices/system/cpu");
    let online_path = cpu_root.join("online");
    let online = match root.optional_read(&online_path)? {
        Some(value) => id_list(&online_path, &value)?,
        None => processors.keys().copied().collect(),
    };
    if online.is_empty() {
        return Err(invalid(&online_path, "online processors"));
    }

    let mut model = None;
    let mut flags: Option<BTreeSet<&str>> = None;
    for id in &online {
        let fields = processors.get(id);
        if model.is_none() {
            model = fields
                .and_then(|fields| fields.get("model name").or_else(|| fields.get("Processor")))
                .copied()
                .filter(|name| !name.is_empty());
        }
        let supported = fields
            .and_then(|fields| fields.get("flags").or_else(|| fields.get("Features")))
            .copied()
            .unwrap_or_default()
            .split_ascii_whitespace()
            .collect::<BTreeSet<_>>();
        match &mut flags {
            Some(common) => common.retain(|flag| supported.contains(flag)),
            None => flags = Some(supported),
        }
    }

    let (core_groups, ungrouped_cores) = topology_groups(
        root,
        &cpu_root,
        &online,
        &["core_cpus_list", "thread_siblings_list"],
    )?;
    let (package_groups, ungrouped_packages) =
        topology_groups(root, &cpu_root, &online, &["package_cpus_list"])?;
    let mut package_ids = BTreeSet::new();
    for id in ungrouped_packages {
        let path = topology(&cpu_root, id).join("physical_package_id");
        let value = root.optional_read(&path)?;
        let package = value
            .as_deref()
            .map(str::trim)
            .filter(|value| *value != "-1")
            .or_else(|| processors.get(&id)?.get("physical id").copied())
            .filter(|value| *value != "-1")
            .unwrap_or("0");
        package_ids.insert(
            package
                .parse::<u32>()
                .map_err(|_| invalid(&path, "package ID"))?,
        );
    }

    let node_online = root.path().join("sys/devices/system/node/online");
    let numa_nodes = match root.optional_read(&node_online)? {
        Some(value) => id_list(&node_online, &value)?.len(),
        None => 0,
    };
    Ok(Cpu {
        model: model.or(fallback_model).map(str::to_owned),
        sockets: package_groups + package_ids.len(),
        cores: core_groups + ungrouped_cores.len(),
        threads: online.len(),
        numa_nodes,
        flags: flags
            .unwrap_or_default()
            .into_iter()
            .map(str::to_owned)
            .collect(),
    })
}

pub(super) fn memory(root: &Root, reserve: u64) -> Result<Memory, Error> {
    let path = root.path().join("proc/meminfo");
    let data = root.read(&path)?;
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

type DeviceId = (u32, u32);

fn block_device_id(root: &Root, path: &Path) -> Result<DeviceId, Error> {
    let relative = path
        .strip_prefix("/")
        .map_err(|_| invalid(path, "absolute device path"))?;
    let target = root.path().join(relative);
    let stat = root.stat(&target)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::BlockDevice {
        return Err(invalid(&target, "file type (expected a block device)"));
    }
    Ok((major(stat.st_rdev), minor(stat.st_rdev)))
}

pub(super) fn block_devices(
    root: &Root,
    reserved_paths: &BTreeSet<PathBuf>,
) -> Result<Vec<BlockDevice>, Error> {
    let reserved_ids = reserved_paths
        .iter()
        .map(|path| block_device_id(root, path))
        .collect::<Result<BTreeSet<_>, _>>()?;
    read_block_devices(root, &reserved_ids)
}

fn read_block_devices(
    root: &Root,
    reserved_ids: &BTreeSet<DeviceId>,
) -> Result<Vec<BlockDevice>, Error> {
    let block = root.path().join("sys/block");
    root.entries(&block)?
        .into_iter()
        .filter(|name| {
            !["loop", "ram", "zram"]
                .iter()
                .any(|prefix| numbered_entry(name, prefix))
        })
        .map(|name| {
            let sysfs = block.join(&name);
            // The sysfs size attribute is always expressed in 512-byte sectors.
            let size = sysfs.join("size");
            let size_bytes = read_number::<u64>(root, &size, "sector count")?
                .checked_mul(512)
                .ok_or_else(|| invalid(&size, "sector count"))?;
            let rotational_path = sysfs.join("queue/rotational");
            let rotational = match root.read(&rotational_path)?.trim() {
                "0" => false,
                "1" => true,
                _ => return Err(invalid(&rotational_path, "rotational flag")),
            };
            let model = root
                .optional_read(&sysfs.join("device/model"))?
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty());
            let path = Path::new("/dev").join(name);
            let dev = sysfs.join("dev");
            let value = root.read(&dev)?;
            let (device_major, device_minor) = value
                .trim()
                .split_once(':')
                .ok_or_else(|| invalid(&dev, "device major:minor"))?;
            let id = device_major
                .parse()
                .and_then(|major| device_minor.parse().map(|minor| (major, minor)))
                .map_err(|_| invalid(&dev, "device major:minor"))?;
            let reserved = reserved_ids.contains(&id);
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
    root: &Root,
    netlink: &dyn NetlinkProbe,
) -> Result<Vec<NetworkInterface>, Error> {
    let mut addresses_by_interface = netlink.addresses()?;
    let net = root.path().join("sys/class/net");
    root.entries(&net)?
        .into_iter()
        .map(|name| {
            let sysfs = net.join(&name);
            let mac = root.read(&sysfs.join("address"))?.trim().to_owned();
            let mtu = read_number(root, &sysfs.join("mtu"), "MTU")?;
            let path = sysfs.join("speed");
            let speed_mbps = match root.read(&path) {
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

pub(super) fn kernel_version(root: &Root) -> Result<String, Error> {
    let path = root.path().join("proc/sys/kernel/osrelease");
    let version = root.read(&path)?;
    let version = version.trim();
    if version.is_empty() {
        return Err(invalid(&path, "kernel release"));
    }
    Ok(version.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_reserved_block_devices_by_major_and_minor() {
        let root =
            Root::new(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/host")).unwrap();
        let devices = read_block_devices(&root, &[(252, 0), (253, 16)].into()).unwrap();
        assert!(devices[0].reserved);
        assert!(!devices[1].reserved);
    }

    #[test]
    fn reserve_path_must_stat_as_a_block_device() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path();
        std::fs::create_dir_all(path.join("dev/mapper")).unwrap();
        std::fs::write(path.join("dev/dm-0"), "252:0").unwrap();
        std::os::unix::fs::symlink("../dm-0", path.join("dev/mapper/data")).unwrap();
        let root = Root::new(path).unwrap();
        assert!(matches!(
            block_device_id(&root, Path::new("/dev/mapper/data")),
            Err(Error::Invalid {
                field: "file type (expected a block device)",
                ..
            })
        ));
        assert!(block_device_id(&root, Path::new("dev/dm-0")).is_err());
    }
}
