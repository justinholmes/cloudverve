//! Host-local conntrack ownership and pre-lookup zoning.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Write},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use cv_iam::resource::valid_project_id;
use serde_json::{json, Value};

use crate::kernel::NetError;

/// A durable zone ledger owned by the single host networking writer. Zone zero
/// belongs to the host's unclassified traffic.
pub struct ConntrackZones {
    path: PathBuf,
    projects: BTreeMap<String, u16>,
}

impl ConntrackZones {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, NetError> {
        let path = path.into();
        let projects: BTreeMap<String, u16> = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(kernel_error)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(kernel_error(error)),
        };
        let mut used = BTreeSet::new();
        if projects
            .iter()
            .any(|(project, zone)| !valid_project_id(project) || *zone == 0 || !used.insert(*zone))
        {
            return Err(NetError::Kernel("Invalid conntrack zone ledger".into()));
        }
        Ok(Self { path, projects })
    }

    pub fn get(&self, project: &str) -> Option<u16> {
        self.projects.get(project).copied()
    }

    /// On first use, flush and verify the zone in every namespace where it can
    /// have state. No path may select an unassigned zone during this operation.
    pub fn acquire(
        &mut self,
        project: &str,
        flush_unused: impl FnOnce(u16) -> Result<(), NetError>,
    ) -> Result<u16, NetError> {
        if !valid_project_id(project) {
            return Err(NetError::InvalidArgument(
                "Invalid conntrack project ID".into(),
            ));
        }
        if let Some(zone) = self.get(project) {
            self.sync_directory()?;
            return Ok(zone);
        }
        let used: BTreeSet<_> = self.projects.values().copied().collect();
        let zone = (1..=u16::MAX)
            .find(|zone| !used.contains(zone))
            .ok_or_else(|| NetError::Kernel("Conntrack zones exhausted".into()))?;
        flush_unused(zone)?;
        let mut projects = self.projects.clone();
        projects.insert(project.to_owned(), zone);
        self.persist(projects)?;
        Ok(zone)
    }

    /// Keep the reservation on an uncertain or failed teardown. The callback
    /// must close all selectors, drain the paths, and verify every zone flush.
    pub fn release(
        &mut self,
        project: &str,
        close_and_flush: impl FnOnce(u16) -> Result<(), NetError>,
    ) -> Result<(), NetError> {
        if let Some(zone) = self.get(project) {
            close_and_flush(zone)?;
            let mut projects = self.projects.clone();
            projects.remove(project);
            self.persist(projects)?;
        }
        Ok(())
    }

    fn persist(&mut self, projects: BTreeMap<String, u16>) -> Result<(), NetError> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let directory = parent(&self.path);
        let bytes = serde_json::to_vec(&projects).map_err(kernel_error)?;
        let temporary = loop {
            let name = format!(
                ".cv-zones-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            let temporary = directory.join(name);
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)
            {
                Ok(mut file) => {
                    if let Err(error) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
                        let _ = fs::remove_file(&temporary);
                        return Err(kernel_error(error));
                    }
                    break temporary;
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(kernel_error(error)),
            }
        };
        if let Err(error) = fs::rename(&temporary, &self.path) {
            let _ = fs::remove_file(&temporary);
            return Err(kernel_error(error));
        }
        self.projects = projects;
        self.sync_directory()
    }

    fn sync_directory(&self) -> Result<(), NetError> {
        File::open(parent(&self.path))
            .and_then(|directory| directory.sync_all())
            .map_err(kernel_error)
    }
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|directory| !directory.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn kernel_error(error: impl std::fmt::Display) -> NetError {
    NetError::Kernel(error.to_string())
}

/// One previously authenticated routing path. Use the destination selector on
/// a shared return link only after the gateway has selected the reverse mapping.
#[derive(Clone, Copy)]
pub struct ZonePath<'a> {
    pub interface: &'a str,
    pub destination: Option<Ipv4Addr>,
}

/// Rule expressions for an IPv4 routing `prerouting` chain before priority
/// -200. Both directions must select the same zone in each routing namespace.
/// The gateway supplies the dedicated links or already checked transit selector.
pub fn routing_zone_rule(path: ZonePath<'_>, zone: u16) -> Result<Vec<Value>, NetError> {
    zone_rule(path, zone, "iifname")
}

/// Rule expressions for an IPv4 routing `output` chain before priority -200
/// for locally generated packets on the project's own routing path.
pub fn routing_output_zone_rule(path: ZonePath<'_>, zone: u16) -> Result<Vec<Value>, NetError> {
    zone_rule(path, zone, "oifname")
}

fn zone_rule(path: ZonePath<'_>, zone: u16, interface: &str) -> Result<Vec<Value>, NetError> {
    validate_zone(zone)?;
    if !valid_interface(path.interface) {
        return Err(NetError::InvalidArgument(
            "Invalid conntrack path interface".into(),
        ));
    }
    let mut rule = vec![matches(meta(interface), "==", path.interface)];
    if let Some(destination) = path.destination {
        rule.push(matches(payload("ip", "daddr"), "==", destination));
    } else {
        rule.push(matches(meta("nfproto"), "==", "ipv4"));
    }
    rule.push(set_zone(zone));
    Ok(rule)
}

/// Flush an already gated zone in one namespace and confirm that it is empty.
/// Call for each namespace that held the zone before releasing its reservation.
#[cfg(target_os = "linux")]
pub fn flush_conntrack_zone(namespace: Option<&str>, zone: u16) -> Result<(), NetError> {
    use std::process::Command;

    validate_zone(zone)?;
    if namespace.is_some_and(|name| {
        name.is_empty()
            || name == "."
            || name == ".."
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
    }) {
        return Err(NetError::InvalidArgument(
            "Invalid conntrack namespace name".into(),
        ));
    }
    let command = || {
        let mut command = Command::new("/usr/bin/timeout");
        command.args(["--kill-after=1s", "5s"]);
        if let Some(namespace) = namespace {
            command.args(["/usr/sbin/ip", "netns", "exec", namespace]);
        }
        command
            .arg("/usr/sbin/conntrack")
            .env_clear()
            .env("LC_ALL", "C");
        command
    };
    let zone = zone.to_string();
    for family in ["ipv4", "ipv6"] {
        let deleted = command()
            .args(["-D", "-f", family, "--zone", &zone])
            .output()
            .map_err(kernel_error)?;
        // conntrack -D reports status 1 for an already empty zone.
        let already_empty = deleted.status.code() == Some(1)
            && String::from_utf8_lossy(&deleted.stderr)
                .contains("0 flow entries have been deleted");
        if !(deleted.status.success() || already_empty) {
            return Err(kernel_error(String::from_utf8_lossy(&deleted.stderr)));
        }
    }
    for family in ["ipv4", "ipv6"] {
        let remaining = command()
            .args(["-L", "-f", family, "--zone", &zone])
            .output()
            .map_err(kernel_error)?;
        if !remaining.status.success() {
            return Err(kernel_error(String::from_utf8_lossy(&remaining.stderr)));
        }
        if !remaining.stdout.is_empty() {
            return Err(kernel_error(format!(
                "Conntrack zone {zone} still contains {family} entries"
            )));
        }
    }
    Ok(())
}

pub(crate) fn validate_zone(zone: u16) -> Result<(), NetError> {
    if zone == 0 {
        return Err(NetError::InvalidArgument(
            "Tenant conntrack zone must be nonzero".into(),
        ));
    }
    Ok(())
}

pub(crate) fn valid_interface(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.len() < 16
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

pub(crate) fn set_zone(zone: u16) -> Value {
    assign(ct("zone"), zone)
}

/// The tenant firewall reserves all 32 ct mark bits for the low generation
/// word and label bits 0..63 for the write-once high word. Exactly one bit
/// in each pair (i, i+32) is set. OR-ing different generations cannot form
/// another valid high word, and a fresh entry has neither bit of any pair.
pub(crate) struct Admission {
    low: u32,
    high: Value,
    mask: Value,
}

impl Admission {
    pub(crate) fn new(generation: u64) -> Result<Self, NetError> {
        let high = (generation >> 32) as u32;
        let bits: Vec<_> = (0..32)
            .map(|bit| {
                if high & (1 << bit) == 0 {
                    bit + 32
                } else {
                    bit
                }
            })
            .collect();
        Ok(Self {
            low: generation as u32,
            high: label_bits(&bits)?,
            mask: label_bits(&(0..64).collect::<Vec<_>>())?,
        })
    }

    pub(crate) fn current(&self) -> [Value; 2] {
        [self.high_matches(), matches(ct("mark"), "==", self.low)]
    }

    pub(crate) fn stamp(&self) -> [Vec<Value>; 2] {
        [
            vec![self.high_matches(), assign(ct("mark"), self.low)],
            vec![
                masked_flag("label", 0, false),
                masked_flag("label", 32, false),
                assign(ct("mark"), self.low),
                assign(ct("label"), &self.high),
            ],
        ]
    }

    fn high_matches(&self) -> Value {
        matches(json!({"&": [ct("label"), self.mask]}), "==", &self.high)
    }
}

// The nftables JSON frontend treats each ct label operand as an index.
// A JSON list is an nftables bit list. A set would match whole values.
fn label_bits(bits: &[u8]) -> Result<Value, NetError> {
    if bits.is_empty() || bits.iter().any(|&bit| bit > 127) {
        return Err(NetError::InvalidArgument(
            "Conntrack label bits must be in 0..=127".into(),
        ));
    }
    Ok(json!(bits))
}

pub(crate) fn masked_flag(key: &str, flag: impl serde::Serialize, present: bool) -> Value {
    let flag = json!(flag);
    matches(
        json!({"&": [ct(key), flag]}),
        if present { "==" } else { "!=" },
        flag,
    )
}

pub(crate) fn matches(left: Value, op: &str, right: impl serde::Serialize) -> Value {
    json!({"match": {"op": op, "left": left, "right": right}})
}

pub(crate) fn assign(key: Value, value: impl serde::Serialize) -> Value {
    json!({"mangle": {"key": key, "value": value}})
}

pub(crate) fn ct(key: &str) -> Value {
    json!({"ct": {"key": key}})
}

pub(crate) fn meta(key: &str) -> Value {
    json!({"meta": {"key": key}})
}

pub(crate) fn payload(protocol: &str, field: &str) -> Value {
    json!({"payload": {"protocol": protocol, "field": field}})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn label_renderer_rejects_out_of_range_bit_indices() {
        assert_eq!(label_bits(&[0, 32, 127]).unwrap(), json!([0, 32, 127]));
        assert!(label_bits(&[0, 128]).is_err());
        assert!(label_bits(&[255]).is_err());
        let stamp = Admission::new(u64::MAX).unwrap().stamp();
        assert_eq!(stamp[1][2]["mangle"]["value"], u32::MAX);
        assert_eq!(
            stamp[1][3]["mangle"]["value"],
            label_bits(&(0..32).collect::<Vec<_>>()).unwrap()
        );
    }
}
