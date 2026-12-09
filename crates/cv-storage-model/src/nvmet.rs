//! Desired configuration for a Linux NVMe/TCP target.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    path::PathBuf,
};

use serde::{Deserialize, Serialize};

use uuid::Uuid;

use crate::StorageError;

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct NvmetConfig {
    pub subsystems: Vec<Subsystem>,
    pub ports: Vec<Port>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Subsystem {
    pub nqn: String,
    /// Increase when the host NQN set changes or to request another fence
    /// for the same set. A generation can only be reused for its original ACL.
    #[serde(default)]
    pub fence_generation: u64,
    pub allow_any_host: bool,
    pub hosts: Vec<HostNqn>,
    pub namespaces: Vec<Namespace>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct HostNqn {
    pub nqn: String,
    /// Both references must be present on every authorized path.
    pub dhchap_key: Option<SecretRef>,
    pub dhchap_ctrl_key: Option<SecretRef>,
}

/// An identifier to resolve through a secret source at apply time.
#[derive(Clone, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct SecretRef(pub String);

impl std::fmt::Debug for SecretRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretRef([redacted])")
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Namespace {
    pub nsid: u32,
    pub device_path: PathBuf,
    pub ana_group: u32,
    pub enabled: bool,
    /// The disk UID is the stable namespace UUID on every endpoint.
    pub disk_uid: Uuid,
    pub geometry: Geometry,
    pub backing: NamespaceBacking,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Geometry {
    pub size_bytes: u64,
    pub logical_block_size: u32,
}

impl Geometry {
    pub(crate) fn valid(self) -> bool {
        self.size_bytes > 0
            && (512..=4096).contains(&self.logical_block_size)
            && self.logical_block_size.is_power_of_two()
            && self
                .size_bytes
                .is_multiple_of(u64::from(self.logical_block_size))
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum NamespaceBacking {
    Serving,
    Passive,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Port {
    pub id: u16,
    pub trtype: TrType,
    pub adrfam: AdrFam,
    pub traddr: IpAddr,
    pub trsvcid: u16,
    pub ana_groups: BTreeMap<u32, AnaState>,
    pub subsystems: Vec<String>,
    /// PSK set to stage in the target kernel keyring before requiring TLS 1.3.
    pub tls_psks: Option<SecretRef>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum TrType {
    Tcp,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum AdrFam {
    Ipv4,
    Ipv6,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum AnaState {
    Optimized,
    NonOptimized,
    Inaccessible,
    PersistentLoss,
    Change,
}

impl AnaState {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Optimized => "optimized",
            Self::NonOptimized => "non-optimized",
            Self::Inaccessible => "inaccessible",
            Self::PersistentLoss => "persistent-loss",
            Self::Change => "change",
        }
    }

    pub(crate) fn accessible(self) -> bool {
        matches!(self, Self::Optimized | Self::NonOptimized)
    }
}

impl Port {
    pub(crate) fn address_attrs(&self) -> [(&'static str, String); 4] {
        let TrType::Tcp = self.trtype;
        let family = match self.adrfam {
            AdrFam::Ipv4 => "ipv4",
            AdrFam::Ipv6 => "ipv6",
        };
        [
            ("addr_trtype", "tcp".into()),
            ("addr_adrfam", family.into()),
            ("addr_traddr", self.traddr.to_string()),
            ("addr_trsvcid", self.trsvcid.to_string()),
        ]
    }
}

impl NvmetConfig {
    /// Node commands must attest a live namespace for every granted ACL.
    /// Offline fenced namespaces can stay in the full-node configuration.
    pub fn validate_node_exports(&self) -> Result<(), StorageError> {
        self.validate()?;
        if self
            .subsystems
            .iter()
            .any(|sub| !sub.hosts.is_empty() && sub.namespaces.iter().any(|ns| !ns.enabled))
        {
            return Err(StorageError::Invalid(
                "a node export requires an enabled namespace",
            ));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), StorageError> {
        self.validate_structure()?;
        let mut disk_uids = BTreeSet::new();
        let mut host_nqns = BTreeSet::new();
        let mut controller_refs = BTreeSet::new();
        let mut initiator_refs = BTreeSet::new();
        for subsystem in &self.subsystems {
            if subsystem.namespaces.len() > 1
                || subsystem.namespaces.iter().any(|ns| {
                    ns.nsid != 1
                        || ns.disk_uid.is_nil()
                        || !ns.geometry.valid()
                        || !disk_uids.insert(ns.disk_uid)
                })
            {
                return Err(StorageError::Invalid(
                    "invalid disk namespace identity or geometry",
                ));
            }
            if !subsystem.hosts.is_empty() && subsystem.namespaces.is_empty() {
                return Err(StorageError::Invalid(
                    "an authorized export requires a namespace",
                ));
            }
            for host in &subsystem.hosts {
                let (Some(initiator), Some(controller)) = (&host.dhchap_key, &host.dhchap_ctrl_key)
                else {
                    return Err(StorageError::Invalid(
                        "bidirectional authentication is required",
                    ));
                };
                if !valid_ref(initiator) || !valid_ref(controller) {
                    return Err(StorageError::Invalid(
                        "invalid DH-HMAC-CHAP secret reference",
                    ));
                }
                if !host_nqns.insert(&host.nqn)
                    || !initiator_refs.insert(initiator)
                    || !controller_refs.insert(controller)
                {
                    return Err(StorageError::Invalid(
                        "an attachment NQN or credential is reused",
                    ));
                }
            }
        }
        if !initiator_refs.is_disjoint(&controller_refs) {
            return Err(StorageError::Invalid(
                "initiator and controller credentials must differ",
            ));
        }
        let subsystems: BTreeMap<_, _> =
            self.subsystems.iter().map(|sub| (&sub.nqn, sub)).collect();
        let mut serving = BTreeSet::new();
        let mut tls_modes = BTreeMap::new();
        for port in &self.ports {
            if port.tls_psks.as_ref().is_some_and(|psks| {
                !valid_ref(psks) || initiator_refs.contains(psks) || controller_refs.contains(psks)
            }) {
                return Err(StorageError::Invalid("invalid target TLS PSK reference"));
            }
            let mut groups = BTreeSet::new();
            for nqn in &port.subsystems {
                let sub = subsystems[nqn];
                if !sub.hosts.is_empty() {
                    record_tls_mode(&mut tls_modes, nqn, port)?;
                }
                for ns in &sub.namespaces {
                    let expected = match ns.backing {
                        NamespaceBacking::Serving => AnaState::Optimized,
                        NamespaceBacking::Passive => AnaState::Inaccessible,
                    };
                    let Some(&actual) = port.ana_groups.get(&ns.ana_group) else {
                        return Err(StorageError::Invalid(
                            "namespace requires an allocated port ANA group",
                        ));
                    };
                    if !groups.insert(ns.ana_group) {
                        return Err(StorageError::Invalid("port ANA group is already assigned"));
                    }
                    if ns.enabled
                        && !subsystems[nqn].hosts.is_empty()
                        && (actual != expected
                            || (actual == AnaState::Optimized && !serving.insert(nqn)))
                    {
                        return Err(StorageError::Invalid(
                            "ANA state disagrees with namespace backing or serving path",
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Checks complete node configurations and the attachment, identity and
    /// geometry shared by paths for the same disk. Each target can allocate
    /// its own ANA group and must use its own controller credentials.
    pub fn validate_paths(nodes: &[Self]) -> Result<(), StorageError> {
        let mut exports = BTreeMap::new();
        let mut disk_names = BTreeMap::new();
        let mut attachments = BTreeMap::new();
        let mut controller_refs = BTreeSet::new();
        let mut serving = BTreeSet::new();
        let mut tls_modes = BTreeMap::new();
        for config in nodes {
            config.validate()?;
            for subsystem in &config.subsystems {
                for ns in &subsystem.namespaces {
                    let identity = (ns.disk_uid, ns.geometry);
                    if exports
                        .insert(&subsystem.nqn, identity)
                        .is_some_and(|old| old != identity)
                        || disk_names
                            .insert(ns.disk_uid, &subsystem.nqn)
                            .is_some_and(|old| old != &subsystem.nqn)
                    {
                        return Err(StorageError::Invalid(
                            "NVMe paths disagree on disk identity or geometry",
                        ));
                    }
                    if ns.enabled
                        && !subsystem.hosts.is_empty()
                        && ns.backing == NamespaceBacking::Serving
                        && config
                            .ports
                            .iter()
                            .any(|port| port.subsystems.contains(&subsystem.nqn))
                        && !serving.insert(ns.disk_uid)
                    {
                        return Err(StorageError::Invalid("multiple serving NVMe endpoints"));
                    }
                }
                let initiators: BTreeMap<_, _> = subsystem
                    .hosts
                    .iter()
                    .map(|host| (host.nqn.as_str(), host.dhchap_key.as_ref().unwrap()))
                    .collect();
                let attachment = (subsystem.fence_generation, initiators);
                if let Some(expected) = attachments.get(&subsystem.nqn) {
                    if expected != &attachment {
                        return Err(StorageError::Invalid(
                            "NVMe paths disagree on the attachment",
                        ));
                    }
                } else {
                    attachments.insert(&subsystem.nqn, attachment);
                }
                for host in &subsystem.hosts {
                    if !controller_refs.insert(host.dhchap_ctrl_key.as_ref().unwrap()) {
                        return Err(StorageError::Invalid(
                            "controller credentials must be target-specific",
                        ));
                    }
                }
                if !subsystem.hosts.is_empty() {
                    for port in config
                        .ports
                        .iter()
                        .filter(|port| port.subsystems.contains(&subsystem.nqn))
                    {
                        record_tls_mode(&mut tls_modes, &subsystem.nqn, port)?;
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) fn validate_structure(&self) -> Result<(), StorageError> {
        let mut subsystems = BTreeSet::new();
        let mut host_keys = BTreeMap::new();
        for subsystem in &self.subsystems {
            if !valid_nqn(&subsystem.nqn) || !subsystems.insert(subsystem.nqn.as_str()) {
                return Err(StorageError::Invalid("invalid or duplicate subsystem NQN"));
            }
            if subsystem.allow_any_host {
                return Err(StorageError::Invalid(
                    "nvmet requires explicit host allow-lists",
                ));
            }
            let mut hosts = BTreeSet::new();
            for host in &subsystem.hosts {
                if !valid_nqn(&host.nqn) || !hosts.insert(&host.nqn) {
                    return Err(StorageError::Invalid("invalid or duplicate host NQN"));
                }
                if let Some(previous) =
                    host_keys.insert(&host.nqn, (&host.dhchap_key, &host.dhchap_ctrl_key))
                {
                    if previous != (&host.dhchap_key, &host.dhchap_ctrl_key) {
                        return Err(StorageError::Invalid(
                            "inconsistent secret references for the same host NQN",
                        ));
                    }
                }
            }
            let mut ids = BTreeSet::new();
            for ns in &subsystem.namespaces {
                let valid_path = ns.device_path.to_str().is_some_and(|path| {
                    ns.device_path.is_absolute() && !path.chars().any(char::is_control)
                });
                if ns.nsid == 0
                    || ns.nsid == u32::MAX
                    || !ids.insert(ns.nsid)
                    || !valid_group(ns.ana_group)
                    || !valid_path
                {
                    return Err(StorageError::Invalid(
                        "invalid or duplicate nvmet namespace",
                    ));
                }
            }
        }
        let mut ports = BTreeSet::new();
        let mut endpoints = BTreeSet::new();
        for port in &self.ports {
            if !port.ana_groups.contains_key(&1) {
                return Err(StorageError::Invalid(
                    "nvmet port requires ANA group 1 state",
                ));
            }
            if !ports.insert(port.id)
                || !endpoints.insert((port.traddr, port.trsvcid))
                || port.id == 0
                || port.trsvcid == 0
                || port.traddr.is_unspecified()
                || port.traddr.is_multicast()
                || (port.adrfam == AdrFam::Ipv4) != port.traddr.is_ipv4()
                || !port.ana_groups.keys().copied().all(valid_group)
            {
                return Err(StorageError::Invalid("invalid or duplicate nvmet port"));
            }
            let mut links = BTreeSet::new();
            for nqn in &port.subsystems {
                if !subsystems.contains(nqn.as_str()) || !links.insert(nqn) {
                    return Err(StorageError::Invalid("unknown or duplicate port subsystem"));
                }
            }
        }
        Ok(())
    }
}

fn record_tls_mode<'a>(
    modes: &mut BTreeMap<&'a str, bool>,
    nqn: &'a str,
    port: &Port,
) -> Result<(), StorageError> {
    let tls_required = port.tls_psks.is_some();
    if modes
        .insert(nqn, tls_required)
        .is_some_and(|old| old != tls_required)
    {
        return Err(StorageError::Invalid(
            "NVMe paths disagree on the required TLS mode",
        ));
    }
    Ok(())
}

pub(crate) fn valid_ref(reference: &SecretRef) -> bool {
    !reference.0.is_empty()
        && !reference
            .0
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
}

fn valid_group(id: u32) -> bool {
    (1..=128).contains(&id)
}

pub fn valid_nqn(nqn: &str) -> bool {
    nqn.len() <= 223
        && nqn.split_once(':').is_some_and(|(authority, suffix)| {
            authority
                .strip_prefix("nqn.")
                .is_some_and(|name| !name.is_empty())
                && !suffix.is_empty()
        })
        && nqn
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-:".contains(&byte))
}

/// Checks a DH-HMAC-CHAP key interchange value before passing it to the kernel.
pub fn valid_dhchap_value(value: &str) -> bool {
    let Some((hash, payload)) = value
        .strip_prefix("DHHC-1:")
        .and_then(|value| value.strip_suffix(':'))
        .and_then(|value| value.split_once(':'))
    else {
        return false;
    };
    matches!(
        (hash, payload.len()),
        ("00", 48 | 72 | 92) | ("01", 48) | ("02", 72) | ("03", 92)
    ) && payload
        .trim_end_matches('=')
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"+/".contains(&byte))
        && payload.len() - payload.trim_end_matches('=').len() <= 2
}
