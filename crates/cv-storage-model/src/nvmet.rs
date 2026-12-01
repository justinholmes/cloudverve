//! Desired configuration for a Linux NVMe/TCP target.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    path::PathBuf,
};

use serde::{Deserialize, Serialize};

use crate::{valid_name, StorageError};

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct NvmetConfig {
    pub subsystems: Vec<Subsystem>,
    pub ports: Vec<Port>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Subsystem {
    pub nqn: String,
    pub allow_any_host: bool,
    pub hosts: Vec<HostNqn>,
    pub namespaces: Vec<Namespace>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct HostNqn {
    pub nqn: String,
    /// A host that no longer needs a key is recreated before it is granted
    /// access again, restoring kernel defaults for its other auth attributes.
    pub dhchap_key: Option<SecretRef>,
}

/// An identifier to resolve through a secret source at apply time.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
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
    /// The owner tag must be the first colon-delimited segment after the NQN authority.
    pub fn validate(&self, owner_tag: &str) -> Result<(), StorageError> {
        if !valid_name(owner_tag, 223) {
            return Err(StorageError::Invalid("invalid nvmet owner tag"));
        }
        let mut subsystems = BTreeSet::new();
        let mut host_keys = BTreeMap::new();
        for subsystem in &self.subsystems {
            if !valid_nqn(&subsystem.nqn)
                || !owned(&subsystem.nqn, owner_tag)
                || !subsystems.insert(subsystem.nqn.as_str())
            {
                return Err(StorageError::Invalid(
                    "invalid, foreign, or duplicate subsystem NQN",
                ));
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
                if let Some(previous) = host_keys.insert(&host.nqn, &host.dhchap_key) {
                    if previous != &host.dhchap_key {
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
        for port in &self.ports {
            if !ports.insert(port.id)
                || port.trsvcid == 0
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

fn valid_group(id: u32) -> bool {
    (1..=128).contains(&id)
}

fn valid_nqn(nqn: &str) -> bool {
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

pub(crate) fn owned(nqn: &str, owner_tag: &str) -> bool {
    valid_nqn(nqn)
        && nqn
            .split_once(':')
            .is_some_and(|(_, suffix)| suffix.split(':').next() == Some(owner_tag))
}
