//! Validation and rendering for replicated DRBD 9 resources.

use std::{collections::BTreeSet, fmt::Write, net::SocketAddr, path::PathBuf};

use serde::{Deserialize, Serialize};

use crate::{valid_name, StorageError};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum Protocol {
    C,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum Quorum {
    Majority,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum OnNoQuorum {
    IoError,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DrbdResource {
    pub name: String,
    /// Common port used by every node's address.
    pub port: u16,
    pub protocol: Protocol,
    pub quorum: Quorum,
    pub on_no_quorum: OnNoQuorum,
    pub nodes: Vec<DrbdNode>,
    pub volumes: Vec<DrbdVolume>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DrbdNode {
    pub host: String,
    pub node_id: u8,
    pub address: SocketAddr,
    pub diskless: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DrbdVolume {
    pub number: u16,
    pub minor: u32,
    pub backing_disk: PathBuf,
}

impl DrbdResource {
    pub fn validate(&self) -> Result<(), StorageError> {
        if !valid_name(&self.name, 48) {
            return Err(StorageError::Invalid("invalid DRBD resource name"));
        }
        if self.port == 0 || self.nodes.iter().filter(|node| !node.diskless).count() < 2 {
            return Err(StorageError::Invalid(
                "DRBD requires a nonzero port and at least two diskful nodes",
            ));
        }
        let mut hosts = BTreeSet::new();
        let mut node_ids = BTreeSet::new();
        let mut addresses = BTreeSet::new();
        for node in &self.nodes {
            if !valid_name(&node.host, 48) || !hosts.insert(&node.host) {
                return Err(StorageError::Invalid("invalid or duplicate DRBD host name"));
            }
            if node.node_id > 31 || !node_ids.insert(node.node_id) {
                return Err(StorageError::Invalid("invalid or duplicate DRBD node ID"));
            }
            if node.address.port() != self.port
                || matches!(node.address, SocketAddr::V6(addr) if addr.scope_id() != 0)
                || !addresses.insert(node.address.ip())
            {
                return Err(StorageError::Invalid("invalid or duplicate DRBD endpoint"));
            }
        }
        if self.volumes.is_empty() {
            return Err(StorageError::Invalid("DRBD requires at least one volume"));
        }
        let mut numbers = BTreeSet::new();
        let mut minors = BTreeSet::new();
        let mut disks = BTreeSet::new();
        for volume in &self.volumes {
            if volume.number == u16::MAX || volume.minor > 1_048_575 {
                return Err(StorageError::Invalid(
                    "DRBD volume number or minor exceeds its limit",
                ));
            }
            if !numbers.insert(volume.number) || !minors.insert(volume.minor) {
                return Err(StorageError::Invalid(
                    "duplicate DRBD volume number or minor",
                ));
            }
            let Some(disk) = volume.backing_disk.to_str() else {
                return Err(StorageError::Invalid("invalid DRBD backing disk path"));
            };
            if !volume.backing_disk.is_absolute()
                || disk
                    .chars()
                    .any(|ch| ch.is_whitespace() || ch.is_control() || "{}\"'\\;#".contains(ch))
                || !disks.insert(&volume.backing_disk)
            {
                return Err(StorageError::Invalid(
                    "invalid or duplicate DRBD backing disk path",
                ));
            }
        }
        Ok(())
    }

    /// Renders a resource file. Invalid input yields an empty string. Use
    /// [Self::validate] when the caller needs the reason validation failed.
    pub fn render(&self) -> String {
        if self.validate().is_err() {
            return String::new();
        }

        let Protocol::C = self.protocol;
        let Quorum::Majority = self.quorum;
        let OnNoQuorum::IoError = self.on_no_quorum;
        let mut output = format!(
            "resource \"{}\" {{\n    net {{\n        protocol C;\n    }}\n    options {{\n        quorum majority;\n        on-no-quorum io-error;\n        on-no-data-accessible io-error;\n    }}\n",
            self.name
        );
        for node in &self.nodes {
            let family = if node.address.is_ipv4() {
                "ipv4"
            } else {
                "ipv6"
            };
            writeln!(output, "    on \"{}\" {{", node.host).unwrap();
            writeln!(output, "        node-id {};", node.node_id).unwrap();
            writeln!(output, "        address {family} {};", node.address).unwrap();
            for volume in &self.volumes {
                writeln!(output, "        volume {} {{", volume.number).unwrap();
                writeln!(output, "            device /dev/drbd{};", volume.minor).unwrap();
                if node.diskless {
                    output.push_str("            disk none;\n");
                } else {
                    writeln!(
                        output,
                        "            disk \"{}\";",
                        volume.backing_disk.display()
                    )
                    .unwrap();
                    output.push_str("            meta-disk internal;\n");
                }
                output.push_str("        }\n");
            }
            output.push_str("    }\n");
        }
        output.push_str("    connection-mesh {\n        hosts");
        for node in &self.nodes {
            write!(output, " \"{}\"", node.host).unwrap();
        }
        output.push_str(";\n    }\n}\n");
        output
    }
}
