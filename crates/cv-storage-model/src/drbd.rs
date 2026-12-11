//! Validation and rendering for replicated DRBD 9 resources.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    net::SocketAddr,
    num::NonZeroU64,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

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
#[serde(deny_unknown_fields)]
pub struct DrbdResource {
    pub name: String,
    /// Common port used by every node's address.
    pub port: u16,
    pub protocol: Protocol,
    pub quorum: Quorum,
    pub on_no_quorum: OnNoQuorum,
    pub nodes: Vec<DrbdNode>,
    pub volumes: Vec<DrbdVolume>,
    pub peers: Vec<DrbdPeer>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DrbdNode {
    pub host: String,
    pub node_id: u8,
    pub address: SocketAddr,
    pub role: DrbdRole,
    /// Reserved devices keyed by volume number. Both diskless roles have an empty map.
    pub backing: BTreeMap<u16, DrbdBacking>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DrbdVolume {
    pub number: u16,
    pub minor: u32,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DrbdRole {
    Diskful,
    Tiebreaker,
    Consumer,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DrbdBacking {
    pub data: PathBuf,
    pub metadata: Option<PathBuf>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DrbdPeer {
    pub node_ids: [u8; 2],
    pub credential: DrbdCredentialRef,
}

/// A peer credential pinned to an immutable Secrets version.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DrbdCredentialRef {
    #[serde(with = "generation")]
    pub id: Uuid,
    pub version: NonZeroU64,
}

/// The DRBD ABI reserves one byte of its 64-byte credential field for NUL.
pub const MAX_DRBD_PEER_SECRET_LEN: usize = 63;

mod generation {
    use serde::{de, ser, Deserialize, Deserializer, Serializer};
    use uuid::Uuid;

    pub(super) fn valid(id: &Uuid) -> bool {
        id.get_version_num() == 4 && id.get_variant() == uuid::Variant::RFC4122
    }

    pub(super) fn serialize<S: Serializer>(id: &Uuid, serializer: S) -> Result<S::Ok, S::Error> {
        if !valid(id) {
            return Err(ser::Error::custom("invalid Secrets resource ID"));
        }
        serializer.collect_str(id)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Uuid, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Uuid::parse_str(&raw)
            .ok()
            .filter(|id| valid(id) && id.to_string() == raw)
            .ok_or_else(|| de::Error::custom("invalid Secrets resource ID"))
    }
}

/// Apply-time material, kept outside the serializable resource.
pub struct ResolvedDrbd<'a> {
    resource: &'a DrbdResource,
    secrets: BTreeMap<[u8; 2], Zeroizing<String>>,
}

impl DrbdResource {
    pub fn validate(&self) -> Result<(), StorageError> {
        self.validate_layout()?;
        let node_ids: BTreeSet<_> = self.nodes.iter().map(|node| node.node_id).collect();
        let mut pairs = BTreeSet::new();
        let mut references = BTreeSet::new();
        for peer in &self.peers {
            let [a, b] = sorted_pair(peer.node_ids);
            if a == b || !node_ids.contains(&a) || !node_ids.contains(&b) || !pairs.insert([a, b]) {
                return Err(StorageError::Invalid("invalid or duplicate DRBD peer pair"));
            }
            let credential = &peer.credential;
            if !generation::valid(&credential.id) || !references.insert(credential) {
                return Err(StorageError::Invalid(
                    "invalid or reused DRBD peer credential reference",
                ));
            }
        }
        let count = self.nodes.len();
        if pairs.len() != count * (count - 1) / 2 {
            return Err(StorageError::Invalid("incomplete DRBD peer configuration"));
        }
        Ok(())
    }

    pub fn validate_layout(&self) -> Result<(), StorageError> {
        if !valid_name(&self.name, 48) {
            return Err(StorageError::Invalid("invalid DRBD resource name"));
        }
        let diskful = self
            .nodes
            .iter()
            .filter(|node| node.role == DrbdRole::Diskful)
            .count();
        let tiebreakers = self
            .nodes
            .iter()
            .filter(|node| node.role == DrbdRole::Tiebreaker)
            .count();
        let consumers = self
            .nodes
            .iter()
            .filter(|node| node.role == DrbdRole::Consumer)
            .count();
        if self.port == 0 || !matches!((diskful, tiebreakers), (2, 1) | (3, 0)) || consumers > 1 {
            return Err(StorageError::Invalid("invalid DRBD layout or port"));
        }
        let mut hosts = BTreeSet::new();
        let mut node_ids = BTreeSet::new();
        let mut addresses = BTreeSet::new();
        for node in &self.nodes {
            if !valid_name(&node.host, 64)
                || node.host.starts_with('-')
                || !hosts.insert(&node.host)
            {
                return Err(StorageError::Invalid("invalid or duplicate DRBD host name"));
            }
            if node.node_id > 31 || !node_ids.insert(node.node_id) {
                return Err(StorageError::Invalid("invalid or duplicate DRBD node ID"));
            }
            if node.address.port() != self.port
                || node.address.ip().is_unspecified()
                || node.address.ip().is_multicast()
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
        }
        for node in &self.nodes {
            let expected = if node.role == DrbdRole::Diskful {
                numbers.len()
            } else {
                0
            };
            if node.backing.len() != expected
                || !node.backing.keys().all(|number| numbers.contains(number))
            {
                return Err(StorageError::Invalid("invalid DRBD backing assignment"));
            }
            let mut paths = BTreeSet::new();
            for backing in node.backing.values() {
                for path in std::iter::once(&backing.data).chain(backing.metadata.iter()) {
                    if !valid_device(path) || !paths.insert(path) {
                        return Err(StorageError::Invalid(
                            "invalid or duplicate DRBD backing device",
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    pub fn resolve<E: From<StorageError>>(
        &self,
        local: Option<u8>,
        mut fetch: impl FnMut(&DrbdPeer) -> Result<Zeroizing<String>, E>,
    ) -> Result<ResolvedDrbd<'_>, E> {
        self.validate()?;
        let mut secrets = BTreeMap::new();
        for peer in self
            .peers
            .iter()
            .filter(|peer| local.is_none_or(|local| peer.node_ids.contains(&local)))
        {
            let secret = fetch(peer)?;
            if secret.len() > MAX_DRBD_PEER_SECRET_LEN {
                return Err(StorageError::Invalid("invalid DRBD peer credential length").into());
            }
            if !valid_name(&secret, MAX_DRBD_PEER_SECRET_LEN)
                || secrets.values().any(|used| used == &secret)
            {
                return Err(StorageError::Invalid("invalid or reused DRBD peer credential").into());
            }
            secrets.insert(sorted_pair(peer.node_ids), secret);
        }
        Ok(ResolvedDrbd {
            resource: self,
            secrets,
        })
    }
}

impl ResolvedDrbd<'_> {
    pub fn peer_secrets(&self) -> impl Iterator<Item = ([u8; 2], &str)> + Clone {
        self.secrets
            .iter()
            .map(|(&pair, secret)| (pair, secret.as_str()))
    }

    pub fn render(&self) -> Zeroizing<String> {
        self.render_config(true)
    }

    /// Render a resource for metadata operations that have no peer authentication.
    pub fn render_without_peer_auth(&self) -> Zeroizing<String> {
        self.render_config(false)
    }

    fn render_config(&self, peer_auth: bool) -> Zeroizing<String> {
        let resource = self.resource;
        let Protocol::C = resource.protocol;
        let Quorum::Majority = resource.quorum;
        let OnNoQuorum::IoError = resource.on_no_quorum;
        let mut output = Zeroizing::new(format!(
            "resource {} {{\n    net {{\n        protocol C;\n        allow-two-primaries no;\n    }}\n    disk {{\n        disk-barrier no;\n        disk-flushes yes;\n        disk-drain yes;\n        md-flushes yes;\n    }}\n    options {{\n        auto-promote no;\n        quorum majority;\n        on-no-quorum io-error;\n        on-no-data-accessible io-error;\n    }}\n",
            quoted(&resource.name)
        ));
        let nodes: BTreeMap<_, _> = resource
            .nodes
            .iter()
            .map(|node| (node.node_id, node))
            .collect();
        let mut volumes: Vec<_> = resource.volumes.iter().collect();
        volumes.sort_unstable_by_key(|volume| volume.number);
        for node in nodes.values() {
            let family = if node.address.is_ipv4() {
                "ipv4"
            } else {
                "ipv6"
            };
            writeln!(output, "    on {} {{", quoted(&node.host)).unwrap();
            writeln!(output, "        node-id {};", node.node_id).unwrap();
            writeln!(output, "        address {family} {};", node.address).unwrap();
            for volume in &volumes {
                writeln!(output, "        volume {} {{", volume.number).unwrap();
                writeln!(output, "            device /dev/drbd{};", volume.minor).unwrap();
                if let Some(backing) = node.backing.get(&volume.number) {
                    writeln!(
                        output,
                        "            disk {};",
                        quoted(backing.data.to_str().unwrap())
                    )
                    .unwrap();
                    if let Some(metadata) = &backing.metadata {
                        writeln!(
                            output,
                            "            meta-disk {};",
                            quoted(metadata.to_str().unwrap())
                        )
                        .unwrap();
                    } else {
                        output.push_str("            meta-disk internal;\n");
                    }
                } else {
                    output.push_str("            disk none;\n");
                }
                output.push_str("        }\n");
            }
            output.push_str("    }\n");
        }
        // Reserve the maximum per connection before writing any secrets to
        // keep the plaintext out of any allocation freed by a resize.
        output.reserve(512 * self.secrets.len() + 2);
        for ([a, b], secret) in self.peer_secrets() {
            output.push_str("    connection {\n");
            for node in [nodes[&a], nodes[&b]] {
                writeln!(
                    output,
                    "        host {} port {};",
                    quoted(&node.host),
                    resource.port
                )
                .unwrap();
            }
            if peer_auth {
                writeln!(
                    output,
                    "        net {{\n            cram-hmac-alg sha256;\n            shared-secret \"{secret}\";\n        }}",
                )
                .unwrap();
            }
            output.push_str("    }\n");
        }
        output.push_str("}\n");
        output
    }
}

/// Encode a quoted DRBD token independently of the field's input validation.
fn quoted(value: &str) -> String {
    let mut token = String::with_capacity(value.len() + 2);
    token.push('"');
    for ch in value.chars() {
        if matches!(ch, '"' | '\\') {
            token.push('\\');
        }
        token.push(ch);
    }
    token.push('"');
    token
}

fn sorted_pair(mut ids: [u8; 2]) -> [u8; 2] {
    ids.sort_unstable();
    ids
}

fn valid_device(path: &Path) -> bool {
    path.strip_prefix("/dev").is_ok_and(|name| {
        name.components().count() > 0
            && name.components().all(|component| {
                matches!(component, std::path::Component::Normal(part)
                if part.to_str().is_some_and(|part| valid_name(part, 255)))
            })
    })
}

#[cfg(test)]
mod tests {
    use super::quoted;

    #[test]
    fn escapes_quote_and_backslash_in_a_quoted_token() {
        assert_eq!(quoted(r#"one"two\three"#), r#""one\"two\\three""#);
    }
}
