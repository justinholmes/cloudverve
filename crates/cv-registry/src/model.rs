use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use cv_iam::resource::valid_id;
use cv_meta::Compare;
use cv_node_inventory::{
    storage::{DataPathProfile, MeasuredIo},
    Inventory,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::repo::RegistryError;

pub use cv_node_inventory::Role;

/// The immutable identity assigned to a node by an operator.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(from = "StoredAssignment")]
pub struct NodeAssignment {
    region: String,
    node_id: String,
    assignment_id: Uuid,
}

#[derive(Deserialize)]
struct StoredAssignment {
    region: String,
    node_id: String,
    assignment_id: Option<Uuid>,
}

impl From<StoredAssignment> for NodeAssignment {
    fn from(stored: StoredAssignment) -> Self {
        let assignment_id = stored
            .assignment_id
            .unwrap_or_else(|| legacy_assignment_id(&stored.region, &stored.node_id));
        Self {
            region: stored.region,
            node_id: stored.node_id,
            assignment_id,
        }
    }
}

fn legacy_assignment_id(region: &str, node_id: &str) -> Uuid {
    let digest = Sha256::digest(format!(
        "cloudverve:legacy-node-assignment/{region}/{node_id}"
    ));
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

impl NodeAssignment {
    /// Recovers the fixed assignment for an original node-name fabric credential.
    pub fn legacy(
        region: impl Into<String>,
        node_id: impl Into<String>,
    ) -> Result<Self, RegistryError> {
        let region = region.into();
        let node_id = node_id.into();
        let assignment_id = legacy_assignment_id(&region, &node_id);
        Self::new(region, node_id, assignment_id)
    }

    pub(crate) fn is_legacy(&self) -> bool {
        self.assignment_id == legacy_assignment_id(&self.region, &self.node_id)
    }

    /// The assignment UUID must match the value covered by the instance certificate.
    pub fn new(
        region: impl Into<String>,
        node_id: impl Into<String>,
        assignment_id: Uuid,
    ) -> Result<Self, RegistryError> {
        let assignment = Self {
            region: region.into(),
            node_id: node_id.into(),
            assignment_id,
        };
        if !valid_id(&assignment.region) {
            return Err(RegistryError::InvalidRegion);
        }
        validate_node_id(&assignment.node_id)?;
        Ok(assignment)
    }

    pub fn assignment_id(&self) -> Uuid {
        self.assignment_id
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }
}

pub(crate) fn validate_node_id(node_id: &str) -> Result<(), RegistryError> {
    if !cv_fabric::valid_node_id(node_id) {
        return Err(RegistryError::InvalidNodeId);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DrainState {
    None,
    Requested,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct OperatorFields {
    pub zone: String,
    pub roles: Vec<Role>,
    pub labels: BTreeMap<String, String>,
    pub schedulable: bool,
    pub drain: DrainState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub underlay: Option<UnderlayConfig>,
}

/// Operator-authorized underlay identity and path profile.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UnderlayConfig {
    pub interface: String,
    pub endpoint: Ipv4Addr,
    pub ingress_path: String,
    pub path_mtu: u32,
}

impl UnderlayConfig {
    pub fn valid(&self) -> bool {
        fn interface(name: &str) -> bool {
            !name.is_empty()
                && name.len() < 16
                && !matches!(name, "." | "..")
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        }
        interface(&self.interface)
            && interface(&self.ingress_path)
            && !self.endpoint.is_unspecified()
            && !self.endpoint.is_loopback()
            && !self.endpoint.is_multicast()
            && !self.endpoint.is_broadcast()
            && (626..=65535).contains(&self.path_mtu)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AgentFields {
    pub fabric_address: String,
    pub version: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AgentRegistration {
    pub fields: AgentFields,
    pub generation: u64,
    pub registered_at_unix_s: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct NodeRecord {
    pub assignment: NodeAssignment,
    pub operator: OperatorFields,
    pub agent: Option<AgentRegistration>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistrationRequest {
    /// Zero for the initial registration, or the observed generation for a takeover.
    pub expected_generation: u64,
    /// A fresh ID for each registration attempt. Retries reuse the ID and arguments.
    pub request_id: Uuid,
    pub agent: AgentFields,
    pub inventory: Inventory,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct NodeStatus {
    pub record: NodeRecord,
    pub alive: bool,
    pub inventory: Option<Inventory>,
    pub placement: Option<PlacementConfig>,
}

impl NodeStatus {
    pub fn network_endpoint(&self) -> Option<&UnderlayConfig> {
        let config = self.record.operator.underlay.as_ref()?;
        let inventory = self.inventory.as_ref()?;
        let readiness = inventory.network.as_ref()?;
        (self.alive
            && self.record.operator.roles.contains(&Role::Compute)
            && self
                .record
                .agent
                .as_ref()
                .is_some_and(|agent| agent.generation != 0)
            && config.valid()
            && readiness.ready
            && readiness.interface == config.interface
            && readiness.endpoint == config.endpoint
            && readiness.min_usable_underlay_mtu >= config.path_mtu
            && inventory.network_interfaces.iter().any(|interface| {
                interface.name == config.interface
                    && interface.mtu >= readiness.min_usable_underlay_mtu
                    && interface
                        .addresses
                        .iter()
                        .any(|address| address.address == config.endpoint)
            }))
        .then_some(config)
    }

    pub fn placement_eligible(&self, role: Role) -> bool {
        self.alive
            && self.record.operator.schedulable
            && self.record.operator.drain == DrainState::None
            && (role != Role::Compute || self.network_endpoint().is_some())
            && self.record.operator.roles.contains(&role)
            && self
                .inventory
                .as_ref()
                .is_some_and(|inventory| inventory.role_ready(role))
    }
}

/// Committed operator settings used together with the live agent inventory.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PlacementConfig {
    pub failure_domain: String,
    pub attachment: Option<AttachmentCapability>,
    /// Defaults to four vCPUs per logical CPU when omitted.
    #[serde(default)]
    pub vcpu_per_thread: Option<u32>,
    pub storage_link: Option<StorageLink>,
    pub nvme_port: Option<NvmePort>,
    pub pools: BTreeMap<String, ApprovedPool>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AttachmentCapability {
    NvmeTcp,
    DrbdDiskless,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct StorageLink {
    pub interface: String,
    pub mbps: u32,
    pub mtu: u32,
    /// Link bandwidth kept available for rebuild and snapshot copies.
    pub headroom_mbps: u64,
}

impl StorageLink {
    pub fn matches_inventory(&self, inventory: &Inventory) -> bool {
        self.mbps > 0
            && inventory.network_interfaces.iter().any(|link| {
                link.name == self.interface
                    && link.speed_mbps == Some(self.mbps)
                    && link.mtu == self.mtu
            })
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NvmePort {
    pub id: u16,
    /// Group IDs 1 through this value are available on the assigned port.
    pub ana_groups: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ApprovedPool {
    pub profile: DataPathProfile,
    pub volume_overhead_bytes: u64,
    pub volume_metadata_bytes: u64,
    pub data_headroom_bytes: u64,
    pub metadata_headroom_bytes: u64,
    pub copy_headroom: MeasuredIo,
    pub rebuild_headroom: MeasuredIo,
    pub per_volume_ceiling: Option<MeasuredIo>,
}

#[derive(Clone, Debug)]
pub struct PlacementNode {
    pub status: NodeStatus,
    /// Registration and operator record, leased liveness, and leased inventory.
    pub compares: Vec<Compare>,
}
