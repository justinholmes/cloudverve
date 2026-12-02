use std::collections::BTreeMap;

use cv_iam::resource::valid_id;
use cv_node_inventory::Inventory;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::repo::RegistryError;

pub use cv_node_inventory::Role;

/// The immutable identity assigned to a node by an operator.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NodeAssignment {
    region: String,
    node_id: String,
}

impl NodeAssignment {
    pub fn new(
        region: impl Into<String>,
        node_id: impl Into<String>,
    ) -> Result<Self, RegistryError> {
        let assignment = Self {
            region: region.into(),
            node_id: node_id.into(),
        };
        if !valid_id(&assignment.region) {
            return Err(RegistryError::InvalidRegion);
        }
        validate_node_id(&assignment.node_id)?;
        Ok(assignment)
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }
}

pub(crate) fn validate_node_id(node_id: &str) -> Result<(), RegistryError> {
    if !valid_id(node_id)
        || node_id == "cloudverve-fabric"
        || node_id.bytes().all(|byte| byte.is_ascii_digit())
    {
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

#[derive(Clone, Debug, Eq, PartialEq)]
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeStatus {
    pub record: NodeRecord,
    pub alive: bool,
    pub inventory: Option<Inventory>,
}

impl NodeStatus {
    pub fn placement_eligible(&self, role: Role) -> bool {
        self.alive
            && self.record.operator.schedulable
            && self.record.operator.roles.contains(&role)
            && self
                .inventory
                .as_ref()
                .is_some_and(|inventory| inventory.role_ready(role))
    }
}
