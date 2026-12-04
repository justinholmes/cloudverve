//! Regional node admission, registration and leased inventory.
//!
//! The registry fabric service authenticates node agents and manages their
//! records and leases. The M4.1 peer allowlist reserves MetaStore membership
//! for control-plane processes. Agents have no direct MetaStore access.

pub mod model;
pub mod repo;
pub mod service;

pub use model::{
    AgentFields, AgentRegistration, ApprovedPool, AttachmentCapability, DrainState, NodeAssignment,
    NodeRecord, NodeStatus, NvmePort, OperatorFields, PlacementConfig, PlacementNode,
    RegistrationRequest, Role, StorageLink, UnderlayConfig,
};
pub use repo::{
    AssignmentRevocations, IssuerRetirement, PkiRevocation, RegistryError, RegistryRepo,
    DEFAULT_LEASE_TTL_S,
};
