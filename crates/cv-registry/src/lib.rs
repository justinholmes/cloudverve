//! Regional node admission, registration and leased inventory.

pub mod model;
pub mod repo;

pub use model::{
    AgentFields, AgentRegistration, DrainState, NodeAssignment, NodeRecord, NodeStatus,
    OperatorFields, RegistrationRequest, Role,
};
pub use repo::{PkiRevocation, RegistryError, RegistryRepo, DEFAULT_LEASE_TTL_S};
