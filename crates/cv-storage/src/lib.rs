//! Block storage metadata, atomic admission, and the operation journal.

pub mod admission;
pub mod clone;
pub mod fabric;
pub mod fence;
mod key_hpke;
pub mod keys;
pub mod lifecycle;
pub mod model;
pub mod online;
pub mod operation;
pub mod placement;
pub mod qos;
pub mod repair;
mod replication;
pub use replication::drbd_peer_secret_name;
pub mod repo;
pub mod routes;
pub mod snapshot;
pub mod views;

pub use admission::{AdmissionChecks, MutationRequest, StorageMutation, VmAllocation};
pub use repo::StorageRepo;
