//! Block storage metadata, atomic admission, and the operation journal.

pub mod admission;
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
pub mod repo;
pub mod views;

pub use admission::{AdmissionChecks, MutationRequest, StorageMutation, VmAllocation};
pub use repo::StorageRepo;
