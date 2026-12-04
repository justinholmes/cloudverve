//! Revisioned metadata storage with transactions, leases, and watches.

#[cfg(feature = "raft")]
pub mod raft;
#[cfg(feature = "raft")]
mod raft_store;
#[cfg(feature = "raft")]
mod tls;
#[cfg(feature = "raft")]
pub use raft::{
    service_identity::{valid_registry_forward_grant, MetaServiceIdentity},
    ClusterMember, ClusterStatus, MemberNode,
};
#[cfg(feature = "raft")]
pub use raft_store::{MetaConfig, RaftStore};
#[cfg(feature = "raft")]
pub use tls::TlsPaths;

pub use cv_meta_core::{
    Clock, Compare, KeyValue, LeaseId, ManualClock, MemStore, MemStoreOptions, MetaError,
    MetaStore, Op, Revision, SystemClock, TxnResult, WatchBatch, WatchEvent, WatchStream,
};

#[cfg(feature = "raft")]
use cv_meta_core::{apply, command, epoch_millis, range_start, watch, DEFAULT_MAX_COMMAND_BYTES};
