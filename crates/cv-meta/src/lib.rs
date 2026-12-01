//! Revisioned metadata storage with transactions, leases, and watches.

mod mem;
mod types;

use async_trait::async_trait;

pub use mem::{Clock, ManualClock, MemStore, SystemClock};
pub use types::{
    Compare, KeyValue, LeaseId, MetaError, Op, Revision, TxnResult, WatchEvent, WatchStream,
};

/// A strongly consistent metadata store.
#[async_trait]
pub trait MetaStore: Send + Sync {
    /// Gets the current entry for an exact key.
    async fn get(&self, key: &[u8]) -> Result<Option<KeyValue>, MetaError>;

    /// Lists up to `limit` entries in byte order and returns the revision of the read.
    async fn range(
        &self,
        prefix: &[u8],
        limit: usize,
    ) -> Result<(Vec<KeyValue>, Revision), MetaError>;

    /// Inserts or replaces a key, optionally attaching it to a lease.
    async fn put(
        &self,
        key: Vec<u8>,
        value: Vec<u8>,
        lease: Option<LeaseId>,
    ) -> Result<Revision, MetaError>;

    /// Deletes an exact key and returns the revision of the operation.
    async fn delete(&self, key: Vec<u8>) -> Result<Revision, MetaError>;

    /// Evaluates all comparisons against one state and applies the selected branch in order under one revision.
    async fn txn(
        &self,
        compares: Vec<Compare>,
        success: Vec<Op>,
        failure: Vec<Op>,
    ) -> Result<TxnResult, MetaError>;

    /// Grants a lease with a lifetime of 1 through 3600 seconds.
    async fn lease_grant(&self, ttl_s: u32) -> Result<LeaseId, MetaError>;

    /// Renews a lease using its original TTL and returns that TTL in seconds.
    async fn lease_keepalive(&self, id: LeaseId) -> Result<u32, MetaError>;

    /// Revokes a lease and atomically deletes its attached keys.
    async fn lease_revoke(&self, id: LeaseId) -> Result<(), MetaError>;

    /// Replays and then follows prefix changes starting at the inclusive revision `from`.
    async fn watch(&self, prefix: &[u8], from: Revision) -> Result<WatchStream, MetaError>;
}
