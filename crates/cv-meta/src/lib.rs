//! Revisioned metadata storage with transactions, leases, and watches.

mod apply;
mod command;
mod mem;
mod types;
mod watch;

#[cfg(feature = "raft")]
pub mod raft;
#[cfg(feature = "raft")]
mod raft_store;
#[cfg(feature = "raft")]
mod tls;
#[cfg(feature = "raft")]
pub use raft::{ClusterMember, ClusterStatus, MemberNode};
#[cfg(feature = "raft")]
pub use raft_store::{MetaConfig, RaftStore};
#[cfg(feature = "raft")]
pub use tls::TlsPaths;

use async_trait::async_trait;

pub use mem::{Clock, ManualClock, MemStore, MemStoreOptions, SystemClock};
pub use types::{
    Compare, KeyValue, LeaseId, MetaError, Op, Revision, TxnResult, WatchBatch, WatchEvent,
    WatchStream,
};

const DEFAULT_MAX_COMMAND_BYTES: usize = 2 * 1024 * 1024;

/// A strongly consistent metadata store.
#[async_trait]
pub trait MetaStore: Send + Sync {
    /// Encoded command budget for callers to preflight multi-key writes.
    /// The in-memory store uses the standard Raft budget for preflight.
    fn max_command_bytes(&self) -> usize {
        DEFAULT_MAX_COMMAND_BYTES
    }

    /// Validates both branches and checks the exact Raft command size before a write.
    fn preflight_txn(
        &self,
        compares: &[Compare],
        success: &[Op],
        failure: &[Op],
    ) -> Result<(), MetaError> {
        apply::validate_txn(compares, success, failure)?;
        command::Command::transaction(compares.to_vec(), success.to_vec(), failure.to_vec())
            .check_size(self.max_command_bytes())
    }

    /// Gets the current entry for an exact key.
    async fn get(&self, key: &[u8]) -> Result<Option<KeyValue>, MetaError>;

    /// Lists up to `limit` entries in byte order and returns the snapshot revision.
    ///
    /// To follow changes after the snapshot, start a watch at the returned revision plus one.
    async fn range(
        &self,
        prefix: &[u8],
        limit: usize,
    ) -> Result<(Vec<KeyValue>, Revision), MetaError>;

    /// Lists one bounded page after an exclusive cursor within the prefix.
    async fn range_after(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<(Vec<KeyValue>, Revision), MetaError> {
        range_start(prefix, after)?;
        let Some(after) = after else {
            return self.range(prefix, limit).await;
        };
        let (mut entries, revision) = self.range(prefix, usize::MAX).await?;
        entries.retain(|entry| entry.key.as_slice() > after);
        entries.truncate(limit);
        Ok((entries, revision))
    }

    /// Inserts or replaces a key, optionally attaching it to a lease.
    async fn put(
        &self,
        key: Vec<u8>,
        value: Vec<u8>,
        lease: Option<LeaseId>,
    ) -> Result<Revision, MetaError>;

    /// Deletes an exact key and returns the current revision unchanged if the key was absent.
    async fn delete(&self, key: Vec<u8>) -> Result<Revision, MetaError>;

    /// Evaluates all comparisons against one state and commits the selected branch's writes at one revision.
    ///
    /// An empty branch or a branch containing only deletes that find no keys returns the current revision unchanged.
    /// An absent key compares equal to modification revision zero and fails every value comparison, including an empty value.
    async fn txn(
        &self,
        compares: Vec<Compare>,
        success: Vec<Op>,
        failure: Vec<Op>,
    ) -> Result<TxnResult, MetaError>;

    /// Grants a lease with a lifetime of 1 through 3600 seconds.
    ///
    /// Expiry deletes attached keys atomically and leaves the revision unchanged when no keys are attached.
    async fn lease_grant(&self, ttl_s: u32) -> Result<LeaseId, MetaError>;

    /// Renews a lease using its original TTL and returns that TTL in seconds.
    async fn lease_keepalive(&self, id: LeaseId) -> Result<u32, MetaError>;

    /// Renews a lease atomically with a metadata precondition, returning its TTL in seconds.
    /// A failed comparison leaves the deadline unchanged and returns `None`.
    async fn lease_keepalive_if(
        &self,
        id: LeaseId,
        compare: Compare,
    ) -> Result<Option<u32>, MetaError>;

    /// Revokes a lease and atomically deletes its attached keys, advancing the revision only if keys were deleted.
    async fn lease_revoke(&self, id: LeaseId) -> Result<(), MetaError>;

    /// Replays and follows changes starting at inclusive revision `from`, yielding all prefix matches per revision in one batch.
    ///
    /// Resume after a processed batch from its revision plus one. On `Compacted` at startup or as a terminal
    /// stream item, re-list the prefix and watch from the new snapshot revision plus one.
    /// On store shutdown, the stream can drain buffered batches before a terminal `Unavailable` or `Compacted`.
    async fn watch(&self, prefix: &[u8], from: Revision) -> Result<WatchStream, MetaError>;
}

fn range_start<'a>(
    prefix: &'a [u8],
    after: Option<&'a [u8]>,
) -> Result<std::ops::Bound<&'a [u8]>, MetaError> {
    use std::ops::Bound::{Excluded, Included};

    apply::validate_prefix(prefix)?;
    match after {
        Some(after) if after.starts_with(prefix) => {
            apply::validate_key(after)?;
            Ok(Excluded(after))
        }
        Some(_) => Err(MetaError::InvalidArgument(
            "range cursor must match prefix".into(),
        )),
        None => Ok(Included(prefix)),
    }
}

fn epoch_millis(time: std::time::SystemTime) -> u64 {
    time.duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}
