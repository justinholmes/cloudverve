use std::pin::Pin;

use futures::Stream;
use thiserror::Error;

/// A monotonically increasing metadata revision.
pub type Revision = u64;

/// An identifier for a lease.
pub type LeaseId = u64;

/// A value and its metadata at a particular point in time.
#[cfg_attr(feature = "raft", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyValue {
    /// The exact key bytes.
    pub key: Vec<u8>,
    /// The current value bytes.
    pub value: Vec<u8>,
    /// The revision at which this incarnation of the key was created.
    pub create_revision: Revision,
    /// The most recent revision that wrote the key.
    pub mod_revision: Revision,
    /// The number of writes since the key was created.
    pub version: u64,
    /// The lease currently attached to the key, if any.
    pub lease: Option<LeaseId>,
}

/// A precondition evaluated against the state before a transaction's writes.
#[derive(serde::Serialize, Debug, Clone, PartialEq, Eq)]
pub enum Compare {
    /// The key is present.
    Exists(Vec<u8>),
    /// The key is absent.
    Missing(Vec<u8>),
    /// The modification revision matches, with zero used for an absent key.
    ModRevision(Vec<u8>, Revision),
    /// The key is present with the given value.
    Value(Vec<u8>, Vec<u8>),
    /// The authoritative operation time is strictly before this Unix millisecond.
    BeforeDeadline(u64),
    /// All of the supplied non-nested preconditions must hold.
    All(Vec<Compare>),
}

// Preserve the stored and wire representation while rejecting a nested
// conjunction before Serde can recurse into it.
#[derive(serde::Deserialize)]
#[serde(bound(deserialize = "T: serde::Deserialize<'de>"))]
enum Comparison<T> {
    Exists(Vec<u8>),
    Missing(Vec<u8>),
    ModRevision(Vec<u8>, Revision),
    Value(Vec<u8>, Vec<u8>),
    BeforeDeadline(u64),
    All(#[serde(deserialize_with = "crate::command::decode_records")] Vec<T>),
}

#[derive(serde::Deserialize)]
enum LeafComparison {
    Exists(Vec<u8>),
    Missing(Vec<u8>),
    ModRevision(Vec<u8>, Revision),
    Value(Vec<u8>, Vec<u8>),
    BeforeDeadline(u64),
}

impl From<LeafComparison> for Compare {
    fn from(value: LeafComparison) -> Self {
        match value {
            LeafComparison::Exists(key) => Self::Exists(key),
            LeafComparison::Missing(key) => Self::Missing(key),
            LeafComparison::ModRevision(key, revision) => Self::ModRevision(key, revision),
            LeafComparison::Value(key, value) => Self::Value(key, value),
            LeafComparison::BeforeDeadline(deadline) => Self::BeforeDeadline(deadline),
        }
    }
}

impl<'de> serde::Deserialize<'de> for Compare {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        Ok(match Comparison::<LeafComparison>::deserialize(decoder)? {
            Comparison::Exists(key) => Self::Exists(key),
            Comparison::Missing(key) => Self::Missing(key),
            Comparison::ModRevision(key, revision) => Self::ModRevision(key, revision),
            Comparison::Value(key, value) => Self::Value(key, value),
            Comparison::BeforeDeadline(deadline) => Self::BeforeDeadline(deadline),
            Comparison::All(children) => Self::All(children.into_iter().map(Self::from).collect()),
        })
    }
}

/// A mutation in a transaction branch.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// Inserts or replaces an entry.
    Put {
        /// The key to write.
        key: Vec<u8>,
        /// The value to store.
        value: Vec<u8>,
        /// The lease to attach, with `None` clearing any prior attachment.
        lease: Option<LeaseId>,
    },
    /// Deletes an exact key.
    Delete {
        /// The key to delete.
        key: Vec<u8>,
    },
    /// Deletes all entries matching a byte prefix.
    DeletePrefix {
        /// The prefix to delete, with an empty prefix matching all keys.
        prefix: Vec<u8>,
    },
}

/// The branch selected by a transaction and its apply revision.
#[cfg_attr(feature = "raft", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxnResult {
    /// Whether all comparisons passed and the success branch was selected.
    pub succeeded: bool,
    /// At least one transaction deadline had elapsed at the authoritative time.
    pub deadline_elapsed: bool,
    /// The revision after the transaction, which stays unchanged for a branch with no writes.
    pub revision: Revision,
}

/// A revisioned change delivered by a watch.
#[cfg_attr(feature = "raft", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchEvent {
    /// An entry was inserted or updated.
    Put(KeyValue),
    /// An entry was deleted.
    Delete {
        /// The key that was deleted.
        key: Vec<u8>,
        /// The revision of the deletion.
        mod_revision: Revision,
    },
}

/// All events in one revision that match the watched prefix.
#[cfg_attr(feature = "raft", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchBatch {
    /// The revision shared by all events in the batch.
    pub revision: Revision,
    /// The matching events in apply order.
    pub events: Vec<WatchEvent>,
}

/// A stream of complete revision batches or a terminal watch failure.
pub type WatchStream = Pin<Box<dyn Stream<Item = Result<WatchBatch, MetaError>> + Send>>;

/// An error returned by a metadata store.
#[cfg_attr(feature = "raft", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MetaError {
    /// The operation requires the leader.
    #[error("not the leader (leader: {leader:?})")]
    NotLeader {
        /// The known leader address, if available.
        leader: Option<String>,
    },
    /// Watch history is unavailable at the requested revision or the watch exceeded its buffer.
    #[error("watch must re-list (history floor: {floor})")]
    Compacted {
        /// The earliest revision accepted for a new watch.
        floor: Revision,
    },
    /// The specified lease is missing, expired, or revoked.
    #[error("lease {0} not found")]
    LeaseNotFound(LeaseId),
    /// A key, prefix, or value exceeds its byte limit.
    #[error("key, prefix, or value exceeds its size limit")]
    TooLarge,
    /// A request argument is invalid.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    /// A retryable availability failure. Retry writes only when safe to repeat.
    #[error("metadata store unavailable: {0}")]
    Unavailable(String),
    /// The storage backend failed.
    #[error("metadata storage failure: {0}")]
    Storage(String),
    /// Access was denied. Retrying the same request with the same authority will not help.
    #[error("metadata permission denied: {0}")]
    PermissionDenied(String),
    /// The current session must register again before it can renew its lease.
    #[error("re-register required")]
    ReRegistrationRequired,
}
