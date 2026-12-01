use std::pin::Pin;

use futures::Stream;
use thiserror::Error;

/// A monotonically increasing metadata revision.
pub type Revision = u64;

/// An identifier for a lease.
pub type LeaseId = u64;

/// A value and its metadata at a particular point in time.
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Compare {
    /// The key is present.
    Exists(Vec<u8>),
    /// The key is absent.
    Missing(Vec<u8>),
    /// The key is present at the given modification revision.
    ModRevision(Vec<u8>, Revision),
    /// The key is present with the given value.
    Value(Vec<u8>, Vec<u8>),
}

/// A mutation in a transaction branch.
#[derive(Debug, Clone, PartialEq, Eq)]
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxnResult {
    /// Whether all comparisons passed and the success branch was selected.
    pub succeeded: bool,
    /// The revision assigned to the transaction.
    pub revision: Revision,
}

/// A revisioned change delivered by a watch.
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

/// A stream of prefix changes or watch failures.
pub type WatchStream = Pin<Box<dyn Stream<Item = Result<WatchEvent, MetaError>> + Send>>;

/// An error returned by a metadata store.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MetaError {
    /// The operation requires the leader.
    #[error("not the leader (leader: {leader:?})")]
    NotLeader {
        /// The known leader address, if available.
        leader: Option<String>,
    },
    /// The requested watch revision is earlier than retained history.
    #[error("watch revision has been compacted (floor: {floor})")]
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
    /// The store is temporarily unable to serve the operation.
    #[error("metadata store unavailable: {0}")]
    Unavailable(String),
    /// The storage backend failed.
    #[error("metadata storage failure: {0}")]
    Storage(String),
}
