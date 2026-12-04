use thiserror::Error;

use crate::model::SnapshotDigest;

#[derive(Debug, Error)]
pub enum NetError {
    #[error("{0}")]
    InvalidArgument(String),
    #[error("{0}")]
    Stale(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Pending(String),
    #[error("network journal: {0}")]
    Journal(String),
    #[error("network forwarding quarantined: {0}")]
    Quarantined(String),
    #[error("network kernel operation failed: {0}")]
    Kernel(String),
}

impl NetError {
    pub(crate) fn journal(error: impl std::fmt::Display) -> Self {
        Self::Journal(error.to_string())
    }
}

/// Ordered commands for one atomic nftables transaction.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct KernelBatch {
    pub commands: Vec<serde_json::Value>,
}

impl KernelBatch {
    pub fn extend(&mut self, batch: Self) {
        self.commands.extend(batch.commands);
    }
}

/// Project-scoped access to kernel state. Production handles belong to the single host writer.
pub trait ProjectKernel {
    /// Commits the complete batch atomically.
    fn commit(&mut self, batch: KernelBatch) -> Result<(), NetError>;
    fn active_policy(&self) -> Result<Option<(u64, SnapshotDigest)>, NetError>;
    fn conntrack_zone(&self) -> Result<u16, NetError>;
}
