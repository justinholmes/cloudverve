use thiserror::Error;

use crate::{
    firewall::FirewallPorts,
    model::{ProjectSnapshot, SnapshotDigest},
};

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
    #[error("NAT path busy: another writer holds the path")]
    PathBusy,
    #[error("timed out stopping the NAT allocator worker")]
    AllocatorShutdownTimeout,
    #[error("failed to start the gateway command pipe writer: {0}")]
    PipeWriterSpawn(#[source] std::io::Error),
    #[error("network forwarding quarantined: {0}")]
    Quarantined(String),
    #[error("network journal: {0}")]
    Journal(String),
    #[error("network journal is missing and network.lock has no recognized format version")]
    UnversionedJournalLock,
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

    /// Verify live link ownership, attachment identity and interface indices
    /// against this project snapshot. Backends must provide this to apply policy.
    fn firewall_ports(&self, _topology: &ProjectSnapshot) -> Result<FirewallPorts, NetError> {
        Err(NetError::Kernel(
            "Verified firewall port bindings are unavailable".into(),
        ))
    }

    /// The gateway writer uses the same project scope and single-writer ownership.
    fn gateway(&mut self) -> Result<&mut dyn crate::gateway::GatewayKernel, NetError> {
        Err(NetError::Kernel(
            "project gateway writer is unavailable".into(),
        ))
    }
}
