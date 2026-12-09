//! DRBD 9 resource files and Linux NVMe target configuration.

pub mod apply;
pub mod drbd;
pub mod nvmet;
mod state;

use std::{io, path::PathBuf};

#[cfg(test)]
#[path = "../tests/storage.rs"]
mod tests;

pub use apply::{
    apply, apply_node, verify_export, verify_export_until, verify_fence, verify_fence_until,
    AppliedFence, ApplyOperation, ApplyReport, DeletionFence, ExportEvidence, NamespaceEvidence,
    NodeApply, SecretSource,
};
pub use drbd::{
    DrbdBacking, DrbdCredentialRef, DrbdNode, DrbdPeer, DrbdResource, DrbdRole, DrbdVolume,
    OnNoQuorum, Protocol, Quorum,
};
pub use nvmet::{
    AdrFam, AnaState, Geometry, HostNqn, Namespace, NamespaceBacking, NvmetConfig, Port, SecretRef,
    Subsystem, TrType,
};

/// Validation and configfs reconciliation failures.
#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("storage apply deadline elapsed")]
    Deadline,
    #[error("invalid storage configuration: {0}")]
    Invalid(&'static str),
    #[error("shared configfs object cannot be changed: {0:?}")]
    Shared(PathBuf),
    #[error("subsystem already exists without a matching ownership record: {0}")]
    UnownedSubsystem(String),
    #[error("fence generation regressed for {0}")]
    StaleGeneration(String),
    #[error(
        "fence generation is already assigned to a different, unknown, or retired ACL for {0}"
    )]
    FencingGenerationReuse(String),
    #[error("replacement ACL requires a completed empty-ACL fence for {0}")]
    FenceRequired(String),
    #[error("durable nvmet fence and kernel postconditions could not be verified")]
    UnverifiedFence,
    #[error("another nvmet apply holds the state directory lock")]
    Busy,
    #[error("cannot access nvmet state at {path:?}: {source}")]
    State {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("storage authentication credential is unavailable or invalid")]
    Secret,
    #[error("cannot {action} {path:?}: {source}")]
    ConfigFs {
        action: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

fn valid_name(name: &str, max_len: usize) -> bool {
    !name.is_empty()
        && name.len() <= max_len
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}
