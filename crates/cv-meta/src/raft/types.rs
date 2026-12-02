use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{Compare, LeaseId, MetaError, Op, Revision, TxnResult};

/// A persisted lease with a proposer-assigned deadline in milliseconds since the Unix epoch.
pub type Lease = crate::apply::Lease<u64>;

/// A metadata operation to apply once it has been committed by Raft.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Command {
    /// Evaluate the comparisons and apply the selected branch at one revision.
    Txn {
        compares: Vec<Compare>,
        success: Vec<Op>,
        failure: Vec<Op>,
    },
    /// Insert or replace one key.
    Put {
        key: Vec<u8>,
        value: Vec<u8>,
        lease: Option<LeaseId>,
    },
    /// Delete an exact key.
    Delete { key: Vec<u8> },
    /// Grant a lease with the given ID, original TTL, and deadline in epoch milliseconds.
    ///
    /// Proposers allocate fresh IDs so a pending expiry cannot remove a different lease.
    LeaseGrant {
        id: LeaseId,
        ttl_s: u32,
        deadline: u64,
    },
    /// Renew a lease to the greater of its current and proposed deadlines in epoch milliseconds.
    ///
    /// A leader change that resets deadlines requires a separate command.
    LeaseKeepalive { id: LeaseId, deadline: u64 },
    /// Remove one lease and delete its attached keys.
    LeaseRevoke { id: LeaseId },
    /// Remove due leases and delete their attached keys at one revision.
    LeaseExpire { ids: Vec<LeaseId>, as_of_ms: u64 },
    /// Advance the oldest retained watch revision.
    Compact { floor: Revision },
    /// Extend existing leases to at least this deadline in epoch milliseconds.
    LeaseResetDeadlines { ids: Vec<LeaseId>, deadline: u64 },
    /// Renew one lease when the comparison passes at apply time.
    LeaseKeepaliveIf {
        id: LeaseId,
        compare: Compare,
        renewed_at_ms: u64,
    },
    /// A transaction with the leader's sampled wall time, applied identically on every replica.
    TimedTxn {
        compares: Vec<Compare>,
        success: Vec<Op>,
        failure: Vec<Op>,
        as_of_ms: u64,
    },
}

impl Command {
    pub(crate) fn validate_client(&self) -> Result<(), MetaError> {
        match self {
            Self::Txn { .. }
            | Self::TimedTxn { .. }
            | Self::Put { .. }
            | Self::Delete { .. }
            | Self::LeaseGrant { .. }
            | Self::LeaseKeepalive { .. }
            | Self::LeaseRevoke { .. } => Ok(()),
            Self::LeaseKeepaliveIf { compare, .. } => crate::apply::validate_compare(compare),
            _ => Err(MetaError::InvalidArgument(format!(
                "{self} is an internal Raft command"
            ))),
        }
    }
}

impl fmt::Display for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Txn { .. } => "Txn",
            Self::TimedTxn { .. } => "TimedTxn",
            Self::Put { .. } => "Put",
            Self::Delete { .. } => "Delete",
            Self::LeaseGrant { .. } => "LeaseGrant",
            Self::LeaseKeepalive { .. } => "LeaseKeepalive",
            Self::LeaseRevoke { .. } => "LeaseRevoke",
            Self::LeaseExpire { .. } => "LeaseExpire",
            Self::Compact { .. } => "Compact",
            Self::LeaseResetDeadlines { .. } => "LeaseResetDeadlines",
            Self::LeaseKeepaliveIf { .. } => "LeaseKeepaliveIf",
        })
    }
}

/// The successful response to a committed metadata command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommandResponse {
    /// The current revision after a put or delete.
    Revision(Revision),
    /// The branch and current revision after a transaction.
    Txn(TxnResult),
    /// The ID of the newly granted lease.
    LeaseGranted(LeaseId),
    /// The renewed lease's TTL in seconds.
    LeaseKeptAlive(u32),
    /// A command or Raft entry with no response data.
    Done,
    /// The renewed lease's TTL, if the comparison passed.
    ConditionalLeaseKeptAlive(Option<u32>),
}

/// An applied response or an application-level rejection of a committed command.
pub type CommandResult = Result<CommandResponse, MetaError>;

/// Operator-assigned endpoint and fabric identity for a Raft member.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(test, derive(Default))]
pub struct MemberNode {
    /// Advertised host and port.
    pub addr: String,
    /// Expected certificate node ID.
    pub node_id: String,
}

#[cfg(not(all(feature = "sim", tokio_unstable)))]
openraft::declare_raft_types!(
    /// OpenRaft configuration for the metadata service.
    pub TypeConfig: D = Command, R = CommandResult, Node = MemberNode
);

#[cfg(all(feature = "sim", tokio_unstable))]
openraft::declare_raft_types!(
    /// OpenRaft configuration for the metadata service with simulation hooks.
    pub TypeConfig: D = Command, R = CommandResult, Node = MemberNode, AsyncRuntime = super::sim_runtime::Runtime
);
