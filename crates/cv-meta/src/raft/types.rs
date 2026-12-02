use serde::{Deserialize, Serialize};

use crate::{command::Command, LeaseId, MetaError, Revision, TxnResult};

/// A persisted lease with a proposer-assigned deadline in milliseconds since the Unix epoch.
pub type Lease = crate::apply::Lease<u64>;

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
