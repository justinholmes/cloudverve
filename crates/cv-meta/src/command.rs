use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{Compare, LeaseId, MetaError, Op, Revision};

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
    pub(crate) fn transaction(compares: Vec<Compare>, success: Vec<Op>, failure: Vec<Op>) -> Self {
        if compares
            .iter()
            .any(|compare| matches!(compare, Compare::BeforeDeadline(_)))
        {
            Self::TimedTxn {
                compares,
                success,
                failure,
                // Reserve the largest encoded timestamp. The leader overwrites this value.
                as_of_ms: u64::MAX,
            }
        } else {
            Self::Txn {
                compares,
                success,
                failure,
            }
        }
    }

    pub(crate) fn check_size(&self, limit: usize) -> Result<(), MetaError> {
        let size = postcard::experimental::serialized_size(self)
            .map_err(|error| MetaError::Unavailable(error.to_string()))?;
        if size > limit {
            return Err(MetaError::TooLarge);
        }
        Ok(())
    }

    #[cfg(feature = "raft")]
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MemStore, MetaStore};

    #[test]
    fn preflight_uses_the_complete_raft_encoding() {
        let store = MemStore::new();
        let success = vec![Op::Put {
            key: b"success".to_vec(),
            value: vec![23; 120],
            lease: Some(300),
        }];
        let failure = vec![Op::Delete {
            key: b"failure".to_vec(),
        }];
        for compares in [
            vec![Compare::ModRevision(b"success".to_vec(), 1024)],
            vec![Compare::BeforeDeadline(128)],
        ] {
            let command = Command::transaction(compares.clone(), success.clone(), failure.clone());
            let size = postcard::to_stdvec(&command).unwrap().len();
            assert_eq!(command.check_size(size - 1), Err(MetaError::TooLarge));
            assert_eq!(command.check_size(size), Ok(()));
            assert_eq!(store.preflight_txn(&compares, &success, &failure), Ok(()));
        }
        let oversized = Op::Put {
            key: b"failure".to_vec(),
            value: vec![0; crate::apply::MAX_VALUE_BYTES + 1],
            lease: None,
        };
        assert_eq!(
            store.preflight_txn(&[], &success, &[oversized]),
            Err(MetaError::TooLarge),
        );
    }
}
