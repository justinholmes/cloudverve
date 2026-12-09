use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{Compare, LeaseId, MetaError, Op, Revision};

/// Verified authority for one lease and all of its attached keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseScope {
    pub id: LeaseId,
    pub owner: Vec<u8>,
    /// Component scopes contain prefixes. Principal-owned leases contain exact keys.
    pub prefixes: Vec<Vec<u8>>,
}

impl LeaseScope {
    pub fn covers_key(&self, key: &[u8]) -> bool {
        self.owner == key
            || self.prefixes.iter().any(|allowed| {
                if self.owner.starts_with(b"/meta/lease-owners/principal/") {
                    allowed == key
                } else {
                    key.starts_with(allowed)
                }
            })
    }
}

/// A metadata operation to apply once it has been committed by Raft.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Command {
    /// Evaluate the comparisons and apply the selected branch at one revision.
    Txn {
        #[serde(deserialize_with = "decode_records")]
        compares: Vec<Compare>,
        #[serde(deserialize_with = "decode_records")]
        success: Vec<Op>,
        #[serde(deserialize_with = "decode_records")]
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
        #[serde(deserialize_with = "decode_records")]
        compares: Vec<Compare>,
        #[serde(deserialize_with = "decode_records")]
        success: Vec<Op>,
        #[serde(deserialize_with = "decode_records")]
        failure: Vec<Op>,
        as_of_ms: u64,
    },
    /// Apply a verified client operation only while its authorization is current.
    Authorized {
        #[serde(deserialize_with = "decode_authorized_command")]
        command: Box<Command>,
        compares: Vec<Compare>,
        members: Vec<(u64, String)>,
        expires_ms: u64,
        as_of_ms: u64,
        lease_scopes: Vec<LeaseScope>,
        lease_owner: Option<(LeaseId, Vec<u8>)>,
    },
}

/// Postcard discriminant for the recursive, server-owned authorization envelope.
#[cfg(feature = "raft")]
pub const AUTHORIZED_COMMAND_TAG: u32 = 11;

thread_local! {
    static FORWARD_RECORDS: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Bounds the aggregate record count during the synchronous Forward decode.
pub fn with_forward_decode_budget<T>(decode: impl FnOnce() -> T) -> T {
    const MAX_FORWARD_RECORDS: usize = 4096;
    struct Reset(Option<usize>);
    impl Drop for Reset {
        fn drop(&mut self) {
            FORWARD_RECORDS.set(self.0);
        }
    }
    let _reset = Reset(FORWARD_RECORDS.replace(Some(MAX_FORWARD_RECORDS)));
    decode()
}

fn decode_authorized_command<'de, D>(decoder: D) -> Result<Box<Command>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error;

    thread_local! {
        static IN_ENVELOPE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    if FORWARD_RECORDS.get().is_some() || IN_ENVELOPE.replace(true) {
        return Err(D::Error::custom("unexpected authorization envelope"));
    }
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            IN_ENVELOPE.set(false);
        }
    }
    let _reset = Reset;
    Box::<Command>::deserialize(decoder)
}

pub(crate) fn decode_records<'de, D, T>(decoder: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    use serde::de::{Error, SeqAccess, Visitor};

    struct Records<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for Records<T> {
        type Value = Vec<T>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a sequence within the Forward record budget")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut input: A) -> Result<Vec<T>, A::Error> {
            let limit = FORWARD_RECORDS.get().expect("Forward decoder budget");
            if input.size_hint().is_some_and(|size| size > limit) {
                return Err(A::Error::custom("Forward record budget exceeded"));
            }
            let mut records = Vec::with_capacity(input.size_hint().unwrap_or_default());
            while let Some(record) = input.next_element()? {
                let remaining = FORWARD_RECORDS.get().expect("Forward decoder budget");
                let remaining = remaining
                    .checked_sub(1)
                    .ok_or_else(|| A::Error::custom("Forward record budget exceeded"))?;
                FORWARD_RECORDS.set(Some(remaining));
                records.push(record);
            }
            Ok(records)
        }
    }

    if FORWARD_RECORDS.get().is_some() {
        decoder.deserialize_seq(Records(std::marker::PhantomData))
    } else {
        Vec::deserialize(decoder)
    }
}

impl Command {
    pub fn transaction(compares: Vec<Compare>, success: Vec<Op>, failure: Vec<Op>) -> Self {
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

    pub fn check_size(&self, limit: usize) -> Result<(), MetaError> {
        let size = postcard::experimental::serialized_size(self)
            .map_err(|error| MetaError::Unavailable(error.to_string()))?;
        if size > limit {
            return Err(MetaError::TooLarge);
        }
        Ok(())
    }

    #[cfg(feature = "raft")]
    pub fn validate_client(&self) -> Result<(), MetaError> {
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
            Self::Authorized { .. } => "Authorized",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MemStore, MetaStore};

    #[test]
    fn principal_lease_scope_does_not_include_neighboring_keys() {
        let scope = LeaseScope {
            id: 1,
            owner: b"/meta/lease-owners/principal/example/1".to_vec(),
            prefixes: vec![b"/kms/platform-locks/project-a".to_vec()],
        };
        assert!(scope.covers_key(&scope.owner));
        assert!(scope.covers_key(b"/kms/platform-locks/project-a"));
        assert!(!scope.covers_key(b"/kms/platform-locks/project-ab"));
    }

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
