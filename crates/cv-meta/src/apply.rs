//! Metadata command semantics shared by the in-memory and persistent stores.

use std::collections::BTreeSet;

use crate::{Compare, KeyValue, LeaseId, MetaError, Op, Revision, TxnResult, WatchEvent};

const MAX_KEY_BYTES: usize = 4096;
const MAX_VALUE_BYTES: usize = 1024 * 1024;

/// A lease's original TTL and its current deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "raft", derive(serde::Serialize, serde::Deserialize))]
pub struct Lease<Deadline> {
    /// The TTL in seconds used to renew the lease.
    pub ttl_s: u32,
    /// The deadline in the issuing backend's time domain.
    pub deadline: Deadline,
}

pub(crate) trait ApplyStorage {
    type Deadline;

    fn get(&self, key: &[u8]) -> Result<Option<KeyValue>, MetaError>;
    fn put(&mut self, entry: KeyValue) -> Result<(), MetaError>;
    fn delete(&mut self, key: &[u8]) -> Result<bool, MetaError>;
    fn prefix_keys(&self, prefix: &[u8]) -> Result<Vec<Vec<u8>>, MetaError>;
    fn leased_keys(&self, ids: &BTreeSet<LeaseId>) -> Result<Vec<Vec<u8>>, MetaError>;

    fn get_lease(&self, id: LeaseId) -> Result<Option<Lease<Self::Deadline>>, MetaError>;
    fn put_lease(&mut self, id: LeaseId, lease: Lease<Self::Deadline>) -> Result<(), MetaError>;
    fn delete_lease(&mut self, id: LeaseId) -> Result<bool, MetaError>;

    fn revision(&self) -> Revision;
    fn set_revision(&mut self, revision: Revision);
    fn floor(&self) -> Revision;
    fn history_revisions(&self) -> u64;
    fn compact_history(&mut self, floor: Revision) -> Result<(), MetaError>;
    fn write_history(
        &mut self,
        revision: Revision,
        events: Vec<WatchEvent>,
    ) -> Result<(), MetaError>;
}

pub(crate) fn retention_floor(revision: Revision, history_revisions: u64) -> Revision {
    let retained = history_revisions.max(1);
    if revision > retained {
        revision - retained + 1
    } else {
        0
    }
}

pub(crate) fn compact(storage: &mut impl ApplyStorage, floor: Revision) -> Result<(), MetaError> {
    let floor = floor.min(storage.revision());
    if floor > storage.floor() {
        storage.compact_history(floor)?;
    }
    Ok(())
}

fn publish(
    storage: &mut impl ApplyStorage,
    revision: Revision,
    events: Vec<WatchEvent>,
) -> Result<Revision, MetaError> {
    if events.is_empty() {
        return Ok(storage.revision());
    }
    storage.set_revision(revision);
    compact(
        storage,
        retention_floor(revision, storage.history_revisions()),
    )?;
    storage.write_history(revision, events)?;
    Ok(revision)
}

pub(crate) fn txn(
    storage: &mut impl ApplyStorage,
    compares: Vec<Compare>,
    success: Vec<Op>,
    failure: Vec<Op>,
) -> Result<TxnResult, MetaError> {
    compares.iter().try_for_each(validate_compare)?;
    success.iter().chain(&failure).try_for_each(validate_op)?;
    let mut succeeded = true;
    for compare in compares {
        if !matches(storage, compare)? {
            succeeded = false;
            break;
        }
    }
    let revision = apply_ops(storage, if succeeded { success } else { failure })?;
    Ok(TxnResult {
        succeeded,
        revision,
    })
}

fn matches(storage: &impl ApplyStorage, compare: Compare) -> Result<bool, MetaError> {
    Ok(match compare {
        Compare::Exists(key) => storage.get(&key)?.is_some(),
        Compare::Missing(key) => storage.get(&key)?.is_none(),
        Compare::ModRevision(key, revision) => {
            storage.get(&key)?.map_or(0, |entry| entry.mod_revision) == revision
        }
        Compare::Value(key, value) => storage.get(&key)?.is_some_and(|entry| entry.value == value),
    })
}

fn apply_ops(storage: &mut impl ApplyStorage, ops: Vec<Op>) -> Result<Revision, MetaError> {
    for op in &ops {
        if let Op::Put {
            lease: Some(id), ..
        } = op
        {
            if storage.get_lease(*id)?.is_none() {
                return Err(MetaError::LeaseNotFound(*id));
            }
        }
    }

    let revision = storage.revision() + 1;
    let mut events = Vec::new();
    for op in ops {
        match op {
            Op::Put { key, value, lease } => {
                let (create_revision, version) =
                    storage.get(&key)?.map_or((revision, 1), |entry| {
                        (entry.create_revision, entry.version + 1)
                    });
                let entry = KeyValue {
                    key,
                    value,
                    create_revision,
                    mod_revision: revision,
                    version,
                    lease,
                };
                storage.put(entry.clone())?;
                events.push(WatchEvent::Put(entry));
            }
            Op::Delete { key } => events.extend(delete(storage, key, revision)?),
            Op::DeletePrefix { prefix } => {
                for key in storage.prefix_keys(&prefix)? {
                    events.extend(delete(storage, key, revision)?);
                }
            }
        }
    }
    publish(storage, revision, events)
}

fn delete(
    storage: &mut impl ApplyStorage,
    key: Vec<u8>,
    revision: Revision,
) -> Result<Option<WatchEvent>, MetaError> {
    Ok(storage.delete(&key)?.then_some(WatchEvent::Delete {
        key,
        mod_revision: revision,
    }))
}

pub(crate) fn lease_grant<S: ApplyStorage>(
    storage: &mut S,
    id: LeaseId,
    ttl_s: u32,
    deadline: impl FnOnce(u32) -> S::Deadline,
) -> Result<LeaseId, MetaError> {
    if !(1..=3600).contains(&ttl_s) {
        return Err(MetaError::InvalidArgument(
            "lease TTL must be within 1..=3600 seconds".into(),
        ));
    }
    if storage.get_lease(id)?.is_some() {
        return Err(MetaError::InvalidArgument(format!(
            "lease {id} already exists"
        )));
    }
    storage.put_lease(
        id,
        Lease {
            ttl_s,
            deadline: deadline(ttl_s),
        },
    )?;
    Ok(id)
}

pub(crate) fn lease_keepalive<S: ApplyStorage>(
    storage: &mut S,
    id: LeaseId,
    deadline: impl FnOnce(u32) -> S::Deadline,
) -> Result<u32, MetaError> {
    let mut lease = storage.get_lease(id)?.ok_or(MetaError::LeaseNotFound(id))?;
    lease.deadline = deadline(lease.ttl_s);
    let ttl_s = lease.ttl_s;
    storage.put_lease(id, lease)?;
    Ok(ttl_s)
}

pub(crate) fn lease_revoke(storage: &mut impl ApplyStorage, id: LeaseId) -> Result<(), MetaError> {
    if !storage.delete_lease(id)? {
        return Err(MetaError::LeaseNotFound(id));
    }
    delete_leased_keys(storage, &BTreeSet::from([id]))
}

pub(crate) fn lease_expire(
    storage: &mut impl ApplyStorage,
    ids: BTreeSet<LeaseId>,
) -> Result<(), MetaError> {
    let mut removed = false;
    for &id in &ids {
        removed |= storage.delete_lease(id)?;
    }
    if removed {
        delete_leased_keys(storage, &ids)?;
    }
    Ok(())
}

fn delete_leased_keys(
    storage: &mut impl ApplyStorage,
    ids: &BTreeSet<LeaseId>,
) -> Result<(), MetaError> {
    let revision = storage.revision() + 1;
    let mut events = Vec::new();
    for key in storage.leased_keys(ids)? {
        events.extend(delete(storage, key, revision)?);
    }
    publish(storage, revision, events)?;
    Ok(())
}

pub(crate) fn validate_prefix(prefix: &[u8]) -> Result<(), MetaError> {
    if prefix.len() > MAX_KEY_BYTES {
        return Err(MetaError::TooLarge);
    }
    Ok(())
}

pub(crate) fn validate_key(key: &[u8]) -> Result<(), MetaError> {
    if key.is_empty() {
        return Err(MetaError::InvalidArgument(
            "key must contain at least one byte".into(),
        ));
    }
    validate_prefix(key)
}

pub(crate) fn validate_value(value: &[u8]) -> Result<(), MetaError> {
    if value.len() > MAX_VALUE_BYTES {
        return Err(MetaError::TooLarge);
    }
    Ok(())
}

fn validate_compare(compare: &Compare) -> Result<(), MetaError> {
    match compare {
        Compare::Exists(key) | Compare::Missing(key) | Compare::ModRevision(key, _) => {
            validate_key(key)
        }
        Compare::Value(key, value) => {
            validate_key(key)?;
            validate_value(value)
        }
    }
}

fn validate_op(op: &Op) -> Result<(), MetaError> {
    match op {
        Op::Put { key, value, .. } => {
            validate_key(key)?;
            validate_value(value)
        }
        Op::Delete { key } => validate_key(key),
        Op::DeletePrefix { prefix } => validate_prefix(prefix),
    }
}
