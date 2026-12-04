//! Metadata command semantics shared by the in-memory and persistent stores.

use std::collections::BTreeSet;

use crate::{Compare, KeyValue, LeaseId, MetaError, Op, Revision, TxnResult, WatchEvent};

pub const MAX_KEY_BYTES: usize = 4096;
pub const MAX_VALUE_BYTES: usize = 1024 * 1024;

/// A lease's original TTL and its current deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "raft", derive(serde::Serialize, serde::Deserialize))]
pub struct Lease<Deadline> {
    /// The TTL in seconds used to renew the lease.
    pub ttl_s: u32,
    /// The deadline in the issuing backend's time domain.
    pub deadline: Deadline,
}

pub trait ApplyStorage {
    type Deadline: Ord;

    fn get(&self, key: &[u8]) -> Result<Option<KeyValue>, MetaError>;
    fn put(&mut self, entry: KeyValue, previous_lease: Option<LeaseId>) -> Result<(), MetaError>;
    fn delete(&mut self, key: &[u8]) -> Result<bool, MetaError>;
    fn prefix_keys(&self, prefix: &[u8]) -> Result<Vec<Vec<u8>>, MetaError>;
    fn leased_keys(&self, ids: &BTreeSet<LeaseId>) -> Result<Vec<Vec<u8>>, MetaError>;

    fn get_lease(&self, id: LeaseId) -> Result<Option<Lease<Self::Deadline>>, MetaError>;
    fn put_lease(&mut self, id: LeaseId, lease: Lease<Self::Deadline>) -> Result<(), MetaError>;
    fn delete_lease(&mut self, id: LeaseId) -> Result<bool, MetaError>;

    fn revision(&self) -> Revision;
    fn set_revision(&mut self, revision: Revision);
    fn floor(&self) -> Revision;
    fn compact_history(&mut self, floor: Revision) -> Result<(), MetaError>;
    fn write_history(
        &mut self,
        revision: Revision,
        events: Vec<WatchEvent>,
    ) -> Result<(), MetaError>;
}

pub fn compact(storage: &mut impl ApplyStorage, floor: Revision) -> Result<(), MetaError> {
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
    storage.write_history(revision, events)?;
    Ok(revision)
}

pub fn txn(
    storage: &mut impl ApplyStorage,
    compares: Vec<Compare>,
    success: Vec<Op>,
    failure: Vec<Op>,
    as_of_ms: u64,
) -> Result<TxnResult, MetaError> {
    validate_txn(&compares, &success, &failure)?;
    let deadline_elapsed = compares.iter().any(
        |compare| matches!(compare, Compare::BeforeDeadline(deadline) if as_of_ms >= *deadline),
    );
    let mut succeeded = !deadline_elapsed;
    for compare in compares {
        if !succeeded || !matches(storage, compare, as_of_ms)? {
            succeeded = false;
            break;
        }
    }
    let revision = apply_ops(storage, if succeeded { success } else { failure })?;
    Ok(TxnResult {
        succeeded,
        deadline_elapsed,
        revision,
    })
}

pub fn validate_txn(compares: &[Compare], success: &[Op], failure: &[Op]) -> Result<(), MetaError> {
    compares.iter().try_for_each(validate_compare)?;
    success.iter().chain(failure).try_for_each(validate_op)
}

fn matches(
    storage: &impl ApplyStorage,
    compare: Compare,
    as_of_ms: u64,
) -> Result<bool, MetaError> {
    Ok(match compare {
        Compare::Exists(key) => storage.get(&key)?.is_some(),
        Compare::Missing(key) => storage.get(&key)?.is_none(),
        Compare::ModRevision(key, revision) => {
            storage.get(&key)?.map_or(0, |entry| entry.mod_revision) == revision
        }
        Compare::Value(key, value) => storage.get(&key)?.is_some_and(|entry| entry.value == value),
        Compare::BeforeDeadline(deadline) => as_of_ms < deadline,
        Compare::All(compares) => {
            for compare in compares {
                if !matches(storage, compare, as_of_ms)? {
                    return Ok(false);
                }
            }
            true
        }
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
                let (create_revision, version, previous_lease) =
                    storage.get(&key)?.map_or((revision, 1, None), |entry| {
                        (entry.create_revision, entry.version + 1, entry.lease)
                    });
                let entry = KeyValue {
                    key,
                    value,
                    create_revision,
                    mod_revision: revision,
                    version,
                    lease,
                };
                storage.put(entry.clone(), previous_lease)?;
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

pub fn validate_ttl(ttl_s: u32) -> Result<(), MetaError> {
    if !(1..=3600).contains(&ttl_s) {
        return Err(MetaError::InvalidArgument(
            "lease TTL must be within 1..=3600 seconds".into(),
        ));
    }
    Ok(())
}

pub fn lease_grant<S: ApplyStorage>(
    storage: &mut S,
    id: LeaseId,
    ttl_s: u32,
    deadline: impl FnOnce(u32) -> S::Deadline,
) -> Result<LeaseId, MetaError> {
    validate_ttl(ttl_s)?;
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

pub fn lease_keepalive<S: ApplyStorage>(
    storage: &mut S,
    id: LeaseId,
    deadline: impl FnOnce(u32) -> S::Deadline,
) -> Result<u32, MetaError> {
    let mut lease = storage.get_lease(id)?.ok_or(MetaError::LeaseNotFound(id))?;
    let ttl_s = lease.ttl_s;
    lease.deadline = lease.deadline.max(deadline(ttl_s));
    storage.put_lease(id, lease)?;
    Ok(ttl_s)
}

pub fn lease_keepalive_if<S: ApplyStorage>(
    storage: &mut S,
    id: LeaseId,
    compare: Compare,
    as_of_ms: u64,
    deadline: impl FnOnce(u32) -> S::Deadline,
) -> Result<Option<u32>, MetaError> {
    validate_compare(&compare)?;
    if !matches(storage, compare, as_of_ms)? {
        return Ok(None);
    }
    lease_keepalive(storage, id, deadline).map(Some)
}

#[cfg(feature = "raft")]
pub fn lease_reset_deadlines<S: ApplyStorage>(
    storage: &mut S,
    ids: Vec<LeaseId>,
    deadline: S::Deadline,
) -> Result<(), MetaError>
where
    S::Deadline: Copy,
{
    for id in ids {
        if let Some(mut lease) = storage.get_lease(id)? {
            if lease.deadline < deadline {
                lease.deadline = deadline;
                storage.put_lease(id, lease)?;
            }
        }
    }
    Ok(())
}

pub fn lease_revoke(storage: &mut impl ApplyStorage, id: LeaseId) -> Result<(), MetaError> {
    if !storage.delete_lease(id)? {
        return Err(MetaError::LeaseNotFound(id));
    }
    delete_leased_keys(storage, &BTreeSet::from([id]))
}

pub fn lease_expire<S: ApplyStorage>(
    storage: &mut S,
    ids: BTreeSet<LeaseId>,
    as_of: S::Deadline,
) -> Result<(), MetaError> {
    let mut expired = BTreeSet::new();
    for id in ids {
        if storage
            .get_lease(id)?
            .is_some_and(|lease| lease.deadline <= as_of)
        {
            storage.delete_lease(id)?;
            expired.insert(id);
        }
    }
    if !expired.is_empty() {
        delete_leased_keys(storage, &expired)?;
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

pub fn validate_prefix(prefix: &[u8]) -> Result<(), MetaError> {
    if prefix.len() > MAX_KEY_BYTES {
        return Err(MetaError::TooLarge);
    }
    Ok(())
}

pub fn validate_key(key: &[u8]) -> Result<(), MetaError> {
    if key.is_empty() {
        return Err(MetaError::InvalidArgument(
            "key must contain at least one byte".into(),
        ));
    }
    validate_prefix(key)
}

pub fn validate_value(value: &[u8]) -> Result<(), MetaError> {
    if value.len() > MAX_VALUE_BYTES {
        return Err(MetaError::TooLarge);
    }
    Ok(())
}

pub fn validate_compare(compare: &Compare) -> Result<(), MetaError> {
    match compare {
        Compare::BeforeDeadline(_) => Ok(()),
        Compare::All(compares) => {
            for compare in compares {
                if matches!(compare, Compare::All(_) | Compare::BeforeDeadline(_)) {
                    return Err(MetaError::InvalidArgument(
                        "invalid conjunctive comparison".into(),
                    ));
                }
                validate_compare(compare)?;
            }
            Ok(())
        }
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
