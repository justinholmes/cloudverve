//! Restore firewall operation records with their replay receipts and expiry indexes.

use std::collections::BTreeMap;

use crate::{
    expiry::{index_key, index_put, EXPIRY_PREFIX, IDEM_PREFIX},
    idempotency::{receipt_key, receipt_prefix, Record},
};

use super::*;

pub fn is_api_restore_key(key: &[u8]) -> bool {
    [OPERATION_PREFIX, IDEM_PREFIX, EXPIRY_PREFIX]
        .iter()
        .any(|prefix| key.starts_with(prefix))
}

struct Bundle {
    record: OperationRecord,
    ops: Vec<Op>,
    compares: Vec<Compare>,
    latest_receipt_expiry: u64,
}

/// Validate the checkpoint's API records. Derive indexes from the validated
/// records, rather than letting checkpoint bytes choose which keys to expire.
/// New records and indexes share a replay transaction. An intact receipt
/// already in the snapshot is compared at commit and keeps its original revision.
pub async fn firewall_restore_batches(
    store: &(impl MetaStore + ?Sized),
    records: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
) -> Result<Vec<MutationPlan<()>>, ApiError> {
    let now = unix_ms(SystemTime::now())?;
    let mut operations = BTreeMap::new();
    let mut receipts = Vec::new();
    let mut indexes = BTreeMap::new();
    for (key, value) in records {
        if key.starts_with(OPERATION_PREFIX) {
            let value = value.ok_or_else(invalid_restore)?;
            let record = OperationRecord::decode(&value)?;
            let target = record
                .target
                .as_deref()
                .and_then(|name| ResourceName::parse(name).ok());
            let name =
                ResourceName::parse(&record.operation.name).map_err(|_| invalid_restore())?;
            if name.kind() != ResourceKind::Operation
                || !target.is_some_and(|target| {
                    target.kind() == ResourceKind::Firewall && target.project() == name.project()
                })
                || record.submitter.as_ref().is_none_or(String::is_empty)
                || record.firewall_mutation.is_none()
                || record
                    .firewall_origin
                    .as_ref()
                    .is_some_and(|origin| origin.resource_uid.is_nil())
                || (record.operation.is_done()
                    && record
                        .expires_at_ms
                        .is_none_or(|expires| expires < record.replay_until_ms))
                || (!record.operation.is_done() && record.expires_at_ms.is_some())
                || originated_firewall_id(
                    name.as_str()
                        .rsplit('/')
                        .next()
                        .ok_or_else(invalid_restore)?,
                ) != record.firewall_origin.is_some()
                || operation_key(name.as_str())? != key
            {
                return Err(invalid_restore());
            }
            let mut ops = Vec::new();
            if let Some(expires) = record.expires_at_ms {
                let index = index_put(expires, &key)?;
                ops.push(index);
            }
            ops.push(put(key, value));
            operations.insert(
                name.as_str().to_owned(),
                Bundle {
                    record,
                    ops,
                    compares: Vec::new(),
                    latest_receipt_expiry: 0,
                },
            );
        } else if key.starts_with(IDEM_PREFIX) {
            receipts.push((key, value.ok_or_else(invalid_restore)?));
        } else if key.starts_with(EXPIRY_PREFIX) {
            if let Some(value) = value {
                indexes.insert(key, value);
            }
        } else {
            return Err(invalid_restore());
        }
    }
    for (key, value) in receipts {
        let receipt: Record<Operation> =
            serde_json::from_slice(&value).map_err(|_| invalid_restore())?;
        let bundle = operations
            .get_mut(&receipt.result.name)
            .ok_or_else(invalid_restore)?;
        if !receipt_key_matches(&bundle.record, &key)?
            || receipt.expires_at > bundle.record.replay_until_ms
        {
            return Err(invalid_restore());
        }
        bundle.latest_receipt_expiry = bundle.latest_receipt_expiry.max(receipt.expires_at);
        let expiry_key = index_key(receipt.expires_at, &key)?;
        check_index(&mut indexes, &expiry_key, &key)?;
        let existing = store.get(&key).await?;
        if let Some(existing) = &existing {
            if existing.value == value {
                if let Some(index) = store.get(&expiry_key).await? {
                    if paired(existing, &index) {
                        bundle
                            .compares
                            .extend([revision(existing), revision(&index)]);
                        continue;
                    }
                }
            } else {
                let prior: Record<Operation> = decode_receipt(existing)?;
                if prior.expires_at > now {
                    return Err(invalid_restore());
                }
            }
        }
        bundle.compares.push(
            existing
                .as_ref()
                .map_or_else(|| Compare::Missing(key.clone()), revision),
        );
        bundle.ops.push(index_put(receipt.expires_at, &key)?);
        bundle.ops.push(put(key, value));
    }
    for bundle in operations.values_mut() {
        let deadline = bundle.record.replay_until_ms;
        if deadline > now && bundle.latest_receipt_expiry < deadline {
            let (receipt, index) = find_snapshot_receipt(store, &bundle.record)
                .await?
                .ok_or_else(invalid_restore)?;
            check_index(&mut indexes, &index.key, &receipt.key)?;
            bundle
                .compares
                .extend([revision(&receipt), revision(&index)]);
        }
        for op in &bundle.ops {
            if let Op::Put { key, value, .. } = op {
                check_index(&mut indexes, key, value)?;
            }
        }
    }
    // An obsolete expiry entry may be omitted from the checkpoint. Every live
    // index it does provide must belong to a validated restored record.
    if !indexes.is_empty() {
        return Err(invalid_restore());
    }
    Ok(operations
        .into_values()
        .map(|bundle| MutationPlan {
            compares: bundle.compares,
            ops: bundle.ops,
            result: (),
        })
        .collect())
}

async fn find_snapshot_receipt(
    store: &(impl MetaStore + ?Sized),
    operation: &OperationRecord,
) -> Result<Option<(KeyValue, KeyValue)>, ApiError> {
    let (submitter, permission) = receipt_scope(operation)?;
    let deadline = operation.replay_until_ms;
    let scope = receipt_prefix(submitter, permission);
    let prefix = index_key(deadline, scope.as_bytes())?;
    const PAGE_SIZE: usize = 32;
    let mut after = None;
    loop {
        let (page, _) = store
            .range_after(&prefix, after.as_deref(), PAGE_SIZE)
            .await?;
        for index in &page {
            if !index.value.starts_with(scope.as_bytes())
                || index.key != index_key(deadline, &index.value)?
                || !receipt_key_matches(operation, &index.value)?
            {
                continue;
            }
            let Some(existing) = store.get(&index.value).await? else {
                continue;
            };
            if paired(&existing, index) {
                let receipt = decode_receipt(&existing)?;
                if receipt.expires_at == deadline && receipt.result.name == operation.operation.name
                {
                    return Ok(Some((existing, index.clone())));
                }
            }
        }
        if page.len() < PAGE_SIZE {
            return Ok(None);
        }
        after = page.last().map(|entry| entry.key.clone());
    }
}

fn receipt_scope(operation: &OperationRecord) -> Result<(&str, &'static str), ApiError> {
    let submitter = operation.submitter.as_deref().ok_or_else(invalid_restore)?;
    let permission = match operation.firewall_mutation.ok_or_else(invalid_restore)? {
        FirewallMutationKind::Create => "compute:firewalls.create",
        FirewallMutationKind::Update => "compute:firewalls.update",
        FirewallMutationKind::Delete => "compute:firewalls.delete",
    };
    Ok((submitter, permission))
}

fn receipt_key_matches(operation: &OperationRecord, key: &[u8]) -> Result<bool, ApiError> {
    let (submitter, permission) = receipt_scope(operation)?;
    let request_id = std::str::from_utf8(key)
        .ok()
        .and_then(|key| key.rsplit('/').next())
        .and_then(|id| id.parse::<Uuid>().ok());
    Ok(request_id.is_some_and(|id| receipt_key(submitter, permission, id) == key))
}

fn decode_receipt(entry: &KeyValue) -> Result<Record<Operation>, ApiError> {
    serde_json::from_slice(&entry.value).map_err(|_| invalid_restore())
}

fn paired(receipt: &KeyValue, index: &KeyValue) -> bool {
    receipt.lease.is_none()
        && index.lease.is_none()
        && receipt.mod_revision == index.mod_revision
        && index.value == receipt.key
}

fn revision(entry: &KeyValue) -> Compare {
    Compare::ModRevision(entry.key.clone(), entry.mod_revision)
}

fn check_index(
    indexes: &mut BTreeMap<Vec<u8>, Vec<u8>>,
    key: &[u8],
    value: &[u8],
) -> Result<(), ApiError> {
    if indexes.remove(key).is_some_and(|index| index != value) {
        return Err(invalid_restore());
    }
    Ok(())
}

fn invalid_restore() -> ApiError {
    ApiError::InvalidArgument("Invalid firewall operation restore records".into())
}
