//! Ordered expiry index and lease-elected cleanup for API records.

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use cv_meta::{Compare, KeyValue, LeaseId, MetaError, MetaStore, Op, Revision};
use tokio::time::{interval, timeout, MissedTickBehavior};

use crate::ApiError;

pub(crate) const EXPIRY_PREFIX: &[u8] = b"/api/expiry/";
pub(crate) const IDEM_PREFIX: &[u8] = b"/api/idem/";
pub(crate) const OPERATION_PREFIX: &[u8] = b"/api/operations/";
pub(crate) const LOCK_KEY: &[u8] = b"/api/locks/sweeper";
const LOCK_TTL: u32 = 30;
const INTERVAL: Duration = Duration::from_secs(10);

pub(crate) fn unix_ms(now: SystemTime) -> Result<u64, ApiError> {
    now.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
        .ok_or_else(|| ApiError::Internal("Invalid API clock".into()))
}

pub(crate) fn deadline(now: SystemTime, ttl: Duration) -> Result<u64, ApiError> {
    let expires = now
        .checked_add(ttl)
        .ok_or_else(|| ApiError::Internal("Invalid API expiry deadline".into()))?;
    unix_ms(expires)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    out
}

pub(crate) fn index_key(expires: u64, record: &[u8]) -> Result<Vec<u8>, ApiError> {
    let kind = if record.starts_with(IDEM_PREFIX) {
        "idem"
    } else if record.starts_with(OPERATION_PREFIX) {
        "operation"
    } else {
        return Err(ApiError::Internal("Invalid expiry record key".into()));
    };
    Ok(format!("/api/expiry/{expires:020}/{kind}/{}", hex(record)).into_bytes())
}

pub(crate) fn put(key: Vec<u8>, value: Vec<u8>) -> Op {
    Op::Put {
        key,
        value,
        lease: None,
    }
}

pub(crate) fn index_put(expires: u64, record: &[u8]) -> Result<Op, ApiError> {
    Ok(put(index_key(expires, record)?, record.to_vec()))
}

fn index_deadline(index: &KeyValue) -> Result<u64, ApiError> {
    let invalid = || ApiError::Internal("Invalid expiry index".into());
    let suffix = index.key.strip_prefix(EXPIRY_PREFIX).ok_or_else(invalid)?;
    let digits = suffix.get(..20).ok_or_else(invalid)?;
    let expires = std::str::from_utf8(digits)
        .ok()
        .and_then(|digits| digits.parse().ok())
        .ok_or_else(invalid)?;
    if index.key != index_key(expires, &index.value)? {
        return Err(invalid());
    }
    Ok(expires)
}

/// Elects one cleanup worker through MetaStore. Call `run` from the service runtime.
pub struct Sweeper<S: ?Sized> {
    store: Arc<S>,
}

impl<S: MetaStore + ?Sized> Sweeper<S> {
    pub fn new(store: Arc<S>) -> Self {
        Self { store }
    }

    pub async fn try_acquire(&self) -> Result<Option<SweepLease<S>>, ApiError> {
        if self.store.get(LOCK_KEY).await?.is_some() {
            return Ok(None);
        }
        let id = self.store.lease_grant(LOCK_TTL).await?;
        let key = LOCK_KEY.to_vec();
        let result = self
            .store
            .txn(
                vec![Compare::Missing(key.clone())],
                vec![Op::Put {
                    key,
                    value: vec![],
                    lease: Some(id),
                }],
                vec![],
            )
            .await;
        if let Ok(committed) = &result {
            if committed.succeeded {
                return Ok(Some(SweepLease {
                    store: self.store.clone(),
                    id,
                    revision: committed.revision,
                }));
            }
        }
        let _ = self.store.lease_revoke(id).await;
        result?;
        Ok(None)
    }

    /// Acquires the cleanup lock for one batch. Returns zero when another worker holds it.
    pub async fn sweep_once(&self, now: SystemTime, batch: usize) -> Result<usize, ApiError> {
        let Some(lease) = self.try_acquire().await? else {
            return Ok(0);
        };
        let result = lease.sweep_once(now, batch).await;
        let released = lease.release().await;
        result.and_then(|count| released.map(|()| count))
    }

    /// Periodically sweeps bounded batches, retrying election after lease loss.
    pub async fn run(&self, batch: usize) -> Result<(), ApiError> {
        let mut ticks = interval(INTERVAL);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut lease = None;
        loop {
            ticks.tick().await;
            let step = timeout(INTERVAL, async {
                if lease.is_none() {
                    lease = self.try_acquire().await?;
                }
                if let Some(owner) = &lease {
                    owner.store.lease_keepalive(owner.id).await?;
                    owner.sweep_once(SystemTime::now(), batch).await?;
                }
                Ok::<_, ApiError>(())
            })
            .await;
            match step {
                Ok(Ok(())) => {}
                failure => {
                    if let Some(owner) = lease.take() {
                        let _ = timeout(INTERVAL, owner.release()).await;
                    }
                    if let Ok(Err(error)) = failure {
                        if !matches!(error, ApiError::Unavailable(_)) {
                            return Err(error);
                        }
                    }
                }
            }
        }
    }
}

/// A granted lease with a fencing revision checked by every deletion transaction.
pub struct SweepLease<S: ?Sized> {
    store: Arc<S>,
    id: LeaseId,
    revision: Revision,
}

impl<S: MetaStore + ?Sized> SweepLease<S> {
    /// Requires that this lease still owns the lock when a transaction commits.
    pub fn fence(&self) -> Compare {
        Compare::ModRevision(LOCK_KEY.to_vec(), self.revision)
    }

    pub async fn release(self) -> Result<(), ApiError> {
        match self.store.lease_revoke(self.id).await {
            Ok(()) | Err(MetaError::LeaseNotFound(_)) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// Deletes the oldest expired record/index pairs from one bounded scan.
    pub async fn sweep_once(&self, now: SystemTime, batch: usize) -> Result<usize, ApiError> {
        self.check_lock().await?;
        let now = unix_ms(now)?;
        let (entries, _) = self.store.range(EXPIRY_PREFIX, batch).await?;
        let mut removed = 0;
        for index in entries {
            if index_deadline(&index)? > now {
                break;
            }
            let key = index.value;
            let record = self.store.get(&key).await?;
            let revision = record.as_ref().map_or(0, |entry| entry.mod_revision);
            let compares = vec![
                self.fence(),
                Compare::ModRevision(index.key.clone(), index.mod_revision),
                Compare::ModRevision(key.clone(), revision),
            ];
            let mut ops = vec![Op::Delete { key: index.key }];
            // Record and index are always written together. A stale index can
            // be removed while a newer incarnation remains intact.
            if revision == index.mod_revision {
                ops.push(Op::Delete { key });
            }
            if self.store.txn(compares, ops, vec![]).await?.succeeded {
                removed += 1;
            } else {
                self.check_lock().await?;
            }
        }
        Ok(removed)
    }

    async fn check_lock(&self) -> Result<(), ApiError> {
        self.store
            .get(LOCK_KEY)
            .await?
            .filter(|entry| entry.mod_revision == self.revision && entry.lease == Some(self.id))
            .map(|_| ())
            .ok_or_else(|| ApiError::Unavailable("Expiry sweep lock lost".into()))
    }
}
