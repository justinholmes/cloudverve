//! Idempotency records live under `/api/idempotency/{request_id}`.
//!
//! MetaStore leases are capped at one hour. Each reservation instead carries a
//! durable 24-hour deadline and is removed by revision when its ID is reused.

use std::{
    future::Future,
    panic::AssertUnwindSafe,
    sync::Arc,
    time::{Duration, SystemTime},
};

use cv_meta::{Compare, KeyValue, MetaError, MetaStore, Op, Revision, WatchEvent};
use futures::{FutureExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::ApiError;

const REPLAY_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

type Outcome = Result<Value, ApiError>;

#[derive(Deserialize, Serialize)]
struct Record {
    body_hash: [u8; 32],
    expires_at: SystemTime,
    outcome: Option<Outcome>,
}

impl Record {
    fn decode(entry: &KeyValue) -> Result<Self, ApiError> {
        serde_json::from_slice(&entry.value)
            .map_err(|_| ApiError::Internal("Invalid idempotency record".into()))
    }
}

pub struct Idempotency<S: ?Sized> {
    store: Arc<S>,
}

impl<S: ?Sized> Clone for Idempotency<S> {
    fn clone(&self) -> Self {
        Self {
            store: self.store.clone(),
        }
    }
}

impl<S: MetaStore + ?Sized + 'static> Idempotency<S> {
    pub fn new(store: Arc<S>) -> Self {
        Self { store }
    }

    /// Reserves the request ID, then runs the mutation once per replay window.
    ///
    /// Authenticate and authorize before calling. The hash must bind the
    /// authenticated caller, RPC, target resource and request body so the
    /// stored result can only be replayed in the same request context.
    ///
    /// Execution and result storage continue when the HTTP caller disconnects.
    pub async fn run<F, Fut>(
        &self,
        request_id: Uuid,
        body_hash: [u8; 32],
        f: F,
    ) -> Result<Value, ApiError>
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Result<Value, ApiError>> + Send + 'static,
    {
        let key = format!("/api/idempotency/{request_id}").into_bytes();
        if let Some(outcome) = self.replay(&key, body_hash).await? {
            return outcome;
        }

        let idempotency = self.clone();
        tokio::spawn(async move { idempotency.claim_and_run(key, body_hash, f).await })
            .await
            .map_err(|_| result_unavailable())?
    }

    async fn claim_and_run<F, Fut>(&self, key: Vec<u8>, body_hash: [u8; 32], f: F) -> Outcome
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Outcome>,
    {
        loop {
            let mut record = Record {
                body_hash,
                expires_at: SystemTime::now() + REPLAY_WINDOW,
                outcome: None,
            };
            let claim = self
                .write(&key, Compare::Missing(key.clone()), &record)
                .await?;
            if claim.succeeded {
                record.outcome = Some(
                    AssertUnwindSafe(async move { f().await })
                        .catch_unwind()
                        .await
                        .unwrap_or_else(|_| Err(ApiError::Internal("Mutation failed".into()))),
                );
                return self.finish(&key, claim.revision, record).await;
            }
            if let Some(outcome) = self.replay(&key, body_hash).await? {
                return outcome;
            }
        }
    }

    async fn finish(&self, key: &[u8], revision: Revision, mut record: Record) -> Outcome {
        let compare = Compare::ModRevision(key.to_vec(), revision);
        let result = match self.write(key, compare.clone(), &record).await {
            Err(ApiError::ResourceExhausted(_)) => {
                record.outcome = Some(Err(ApiError::ResourceExhausted(
                    "Mutation result exceeds the metadata size limit".into(),
                )));
                self.write(key, compare, &record).await?
            }
            other => other?,
        };
        if !result.succeeded {
            return Err(result_unavailable());
        }
        record.outcome.ok_or_else(result_unavailable)?
    }

    async fn write(
        &self,
        key: &[u8],
        compare: Compare,
        record: &Record,
    ) -> Result<cv_meta::TxnResult, ApiError> {
        let value = serde_json::to_vec(record)
            .map_err(|_| ApiError::Internal("Cannot encode idempotency record".into()))?;
        Ok(self
            .store
            .txn(
                vec![compare],
                vec![Op::Put {
                    key: key.to_vec(),
                    value,
                    lease: None,
                }],
                vec![],
            )
            .await?)
    }

    async fn replay(&self, key: &[u8], body_hash: [u8; 32]) -> Result<Option<Outcome>, ApiError> {
        while let Some(entry) = self.store.get(key).await? {
            let record = Record::decode(&entry)?;
            let remaining = record
                .expires_at
                .duration_since(SystemTime::now())
                .unwrap_or_default();
            if remaining.is_zero() {
                self.store
                    .txn(
                        vec![Compare::ModRevision(key.to_vec(), entry.mod_revision)],
                        vec![Op::Delete { key: key.to_vec() }],
                        vec![],
                    )
                    .await?;
                continue;
            }
            if record.body_hash != body_hash {
                return Err(ApiError::Aborted(
                    "Request ID already used for a different request".into(),
                ));
            }
            let outcome = match record.outcome {
                Some(outcome) => outcome,
                None => tokio::time::timeout(remaining, self.wait_for_result(key, entry))
                    .await
                    .map_err(|_| result_unavailable())?,
            };
            return Ok(Some(outcome));
        }
        Ok(None)
    }

    async fn wait_for_result(&self, key: &[u8], initial: KeyValue) -> Outcome {
        let mut from = initial.mod_revision + 1;
        loop {
            let entry = match self.watch_record(key, from).await {
                Ok(Some(entry)) => {
                    from = entry.mod_revision + 1;
                    entry
                }
                Ok(None) => return Err(result_unavailable()),
                Err(MetaError::Compacted { .. }) => {
                    let (entries, snapshot) = self.store.range(key, 1).await?;
                    from = snapshot + 1;
                    entries
                        .into_iter()
                        .find(|entry| entry.key == key)
                        .ok_or_else(result_unavailable)?
                }
                Err(error) => return Err(error.into()),
            };
            if entry.create_revision != initial.create_revision {
                return Err(result_unavailable());
            }
            if let Some(outcome) = Record::decode(&entry)?.outcome {
                return outcome;
            }
        }
    }

    async fn watch_record(
        &self,
        key: &[u8],
        from: Revision,
    ) -> Result<Option<KeyValue>, MetaError> {
        let mut watch = self.store.watch(key, from).await?;
        while let Some(batch) = watch.next().await {
            for event in batch?.events {
                match event {
                    WatchEvent::Put(entry) if entry.key == key => return Ok(Some(entry)),
                    WatchEvent::Delete { key: deleted, .. } if deleted == key => return Ok(None),
                    _ => {}
                }
            }
        }
        Ok(None)
    }
}

fn result_unavailable() -> ApiError {
    ApiError::Unavailable("Idempotent request result unavailable".into())
}

#[cfg(test)]
mod tests {
    use cv_meta::MemStore;
    use serde_json::json;

    use super::*;

    #[tokio::test]
    async fn idempotency_expires_after_24_hours() {
        let store = Arc::new(MemStore::new());
        let idempotency = Idempotency::new(store.clone());
        let id = Uuid::new_v4();
        let start = SystemTime::now();
        idempotency
            .run(id, [1; 32], || async { Ok(json!(1)) })
            .await
            .unwrap();

        let key = format!("/api/idempotency/{id}").into_bytes();
        let mut record = Record::decode(&store.get(&key).await.unwrap().unwrap()).unwrap();
        let ttl = Duration::from_secs(24 * 60 * 60);
        assert!(record.expires_at >= start + ttl);
        assert!(record.expires_at <= SystemTime::now() + ttl);

        record.expires_at = start;
        store
            .put(key, serde_json::to_vec(&record).unwrap(), None)
            .await
            .unwrap();
        let outcome = idempotency
            .run(id, [2; 32], || async { Ok(json!(2)) })
            .await
            .unwrap();
        assert_eq!(outcome, json!(2));
    }
}
