use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use async_trait::async_trait;
use cv_meta::{
    Compare, KeyValue, LeaseId, MemStore, MetaError, MetaStore, Op, Revision, TxnResult,
    WatchStream,
};
use tokio::sync::Notify;

/// Stop the chosen admission after planning and immediately before its CAS.
pub struct PausedAdmission {
    store: Arc<MemStore>,
    key: Vec<u8>,
    first: AtomicBool,
    pub planned: Notify,
    pub resume: Notify,
}

impl PausedAdmission {
    pub fn new(store: Arc<MemStore>, key: String) -> Self {
        Self {
            store,
            key: key.into_bytes(),
            first: true.into(),
            planned: Notify::new(),
            resume: Notify::new(),
        }
    }
}

#[async_trait]
impl MetaStore for PausedAdmission {
    async fn get(&self, key: &[u8]) -> Result<Option<KeyValue>, MetaError> {
        self.store.get(key).await
    }
    async fn range(
        &self,
        prefix: &[u8],
        max: usize,
    ) -> Result<(Vec<KeyValue>, Revision), MetaError> {
        self.store.range(prefix, max).await
    }
    async fn put(
        &self,
        key: Vec<u8>,
        value: Vec<u8>,
        lease: Option<LeaseId>,
    ) -> Result<Revision, MetaError> {
        self.store.put(key, value, lease).await
    }
    async fn delete(&self, key: Vec<u8>) -> Result<Revision, MetaError> {
        self.store.delete(key).await
    }
    async fn txn(
        &self,
        compares: Vec<Compare>,
        success: Vec<Op>,
        failure: Vec<Op>,
    ) -> Result<TxnResult, MetaError> {
        if success
            .iter()
            .any(|op| matches!(op, Op::Put { key, .. } if *key == self.key))
            && self.first.swap(false, Ordering::AcqRel)
        {
            self.planned.notify_one();
            self.resume.notified().await;
        }
        self.store.txn(compares, success, failure).await
    }
    async fn lease_grant(&self, ttl_s: u32) -> Result<LeaseId, MetaError> {
        self.store.lease_grant(ttl_s).await
    }
    async fn lease_keepalive(&self, id: LeaseId) -> Result<u32, MetaError> {
        self.store.lease_keepalive(id).await
    }
    async fn lease_keepalive_if(
        &self,
        id: LeaseId,
        compare: Compare,
    ) -> Result<Option<u32>, MetaError> {
        self.store.lease_keepalive_if(id, compare).await
    }
    async fn lease_revoke(&self, id: LeaseId) -> Result<(), MetaError> {
        self.store.lease_revoke(id).await
    }
    async fn watch(&self, prefix: &[u8], from: Revision) -> Result<WatchStream, MetaError> {
        self.store.watch(prefix, from).await
    }
}
