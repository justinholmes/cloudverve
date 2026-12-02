use std::{future::pending, sync::Arc, time::Duration};

use async_trait::async_trait;
use axum::{body::to_bytes, http::StatusCode, response::IntoResponse};
use cv_api::{
    ApiError, CanonicalRequest, IdemScope, Idempotency, MutationPlan, Operation, Operations,
};
use cv_meta::{
    Compare, KeyValue, LeaseId, MemStore, MetaError, MetaStore, Op, Revision, TxnResult,
    WatchStream,
};
use futures::poll;
use serde_json::{json, Value};
use tokio::{sync::Barrier, time::timeout};
use uuid::Uuid;

const TARGET: &str = "projects/example-project";
const MUTATION: &[u8] = b"/test/mutation";

fn scope() -> IdemScope {
    IdemScope {
        principal: "user:operator@example.internal".into(),
        method: "projects.create",
    }
}

fn request(id: Uuid, payload: Value) -> CanonicalRequest {
    CanonicalRequest::new(id, TARGET, payload).unwrap()
}

fn result<T>(result: T) -> MutationPlan<T> {
    MutationPlan {
        compares: vec![],
        ops: vec![],
        result,
    }
}

fn mutation(value: u8) -> MutationPlan<u8> {
    MutationPlan {
        ops: vec![Op::Put {
            key: MUTATION.to_vec(),
            value: vec![value],
            lease: None,
        }],
        ..result(value)
    }
}

#[tokio::test]
async fn cross_principal_request_id_isolated() {
    let idempotency = Idempotency::new(Arc::new(MemStore::new()));
    let first = scope();
    let second = IdemScope {
        principal: "user:other@example.internal".into(),
        ..scope()
    };
    let other_rpc = IdemScope {
        method: "projects.update",
        ..scope()
    };
    let request = request(Uuid::new_v4(), json!({}));
    assert_eq!(
        idempotency
            .execute(&first, &request, || Ok(result(1)))
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        idempotency
            .execute(&second, &request, || Ok(result(2)))
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        idempotency
            .execute(&other_rpc, &request, || Ok(result(3)))
            .await
            .unwrap(),
        3
    );
    assert_eq!(
        idempotency
            .execute::<u32>(&first, &request, || panic!("replay replanned"))
            .await
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn changed_payload_409() {
    let idempotency = Idempotency::new(Arc::new(MemStore::new()));
    let id = Uuid::new_v4();
    let scope = scope();
    let body = json!({"order": [1, 2]});
    idempotency
        .execute(&scope, &request(id, body.clone()), || Ok(result(1)))
        .await
        .unwrap();
    let different_order = request(id, json!({"order": [2, 1]}));
    let different_target = CanonicalRequest::new(id, "projects/other-project", body).unwrap();
    for changed in [different_order, different_target] {
        let error = idempotency
            .execute::<i32>(&scope, &changed, || panic!("conflict replanned"))
            .await
            .unwrap_err();
        let response = error.into_response();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["error"]["status"],
            "ABORTED"
        );
    }
}

#[tokio::test]
async fn canonical_hash_ignores_key_order() {
    let idempotency = Idempotency::new(Arc::new(MemStore::new()));
    let scope = scope();
    let id = Uuid::new_v4();
    let original = request(
        id,
        serde_json::from_str(r#"{"z":[{"b":1,"a":2}],"a":3}"#).unwrap(),
    );
    let replay = request(
        id,
        serde_json::from_str(r#"{"a":3,"z":[{"a":2,"b":1}]}"#).unwrap(),
    );
    assert_eq!(
        idempotency
            .execute(&scope, &original, || Ok(result(u128::MAX)))
            .await
            .unwrap(),
        u128::MAX
    );
    assert_eq!(
        idempotency
            .execute::<u128>(&scope, &replay, || panic!("replay replanned"))
            .await
            .unwrap(),
        u128::MAX
    );
}

#[tokio::test]
async fn failed_plan_compare_leaves_no_replay_or_partial_write() {
    let store = Arc::new(MemStore::new());
    let idempotency = Idempotency::new(store.clone());
    let req = request(Uuid::new_v4(), json!({}));
    let error = ApiError::Aborted("Current etag required".into());
    assert_eq!(
        idempotency
            .execute_with_conflict(&scope(), &req, error.clone(), || Ok(MutationPlan {
                compares: vec![Compare::Exists(b"missing".to_vec())],
                ..mutation(1)
            }))
            .await,
        Err(error)
    );
    assert!(store.range(b"", 10).await.unwrap().0.is_empty());
    assert_eq!(
        idempotency
            .execute(&scope(), &req, || Ok(mutation(2)))
            .await
            .unwrap(),
        2
    );
}

#[tokio::test]
async fn undecodable_result_not_committed() {
    let store = Arc::new(MemStore::new());
    let idempotency = Idempotency::new(store.clone());
    let request = request(Uuid::new_v4(), json!({}));
    let scope = scope();
    let error = idempotency
        .execute(&scope, &request, || {
            Ok(MutationPlan {
                ops: mutation(42).ops,
                ..result(f64::NAN)
            })
        })
        .await
        .unwrap_err();
    let response = error.into_response();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = to_bytes(response.into_body(), 1024).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["error"]["status"],
        "INTERNAL"
    );
    assert!(store.range(b"", 10).await.unwrap().0.is_empty());
    assert_eq!(
        idempotency
            .execute(&scope, &request, || Ok(mutation(42)))
            .await
            .unwrap(),
        42
    );
}

#[tokio::test]
async fn crash_safe_replay() {
    let store = Arc::new(ObservedStore {
        inner: MemStore::new(),
        behavior: TxnBehavior::PauseAfterCommit,
    });
    let idempotency = Idempotency::new(store.clone());
    let operations = Operations::new(store.clone());
    let scope = scope();
    let request = request(Uuid::new_v4(), json!({}));
    let mut first = Box::pin(idempotency.execute(&scope, &request, || {
        let mut plan = operations.plan_create(TARGET, None)?;
        plan.ops.extend(mutation(42).ops);
        Ok(plan)
    }));
    assert!(poll!(&mut first).is_pending());
    let written = store.get(MUTATION).await.unwrap().unwrap();
    drop(first);
    let replay = idempotency
        .execute::<Operation>(&scope, &request, || {
            panic!("committed operation was replanned")
        })
        .await
        .unwrap();
    assert_eq!(operations.get(&replay.name).await.unwrap(), replay);
    let (entries, _) = store.range(b"", 10).await.unwrap();
    assert_eq!(entries.len(), 4);
    assert!(entries
        .iter()
        .all(|entry| entry.mod_revision == written.mod_revision));
    assert_eq!(written.version, 1);
    assert_eq!(written.value, [42]);
}

#[tokio::test]
async fn commit_acknowledgement_error_replays_result() {
    let store = Arc::new(ObservedStore {
        inner: MemStore::new(),
        behavior: TxnBehavior::ErrorAfterCommit,
    });
    let idempotency = Idempotency::new(store.clone());
    let request = request(Uuid::new_v4(), json!({}));
    assert_eq!(
        idempotency
            .execute(&scope(), &request, || Ok(mutation(42)))
            .await
            .unwrap(),
        42
    );
    assert_eq!(store.get(MUTATION).await.unwrap().unwrap().version, 1);
}

#[tokio::test]
async fn concurrent_replay_single_execution() {
    let store = Arc::new(ObservedStore {
        inner: MemStore::new(),
        behavior: TxnBehavior::Race(Barrier::new(2)),
    });
    let idempotency = Idempotency::new(store.clone());
    let scope = scope();
    let request = request(Uuid::new_v4(), json!({}));
    let (first, second) = timeout(Duration::from_secs(5), async {
        tokio::join!(
            idempotency.execute(&scope, &request, || Ok(mutation(42))),
            idempotency.execute(&scope, &request, || Ok(mutation(43))),
        )
    })
    .await
    .unwrap();
    let written = store.get(MUTATION).await.unwrap().unwrap();
    assert_eq!(first.unwrap(), written.value[0]);
    assert_eq!(second.unwrap(), written.value[0]);
    assert_eq!(written.version, 1);
}

enum TxnBehavior {
    PauseAfterCommit,
    ErrorAfterCommit,
    Race(Barrier),
    RejectUnexpectedWrite { budget: usize },
}

struct ObservedStore {
    inner: MemStore,
    behavior: TxnBehavior,
}

#[async_trait]
impl MetaStore for ObservedStore {
    fn max_command_bytes(&self) -> usize {
        match self.behavior {
            TxnBehavior::RejectUnexpectedWrite { budget } => budget,
            _ => self.inner.max_command_bytes(),
        }
    }

    async fn get(&self, key: &[u8]) -> Result<Option<KeyValue>, MetaError> {
        self.inner.get(key).await
    }
    async fn range(
        &self,
        prefix: &[u8],
        limit: usize,
    ) -> Result<(Vec<KeyValue>, Revision), MetaError> {
        self.inner.range(prefix, limit).await
    }
    async fn put(
        &self,
        key: Vec<u8>,
        value: Vec<u8>,
        lease: Option<LeaseId>,
    ) -> Result<Revision, MetaError> {
        self.inner.put(key, value, lease).await
    }
    async fn delete(&self, key: Vec<u8>) -> Result<Revision, MetaError> {
        self.inner.delete(key).await
    }
    async fn txn(
        &self,
        compares: Vec<Compare>,
        success: Vec<Op>,
        failure: Vec<Op>,
    ) -> Result<TxnResult, MetaError> {
        match &self.behavior {
            TxnBehavior::Race(barrier) => {
                barrier.wait().await;
            }
            TxnBehavior::RejectUnexpectedWrite { .. } => {
                panic!("oversized transaction reached the store")
            }
            _ => {}
        }
        let result = self.inner.txn(compares, success, failure).await?;
        match self.behavior {
            TxnBehavior::PauseAfterCommit => pending().await,
            TxnBehavior::ErrorAfterCommit => {
                Err(MetaError::Unavailable("Commit acknowledgement lost".into()))
            }
            TxnBehavior::Race(_) => Ok(result),
            TxnBehavior::RejectUnexpectedWrite { .. } => unreachable!(),
        }
    }
    async fn lease_grant(&self, ttl_s: u32) -> Result<LeaseId, MetaError> {
        self.inner.lease_grant(ttl_s).await
    }
    async fn lease_keepalive(&self, id: LeaseId) -> Result<u32, MetaError> {
        self.inner.lease_keepalive(id).await
    }
    async fn lease_keepalive_if(
        &self,
        id: LeaseId,
        compare: Compare,
    ) -> Result<Option<u32>, MetaError> {
        self.inner.lease_keepalive_if(id, compare).await
    }

    async fn lease_revoke(&self, id: LeaseId) -> Result<(), MetaError> {
        self.inner.lease_revoke(id).await
    }
    async fn watch(&self, prefix: &[u8], from: Revision) -> Result<WatchStream, MetaError> {
        self.inner.watch(prefix, from).await
    }
}

#[tokio::test]
async fn final_idempotency_transaction_preflight_counts_all_records() {
    let store = Arc::new(ObservedStore {
        inner: MemStore::new(),
        behavior: TxnBehavior::RejectUnexpectedWrite { budget: 2500 },
    });
    let operations = Operations::new(store.clone());
    let plan = operations
        .plan_create(TARGET, Some(json!({"payload": "a".repeat(1600)})))
        .unwrap();
    store.preflight_txn(&plan.compares, &plan.ops, &[]).unwrap();

    let idempotency = Idempotency::new(store.clone());
    let rejected = idempotency
        .execute(&scope(), &request(Uuid::new_v4(), json!({})), || Ok(plan))
        .await;
    assert!(matches!(rejected, Err(ApiError::ResourceExhausted(_))));
    assert!(store.range(b"/api/", 10).await.unwrap().0.is_empty());
}
