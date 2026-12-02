use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

use cv_api::{
    ApiError, CanonicalRequest, IdemScope, Idempotency, MutationPlan, OperationUpdate, Operations,
    Sweeper,
};
use cv_meta::{ManualClock, MemStore, MetaStore};
use futures::StreamExt;
use serde_json::json;
use uuid::Uuid;

const TARGET: &str = "projects/example-project";
const HOUR: Duration = Duration::from_secs(60 * 60);

fn scope() -> IdemScope {
    IdemScope {
        principal: "user:operator@example.internal".into(),
        method: "projects.update",
    }
}

fn request() -> CanonicalRequest {
    CanonicalRequest::new(Uuid::new_v4(), TARGET, json!({})).unwrap()
}

#[tokio::test]
async fn sweep_deletes_expired_only() {
    let store = Arc::new(MemStore::new());
    let sweeper = Sweeper::new(store.clone());
    let now = SystemTime::now();
    let idempotency = Idempotency::new(store.clone());
    idempotency
        .execute(&scope(), &request(), || {
            Ok(MutationPlan {
                compares: vec![],
                ops: vec![],
                result: 42,
            })
        })
        .await
        .unwrap();
    let short = Operations::with_retention(store.clone(), HOUR);
    let normal = Operations::new(store.clone());
    let expired = short.create(TARGET, None).await.unwrap();
    let pending = short.create(TARGET, None).await.unwrap();
    let retained = normal.create(TARGET, None).await.unwrap();
    for (operations, name) in [(&short, &expired.name), (&normal, &retained.name)] {
        operations
            .update(name, None, OperationUpdate::Succeeded(json!(null)))
            .await
            .unwrap();
    }

    assert_eq!(sweeper.sweep_once(now + 25 * HOUR, 1).await.unwrap(), 1);
    assert!(matches!(
        short.get(&expired.name).await,
        Err(ApiError::NotFound(_))
    ));
    assert_eq!(store.range(b"/api/idem/", 10).await.unwrap().0.len(), 1);
    assert_eq!(sweeper.sweep_once(now + 25 * HOUR, 10).await.unwrap(), 1);
    assert!(store.range(b"/api/idem/", 10).await.unwrap().0.is_empty());
    assert_eq!(store.range(b"/api/expiry/", 10).await.unwrap().0.len(), 1);
    assert!(normal.get(&retained.name).await.unwrap().is_done());
    assert!(!short.get(&pending.name).await.unwrap().is_done());
    assert_eq!(
        sweeper.sweep_once(now + 31 * 24 * HOUR, 10).await.unwrap(),
        1
    );
    assert!(store.range(b"/api/expiry/", 10).await.unwrap().0.is_empty());
    assert!(!short.get(&pending.name).await.unwrap().is_done());
}

#[tokio::test]
async fn sweeper_lock_single_holder() {
    let clock = ManualClock::new();
    let store = Arc::new(MemStore::with_clock(clock.clone()));
    let first = Sweeper::new(store.clone());
    let second = Sweeper::new(store);
    let (left, right) = tokio::join!(first.try_acquire(), second.try_acquire());
    let (left, right) = (left.unwrap(), right.unwrap());
    let old = match (left, right) {
        (Some(owner), None) | (None, Some(owner)) => owner,
        _ => panic!("exactly one worker must acquire the lock"),
    };
    clock.advance(Duration::from_secs(30));
    let new = second.try_acquire().await.unwrap().unwrap();
    assert!(matches!(
        old.sweep_once(SystemTime::now(), 10).await,
        Err(ApiError::Unavailable(_))
    ));
    old.release().await.unwrap();
    assert!(first.try_acquire().await.unwrap().is_none());
    new.release().await.unwrap();
    assert!(first.try_acquire().await.unwrap().is_some());
}

#[tokio::test]
async fn operation_retention_tracks_replay_records() {
    let store = Arc::new(MemStore::new());
    let idempotency = Idempotency::new(store.clone());
    let operations = Operations::with_retention(store.clone(), HOUR);
    let sweeper = Sweeper::new(store.clone());
    let scope = scope();
    let now = SystemTime::now();
    let created = idempotency
        .execute(&scope, &request(), || operations.plan_create(TARGET, None))
        .await
        .unwrap();
    let standalone = operations.create(TARGET, None).await.unwrap();
    for operation in [&created, &standalone] {
        operations
            .update(
                &operation.name,
                None,
                OperationUpdate::Succeeded(json!("done")),
            )
            .await
            .unwrap();
    }
    let refer = operations.plan_reference(&standalone.name).await.unwrap();
    let result = idempotency
        .execute(&scope, &request(), || Ok(refer))
        .await
        .unwrap();
    assert_eq!(result.name, standalone.name);

    assert_eq!(sweeper.sweep_once(now + 2 * HOUR, 10).await.unwrap(), 0);
    assert_eq!(store.range(b"/api/expiry/", 10).await.unwrap().0.len(), 4);
    assert_eq!(sweeper.sweep_once(now + 25 * HOUR, 10).await.unwrap(), 4);
    assert!(store
        .range(b"/api/operations/", 10)
        .await
        .unwrap()
        .0
        .is_empty());
}

#[tokio::test]
async fn periodic_sweeper_removes_an_expired_operation() {
    let store = Arc::new(MemStore::new());
    let operations = Operations::with_retention(store.clone(), Duration::ZERO);
    let operation = operations.create(TARGET, None).await.unwrap();
    operations
        .update(
            &operation.name,
            None,
            OperationUpdate::Succeeded(json!(null)),
        )
        .await
        .unwrap();
    let (mut entries, revision) = store.range(b"/api/operations/", 1).await.unwrap();
    let key = entries.pop().unwrap().key;
    let mut watch = store.watch(&key, revision + 1).await.unwrap();
    let sweeper = Sweeper::new(store.clone());
    let worker = tokio::spawn(async move { sweeper.run(10).await });
    let batch = tokio::time::timeout(Duration::from_secs(5), watch.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        matches!(&batch.events[..], [cv_meta::WatchEvent::Delete { key: deleted, .. }] if *deleted == key)
    );
    assert!(store.get(&key).await.unwrap().is_none());
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
}
