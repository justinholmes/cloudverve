use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    http::{header::AUTHORIZATION, Request, StatusCode},
    response::{IntoResponse, Response},
    Router,
};
use cv_api::{
    router, ApiError, ApiState, AuthenticatedPrincipal, Idempotency, OperationUpdate, Operations,
    PolicySource, TokenVerifier, GET_OPERATION_PERMISSION,
};
use cv_meta::{MemStore, MemStoreOptions, MetaStore};
use futures::poll;
use serde_json::{json, Value};
use tokio::{sync::oneshot, time::timeout};
use tower::ServiceExt;
use uuid::Uuid;

const MEMBER: &str = "user:operator@example.internal";
const TOKEN: &str = "header.payload.signature";
const HASH: [u8; 32] = [1; 32];

struct ExampleVerifier;

#[async_trait]
impl TokenVerifier for ExampleVerifier {
    async fn verify(&self, token: &str) -> Option<AuthenticatedPrincipal> {
        (token == TOKEN).then(|| AuthenticatedPrincipal {
            member: MEMBER.into(),
        })
    }
}

struct ExamplePolicies(bool);

#[async_trait]
impl PolicySource for ExamplePolicies {
    async fn has_permission(
        &self,
        principal: &AuthenticatedPrincipal,
        resource_name: &str,
        permission: &str,
    ) -> Result<bool, ApiError> {
        assert_eq!(principal.member, MEMBER);
        assert!(resource_name.starts_with("operations/"));
        assert_eq!(permission, GET_OPERATION_PERMISSION);
        Ok(self.0)
    }
}

fn app(store: Arc<dyn MetaStore>, allow: bool) -> Router {
    router(ApiState::new(
        store,
        Arc::new(ExampleVerifier),
        Arc::new(ExamplePolicies(allow)),
    ))
}

fn get(path: &str, authorization: Option<&str>) -> Request<Body> {
    let mut request = Request::get(path);
    if let Some(value) = authorization {
        request = request.header(AUTHORIZATION, value);
    }
    request.body(Body::empty()).unwrap()
}

async fn response_json(response: Response) -> Value {
    let bytes = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn error_body_shape() {
    use ApiError::*;

    type ErrorCase = (fn(String) -> ApiError, u16, &'static str);
    let cases: [ErrorCase; 9] = [
        (InvalidArgument, 400, "INVALID_ARGUMENT"),
        (Unauthenticated, 401, "UNAUTHENTICATED"),
        (PermissionDenied, 403, "PERMISSION_DENIED"),
        (NotFound, 404, "NOT_FOUND"),
        (AlreadyExists, 409, "ALREADY_EXISTS"),
        (Aborted, 409, "ABORTED"),
        (ResourceExhausted, 429, "RESOURCE_EXHAUSTED"),
        (Unavailable, 503, "UNAVAILABLE"),
        (Internal, 500, "INTERNAL"),
    ];
    for (error, code, status) in cases {
        let response = error("example error".into()).into_response();
        assert_eq!(response.status().as_u16(), code);
        assert_eq!(
            response_json(response).await,
            json!({"error": {"code": code, "status": status, "message": "example error"}})
        );
    }
}

#[tokio::test]
async fn missing_token_401() {
    let app = app(Arc::new(MemStore::new()), true);
    let path = format!("/v1/operations/{}", Uuid::new_v4());
    for authorization in [
        None,
        Some("Basic credentials"),
        Some("Bearer invalid"),
        Some("Bearer"),
    ] {
        let response = app
            .clone()
            .oneshot(get(&path, authorization))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()["www-authenticate"], "Bearer");
        assert_eq!(
            response_json(response).await["error"]["status"],
            "UNAUTHENTICATED"
        );
    }
    let mut duplicate = get(&path, Some(&format!("Bearer {TOKEN}")));
    duplicate
        .headers_mut()
        .append(AUTHORIZATION, "Bearer invalid".parse().unwrap());
    assert_eq!(
        app.clone().oneshot(duplicate).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.oneshot(get("/healthz", None)).await.unwrap().status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn permission_denied_403() {
    let store = Arc::new(MemStore::new());
    let existing = Operations::new(store.clone()).create(None).await.unwrap();
    let app = app(store, false);
    let token = format!("Bearer {TOKEN}");
    let mut bodies = Vec::new();
    for name in [existing.name, format!("operations/{}", Uuid::new_v4())] {
        let response = app
            .clone()
            .oneshot(get(&format!("/v1/{name}"), Some(&token)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        bodies.push(response_json(response).await);
    }
    assert_eq!(bodies[0]["error"]["status"], "PERMISSION_DENIED");
    assert_eq!(bodies[0], bodies[1]);
}

#[tokio::test]
async fn idempotent_replay_returns_same_result() {
    let store = Arc::new(MemStore::new());
    let id = Uuid::new_v4();
    let result = Idempotency::new(store.clone())
        .run(id, HASH, || async { Ok(json!({"result": 42})) })
        .await
        .unwrap();
    let replay = Idempotency::new(store)
        .run(id, HASH, || async { panic!("replay executed") })
        .await
        .unwrap();
    assert_eq!(replay, result);
}

#[tokio::test]
async fn same_request_id_different_body_409() {
    let idempotency = Idempotency::new(Arc::new(MemStore::new()));
    let id = Uuid::new_v4();
    idempotency
        .run(id, HASH, || async { Ok(json!(1)) })
        .await
        .unwrap();
    let error = idempotency
        .run(id, [2; 32], || async { panic!("conflict executed") })
        .await
        .unwrap_err();
    let response = error.into_response();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(response_json(response).await["error"]["status"], "ABORTED");
}

#[tokio::test]
async fn concurrent_replay_single_execution() {
    timeout(Duration::from_secs(5), async {
        let store = Arc::new(MemStore::new());
        let first = Idempotency::new(store.clone());
        let second = Idempotency::new(store);
        let id = Uuid::new_v4();
        let executions = Arc::new(AtomicUsize::new(0));
        let original_executions = executions.clone();
        let (started, running) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let original = tokio::spawn(async move {
            first
                .run(id, HASH, move || async move {
                    original_executions.fetch_add(1, Ordering::SeqCst);
                    started.send(()).unwrap();
                    released.await.unwrap();
                    Ok(json!(42))
                })
                .await
                .unwrap()
        });
        running.await.unwrap();

        let replay_executions = executions.clone();
        let mut replay = std::pin::pin!(second.run(id, HASH, move || async move {
            replay_executions.fetch_add(1, Ordering::SeqCst);
            Ok(json!(43))
        }));
        assert!(poll!(&mut replay).is_pending());
        release.send(()).unwrap();
        assert_eq!(replay.await.unwrap(), original.await.unwrap());
        assert_eq!(executions.load(Ordering::SeqCst), 1);
    })
    .await
    .expect("concurrent replay finished");
}

#[tokio::test]
async fn replay_survives_caller_cancellation_and_watch_compaction() {
    timeout(Duration::from_secs(5), async {
        let store = Arc::new(MemStore::with_options(MemStoreOptions {
            watch_buffer_bytes: 1,
            ..MemStoreOptions::default()
        }));
        let idempotency = Idempotency::new(store);
        let id = Uuid::new_v4();
        let (started, running) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let first = idempotency.clone();
        let caller = tokio::spawn(async move {
            first
                .run(id, HASH, move || async move {
                    started.send(()).unwrap();
                    released.await.unwrap();
                    Err(ApiError::Aborted("Mutation failed safely".into()))
                })
                .await
        });
        running.await.unwrap();
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());

        let mut replay =
            std::pin::pin!(idempotency.run(id, HASH, || async { panic!("replay executed") }));
        assert!(poll!(&mut replay).is_pending());
        release.send(()).unwrap();
        let outcome = Err(ApiError::Aborted("Mutation failed safely".into()));
        assert_eq!(replay.await, outcome);
        assert_eq!(
            idempotency
                .run(id, HASH, || async { panic!("replay executed") })
                .await,
            outcome
        );
    })
    .await
    .expect("replay recovered from compaction");
}

#[tokio::test]
async fn operation_lifecycle() {
    let store = Arc::new(MemStore::new());
    let operations = Operations::new(store.clone());
    let operation = operations
        .create(Some(json!({"phase": "starting"})))
        .await
        .unwrap();
    assert!(!operation.done);
    assert!(Uuid::parse_str(operation.name.strip_prefix("operations/").unwrap()).is_ok());
    let header = format!("bEaReR {TOKEN}");
    let path = format!("/v1/{}", operation.name);
    let app = app(store, true);
    let response = app
        .clone()
        .oneshot(get(&path, Some(&header)))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response_json(response).await,
        json!({
            "name": operation.name, "done": false, "metadata": {"phase": "starting"}
        })
    );

    let updated = operations
        .update(
            &operation.name,
            None,
            OperationUpdate::Succeeded(json!({"value": 42})),
        )
        .await
        .unwrap();
    assert!(updated.done);
    assert_eq!(operations.get(&operation.name).await.unwrap(), updated);
    let response = app
        .clone()
        .oneshot(get(&path, Some(&header)))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response_json(response).await,
        json!({
            "name": operation.name, "done": true, "response": {"value": 42}
        })
    );
    let missing = format!("/v1/operations/{}", Uuid::new_v4());
    assert_eq!(
        app.oneshot(get(&missing, Some(&header)))
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    let failure = operations.create(None).await.unwrap();
    let error = ApiError::Aborted("Operation failed".into());
    let failed = operations
        .update(&failure.name, None, OperationUpdate::Failed(error.clone()))
        .await
        .unwrap();
    assert!(failed.done);
    assert_eq!(failed.error, Some(error.detail()));
    assert_eq!(failed.response, None);
    assert_eq!(
        operations
            .update(&failure.name, None, OperationUpdate::Failed(error))
            .await
            .unwrap(),
        failed
    );
    assert!(matches!(
        operations
            .update(&failure.name, None, OperationUpdate::Pending)
            .await,
        Err(ApiError::Aborted(_))
    ));
}
