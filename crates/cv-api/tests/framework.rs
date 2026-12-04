use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    http::{
        header::{ALLOW, AUTHORIZATION},
        HeaderValue, Request, StatusCode,
    },
    response::{IntoResponse, Response},
    Router,
};
use cv_api::{
    router, ApiError, ApiState, AuthenticatedPrincipal, OperationUpdate, Operations,
    PolicyDecision, PolicySource, TokenVerifier, GET_OPERATION_PERMISSION,
};
use cv_meta::{MemStore, MetaError, MetaStore};
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

const MEMBER: &str = "user:operator@example.internal";
const TOKEN: &str = "header.payload.signature";
const TARGET: &str = "projects/example-project";

#[derive(Default)]
struct ExampleVerifier(AtomicUsize);

#[async_trait]
impl TokenVerifier for ExampleVerifier {
    async fn verify(&self, token: &str) -> Result<AuthenticatedPrincipal, ApiError> {
        self.0.fetch_add(1, Ordering::Relaxed);
        (token == TOKEN)
            .then(|| AuthenticatedPrincipal {
                credential_epoch: 0,
                groups: vec![],
                provenance: cv_iam::Provenance::Native,
                member: MEMBER.into(),
            })
            .ok_or_else(cv_api::auth::invalid_bearer)
    }
}

struct ExamplePolicies(PolicyDecision);

#[async_trait]
impl PolicySource for ExamplePolicies {
    async fn has_permission(
        &self,
        principal: &AuthenticatedPrincipal,
        resource_name: &str,
        permission: &str,
    ) -> PolicyDecision {
        assert_eq!(principal.member, MEMBER);
        assert_eq!(resource_name, TARGET);
        assert_eq!(permission, GET_OPERATION_PERMISSION);
        self.0
    }
}

fn app(store: Arc<dyn MetaStore>, decision: PolicyDecision) -> Router {
    router(ApiState::new(
        store,
        Arc::new(ExampleVerifier::default()),
        Arc::new(ExamplePolicies(decision)),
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
async fn hidden_storage_denial_matches_the_missing_resource_response() {
    let denial = ApiError::hidden_storage_denial().into_response();
    let missing = ApiError::storage_not_found().into_response();
    assert_eq!(denial.status(), StatusCode::NOT_FOUND);
    assert_eq!(denial.status(), missing.status());
    assert_eq!(response_json(denial).await, response_json(missing).await);
}

#[tokio::test]
async fn metadata_permission_denied_returns_generic_403() {
    let error = MetaError::PermissionDenied("internal fabric identity detail".into());
    let expected = ApiError::PermissionDenied("Permission denied".into());
    #[cfg(feature = "iam")]
    assert_eq!(
        ApiError::from(cv_iam::IamError::from(error.clone())),
        expected
    );
    assert_eq!(ApiError::from(error), expected);
    let response = expected.into_response();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response_json(response).await,
        json!({"error": {"code": 403, "status": "PERMISSION_DENIED", "message": "Permission denied"}})
    );
}

#[tokio::test]
async fn missing_token_401() {
    let app = app(Arc::new(MemStore::new()), PolicyDecision::Allow);
    let path = format!("/v1/{TARGET}/operations/{}", Uuid::new_v4());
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
async fn operation_lookup_outage_and_denial_independent_of_existence() {
    let store = Arc::new(MemStore::new());
    let existing = Operations::new(store.clone())
        .create(&format!("{TARGET}/buckets/example-bucket"), None)
        .await
        .unwrap();
    let token = format!("Bearer {TOKEN}");
    let missing_name = format!("{TARGET}/operations/{}", Uuid::new_v4());
    for (decision, status, body) in [
        (
            PolicyDecision::Unavailable,
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": {"code": 503, "status": "UNAVAILABLE", "message": "Policy service unavailable"}}),
        ),
        (
            PolicyDecision::Deny,
            StatusCode::FORBIDDEN,
            json!({"error": {"code": 403, "status": "PERMISSION_DENIED", "message": "Permission denied"}}),
        ),
    ] {
        let app = app(store.clone(), decision);
        for name in [&existing.name, &missing_name] {
            let response = app
                .clone()
                .oneshot(get(&format!("/v1/{name}"), Some(&token)))
                .await
                .unwrap();
            assert_eq!(response.status(), status, "{decision:?} for {name}");
            assert_eq!(response_json(response).await, body);
        }
    }
}

#[tokio::test]
async fn operation_lifecycle() {
    let store = Arc::new(MemStore::new());
    let operations = Operations::new(store.clone());
    let operation = operations
        .create(TARGET, Some(json!({"phase": "starting"})))
        .await
        .unwrap();
    assert!(!operation.is_done());
    let prefix = format!("{TARGET}/operations/");
    assert!(Uuid::parse_str(operation.name.strip_prefix(&prefix).unwrap()).is_ok());
    let header = format!("bEaReR   {TOKEN}");
    let path = format!("/v1/{}", operation.name);
    let app = app(store, PolicyDecision::Allow);
    let response = app
        .clone()
        .oneshot(get(&path, Some(&header)))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response_json(response).await,
        json!({
            "name": operation.name, "state": "pending", "metadata": {"phase": "starting"}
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
    assert!(updated.is_done());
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
            "name": operation.name, "state": "done", "response": {"value": 42}
        })
    );
    let missing = format!("/v1/{TARGET}/operations/{}", Uuid::new_v4());
    assert_eq!(
        app.oneshot(get(&missing, Some(&header)))
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    let failure = operations.create(TARGET, None).await.unwrap();
    let error = ApiError::Aborted("Operation failed".into());
    let failed = operations
        .update(&failure.name, None, OperationUpdate::Failed(error.clone()))
        .await
        .unwrap();
    assert!(failed.is_done());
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

#[tokio::test]
async fn malformed_bearer_headers_never_reach_verifier() {
    let verifier = Arc::new(ExampleVerifier::default());
    let app = router(ApiState::new(
        Arc::new(MemStore::new()),
        verifier.clone(),
        Arc::new(ExamplePolicies(PolicyDecision::Allow)),
    ));
    let path = format!("/v1/{TARGET}/operations/{}", Uuid::new_v4());
    for header in [
        b"Bearer\txyz".as_slice(),
        b"Bearer \txyz",
        b"Bearer a\tb",
        b"Bearer  ",
        b"Bearer ===",
        b"Bearer a,b",
        b"Bearer a, Bearer b",
        b"Bearer a\xffb",
    ] {
        let mut request = get(&path, None);
        request
            .headers_mut()
            .insert(AUTHORIZATION, HeaderValue::from_bytes(header).unwrap());
        assert_eq!(
            app.clone().oneshot(request).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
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
    assert_eq!(verifier.0.load(Ordering::Relaxed), 0);
    assert_eq!(
        app.oneshot(get(&path, Some("Bearer invalid")))
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(verifier.0.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn method_not_allowed_keeps_json_and_allow() {
    let app = app(Arc::new(MemStore::new()), PolicyDecision::Allow);
    for path in [
        "/healthz".to_string(),
        format!("/v1/{TARGET}/operations/{}", Uuid::new_v4()),
    ] {
        let request = Request::post(path).body(Body::empty()).unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        let mut allowed: Vec<_> = response.headers()[ALLOW]
            .to_str()
            .unwrap()
            .split(',')
            .map(str::trim)
            .collect();
        allowed.sort_unstable();
        assert_eq!(allowed, ["GET", "HEAD"]);
        assert_eq!(
            response_json(response).await,
            json!({"error": {"code": 405, "status": "UNIMPLEMENTED", "message": "Method not allowed"}})
        );
    }
}

#[test]
fn identifier_format_ci_for_api_values() {
    use cv_api::{values::*, OperationState};
    fn check<E>(cases: &[(E, &str)])
    where
        E: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        for (value, expected) in cases {
            let json = serde_json::to_value(value).unwrap();
            assert_eq!(json, *expected);
            assert!(expected
                .split('-')
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase())));
            assert_eq!(serde_json::from_value::<E>(json).unwrap(), *value);
        }
    }
    check(&[
        (KeyPurpose::SymmetricEncrypt, "symmetric-encrypt"),
        (KeyPurpose::AsymmetricSign, "asymmetric-sign"),
        (KeyPurpose::AsymmetricDecrypt, "asymmetric-decrypt"),
        (KeyPurpose::Mac, "mac"),
    ]);
    check(&[
        (KeyVersionState::Enabled, "enabled"),
        (KeyVersionState::Disabled, "disabled"),
        (KeyVersionState::DestroyScheduled, "destroy-scheduled"),
        (KeyVersionState::Destroyed, "destroyed"),
    ]);
    check(&[(KeyProtection::Software, "software")]);
    check(&[
        (SecretVersionState::Enabled, "enabled"),
        (SecretVersionState::Disabled, "disabled"),
        (SecretVersionState::Destroyed, "destroyed"),
    ]);
    check(&[
        (SecretReplication::Automatic, "automatic"),
        (SecretReplication::UserManaged, "user-managed"),
    ]);
    check(&[
        (OperationState::Pending, "pending"),
        (OperationState::Running, "running"),
        (OperationState::Done, "done"),
    ]);
    let detail = ApiError::InsufficientCapacity("No eligible host".into()).detail();
    assert_eq!(detail.code, 429);
    assert_eq!(detail.status, "RESOURCE_EXHAUSTED");
    assert_eq!(
        serde_json::to_value(detail).unwrap()["reason"],
        "insufficient-capacity"
    );
}

#[tokio::test]
async fn operation_name_requires_a_scope_and_canonical_id() {
    let store = Arc::new(MemStore::new());
    let operations = Operations::new(store);
    let id = Uuid::new_v4();
    for name in [
        format!("operations/{id}"),
        format!("projects/org/operations/{id}"),
        format!(
            "{TARGET}/operations/{}",
            id.to_string().to_ascii_uppercase()
        ),
    ] {
        assert!(matches!(
            operations.get(&name).await,
            Err(ApiError::InvalidArgument(_))
        ));
    }
}
