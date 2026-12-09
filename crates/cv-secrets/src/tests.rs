mod envelope;
mod tcp;

use std::{
    collections::BTreeMap,
    io::{self, Write},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
};

use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
    response::Response,
    Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use cv_api::{values::SecretVersionState, AuthenticatedPrincipal, Sweeper, TokenVerifier};
use cv_iam::{Binding, Provenance};
use cv_meta::MemStore;
use serde_json::{json, Value};
use time::OffsetDateTime;
use tokio::{sync::Notify, time::Instant};
use tower::ServiceExt;

use super::*;
use crate::payload::StoredPayload;

const PROJECT: &str = "sample-project";
const NAME: &str = "projects/sample-project/secrets/export-key";
const ADMIN: &str = "user:admin@example.internal";
const ACCESSOR: &str = "user:reader@example.internal";
const OWNER: &str = "user:owner@example.internal";
const POLICY_ADMIN: &str = "user:policy@example.internal";
const MARKER: &str = "test-payload-6b7ac30f";

#[derive(Default)]
struct Gate {
    started: Notify,
    finish: Notify,
}

impl Gate {
    async fn wait(&self) {
        self.started.notify_one();
        self.finish.notified().await;
    }
}

#[derive(Default)]
struct MemoryPayloads {
    items: Mutex<BTreeMap<String, Option<StoredPayload>>>,
    reads: AtomicUsize,
    offline: AtomicBool,
    put_gate: Option<Arc<Gate>>,
    read_gate: Option<Arc<Gate>>,
    blocked_purge_prefix: Option<String>,
    purge_attempts: AtomicUsize,
    purge_gate: Option<(String, Arc<Gate>)>,
}

#[async_trait]
impl PayloadStore for MemoryPayloads {
    async fn put(&self, path: &str, payload: &StoredPayload) -> Result<()> {
        if let Some(gate) = &self.put_gate {
            gate.wait().await;
        }
        let mut items = self.items.lock().unwrap();
        if items.contains_key(path) {
            return Err(changed());
        }
        items.insert(path.into(), Some(payload.clone()));
        Ok(())
    }

    async fn get(&self, path: &str) -> Result<StoredPayload> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let payload = self.items.lock().unwrap().get(path).cloned().flatten();
        if let Some(gate) = &self.read_gate {
            gate.wait().await;
        }
        payload.ok_or_else(|| ApiError::Internal("Missing test payload".into()))
    }

    async fn purge(&self, path: &str, seal: bool) -> Result<()> {
        self.purge_attempts.fetch_add(1, Ordering::SeqCst);
        if self.offline.load(Ordering::SeqCst)
            || self
                .blocked_purge_prefix
                .as_ref()
                .is_some_and(|prefix| path.starts_with(prefix))
        {
            return Err(ApiError::Unavailable("Payload storage unavailable".into()));
        }
        if let Some((prefix, gate)) = &self.purge_gate {
            if path.starts_with(prefix) {
                gate.wait().await;
            }
        }
        let mut items = self.items.lock().unwrap();
        if seal || items.contains_key(path) {
            items.insert(path.into(), None);
        }
        Ok(())
    }
}

fn principal(name: &str) -> Principal {
    Principal::new(name.parse().unwrap(), vec![], Provenance::Native).unwrap()
}

fn binding(role: &str, member: &str) -> Binding {
    Binding {
        role: role.into(),
        members: vec![member.parse().unwrap()],
        import_pair: None,
    }
}

fn payload(data: &str) -> Payload {
    Payload::from_base64(STANDARD.encode(data).into()).unwrap()
}

async fn seed(service: &Secrets) {
    service.iam.create_project(PROJECT).await.unwrap();
    let name = format!("projects/{PROJECT}");
    let mut policy = service.iam.get_iam_policy(&name).await.unwrap();
    policy.bindings.extend([
        binding("secrets.admin", ADMIN),
        binding("secrets.accessor", ACCESSOR),
        binding("project.owner", OWNER),
        binding("secrets.policy-admin", POLICY_ADMIN),
    ]);
    service.iam.set_iam_policy(&name, policy).await.unwrap();
}

async fn fixture_with(
    backend: Arc<MemoryPayloads>,
    rotation: Arc<dyn RotationSink>,
    settings: SecretSettings,
) -> Secrets {
    let service = Secrets::with_payloads(Arc::new(MemStore::new()), backend, rotation, None);
    seed(&service).await;
    service
        .create(&principal(ADMIN), PROJECT, "export-key", settings)
        .await
        .unwrap();
    service
}

async fn fixture() -> (Secrets, Arc<MemoryPayloads>) {
    let backend = Arc::new(MemoryPayloads::default());
    let service = fixture_with(
        backend.clone(),
        Arc::new(TracingRotationSink),
        SecretSettings::default(),
    )
    .await;
    (service, backend)
}

#[tokio::test]
async fn add_access_disable_destroy_version() {
    let (service, backend) = fixture().await;
    let admin = principal(ADMIN);
    let reader = principal(ACCESSOR);
    let version = service
        .add_version(&admin, NAME, payload(MARKER))
        .await
        .unwrap();
    assert_eq!(version.name, format!("{NAME}/versions/1"));
    assert_eq!(version.state, SecretVersionState::Enabled);
    let (_, bytes) = service.access(&reader, NAME, "1").await.unwrap();
    assert_eq!(
        serde_json::to_value(bytes).unwrap(),
        json!({"data": STANDARD.encode(MARKER)})
    );
    assert_eq!(
        service.list_versions(&admin, NAME).await.unwrap(),
        vec![version]
    );
    service
        .change_version(&admin, NAME, "1", VersionAction::Disable)
        .await
        .unwrap();
    assert!(matches!(
        service.access(&reader, NAME, "1").await,
        Err(ApiError::FailedPrecondition(_))
    ));
    assert_eq!(backend.reads.load(Ordering::SeqCst), 1);
    service
        .change_version(&admin, NAME, "1", VersionAction::Enable)
        .await
        .unwrap();
    assert!(service.access(&reader, NAME, "1").await.is_ok());
    let destroyed = service
        .change_version(&admin, NAME, "1", VersionAction::Destroy)
        .await
        .unwrap();
    assert_eq!(destroyed.state, SecretVersionState::Destroyed);
    assert_eq!(
        service.get_version(&admin, NAME, "1").await.unwrap(),
        destroyed
    );
    assert!(backend.items.lock().unwrap().values().all(Option::is_none));
    assert!(matches!(
        service
            .change_version(&admin, NAME, "1", VersionAction::Enable)
            .await,
        Err(ApiError::FailedPrecondition(_))
    ));
    assert!(matches!(
        service.access(&reader, NAME, "1").await,
        Err(ApiError::FailedPrecondition(_))
    ));
}

#[tokio::test]
async fn latest_alias_tracks_newest_enabled() {
    let (service, _) = fixture().await;
    let admin = principal(ADMIN);
    let reader = principal(ACCESSOR);
    assert!(matches!(
        service.access(&reader, NAME, "latest").await,
        Err(ApiError::NotFound(_))
    ));
    let first = service
        .add_version(&admin, NAME, payload("one"))
        .await
        .unwrap();
    let second = service
        .add_version(&admin, NAME, payload("two"))
        .await
        .unwrap();
    let set_alias = |id: &str, target: &str| SecretSettings {
        version_aliases: Some(BTreeMap::from([(id.into(), target.into())])),
        ..SecretSettings::default()
    };
    service
        .update(&admin, NAME, set_alias("stable", "2"))
        .await
        .unwrap();
    for (alias, target) in [
        ("latest", "1"),
        ("9bad", "1"),
        ("bad-", "1"),
        ("good", "01"),
        ("good", "42"),
    ] {
        assert!(matches!(
            service.update(&admin, NAME, set_alias(alias, target)).await,
            Err(ApiError::InvalidArgument(_))
        ));
    }
    assert_eq!(
        service.access(&reader, NAME, "latest").await.unwrap().0,
        second
    );
    service
        .change_version(&admin, NAME, "stable", VersionAction::Disable)
        .await
        .unwrap();
    assert_eq!(
        service.access(&reader, NAME, "latest").await.unwrap().0,
        first
    );
    assert!(matches!(
        service.access(&reader, NAME, "stable").await,
        Err(ApiError::FailedPrecondition(_))
    ));
    service
        .change_version(&admin, NAME, "2", VersionAction::Enable)
        .await
        .unwrap();
    assert_eq!(
        service.access(&reader, NAME, "stable").await.unwrap().0,
        second
    );
    service
        .destroy_version(&admin, NAME, "latest", Some(Uuid::new_v4()))
        .await
        .unwrap();
    assert_eq!(
        service.access(&reader, NAME, "latest").await.unwrap().0,
        first
    );
}

#[tokio::test]
async fn expired_secret_inaccessible() {
    let (service, backend) = fixture().await;
    let admin = principal(ADMIN);
    let reader = principal(ACCESSOR);
    let secret = service
        .update(
            &admin,
            NAME,
            SecretSettings {
                ttl: Some(60),
                ..SecretSettings::default()
            },
        )
        .await
        .unwrap();
    assert!(secret.expire_time.unwrap() > now());
    service
        .add_version(&admin, NAME, payload(MARKER))
        .await
        .unwrap();
    service
        .update(
            &admin,
            NAME,
            SecretSettings {
                expire_time: Some(OffsetDateTime::UNIX_EPOCH),
                version_aliases: Some(BTreeMap::from([("normal".into(), "1".into())])),
                ..SecretSettings::default()
            },
        )
        .await
        .unwrap();
    for selector in ["1", "normal", "latest"] {
        assert!(matches!(
            service.access(&reader, NAME, selector).await,
            Err(ApiError::FailedPrecondition(_))
        ));
    }
    assert_eq!(backend.reads.load(Ordering::SeqCst), 0);
    assert!(service.get_version(&admin, NAME, "1").await.is_ok());
}

#[tokio::test]
async fn access_requires_accessor_role() {
    let (service, backend) = fixture().await;
    let admin = principal(ADMIN);
    service
        .add_version(&admin, NAME, payload(MARKER))
        .await
        .unwrap();
    for name in [ADMIN, OWNER, POLICY_ADMIN] {
        let caller = principal(name);
        for selector in ["latest", "missing", "1", "2"] {
            assert!(matches!(
                service.access(&caller, NAME, selector).await,
                Err(ApiError::PermissionDenied(_))
            ));
        }
    }
    let mut policy = service
        .get_policy(&principal(POLICY_ADMIN), NAME)
        .await
        .unwrap();
    policy
        .bindings
        .push(binding("secrets.accessor", "user:other@example.internal"));
    for name in [ADMIN, OWNER, POLICY_ADMIN] {
        assert!(matches!(
            service
                .set_policy(&principal(name), NAME, policy.clone())
                .await,
            Err(ApiError::PermissionDenied(_))
        ));
    }
    assert_eq!(backend.reads.load(Ordering::SeqCst), 0);

    let target = format!("projects/{PROJECT}");
    let mut project = service.iam.get_iam_policy(&target).await.unwrap();
    project.bindings.push(binding("secrets.accessor", OWNER));
    service.iam.set_iam_policy(&target, project).await.unwrap();
    service
        .set_policy(&principal(OWNER), NAME, policy)
        .await
        .unwrap();
    assert!(service
        .access(&principal("user:other@example.internal"), NAME, "1")
        .await
        .is_ok());
    assert!(service
        .get_version(&principal(ACCESSOR), NAME, "1")
        .await
        .is_err());
}

struct TestVerifier;

#[async_trait]
impl TokenVerifier for TestVerifier {
    async fn verify(&self, token: &str) -> Result<AuthenticatedPrincipal> {
        let member = match token {
            "admin" => ADMIN,
            "reader" => ACCESSOR,
            _ => return Err(cv_api::auth::invalid_bearer()),
        };
        Ok(AuthenticatedPrincipal {
            member: member.into(),
            credential_epoch: 0,
            groups: vec![],
            provenance: Provenance::Native,
        })
    }
}

async fn request(app: &Router, method: &str, path: &str, token: &str, body: &str) -> Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_owned()))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn response_json(response: Response) -> Value {
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    serde_json::from_slice(&body).unwrap()
}

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn payload_never_logged() {
    let log = Log::default();
    let capture = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || capture.clone())
        .without_time()
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let (service, _) = fixture().await;
    let store = service.store.clone();
    let app = router(service, Arc::new(TestVerifier));
    let encoded = STANDARD.encode(MARKER);
    let sample = payload(MARKER);
    tracing::trace!(?sample, "Logging redacted payload wrapper for test");
    let versions = format!("/v1/{NAME}/versions");
    let access = format!("{versions}/latest:access");
    let good = json!({"data": encoded}).to_string();
    let bad = json!({"data": format!("{MARKER}*")}).to_string();
    let response = request(&app, "POST", &versions, "admin", &good).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let mut outputs = vec![response_json(response).await.to_string()];
    for (path, token, body, status) in [
        (
            versions.as_str(),
            "admin",
            bad.as_str(),
            StatusCode::BAD_REQUEST,
        ),
        (access.as_str(), "admin", "", StatusCode::FORBIDDEN),
    ] {
        let response = request(&app, "POST", path, token, body).await;
        assert_eq!(response.status(), status);
        outputs.push(response_json(response).await.to_string());
    }
    let response = request(&app, "POST", &access, "reader", "").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(response_json(response).await["payload"]["data"], encoded);
    let (rows, _) = store.range(b"/secrets/", usize::MAX).await.unwrap();
    outputs.extend(
        rows.into_iter()
            .map(|row| String::from_utf8(row.value).unwrap()),
    );
    let traces = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    assert!(traces.contains("redacted payload wrapper"));
    outputs.push(traces);
    for output in outputs {
        assert!(!output.contains(MARKER));
        assert!(!output.contains(&encoded));
    }
}

#[derive(Default)]
struct CaptureRotation(Mutex<Vec<RotationEvent>>);

#[async_trait]
impl RotationSink for CaptureRotation {
    async fn emit(&self, event: RotationEvent) -> Result<()> {
        self.0.lock().unwrap().push(event);
        Ok(())
    }
}

#[tokio::test]
async fn maintenance_emits_due_rotation_and_keeps_schedule() {
    let sink = Arc::new(CaptureRotation::default());
    let scheduled = now() - time::Duration::seconds(3);
    let service = fixture_with(
        Arc::new(MemoryPayloads::default()),
        sink.clone(),
        SecretSettings {
            rotation: Some(Some(Rotation {
                next_rotation_time: scheduled,
                rotation_period: 60,
            })),
            ..SecretSettings::default()
        },
    )
    .await;
    let lease = Sweeper::new(service.store.clone())
        .try_acquire()
        .await
        .unwrap()
        .unwrap();
    service
        .maintain(lease.fence(), std::time::Duration::from_secs(10))
        .await
        .unwrap();
    service
        .maintain(lease.fence(), std::time::Duration::from_secs(10))
        .await
        .unwrap();
    lease.release().await.unwrap();
    assert_eq!(
        *sink.0.lock().unwrap(),
        [RotationEvent {
            secret: NAME.into(),
            scheduled_time: scheduled
        }]
    );
    let secret = service.get(&principal(ADMIN), NAME).await.unwrap();
    assert_eq!(
        secret.rotation.unwrap().next_rotation_time,
        scheduled + time::Duration::seconds(60)
    );
}

#[tokio::test]
async fn destruction_is_fenced_during_openbao_outage() {
    let (service, backend) = fixture().await;
    let admin = principal(ADMIN);
    service
        .add_version(&admin, NAME, payload(MARKER))
        .await
        .unwrap();
    backend.offline.store(true, Ordering::SeqCst);
    assert!(matches!(
        service
            .change_version(&admin, NAME, "1", VersionAction::Destroy)
            .await,
        Err(ApiError::Unavailable(_))
    ));
    assert!(matches!(
        service.access(&principal(ACCESSOR), NAME, "1").await,
        Err(ApiError::FailedPrecondition(_))
    ));
    assert!(matches!(
        service
            .change_version(&admin, NAME, "1", VersionAction::Enable)
            .await,
        Err(ApiError::FailedPrecondition(_))
    ));
    backend.offline.store(false, Ordering::SeqCst);
    let lease = Sweeper::new(service.store.clone())
        .try_acquire()
        .await
        .unwrap()
        .unwrap();
    service
        .maintain(lease.fence(), std::time::Duration::from_secs(10))
        .await
        .unwrap();
    lease.release().await.unwrap();
    assert_eq!(
        service.get_version(&admin, NAME, "1").await.unwrap().state,
        SecretVersionState::Destroyed
    );
}

#[tokio::test]
async fn deletion_seals_an_inflight_write_and_removes_policy() {
    let gate = Arc::new(Gate::default());
    let backend = Arc::new(MemoryPayloads {
        put_gate: Some(gate.clone()),
        ..Default::default()
    });
    let service = fixture_with(
        backend.clone(),
        Arc::new(TracingRotationSink),
        SecretSettings::default(),
    )
    .await;
    let mut policy = service.iam.get_iam_policy(NAME).await.unwrap();
    policy
        .bindings
        .push(binding("secrets.viewer", "user:local@example.internal"));
    service.iam.set_iam_policy(NAME, policy).await.unwrap();
    let writer = service.clone();
    let task = tokio::spawn(async move {
        writer
            .add_version(&principal(ADMIN), NAME, payload(MARKER))
            .await
    });
    gate.started.notified().await;
    service.delete(&principal(ADMIN), NAME).await.unwrap();
    service
        .create(
            &principal(ADMIN),
            PROJECT,
            "export-key",
            SecretSettings::default(),
        )
        .await
        .unwrap();
    gate.finish.notify_one();
    assert!(matches!(task.await.unwrap(), Err(ApiError::Aborted(_))));
    assert!(service
        .list_versions(&principal(ADMIN), NAME)
        .await
        .unwrap()
        .is_empty());
    assert!(backend.items.lock().unwrap().values().all(Option::is_none));
    assert!(matches!(
        service
            .get(&principal("user:local@example.internal"), NAME)
            .await,
        Err(ApiError::PermissionDenied(_))
    ));
}

#[tokio::test]
async fn accessor_revocation_during_backend_read_discards_payload() {
    let gate = Arc::new(Gate::default());
    let backend = Arc::new(MemoryPayloads {
        read_gate: Some(gate.clone()),
        ..Default::default()
    });
    let service = fixture_with(
        backend,
        Arc::new(TracingRotationSink),
        SecretSettings::default(),
    )
    .await;
    service
        .add_version(&principal(ADMIN), NAME, payload(MARKER))
        .await
        .unwrap();
    let reader = service.clone();
    let task = tokio::spawn(async move { reader.access(&principal(ACCESSOR), NAME, "1").await });
    gate.started.notified().await;
    let project = format!("projects/{PROJECT}");
    let mut policy = service.iam.get_iam_policy(&project).await.unwrap();
    policy
        .bindings
        .retain(|binding| binding.role != "secrets.accessor");
    service.iam.set_iam_policy(&project, policy).await.unwrap();
    gate.finish.notify_one();
    assert!(matches!(task.await.unwrap(), Err(ApiError::Aborted(_))));
}

#[tokio::test]
async fn cmek_and_noncanonical_wire_values_are_rejected() {
    let (service, _) = fixture().await;
    let app = router(service, Arc::new(TestVerifier));
    let route = format!("/v1/projects/{PROJECT}/secrets");
    let response = request(
        &app,
        "POST",
        &route,
        "admin",
        &json!({
            "secret_id": "other",
            "secret": {"cmek": "projects/sample-project/regions/region/kms/key-rings/ring/keys/key"}
        })
        .to_string(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let error = response_json(response).await;
    assert_eq!(error["error"]["status"], "FAILED_PRECONDITION");
    assert!(error["error"]["message"]
        .as_str()
        .unwrap()
        .contains("requires a configured KMS backend"));
    let path = format!("/v1/{NAME}");
    let response = request(
        &app,
        "PATCH",
        &path,
        "admin",
        r#"{"replication":{"type":"user_managed","locations":["region"]}}"#,
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let response = request(
        &app,
        "PATCH",
        &path,
        "admin",
        r#"{"replication":{"type":"user-managed","locations":["region"]}}"#,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response_json(response).await["replication"]["type"],
        "user-managed"
    );
    for selector in ["0", "01", "18446744073709551616", "LATEST"] {
        let path = format!("/v1/{NAME}/versions/{selector}");
        assert_eq!(
            request(&app, "GET", &path, "admin", "").await.status(),
            StatusCode::BAD_REQUEST
        );
    }
    let path = format!("/v1/{NAME}/versions/18446744073709551615");
    assert_eq!(
        request(&app, "GET", &path, "admin", "").await.status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn version_ids_cover_the_full_unsigned_range() {
    let (service, _) = fixture().await;
    let mut record = service.find_secret(NAME).await.unwrap().unwrap();
    record.value.last_version = u64::MAX - 1;
    service
        .commit(vec![record.compare()], vec![record.save().unwrap()])
        .await
        .unwrap();
    let admin = principal(ADMIN);
    let version = service
        .add_version(&admin, NAME, payload(MARKER))
        .await
        .unwrap();
    assert_eq!(version.name, format!("{NAME}/versions/{}", u64::MAX));
    assert_eq!(
        service.get_version(&admin, NAME, "latest").await.unwrap(),
        version
    );
    assert!(matches!(
        service.add_version(&admin, NAME, payload(MARKER)).await,
        Err(ApiError::ResourceExhausted(_))
    ));
}

#[tokio::test]
async fn retry_after_503_does_not_destroy_next_version() {
    let (service, backend) = fixture().await;
    let admin = principal(ADMIN);
    for contents in ["first", "second"] {
        service
            .add_version(&admin, NAME, payload(contents))
            .await
            .unwrap();
    }
    let app = router(service.clone(), Arc::new(TestVerifier));
    let path = format!("/v1/{NAME}/versions/latest:destroy");
    let request_id = json!({"request_id": Uuid::new_v4()}).to_string();
    assert_eq!(
        request(&app, "POST", &path, "admin", "").await.status(),
        StatusCode::BAD_REQUEST
    );

    backend.offline.store(true, Ordering::SeqCst);
    let response = request(&app, "POST", &path, "admin", &request_id).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        service
            .get_version(&admin, NAME, "latest")
            .await
            .unwrap()
            .name,
        format!("{NAME}/versions/1")
    );

    // Restart the facade and move latest again before replaying the request.
    let service = Secrets::with_payloads(
        service.store.clone(),
        backend.clone(),
        Arc::new(TracingRotationSink),
        None,
    );
    let app = router(service.clone(), Arc::new(TestVerifier));
    service
        .add_version(&admin, NAME, payload("third"))
        .await
        .unwrap();
    backend.offline.store(false, Ordering::SeqCst);
    let different_path = format!("/v1/{NAME}/versions/1:destroy");
    assert_eq!(
        request(&app, "POST", &different_path, "admin", &request_id)
            .await
            .status(),
        StatusCode::CONFLICT
    );
    for _ in 0..2 {
        let response = request(&app, "POST", &path, "admin", &request_id).await;
        assert_eq!(response.status(), StatusCode::OK);
        let version = response_json(response).await;
        assert_eq!(version["name"], format!("{NAME}/versions/2"));
        assert_eq!(version["state"], "destroyed");
    }
    let reader = principal(ACCESSOR);
    assert!(service.access(&reader, NAME, "1").await.is_ok());
    assert_eq!(
        service
            .access(&reader, NAME, "latest")
            .await
            .unwrap()
            .0
            .name,
        format!("{NAME}/versions/3")
    );

    service.delete(&admin, NAME).await.unwrap();
    service
        .create(&admin, PROJECT, "export-key", SecretSettings::default())
        .await
        .unwrap();
    for contents in ["recreated first", "recreated second"] {
        service
            .add_version(&admin, NAME, payload(contents))
            .await
            .unwrap();
    }
    assert_eq!(
        request(&app, "POST", &path, "admin", &request_id)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert!(service.access(&reader, NAME, "2").await.is_ok());
}

#[tokio::test]
async fn failing_purge_does_not_block_later_jobs() {
    const PURGE_JOBS: &[u8] = b"/secrets/work/purge/";
    let backend = Arc::new(MemoryPayloads {
        blocked_purge_prefix: Some("cloudverve/secrets/sample-project/export-key/".into()),
        ..Default::default()
    });
    let service = fixture_with(
        backend.clone(),
        Arc::new(TracingRotationSink),
        SecretSettings::default(),
    )
    .await;
    let admin = principal(ADMIN);
    let later = service
        .create(&admin, PROJECT, "later", SecretSettings::default())
        .await
        .unwrap();
    backend.offline.store(true, Ordering::SeqCst);
    // Fill the first page with persistent failures and place a recoverable job after it.
    for (name, count) in [(NAME, 16), (later.name.as_str(), 1)] {
        for id in 1..=count {
            service
                .add_version(&admin, name, payload(MARKER))
                .await
                .unwrap();
            assert!(matches!(
                service
                    .destroy_version(&admin, name, &id.to_string(), None)
                    .await,
                Err(ApiError::Unavailable(_))
            ));
        }
    }
    backend.offline.store(false, Ordering::SeqCst);
    let lease = Sweeper::new(service.store.clone())
        .try_acquire()
        .await
        .unwrap()
        .unwrap();
    let at = crate::maintenance::unix_seconds(now()) + 1_000;

    service.maintain_purges(at, &lease.fence()).await.unwrap();
    assert_eq!(
        service
            .get_version(&admin, &later.name, "1")
            .await
            .unwrap()
            .state,
        SecretVersionState::Disabled
    );
    service.maintain_purges(at, &lease.fence()).await.unwrap();
    assert_eq!(
        service
            .get_version(&admin, &later.name, "1")
            .await
            .unwrap()
            .state,
        SecretVersionState::Destroyed
    );

    let (rows, _) = service.store.range(PURGE_JOBS, 17).await.unwrap();
    assert_eq!(rows.len(), 16);
    for row in rows {
        let job: Value = serde_json::from_slice(&row.value).unwrap();
        assert_eq!(job["backoff"], json!({"failures": 1, "retry_at": at + 1}));
    }

    let attempts = backend.purge_attempts.load(Ordering::SeqCst);
    let restarted = Secrets::with_payloads(
        service.store.clone(),
        backend.clone(),
        Arc::new(TracingRotationSink),
        None,
    );
    restarted.maintain_purges(at, &lease.fence()).await.unwrap();
    assert_eq!(backend.purge_attempts.load(Ordering::SeqCst), attempts);
    restarted
        .maintain_purges(at + 1, &lease.fence())
        .await
        .unwrap();
    assert_eq!(backend.purge_attempts.load(Ordering::SeqCst), attempts + 16);
    let (rows, _) = service.store.range(PURGE_JOBS, 17).await.unwrap();
    for row in rows {
        let job: Value = serde_json::from_slice(&row.value).unwrap();
        assert_eq!(job["backoff"], json!({"failures": 2, "retry_at": at + 3}));
    }
    lease.release().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn purges_progress_while_deletes_are_slow() {
    let gate = Arc::new(Gate::default());
    let backend = Arc::new(MemoryPayloads {
        purge_gate: Some((
            "cloudverve/secrets/sample-project/export-key/".into(),
            gate.clone(),
        )),
        ..Default::default()
    });
    let service = fixture_with(
        backend.clone(),
        Arc::new(TracingRotationSink),
        SecretSettings::default(),
    )
    .await;
    let admin = principal(ADMIN);
    let other = service
        .create(&admin, PROJECT, "other", SecretSettings::default())
        .await
        .unwrap();
    for name in [NAME, other.name.as_str()] {
        service
            .add_version(&admin, name, payload(MARKER))
            .await
            .unwrap();
    }

    backend.offline.store(true, Ordering::SeqCst);
    assert!(matches!(
        service.delete(&admin, NAME).await,
        Err(ApiError::Unavailable(_))
    ));
    assert!(matches!(
        service
            .destroy_version(&admin, &other.name, "1", None)
            .await,
        Err(ApiError::Unavailable(_))
    ));
    backend.offline.store(false, Ordering::SeqCst);

    let lease = Sweeper::new(service.store.clone())
        .try_acquire()
        .await
        .unwrap()
        .unwrap();
    let pass_budget = std::time::Duration::from_secs(10);
    let start = Instant::now();
    let result = service.maintain(lease.fence(), pass_budget).await;
    assert_eq!(
        result,
        Err(ApiError::Unavailable(
            "Secret delete maintenance timed out".into()
        ))
    );
    assert_eq!(start.elapsed(), pass_budget / 2);
    tokio::time::timeout(std::time::Duration::ZERO, gate.started.notified())
        .await
        .expect("the delete job started its backend request");
    assert!(
        service
            .find_secret(NAME)
            .await
            .unwrap()
            .unwrap()
            .value
            .deleting
    );
    assert_eq!(
        service
            .get_version(&admin, &other.name, "1")
            .await
            .unwrap()
            .state,
        SecretVersionState::Destroyed
    );
    lease.release().await.unwrap();
}

#[tokio::test]
async fn pinned_version_rejects_revocation_and_same_name_recreation() {
    let (service, _) = fixture().await;
    let admin = principal(ADMIN);
    let reader = principal(ACCESSOR);
    let version = 1.try_into().unwrap();
    service
        .add_version(&admin, NAME, payload("original peer key"))
        .await
        .unwrap();
    let old = service.pin_version(&admin, NAME, version).await.unwrap();
    assert_eq!(
        &*service
            .access_pinned(&reader, old, version)
            .await
            .unwrap()
            .into_bytes()
            .unwrap(),
        b"original peer key"
    );
    service
        .change_version(&admin, NAME, "1", VersionAction::Disable)
        .await
        .unwrap();
    assert!(matches!(
        service.access_pinned(&reader, old, version).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    service.delete(&admin, NAME).await.unwrap();
    service
        .create(&admin, PROJECT, "export-key", SecretSettings::default())
        .await
        .unwrap();
    service
        .add_version(&admin, NAME, payload("replacement peer key"))
        .await
        .unwrap();
    let new = service.pin_version(&admin, NAME, version).await.unwrap();
    assert_ne!(old, new);
    assert!(matches!(
        service.access_pinned(&reader, old, version).await,
        Err(ApiError::NotFound(_))
    ));
    assert!(matches!(
        crate::registered_version(&*service.store, old, version).await,
        Err(ApiError::NotFound(_))
    ));
    assert_eq!(
        &*service
            .access_pinned(&reader, new, version)
            .await
            .unwrap()
            .into_bytes()
            .unwrap(),
        b"replacement peer key"
    );
}
