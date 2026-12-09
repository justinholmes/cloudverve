#[cfg(unix)]
mod first_control;
#[cfg(unix)]
mod follower;

use std::{
    future::Future,
    task::{Context, Poll, Waker},
};

use aws_lc_rs::{rand::SystemRandom, signature::Ed25519KeyPair};
use axum::{
    body::{to_bytes, Body},
    http::{
        header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER},
        Method, Request, StatusCode,
    },
    response::Response,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use cv_iam::{Binding, Member};
use cv_meta::ManualClock;
use cv_token::{Claims, SigningKey, SigningKeyProvider, TokenType, VerificationKey};
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

use super::*;

const ISSUER: &str = "https://issuer.example.internal";
const AUDIENCE: &str = "control.example.internal";

struct TestKey(SigningKey);

impl SigningKeyProvider for TestKey {
    fn current(&self) -> cv_token::Result<SigningKey> {
        Ok(self.0.clone())
    }

    fn verification_keys(&self) -> cv_token::Result<Vec<VerificationKey>> {
        Ok(vec![self.0.verification_key().clone()])
    }
}

struct Fixture {
    store: Arc<dyn MetaStore>,
    repo: Arc<IamRepo<dyn MetaStore>>,
    tokens: Arc<Tokens>,
    key: Arc<TestKey>,
    app: Router,
}

impl Fixture {
    fn new(store: Arc<dyn MetaStore>, ttl: u32) -> Self {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8v1(&SystemRandom::new()).unwrap();
        let key = Arc::new(TestKey(SigningKey::from_pkcs8(pkcs8.as_ref()).unwrap()));
        let tokens =
            Arc::new(Tokens::new(ISSUER.into(), AUDIENCE.into(), ttl, key.clone()).unwrap());
        let repo = Arc::new(IamRepo::from_shared(store.clone()));
        let app = app(
            store.clone(),
            repo.clone(),
            tokens.clone(),
            None,
            None,
            None,
            false,
        );
        Self {
            store,
            repo,
            tokens,
            key,
            app,
        }
    }

    fn memory() -> Self {
        Self::new(Arc::new(MemStore::new()), 900)
    }

    fn restart(&self) -> Self {
        let repo = Arc::new(IamRepo::from_shared(self.store.clone()));
        let app = app(
            self.store.clone(),
            repo.clone(),
            self.tokens.clone(),
            None,
            None,
            None,
            false,
        );
        Self {
            store: self.store.clone(),
            repo,
            tokens: self.tokens.clone(),
            key: self.key.clone(),
            app,
        }
    }

    async fn bootstrap(&self) -> (String, String) {
        let mut output = Vec::new();
        init_admin(
            self.store.as_ref(),
            &self.repo,
            false,
            false,
            Destination::Writer(&mut output),
        )
        .await
        .unwrap();
        read_credential(output)
    }

    async fn admin_token(&self) -> String {
        let (key, secret) = self.bootstrap().await;
        let response = self
            .app
            .clone()
            .oneshot(token_request(&key, &secret, false))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        token(&json_body(response).await)
    }

    async fn account_credentials(&self, name: &str, role: Option<&str>) -> (String, String) {
        let account = self
            .repo
            .create_service_account(ADMIN_PROJECT, name)
            .await
            .unwrap();
        if let Some(role) = role {
            let target = format!("projects/{ADMIN_PROJECT}");
            let mut policy = self.repo.get_iam_policy(&target).await.unwrap();
            policy.bindings.push(Binding {
                role: role.into(),
                members: vec![Member::ServiceAccount {
                    account: account.id(),
                    uid: None,
                }],
                import_pair: None,
            });
            self.repo.set_iam_policy(&target, policy).await.unwrap();
        }
        self.repo.create_access_key(&account.id()).await.unwrap()
    }

    async fn account_token(&self, name: &str, role: Option<&str>) -> String {
        let (key, secret) = self.account_credentials(name, role).await;
        self.exchange(&key, &secret).await
    }

    async fn exchange(&self, key: &str, secret: &str) -> String {
        let response = self
            .app
            .clone()
            .oneshot(token_request(key, secret, false))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        token(&json_body(response).await)
    }

    async fn issue_key(&self, bearer: &str, account: &str) -> (String, String) {
        let path = format!("{}/keys", account_path(account));
        let response = self
            .request(
                Method::POST,
                &path,
                Some(bearer),
                Some(json!({"request_id": Uuid::new_v4()})),
            )
            .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = json_body(response).await;
        (
            body["key_id"].as_str().unwrap().into(),
            body["secret"].as_str().unwrap().into(),
        )
    }

    async fn request(
        &self,
        method: Method,
        uri: &str,
        bearer: Option<&str>,
        payload: Option<Value>,
    ) -> Response {
        let mut request = Request::builder().method(method).uri(uri);
        if let Some(bearer) = bearer {
            request = request.header(AUTHORIZATION, format!("Bearer {bearer}"));
        }
        let body = match payload {
            Some(payload) => {
                request = request.header(CONTENT_TYPE, "application/json");
                Body::from(payload.to_string())
            }
            None => Body::empty(),
        };
        self.app
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap()
    }

    async fn get_operation(&self, operation: &Value, bearer: &str) -> Value {
        let path = format!("/v1/{}", operation["name"].as_str().unwrap());
        let response = self.request(Method::GET, &path, Some(bearer), None).await;
        assert_eq!(response.status(), StatusCode::OK);
        json_body(response).await
    }

    async fn submit(&self, project: &str, admin: &str, request_id: Uuid) -> Response {
        self.request(
            Method::POST,
            "/v1/projects",
            Some(admin),
            Some(json!({
                "project_id": project, "request_id": request_id,
            })),
        )
        .await
    }
}

fn token_request(key: &str, secret: &str, basic: bool) -> Request<Body> {
    let mut request =
        Request::post("/v1/token").header(CONTENT_TYPE, "application/x-www-form-urlencoded");
    let mut form = "grant_type=client_credentials".to_owned();
    if basic {
        request = request.header(
            AUTHORIZATION,
            format!("Basic {}", STANDARD.encode(format!("{key}:{secret}"))),
        );
    } else {
        form.push_str(&format!("&client_id={key}&client_secret={secret}"));
    }
    request.body(Body::from(form)).unwrap()
}

fn read_credential(output: Vec<u8>) -> (String, String) {
    let output = String::from_utf8(output).unwrap();
    assert_eq!(output.lines().count(), 1);
    let (id, secret) = output.trim_end().split_once(' ').unwrap();
    assert_eq!(id.len(), 23);
    assert_eq!(secret.len(), 40);
    (id.into(), secret.into())
}

fn token(response: &Value) -> String {
    response["access_token"].as_str().unwrap().to_owned()
}

async fn json_body(response: Response) -> Value {
    serde_json::from_slice(&to_bytes(response.into_body(), 128 * 1024).await.unwrap()).unwrap()
}

#[tokio::test]
async fn bootstrap_admin_then_create_project() {
    let fixture = Fixture::memory();
    let admin = fixture.admin_token().await;
    let request_id = Uuid::new_v4();
    let response = fixture.submit("project-one", &admin, request_id).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let pending = json_body(response).await;
    assert_eq!(pending["state"], "pending");
    assert_eq!(fixture.get_operation(&pending, &admin).await, pending);
    maintenance_pass(
        &Sweeper::new(fixture.store.clone()),
        &ProjectCreates::new(fixture.store.clone(), fixture.repo.clone()),
        None,
    )
    .await
    .unwrap();
    let completed = fixture.get_operation(&pending, &admin).await;
    assert_eq!(completed["state"], "done");
    assert_eq!(completed["response"]["id"], "project-one");
    let project = fixture
        .store
        .get(b"/iam/projects/project-one")
        .await
        .unwrap()
        .unwrap();
    let policy = fixture
        .store
        .get(b"/iam/policies/projects/project-one")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(project.mod_revision, policy.mod_revision);
    let policy = fixture
        .repo
        .get_iam_policy("projects/project-one")
        .await
        .unwrap();
    assert_eq!(policy.bindings.len(), 1);
    assert_eq!(policy.bindings[0].role, "project.owner");
    assert!(policy.bindings[0].members[0]
        .to_string()
        .starts_with(&format!("{}#", member_for(ADMIN_ACCOUNT))));
    assert_eq!(
        json_body(fixture.submit("project-one", &admin, request_id).await).await,
        pending
    );
    assert_eq!(
        fixture
            .submit("project-two", &admin, request_id)
            .await
            .status(),
        StatusCode::CONFLICT
    );
    let path = "/v1/projects/project-one";
    assert_eq!(
        fixture
            .request(Method::GET, path, Some(&admin), None)
            .await
            .status(),
        StatusCode::OK
    );
    let delete = format!("{path}?request_id={}", Uuid::new_v4());
    for _ in 0..2 {
        assert_eq!(
            fixture
                .request(Method::DELETE, &delete, Some(&admin), None)
                .await
                .status(),
            StatusCode::NO_CONTENT
        );
    }
    let duplicate = json_body(fixture.submit("project-one", &admin, Uuid::new_v4()).await).await;
    maintenance_pass(
        &Sweeper::new(fixture.store.clone()),
        &ProjectCreates::new(fixture.store.clone(), fixture.repo.clone()),
        None,
    )
    .await
    .unwrap();
    let failed = fixture.get_operation(&duplicate, &admin).await;
    assert_eq!(failed["state"], "done");
    assert_eq!(failed["error"]["status"], "ALREADY_EXISTS");
}

#[tokio::test]
async fn token_exchange_then_authorized_call() {
    let fixture = Fixture::new(Arc::new(MemStore::new()), 3600);
    let (key, secret) = fixture.bootstrap().await;
    let response = fixture
        .app
        .clone()
        .oneshot(token_request(&key, &secret, true))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    let response = json_body(response).await;
    assert_eq!(response["token_type"], "Bearer");
    assert_eq!(response["expires_in"], 3600);
    let access_token = token(&response);
    let claims = cv_token::verify(
        &fixture.tokens.verification_keys,
        &access_token,
        &cv_token::Expectations {
            issuer: ISSUER,
            audience: AUDIENCE,
            leeway: Duration::ZERO,
            token_type: TokenType::Access,
        },
    )
    .unwrap();
    let email = format!("{ADMIN_PROJECT}/{ADMIN_ACCOUNT}");
    let account = fixture.repo.get_service_account(&email).await.unwrap();
    assert_eq!(claims.sub, format!("sa:{email}"));
    assert_eq!(claims.cv_epoch, Some(0));
    assert_eq!(claims.cv_uid.as_deref(), Some(account.uid.as_str()));
    assert_eq!(claims.exp - claims.iat, 3600);
    let project = format!("/v1/projects/{ADMIN_PROJECT}");
    assert_eq!(
        fixture
            .request(Method::GET, &project, Some(&access_token), None)
            .await
            .status(),
        StatusCode::OK
    );

    for (claims, kind) in [
        (claims.clone(), TokenType::Identity),
        (
            Claims {
                iss: "https://wrong.example.internal/".into(),
                ..claims.clone()
            },
            TokenType::Access,
        ),
        (
            Claims {
                aud: cv_token::Audience::Single("wrong".into()),
                ..claims
            },
            TokenType::Access,
        ),
    ] {
        let bad = cv_token::mint(fixture.key.as_ref(), &claims, kind).unwrap();
        let response = fixture
            .request(Method::GET, &project, Some(&bad), None)
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            json_body(response).await["error"]["message"],
            "Valid bearer token required"
        );
    }
}

#[tokio::test]
async fn viewer_cannot_set_policy() {
    let fixture = Fixture::memory();
    fixture.bootstrap().await;
    let viewer = fixture
        .account_token("reader", Some("project.viewer"))
        .await;
    let root = format!("/v1/projects/{ADMIN_PROJECT}");
    let policy = fixture
        .request(
            Method::POST,
            &format!("{root}:get-policy"),
            Some(&viewer),
            None,
        )
        .await;
    assert_eq!(policy.status(), StatusCode::OK);
    let set = fixture
        .request(
            Method::POST,
            &format!("{root}:set-policy"),
            Some(&viewer),
            Some(json!({
                "request_id": Uuid::new_v4(), "policy": json_body(policy).await,
            })),
        )
        .await;
    assert_eq!(set.status(), StatusCode::FORBIDDEN);
    let test = fixture
        .request(
            Method::POST,
            &format!("{root}:test-permissions"),
            Some(&viewer),
            Some(json!({
                "permissions": ["projects:projects.get", "iam:policies.set", "unknown"],
            })),
        )
        .await;
    assert_eq!(test.status(), StatusCode::OK);
    assert_eq!(
        json_body(test).await,
        json!({"permissions": ["projects:projects.get"]})
    );
}

#[tokio::test]
async fn oidc_documents_served() {
    let fixture = Fixture::memory();
    let oidc = fixture
        .request(Method::GET, "/.well-known/openid-configuration", None, None)
        .await;
    assert_eq!(oidc.status(), StatusCode::OK);
    let oidc = json_body(oidc).await;
    assert_eq!(oidc["issuer"], ISSUER);
    assert_eq!(oidc["jwks_uri"], format!("{ISSUER}/v1/jwks"));
    assert_eq!(
        oidc["id_token_signing_alg_values_supported"],
        json!(["EdDSA"])
    );
    assert!(oidc.get("authorization_endpoint").is_none());

    let oauth = fixture
        .request(
            Method::GET,
            "/.well-known/oauth-authorization-server",
            None,
            None,
        )
        .await;
    assert_eq!(oauth.status(), StatusCode::OK);
    let oauth = json_body(oauth).await;
    assert_eq!(oauth["issuer"], ISSUER);
    assert_eq!(oauth["jwks_uri"], oidc["jwks_uri"]);
    assert_eq!(oauth["token_endpoint"], format!("{ISSUER}/v1/token"));
    assert_eq!(
        oauth["grant_types_supported"],
        json!(["client_credentials"])
    );
    assert_eq!(
        oauth["token_endpoint_auth_methods_supported"],
        json!(["client_secret_post", "client_secret_basic"])
    );

    let jwks = fixture.request(Method::GET, "/v1/jwks", None, None).await;
    assert_eq!(jwks.status(), StatusCode::OK);
    let jwks = json_body(jwks).await;
    assert_eq!(
        jwks["keys"][0]["kid"],
        fixture.tokens.verification_keys[0].kid()
    );
    assert_eq!(jwks["keys"][0]["crv"], "Ed25519");
}

#[test]
fn memory_mode_rejected_in_production_profile() {
    let settings: config::Settings = serde_json::from_value(
        json!({"profile": "production", "meta": {"mode": "memory"}, "token_ttl_secs": 900}),
    )
    .unwrap();
    assert!(matches!(
        Config::try_from(settings),
        Err(config::ConfigError::Invalid(
            "meta.mode = memory requires profile = evaluation"
        ))
    ));
}

#[tokio::test]
async fn disabled_service_account_token_rejected() {
    let fixture = Fixture::memory();
    let admin = fixture.admin_token().await;
    let reader = fixture
        .account_token("reader", Some("project.viewer"))
        .await;
    let project = format!("/v1/projects/{ADMIN_PROJECT}");
    assert_eq!(
        fixture
            .request(Method::GET, &project, Some(&reader), None)
            .await
            .status(),
        StatusCode::OK
    );
    let account_path = format!("{project}/service-accounts/reader");
    let request_id = Uuid::new_v4();
    let response = fixture
        .request(
            Method::PATCH,
            &account_path,
            Some(&admin),
            Some(json!({
                "request_id": request_id, "disabled": true,
            })),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["disabled"], true);
    let rejected = fixture
        .request(Method::GET, &project, Some(&reader), None)
        .await;
    let missing = fixture.request(Method::GET, &project, None, None).await;
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(json_body(rejected).await, json_body(missing).await);
}

#[derive(Default)]
struct DenyLiveReads {
    inner: MemStore,
    deny: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl MetaStore for DenyLiveReads {
    async fn get(&self, key: &[u8]) -> Result<Option<cv_meta::KeyValue>, cv_meta::MetaError> {
        if self.deny.load(std::sync::atomic::Ordering::Relaxed)
            && key.starts_with(b"/iam/service-accounts/")
        {
            return Err(cv_meta::MetaError::PermissionDenied(
                "internal fabric identity detail".into(),
            ));
        }
        self.inner.get(key).await
    }

    async fn range(
        &self,
        prefix: &[u8],
        limit: usize,
    ) -> Result<(Vec<cv_meta::KeyValue>, cv_meta::Revision), cv_meta::MetaError> {
        self.inner.range(prefix, limit).await
    }

    async fn put(
        &self,
        key: Vec<u8>,
        value: Vec<u8>,
        lease: Option<cv_meta::LeaseId>,
    ) -> Result<cv_meta::Revision, cv_meta::MetaError> {
        self.inner.put(key, value, lease).await
    }

    async fn delete(&self, key: Vec<u8>) -> Result<cv_meta::Revision, cv_meta::MetaError> {
        self.inner.delete(key).await
    }

    async fn txn(
        &self,
        compares: Vec<cv_meta::Compare>,
        success: Vec<cv_meta::Op>,
        failure: Vec<cv_meta::Op>,
    ) -> Result<cv_meta::TxnResult, cv_meta::MetaError> {
        self.inner.txn(compares, success, failure).await
    }

    async fn lease_grant(&self, ttl_s: u32) -> Result<cv_meta::LeaseId, cv_meta::MetaError> {
        self.inner.lease_grant(ttl_s).await
    }

    async fn lease_keepalive(&self, id: cv_meta::LeaseId) -> Result<u32, cv_meta::MetaError> {
        self.inner.lease_keepalive(id).await
    }

    async fn lease_keepalive_if(
        &self,
        id: cv_meta::LeaseId,
        compare: cv_meta::Compare,
    ) -> Result<Option<u32>, cv_meta::MetaError> {
        self.inner.lease_keepalive_if(id, compare).await
    }

    async fn lease_revoke(&self, id: cv_meta::LeaseId) -> Result<(), cv_meta::MetaError> {
        self.inner.lease_revoke(id).await
    }

    async fn watch(
        &self,
        prefix: &[u8],
        from: cv_meta::Revision,
    ) -> Result<cv_meta::WatchStream, cv_meta::MetaError> {
        self.inner.watch(prefix, from).await
    }
}

#[tokio::test]
async fn live_principal_permission_denied_returns_generic_403() {
    let store = Arc::new(DenyLiveReads::default());
    let fixture = Fixture::new(store.clone(), 900);
    let token = fixture.admin_token().await;
    let path = format!("/v1/projects/{ADMIN_PROJECT}");
    let response = fixture
        .request(Method::GET, &path, Some(&token), None)
        .await;
    assert_eq!(response.status(), StatusCode::OK);

    store.deny.store(true, std::sync::atomic::Ordering::Relaxed);
    let response = fixture
        .request(Method::GET, &path, Some(&token), None)
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(!response.headers().contains_key("www-authenticate"));
    assert_eq!(
        json_body(response).await,
        json!({
            "error": {"code": 403, "status": "PERMISSION_DENIED", "message": "Permission denied"}
        })
    );
}

#[test]
fn token_endpoint_saturation_429() {
    // Argon2 admission is process-wide. Filling it here must not reject
    // tokens for other tests running in parallel.
    const ISOLATED: &str = "CV_TEST_ISOLATED_TOKEN_SATURATION";
    if std::env::var_os(ISOLATED).is_none() {
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::token_endpoint_saturation_429"])
            .env(ISOLATED, "1")
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        return;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let fixture = Fixture::memory();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            started_tx.send(()).unwrap();
            let _ = release_rx.recv();
        });
        started_rx.await.unwrap();
        // Block hash execution, filling both the active slots and the 64 queued slots.
        let active_slots =
            std::thread::available_parallelism().map_or(2, |cpus| cpus.get().clamp(2, 8));
        let capacity = active_slots + 64;
        let mut pending = Vec::new();
        let mut rejected = None;
        for _ in 0..=capacity {
            let request = token_request(
                "cvkaaaaaaaaaaaaaaaaaaaa",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                false,
            );
            let mut exchange = Box::pin(fixture.app.clone().oneshot(request));
            let poll = exchange
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()));
            match poll {
                Poll::Pending => pending.push(exchange),
                Poll::Ready(response) => {
                    rejected = Some(response.unwrap());
                    break;
                }
            }
        }
        assert_eq!(
            pending.len(),
            capacity,
            "requests admitted before rejection"
        );
        drop(pending);
        release_tx.send(()).unwrap();
        blocker.await.unwrap();
        let rejected = rejected.expect("Argon2's admission queue must saturate");
        assert_eq!(rejected.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(rejected.headers()[RETRY_AFTER], "1");
        assert_eq!(
            json_body(rejected).await["error"]["status"],
            "RESOURCE_EXHAUSTED"
        );
    });
}

#[tokio::test]
async fn operation_worker_resumes_after_restart() {
    let clock = ManualClock::new();
    let store = Arc::new(MemStore::with_clock(clock.clone()));
    let first = Fixture::new(store.clone(), 900);
    let admin = first.admin_token().await;
    let request_id = Uuid::new_v4();
    let pending = json_body(first.submit("project-restart", &admin, request_id).await).await;
    assert_eq!(pending["state"], "pending");
    let crashed_lease = Sweeper::new(first.store.clone())
        .try_acquire()
        .await
        .unwrap()
        .unwrap();
    let restarted = first.restart();
    drop(first);
    let sweeper = Sweeper::new(restarted.store.clone());
    let projects = ProjectCreates::new(restarted.store.clone(), restarted.repo.clone());
    maintenance_pass(&sweeper, &projects, None).await.unwrap();
    assert_eq!(restarted.get_operation(&pending, &admin).await, pending);
    assert!(restarted.repo.get_project("project-restart").await.is_err());

    clock.advance(Duration::from_secs(31));
    store.tick();
    assert!(matches!(
        projects.finish_pending(&crashed_lease, 16).await,
        Err(ApiError::Aborted(_))
    ));
    assert!(restarted.repo.get_project("project-restart").await.is_err());
    let worker = tokio::spawn(run_maintenance(
        restarted.store.clone(),
        restarted.repo.clone(),
        None,
    ));
    let completed = timeout(Duration::from_secs(5), async {
        loop {
            let operation = restarted.get_operation(&pending, &admin).await;
            if operation["state"] == "done" {
                break operation;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    worker.abort();
    let _ = worker.await;
    assert_eq!(completed["response"]["id"], "project-restart");
    let project = restarted
        .store
        .get(b"/iam/projects/project-restart")
        .await
        .unwrap()
        .unwrap();
    clock.advance(Duration::from_secs(31));
    store.tick();
    maintenance_pass(&sweeper, &projects, None).await.unwrap();
    assert_eq!(
        restarted
            .store
            .get(&project.key)
            .await
            .unwrap()
            .unwrap()
            .mod_revision,
        project.mod_revision
    );
    assert_eq!(restarted.get_operation(&pending, &admin).await, completed);
    assert_eq!(
        json_body(
            restarted
                .submit("project-restart", &admin, request_id)
                .await
        )
        .await,
        pending
    );
}

#[tokio::test]
async fn init_admin_idempotent() {
    let fixture = Fixture::memory();
    let (left, right) = tokio::join!(
        async {
            let mut writer = Vec::new();
            (
                init_admin(
                    fixture.store.as_ref(),
                    &fixture.repo,
                    false,
                    false,
                    Destination::Writer(&mut writer),
                )
                .await,
                writer,
            )
        },
        async {
            let mut writer = Vec::new();
            (
                init_admin(
                    fixture.store.as_ref(),
                    &fixture.repo,
                    false,
                    false,
                    Destination::Writer(&mut writer),
                )
                .await,
                writer,
            )
        },
    );
    let mut results = [left, right];
    results.sort_by_key(|(result, _)| result.is_err());
    let [(first, output), (second, repeated)] = results;
    first.unwrap();
    let (key, secret) = read_credential(output);
    assert!(matches!(
        second.unwrap_err().downcast_ref::<cv_iam::IamError>(),
        Some(cv_iam::IamError::AlreadyExists(_))
    ));
    assert!(repeated.is_empty());

    let initial = fixture.repo.verify_access_key(&key, &secret).await.unwrap();
    let mut output = Vec::new();
    init_admin(
        fixture.store.as_ref(),
        &fixture.repo,
        true,
        false,
        Destination::Writer(&mut output),
    )
    .await
    .unwrap();
    let (another_key, another_secret) = read_credential(output);
    assert_ne!(key, another_key);
    assert!(matches!(
        fixture.repo.verify_access_key(&key, &secret).await,
        Err(cv_iam::IamError::Unauthenticated)
    ));
    let forced = fixture
        .repo
        .verify_access_key(&another_key, &another_secret)
        .await
        .unwrap();
    assert_eq!(initial.member(), forced.member());
    assert_eq!(forced.credential_epoch(), initial.credential_epoch() + 1);
    assert_eq!(
        fixture
            .repo
            .list_service_accounts(ADMIN_PROJECT)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn iam_read_denial_is_independent_of_existence() {
    let fixture = Fixture::memory();
    let admin = fixture.admin_token().await;
    let outsider = fixture.account_token("outsider", None).await;
    let root = format!("/v1/projects/{ADMIN_PROJECT}");
    for (method, exists, absent, payload) in [
        (
            Method::POST,
            format!("{root}:get-policy"),
            "/v1/projects/not-found:get-policy".into(),
            None,
        ),
        (
            Method::POST,
            format!("{root}:test-permissions"),
            "/v1/projects/not-found:test-permissions".into(),
            Some(json!({"permissions": []})),
        ),
        (
            Method::GET,
            format!("{root}/service-accounts/admin"),
            format!("{root}/service-accounts/missing"),
            None,
        ),
        (
            Method::GET,
            format!("{root}/service-accounts"),
            "/v1/projects/not-found/service-accounts".into(),
            None,
        ),
    ] {
        let existing = fixture
            .request(method.clone(), &exists, Some(&outsider), payload.clone())
            .await;
        let missing = fixture
            .request(method, &absent, Some(&outsider), payload)
            .await;
        assert_eq!(existing.status(), StatusCode::FORBIDDEN);
        assert_eq!(missing.status(), StatusCode::FORBIDDEN);
        assert_eq!(json_body(existing).await, json_body(missing).await);
    }
    assert_eq!(
        fixture
            .request(
                Method::GET,
                &format!("{root}/service-accounts/missing"),
                Some(&admin),
                None
            )
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn policy_replay_preserves_original_etag_and_stale_write_conflicts() {
    let fixture = Fixture::memory();
    let admin = fixture.admin_token().await;
    let target = format!("/v1/projects/{ADMIN_PROJECT}");
    let initial = fixture
        .request(
            Method::POST,
            &format!("{target}:get-policy"),
            Some(&admin),
            None,
        )
        .await;
    let policy = json_body(initial).await;
    let setter = format!("{target}:set-policy");
    let body = json!({"policy": policy, "request_id": Uuid::new_v4()});
    let (left, right) = tokio::join!(
        fixture.request(Method::POST, &setter, Some(&admin), Some(body.clone())),
        fixture.request(Method::POST, &setter, Some(&admin), Some(body.clone())),
    );
    assert_eq!(left.status(), StatusCode::OK);
    assert_eq!(right.status(), StatusCode::OK);
    let updated = json_body(left).await;
    assert_eq!(json_body(right).await, updated);
    assert_ne!(updated["etag"], policy["etag"]);
    let stale = fixture
        .request(
            Method::POST,
            &setter,
            Some(&admin),
            Some(json!({
                "policy": policy, "request_id": Uuid::new_v4(),
            })),
        )
        .await;
    assert_eq!(stale.status(), StatusCode::CONFLICT);
    let next = fixture
        .request(
            Method::POST,
            &setter,
            Some(&admin),
            Some(json!({
                "policy": updated, "request_id": Uuid::new_v4(),
            })),
        )
        .await;
    assert_eq!(next.status(), StatusCode::OK);
    assert_ne!(json_body(next).await["etag"], updated["etag"]);
    let replay = fixture
        .request(Method::POST, &setter, Some(&admin), Some(body))
        .await;
    assert_eq!(json_body(replay).await, updated);
}

#[tokio::test]
async fn service_account_crud_and_key_replay() {
    let fixture = Fixture::memory();
    let admin = fixture.admin_token().await;
    let collection = format!("/v1/projects/{ADMIN_PROJECT}/service-accounts");
    let response = fixture
        .request(
            Method::POST,
            &collection,
            Some(&admin),
            Some(json!({
                "account_id": "agent", "request_id": Uuid::new_v4(),
            })),
        )
        .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let account = json_body(response).await;
    assert_eq!(
        account["name"],
        format!("projects/{ADMIN_PROJECT}/service-accounts/agent")
    );
    let endpoint = format!("/v1/{}", account["name"].as_str().unwrap());
    let get = fixture
        .request(Method::GET, &endpoint, Some(&admin), None)
        .await;
    assert_eq!(json_body(get).await, account);
    let list = fixture
        .request(Method::GET, &collection, Some(&admin), None)
        .await;
    assert_eq!(
        json_body(list).await["service_accounts"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let path = format!("{endpoint}/keys");
    let input = json!({"request_id": Uuid::new_v4()});
    let (first, second) = tokio::join!(
        fixture.request(Method::POST, &path, Some(&admin), Some(input.clone())),
        fixture.request(Method::POST, &path, Some(&admin), Some(input)),
    );
    assert_eq!(first.status(), StatusCode::CREATED);
    assert_eq!(second.status(), StatusCode::CREATED);
    let (first, second) = (json_body(first).await, json_body(second).await);
    assert_eq!(first["key_id"], second["key_id"]);
    let secrets: Vec<_> = [first["secret"].as_str(), second["secret"].as_str()]
        .into_iter()
        .flatten()
        .collect();
    assert_eq!(secrets.len(), 1);
    let key_id = first["key_id"].as_str().unwrap();
    let (entries, _) = fixture.store.range(b"", usize::MAX).await.unwrap();
    assert!(entries
        .iter()
        .all(|entry| !String::from_utf8_lossy(&entry.value).contains(secrets[0])));

    let key_path = format!("{endpoint}/keys/{key_id}");
    let get = fixture
        .request(Method::GET, &key_path, Some(&admin), None)
        .await;
    assert_eq!(
        json_body(get).await,
        json!({
            "name": key_path.strip_prefix("/v1/").unwrap(), "key_id": key_id, "disabled": false,
        })
    );
    for (action, disabled) in [("disable", true), ("enable", false)] {
        let response = fixture
            .request(
                Method::POST,
                &format!("{key_path}:{action}"),
                Some(&admin),
                Some(json!({"request_id": Uuid::new_v4()})),
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(json_body(response).await["disabled"], disabled);
        assert_eq!(
            fixture
                .repo
                .verify_access_key(key_id, secrets[0])
                .await
                .is_ok(),
            !disabled
        );
    }

    let delete = format!("{endpoint}?request_id={}", Uuid::new_v4());
    assert_eq!(
        fixture
            .request(Method::DELETE, &delete, Some(&admin), None)
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    let exchange = fixture
        .app
        .clone()
        .oneshot(token_request(key_id, secrets[0], false))
        .await
        .unwrap();
    assert_eq!(exchange.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn recreated_account_cannot_use_old_token_or_binding() {
    let fixture = Fixture::memory();
    fixture.bootstrap().await;
    let token_before = fixture
        .account_token("recycled", Some("project.viewer"))
        .await;
    let project = format!("/v1/projects/{ADMIN_PROJECT}");
    assert_eq!(
        fixture
            .request(Method::GET, &project, Some(&token_before), None)
            .await
            .status(),
        StatusCode::OK
    );
    let email = format!("{ADMIN_PROJECT}/recycled");
    fixture.repo.delete_service_account(&email).await.unwrap();
    let token_after = fixture.account_token("recycled", None).await;

    assert_eq!(
        fixture
            .request(Method::GET, &project, Some(&token_before), None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        fixture
            .request(Method::GET, &project, Some(&token_after), None)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn account_update_rejects_replaced_target() {
    struct ReplaceOnAuthorization(Arc<IamAuth>);

    #[async_trait::async_trait]
    impl cv_api::PolicySource for ReplaceOnAuthorization {
        async fn has_permission(
            &self,
            caller: &cv_api::AuthenticatedPrincipal,
            resource: &str,
            permission: &str,
        ) -> cv_api::PolicyDecision {
            let decision = self.0.has_permission(caller, resource, permission).await;
            if decision == cv_api::PolicyDecision::Allow
                && permission == "iam:service-accounts.disable"
            {
                let (project, name) = cv_iam::ResourceName::parse(resource)
                    .unwrap()
                    .account()
                    .unwrap();
                self.0
                    .repo
                    .delete_service_account(&format!("{project}/{name}"))
                    .await
                    .unwrap();
                self.0
                    .repo
                    .create_service_account(ADMIN_PROJECT, "replacement")
                    .await
                    .unwrap();
            }
            decision
        }
    }

    let mut fixture = Fixture::memory();
    let admin = fixture.admin_token().await;
    let account = fixture
        .repo
        .create_service_account(ADMIN_PROJECT, "replacement")
        .await
        .unwrap();
    let auth = Arc::new(IamAuth {
        repo: fixture.repo.clone(),
        tokens: fixture.tokens.clone(),
    });
    fixture.app = iam_routes::router(
        fixture.store.clone(),
        fixture.repo.clone(),
        auth.clone(),
        Arc::new(ReplaceOnAuthorization(auth)),
    );

    let response = fixture
        .request(
            Method::PATCH,
            &format!("/v1/{}", account.name),
            Some(&admin),
            Some(json!({"request_id": Uuid::new_v4(), "disabled": true})),
        )
        .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let replacement = fixture
        .repo
        .get_service_account(&account.id())
        .await
        .unwrap();
    assert_ne!(replacement.uid, account.uid);
    assert!(!replacement.disabled);
}

#[test]
fn plaintext_nonloopback_rejected() {
    for address in ["0.0.0.0:8080", "192.0.2.10:8080", "[::]:8080"] {
        let settings: config::Settings = serde_json::from_value(json!({
            "profile": "evaluation", "meta": {"mode": "memory"},
            "listen": address, "token_ttl_secs": 900,
        }))
        .unwrap();
        assert!(matches!(
            Config::try_from(settings),
            Err(config::ConfigError::Invalid(
                "non-loopback listeners require TLS"
            ))
        ));
    }
}

#[test]
fn issuer_path_prefix_rejected() {
    let fixture = Fixture::memory();
    for issuer in [
        "https://issuer.example.internal/control",
        "https://issuer.example.internal/control/..",
    ] {
        assert!(matches!(
            Tokens::new(issuer.into(), AUDIENCE.into(), 900, fixture.key.clone()),
            Err(cv_token::Error::InvalidIssuer)
        ));
    }
}

const ORG: &str = cv_iam::ORGANIZATION_ROOT;

async fn org_policy(fixture: &Fixture, caller: &str) -> Value {
    let response = fixture
        .request(Method::POST, "/v1/org:get-policy", Some(caller), None)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await
}

async fn set_org_policy(fixture: &Fixture, caller: &str, policy: Value) -> Response {
    fixture
        .request(
            Method::POST,
            "/v1/org:set-policy",
            Some(caller),
            Some(json!({
                "request_id": Uuid::new_v4(), "policy": policy,
            })),
        )
        .await
}

fn member_for(account: &str) -> String {
    format!("sa:{ADMIN_PROJECT}/{account}")
}

fn account_path(name: &str) -> String {
    format!("/v1/projects/{ADMIN_PROJECT}/service-accounts/{name}")
}

#[tokio::test]
async fn project_owner_cannot_create_projects() {
    let fixture = Fixture::memory();
    fixture.bootstrap().await;
    let owner = fixture.account_token("owner", Some("project.owner")).await;
    let response = fixture
        .submit("owner-project", &owner, Uuid::new_v4())
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = fixture
        .request(Method::POST, "/v1/org:get-policy", Some(&owner), None)
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let admin_keys = format!("/v1/projects/{ADMIN_PROJECT}/service-accounts/admin/keys");
    let response = fixture
        .request(
            Method::POST,
            &admin_keys,
            Some(&owner),
            Some(json!({"request_id": Uuid::new_v4()})),
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let project = format!("/v1/projects/{ADMIN_PROJECT}");
    let response = fixture
        .request(
            Method::POST,
            &format!("{project}:test-permissions"),
            Some(&owner),
            Some(json!({
                "permissions": ["projects:projects.create", "projects:projects.get"]
            })),
        )
        .await;
    assert_eq!(
        json_body(response).await["permissions"],
        json!(["projects:projects.get"])
    );
}

#[tokio::test]
async fn last_org_admin_not_removable() {
    let fixture = Fixture::memory();
    let admin = fixture.admin_token().await;
    let current = org_policy(&fixture, &admin).await;
    let mut requested = current.clone();
    requested["bindings"] = json!([]);
    let response = set_org_policy(&fixture, &admin, requested).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json_body(response).await["error"]["status"],
        "FAILED_PRECONDITION"
    );
    assert_eq!(org_policy(&fixture, &admin).await, current);
    assert!(matches!(
        fixture.repo.delete_project(ADMIN_PROJECT).await,
        Err(cv_iam::IamError::FailedPrecondition(_))
    ));
    let email = member_for(ADMIN_ACCOUNT)
        .strip_prefix("sa:")
        .unwrap()
        .to_owned();
    assert!(matches!(
        fixture.repo.disable_service_account(&email).await,
        Err(cv_iam::IamError::FailedPrecondition(_))
    ));
    assert!(matches!(
        fixture.repo.delete_service_account(&email).await,
        Err(cv_iam::IamError::FailedPrecondition(_))
    ));
}

#[tokio::test]
async fn project_listing_authorizes_each_candidate() {
    let fixture = Fixture::memory();
    let admin = fixture.admin_token().await;
    let reader = fixture
        .account_token("org-reader", Some("project.viewer"))
        .await;
    let response = fixture
        .submit("other-project", &admin, Uuid::new_v4())
        .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    maintenance_pass(
        &Sweeper::new(fixture.store.clone()),
        &ProjectCreates::new(fixture.store.clone(), fixture.repo.clone()),
        None,
    )
    .await
    .unwrap();

    let mut root = org_policy(&fixture, &admin).await;
    root["bindings"].as_array_mut().unwrap().push(json!({
        "role": "project.viewer", "members": [member_for("org-reader")],
    }));
    assert_eq!(
        set_org_policy(&fixture, &admin, root).await.status(),
        StatusCode::BAD_REQUEST
    );

    let result = fixture
        .request(Method::GET, "/v1/projects", Some(&reader), None)
        .await;
    assert_eq!(result.status(), StatusCode::OK);
    assert_eq!(
        json_body(result).await["projects"],
        json!([
            {"id": ADMIN_PROJECT, "name": format!("projects/{ADMIN_PROJECT}")}
        ])
    );
}

#[tokio::test]
async fn other_principal_cannot_poll_creation_operation() {
    cv_iam::repo::with_test_hash_admission(check_creation_operation_visibility()).await;
}

async fn check_creation_operation_visibility() {
    let fixture = Fixture::memory();
    let admin = fixture.admin_token().await;
    fixture
        .repo
        .create_service_account(ADMIN_PROJECT, "creator")
        .await
        .unwrap();
    let project_owner = fixture
        .account_token("project-owner", Some("project.owner"))
        .await;
    let original = org_policy(&fixture, &admin).await;
    let mut delegated = original.clone();
    delegated["bindings"].as_array_mut().unwrap().push(json!({
        "role": cv_iam::PROJECT_CREATOR, "members": [member_for("creator")],
    }));
    let response = set_org_policy(&fixture, &admin, delegated).await;
    assert_eq!(response.status(), StatusCode::OK);
    let (key, secret) = fixture.issue_key(&admin, "creator").await;
    let creator = fixture.exchange(&key, &secret).await;
    let created = fixture
        .submit("delegated-project", &creator, Uuid::new_v4())
        .await;
    assert_eq!(created.status(), StatusCode::ACCEPTED);
    let pending = json_body(created).await;
    let name = pending["name"].as_str().unwrap();
    assert!(name.starts_with(&format!("{ORG}/operations/")));
    assert_eq!(fixture.get_operation(&pending, &creator).await, pending);
    assert_eq!(fixture.get_operation(&pending, &admin).await, pending);
    for name in [
        name.to_owned(),
        format!("{ORG}/operations/{}", Uuid::new_v4()),
    ] {
        let response = fixture
            .request(
                Method::GET,
                &format!("/v1/{name}"),
                Some(&project_owner),
                None,
            )
            .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            json_body(response).await["error"]["message"],
            "Operation not found"
        );
    }
    let second = cv_token::mint(
        fixture.key.as_ref(),
        &Claims::new(ISSUER, "user:second-creator@example.internal", AUDIENCE),
        TokenType::Access,
    )
    .unwrap();
    let mut with_second = org_policy(&fixture, &admin).await;
    with_second["bindings"].as_array_mut().unwrap().push(json!({
        "role": cv_iam::PROJECT_CREATOR, "members": ["user:second-creator@example.internal"],
    }));
    let response = set_org_policy(&fixture, &admin, with_second).await;
    assert_eq!(response.status(), StatusCode::OK);
    let denied = fixture
        .request(Method::GET, &format!("/v1/{name}"), Some(&second), None)
        .await;
    assert_eq!(denied.status(), StatusCode::NOT_FOUND);
    let mut revoked = original;
    revoked["etag"] = json_body(response).await["etag"].clone();
    assert_eq!(
        set_org_policy(&fixture, &admin, revoked).await.status(),
        StatusCode::OK
    );
    let denied = fixture
        .request(Method::GET, &format!("/v1/{name}"), Some(&creator), None)
        .await;
    assert_eq!(denied.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn key_creation_aborts_after_concurrent_revocation() {
    #[derive(Clone, Copy)]
    enum Revocation {
        Grant,
        Caller,
    }

    struct RevokeOnAuthorization {
        auth: Arc<IamAuth>,
        revocation: Revocation,
        email: String,
    }

    #[async_trait::async_trait]
    impl cv_api::PolicySource for RevokeOnAuthorization {
        async fn has_permission(
            &self,
            caller: &cv_api::AuthenticatedPrincipal,
            resource: &str,
            permission: &str,
        ) -> cv_api::PolicyDecision {
            self.auth.has_permission(caller, resource, permission).await
        }

        async fn authorize_mutation(
            &self,
            caller: &cv_api::AuthenticatedPrincipal,
            resource: &str,
            permission: &str,
        ) -> Result<Vec<cv_meta::Compare>, ApiError> {
            let compares = self
                .auth
                .authorize_mutation(caller, resource, permission)
                .await?;
            match self.revocation {
                Revocation::Grant => {
                    let mut policy = self.auth.repo.get_iam_policy(resource).await.unwrap();
                    policy.bindings.clear();
                    self.auth
                        .repo
                        .set_iam_policy(resource, policy)
                        .await
                        .unwrap();
                }
                Revocation::Caller => {
                    self.auth
                        .repo
                        .disable_service_account(&self.email)
                        .await
                        .unwrap();
                }
            }
            Ok(compares)
        }
    }

    for revocation in [Revocation::Grant, Revocation::Caller] {
        let mut fixture = Fixture::memory();
        fixture.bootstrap().await;
        let caller = fixture.account_token("key-issuer", None).await;
        let target = fixture
            .repo
            .create_service_account(ADMIN_PROJECT, "key-target")
            .await
            .unwrap();
        let resource = target.name;
        let mut policy = fixture.repo.get_iam_policy(&resource).await.unwrap();
        policy.bindings.push(Binding {
            role: "iam.sa-key-admin".into(),
            members: vec![member_for("key-issuer").parse().unwrap()],
            import_pair: None,
        });
        fixture
            .repo
            .set_iam_policy(&resource, policy)
            .await
            .unwrap();
        let auth = Arc::new(IamAuth {
            repo: fixture.repo.clone(),
            tokens: fixture.tokens.clone(),
        });
        fixture.app = iam_routes::router(
            fixture.store.clone(),
            fixture.repo.clone(),
            auth.clone(),
            Arc::new(RevokeOnAuthorization {
                auth,
                revocation,
                email: format!("{ADMIN_PROJECT}/key-issuer"),
            }),
        );
        let before = fixture
            .store
            .range(b"/iam/access-keys/", usize::MAX)
            .await
            .unwrap()
            .0;
        let response = fixture
            .request(
                Method::POST,
                &format!("/v1/{resource}/keys"),
                Some(&caller),
                Some(json!({"request_id": Uuid::new_v4()})),
            )
            .await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(json_body(response).await["error"]["status"], "ABORTED");
        assert_eq!(
            fixture
                .store
                .range(b"/iam/access-keys/", usize::MAX)
                .await
                .unwrap()
                .0,
            before
        );
    }
}

#[tokio::test]
async fn failing_item_does_not_starve_others() {
    let fixture = Fixture::memory();
    let admin = fixture.admin_token().await;
    for project in ["project-alpha", "project-bravo"] {
        assert_eq!(
            fixture
                .submit(project, &admin, Uuid::new_v4())
                .await
                .status(),
            StatusCode::ACCEPTED
        );
    }
    let (pending, _) = fixture
        .store
        .range(b"/control/pending-project-creates/", 2)
        .await
        .unwrap();
    let mut failing: Value = serde_json::from_slice(&pending[0].value).unwrap();
    let later: Value = serde_json::from_slice(&pending[1].value).unwrap();
    failing["project"] = json!("bad");
    fixture
        .store
        .put(
            pending[0].key.clone(),
            serde_json::to_vec(&failing).unwrap(),
            None,
        )
        .await
        .unwrap();

    let sweeper = Sweeper::new(fixture.store.clone());
    let projects = ProjectCreates::new(fixture.store.clone(), fixture.repo.clone());
    let lease = sweeper.try_acquire().await.unwrap().unwrap();
    assert!(projects.finish_pending(&lease, 1).await.is_err());
    let operation_key = format!("/api/operations/{}", failing["name"].as_str().unwrap());
    let snapshot = fixture
        .store
        .get(operation_key.as_bytes())
        .await
        .unwrap()
        .unwrap();
    let state: Value = serde_json::from_slice(&snapshot.value).unwrap();
    assert_eq!(state["pending_work"]["attempts"], 1);
    assert!(
        state["pending_work"]["retry_at_ms"].as_u64().unwrap()
            > state["pending_work"]["submitted_at_ms"].as_u64().unwrap()
    );

    projects.finish_pending(&lease, 1).await.unwrap();
    assert_eq!(fixture.get_operation(&later, &admin).await["state"], "done");
    assert_eq!(
        fixture.get_operation(&failing, &admin).await["state"],
        "pending"
    );
    lease.release().await.unwrap();
}

#[test]
fn bootstrap_requires_explicit_destination() {
    assert!(Args::try_parse_from(["cv-control", "--init-admin"]).is_err());
    assert!(Args::try_parse_from(["cv-control", "--init-admin", "--stdout"]).is_ok());
    assert!(Args::try_parse_from([
        "cv-control",
        "--init-admin",
        "--secret-file",
        "key",
        "--stdout"
    ])
    .is_err());
    assert!(Args::try_parse_from([
        "cv-control",
        "--init-admin",
        "--stdout",
        "--keep-existing-keys"
    ])
    .is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn bootstrap_secret_file_is_exclusive_and_removed_on_conflict() {
    use std::{fs, os::unix::fs::PermissionsExt};

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("admin-key");
    let fixture = Fixture::memory();
    init_admin(
        fixture.store.as_ref(),
        &fixture.repo,
        false,
        false,
        Destination::File(&path),
    )
    .await
    .unwrap();
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let (key, secret) = read_credential(fs::read(&path).unwrap());
    assert!(init_admin(
        fixture.store.as_ref(),
        &fixture.repo,
        true,
        false,
        Destination::File(&path)
    )
    .await
    .is_err());
    let original = fixture.repo.verify_access_key(&key, &secret).await.unwrap();

    let additional = directory.path().join("additional-key");
    init_admin(
        fixture.store.as_ref(),
        &fixture.repo,
        true,
        true,
        Destination::File(&additional),
    )
    .await
    .unwrap();
    let (additional_key, additional_secret) = read_credential(fs::read(&additional).unwrap());
    assert_ne!(additional_key, key);
    for (key, secret) in [(&key, &secret), (&additional_key, &additional_secret)] {
        let retained = fixture.repo.verify_access_key(key, secret).await.unwrap();
        assert_eq!(retained.member(), original.member());
        assert_eq!(retained.credential_epoch(), original.credential_epoch() + 1);
    }

    let conflicted = Fixture::memory();
    conflicted.repo.create_project(ADMIN_PROJECT).await.unwrap();
    let path = directory.path().join("conflicted-key");
    let result = init_admin(
        conflicted.store.as_ref(),
        &conflicted.repo,
        false,
        false,
        Destination::File(&path),
    )
    .await;
    assert!(matches!(
        result.unwrap_err().downcast_ref::<cv_iam::IamError>(),
        Some(cv_iam::IamError::Aborted(_))
    ));
    assert!(!path.exists());
    assert!(conflicted
        .repo
        .get_iam_policy(ORG)
        .await
        .unwrap()
        .bindings
        .is_empty());
    assert!(conflicted
        .store
        .range(b"/iam/access-keys/", 1)
        .await
        .unwrap()
        .0
        .is_empty());
}

#[tokio::test]
async fn access_key_revocation_is_scoped_and_replayable() {
    let fixture = Fixture::memory();
    let admin = fixture.admin_token().await;
    let owner = fixture
        .repo
        .create_service_account(ADMIN_PROJECT, "credential")
        .await
        .unwrap();
    let (key, secret) = fixture.repo.create_access_key(&owner.id()).await.unwrap();
    let parent = format!("/v1/projects/{ADMIN_PROJECT}/service-accounts");
    let wrong = format!("{parent}/admin/keys/{key}?request_id={}", Uuid::new_v4());
    let correct = format!(
        "{parent}/{}/keys/{key}?request_id={}",
        "credential",
        Uuid::new_v4()
    );
    assert_eq!(
        fixture
            .request(Method::DELETE, &wrong, Some(&admin), None)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert!(fixture.repo.verify_access_key(&key, &secret).await.is_ok());
    for _ in 0..2 {
        assert_eq!(
            fixture
                .request(Method::DELETE, &correct, Some(&admin), None)
                .await
                .status(),
            StatusCode::NO_CONTENT
        );
    }
    let response = fixture
        .app
        .clone()
        .oneshot(token_request(&key, &secret, false))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn project_owner_cannot_mint_keys_for_org_bound_sa() {
    let fixture = Fixture::memory();
    let admin = fixture.admin_token().await;
    let owner = fixture
        .account_token("project-owner", Some("project.owner"))
        .await;
    fixture
        .repo
        .create_service_account(ADMIN_PROJECT, "org-owner")
        .await
        .unwrap();
    let mut policy = org_policy(&fixture, &admin).await;
    policy["bindings"].as_array_mut().unwrap().push(json!({
        "role": cv_iam::PROJECT_CREATOR, "members": [member_for("org-owner")],
    }));
    assert_eq!(
        set_org_policy(&fixture, &admin, policy).await.status(),
        StatusCode::OK
    );
    let (issued, _) = fixture.issue_key(&admin, "org-owner").await;
    let account = account_path("org-owner");
    let revoke = format!("{account}/keys/{issued}?request_id={}", Uuid::new_v4());
    let delete = format!("{account}?request_id={}", Uuid::new_v4());
    let request = json!({"request_id": Uuid::new_v4()});
    for (method, path, body) in [
        (
            Method::POST,
            format!("{account}/keys"),
            Some(request.clone()),
        ),
        (Method::DELETE, revoke, None),
        (
            Method::PATCH,
            account.clone(),
            Some(json!({"request_id": Uuid::new_v4(), "disabled": true})),
        ),
        (
            Method::PATCH,
            account.clone(),
            Some(json!({"request_id": Uuid::new_v4(), "disabled": false})),
        ),
        (Method::DELETE, delete, None),
    ] {
        assert_eq!(
            fixture
                .request(method, &path, Some(&owner), body)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }

    let response = fixture.request(Method::POST, &format!("{account}:test-permissions"), Some(&owner), Some(json!({
        "permissions": [
            "iam:service-accounts.get", "iam:service-account-keys.create", "iam:service-account-keys.delete",
            "iam:service-accounts.act-as", "iam:service-accounts.mint-access-token", "iam:service-accounts.sign-jwt",
            "iam:service-accounts.disable", "iam:service-accounts.enable", "iam:service-accounts.delete"
        ]
    }))).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        json_body(response).await["permissions"],
        json!(["iam:service-accounts.get"])
    );
}

#[tokio::test]
async fn project_owner_can_manage_ordinary_sa() {
    let fixture = Fixture::memory();
    fixture.bootstrap().await;
    let owner = fixture
        .account_token("project-owner", Some("project.owner"))
        .await;
    fixture
        .repo
        .create_service_account(ADMIN_PROJECT, "ordinary")
        .await
        .unwrap();
    let (key, _) = fixture.issue_key(&owner, "ordinary").await;
    let account = account_path("ordinary");
    let revoke = format!("{account}/keys/{key}?request_id={}", Uuid::new_v4());
    assert_eq!(
        fixture
            .request(Method::DELETE, &revoke, Some(&owner), None)
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    for disabled in [true, false] {
        let response = fixture
            .request(
                Method::PATCH,
                &account,
                Some(&owner),
                Some(json!({
                    "request_id": Uuid::new_v4(), "disabled": disabled,
                })),
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(json_body(response).await["disabled"], disabled);
    }
    let delete = format!("{account}?request_id={}", Uuid::new_v4());
    assert_eq!(
        fixture
            .request(Method::DELETE, &delete, Some(&owner), None)
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn promotion_invalidates_prior_tokens_and_keys() {
    let fixture = Fixture::memory();
    let admin = fixture.admin_token().await;
    let (mut key, mut secret) = fixture
        .account_credentials("candidate", Some("project.viewer"))
        .await;
    let mut previous_token = fixture.exchange(&key, &secret).await;
    // An account already bound at the root must rotate again when it gains another role.
    for (role, epoch) in [
        (cv_iam::PROJECT_CREATOR, 1),
        (cv_iam::ORGANIZATION_ADMIN, 2),
    ] {
        let mut policy = org_policy(&fixture, &admin).await;
        policy["bindings"].as_array_mut().unwrap().push(json!({
            "role": role, "members": [member_for("candidate")],
        }));
        assert_eq!(
            set_org_policy(&fixture, &admin, policy).await.status(),
            StatusCode::OK
        );
        let exchange = fixture
            .app
            .clone()
            .oneshot(token_request(&key, &secret, false))
            .await
            .unwrap();
        assert_eq!(exchange.status(), StatusCode::UNAUTHORIZED);
        let response = fixture
            .request(
                Method::GET,
                &format!("/v1/projects/{ADMIN_PROJECT}"),
                Some(&previous_token),
                None,
            )
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            json_body(response).await["error"]["message"],
            "Valid bearer token required"
        );

        (key, secret) = fixture.issue_key(&admin, "candidate").await;
        assert_eq!(
            fixture
                .repo
                .verify_access_key(&key, &secret)
                .await
                .unwrap()
                .credential_epoch(),
            epoch
        );
        previous_token = fixture.exchange(&key, &secret).await;
    }
    let policy = org_policy(&fixture, &previous_token).await;
    assert!(policy["bindings"].as_array().unwrap().len() >= 2);
}

#[tokio::test]
async fn rotation_invalidates_prior_tokens() {
    let fixture = Fixture::memory();
    let (key, secret) = fixture.bootstrap().await;
    let previous_token = fixture.exchange(&key, &secret).await;
    let mut output = Vec::new();
    init_admin(
        fixture.store.as_ref(),
        &fixture.repo,
        true,
        true,
        Destination::Writer(&mut output),
    )
    .await
    .unwrap();
    let rejected = fixture
        .request(
            Method::POST,
            "/v1/org:get-policy",
            Some(&previous_token),
            None,
        )
        .await;
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        json_body(rejected).await["error"]["message"],
        "Valid bearer token required"
    );
    // Keeping the key permits re-exchange, and that token carries the new epoch.
    let retained = fixture.exchange(&key, &secret).await;
    assert!(!org_policy(&fixture, &retained).await["bindings"]
        .as_array()
        .unwrap()
        .is_empty());
    let (new_key, new_secret) = read_credential(output);
    assert_eq!(
        fixture
            .repo
            .verify_access_key(&new_key, &new_secret)
            .await
            .unwrap()
            .credential_epoch(),
        1
    );
}

#[tokio::test]
async fn revoking_last_admin_key_rejected() {
    let fixture = Fixture::memory();
    let (key, secret) = fixture.bootstrap().await;
    let admin = fixture.exchange(&key, &secret).await;
    fixture
        .repo
        .create_service_account(ADMIN_PROJECT, "backup")
        .await
        .unwrap();
    let mut policy = org_policy(&fixture, &admin).await;
    policy["bindings"].as_array_mut().unwrap().push(json!({
        "role": cv_iam::ORGANIZATION_ADMIN, "members": [member_for("backup")],
    }));
    assert_eq!(
        set_org_policy(&fixture, &admin, policy).await.status(),
        StatusCode::OK
    );

    let endpoint = format!(
        "{}/keys/{key}?request_id={}",
        account_path(ADMIN_ACCOUNT),
        Uuid::new_v4()
    );
    let response = fixture
        .request(Method::DELETE, &endpoint, Some(&admin), None)
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json_body(response).await["error"]["status"],
        "FAILED_PRECONDITION"
    );
    assert!(matches!(
        fixture.repo.delete_access_key(&key).await,
        Err(cv_iam::IamError::FailedPrecondition(_))
    ));
    assert!(fixture.repo.verify_access_key(&key, &secret).await.is_ok());

    fixture.issue_key(&admin, "backup").await;
    assert_eq!(
        fixture
            .request(Method::DELETE, &endpoint, Some(&admin), None)
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    assert!(matches!(
        fixture.repo.verify_access_key(&key, &secret).await,
        Err(cv_iam::IamError::Unauthenticated)
    ));
}

#[tokio::test]
async fn disabling_last_admin_rejected() {
    let fixture = Fixture::memory();
    let admin = fixture.admin_token().await;
    const USER: &str = "user:org-operator@example.internal";
    let project = format!("projects/{ADMIN_PROJECT}");
    let mut policy = fixture.repo.get_iam_policy(&project).await.unwrap();
    policy.bindings.push(Binding {
        role: "iam.sa-admin".into(),
        members: vec![USER.parse().unwrap()],
        import_pair: None,
    });
    fixture.repo.set_iam_policy(&project, policy).await.unwrap();
    let operator = cv_token::mint(
        fixture.key.as_ref(),
        &Claims::new(ISSUER, USER, AUDIENCE),
        TokenType::Access,
    )
    .unwrap();
    let request = || json!({"request_id": Uuid::new_v4(), "disabled": true});
    let endpoint = account_path(ADMIN_ACCOUNT);
    let response = fixture
        .request(Method::PATCH, &endpoint, Some(&operator), Some(request()))
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = fixture
        .request(Method::PATCH, &endpoint, Some(&admin), Some(request()))
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json_body(response).await["error"]["status"],
        "FAILED_PRECONDITION"
    );
    assert!(!org_policy(&fixture, &admin).await["bindings"]
        .as_array()
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn root_policy_cannot_replace_last_admin_with_a_promoted_account() {
    let fixture = Fixture::memory();
    let admin = fixture.admin_token().await;
    let (prior_key, prior_secret) = fixture.account_credentials("candidate", None).await;
    let original = org_policy(&fixture, &admin).await;
    let mut proposed = original.clone();
    proposed["bindings"] = json!([{
        "role": cv_iam::ORGANIZATION_ADMIN, "members": [member_for("candidate")],
    }]);
    let response = set_org_policy(&fixture, &admin, proposed).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json_body(response).await["error"]["status"],
        "FAILED_PRECONDITION"
    );
    assert_eq!(org_policy(&fixture, &admin).await, original);
    assert!(fixture
        .repo
        .verify_access_key(&prior_key, &prior_secret)
        .await
        .is_ok());
}

#[tokio::test]
async fn authenticated_selector_cannot_expand_the_editors_authority() {
    let fixture = Fixture::memory();
    fixture.admin_token().await;
    let caller = fixture
        .account_token("policy-editor", Some("iam.policy-admin"))
        .await;
    let project = format!("projects/{ADMIN_PROJECT}");
    let mut policy = fixture.repo.get_iam_policy(&project).await.unwrap();
    policy.bindings.push(Binding {
        role: "project.viewer".into(),
        members: vec![Member::Authenticated],
        import_pair: None,
    });
    let result = fixture
        .request(
            Method::POST,
            &format!("/v1/{project}:set-policy"),
            Some(&caller),
            Some(json!({"request_id": Uuid::new_v4(), "policy": policy})),
        )
        .await;
    assert_eq!(result.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn removing_org_admin_removes_key_minting() {
    let fixture = Fixture::memory();
    let initial = fixture.admin_token().await;
    fixture
        .repo
        .create_service_account(ADMIN_PROJECT, "successor")
        .await
        .unwrap();
    let mut policy = org_policy(&fixture, &initial).await;
    let bindings = policy["bindings"].as_array_mut().unwrap();
    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[0]["role"], cv_iam::ORGANIZATION_ADMIN);
    bindings[0]["members"]
        .as_array_mut()
        .unwrap()
        .push(json!(member_for("successor")));
    assert_eq!(
        set_org_policy(&fixture, &initial, policy).await.status(),
        StatusCode::OK
    );
    let (key, secret) = fixture.issue_key(&initial, "successor").await;
    let successor = fixture.exchange(&key, &secret).await;

    let mut policy = org_policy(&fixture, &successor).await;
    let members = policy["bindings"][0]["members"].as_array_mut().unwrap();
    let initial_member_prefix = format!("{}#", member_for(ADMIN_ACCOUNT));
    members.retain(|member| !member.as_str().unwrap().starts_with(&initial_member_prefix));
    assert_eq!(members.len(), 1);
    assert_eq!(
        set_org_policy(&fixture, &initial, policy).await.status(),
        StatusCode::OK
    );
    let policy = fixture
        .request(Method::POST, "/v1/org:get-policy", Some(&initial), None)
        .await;
    assert_eq!(policy.status(), StatusCode::FORBIDDEN);

    let path = format!("{}/keys", account_path("successor"));
    let mint = fixture
        .request(
            Method::POST,
            &path,
            Some(&initial),
            Some(json!({
                "request_id": Uuid::new_v4(),
            })),
        )
        .await;
    assert_eq!(mint.status(), StatusCode::FORBIDDEN);
    let project = fixture
        .request(
            Method::GET,
            &format!("/v1/projects/{ADMIN_PROJECT}"),
            Some(&initial),
            None,
        )
        .await;
    assert_eq!(project.status(), StatusCode::OK);
    fixture.issue_key(&successor, "successor").await;
}

#[tokio::test]
async fn last_admin_key_disable_and_account_delete_are_rejected() {
    let fixture = Fixture::memory();
    let (key, secret) = fixture.bootstrap().await;
    let admin = fixture.exchange(&key, &secret).await;
    let account = account_path(ADMIN_ACCOUNT);
    for (method, path, body) in [
        (
            Method::POST,
            format!("{account}/keys/{key}:disable"),
            Some(json!({"request_id": Uuid::new_v4()})),
        ),
        (
            Method::DELETE,
            format!("{account}?request_id={}", Uuid::new_v4()),
            None,
        ),
    ] {
        let response = fixture.request(method, &path, Some(&admin), body).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            json_body(response).await["error"]["status"],
            "FAILED_PRECONDITION"
        );
    }
    assert!(fixture.repo.verify_access_key(&key, &secret).await.is_ok());
}

#[tokio::test]
async fn service_account_tokens_require_both_current_claims() {
    let fixture = Fixture::memory();
    fixture.bootstrap().await;
    let account = fixture
        .repo
        .get_service_account(&format!("{ADMIN_PROJECT}/{ADMIN_ACCOUNT}"))
        .await
        .unwrap();
    let project = format!("/v1/projects/{ADMIN_PROJECT}");
    let subject = member_for(ADMIN_ACCOUNT);
    for (sub, uid, epoch, status) in [
        (
            subject.clone(),
            Some(account.uid.clone()),
            Some(0),
            StatusCode::OK,
        ),
        (subject.clone(), None, Some(0), StatusCode::UNAUTHORIZED),
        (
            subject.clone(),
            Some(account.uid.clone()),
            None,
            StatusCode::UNAUTHORIZED,
        ),
        (
            subject.clone(),
            Some(Uuid::new_v4().to_string()),
            Some(0),
            StatusCode::UNAUTHORIZED,
        ),
        (
            subject.clone(),
            Some(account.uid.clone()),
            Some(1),
            StatusCode::UNAUTHORIZED,
        ),
        (
            format!("{subject}#{}", account.uid),
            Some(account.uid.clone()),
            Some(0),
            StatusCode::UNAUTHORIZED,
        ),
        ("authenticated".into(), None, None, StatusCode::UNAUTHORIZED),
        (
            format!("deleted:{subject}#{}", account.uid),
            None,
            None,
            StatusCode::UNAUTHORIZED,
        ),
        (
            "user:Alice@example.internal".into(),
            None,
            None,
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let mut claims = Claims::new(ISSUER, sub, AUDIENCE);
        claims.cv_uid = uid;
        claims.cv_epoch = epoch;
        match cv_token::mint(fixture.key.as_ref(), &claims, TokenType::Access) {
            Ok(token) => assert_eq!(
                fixture
                    .request(Method::GET, &project, Some(&token), None)
                    .await
                    .status(),
                status
            ),
            Err(cv_token::Error::InvalidClaims) => assert_eq!(status, StatusCode::UNAUTHORIZED),
            Err(error) => panic!("Unexpected token issuance failure: {error}"),
        }
    }
}

#[tokio::test]
async fn wildcard_grant_cannot_authorize_privileged_key_minting() {
    let fixture = Fixture::memory();
    let admin = fixture.admin_token().await;
    let caller = fixture
        .account_token("local-owner", Some("project.owner"))
        .await;
    let wildcard = cv_token::mint(
        fixture.key.as_ref(),
        &Claims::new(ISSUER, "user:*@example.internal", AUDIENCE),
        TokenType::Access,
    )
    .unwrap();

    // Write directly to storage to verify the evaluator independently of policy validation.
    let mut stored = org_policy(&fixture, &admin).await;
    stored["bindings"].as_array_mut().unwrap().extend([
        json!({"role": "iam.sa-key-admin", "members": [
            "authenticated", "user:*@example.internal",
        ]}),
        json!({"role": cv_iam::ORGANIZATION_ADMIN, "members": ["authenticated"]}),
        json!({"role": cv_iam::PROJECT_CREATOR, "members": ["authenticated"]}),
    ]);
    fixture
        .store
        .put(
            b"/iam/policies/org".to_vec(),
            serde_json::to_vec(&stored).unwrap(),
            None,
        )
        .await
        .unwrap();

    // A malformed stored project policy cannot grant privileged keys on ordinary accounts either.
    let project = format!("projects/{ADMIN_PROJECT}");
    let raw = fixture.repo.get_iam_policy(&project).await.unwrap();
    let mut raw = serde_json::to_value(raw).unwrap();
    raw["bindings"].as_array_mut().unwrap().push(json!({
        "role": "iam.sa-key-admin", "members": ["authenticated", "user:*@example.internal"],
    }));
    fixture
        .store
        .put(
            format!("/iam/policies/{project}").into_bytes(),
            serde_json::to_vec(&raw).unwrap(),
            None,
        )
        .await
        .unwrap();

    let path = format!("{}/keys", account_path(ADMIN_ACCOUNT));
    for caller in [&caller, &wildcard] {
        let response = fixture
            .request(
                Method::POST,
                &path,
                Some(caller),
                Some(json!({
                    "request_id": Uuid::new_v4(),
                })),
            )
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        if caller == &wildcard {
            let ordinary = fixture
                .request(
                    Method::POST,
                    &format!("{}/keys", account_path("local-owner")),
                    Some(caller),
                    Some(json!({"request_id": Uuid::new_v4()})),
                )
                .await;
            assert_eq!(ordinary.status(), StatusCode::FORBIDDEN);
        }
        let policy = fixture
            .request(Method::POST, "/v1/org:get-policy", Some(caller), None)
            .await;
        assert_eq!(policy.status(), StatusCode::FORBIDDEN);
        let operation = fixture
            .submit("wildcard-project", caller, Uuid::new_v4())
            .await;
        assert_eq!(operation.status(), StatusCode::FORBIDDEN);
    }
    assert_eq!(
        fixture
            .store
            .range(b"/iam/access-keys/", usize::MAX)
            .await
            .unwrap()
            .0
            .len(),
        2
    );
    fixture.issue_key(&admin, ADMIN_ACCOUNT).await;
}

#[tokio::test]
async fn wildcard_with_privileged_role_rejected_at_project() {
    let fixture = Fixture::memory();
    let admin = fixture.admin_token().await;
    let project = format!("projects/{ADMIN_PROJECT}");
    let endpoint = format!("/v1/{project}:set-policy");
    let original = fixture.repo.get_iam_policy(&project).await.unwrap();
    for (role, wildcard) in [
        ("iam.sa-key-admin", "authenticated"),
        ("iam.sa-user", "authenticated"),
        ("iam.sa-token-creator", "authenticated"),
        ("iam.policy-admin", "authenticated"),
        ("compute.admin", "authenticated"),
        ("project.owner", "user:*@example.internal"),
    ] {
        let mut policy = original.clone();
        policy.bindings.push(Binding {
            role: role.into(),
            members: vec![wildcard.parse().unwrap()],
            import_pair: None,
        });
        let response = fixture
            .request(
                Method::POST,
                &endpoint,
                Some(&admin),
                Some(json!({
                    "request_id": Uuid::new_v4(), "policy": policy,
                })),
            )
            .await;
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "{role} {wildcard}"
        );
        assert_eq!(
            json_body(response).await["error"]["message"],
            format!("wildcard members are forbidden for role {role}")
        );
        assert_eq!(
            fixture.repo.get_iam_policy(&project).await.unwrap(),
            original
        );
    }

    let mut allowed = original;
    allowed.bindings.push(Binding {
        role: "project.viewer".into(),
        members: vec![Member::Authenticated],
        import_pair: None,
    });
    let response = fixture
        .request(
            Method::POST,
            &endpoint,
            Some(&admin),
            Some(json!({
                "request_id": Uuid::new_v4(), "policy": allowed,
            })),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn user_only_admin_policy_rejected_as_last_admin() {
    let fixture = Fixture::memory();
    let admin = fixture.admin_token().await;
    let before = org_policy(&fixture, &admin).await;
    for member in [
        "user:backup@example.internal",
        "group:admins@example.internal",
    ] {
        let mut policy = before.clone();
        policy["bindings"] = json!([{"role": cv_iam::ORGANIZATION_ADMIN, "members": [member]}]);
        let result = set_org_policy(&fixture, &admin, policy).await;
        assert_eq!(result.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            json_body(result).await["error"]["status"],
            "FAILED_PRECONDITION"
        );
        assert_eq!(org_policy(&fixture, &admin).await, before);
    }
}

#[tokio::test]
async fn revoke_last_sa_admin_key_rejected_even_with_user_admin() {
    let fixture = Fixture::memory();
    let (key, secret) = fixture.bootstrap().await;
    let admin = fixture.exchange(&key, &secret).await;
    let mut policy = org_policy(&fixture, &admin).await;
    policy["bindings"][0]["members"]
        .as_array_mut()
        .unwrap()
        .push(json!("user:backup@example.internal"));
    assert_eq!(
        set_org_policy(&fixture, &admin, policy).await.status(),
        StatusCode::OK
    );
    let account = account_path(ADMIN_ACCOUNT);
    let revoke = format!("{account}/keys/{key}?request_id={}", Uuid::new_v4());
    let result = fixture
        .request(Method::DELETE, &revoke, Some(&admin), None)
        .await;
    assert_eq!(result.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json_body(result).await["error"]["status"],
        "FAILED_PRECONDITION"
    );
    assert!(fixture.repo.verify_access_key(&key, &secret).await.is_ok());
}

#[tokio::test]
async fn verified_provenance_controls_authenticated_selector() {
    use cv_api::TokenVerifier;
    use cv_iam::Provenance;
    let fixture = Fixture::memory();
    fixture.bootstrap().await;
    let project = format!("projects/{ADMIN_PROJECT}");
    let mut policy = fixture.repo.get_iam_policy(&project).await.unwrap();
    policy.bindings.push(Binding {
        role: "project.viewer".into(),
        members: vec![Member::Authenticated],
        import_pair: None,
    });
    fixture.repo.set_iam_policy(&project, policy).await.unwrap();
    let verifier = IamAuth {
        repo: fixture.repo.clone(),
        tokens: fixture.tokens.clone(),
    };

    let mut claims = Claims::new(ISSUER, format!("workload:{ADMIN_PROJECT}/worker"), AUDIENCE);
    for (source, status) in [
        (None, StatusCode::OK),
        (
            Some("https://upstream.example.internal"),
            StatusCode::FORBIDDEN,
        ),
    ] {
        claims.cv_federated_issuer = source.map(str::to_owned);
        let token = cv_token::mint(fixture.key.as_ref(), &claims, TokenType::Access).unwrap();
        let caller = verifier.verify(&token).await.unwrap();
        assert_eq!(
            caller.provenance,
            source.map_or(Provenance::Native, |issuer| Provenance::Federated {
                issuer: issuer.into()
            })
        );
        assert!(caller.groups.is_empty());
        assert_eq!(
            fixture
                .request(Method::GET, &format!("/v1/{project}"), Some(&token), None)
                .await
                .status(),
            status
        );
    }
}

#[tokio::test]
async fn invalid_initial_owner_fails_project_creation_without_creating_a_project() {
    let fixture = Fixture::memory();
    let admin = fixture.admin_token().await;
    for (name, delete) in [("disabled-creator", false), ("replaced-creator", true)] {
        let account = fixture
            .repo
            .create_service_account(ADMIN_PROJECT, name)
            .await
            .unwrap();
        let mut root = org_policy(&fixture, &admin).await;
        root["bindings"].as_array_mut().unwrap().push(json!({
            "role": cv_iam::PROJECT_CREATOR, "members": [member_for(name)],
        }));
        assert_eq!(
            set_org_policy(&fixture, &admin, root).await.status(),
            StatusCode::OK
        );
        let (key, secret) = fixture.issue_key(&admin, name).await;
        let caller = fixture.exchange(&key, &secret).await;
        let project = format!("project-{name}");
        let accepted = fixture.submit(&project, &caller, Uuid::new_v4()).await;
        assert_eq!(accepted.status(), StatusCode::ACCEPTED);
        let pending = json_body(accepted).await;
        if delete {
            fixture
                .repo
                .delete_service_account(&account.id())
                .await
                .unwrap();
            fixture
                .repo
                .create_service_account(ADMIN_PROJECT, name)
                .await
                .unwrap();
        } else {
            fixture
                .repo
                .disable_service_account(&account.id())
                .await
                .unwrap();
        }
        maintenance_pass(
            &Sweeper::new(fixture.store.clone()),
            &ProjectCreates::new(fixture.store.clone(), fixture.repo.clone()),
            None,
        )
        .await
        .unwrap();
        let terminal = fixture.get_operation(&pending, &admin).await;
        assert_eq!(terminal["state"], "done");
        assert_eq!(terminal["error"]["status"], "FAILED_PRECONDITION");
        assert!(fixture
            .store
            .get(format!("/iam/projects/{project}").as_bytes())
            .await
            .unwrap()
            .is_none());
        assert!(fixture
            .store
            .get(format!("/iam/policies/projects/{project}").as_bytes())
            .await
            .unwrap()
            .is_none());
    }
}

struct KeyWriteRaceStore {
    inner: Arc<MemStore>,
    race: std::sync::Mutex<Option<KeyWriteRace>>,
}

struct KeyWriteRace {
    writes_remaining: usize,
    attempted_keys: Vec<(Vec<u8>, Vec<u8>)>,
}

impl KeyWriteRaceStore {
    fn new() -> Self {
        Self {
            inner: Arc::new(MemStore::new()),
            race: std::sync::Mutex::new(None),
        }
    }

    fn race_key_writes(&self, count: usize) {
        *self.race.lock().unwrap() = Some(KeyWriteRace {
            writes_remaining: count,
            attempted_keys: vec![],
        });
    }

    fn assert_same_key_on_every_attempt(&self, attempts: usize) {
        let race = self.race.lock().unwrap();
        let keys = &race.as_ref().unwrap().attempted_keys;
        assert_eq!(keys.len(), attempts);
        assert!(keys.iter().all(|key| *key == keys[0]));
    }
}

#[async_trait::async_trait]
impl MetaStore for KeyWriteRaceStore {
    async fn get(&self, key: &[u8]) -> Result<Option<cv_meta::KeyValue>, cv_meta::MetaError> {
        self.inner.get(key).await
    }

    async fn range(
        &self,
        prefix: &[u8],
        limit: usize,
    ) -> Result<(Vec<cv_meta::KeyValue>, cv_meta::Revision), cv_meta::MetaError> {
        self.inner.range(prefix, limit).await
    }

    async fn put(
        &self,
        key: Vec<u8>,
        value: Vec<u8>,
        lease: Option<cv_meta::LeaseId>,
    ) -> Result<cv_meta::Revision, cv_meta::MetaError> {
        self.inner.put(key, value, lease).await
    }

    async fn delete(&self, key: Vec<u8>) -> Result<cv_meta::Revision, cv_meta::MetaError> {
        self.inner.delete(key).await
    }

    async fn txn(
        &self,
        compares: Vec<cv_meta::Compare>,
        success: Vec<cv_meta::Op>,
        failure: Vec<cv_meta::Op>,
    ) -> Result<cv_meta::TxnResult, cv_meta::MetaError> {
        let interfere = {
            let mut race = self.race.lock().unwrap();
            let key = success.iter().find_map(|op| match op {
                cv_meta::Op::Put { key, value, .. } if key.starts_with(b"/iam/access-keys/") => {
                    Some((key, value))
                }
                _ => None,
            });
            if let (Some(race), Some((key, value))) = (&mut *race, key) {
                race.attempted_keys.push((key.clone(), value.clone()));
                if race.writes_remaining > 0 {
                    race.writes_remaining -= 1;
                    Some(race.writes_remaining)
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(index) = interfere {
            // Commit a real policy change after the credential plan reads its
            // epoch and before its transaction is checked.
            let resource = format!("projects/{ADMIN_PROJECT}/buckets/unrelated");
            let repo = IamRepo::from_shared(self.inner.clone());
            let mut policy = repo.get_iam_policy(&resource).await.unwrap();
            policy.bindings.push(Binding {
                role: "storage.object-reader".into(),
                members: vec![format!("user:reader-{index}@example.internal")
                    .parse()
                    .unwrap()],
                import_pair: None,
            });
            repo.set_iam_policy(&resource, policy).await.unwrap();
        }
        self.inner.txn(compares, success, failure).await
    }

    async fn lease_grant(&self, ttl_s: u32) -> Result<cv_meta::LeaseId, cv_meta::MetaError> {
        self.inner.lease_grant(ttl_s).await
    }

    async fn lease_keepalive(&self, id: cv_meta::LeaseId) -> Result<u32, cv_meta::MetaError> {
        self.inner.lease_keepalive(id).await
    }

    async fn lease_keepalive_if(
        &self,
        id: cv_meta::LeaseId,
        compare: cv_meta::Compare,
    ) -> Result<Option<u32>, cv_meta::MetaError> {
        self.inner.lease_keepalive_if(id, compare).await
    }

    async fn lease_revoke(&self, id: cv_meta::LeaseId) -> Result<(), cv_meta::MetaError> {
        self.inner.lease_revoke(id).await
    }

    async fn watch(
        &self,
        prefix: &[u8],
        from: cv_meta::Revision,
    ) -> Result<cv_meta::WatchStream, cv_meta::MetaError> {
        self.inner.watch(prefix, from).await
    }
}

#[tokio::test]
async fn key_issuance_completes_under_concurrent_unrelated_iam_writes() {
    let store = Arc::new(KeyWriteRaceStore::new());
    let fixture = Fixture::new(store.clone(), 900);
    let admin = fixture.admin_token().await;
    fixture
        .repo
        .create_service_account(ADMIN_PROJECT, "key-target")
        .await
        .unwrap();
    store.race_key_writes(5);

    let (id, secret) = fixture.issue_key(&admin, "key-target").await;
    store.assert_same_key_on_every_attempt(6);
    let issued = fixture.repo.verify_access_key(&id, &secret).await.unwrap();
    assert!(issued
        .member()
        .to_string()
        .starts_with(&format!("sa:{ADMIN_PROJECT}/key-target#")));
}

#[tokio::test]
async fn bootstrap_rotation_reuses_one_credential_under_iam_writes() {
    let store = Arc::new(KeyWriteRaceStore::new());
    let fixture = Fixture::new(store.clone(), 900);
    let (old_id, old_secret) = fixture.bootstrap().await;
    store.race_key_writes(5);

    let mut output = Vec::new();
    init_admin(
        store.as_ref(),
        &fixture.repo,
        true,
        false,
        Destination::Writer(&mut output),
    )
    .await
    .unwrap();
    store.assert_same_key_on_every_attempt(6);
    assert_eq!(output.iter().filter(|&&byte| byte == b'\n').count(), 1);
    let (id, secret) = read_credential(output);
    assert!(fixture.repo.verify_access_key(&id, &secret).await.is_ok());
    assert!(matches!(
        fixture.repo.verify_access_key(&old_id, &old_secret).await,
        Err(cv_iam::IamError::Unauthenticated)
    ));
}

fn test_kms(fixture: &Fixture) -> cv_kms::Kms {
    let client = cv_bao::test_support::loopback_client(
        "http://127.0.0.1:8200".parse().unwrap(),
        "test-session".into(),
    )
    .unwrap();
    let transit =
        Arc::new(cv_kms::BaoTransit::new(client.clone(), client, "transit".into()).unwrap());
    cv_kms::Kms::new(fixture.store.clone(), fixture.repo.clone(), transit)
}

#[tokio::test]
async fn control_mounts_kms_routes_with_shared_iam() {
    let fixture = Fixture::memory();
    let token = fixture.admin_token().await;
    let kms = test_kms(&fixture);
    let router = app(
        fixture.store,
        fixture.repo,
        fixture.tokens,
        Some(kms),
        None,
        None,
        false,
    );
    let path = format!("/v1/projects/{ADMIN_PROJECT}/regions/east/kms/key-rings");
    let response = router
        .clone()
        .oneshot(
            Request::post(&path)
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"key-ring-id":"ring"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(
        json_body(response).await["name"],
        format!("projects/{ADMIN_PROJECT}/regions/east/kms/key-rings/ring")
    );

    let response = router
        .oneshot(Request::get(&path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[cfg(unix)]
#[tokio::test]
async fn secrets_routes_are_mounted_with_configured_backend() {
    use std::{fs, os::unix::fs::PermissionsExt};

    let mut fixture = Fixture::memory();
    let token = fixture.admin_token().await;
    let dir = tempfile::tempdir().unwrap();
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    fs::write(&cert_path, cert.pem()).unwrap();
    fs::write(&key_path, signing_key.serialize_pem()).unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    let secrets: SecretsSettings = serde_json::from_value(json!({
        "address": "https://localhost",
        "ca": cert_path,
        "cert": cert_path,
        "key": key_path,
        "kv_mount": "secrets"
    }))
    .unwrap();
    let kms = test_kms(&fixture);
    let envelope = cv_kms::Envelope::new(kms.clone());
    fixture.app = app(
        fixture.store.clone(),
        fixture.repo.clone(),
        fixture.tokens.clone(),
        Some(kms),
        Some(secrets.connect(fixture.store.clone(), envelope).unwrap()),
        None,
        false,
    );
    let path = format!("/v1/projects/{ADMIN_PROJECT}/secrets");
    assert_eq!(
        fixture
            .request(Method::GET, &path, None, None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let response = fixture
        .request(
            Method::POST,
            &path,
            Some(&token),
            Some(json!({"secret_id": "fixture", "secret": {}})),
        )
        .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(
        json_body(response).await["name"],
        format!("projects/{ADMIN_PROJECT}/secrets/fixture")
    );
}

#[tokio::test]
async fn node_routes_require_the_action_permission_at_org() {
    use cv_registry::{DrainState, NodeAssignment, OperatorFields, RegistryRepo, Role};

    let mut fixture = Fixture::memory();
    fixture.bootstrap().await;
    let project_owner = fixture
        .account_token("node-project-owner", Some("project.owner"))
        .await;
    let mut org = fixture.repo.get_iam_policy("org").await.unwrap();
    for (account, role) in [
        ("node-viewer", "org.node-viewer"),
        ("node-admin", "org.node-admin"),
    ] {
        let account = fixture
            .repo
            .create_service_account(ADMIN_PROJECT, account)
            .await
            .unwrap();
        org.bindings.push(Binding {
            role: role.into(),
            members: vec![Member::ServiceAccount {
                account: account.id(),
                uid: None,
            }],
            import_pair: None,
        });
    }
    fixture.repo.set_iam_policy("org", org).await.unwrap();
    let (key, secret) = fixture
        .repo
        .create_access_key(&format!("{ADMIN_PROJECT}/node-viewer"))
        .await
        .unwrap();
    let viewer = fixture.exchange(&key, &secret).await;
    let (key, secret) = fixture
        .repo
        .create_access_key(&format!("{ADMIN_PROJECT}/node-admin"))
        .await
        .unwrap();
    let admin = fixture.exchange(&key, &secret).await;
    let registry = Arc::new(RegistryRepo::new(fixture.store.clone(), "region-a").unwrap());
    let assignment = NodeAssignment::legacy("region-a", "node-a").unwrap();
    registry
        .admit(
            &assignment,
            OperatorFields {
                zone: "zone-a".into(),
                roles: vec![Role::Compute],
                labels: Default::default(),
                schedulable: true,
                underlay: None,
                drain: DrainState::None,
            },
        )
        .await
        .unwrap();
    fixture.app = app(
        fixture.store.clone(),
        fixture.repo.clone(),
        fixture.tokens.clone(),
        None,
        None,
        Some(registry.clone()),
        false,
    );

    let operations = [
        ("GET", "/v1/org/nodes"),
        ("GET", "/v1/org/nodes/node-a"),
        ("POST", "/v1/org/nodes/node-a:cordon"),
        ("POST", "/v1/org/nodes/node-a:drain"),
        ("DELETE", "/v1/org/nodes/node-a"),
    ];
    for (index, (method, path)) in operations.into_iter().enumerate() {
        for (caller, wanted) in [
            (&project_owner, StatusCode::FORBIDDEN),
            (
                &viewer,
                if index < 2 {
                    StatusCode::OK
                } else {
                    StatusCode::FORBIDDEN
                },
            ),
            (
                &admin,
                if index < 2 {
                    StatusCode::OK
                } else {
                    StatusCode::NO_CONTENT
                },
            ),
        ] {
            let response = fixture
                .app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .header(AUTHORIZATION, format!("Bearer {caller}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), wanted, "{method} {path}");
        }
        if index == 2 {
            assert!(
                !registry
                    .record("node-a")
                    .await
                    .unwrap()
                    .operator
                    .schedulable
            );
        }
        if index == 3 {
            assert_eq!(
                registry.record("node-a").await.unwrap().operator.drain,
                DrainState::Requested
            );
        }
    }
    assert!(registry.is_retired(&assignment).await.unwrap());
    assert!(
        cv_registry::AssignmentRevocations::is_revoked(fixture.store.as_ref(), &assignment)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn network_admin_polls_only_own_firewall_operations() {
    use cv_api::{FirewallMutationKind, OperationAccess, Operations};
    use cv_iam::ResourceName;

    let fixture = Fixture::memory();
    fixture.repo.create_project(ADMIN_PROJECT).await.unwrap();
    fixture.repo.create_project("other-project").await.unwrap();
    let network_admin = "compute.network-admin";
    let (key, secret) = fixture
        .account_credentials("network-admin", Some(network_admin))
        .await;
    let submitter = fixture
        .repo
        .verify_access_key(&key, &secret)
        .await
        .unwrap()
        .stable_identity();
    let bearer = fixture.exchange(&key, &secret).await;
    let peer = fixture.account_token("peer", Some(network_admin)).await;
    let viewer = fixture
        .account_token("viewer", Some("project.viewer"))
        .await;

    let operations = Operations::new(fixture.store.clone());
    let firewall = format!("projects/{ADMIN_PROJECT}/firewalls/default-ingress");
    for kind in [
        FirewallMutationKind::Create,
        FirewallMutationKind::Update,
        FirewallMutationKind::Delete,
    ] {
        let plan = operations
            .plan_create_firewall(
                OperationAccess {
                    target: firewall.clone(),
                    submitter: submitter.clone(),
                    firewall_mutation: kind,
                },
                None,
            )
            .unwrap();
        assert!(
            fixture
                .store
                .txn(plan.compares, plan.ops, vec![])
                .await
                .unwrap()
                .succeeded
        );
        let path = format!("/v1/{}", plan.result.name);
        for (caller, status) in [
            (&bearer, StatusCode::OK),
            (&peer, StatusCode::FORBIDDEN),
            (&viewer, StatusCode::OK),
        ] {
            let response = fixture
                .request(Method::GET, &path, Some(caller), None)
                .await;
            assert_eq!(response.status(), status);
            if status == StatusCode::OK {
                let public = json_body(response).await;
                assert_eq!(public, serde_json::to_value(&plan.result).unwrap());
            }
        }
    }

    let generic = operations
        .create(
            &firewall,
            Some(json!({
                "firewall_mutation": "update", "submitter": submitter,
            })),
        )
        .await
        .unwrap();
    let path = format!("/v1/{}", generic.name);
    assert_eq!(
        fixture
            .request(Method::GET, &path, Some(&bearer), None)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        fixture
            .request(Method::GET, &path, Some(&viewer), None)
            .await
            .status(),
        StatusCode::OK
    );

    let foreign = operations
        .plan_create_firewall(
            OperationAccess {
                target: "projects/other-project/firewalls/default-ingress".into(),
                submitter: submitter.clone(),
                firewall_mutation: FirewallMutationKind::Delete,
            },
            None,
        )
        .unwrap();
    assert!(
        fixture
            .store
            .txn(foreign.compares, foreign.ops, vec![])
            .await
            .unwrap()
            .succeeded
    );
    let path = format!("/v1/{}", foreign.result.name);
    assert_eq!(
        fixture
            .request(Method::GET, &path, Some(&bearer), None)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );

    let original = operations
        .plan_create_firewall(
            OperationAccess {
                target: firewall.clone(),
                submitter,
                firewall_mutation: FirewallMutationKind::Update,
            },
            None,
        )
        .unwrap();
    assert!(
        fixture
            .store
            .txn(original.compares, original.ops, vec![])
            .await
            .unwrap()
            .succeeded
    );
    operations
        .update(
            &original.result.name,
            None,
            cv_api::OperationUpdate::Succeeded(json!({})),
        )
        .await
        .unwrap();
    let account = format!("{ADMIN_PROJECT}/network-admin");
    fixture.repo.delete_service_account(&account).await.unwrap();
    let replacement = fixture
        .account_token("network-admin", Some(network_admin))
        .await;
    let path = format!("/v1/{}", original.result.name);
    assert_eq!(
        fixture
            .request(Method::GET, &path, Some(&bearer), None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        fixture
            .request(Method::GET, &path, Some(&replacement), None)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        fixture
            .request(Method::GET, &path, Some(&viewer), None)
            .await
            .status(),
        StatusCode::OK
    );

    let iam = auth::IamAuth {
        repo: fixture.repo.clone(),
        tokens: fixture.tokens.clone(),
    };
    let replacement = cv_api::TokenVerifier::verify(&iam, &replacement)
        .await
        .unwrap();
    let replacement_uid = replacement.as_iam_principal().unwrap().stable_identity();
    let (grants, _) = fixture
        .repo
        .authorize(
            &replacement.as_iam_principal().unwrap(),
            ResourceName::parse(&original.result.name).unwrap(),
            &["operations:operations.get"],
            cv_iam::AuthorizationContext::FirewallOperation {
                target: ResourceName::parse("projects/other-project/firewalls/default-ingress")
                    .unwrap(),
                submitter: &replacement_uid,
            },
        )
        .await
        .unwrap();
    assert!(grants.is_empty());
}

#[tokio::test]
async fn discovery_advertises_mtls_service_token_endpoint() {
    let fixture = Fixture::memory();
    let endpoint = "https://services.example.internal:8444/v1/token";
    let mut tokens = Tokens::new(ISSUER.into(), AUDIENCE.into(), 900, fixture.key).unwrap();
    tokens
        .advertise_mtls(&url::Url::parse(endpoint).unwrap())
        .unwrap();
    let routes = app(
        fixture.store,
        fixture.repo,
        Arc::new(tokens),
        None,
        None,
        None,
        false,
    );
    for path in [
        "/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server",
    ] {
        let response = routes
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let metadata = json_body(response).await;
        assert_eq!(metadata["issuer"], ISSUER);
        assert_eq!(metadata["jwks_uri"], format!("{ISSUER}/v1/jwks"));
        assert_eq!(
            metadata["mtls_endpoint_aliases"]["token_endpoint"],
            endpoint
        );
        assert_eq!(metadata["tls_client_certificate_bound_access_tokens"], true);
        assert_eq!(
            metadata["token_endpoint_auth_methods_supported"],
            json!([
                "client_secret_post",
                "client_secret_basic",
                "tls_client_auth"
            ])
        );
    }
}

#[tokio::test]
async fn system_management_requires_org_admin_end_to_end() {
    let mut fixture = Fixture::memory();
    let trust = cv_iam::TrustIdentity {
        region: "region-one".into(),
        component: cv_iam::ComponentKind::Control,
        issuer_sha256: cv_token::certificate_thumbprint(b"test-ca"),
    };
    fixture
        .repo
        .bootstrap_system_identity(
            &cv_iam::SystemBootstrap {
                issuer: ISSUER.into(),
                trust: [trust.clone()].into(),
            },
            &[],
        )
        .await
        .unwrap();
    fixture.app = app(
        fixture.store.clone(),
        fixture.repo.clone(),
        fixture.tokens.clone(),
        None,
        None,
        None,
        true,
    );
    let admin = fixture.admin_token().await;
    let tenant = fixture
        .account_token("tenant-owner", Some("project.owner"))
        .await;
    let create_path = "/v1/projects/cv-system/service-accounts";
    let account_input = json!({"account_id": "controller", "request_id": Uuid::new_v4()});
    let denied = fixture
        .request(
            Method::POST,
            create_path,
            Some(&tenant),
            Some(account_input.clone()),
        )
        .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let created = fixture
        .request(Method::POST, create_path, Some(&admin), Some(account_input))
        .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let account = json_body(created).await;
    let policy = fixture
        .request(
            Method::POST,
            "/v1/projects/cv-system:get-policy",
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(policy.status(), StatusCode::OK);
    let registration = json!({
        "account": "cv-system/controller",
        "account_uid": account["uid"],
        "instance": {
            "client_id": "controller",
            "tls_client_auth_san_dns": "control-one",
            "identity": {
                "trust": trust,
                "node_id": "control-one",
                "instance_id": Uuid::new_v4(),
                "assignment_id": Uuid::new_v4(),
            },
            "resources": ["urn:cloudverve:node-agent"],
        }
    });
    let registrations = "/v1/projects/cv-system/instance-registrations";
    let retire = format!(
        "/v1/projects/cv-system/assignments/{}",
        registration["instance"]["identity"]["assignment_id"]
            .as_str()
            .unwrap()
    );
    let denied = fixture
        .request(
            Method::POST,
            registrations,
            Some(&tenant),
            Some(registration.clone()),
        )
        .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let mut secret_client = registration.clone();
    secret_client["instance"]["client_id"] = json!("cvkaaaaaaaaaaaaaaaaaaaa");
    let reserved = fixture
        .request(
            Method::POST,
            registrations,
            Some(&admin),
            Some(secret_client),
        )
        .await;
    assert_eq!(reserved.status(), StatusCode::BAD_REQUEST);
    let registered = fixture
        .request(
            Method::POST,
            registrations,
            Some(&admin),
            Some(registration.clone()),
        )
        .await;
    assert_eq!(registered.status(), StatusCode::CREATED);
    let duplicate = fixture
        .request(
            Method::POST,
            registrations,
            Some(&admin),
            Some(registration),
        )
        .await;
    assert_eq!(duplicate.status(), StatusCode::CONFLICT);
    let denied = fixture
        .request(Method::DELETE, &retire, Some(&tenant), None)
        .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let retired = fixture
        .request(Method::DELETE, &retire, Some(&admin), None)
        .await;
    assert_eq!(retired.status(), StatusCode::NO_CONTENT);

    let keys = "/v1/projects/cv-system/service-accounts/controller/keys";
    let denied = fixture
        .request(
            Method::POST,
            keys,
            Some(&admin),
            Some(json!({"request_id": Uuid::new_v4()})),
        )
        .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn org_admin_cannot_self_grant_secrets_accessor_via_cv_system() {
    let fixture = Fixture::memory();
    fixture.repo.reserve_system_project().await.unwrap();
    let admin = fixture.admin_token().await;
    let mut policy = fixture
        .repo
        .get_iam_policy("projects/cv-system")
        .await
        .unwrap();
    policy.bindings.push(Binding {
        role: "secrets.accessor".into(),
        members: vec!["sa:first-project/admin".parse().unwrap()],
        import_pair: None,
    });
    let response = fixture
        .request(
            Method::POST,
            "/v1/projects/cv-system:set-policy",
            Some(&admin),
            Some(json!({ "policy": policy, "request_id": Uuid::new_v4() })),
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(fixture
        .repo
        .get_iam_policy("projects/cv-system")
        .await
        .unwrap()
        .bindings
        .is_empty());
}

#[tokio::test]
async fn retried_delete_is_idempotent_and_never_retires_replacement() {
    use cv_registry::{
        AssignmentRevocations, DrainState, NodeAssignment, OperatorFields, RegistryRepo,
    };

    const NODES: &str = "/v1/org/nodes";
    const NODE_URL: &str = "/v1/org/nodes/worker-one";
    const NODE: &str = "worker-one";
    const REGION: &str = "region-one";
    let mut fixture = Fixture::memory();
    fixture.bootstrap().await;
    let registry = Arc::new(RegistryRepo::new(fixture.store.clone(), REGION).unwrap());
    fixture.app = app(
        fixture.store.clone(),
        fixture.repo.clone(),
        fixture.tokens.clone(),
        None,
        None,
        Some(registry.clone()),
        false,
    );
    let mut policy = fixture.repo.get_iam_policy("org").await.unwrap();
    let viewer = "user:viewer@example.internal";
    let operator = "user:operator@example.internal";
    for (role, member) in [("org.node-viewer", viewer), ("org.node-admin", operator)] {
        policy.bindings.push(Binding {
            role: role.into(),
            members: vec![member.parse().unwrap()],
            import_pair: None,
        });
    }
    fixture.repo.set_iam_policy("org", policy).await.unwrap();
    let mint = |subject| {
        cv_token::mint(
            fixture.key.as_ref(),
            &Claims::new(ISSUER, subject, AUDIENCE),
            TokenType::Access,
        )
        .unwrap()
    };
    let viewer = mint(viewer);
    let operator = mint(operator);
    let assignment_id = Uuid::new_v4();
    let replacement_id = Uuid::new_v4();
    let old = NodeAssignment::new(REGION, NODE, assignment_id).unwrap();
    let replacement = NodeAssignment::new(REGION, NODE, replacement_id).unwrap();
    let fields = OperatorFields {
        zone: "zone-one".into(),
        roles: vec![cv_registry::Role::Compute],
        labels: Default::default(),
        schedulable: true,
        underlay: None,
        drain: DrainState::None,
    };
    registry.admit(&old, fields.clone()).await.unwrap();

    let get = fixture
        .request(Method::GET, NODE_URL, Some(&viewer), None)
        .await;
    assert_eq!(get.status(), StatusCode::OK);
    let observed = json_body(get).await["record"]["assignment"]["assignment_id"].clone();
    assert_eq!(observed, assignment_id.to_string());
    let list = fixture
        .request(Method::GET, NODES, Some(&viewer), None)
        .await;
    assert_eq!(list.status(), StatusCode::OK);
    assert_eq!(
        json_body(list).await["nodes"][0]["record"]["assignment"]["assignment_id"],
        observed
    );
    let delete_url = format!("{NODE_URL}?assignment_id={}", observed.as_str().unwrap());
    assert_eq!(
        fixture
            .request(Method::DELETE, &delete_url, Some(&viewer), None)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let missing = fixture
        .request(Method::DELETE, NODE_URL, Some(&operator), None)
        .await;
    assert_eq!(missing.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json_body(missing).await["error"]["status"],
        "INVALID_ARGUMENT"
    );

    let initial = fixture
        .request(Method::DELETE, &delete_url, Some(&operator), None)
        .await;
    assert_eq!(initial.status(), StatusCode::NO_CONTENT);
    assert!(
        AssignmentRevocations::is_revoked(fixture.store.as_ref(), &old)
            .await
            .unwrap()
    );
    registry.admit(&replacement, fields).await.unwrap();
    let before = fixture.store.range(b"", usize::MAX).await.unwrap();
    let wrong = format!("{NODE_URL}?assignment_id={}", Uuid::new_v4());
    let mismatch = fixture
        .request(Method::DELETE, &wrong, Some(&operator), None)
        .await;
    assert_eq!(mismatch.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json_body(mismatch).await["error"]["status"],
        "FAILED_PRECONDITION"
    );
    let other_node = format!("{NODES}/worker-two?assignment_id={assignment_id}");
    let mismatch = fixture
        .request(Method::DELETE, &other_node, Some(&operator), None)
        .await;
    assert_eq!(
        json_body(mismatch).await["error"]["status"],
        "FAILED_PRECONDITION"
    );
    let replay = fixture
        .request(Method::DELETE, &delete_url, Some(&operator), None)
        .await;
    assert_eq!(replay.status(), initial.status());
    assert_eq!(fixture.store.range(b"", usize::MAX).await.unwrap(), before);
    assert_eq!(
        registry.get(NODE).await.unwrap().unwrap().record.assignment,
        replacement
    );
    assert!(!registry
        .is_assignment_retired(replacement_id)
        .await
        .unwrap());
    assert!(
        !AssignmentRevocations::is_revoked(fixture.store.as_ref(), &replacement)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn originated_firewall_operation_polling_is_hidden_from_other_callers() {
    use cv_api::{FirewallMutationKind, FirewallOperationOrigin, OperationAccess, Operations};

    let fixture = Fixture::memory();
    fixture.repo.create_project(ADMIN_PROJECT).await.unwrap();
    let (key, secret) = fixture.account_credentials("submitter", None).await;
    let principal = fixture.repo.verify_access_key(&key, &secret).await.unwrap();
    let submitter = fixture.exchange(&key, &secret).await;
    let peer = fixture
        .account_token("peer-firewall", Some("compute.network-admin"))
        .await;
    let viewer = fixture
        .account_token("firewall-viewer", Some("project.viewer"))
        .await;
    let operations = Operations::new(fixture.store.clone());
    let plan = operations
        .plan_create_firewall_with_origin(
            OperationAccess {
                target: format!("projects/{ADMIN_PROJECT}/firewalls/default-ingress"),
                submitter: principal.stable_identity(),
                firewall_mutation: FirewallMutationKind::Update,
            },
            FirewallOperationOrigin {
                resource_uid: Uuid::new_v4(),
                credential_epoch: principal.credential_epoch(),
            },
            None,
        )
        .unwrap();
    assert!(
        fixture
            .store
            .txn(plan.compares, plan.ops, vec![])
            .await
            .unwrap()
            .succeeded
    );
    let path = format!("/v1/{}", plan.result.name);
    for (token, expected) in [
        (&submitter, StatusCode::OK),
        (&viewer, StatusCode::OK),
        (&peer, StatusCode::NOT_FOUND),
    ] {
        let got = fixture.request(Method::GET, &path, Some(token), None).await;
        assert_eq!(got.status(), expected);
        if expected == StatusCode::OK {
            assert_eq!(
                json_body(got).await,
                serde_json::to_value(&plan.result).unwrap()
            );
        }
    }
    let id: Uuid = plan
        .result
        .name
        .rsplit('/')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let mut absent = *id.as_bytes();
    absent[15] ^= 1;
    let unknown = format!(
        "/v1/projects/{ADMIN_PROJECT}/operations/{}",
        Uuid::from_bytes(absent)
    );
    assert_eq!(
        fixture
            .request(Method::GET, &unknown, Some(&peer), None)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    fixture
        .repo
        .delete_service_account(&format!("{ADMIN_PROJECT}/submitter"))
        .await
        .unwrap();
    let replacement = fixture
        .account_token("submitter", Some("compute.network-admin"))
        .await;
    assert_eq!(
        fixture
            .request(Method::GET, &path, Some(&replacement), None)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
}
