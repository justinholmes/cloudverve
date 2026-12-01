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
        let app = app(store.clone(), repo.clone(), tokens.clone());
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
        let app = app(self.store.clone(), repo.clone(), self.tokens.clone());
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
        init_admin(&self.repo, false, &mut output).await.unwrap();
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

    async fn account_token(&self, name: &str, role: Option<&str>) -> String {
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
                    email: account.email.clone(),
                    uid: None,
                }],
            });
            self.repo.set_iam_policy(&target, policy).await.unwrap();
        }
        let (key, secret) = self.repo.create_access_key(&account.email).await.unwrap();
        let response = self
            .app
            .clone()
            .oneshot(token_request(&key, &secret, false))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        token(&json_body(response).await)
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
                "projectId": project, "requestId": request_id,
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
    assert_eq!(pending["done"], false);
    assert_eq!(fixture.get_operation(&pending, &admin).await, pending);
    maintenance_pass(
        &Sweeper::new(fixture.store.clone()),
        &ProjectCreates::new(fixture.store.clone(), fixture.repo.clone()),
    )
    .await
    .unwrap();
    let completed = fixture.get_operation(&pending, &admin).await;
    assert_eq!(completed["done"], true);
    assert_eq!(completed["response"]["id"], "project-one");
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
    let delete = format!("{path}?requestId={}", Uuid::new_v4());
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
    )
    .await
    .unwrap();
    let failed = fixture.get_operation(&duplicate, &admin).await;
    assert_eq!(failed["done"], true);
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
    let email = format!("{ADMIN_ACCOUNT}@{ADMIN_PROJECT}.iam.cloudverve.internal");
    let account = fixture.repo.get_service_account(&email).await.unwrap();
    assert_eq!(claims.sub, format!("serviceAccount:{email}"));
    assert_eq!(claims.uid.as_deref(), Some(account.uid.as_str()));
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
                uid: None,
                ..claims.clone()
            },
            TokenType::Access,
        ),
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
    let viewer = fixture.account_token("reader", Some("roles/viewer")).await;
    let root = format!("/v1/projects/{ADMIN_PROJECT}");
    let policy = fixture
        .request(
            Method::POST,
            &format!("{root}:getIamPolicy"),
            Some(&viewer),
            None,
        )
        .await;
    assert_eq!(policy.status(), StatusCode::OK);
    let set = fixture
        .request(
            Method::POST,
            &format!("{root}:setIamPolicy"),
            Some(&viewer),
            Some(json!({
                "requestId": Uuid::new_v4(), "policy": json_body(policy).await,
            })),
        )
        .await;
    assert_eq!(set.status(), StatusCode::FORBIDDEN);
    let test = fixture.request(Method::POST, &format!("{root}:testIamPermissions"), Some(&viewer), Some(json!({
        "permissions": ["resourcemanager.projects.get", "resourcemanager.projects.setIamPolicy", "unknown"],
    }))).await;
    assert_eq!(test.status(), StatusCode::OK);
    assert_eq!(
        json_body(test).await,
        json!({"permissions": ["resourcemanager.projects.get"]})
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
    let reader = fixture.account_token("reader", Some("roles/viewer")).await;
    let project = format!("/v1/projects/{ADMIN_PROJECT}");
    assert_eq!(
        fixture
            .request(Method::GET, &project, Some(&reader), None)
            .await
            .status(),
        StatusCode::OK
    );
    let account_path =
        format!("{project}/serviceAccounts/reader@{ADMIN_PROJECT}.iam.cloudverve.internal");
    let request_id = Uuid::new_v4();
    let response = fixture
        .request(
            Method::PATCH,
            &account_path,
            Some(&admin),
            Some(json!({
                "requestId": request_id, "disabled": true,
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

#[test]
fn token_endpoint_saturation_429() {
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
            release_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        });
        started_rx.await.unwrap();
        // Block hash execution, filling both the active slots and the 64 queued slots.
        let mut pending = Vec::new();
        let mut rejected = None;
        for _ in 0..73 {
            let request = token_request(
                "CVKAAAAAAAAAAAAAAAAAAAA",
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
    assert_eq!(pending["done"], false);
    let crashed_lease = Sweeper::new(first.store.clone())
        .try_acquire()
        .await
        .unwrap()
        .unwrap();
    let restarted = first.restart();
    drop(first);
    let sweeper = Sweeper::new(restarted.store.clone());
    let projects = ProjectCreates::new(restarted.store.clone(), restarted.repo.clone());
    maintenance_pass(&sweeper, &projects).await.unwrap();
    assert_eq!(restarted.get_operation(&pending, &admin).await, pending);
    assert!(restarted.repo.get_project("project-restart").await.is_err());

    clock.advance(Duration::from_secs(31));
    store.tick();
    projects.finish_pending(&crashed_lease, 16).await.unwrap();
    assert!(restarted.repo.get_project("project-restart").await.is_err());
    let worker = tokio::spawn(run_maintenance(
        restarted.store.clone(),
        restarted.repo.clone(),
    ));
    let completed = timeout(Duration::from_secs(5), async {
        loop {
            let operation = restarted.get_operation(&pending, &admin).await;
            if operation["done"] == true {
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
    maintenance_pass(&sweeper, &projects).await.unwrap();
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
            (init_admin(&fixture.repo, false, &mut writer).await, writer)
        },
        async {
            let mut writer = Vec::new();
            (init_admin(&fixture.repo, false, &mut writer).await, writer)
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

    let mut output = Vec::new();
    init_admin(&fixture.repo, true, &mut output).await.unwrap();
    let (another_key, another_secret) = read_credential(output);
    assert_ne!(key, another_key);
    let initial = fixture.repo.verify_access_key(&key, &secret).await.unwrap();
    let forced = fixture
        .repo
        .verify_access_key(&another_key, &another_secret)
        .await
        .unwrap();
    assert_eq!(initial, forced);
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
            format!("{root}:getIamPolicy"),
            "/v1/projects/not-found:getIamPolicy".into(),
            None,
        ),
        (
            Method::POST,
            format!("{root}:testIamPermissions"),
            "/v1/projects/not-found:testIamPermissions".into(),
            Some(json!({"permissions": []})),
        ),
        (
            Method::GET,
            format!("{root}/serviceAccounts/admin@{ADMIN_PROJECT}.iam.cloudverve.internal"),
            format!("{root}/serviceAccounts/missing@{ADMIN_PROJECT}.iam.cloudverve.internal"),
            None,
        ),
        (
            Method::GET,
            format!("{root}/serviceAccounts"),
            "/v1/projects/not-found/serviceAccounts".into(),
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
                &format!("{root}/serviceAccounts/missing@{ADMIN_PROJECT}.iam.cloudverve.internal"),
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
            &format!("{target}:getIamPolicy"),
            Some(&admin),
            None,
        )
        .await;
    let policy = json_body(initial).await;
    let setter = format!("{target}:setIamPolicy");
    let body = json!({"policy": policy, "requestId": Uuid::new_v4()});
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
                "policy": policy, "requestId": Uuid::new_v4(),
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
                "policy": updated, "requestId": Uuid::new_v4(),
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
    let collection = format!("/v1/projects/{ADMIN_PROJECT}/serviceAccounts");
    let response = fixture
        .request(
            Method::POST,
            &collection,
            Some(&admin),
            Some(json!({
                "accountId": "agent", "requestId": Uuid::new_v4(),
            })),
        )
        .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let account = json_body(response).await;
    let email = account["email"].as_str().unwrap();
    let endpoint = format!("{collection}/{email}");
    let get = fixture
        .request(Method::GET, &endpoint, Some(&admin), None)
        .await;
    assert_eq!(json_body(get).await, account);
    let list = fixture
        .request(Method::GET, &collection, Some(&admin), None)
        .await;
    assert_eq!(
        json_body(list).await["serviceAccounts"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let path = format!("{endpoint}/keys");
    let input = json!({"requestId": Uuid::new_v4()});
    let (first, second) = tokio::join!(
        fixture.request(Method::POST, &path, Some(&admin), Some(input.clone())),
        fixture.request(Method::POST, &path, Some(&admin), Some(input)),
    );
    assert_eq!(first.status(), StatusCode::CREATED);
    assert_eq!(second.status(), StatusCode::CREATED);
    let (first, second) = (json_body(first).await, json_body(second).await);
    assert_eq!(first["keyId"], second["keyId"]);
    let secrets: Vec<_> = [first["secret"].as_str(), second["secret"].as_str()]
        .into_iter()
        .flatten()
        .collect();
    assert_eq!(secrets.len(), 1);
    let key_id = first["keyId"].as_str().unwrap();
    let (entries, _) = fixture.store.range(b"", usize::MAX).await.unwrap();
    assert!(entries
        .iter()
        .all(|entry| !String::from_utf8_lossy(&entry.value).contains(secrets[0])));

    let delete = format!("{endpoint}?requestId={}", Uuid::new_v4());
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
        .account_token("recycled", Some("roles/viewer"))
        .await;
    let project = format!("/v1/projects/{ADMIN_PROJECT}");
    assert_eq!(
        fixture
            .request(Method::GET, &project, Some(&token_before), None)
            .await
            .status(),
        StatusCode::OK
    );
    let email = format!("recycled@{ADMIN_PROJECT}.iam.cloudverve.internal");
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
                && permission == "iam.serviceAccounts.disable"
            {
                let email = resource.rsplit_once('/').unwrap().1;
                self.0.repo.delete_service_account(email).await.unwrap();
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
    let project = format!("projects/{ADMIN_PROJECT}");
    fixture.app = iam_routes::router(
        fixture.store.clone(),
        fixture.repo.clone(),
        auth.clone(),
        Arc::new(ReplaceOnAuthorization(auth)),
        project.clone(),
    );

    let response = fixture
        .request(
            Method::PATCH,
            &format!("/v1/{project}/serviceAccounts/{}", account.email),
            Some(&admin),
            Some(json!({"requestId": Uuid::new_v4(), "disabled": true})),
        )
        .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let replacement = fixture
        .repo
        .get_service_account(&account.email)
        .await
        .unwrap();
    assert_ne!(replacement.uid, account.uid);
    assert!(!replacement.disabled);
}
