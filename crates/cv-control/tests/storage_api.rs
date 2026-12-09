#[path = "../../cv-storage/tests/common/mod.rs"]
mod common;
#[path = "../../cv-storage/tests/common/lifecycle.rs"]
mod lifecycle;

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    http::{Method, Request, StatusCode},
    Router,
};
use common::{Fixture, DISK, SCOPE, SNAPSHOT, VM};
use cv_api::{
    ApiError, ApiState, AuthenticatedPrincipal, OperationUpdate, Operations, PolicyDecision,
    PolicySource, TokenVerifier,
};
use cv_iam::{AuthorizationContext, Binding, IamRepo, Policy, Provenance, ResourceName};
use cv_meta::{
    Compare, KeyValue, LeaseId, MemStore, MetaError, MetaStore, Op, Revision, TxnResult,
    WatchStream,
};
use cv_storage::{snapshot::SnapshotWorker, StorageRepo};
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

const DISKS: &str = "projects/tenant-one/zones/zone-one/disks";
const FOREIGN: &str = "projects/tenant-two";

#[tokio::test]
async fn worker_claim_skips_operations_completed_or_claimed_after_listing() {
    let fixture = Fixture::new().await;
    fixture.storage_nodes().await;
    let repo = &fixture.repo;
    let mut operations = Vec::new();
    for disk in [
        DISK.into(),
        format!("{DISKS}/other"),
        format!("{DISKS}/next"),
    ] {
        let operation = repo
            .admit(
                &fixture.owner,
                &common::request(
                    &disk,
                    cv_storage::StorageMutation::Create {
                        disk: common::create(1),
                    },
                ),
                &common::Checks,
            )
            .await
            .unwrap();
        operations.push(operation.name);
    }
    let listed = repo.pending_operations().await.unwrap();
    assert!(operations
        .iter()
        .all(|operation| listed.contains(operation)));
    common::mark_ready(repo, &operations[0]).await;
    let competing = repo.claim(&operations[1]).await.unwrap();

    assert!(repo.claim_pending(&operations[0]).await.unwrap().is_none());
    assert!(repo.claim_pending(&operations[1]).await.unwrap().is_none());
    let next = repo.claim_pending(&operations[2]).await.unwrap().unwrap();
    repo.release_claim(next).await.unwrap();
    repo.release_claim(competing).await.unwrap();

    assert!(matches!(
        repo.claim_pending("not-an-operation").await,
        Err(ApiError::InvalidArgument(_))
    ));
}

#[tokio::test]
async fn worker_continues_past_a_claim_race_and_retries_a_transient_claim() {
    use cv_control::storage::{fabric::CommandTransport, StorageRuntime};
    use cv_fabric::service::{IssuerKeys, ServiceCredential, ServiceTokenManager};
    use rustls::{pki_types::PrivatePkcs8KeyDer, RootCertStore};

    let f = Fixture::new().await;
    f.storage_nodes().await;
    let mut operations = Vec::new();
    for suffix in ["race", "transient", "next"] {
        let operation = f
            .repo
            .admit(
                &f.owner,
                &common::request(
                    &format!("{DISKS}/{suffix}"),
                    cv_storage::StorageMutation::Create {
                        disk: common::create(1),
                    },
                ),
                &common::Checks,
            )
            .await
            .unwrap();
        operations.push(operation.name);
    }
    let competing = f.repo.claim(&operations[0]).await.unwrap();
    let (events, mut claims) = tokio::sync::mpsc::unbounded_channel();
    let meta: Arc<dyn MetaStore> = Arc::new(ClaimFaults {
        inner: f.meta.clone(),
        operations: operations.clone(),
        fail_once: std::sync::atomic::AtomicBool::new(true),
        events,
    });
    let repo = Arc::new(StorageRepo::new(meta.clone()));

    let worker = "storage-one";
    let mut params = rcgen::CertificateParams::new(vec![
        worker.into(),
        cv_fabric::CredentialKind::Command.san().into(),
    ])
    .unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, worker);
    params
        .distinguished_name
        .push(rcgen::DnType::OrganizationalUnitName, "storage-worker");
    for oid in [vec![2, 5, 4, 5], vec![0, 9, 2342, 19200300, 100, 1, 1]] {
        params
            .distinguished_name
            .push(rcgen::DnType::CustomDnType(oid), Uuid::new_v4().to_string());
    }
    params
        .extended_key_usages
        .push(rcgen::ExtendedKeyUsagePurpose::ClientAuth);
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer_ca = rcgen::Issuer::new(ca_params, ca_key);
    let key = rcgen::KeyPair::generate().unwrap();
    let leaf = params.signed_by(&key, &issuer_ca).unwrap();
    let private_key = PrivatePkcs8KeyDer::from(key.serialize_der()).into();
    let signing = rustls::crypto::aws_lc_rs::sign::any_supported_type(&private_key).unwrap();
    let credential = ServiceCredential::new(rustls::sign::CertifiedKey::new(
        vec![leaf.der().clone()],
        signing,
    ))
    .unwrap();
    let roots = RootCertStore::empty();
    let issuer = "https://control.example.test";
    let tokens = ServiceTokenManager::new(
        Arc::new(
            IssuerKeys::new(
                issuer.into(),
                Arc::new(UnusedOnline),
                Duration::from_secs(30),
            )
            .unwrap(),
        ),
        Arc::new(UnusedOnline),
        worker.into(),
        Arc::new(credential),
    )
    .unwrap();
    let trust = cv_fabric::service::ServiceTrust::new([cv_fabric::service::ServiceCa {
        region: common::REGION.into(),
        component: cv_iam::ComponentKind::StorageWorker,
        certificate: ca.der().clone(),
    }])
    .unwrap();
    let transport = CommandTransport::new(
        Arc::new(cv_registry::RegistryRepo::new(meta, common::REGION).unwrap()),
        roots,
        Arc::new(tokens),
        &trust,
        Arc::new(UnusedOnline),
    )
    .unwrap();
    let config = lifecycle::Config(Arc::new(lifecycle::Transport {
        repo: repo.clone(),
        host: Default::default(),
        meta: f.meta.clone(),
    }));
    let runtime = StorageRuntime::with_fabric(
        repo,
        Arc::new(common::Checks),
        Arc::new(transport),
        Arc::new(config),
        Arc::new(UnusedOnline),
    )
    .unwrap();
    let shutdown = tokio_util::sync::CancellationToken::new();
    let worker = tokio::spawn(runtime.run(shutdown.clone()));
    let observed = tokio::time::timeout(Duration::from_secs(5), async {
        let mut observed = Vec::new();
        while let Some(event) = claims.recv().await {
            observed.push(event);
            if observed.last() == Some(&(1, true)) {
                break;
            }
        }
        observed
    })
    .await;
    shutdown.cancel();
    assert_eq!(worker.await.unwrap(), Ok(()));
    assert_eq!(
        observed.unwrap(),
        [(0, false), (1, false), (2, true), (0, false), (1, true)]
    );
    f.repo.release_claim(competing).await.unwrap();
}

struct ClaimFaults {
    inner: Arc<MemStore>,
    operations: Vec<String>,
    fail_once: std::sync::atomic::AtomicBool,
    events: tokio::sync::mpsc::UnboundedSender<(usize, bool)>,
}

#[async_trait]
impl MetaStore for ClaimFaults {
    async fn get(&self, key: &[u8]) -> Result<Option<KeyValue>, MetaError> {
        // Hold claimed work pending without dispatching to a real node.
        if key.starts_with(b"/storage/steps/") {
            return Err(MetaError::Unavailable("pause reconciliation".into()));
        }
        self.inner.get(key).await
    }

    async fn range(
        &self,
        prefix: &[u8],
        limit: usize,
    ) -> Result<(Vec<KeyValue>, Revision), MetaError> {
        let (mut entries, revision) = self.inner.range(prefix, limit).await?;
        if prefix == b"/storage/pending/" {
            entries.sort_by_key(|e| {
                self.operations
                    .iter()
                    .position(|op| e.key.ends_with(op.as_bytes()))
            });
        }
        Ok((entries, revision))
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
        let claim = success.iter().find_map(|op| match op {
            Op::Put { key, .. } if key.starts_with(b"/storage/workers/") => self
                .operations
                .iter()
                .position(|op| key.ends_with(op.as_bytes())),
            _ => None,
        });
        if claim == Some(1)
            && self
                .fail_once
                .swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            self.events.send((1, false)).unwrap();
            return Err(MetaError::Unavailable("claim interrupted".into()));
        }
        let result = self.inner.txn(compares, success, failure).await?;
        if let Some(index) = claim {
            let _ = self.events.send((index, result.succeeded));
        }
        Ok(result)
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

struct UnusedOnline;

#[async_trait]
impl cv_fabric::service::JwksSource for UnusedOnline {
    async fn fetch(
        &self,
    ) -> Result<Vec<cv_token::VerificationKey>, cv_fabric::service::ServiceAuthError> {
        unreachable!("the claim scan does not fetch service keys")
    }
}

#[async_trait]
impl cv_fabric::service::TokenExchange for UnusedOnline {
    async fn exchange(
        &self,
        _: &str,
        _: cv_iam::ServiceResource,
        _: &cv_fabric::service::ServiceCredential,
    ) -> Result<String, cv_fabric::service::ServiceAuthError> {
        unreachable!("the claim scan does not exchange service tokens")
    }
}

#[async_trait]
impl cv_control::storage::fabric::StorageDelegations for UnusedOnline {
    async fn execute(
        &self,
        _: &cv_storage::fabric::StorageCommand,
        _: Uuid,
    ) -> Result<tonic::metadata::AsciiMetadataValue, tonic::Status> {
        unreachable!("the claim scan does not dispatch host commands")
    }
}

#[async_trait]
impl cv_storage::online::OnlineHost for UnusedOnline {
    async fn grow_plan(
        &self,
        _: &cv_storage::operation::DiskIntent,
        _: &cv_storage::model::DiskRecord,
    ) -> Result<cv_storage::online::GrowPlan, ApiError> {
        unreachable!()
    }

    async fn fence_rebooted_primary(
        &self,
        _: &cv_storage::operation::CommittedStep,
        _: &cv_storage::operation::EvidenceRequirement,
    ) -> Result<cv_storage::operation::PrimaryBootFenceProof, ApiError> {
        unreachable!()
    }

    async fn promotion_resource(
        &self,
        _: &cv_storage::operation::CommittedStep,
        _: &cv_storage::operation::EvidenceRequirement,
    ) -> Result<cv_storage_model::DrbdResource, ApiError> {
        unreachable!()
    }

    async fn primary_export(
        &self,
        _: &cv_storage::operation::CommittedStep,
        _: &cv_storage::operation::DiskIntent,
        _: &cv_storage::model::DiskRecord,
    ) -> Result<cv_storage::fabric::TargetChange, ApiError> {
        unreachable!()
    }

    async fn restored_mapping(
        &self,
        _: &cv_storage::operation::DiskIntent,
        _: &cv_storage::model::DiskRecord,
    ) -> Result<cv_storage::fabric::MapRequest, ApiError> {
        unreachable!()
    }
}

const SENTINELS: &[&str] = &[
    "192.0.2.",
    "store-a",
    "store-b",
    "store-c",
    "/dev/",
    "nqn.",
    "raw-secret",
    "ciphertext",
    "peer-proof",
    "backing",
    "envelope",
    "proof",
    "credential",
    "boot_id",
    "node_id",
    "key_version",
];

struct Auth(IamRepo<MemStore>);

#[async_trait]
impl TokenVerifier for Auth {
    async fn verify(&self, token: &str) -> Result<AuthenticatedPrincipal, ApiError> {
        if !matches!(
            token,
            "owner" | "viewer" | "vm-admin" | "policy-admin" | "delegate" | "foreign"
        ) {
            return Err(cv_api::auth::invalid_bearer());
        }
        Ok(AuthenticatedPrincipal {
            member: format!("user:{token}@example.test"),
            credential_epoch: 0,
            groups: vec![],
            provenance: Provenance::Native,
        })
    }
}

#[async_trait]
impl PolicySource for Auth {
    async fn has_permission(
        &self,
        principal: &AuthenticatedPrincipal,
        resource: &str,
        permission: &str,
    ) -> PolicyDecision {
        let caller = principal.as_iam_principal().unwrap();
        let target = ResourceName::parse(resource).unwrap();
        match self
            .0
            .authorize(&caller, target, &[permission], AuthorizationContext::None)
            .await
        {
            Ok((allowed, _)) if allowed.contains(permission) => PolicyDecision::Allow,
            _ => PolicyDecision::Deny,
        }
    }
}

fn binding(role: &str, name: &str) -> Binding {
    Binding {
        role: role.into(),
        members: vec![common::identity(name).member().clone()],
        import_pair: None,
    }
}

async fn grant(f: &Fixture, target: &str, bindings: Vec<Binding>) {
    let mut policy = f.iam.get_iam_policy(target).await.unwrap();
    policy.bindings.extend(bindings);
    f.iam.set_iam_policy(target, policy).await.unwrap();
}

async fn call(
    app: &Router,
    token: &str,
    method: Method,
    target: &str,
    data: Value,
    expected: StatusCode,
) -> Value {
    let mut request = Request::builder()
        .method(method)
        .uri(format!("/v1/{target}"));
    if !token.is_empty() {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let response = app
        .clone()
        .oneshot(
            request
                .header("content-type", "application/json")
                .body(Body::from(data.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    let raw = std::str::from_utf8(&bytes).unwrap();
    assert_eq!(status, expected, "{target}: {raw}");
    for sentinel in SENTINELS {
        assert!(!raw.contains(sentinel), "{target} exposed {sentinel}");
    }
    serde_json::from_slice(&bytes).unwrap()
}

fn create_body(disk_id: &str) -> Value {
    json!({"request_id": Uuid::new_v4(), "disk_id": disk_id, "disk": {"size_gib": 1}})
}

async fn owner_post(app: &Router, target: &str, body: Value) -> Value {
    call(
        app,
        "owner",
        Method::POST,
        target,
        body,
        StatusCode::ACCEPTED,
    )
    .await
}

#[tokio::test]
async fn storage_api_permissions_and_redaction_cover_success_replay_and_failure() {
    let f = Fixture::new().await;
    f.storage_nodes().await;
    let compute = f.compute().await;
    common::ready_vm(&f, VM, compute).await;
    f.iam.create_project("tenant-two").await.unwrap();
    grant(
        &f,
        FOREIGN,
        vec![
            binding("project.owner", "owner"),
            binding("project.owner", "foreign"),
        ],
    )
    .await;
    grant(
        &f,
        SCOPE,
        vec![
            binding("project.viewer", "viewer"),
            binding("compute.vm-admin", "vm-admin"),
            binding("iam.policy-admin", "policy-admin"),
        ],
    )
    .await;

    let storage = Arc::new(StorageRepo::new(f.meta.clone()));
    let auth = Arc::new(Auth(f.iam.clone()));
    let app = cv_api::router(ApiState::new(f.meta.clone(), auth.clone(), auth.clone())).merge(
        cv_storage::routes::router(storage, Arc::new(common::Checks), auth),
    );
    let (worker, _) = lifecycle::worker(&f);

    call(
        &app,
        "",
        Method::GET,
        DISKS,
        Value::Null,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    call(
        &app,
        "viewer",
        Method::POST,
        DISKS,
        create_body("disk"),
        StatusCode::NOT_FOUND,
    )
    .await;
    let create = create_body("disk");
    let initial = owner_post(&app, DISKS, create.clone()).await;
    assert_eq!(initial["state"], "pending");
    let operation = initial["name"].as_str().unwrap();
    lifecycle::work(&f, &worker, operation).await.unwrap();

    let disks = call(
        &app,
        "viewer",
        Method::GET,
        DISKS,
        Value::Null,
        StatusCode::OK,
    )
    .await;
    let view = call(
        &app,
        "viewer",
        Method::GET,
        DISK,
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(disks, json!([view.clone()]));
    assert_eq!(view["redundancy"], "full");
    assert_eq!(view["applied"]["size_gib"], 1);
    let success = call(
        &app,
        "viewer",
        Method::GET,
        operation,
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(success["response"], json!({"target": DISK}));
    assert_eq!(owner_post(&app, DISKS, create).await, success);

    let snapshots = format!("{DISK}/snapshots");
    let capture = json!({"snapshot_id": "capture", "request_id": Uuid::new_v4()});
    for token in ["viewer", "vm-admin"] {
        call(
            &app,
            token,
            Method::POST,
            &snapshots,
            capture.clone(),
            StatusCode::NOT_FOUND,
        )
        .await;
    }
    let capture_op = owner_post(&app, &snapshots, capture).await;
    let claim = f
        .repo
        .claim(capture_op["name"].as_str().unwrap())
        .await
        .unwrap();
    SnapshotWorker::new(worker.as_ref().clone())
        .reconcile(&claim)
        .await
        .unwrap();
    f.repo.release_claim(claim).await.unwrap();
    let snapshot_list = call(
        &app,
        "viewer",
        Method::GET,
        &snapshots,
        Value::Null,
        StatusCode::OK,
    )
    .await;
    let snapshot = call(
        &app,
        "viewer",
        Method::GET,
        SNAPSHOT,
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(snapshot_list, json!([snapshot.clone()]));
    assert!(snapshot["redundancy"].is_string());
    call(
        &app,
        "vm-admin",
        Method::GET,
        SNAPSHOT,
        Value::Null,
        StatusCode::NOT_FOUND,
    )
    .await;

    let policy: Policy = serde_json::from_value(
        call(
            &app,
            "viewer",
            Method::POST,
            &format!("{DISK}:get-policy"),
            Value::Null,
            StatusCode::OK,
        )
        .await,
    )
    .unwrap();
    let mut proposed = policy.clone();
    proposed
        .bindings
        .push(binding("compute.disk-admin", "delegate"));
    let policy_body = json!({"request_id": Uuid::new_v4(), "policy": proposed});
    for token in ["viewer", "policy-admin"] {
        call(
            &app,
            token,
            Method::POST,
            &format!("{DISK}:set-policy"),
            policy_body.clone(),
            StatusCode::NOT_FOUND,
        )
        .await;
    }
    let policy_result = call(
        &app,
        "owner",
        Method::POST,
        &format!("{DISK}:set-policy"),
        policy_body.clone(),
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        policy_result,
        call(
            &app,
            "owner",
            Method::POST,
            &format!("{DISK}:set-policy"),
            policy_body,
            StatusCode::OK
        )
        .await
    );
    call(
        &app,
        "delegate",
        Method::GET,
        DISK,
        Value::Null,
        StatusCode::OK,
    )
    .await;
    call(
        &app,
        "delegate",
        Method::GET,
        DISKS,
        Value::Null,
        StatusCode::NOT_FOUND,
    )
    .await;

    let attach = |vm: &str| json!({"request_id": Uuid::new_v4(), "kind": "attach", "vm": vm});
    call(
        &app,
        "delegate",
        Method::POST,
        &format!("{DISK}:attach"),
        attach(VM),
        StatusCode::NOT_FOUND,
    )
    .await;
    for vm in [
        "projects/tenant-two/zones/zone-one/vms/vm-one",
        "projects/tenant-one/zones/zone-two/vms/vm-one",
    ] {
        call(
            &app,
            "owner",
            Method::POST,
            &format!("{DISK}:attach"),
            attach(vm),
            StatusCode::NOT_FOUND,
        )
        .await;
    }
    let mut clone = create_body("clone");
    clone["source_snapshot"] = json!(SNAPSHOT);
    for target in [
        "projects/tenant-two/zones/zone-one/disks",
        "projects/tenant-one/zones/zone-two/disks",
    ] {
        call(
            &app,
            "owner",
            Method::POST,
            target,
            clone.clone(),
            StatusCode::NOT_FOUND,
        )
        .await;
    }
    call(
        &app,
        "viewer",
        Method::POST,
        DISKS,
        clone,
        StatusCode::NOT_FOUND,
    )
    .await;

    for target in [DISK, DISKS, SNAPSHOT, &snapshots] {
        call(
            &app,
            "foreign",
            Method::GET,
            target,
            Value::Null,
            StatusCode::NOT_FOUND,
        )
        .await;
    }
    call(
        &app,
        "foreign",
        Method::GET,
        operation,
        Value::Null,
        StatusCode::FORBIDDEN,
    )
    .await;

    let failed_create = create_body("failed");
    let failed = owner_post(&app, DISKS, failed_create.clone()).await;
    let failed_name = failed["name"].as_str().unwrap();
    let private = "192.0.2.91 store-c /dev/backing nqn.secret raw-secret ciphertext peer-proof";
    // Seed a legacy failed response with diagnostics to exercise redaction
    // independently of the worker's write-side sanitization.
    Operations::new(f.meta.clone())
        .update(
            failed_name,
            Some(json!({"proof": private})),
            OperationUpdate::Failed(ApiError::FailedPrecondition(private.into())),
        )
        .await
        .unwrap();
    let failure = call(
        &app,
        "viewer",
        Method::GET,
        failed_name,
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(failure["error"]["status"], "FAILED_PRECONDITION");
    assert_eq!(
        failure["metadata"],
        json!({"target": format!("{DISKS}/failed")})
    );
    assert_eq!(owner_post(&app, DISKS, failed_create).await, failure);
    call(
        &app,
        "foreign",
        Method::GET,
        failed_name,
        Value::Null,
        StatusCode::FORBIDDEN,
    )
    .await;

    let target = format!("{DISK}:grow");
    let grow = json!({"request_id": Uuid::new_v4(), "kind": "grow", "size_gib": 2});
    let delegated_grow = call(
        &app,
        "delegate",
        Method::POST,
        &target,
        grow.clone(),
        StatusCode::ACCEPTED,
    )
    .await;
    call(
        &app,
        "delegate",
        Method::GET,
        delegated_grow["name"].as_str().unwrap(),
        Value::Null,
        StatusCode::FORBIDDEN,
    )
    .await;
    let mut revoked = f.iam.get_iam_policy(DISK).await.unwrap();
    revoked.bindings.clear();
    f.iam.set_iam_policy(DISK, revoked).await.unwrap();
    call(
        &app,
        "delegate",
        Method::POST,
        &target,
        grow,
        StatusCode::NOT_FOUND,
    )
    .await;

    let mut disk = f
        .repo
        .current_step(operation)
        .await
        .unwrap()
        .observed_disks
        .remove(0);
    disk.redundancy = cv_storage::model::Redundancy::Degraded;
    f.meta
        .txn(
            vec![],
            vec![Op::Put {
                key: cv_iam::repo::disk_record_key(ResourceName::parse(DISK).unwrap()).unwrap(),
                value: serde_json::to_vec(&disk).unwrap(),
                lease: None,
            }],
            vec![],
        )
        .await
        .unwrap();

    let degraded = call(
        &app,
        "viewer",
        Method::GET,
        DISK,
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(degraded["redundancy"], "degraded");
    let gate = cv_control::storage::StorageSettings {
        region: common::REGION.into(),
        commission: true,
    };
    assert!(gate.validate().is_err());
    let runtime = cv_control::storage::StorageRuntime::metadata(
        f.meta.clone(),
        cv_control::storage::StorageSettings {
            commission: false,
            ..gate
        },
        cv_storage::model::DeploymentProfile::Evaluation,
    )
    .unwrap();
    let gated = runtime.router(Arc::new(Auth(f.iam.clone())));
    call(
        &gated,
        "viewer",
        Method::GET,
        DISK,
        Value::Null,
        StatusCode::OK,
    )
    .await;
    call(
        &gated,
        "owner",
        Method::POST,
        DISKS,
        create_body("gated"),
        StatusCode::SERVICE_UNAVAILABLE,
    )
    .await;
    let shutdown = tokio_util::sync::CancellationToken::new();
    let worker = tokio::spawn(runtime.run(shutdown.clone()));
    shutdown.cancel();
    worker.await.unwrap().unwrap();

    let (audits, _) = f.meta.range(b"/storage/audit/", usize::MAX).await.unwrap();
    assert!(!audits.is_empty());
    for audit in audits {
        let raw = std::str::from_utf8(&audit.value).unwrap();
        let json: Value = serde_json::from_str(raw).unwrap();
        let keys: BTreeSet<_> = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            [
                "generation",
                "operation",
                "outcome",
                "principal",
                "target_uid"
            ]
            .into()
        );
        for sentinel in SENTINELS {
            assert!(!raw.contains(sentinel));
        }
    }
}
