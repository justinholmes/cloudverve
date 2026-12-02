mod support;

use std::{
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use cv_api::{ApiError, AuthenticatedPrincipal, PolicyDecision, PolicySource, TokenVerifier};
use cv_bao::{transit::SecretBytes, BaoError};
use cv_iam::{Binding, IamRepo, ImportPair, Provenance, ResourceName};
use cv_kms::{
    routes, Algorithm, Envelope, EnvelopeResource, KeyRef, Labels, Purpose, Transit, UpdateKey,
    VersionState, VersionUpdate, DEK_CACHE_TTL,
};
use cv_meta::{Clock, Compare, ManualClock, MetaStore, Op};
use secrecy::ExposeSecret;
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;
use zeroize::Zeroizing;

use support::*;

fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(100)
}
const DAY: Duration = Duration::from_secs(86_400);
const ROOT: &str = "projects/sample-project/regions/east/kms";

#[derive(Default)]
struct MockTransit {
    calls: Mutex<Vec<(String, String)>>,
    fail_trim: std::sync::atomic::AtomicBool,
    drop_generate_response: std::sync::atomic::AtomicBool,
    late_backings: Mutex<Vec<String>>,
    platform_generate_gate: Option<Arc<tokio::sync::Barrier>>,
}

impl MockTransit {
    fn call(&self, verb: &str, name: &str) {
        self.calls.lock().unwrap().push((verb.into(), name.into()));
    }

    fn names(&self, verb: &str) -> Vec<String> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(op, _)| op == verb)
            .map(|(_, key)| key.clone())
            .collect()
    }

    fn encoded_plaintext<'a>(
        &self,
        name: &str,
        ciphertext: &'a str,
        aad: Option<&[u8]>,
    ) -> cv_bao::Result<&'a str> {
        self.call("decrypt", name);
        let (encoded_aad, plaintext) = ciphertext
            .strip_prefix("vault:v1:")
            .and_then(|value| value.split_once('.'))
            .ok_or(BaoError::BatchItem)?;
        if STANDARD.encode(aad.unwrap_or_default()) != encoded_aad {
            return Err(BaoError::BatchItem);
        }
        Ok(plaintext)
    }
}

#[async_trait]
impl Transit for MockTransit {
    async fn generate(&self, name: &str, _: Algorithm) -> cv_bao::Result<()> {
        self.call("generate", name);
        if name.starts_with("cv-pm-") {
            if let Some(gate) = &self.platform_generate_gate {
                gate.wait().await;
            }
        }
        if self
            .drop_generate_response
            .swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            return Err(BaoError::Transport);
        }
        Ok(())
    }

    async fn import(&self, name: &str, _: Algorithm, _: &[u8]) -> cv_bao::Result<()> {
        self.call("import", name);
        Ok(())
    }

    async fn wrapping_key(&self) -> cv_bao::Result<String> {
        self.call("get-wrapping-key", "");
        Ok("public wrapping key".into())
    }

    async fn encrypt(
        &self,
        name: &str,
        plaintext: &[u8],
        aad: Option<&[u8]>,
    ) -> cv_bao::Result<String> {
        self.call("encrypt", name);
        Ok(format!(
            "vault:v1:{}.{}",
            STANDARD.encode(aad.unwrap_or_default()),
            STANDARD.encode(plaintext)
        ))
    }

    async fn decrypt(
        &self,
        name: &str,
        ciphertext: &str,
        aad: Option<&[u8]>,
    ) -> cv_bao::Result<SecretBytes> {
        let plaintext = self.encoded_plaintext(name, ciphertext, aad)?;
        let decoded = STANDARD
            .decode(plaintext)
            .map_err(|_| BaoError::BatchItem)?;
        Ok(SecretBytes::new(decoded.into_boxed_slice()))
    }

    async fn decrypt_dek(
        &self,
        name: &str,
        ciphertext: &str,
        aad: Option<&[u8]>,
        output: &mut Zeroizing<[u8; 32]>,
    ) -> cv_bao::Result<()> {
        let plaintext = self.encoded_plaintext(name, ciphertext, aad)?;
        let len = STANDARD
            .decode_slice(plaintext, output.as_mut())
            .map_err(|_| BaoError::BatchItem)?;
        if len != output.len() {
            return Err(BaoError::Decode);
        }
        Ok(())
    }

    async fn sign(&self, name: &str, _: Algorithm, _: &[u8]) -> cv_bao::Result<String> {
        self.call("sign", name);
        Ok("vault:v1:c2ln".into())
    }

    async fn generate_mac(&self, name: &str, message: &[u8]) -> cv_bao::Result<String> {
        self.call("generate-mac", name);
        Ok(format!("vault:v1:{}", STANDARD.encode(message)))
    }

    async fn verify_mac(&self, name: &str, message: &[u8], mac: &str) -> cv_bao::Result<bool> {
        self.call("verify-mac", name);
        Ok(mac == format!("vault:v1:{}", STANDARD.encode(message)))
    }

    async fn public_key(&self, name: &str) -> cv_bao::Result<String> {
        self.call("public-key", name);
        Ok("public key".into())
    }

    async fn trim(&self, name: &str) -> cv_bao::Result<()> {
        self.call("trim", name);
        if self
            .fail_trim
            .swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            return Err(BaoError::Transport);
        }
        Ok(())
    }

    async fn exists(&self, name: &str) -> cv_bao::Result<bool> {
        self.call("exists", name);
        Ok(self
            .late_backings
            .lock()
            .unwrap()
            .iter()
            .any(|key| key == name))
    }

    async fn discard(&self, name: &str) -> cv_bao::Result<()> {
        self.call("discard", name);
        self.late_backings.lock().unwrap().retain(|key| key != name);
        Ok(())
    }
}

async fn fixture() -> (Fixture, Arc<MockTransit>) {
    fixture_at(ManualClock::at(now())).await
}

async fn fixture_at(clock: ManualClock) -> (Fixture, Arc<MockTransit>) {
    let transit = Arc::new(MockTransit::default());
    let fixture = Fixture::new(transit.clone(), clock).await;
    fixture
        .kms
        .create_key_ring(&fixture.owner, RING, Labels::new())
        .await
        .unwrap();
    (fixture, transit)
}

async fn key_fixture() -> (Fixture, Arc<MockTransit>) {
    key_fixture_at(ManualClock::at(now())).await
}

async fn key_fixture_at(clock: ManualClock) -> (Fixture, Arc<MockTransit>) {
    let (fixture, transit) = fixture_at(clock).await;
    fixture
        .kms
        .create_key(&fixture.owner, KEY, symmetric(), now())
        .await
        .unwrap();
    (fixture, transit)
}

const DISK: &str = "projects/sample-project/zones/east-a/disks/disk";
const VM: &str = "projects/sample-project/zones/east-a/vms/worker";
const COMPUTE_AGENT: &str = "agent:sample-project/compute";
const STORAGE_AGENT: &str = "agent:sample-project/storage";

async fn grant_agent(fixture: &Fixture, member: &str) {
    let agent =
        cv_iam::Principal::new(member.parse().unwrap(), vec![], Provenance::Native).unwrap();
    fixture.grant(KEY, "kms.key-user", &agent, None).await;
}

#[tokio::test]
async fn disk_cmek_requires_storage_service_agent() {
    let (fixture, transit) = key_fixture().await;
    grant_agent(&fixture, COMPUTE_AGENT).await;
    let envelope = Envelope::new(fixture.kms.clone());
    assert_eq!(
        envelope.check_cmek(DISK, KEY).await.unwrap_err(),
        ApiError::InvalidArgument(format!("{STORAGE_AGENT} requires kms.key-user on {KEY}"))
    );
    envelope.check_cmek(VM, KEY).await.unwrap();

    let mut policy = fixture.iam.get_iam_policy(KEY).await.unwrap();
    policy.bindings.clear();
    fixture.iam.set_iam_policy(KEY, policy).await.unwrap();
    grant_agent(&fixture, STORAGE_AGENT).await;
    let fences = envelope.check_cmek(DISK, KEY).await.unwrap();
    assert_eq!(
        envelope.check_cmek(VM, KEY).await.unwrap_err(),
        ApiError::InvalidArgument(format!("{COMPUTE_AGENT} requires kms.key-user on {KEY}"))
    );
    assert!(
        fixture
            .store
            .txn(fences.clone(), vec![], vec![])
            .await
            .unwrap()
            .succeeded
    );
    let mut policy = fixture.iam.get_iam_policy(KEY).await.unwrap();
    policy.bindings.clear();
    fixture.iam.set_iam_policy(KEY, policy).await.unwrap();
    assert!(
        !fixture
            .store
            .txn(fences, vec![], vec![])
            .await
            .unwrap()
            .succeeded
    );

    let mac_key = format!("{RING}/keys/mac");
    let mut request = symmetric();
    request.key_id = "mac".into();
    request.purpose = Purpose::Mac;
    request.algorithm = Algorithm::Hmac;
    fixture
        .kms
        .create_key(&fixture.owner, &mac_key, request, now())
        .await
        .unwrap();
    let agent =
        cv_iam::Principal::new(STORAGE_AGENT.parse().unwrap(), vec![], Provenance::Native).unwrap();
    fixture.grant(&mac_key, "kms.key-user", &agent, None).await;
    assert!(matches!(
        envelope.check_cmek(DISK, &mac_key).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    assert!(transit.names("encrypt").is_empty());
}

#[tokio::test]
async fn hot_path_no_openbao_calls() {
    let (fixture, transit) = key_fixture().await;
    grant_agent(&fixture, STORAGE_AGENT).await;
    let envelope = Envelope::new(fixture.kms);
    let disk = EnvelopeResource::new(DISK, b"disk-generation").unwrap();
    let (_, wrapped) = envelope
        .new_dek(disk, KeyRef::Cmek { key: KEY.into() })
        .await
        .unwrap();
    assert_eq!(wrapped.key_version, V1);
    assert_eq!(transit.names("encrypt").len(), 1);
    let before = transit.calls.lock().unwrap().len();
    for _ in 0..64 {
        let dek = envelope.unwrap(disk, &wrapped).await.unwrap();
        let sealed = dek.seal(b"local data", b"disk block").unwrap();
        assert_eq!(
            dek.open(&sealed, b"disk block").unwrap().as_slice(),
            b"local data"
        );
    }
    assert_eq!(transit.calls.lock().unwrap().len(), before);
}

#[tokio::test]
async fn cache_expiry_then_disabled_version_refused() {
    let clock = ManualClock::at(now());
    let (fixture, transit) = key_fixture_at(clock.clone()).await;
    grant_agent(&fixture, STORAGE_AGENT).await;
    let envelope = Envelope::new(fixture.kms.clone());
    let disk = EnvelopeResource::new(DISK, b"generation").unwrap();
    let (held, wrapped) = envelope
        .new_dek(disk, KeyRef::Cmek { key: KEY.into() })
        .await
        .unwrap();
    let kms = &fixture.kms;
    let replacement = kms.create_version(&fixture.owner, KEY).await.unwrap();
    kms.update_primary(&fixture.owner, KEY, &replacement.name)
        .await
        .unwrap();
    kms.update_version(&fixture.owner, V1, VersionUpdate::Disabled)
        .await
        .unwrap();
    clock.advance(DEK_CACHE_TTL - Duration::from_secs(1));
    assert!(envelope.unwrap(disk, &wrapped).await.is_ok());
    clock.advance(Duration::from_secs(1));
    assert!(matches!(
        envelope.unwrap(disk, &wrapped).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    assert!(transit.names("decrypt").is_empty());
    assert!(held.seal(b"running workload", b"").is_ok());

    kms.update_version(&fixture.owner, V1, VersionUpdate::Enabled)
        .await
        .unwrap();
    let cold = envelope.unwrap(disk, &wrapped).await.unwrap();
    assert!(cold.expose_secret() == held.expose_secret());
    assert_eq!(
        transit.names("decrypt"),
        vec![transit.names("encrypt")[0].clone()]
    );

    let scheduled = kms
        .destroy_version(&fixture.owner, V1, clock.wall_time())
        .await
        .unwrap();
    clock.advance(DEK_CACHE_TTL);
    assert!(matches!(
        envelope.unwrap(disk, &wrapped).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    let until = UNIX_EPOCH + Duration::from_secs(scheduled.restore_until.unwrap());
    clock.advance(until.duration_since(clock.wall_time()).unwrap() + Duration::from_secs(61));
    assert_eq!(
        kms.get_version(&fixture.owner, V1).await.unwrap().state,
        VersionState::Destroyed
    );
    assert!(matches!(
        envelope.unwrap(disk, &wrapped).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    kms.sweep_once(clock.wall_time()).await.unwrap();
    assert!(matches!(
        envelope.unwrap(disk, &wrapped).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    assert_eq!(transit.names("decrypt").len(), 1);
}

#[tokio::test]
async fn cached_dek_checks_binding_and_service_agent_grant() {
    let (fixture, transit) = key_fixture().await;
    grant_agent(&fixture, STORAGE_AGENT).await;
    let envelope = Envelope::new(fixture.kms);
    let disk = EnvelopeResource::new(DISK, b"generation").unwrap();
    let other_incarnation = EnvelopeResource::new(DISK, b"other-generation").unwrap();
    let (_, wrapped) = envelope
        .new_dek(disk, KeyRef::Cmek { key: KEY.into() })
        .await
        .unwrap();
    assert!(matches!(
        envelope.unwrap(other_incarnation, &wrapped).await,
        Err(ApiError::InvalidArgument(_))
    ));
    assert_eq!(transit.names("decrypt").len(), 1);
    let mut policy = fixture.iam.get_iam_policy(KEY).await.unwrap();
    policy.bindings.clear();
    fixture.iam.set_iam_policy(KEY, policy).await.unwrap();
    assert!(matches!(
        envelope.unwrap(disk, &wrapped).await,
        Err(ApiError::InvalidArgument(_))
    ));
    assert_eq!(transit.names("decrypt").len(), 1);
}

#[tokio::test]
async fn platform_key_created_lazily_once() {
    let gate = Arc::new(tokio::sync::Barrier::new(2));
    let transit = Arc::new(MockTransit {
        platform_generate_gate: Some(gate.clone()),
        ..Default::default()
    });
    let fixture = Fixture::new(transit.clone(), ManualClock::at(now())).await;
    let second_replica =
        cv_kms::Kms::new(fixture.store.clone(), fixture.iam.clone(), transit.clone());
    let envelopes = [Envelope::new(fixture.kms), Envelope::new(second_replica)];
    assert!(transit.calls.lock().unwrap().is_empty());
    let disk = EnvelopeResource::new(DISK, b"generation").unwrap();
    let select = || KeyRef::PlatformManaged {
        project: PROJECT.into(),
    };
    let (first, second, ()) = tokio::join!(
        envelopes[0].new_dek(disk, select()),
        envelopes[1].new_dek(disk, select()),
        async {
            gate.wait().await;
        },
    );
    let (first_dek, first) = first.unwrap();
    let (_, second) = second.unwrap();
    assert_eq!(first.key_version, second.key_version);
    assert_ne!(first.ciphertext, second.ciphertext);
    assert_eq!(transit.names("generate"), ["cv-pm-sample-project"]);
    assert_eq!(transit.names("exists"), ["cv-pm-sample-project"]);
    let cold = envelopes[1].unwrap(disk, &first).await.unwrap();
    assert!(cold.expose_secret() == first_dek.expose_secret());
}

struct Verifier;

#[async_trait]
impl TokenVerifier for Verifier {
    async fn verify(&self, token: &str) -> Result<AuthenticatedPrincipal, ApiError> {
        let principal = match token {
            "owner" | "viewer" | "signer" | "reader" | "admin" => user(token),
            _ => return Err(cv_api::auth::invalid_bearer()),
        };
        Ok(AuthenticatedPrincipal {
            member: principal.member().to_string(),
            credential_epoch: 0,
            groups: vec![],
            provenance: Provenance::Native,
        })
    }
}

async fn request(
    api: &Router,
    method: &str,
    target: &str,
    token: &str,
    payload: Value,
) -> (StatusCode, Value) {
    let response = api
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(format!("/v1/{target}"))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

#[tokio::test]
async fn keyring_and_key_never_deletable() {
    let (fixture, _) = key_fixture().await;
    let api = routes::router(fixture.kms, Arc::new(Verifier));
    for name in [RING, KEY, V1] {
        assert_eq!(
            request(&api, "DELETE", name, "owner", Value::Null).await.0,
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            request(&api, "GET", name, "owner", Value::Null).await.0,
            StatusCode::OK
        );
    }
    for (path, field, count) in [
        (format!("{ROOT}/key-rings"), "key-rings", 1),
        (format!("{RING}/keys"), "keys", 1),
        (format!("{KEY}/versions"), "versions", 1),
    ] {
        let (_, body) = request(&api, "GET", &path, "owner", Value::Null).await;
        assert_eq!(body[field].as_array().unwrap().len(), count);
    }
}

#[tokio::test]
async fn decrypt_refuses_non_enabled_version() {
    let (fixture, transit) = key_fixture().await;
    let (kms, owner) = (&fixture.kms, &fixture.owner);
    let proof = kms
        .encrypt(owner, KEY, b"payload", Some(b"aad"))
        .await
        .unwrap();
    kms.update_version(owner, V1, VersionUpdate::Disabled)
        .await
        .unwrap();
    let second = kms.create_version(owner, KEY).await.unwrap();
    kms.update_primary(owner, KEY, &second.name).await.unwrap();
    assert!(matches!(
        kms.decrypt(owner, KEY, &proof.ciphertext, Some(b"aad"))
            .await,
        Err(ApiError::FailedPrecondition(_))
    ));
    kms.destroy_version(owner, V1, now()).await.unwrap();
    assert!(matches!(
        kms.decrypt(owner, KEY, &proof.ciphertext, Some(b"aad"))
            .await,
        Err(ApiError::FailedPrecondition(_))
    ));
    assert!(transit.names("decrypt").is_empty());
}

#[tokio::test]
async fn destroy_scheduled_then_restored() {
    let clock = ManualClock::at(now());
    let (fixture, _) = key_fixture_at(clock.clone()).await;
    let (kms, owner) = (&fixture.kms, &fixture.owner);
    let scheduled = kms.destroy_version(owner, V1, now()).await.unwrap();
    assert_eq!(scheduled.restore_until, Some(100 + 30 * DAY.as_secs()));
    assert_eq!(scheduled.state, VersionState::DestroyScheduled);
    clock.advance(30 * DAY - Duration::from_secs(1));
    assert_eq!(
        kms.restore_version(owner, V1).await.unwrap().state,
        VersionState::Disabled
    );
    assert_eq!(kms.sweep_once(now() + 30 * DAY).await.unwrap(), 0);
    assert!(matches!(
        kms.encrypt(owner, KEY, b"data", None).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    kms.update_version(owner, V1, VersionUpdate::Enabled)
        .await
        .unwrap();
    assert!(kms.encrypt(owner, KEY, b"data", None).await.is_ok());
}

#[tokio::test]
async fn destroy_worker_marks_destroyed_and_trims_oldest() {
    let (fixture, transit) = key_fixture().await;
    let (kms, owner) = (&fixture.kms, &fixture.owner);
    let second = kms.create_version(owner, KEY).await.unwrap();
    let third = kms.create_version(owner, KEY).await.unwrap();
    kms.destroy_version(owner, &second.name, now())
        .await
        .unwrap();
    let at = now() + 30 * DAY;
    let lease = fixture.store.lease_grant(60).await.unwrap();
    fixture
        .store
        .put(b"/kms/worker".to_vec(), vec![], Some(lease))
        .await
        .unwrap();
    assert_eq!(kms.sweep_once(at).await.unwrap(), 0);
    assert_eq!(
        kms.get_version(owner, &second.name).await.unwrap().state,
        VersionState::DestroyScheduled
    );
    fixture.store.lease_revoke(lease).await.unwrap();
    assert_eq!(kms.sweep_once(at).await.unwrap(), 1);
    assert_eq!(
        kms.get_version(owner, &second.name).await.unwrap().state,
        VersionState::Destroyed
    );
    assert!(transit.names("trim").is_empty());

    kms.destroy_version(owner, V1, now()).await.unwrap();
    transit
        .fail_trim
        .store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(matches!(
        kms.sweep_once(at).await,
        Err(ApiError::Unavailable(_))
    ));
    assert_eq!(
        kms.get_version(owner, V1).await.unwrap().state,
        VersionState::Destroyed
    );
    assert_eq!(kms.sweep_once(at).await.unwrap(), 0);
    let backings = transit.names("generate");
    assert_eq!(
        transit.names("trim"),
        [
            backings[0].clone(),
            backings[0].clone(),
            backings[1].clone()
        ]
    );
    assert_eq!(
        kms.get_version(owner, &third.name).await.unwrap().state,
        VersionState::Enabled
    );
    assert!(matches!(
        kms.restore_version(owner, V1).await,
        Err(ApiError::FailedPrecondition(_))
    ));
}

#[tokio::test]
async fn primary_version_used_for_encrypt() {
    let (fixture, transit) = key_fixture().await;
    let (kms, owner) = (&fixture.kms, &fixture.owner);
    let second = kms.create_version(owner, KEY).await.unwrap();
    let first = kms
        .encrypt(owner, KEY, b"payload", Some(b"aad"))
        .await
        .unwrap();
    assert_eq!(first.key_version, V1);
    kms.update_primary(owner, KEY, &second.name).await.unwrap();
    let next = kms
        .encrypt(owner, KEY, b"payload", Some(b"aad"))
        .await
        .unwrap();
    assert_eq!(next.key_version, second.name);
    assert!(next.ciphertext.starts_with("vault:v2:"));
    assert_eq!(transit.names("encrypt"), transit.names("generate"));
    assert_eq!(
        kms.decrypt(owner, KEY, &first.ciphertext, Some(b"aad"))
            .await
            .unwrap()
            .expose_secret(),
        b"payload"
    );
    assert!(kms
        .decrypt(owner, KEY, &first.ciphertext, Some(b"wrong"))
        .await
        .is_err());
    assert!(kms
        .decrypt(
            owner,
            KEY,
            &first.ciphertext.replacen("v1:", "v2:", 1),
            Some(b"aad")
        )
        .await
        .is_err());
}

#[tokio::test]
async fn rotation_creates_new_primary() {
    let (fixture, _) = key_fixture().await;
    let (kms, owner) = (&fixture.kms, &fixture.owner);
    let updated = kms
        .update_key(
            owner,
            KEY,
            UpdateKey {
                rotation_interval: Some(Some(10)),
                labels: None,
            },
            now(),
        )
        .await
        .unwrap();
    assert_eq!(updated.rotate_at, Some(110));
    kms.sweep_once(now() + Duration::from_secs(9))
        .await
        .unwrap();
    assert_eq!(
        kms.get_key(owner, KEY)
            .await
            .unwrap()
            .primary_version
            .as_deref(),
        Some(V1)
    );
    kms.sweep_once(now() + Duration::from_secs(35))
        .await
        .unwrap();
    let key = kms.get_key(owner, KEY).await.unwrap();
    assert_eq!(key.primary_version, Some(format!("{KEY}/versions/2")));
    assert_eq!(key.rotate_at, Some(140));
    kms.update_key(
        owner,
        KEY,
        UpdateKey {
            rotation_interval: Some(None),
            labels: None,
        },
        now(),
    )
    .await
    .unwrap();
    kms.sweep_once(now() + Duration::from_secs(90))
        .await
        .unwrap();
    assert_eq!(kms.list_versions(owner, KEY).await.unwrap().len(), 2);
}

#[tokio::test]
async fn purpose_algorithm_mismatch_rejected() {
    let (fixture, transit) = fixture().await;
    let (kms, owner) = (&fixture.kms, &fixture.owner);
    let mut input = symmetric();
    input.algorithm = Algorithm::Rsa2048;
    assert!(matches!(
        kms.create_key(owner, KEY, input, now()).await,
        Err(ApiError::InvalidArgument(_))
    ));
    assert!(transit.names("generate").is_empty());
    kms.create_key(owner, KEY, symmetric(), now())
        .await
        .unwrap();
    assert!(matches!(
        kms.sign(owner, V1, b"data").await,
        Err(ApiError::FailedPrecondition(_))
    ));
    assert!(matches!(
        kms.get_public_key(owner, V1).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    assert!(transit.names("sign").is_empty());
    assert!(transit.names("public-key").is_empty());
}

#[tokio::test]
async fn import_job_byok_roundtrip() {
    let (fixture, transit) = key_fixture().await;
    let (kms, owner) = (&fixture.kms, &fixture.owner);
    let importer = user("importer");
    let other_key = format!("{RING}/keys/other");
    let mut request = symmetric();
    request.key_id = "other".into();
    kms.create_key(owner, &other_key, request, now())
        .await
        .unwrap();
    let second = ImportPair {
        job: format!("{JOB}-other"),
        key: other_key,
    };
    for pair in [pair(), second.clone()] {
        fixture
            .grant(PROJECT_NAME, "kms.importer", &importer, Some(pair))
            .await;
    }
    let job = kms.create_import_job(&importer, pair()).await.unwrap();
    assert_eq!(job, kms.get_import_job(&importer, JOB).await.unwrap());
    kms.create_import_job(&importer, second.clone())
        .await
        .unwrap();
    let mixed = ImportPair {
        job: second.job,
        key: KEY.into(),
    };
    let wrapped = vec![42; 552];
    assert!(matches!(
        kms.import_version(
            &importer,
            mixed,
            Purpose::SymmetricEncrypt,
            Algorithm::Aes256Gcm96,
            &wrapped
        )
        .await,
        Err(ApiError::PermissionDenied(_))
    ));
    assert!(transit.names("import").is_empty());
    let imported = kms
        .import_version(
            &importer,
            pair(),
            Purpose::SymmetricEncrypt,
            Algorithm::Aes256Gcm96,
            &wrapped,
        )
        .await
        .unwrap();
    assert_eq!(imported.name, format!("{KEY}/versions/2"));
    assert_eq!(imported.state, VersionState::Enabled);
    kms.update_primary(owner, KEY, &imported.name)
        .await
        .unwrap();
    let result = kms.encrypt(owner, KEY, b"data", None).await.unwrap();
    assert_eq!(transit.names("encrypt"), transit.names("import"));
    assert_eq!(
        kms.decrypt(owner, KEY, &result.ciphertext, None)
            .await
            .unwrap()
            .expose_secret(),
        b"data"
    );
}

#[tokio::test]
async fn kms_permissions_enforced() {
    let (fixture, transit) = key_fixture().await;
    let api = routes::router(fixture.kms.clone(), Arc::new(Verifier));
    fixture
        .grant(PROJECT_NAME, "kms.viewer", &user("viewer"), None)
        .await;
    fixture
        .grant(KEY, "kms.signer", &user("signer"), None)
        .await;
    assert_eq!(
        request(&api, "GET", KEY, "invalid", Value::Null).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(&api, "GET", KEY, "viewer", Value::Null).await.0,
        StatusCode::OK
    );
    let encrypt = format!("{KEY}:encrypt");
    let payload = json!({"plaintext": "aGVsbG8="});
    for token in ["viewer", "signer"] {
        let (status, error) = request(&api, "POST", &encrypt, token, payload.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(error["error"]["status"], "PERMISSION_DENIED");
    }
    assert!(transit.names("encrypt").is_empty());
    assert_eq!(
        request(&api, "POST", &encrypt, "owner", payload).await.0,
        StatusCode::OK
    );
    assert_eq!(
        request(
            &api,
            "GET",
            &format!("{KEY}/versions/01"),
            "owner",
            Value::Null
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request(
            &api,
            "GET",
            &format!("{KEY}/versions/18446744073709551615"),
            "owner",
            Value::Null
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn kms_policy_routes_enforce_delegation_and_epoch() {
    let (fixture, _) = key_fixture().await;
    let api = routes::router(fixture.kms.clone(), Arc::new(Verifier));
    let get = format!("{KEY}:get-policy");
    let set = format!("{KEY}:set-policy");
    let (_, mut policy) = request(&api, "POST", &get, "owner", Value::Null).await;
    let epoch = fixture.iam.authorization_precondition().await.unwrap();
    policy["bindings"] =
        json!([{"role": "kms.key-user", "members": ["user:viewer@example.internal"]}]);
    let body = json!({"request_id": Uuid::new_v4(), "policy": policy});
    let (status, committed) = request(&api, "POST", &set, "owner", body.clone()).await;
    assert_eq!(status, StatusCode::OK);
    let revision = fixture.iam.authorization_precondition().await.unwrap();
    assert_ne!(revision, epoch);
    let txn = fixture
        .store
        .txn(
            vec![epoch],
            vec![Op::Put {
                key: b"/unexpected".to_vec(),
                value: vec![],
                lease: None,
            }],
            vec![],
        )
        .await
        .unwrap();
    assert!(!txn.succeeded);
    assert!(matches!(revision, Compare::Value(_, _)));
    assert_eq!(
        request(&api, "POST", &set, "owner", body).await.1,
        committed
    );

    let kms_admin = user("admin");
    fixture.grant(KEY, "kms.admin", &kms_admin, None).await;
    let mut proposed = fixture.kms.get_policy(&kms_admin, KEY).await.unwrap();
    proposed.bindings.push(Binding {
        role: "kms.signer".into(),
        members: vec![kms_admin.member().clone()],
        import_pair: None,
    });
    assert!(matches!(
        fixture.kms.set_policy(&kms_admin, KEY, proposed).await,
        Err(ApiError::PermissionDenied(_))
    ));
}

#[tokio::test]
async fn signing_mac_and_public_key_grants_are_separate() {
    let (fixture, transit) = fixture().await;
    let (kms, owner) = (&fixture.kms, &fixture.owner);
    let mut sign = symmetric();
    sign.purpose = Purpose::AsymmetricSign;
    sign.algorithm = Algorithm::Ed25519;
    kms.create_key(owner, KEY, sign, now()).await.unwrap();

    let signer = user("signer");
    let reader = user("reader");
    fixture.grant(RING, "kms.signer", &signer, None).await;
    fixture
        .grant(RING, "kms.public-key-reader", &reader, None)
        .await;
    assert!(matches!(
        kms.get_public_key(&signer, V1).await,
        Err(ApiError::PermissionDenied(_))
    ));
    assert!(matches!(
        kms.sign(&reader, V1, b"message").await,
        Err(ApiError::PermissionDenied(_))
    ));
    assert_eq!(kms.sign(&signer, V1, b"message").await.unwrap(), "c2ln");
    assert_eq!(kms.get_public_key(&reader, V1).await.unwrap(), "public key");
    kms.update_version(owner, V1, VersionUpdate::Disabled)
        .await
        .unwrap();
    assert!(matches!(
        kms.get_public_key(&reader, V1).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    assert_eq!(transit.names("public-key").len(), 1);

    let mut mac = symmetric();
    mac.key_id = "mac".into();
    mac.purpose = Purpose::Mac;
    mac.algorithm = Algorithm::Hmac;
    let key = format!("{RING}/keys/mac");
    let first = kms
        .create_key(owner, &key, mac, now())
        .await
        .unwrap()
        .primary_version
        .unwrap();
    let second = kms.create_version(owner, &key).await.unwrap();
    let proof = kms
        .generate_mac(&signer, &second.name, b"message")
        .await
        .unwrap();
    assert!(matches!(
        kms.verify_mac(&signer, &first, b"message", &proof).await,
        Err(ApiError::InvalidArgument(_))
    ));
    assert!(transit.names("verify-mac").is_empty());
    assert!(kms
        .verify_mac(&signer, &second.name, b"message", &proof)
        .await
        .unwrap());
    assert_eq!(transit.names("verify-mac"), transit.names("generate-mac"));
}

#[tokio::test]
async fn destroy_window_accepts_inclusive_day_limits() {
    let (fixture, transit) = fixture().await;
    for days in [0, 121] {
        let mut input = symmetric();
        input.destroy_schedule_days = days;
        assert!(matches!(
            fixture
                .kms
                .create_key(&fixture.owner, KEY, input, now())
                .await,
            Err(ApiError::InvalidArgument(_))
        ));
    }
    assert!(transit.names("generate").is_empty());
    for days in [1, 120] {
        let mut input = symmetric();
        input.key_id = format!("key-{days}");
        input.destroy_schedule_days = days;
        let key = fixture
            .kms
            .create_key(
                &fixture.owner,
                &format!("{RING}/keys/{}", input.key_id),
                input,
                now(),
            )
            .await
            .unwrap();
        let destroyed = fixture
            .kms
            .destroy_version(&fixture.owner, &key.primary_version.unwrap(), now())
            .await
            .unwrap();
        assert_eq!(
            destroyed.restore_until,
            Some(100 + DAY.as_secs() * u64::from(days))
        );
    }
}

#[tokio::test]
async fn restore_obeys_store_time_and_expired_versions_read_as_destroyed() {
    let clock = ManualClock::at(now());
    let (fixture, _) = key_fixture_at(clock.clone()).await;
    let (kms, owner) = (&fixture.kms, &fixture.owner);
    kms.destroy_version(owner, V1, now()).await.unwrap();
    assert_eq!(
        kms.get_version(owner, V1).await.unwrap().state,
        VersionState::DestroyScheduled
    );
    clock.advance(30 * DAY + Duration::from_secs(60));
    let api = routes::router(kms.clone(), Arc::new(Verifier));
    let (_, version) = request(&api, "GET", V1, "owner", Value::Null).await;
    assert_eq!(version["state"], "destroy-scheduled");
    let (status, response) =
        request(&api, "POST", &format!("{V1}:restore"), "owner", Value::Null).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(response["error"]["status"], "FAILED_PRECONDITION");
    assert_eq!(response["error"]["message"], "restore deadline passed");

    clock.advance(Duration::from_nanos(1));
    // The worker has not persisted destruction. Both read routes compute the effective state.
    let (_, version) = request(&api, "GET", V1, "owner", Value::Null).await;
    let (_, list) = request(
        &api,
        "GET",
        &format!("{KEY}/versions"),
        "owner",
        Value::Null,
    )
    .await;
    assert_eq!(version["state"], "destroyed");
    assert_eq!(list["versions"][0]["state"], "destroyed");
    let stale_api_clock = kms.clone().with_clock(Arc::new(ManualClock::at(now())));
    assert!(matches!(
        stale_api_clock.restore_version(owner, V1).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    assert_eq!(kms.sweep_once(now() + 30 * DAY).await.unwrap(), 1);
}

#[tokio::test]
async fn skewed_replica_read_never_shows_destroyed_while_restore_possible() {
    let deadline = now() + 30 * DAY;
    let skew = Duration::from_secs(90);
    let tick = Duration::from_millis(1);
    let leader = ManualClock::at(deadline - tick);
    let replica = ManualClock::at(deadline - tick + skew);
    let (fixture, _) = key_fixture_at(leader.clone()).await;
    let owner = &fixture.owner;
    let kms = fixture
        .kms
        .with_clock(Arc::new(replica.clone()))
        .with_clock_skew_allowance(skew);
    let second = kms.create_version(owner, KEY).await.unwrap();
    for name in [V1, &second.name] {
        kms.destroy_version(owner, name, now()).await.unwrap();
    }
    assert_eq!(
        kms.get_version(owner, V1).await.unwrap().state,
        VersionState::DestroyScheduled
    );
    assert!(kms
        .list_versions(owner, KEY)
        .await
        .unwrap()
        .iter()
        .all(|version| version.state == VersionState::DestroyScheduled));
    assert_eq!(
        kms.restore_version(owner, V1).await.unwrap().state,
        VersionState::Disabled
    );

    leader.advance(tick);
    replica.advance(tick);
    assert_eq!(
        kms.get_version(owner, &second.name).await.unwrap().state,
        VersionState::DestroyScheduled
    );
    assert_eq!(
        kms.restore_version(owner, &second.name).await.unwrap_err(),
        ApiError::FailedPrecondition("restore deadline passed".into())
    );
    replica.advance(tick);
    assert_eq!(
        kms.get_version(owner, &second.name).await.unwrap().state,
        VersionState::Destroyed
    );
}

#[tokio::test]
async fn abandoned_provisioning_keeps_cleanup_intent_until_late_key_is_deleted() {
    let (fixture, transit) = key_fixture().await;
    let (kms, owner) = (&fixture.kms, &fixture.owner);
    transit
        .drop_generate_response
        .store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(matches!(
        kms.create_version(owner, KEY).await,
        Err(ApiError::Unavailable(_))
    ));
    let backing = transit.names("generate")[1].clone();
    let at = now() + Duration::from_secs(120);
    kms.sweep_once(at).await.unwrap();
    let entries = fixture.store.range(b"/kms/staged/", 10).await.unwrap().0;
    assert_eq!(entries.len(), 1);
    let record: Value = serde_json::from_slice(&entries[0].value).unwrap();
    assert_eq!(record["phase"], json!({"Abandoned": {"resolved": false}}));
    assert!(transit.names("discard").is_empty());
    transit.late_backings.lock().unwrap().push(backing.clone());
    kms.sweep_once(at + Duration::from_secs(60)).await.unwrap();
    assert_eq!(transit.names("exists"), [backing.clone(), backing.clone()]);
    assert_eq!(transit.names("discard"), [backing]);
    assert!(transit.late_backings.lock().unwrap().is_empty());
    assert!(fixture
        .store
        .range(b"/kms/staged/", 10)
        .await
        .unwrap()
        .0
        .is_empty());
    assert_eq!(kms.list_versions(owner, KEY).await.unwrap().len(), 1);
}

struct IamPolicies(Arc<IamRepo<dyn MetaStore>>);

#[async_trait]
impl PolicySource for IamPolicies {
    async fn has_permission(
        &self,
        caller: &AuthenticatedPrincipal,
        resource: &str,
        permission: &str,
    ) -> PolicyDecision {
        if self
            .authorize_mutation(caller, resource, permission)
            .await
            .is_ok()
        {
            PolicyDecision::Allow
        } else {
            PolicyDecision::Deny
        }
    }

    async fn authorize_mutation(
        &self,
        caller: &AuthenticatedPrincipal,
        resource: &str,
        permission: &str,
    ) -> Result<Vec<Compare>, ApiError> {
        let caller = caller.as_iam_principal().unwrap();
        let resource = ResourceName::parse(resource).unwrap();
        let (grants, fences) = self
            .0
            .authorize(&caller, resource, &[permission], Default::default())
            .await?;
        if grants.is_empty() {
            return Err(ApiError::PermissionDenied("Permission denied".into()));
        }
        Ok(fences)
    }
}

#[tokio::test]
async fn kms_admin_delegates_first_importer_pair_via_project_policy_api() {
    for scope in [PROJECT_NAME, RING] {
        let (fixture, _) = key_fixture().await;
        let admin = user("admin");
        let importer = user("importer");
        fixture
            .grant(PROJECT_NAME, "iam.policy-admin", &admin, None)
            .await;
        fixture.grant(scope, "kms.admin", &admin, None).await;
        let api = cv_api::iam_routes::router(
            fixture.store.clone(),
            fixture.iam.clone(),
            Arc::new(Verifier),
            Arc::new(IamPolicies(fixture.iam.clone())),
        );
        let pair = pair();
        let (status, policy) = request(
            &api,
            "POST",
            &format!("{PROJECT_NAME}:get-policy"),
            "admin",
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        for (member, expected) in [
            (admin.clone(), StatusCode::FORBIDDEN),
            (importer.clone(), StatusCode::OK),
        ] {
            let mut proposed = policy.clone();
            proposed["bindings"].as_array_mut().unwrap().push(json!({
                "role": "kms.importer",
                "members": [member.member().to_string()],
                "import_pair": pair,
            }));
            let (status, response) = request(
                &api,
                "POST",
                &format!("{PROJECT_NAME}:set-policy"),
                "admin",
                json!({"request_id": Uuid::new_v4(), "policy": proposed}),
            )
            .await;
            assert_eq!(status, expected, "{response}");
        }
        assert!(matches!(
            fixture.kms.create_import_job(&admin, pair.clone()).await,
            Err(ApiError::PermissionDenied(_))
        ));
        assert_eq!(
            fixture
                .kms
                .create_import_job(&importer, pair)
                .await
                .unwrap()
                .target_key,
            KEY
        );
    }
}
