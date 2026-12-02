use cv_bao::{test_support, transit::SecretBytes, BaoError};
use cv_kms::{
    Algorithm, BaoTransit, CreateKey, Kms, Labels, Transit, VersionUpdate, DEK_CACHE_TTL,
};
use cv_meta::ManualClock;
use secrecy::ExposeSecret;
use zeroize::Zeroizing;

use super::*;

const RING: &str = "projects/sample-project/regions/east/kms/key-rings/ring";
const KEY: &str = "projects/sample-project/regions/east/kms/key-rings/ring/keys/key";
const AGENT: &str = "agent:sample-project/secrets";

#[derive(Default)]
struct MemoryTransit {
    wrapped: Mutex<BTreeMap<String, TransitEntry>>,
    decrypts: AtomicUsize,
}

struct TransitEntry {
    key: String,
    aad: Vec<u8>,
    bytes: SecretBytes,
}

impl MemoryTransit {
    fn with_plaintext<T>(
        &self,
        key: &str,
        ciphertext: &str,
        aad: Option<&[u8]>,
        read: impl FnOnce(&[u8]) -> cv_bao::Result<T>,
    ) -> cv_bao::Result<T> {
        self.decrypts.fetch_add(1, Ordering::SeqCst);
        let entries = self.wrapped.lock().unwrap();
        let entry = entries.get(ciphertext).ok_or(BaoError::BatchItem)?;
        if entry.key != key || Some(entry.aad.as_slice()) != aad {
            return Err(BaoError::BatchItem);
        }
        read(entry.bytes.expose_secret())
    }
}

#[async_trait]
impl Transit for MemoryTransit {
    async fn generate(&self, _: &str, algorithm: Algorithm) -> cv_bao::Result<()> {
        assert_eq!(algorithm, Algorithm::Aes256Gcm96);
        Ok(())
    }

    async fn encrypt(
        &self,
        key: &str,
        plaintext: &[u8],
        aad: Option<&[u8]>,
    ) -> cv_bao::Result<String> {
        let ciphertext = format!("vault:v1:{}", Uuid::new_v4());
        self.wrapped.lock().unwrap().insert(
            ciphertext.clone(),
            TransitEntry {
                key: key.to_owned(),
                aad: aad.unwrap().to_vec(),
                bytes: SecretBytes::new(plaintext.into()),
            },
        );
        Ok(ciphertext)
    }

    async fn decrypt(
        &self,
        key: &str,
        ciphertext: &str,
        aad: Option<&[u8]>,
    ) -> cv_bao::Result<SecretBytes> {
        self.with_plaintext(key, ciphertext, aad, |bytes| {
            Ok(SecretBytes::new(bytes.into()))
        })
    }

    async fn decrypt_dek(
        &self,
        key: &str,
        ciphertext: &str,
        aad: Option<&[u8]>,
        output: &mut Zeroizing<[u8; 32]>,
    ) -> cv_bao::Result<()> {
        self.with_plaintext(key, ciphertext, aad, |bytes| {
            assert_eq!(bytes.len(), output.len());
            output.copy_from_slice(bytes);
            Ok(())
        })
    }

    async fn exists(&self, _: &str) -> cv_bao::Result<bool> {
        Ok(false)
    }

    async fn import(&self, _: &str, _: Algorithm, _: &[u8]) -> cv_bao::Result<()> {
        unreachable!("secret envelope never imports a backing key")
    }

    async fn wrapping_key(&self) -> cv_bao::Result<String> {
        unreachable!("secret envelope never retrieves the import key")
    }

    async fn sign(&self, _: &str, _: Algorithm, _: &[u8]) -> cv_bao::Result<String> {
        unreachable!("secret envelope never signs")
    }

    async fn generate_mac(&self, _: &str, _: &[u8]) -> cv_bao::Result<String> {
        unreachable!("secret envelope never generates a MAC")
    }

    async fn verify_mac(&self, _: &str, _: &[u8], _: &str) -> cv_bao::Result<bool> {
        unreachable!("secret envelope never verifies a MAC")
    }

    async fn public_key(&self, _: &str) -> cv_bao::Result<String> {
        unreachable!("secret envelope never retrieves public keys")
    }

    async fn trim(&self, _: &str) -> cv_bao::Result<()> {
        unreachable!("secret envelope never trims a key")
    }

    async fn discard(&self, _: &str) -> cv_bao::Result<()> {
        unreachable!("secret envelope never discards a key")
    }
}

async fn seed_key(service: &Secrets, kms: &Kms) {
    seed(service).await;
    let owner = principal(OWNER);
    kms.create_key_ring(&owner, RING, Labels::new())
        .await
        .unwrap();
    let settings: CreateKey = serde_json::from_value(json!({
        "key-id": "key", "purpose": "symmetric-encrypt", "algorithm": "aes256-gcm96"
    }))
    .unwrap();
    kms.create_key(&owner, KEY, settings, std::time::SystemTime::now())
        .await
        .unwrap();
}

async fn grant_agent(service: &Secrets, role: &str, agent: &str) {
    let mut policy = service.iam.get_iam_policy(KEY).await.unwrap();
    policy.bindings.push(binding(role, agent));
    service.iam.set_iam_policy(KEY, policy).await.unwrap();
}

fn cmek_settings() -> SecretSettings {
    SecretSettings {
        cmek: Some(KEY.to_owned()),
        ..Default::default()
    }
}

async fn fixture() -> (
    Secrets,
    Kms,
    Arc<MemoryPayloads>,
    Arc<MemoryTransit>,
    ManualClock,
) {
    let clock = ManualClock::new();
    let store: Arc<dyn MetaStore> = Arc::new(MemStore::with_clock(clock.clone()));
    let backend = Arc::new(MemoryPayloads::default());
    let transit = Arc::new(MemoryTransit::default());
    let kms = Kms::new(
        store.clone(),
        Arc::new(IamRepo::from_shared(store.clone())),
        transit.clone(),
    )
    .with_clock(Arc::new(clock.clone()));
    let service = Secrets::with_payloads(
        store,
        backend.clone(),
        Arc::new(TracingRotationSink),
        Some(Envelope::new(kms.clone())),
    );
    seed_key(&service, &kms).await;
    (service, kms, backend, transit, clock)
}

#[tokio::test]
async fn cmek_without_service_agent_grant_rejected() {
    let (service, _, backend, transit, _) = fixture().await;
    grant_agent(&service, "kms.viewer", AGENT).await;
    grant_agent(&service, "kms.key-user", "agent:sample-project/compute").await;
    assert_cmek_create_rejected(&service).await;
    assert!(backend.items.lock().unwrap().is_empty());
    assert!(transit.wrapped.lock().unwrap().is_empty());
}

#[tokio::test]
async fn wildcard_grant_does_not_satisfy_cmek() {
    let (service, _, _, _, _) = fixture().await;
    grant_agent(&service, "kms.key-user", "authenticated").await;
    assert_cmek_create_rejected(&service).await;
}

#[tokio::test]
async fn owner_on_unrelated_principal_does_not_satisfy_cmek() {
    let (service, _, _, _, _) = fixture().await;
    let scope = format!("projects/{PROJECT}");
    let mut policy = service.iam.get_iam_policy(&scope).await.unwrap();
    policy.bindings.push(binding("project.owner", ADMIN));
    service.iam.set_iam_policy(&scope, policy).await.unwrap();
    assert_cmek_create_rejected(&service).await;
}

#[tokio::test]
async fn cmek_accepts_direct_role_at_ancestor_scope() {
    for scope in [RING, "projects/sample-project"] {
        let (service, _, _, _, _) = fixture().await;
        let mut policy = service.iam.get_iam_policy(scope).await.unwrap();
        policy.bindings.push(binding("kms.key-user", AGENT));
        service.iam.set_iam_policy(scope, policy).await.unwrap();
        service
            .create(&principal(ADMIN), PROJECT, "export-key", cmek_settings())
            .await
            .unwrap();
    }
}

async fn assert_cmek_create_rejected(service: &Secrets) {
    let app = router(service.clone(), Arc::new(TestVerifier));
    let response = request(
        &app,
        "POST",
        &format!("/v1/projects/{PROJECT}/secrets"),
        "admin",
        &json!({"secret_id":"export-key", "secret":{"cmek": KEY}}).to_string(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let error = response_json(response).await;
    assert_eq!(error["error"]["status"], "INVALID_ARGUMENT");
    let message = error["error"]["message"].as_str().unwrap();
    assert!(message.contains("kms.key-user"));
    assert!(message.contains(AGENT));
    assert!(service.find_secret(NAME).await.unwrap().is_none());
}

#[tokio::test]
async fn cmek_payload_roundtrip_fences_tampering_and_respects_cache_expiry() {
    let (service, kms, backend, transit, clock) = fixture().await;
    grant_agent(&service, "kms.key-user", AGENT).await;
    let admin = principal(ADMIN);
    let reader = principal(ACCESSOR);
    service
        .create(&admin, PROJECT, "export-key", cmek_settings())
        .await
        .unwrap();
    service
        .add_version(&admin, NAME, payload(MARKER))
        .await
        .unwrap();

    let record = service.find_secret(NAME).await.unwrap().unwrap();
    let version = VersionKey::new(&record, 1);
    let path = version.path().unwrap();
    let kv = backend.items.lock().unwrap()[&path].clone().unwrap();
    let kv_json = serde_json::to_value(&kv).unwrap();
    assert!(kv_json.get("data").is_none());
    assert!(!kv_json.to_string().contains(&STANDARD.encode(MARKER)));
    let wrapped = kv.envelope.as_ref().unwrap().wrapped_dek.clone();
    assert_eq!(wrapped.key_version, format!("{KEY}/versions/1"));
    let metadata = service
        .entry::<cv_kms::WrappedDek>(&version.wrapping())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(metadata.value, wrapped);

    backend.items.lock().unwrap().insert(
        path.clone(),
        Some(StoredPayload::legacy(payload("replacement"))),
    );
    assert!(matches!(
        service.access(&reader, NAME, "1").await,
        Err(ApiError::Internal(_))
    ));
    backend.items.lock().unwrap().insert(path, Some(kv));
    let (_, result) = service.access(&reader, NAME, "1").await.unwrap();
    assert_eq!(
        serde_json::to_value(result).unwrap()["data"],
        STANDARD.encode(MARKER)
    );
    assert_eq!(transit.decrypts.load(Ordering::SeqCst), 0);

    kms.update_version(
        &principal(OWNER),
        &wrapped.key_version,
        VersionUpdate::Disabled,
    )
    .await
    .unwrap();
    assert!(service.access(&reader, NAME, "1").await.is_ok());
    clock.advance(DEK_CACHE_TTL);
    assert!(matches!(
        service.access(&reader, NAME, "1").await,
        Err(ApiError::FailedPrecondition(_))
    ));
    assert_eq!(transit.decrypts.load(Ordering::SeqCst), 0);
    service
        .change_version(&admin, NAME, "1", VersionAction::Destroy)
        .await
        .unwrap();
    assert!(service
        .store
        .get(&version.wrapping())
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn platform_envelopes_keep_legacy_versions_readable() {
    let (mut service, kms, backend, _, _) = fixture().await;
    let admin = principal(ADMIN);
    let reader = principal(ACCESSOR);
    service
        .create(&admin, PROJECT, "export-key", SecretSettings::default())
        .await
        .unwrap();
    let envelope = service.envelope.take().unwrap();
    service
        .add_version(&admin, NAME, payload("legacy"))
        .await
        .unwrap();
    service.envelope = Some(envelope);
    service
        .add_version(&admin, NAME, payload("platform"))
        .await
        .unwrap();

    let record = service.find_secret(NAME).await.unwrap().unwrap();
    let version = VersionKey::new(&record, 2);
    let stored = backend.get(&version.path().unwrap()).await.unwrap();
    let wrapped = stored.envelope.unwrap().wrapped_dek;
    assert!(wrapped
        .key_version
        .contains("/platform-managed/keys/envelope/versions/1"));

    grant_agent(&service, "kms.key-user", AGENT).await;
    service.update(&admin, NAME, cmek_settings()).await.unwrap();
    service
        .add_version(&admin, NAME, payload("customer"))
        .await
        .unwrap();
    let wrapping = service
        .entry::<cv_kms::WrappedDek>(&VersionKey::new(&record, 3).wrapping())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(wrapping.value.key_version, format!("{KEY}/versions/1"));

    // Restart with an empty cache and read both formats.
    service.envelope = Some(Envelope::new(kms));
    for (version, data) in [("1", "legacy"), ("2", "platform"), ("3", "customer")] {
        let (_, result) = service.access(&reader, NAME, version).await.unwrap();
        assert_eq!(
            serde_json::to_value(result).unwrap()["data"],
            STANDARD.encode(data)
        );
    }
}

#[tokio::test]
#[ignore = "requires the disposable OpenBao dev server"]
async fn real_secret_cmek_kv_roundtrip_and_cold_unwrap() {
    let addr = std::env::var("BAO_ADDR")
        .expect("set BAO_ADDR")
        .parse()
        .unwrap();
    let token = std::env::var("BAO_TOKEN").expect("set BAO_TOKEN");
    let client = test_support::loopback_client(addr, token.into()).unwrap();
    let transit_mount = format!("cv-secret-transit-{}", Uuid::new_v4());
    let kv_mount = format!("cv-secret-kv-{}", Uuid::new_v4());
    test_support::enable_transit(&client, &transit_mount)
        .await
        .unwrap();
    test_support::enable_kv_v2(&client, &kv_mount)
        .await
        .unwrap();
    let store: Arc<dyn MetaStore> = Arc::new(MemStore::new());
    let kms = Kms::new(
        store.clone(),
        Arc::new(IamRepo::from_shared(store.clone())),
        Arc::new(BaoTransit::new(client.clone(), client.clone(), transit_mount).unwrap()),
    );
    let service = || {
        Secrets::new(
            store.clone(),
            client.clone(),
            kv_mount.clone(),
            Arc::new(TracingRotationSink),
            Envelope::new(kms.clone()),
        )
        .unwrap()
    };
    let writer = service();
    seed_key(&writer, &kms).await;
    grant_agent(&writer, "kms.key-user", AGENT).await;
    let admin = principal(ADMIN);
    let reader = principal(ACCESSOR);
    writer
        .create(&admin, PROJECT, "export-key", cmek_settings())
        .await
        .unwrap();
    writer
        .add_version(&admin, NAME, payload(MARKER))
        .await
        .unwrap();

    let record = writer.find_secret(NAME).await.unwrap().unwrap();
    let key = VersionKey::new(&record, 1);
    let kv = client.kv(&kv_mount).unwrap();
    let raw = kv.get(&key.path().unwrap(), Some(1)).await.unwrap();
    let body: Value = raw.secret.expose_as().unwrap();
    assert!(body.get("data").is_none());
    assert!(!body.to_string().contains(&STANDARD.encode(MARKER)));
    assert_eq!(
        body["envelope"]["wrapped_dek"]["key_version"],
        format!("{KEY}/versions/1")
    );

    let cold = service();
    let (_, result) = cold.access(&reader, NAME, "1").await.unwrap();
    assert_eq!(
        serde_json::to_value(result).unwrap()["data"],
        STANDARD.encode(MARKER)
    );
    cold.change_version(&admin, NAME, "1", VersionAction::Destroy)
        .await
        .unwrap();
    assert!(kv.metadata(&key.path().unwrap()).await.unwrap().versions[&1].destroyed);
}
