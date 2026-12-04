mod support;

use std::{
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime},
};

use aws_lc_rs::{
    key_wrap::{AesKek, KeyWrapPadded, AES_256},
    rand,
    rsa::{OaepPublicEncryptingKey, PublicEncryptingKey, OAEP_SHA256_MGF1SHA256},
};
use axum::{
    extract::{Path, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use cv_api::ApiError;
use cv_bao::{test_support, BaoClient};
use cv_kms::{
    Algorithm, BaoTransit, CreateKey, Envelope, EnvelopeResource, KeyRef, Labels, Purpose,
    VersionState, VersionUpdate, DEK_CACHE_TTL,
};
use cv_meta::ManualClock;
use secrecy::ExposeSecret;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use uuid::Uuid;
use zeroize::Zeroizing;

use support::*;

#[tokio::test]
async fn transit_tcp_request_uses_selected_backing_and_fences_disabled_versions() {
    let calls = Arc::new(Mutex::new(Vec::<(String, String, Value)>::new()));
    let router = Router::new()
        .route(
            "/v1/sys/health",
            get(|headers: HeaderMap| async move {
                assert!(!headers.contains_key("x-vault-token"));
                StatusCode::OK
            }),
        )
        .route("/v1/transit/keys/{name}", post(mock_generate))
        .route("/v1/transit/{action}/{name}", post(mock_crypto))
        .with_state(calls.clone());
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let crypto =
        test_support::loopback_client(addr.parse().unwrap(), "crypto-session".into()).unwrap();
    let lifecycle =
        test_support::loopback_client(addr.parse().unwrap(), "lifecycle-session".into()).unwrap();
    test_support::wait_for_dev_server(&lifecycle).await.unwrap();
    let fixture = Fixture::new(
        Arc::new(BaoTransit::new(crypto, lifecycle, "transit".into()).unwrap()),
        ManualClock::new(),
    )
    .await;
    let (kms, owner) = (&fixture.kms, &fixture.owner);
    kms.create_key_ring(owner, RING, Labels::new())
        .await
        .unwrap();
    kms.create_key(owner, KEY, symmetric(), SystemTime::now())
        .await
        .unwrap();
    let second = kms.create_version(owner, KEY).await.unwrap();
    kms.update_primary(owner, KEY, &second.name).await.unwrap();
    let wrapped = kms
        .encrypt(owner, KEY, b"test", Some(b"test-aad"))
        .await
        .unwrap();
    assert_eq!(wrapped.ciphertext, "vault:v2:encrypted");
    assert_eq!(
        kms.decrypt(owner, KEY, &wrapped.ciphertext, Some(b"test-aad"))
            .await
            .unwrap()
            .expose_secret(),
        b"test"
    );
    kms.update_version(owner, &second.name, VersionUpdate::Disabled)
        .await
        .unwrap();
    assert!(matches!(
        kms.decrypt(owner, KEY, &wrapped.ciphertext, Some(b"test-aad"))
            .await,
        Err(ApiError::FailedPrecondition(_))
    ));
    {
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 4);
        assert_eq!(calls[0].2["type"], "aes256-gcm96");
        assert_ne!(calls[0].1, calls[2].1);
        assert_eq!(calls[1].1, calls[2].1);
        assert_eq!(calls[2].1, calls[3].1);
        let enc = &calls[2].2["batch_input"][0];
        let dec = &calls[3].2["batch_input"][0];
        assert_eq!(enc["key_version"], 1);
        assert_eq!(dec["ciphertext"], "vault:v1:encrypted");
        assert_eq!(enc["associated_data"], dec["associated_data"]);
        assert!(STANDARD
            .decode(enc["associated_data"].as_str().unwrap())
            .unwrap()
            .ends_with(b"test-aad"));
    }
    server.abort();
}

type Calls = Arc<Mutex<Vec<(String, String, Value)>>>;

async fn mock_generate(
    State(calls): State<Calls>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> StatusCode {
    assert_eq!(headers["x-vault-token"], "lifecycle-session");
    calls.lock().unwrap().push(("create".into(), name, body));
    StatusCode::NO_CONTENT
}

async fn mock_crypto(
    State(calls): State<Calls>,
    Path((action, name)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    assert_eq!(headers["x-vault-token"], "crypto-session");
    let response = match action.as_str() {
        "encrypt" => json!({"ciphertext": "vault:v1:encrypted", "key_version": 1}),
        "decrypt" => json!({"plaintext": "dGVzdA=="}),
        _ => panic!("unexpected Transit operation"),
    };
    calls.lock().unwrap().push((action, name, body));
    Json(json!({"data": {"batch_results": [response]}}))
}

#[tokio::test]
#[ignore = "Controller: requires loopback TCP sockets"]
async fn hot_path_no_openbao_calls_over_bao_transit() {
    let count = Arc::new(AtomicUsize::new(0));
    let router = Router::new()
        .route("/v1/transit/keys/{name}", post(mock_generate))
        .route("/v1/transit/{action}/{name}", post(
            |Path((action, _)): Path<(String, String)>, headers: HeaderMap, Json(body): Json<Value>| async move {
                assert_eq!(headers["x-vault-token"], "crypto-session");
                let item = &body["batch_input"][0];
                let response = match action.as_str() {
                    "encrypt" => json!({"ciphertext": format!("vault:v1:{}", item["plaintext"].as_str().unwrap())}),
                    "decrypt" => json!({"plaintext": item["ciphertext"].as_str().unwrap().strip_prefix("vault:v1:").unwrap()}),
                    _ => panic!("unexpected Transit operation"),
                };
                Json(json!({"data": {"batch_results": [response]}}))
            },
        ))
        .with_state(Calls::default())
        .layer(middleware::from_fn({
            let count = count.clone();
            move |request: Request, next: Next| {
                count.fetch_add(1, Ordering::SeqCst);
                async move { next.run(request).await }
            }
        }));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let client =
        |token: &str| test_support::loopback_client(addr.parse().unwrap(), token.into()).unwrap();
    let transit = Arc::new(
        BaoTransit::new(
            client("crypto-session"),
            client("lifecycle-session"),
            "transit".into(),
        )
        .unwrap(),
    );
    let fixture = Fixture::new(transit, ManualClock::new()).await;
    fixture
        .kms
        .create_key_ring(&fixture.owner, RING, Labels::new())
        .await
        .unwrap();
    fixture
        .kms
        .create_key(&fixture.owner, KEY, symmetric(), SystemTime::now())
        .await
        .unwrap();
    grant_storage_agent(&fixture).await;

    let writer = Envelope::new(fixture.kms.clone());
    let reader = Envelope::new(fixture.kms.clone());
    let resource = EnvelopeResource::new(
        "projects/sample-project/zones/east-a/disks/disk",
        b"incarnation",
    )
    .unwrap();
    let (dek, wrapped) = writer
        .new_dek(resource, KeyRef::Cmek { key: KEY.into() })
        .await
        .unwrap();
    let ciphertext = dek.seal(b"test data", b"block").unwrap();
    let cold = reader.unwrap(resource, &wrapped).await.unwrap();
    assert_eq!(
        cold.open(&ciphertext, b"block").unwrap().as_slice(),
        b"test data"
    );
    let before = count.load(Ordering::SeqCst);
    assert_eq!(before, 3);
    for _ in 0..64 {
        let cached = reader.unwrap(resource, &wrapped).await.unwrap();
        let ciphertext = cached.seal(b"hot data", b"block").unwrap();
        assert_eq!(
            cached.open(&ciphertext, b"block").unwrap().as_slice(),
            b"hot data"
        );
    }
    assert_eq!(count.load(Ordering::SeqCst), before);
    server.abort();
}

async fn grant_storage_agent(fixture: &Fixture) {
    let agent = cv_iam::Principal::new(
        "agent:sample-project/storage".parse().unwrap(),
        vec![],
        cv_iam::Provenance::Native,
    )
    .unwrap();
    fixture.grant(KEY, "kms.key-user", &agent, None).await;
}

async fn openbao() -> (Fixture, BaoClient, String) {
    openbao_with_clock(ManualClock::new()).await
}

async fn openbao_with_clock(clock: ManualClock) -> (Fixture, BaoClient, String) {
    let addr = std::env::var("BAO_ADDR")
        .expect("set BAO_ADDR for the disposable server")
        .parse()
        .unwrap();
    let token = std::env::var("BAO_TOKEN").expect("set BAO_TOKEN for the disposable server");
    let client = test_support::loopback_client(addr, token.into())
        .expect("BAO_ADDR must be an HTTP loopback URL for the disposable server");
    test_support::wait_for_dev_server(&client)
        .await
        .expect("the disposable OpenBao server at BAO_ADDR must be reachable and unsealed");
    let mount = format!("cv-kms-test-{}", Uuid::new_v4());
    test_support::enable_transit(&client, &mount)
        .await
        .expect("enable Transit on the disposable OpenBao server");
    let fixture = Fixture::new(
        Arc::new(BaoTransit::new(client.clone(), client.clone(), mount.clone()).unwrap()),
        clock,
    )
    .await;
    fixture
        .kms
        .create_key_ring(&fixture.owner, RING, Labels::new())
        .await
        .unwrap();
    (fixture, client, mount)
}

#[tokio::test]
#[ignore = "requires the disposable OpenBao dev server"]
async fn real_envelope_cold_unwrap_and_platform_key_reuse() {
    let clock = ManualClock::new();
    let (fixture, client, mount) = openbao_with_clock(clock.clone()).await;
    let kms = &fixture.kms;
    let owner = &fixture.owner;
    kms.create_key(owner, KEY, symmetric(), SystemTime::now())
        .await
        .unwrap();
    grant_storage_agent(&fixture).await;

    let writer = Envelope::new(kms.clone());
    let reader = Envelope::new(kms.clone());
    let resource = EnvelopeResource::new(
        "projects/sample-project/zones/east-a/disks/disk",
        b"test incarnation",
    )
    .unwrap();
    let (dek, wrapped) = writer
        .new_dek(resource, KeyRef::Cmek { key: KEY.into() })
        .await
        .unwrap();
    assert_eq!(wrapped.key_version, V1);
    let ciphertext = dek.seal(b"local data", b"block").unwrap();
    let cold = reader.unwrap(resource, &wrapped).await.unwrap();
    assert_eq!(
        cold.open(&ciphertext, b"block").unwrap().as_slice(),
        b"local data"
    );
    kms.update_version(owner, V1, VersionUpdate::Disabled)
        .await
        .unwrap();
    assert!(reader.unwrap(resource, &wrapped).await.is_ok());
    clock.advance(DEK_CACHE_TTL);
    assert!(matches!(
        reader.unwrap(resource, &wrapped).await,
        Err(ApiError::FailedPrecondition(_))
    ));

    let platform = || KeyRef::PlatformManaged {
        project: PROJECT.into(),
    };
    let (first, second) = tokio::join!(
        writer.new_dek(resource, platform()),
        reader.new_dek(resource, platform())
    );
    let (first_dek, first) = first.unwrap();
    let (_, second) = second.unwrap();
    assert_eq!(first.key_version, second.key_version);
    let reopened = reader.unwrap(resource, &first).await.unwrap();
    assert!(first_dek.expose_secret() == reopened.expose_secret());
    let backing = client
        .transit(&mount)
        .unwrap()
        .read_key("cv-pm-sample-project")
        .await
        .unwrap();
    assert_eq!(backing.latest_version, 1);
}

#[tokio::test]
#[ignore = "requires the disposable OpenBao dev server"]
async fn real_kms_aad_rotation_and_destruction() {
    let (fixture, client, mount) = openbao().await;
    let (kms, owner) = (&fixture.kms, &fixture.owner);
    let now = SystemTime::now();
    let mut input = symmetric();
    input.destroy_schedule_days = 1;
    input.rotation_interval = Some(10);
    kms.create_key(owner, KEY, input, now).await.unwrap();
    let first = kms
        .encrypt(owner, KEY, b"payload", Some(b"aad"))
        .await
        .unwrap();
    assert!(kms
        .decrypt(owner, KEY, &first.ciphertext, Some(b"wrong"))
        .await
        .is_err());
    kms.sweep_once(now + Duration::from_secs(10)).await.unwrap();
    let second = kms
        .encrypt(owner, KEY, b"payload", Some(b"aad"))
        .await
        .unwrap();
    assert_eq!(second.key_version, format!("{KEY}/versions/2"));
    assert_eq!(
        kms.decrypt(owner, KEY, &first.ciphertext, Some(b"aad"))
            .await
            .unwrap()
            .expose_secret(),
        b"payload"
    );
    let entry = fixture
        .store
        .range(b"/kms/versions/", 1)
        .await
        .unwrap()
        .0
        .remove(0);
    let record: Value = serde_json::from_slice(&entry.value).unwrap();
    let backing = record["backing"].as_str().unwrap();
    kms.destroy_version(owner, V1, now).await.unwrap();
    assert!(matches!(
        kms.decrypt(owner, KEY, &first.ciphertext, Some(b"aad"))
            .await,
        Err(ApiError::FailedPrecondition(_))
    ));
    kms.sweep_once(now + Duration::from_secs(86_400))
        .await
        .unwrap();
    assert_eq!(
        kms.get_version(owner, V1).await.unwrap().state,
        VersionState::Destroyed
    );
    let metadata = client
        .transit(&mount)
        .unwrap()
        .read_key(backing)
        .await
        .unwrap();
    assert_eq!(metadata.min_available_version, 2);
    assert_eq!(
        kms.decrypt(owner, KEY, &second.ciphertext, Some(b"aad"))
            .await
            .unwrap()
            .expose_secret(),
        b"payload"
    );
}

#[tokio::test]
#[ignore = "requires the disposable OpenBao dev server"]
async fn real_kms_wrapped_import_and_explicit_rsa_decrypt() {
    let (fixture, client, mount) = openbao().await;
    let (kms, owner) = (&fixture.kms, &fixture.owner);
    let now = SystemTime::now();
    let mut input = symmetric();
    input.destroy_schedule_days = 1;
    kms.create_key(owner, KEY, input, now).await.unwrap();
    let importer = user("importer");
    fixture
        .grant(PROJECT_NAME, "kms.importer", &importer, Some(pair()))
        .await;
    let job = kms.create_import_job(&importer, pair()).await.unwrap();
    assert_eq!(
        kms.import_version(
            &importer,
            pair(),
            Purpose::SymmetricEncrypt,
            Algorithm::Aes256Gcm96,
            &[0; 552]
        )
        .await
        .unwrap_err(),
        ApiError::InvalidArgument("OpenBao rejected the wrapped key material".into())
    );
    let mut material = Zeroizing::new([0u8; 32]);
    rand::fill(&mut *material).unwrap();
    let mut ephemeral = Zeroizing::new([0u8; 32]);
    rand::fill(&mut *ephemeral).unwrap();
    let mut wrapped = rsa_encrypt(&job.public_key, &*ephemeral);
    let mut kwp = [0; 40];
    let wrapped_material = AesKek::new(&AES_256, &*ephemeral)
        .unwrap()
        .wrap_with_padding(&*material, &mut kwp)
        .unwrap();
    wrapped.extend_from_slice(wrapped_material);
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
    kms.update_primary(owner, KEY, &imported.name)
        .await
        .unwrap();
    let proof = kms.encrypt(owner, KEY, b"payload", None).await.unwrap();
    assert_eq!(proof.key_version, imported.name);
    assert_eq!(
        kms.decrypt(owner, KEY, &proof.ciphertext, None)
            .await
            .unwrap()
            .expose_secret(),
        b"payload"
    );
    kms.destroy_version(owner, V1, now).await.unwrap();
    kms.destroy_version(owner, &imported.name, now)
        .await
        .unwrap();
    assert_eq!(
        kms.sweep_once(now + Duration::from_secs(86_400))
            .await
            .unwrap(),
        2
    );
    let entries = fixture.store.range(b"/kms/versions/", 2).await.unwrap().0;
    let record: Value = serde_json::from_slice(&entries[1].value).unwrap();
    let backing = record["backing"].as_str().unwrap();
    let metadata = client
        .transit(&mount)
        .unwrap()
        .read_key(backing)
        .await
        .unwrap();
    assert_eq!(metadata.min_available_version, 2);

    let rsa_key = format!("{RING}/keys/rsa");
    let rsa = CreateKey {
        key_id: "rsa".into(),
        purpose: Purpose::AsymmetricDecrypt,
        algorithm: Algorithm::Rsa2048,
        ..symmetric()
    };
    let rsa = kms.create_key(owner, &rsa_key, rsa, now).await.unwrap();
    let version = rsa.primary_version.unwrap();
    let public = kms.get_public_key(owner, &version).await.unwrap();
    let ciphertext = STANDARD.encode(rsa_encrypt(&public, b"rsa payload"));
    assert_eq!(
        kms.asymmetric_decrypt(owner, &version, &ciphertext)
            .await
            .unwrap()
            .expose_secret(),
        b"rsa payload"
    );
}

#[tokio::test]
#[ignore = "requires the disposable OpenBao dev server"]
async fn real_kms_mac_and_local_signature_verification() {
    let (fixture, _, _) = openbao().await;
    let (kms, owner) = (&fixture.kms, &fixture.owner);
    let msg = b"message";
    let mac_key = format!("{RING}/keys/mac");
    let mac = CreateKey {
        key_id: "mac".into(),
        purpose: Purpose::Mac,
        algorithm: Algorithm::Hmac,
        ..symmetric()
    };
    let mac_version = kms
        .create_key(owner, &mac_key, mac, SystemTime::now())
        .await
        .unwrap()
        .primary_version
        .unwrap();
    let proof = kms.generate_mac(owner, &mac_version, msg).await.unwrap();
    assert!(kms
        .verify_mac(owner, &mac_version, msg, &proof)
        .await
        .unwrap());
    assert!(!kms
        .verify_mac(owner, &mac_version, b"different message", &proof)
        .await
        .unwrap());

    let sign = CreateKey {
        purpose: Purpose::AsymmetricSign,
        algorithm: Algorithm::Ed25519,
        ..symmetric()
    };
    let version = kms
        .create_key(owner, KEY, sign, SystemTime::now())
        .await
        .unwrap()
        .primary_version
        .unwrap();
    let public = kms.get_public_key(owner, &version).await.unwrap();
    let proof = kms.sign(owner, &version, msg).await.unwrap();
    let signature = STANDARD.decode(proof).unwrap();
    let key = STANDARD.decode(public).unwrap();
    aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ED25519, key)
        .verify(msg, &signature)
        .unwrap();
}

fn rsa_encrypt(public: &str, plaintext: &[u8]) -> Vec<u8> {
    let pem = public
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<String>();
    let der = STANDARD.decode(pem).unwrap();
    let key = OaepPublicEncryptingKey::new(PublicEncryptingKey::from_der(&der).unwrap()).unwrap();
    let mut bytes = vec![0; key.ciphertext_size()];
    let size = key
        .encrypt(&OAEP_SHA256_MGF1SHA256, plaintext, &mut bytes, None)
        .unwrap()
        .len();
    bytes.truncate(size);
    bytes
}

#[tokio::test]
#[ignore = "requires the disposable OpenBao dev server"]
async fn real_kms_destroys_and_trims_mac_version() {
    let (fixture, client, mount) = openbao().await;
    let (kms, owner) = (&fixture.kms, &fixture.owner);
    let now = SystemTime::now();
    let mac = CreateKey {
        purpose: Purpose::Mac,
        algorithm: Algorithm::Hmac,
        destroy_schedule_days: 1,
        ..symmetric()
    };
    kms.create_key(owner, KEY, mac, now).await.unwrap();
    kms.generate_mac(owner, V1, b"message").await.unwrap();
    let entry = fixture
        .store
        .range(b"/kms/versions/", 1)
        .await
        .unwrap()
        .0
        .remove(0);
    let record: Value = serde_json::from_slice(&entry.value).unwrap();
    let backing = record["backing"].as_str().unwrap();
    kms.destroy_version(owner, V1, now).await.unwrap();
    assert_eq!(
        kms.sweep_once(now + Duration::from_secs(86_400))
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        kms.get_version(owner, V1).await.unwrap().state,
        VersionState::Destroyed
    );
    assert!(matches!(
        kms.generate_mac(owner, V1, b"message").await,
        Err(ApiError::FailedPrecondition(_))
    ));
    let metadata = client
        .transit(&mount)
        .unwrap()
        .read_key(backing)
        .await
        .unwrap();
    assert_eq!(metadata.min_available_version, 2);
}
