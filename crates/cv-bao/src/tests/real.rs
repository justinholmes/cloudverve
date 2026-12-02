// The HTTP test transport and the root token are only for the disposable CI dev server.
use super::*;

use base64::{engine::general_purpose::STANDARD, Engine};

use crate::transit::{
    DatakeyMode, HashAlgorithm, ImportHash, ImportKey, KeyConfig, RewrapInput, SignatureOptions,
    Verification,
};

fn dev_client() -> BaoClient {
    let addr: Url = std::env::var("BAO_ADDR")
        .expect("set BAO_ADDR for the CI dev server")
        .parse()
        .unwrap();
    let token = std::env::var("BAO_TOKEN").expect("set BAO_TOKEN for the CI dev server");
    assert_eq!(addr.scheme(), "http");
    assert!(matches!(
        addr.host_str(),
        Some("127.0.0.1" | "localhost" | "[::1]")
    ));
    test_client(addr, AuthMethod::TestToken(token.into()))
}

async fn setup(client: &BaoClient, path: &[&str], payload: Value) {
    let mount = Mount {
        client,
        url: client
            .inner
            .transport
            .url(path.iter().take(1).copied())
            .unwrap(),
    };
    mount.update(&path[1..], &payload).await.unwrap();
}

#[tokio::test]
#[ignore = "requires the disposable OpenBao dev server"]
async fn real_transit_encrypt_decrypt_rotate_trim() {
    let client = dev_client();
    let mount = "cv-integration-transit";
    setup(
        &client,
        &["sys", "mounts", mount],
        json!({"type": "transit"}),
    )
    .await;
    let transit = client.transit(mount).unwrap();
    let name = "roundtrip";
    transit
        .create_key(name, KeyType::Aes256Gcm96)
        .await
        .unwrap();
    assert_eq!(transit.read_key(name).await.unwrap().latest_version, 1);

    let aad = || CipherOptions {
        associated_data: Some(b"test-aad"),
        ..Default::default()
    };
    let ciphertext = transit
        .encrypt(
            name,
            &[EncryptInput {
                plaintext: b"integration data",
                key_version: Some(1),
                options: aad(),
            }],
        )
        .await
        .unwrap()
        .remove(0)
        .unwrap();
    assert!(ciphertext.ciphertext.starts_with("vault:v1:"));
    let plaintext = transit
        .decrypt(
            name,
            &[DecryptInput {
                ciphertext: &ciphertext.ciphertext,
                options: aad(),
            }],
        )
        .await
        .unwrap()
        .remove(0)
        .unwrap();
    assert_eq!(plaintext.expose_secret(), b"integration data");

    transit.rotate(name).await.unwrap();
    assert_eq!(transit.read_key(name).await.unwrap().latest_version, 2);
    let data_key = transit
        .datakey(
            name,
            DatakeyMode::Plaintext,
            Some(256),
            &CipherOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        data_key.plaintext.as_ref().unwrap().expose_secret().len(),
        32
    );
    let data_key = transit
        .datakey(
            name,
            DatakeyMode::Wrapped,
            Some(256),
            &CipherOptions::default(),
        )
        .await
        .unwrap();
    assert!(data_key.plaintext.is_none());
    assert!(data_key.wrapped.ciphertext.starts_with("vault:v2:"));

    let unbound = transit
        .encrypt(
            name,
            &[EncryptInput {
                plaintext: b"integration data",
                key_version: Some(1),
                options: CipherOptions::default(),
            }],
        )
        .await
        .unwrap()
        .remove(0)
        .unwrap();
    let rewrapped = transit
        .rewrap(
            name,
            &RewrapInput {
                ciphertext: &unbound.ciphertext,
                key_version: Some(2),
                context: None,
                nonce: None,
            },
        )
        .await
        .unwrap();
    assert!(rewrapped.ciphertext.starts_with("vault:v2:"));
    transit
        .config_key(
            name,
            &KeyConfig {
                min_decryption_version: Some(2),
                min_encryption_version: Some(2),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    transit.trim(name, 2).await.unwrap();
    let retired = transit
        .decrypt(
            name,
            &[DecryptInput {
                ciphertext: &ciphertext.ciphertext,
                options: aad(),
            }],
        )
        .await;
    match retired {
        Ok(items) => assert!(matches!(items.as_slice(), [Err(BaoError::BatchItem)])),
        Err(error) => assert_eq!(error, BaoError::Http(StatusCode::BAD_REQUEST)),
    }
    let trimmed = transit.read_key(name).await.unwrap();
    assert!(!trimmed.keys.contains_key(&1));
    let plaintext = transit
        .decrypt(
            name,
            &[DecryptInput {
                ciphertext: &rewrapped.ciphertext,
                options: CipherOptions::default(),
            }],
        )
        .await
        .unwrap()
        .remove(0)
        .unwrap();
    assert_eq!(plaintext.expose_secret(), b"integration data");

    transit
        .create_key("signing", KeyType::EcP256)
        .await
        .unwrap();
    let public = transit.export_public_key("signing", Some(1)).await.unwrap();
    assert!(public.starts_with("-----BEGIN PUBLIC KEY-----"));
    let options = SignatureOptions::default();
    let hash = HashAlgorithm::Sha2_256;
    let signature = transit
        .sign("signing", b"payload", None, hash, &options)
        .await
        .unwrap();
    assert!(transit
        .verify(
            "signing",
            b"payload",
            Verification::Signature(&signature),
            hash,
            &options
        )
        .await
        .unwrap());
    assert!(!transit
        .verify(
            "signing",
            b"other payload",
            Verification::Signature(&signature),
            hash,
            &options
        )
        .await
        .unwrap());

    transit.create_key("mac", KeyType::Hmac).await.unwrap();
    let hmac = transit.hmac("mac", b"payload", None, hash).await.unwrap();
    assert!(transit
        .verify("mac", b"payload", Verification::Hmac(&hmac), hash, &options)
        .await
        .unwrap());

    check_byok(&client, mount).await;
}

async fn check_byok(client: &BaoClient, mount: &str) {
    let transit = client.transit(mount).unwrap();
    let public_key = transit.wrapping_key().await.unwrap();
    setup(
        client,
        &[mount, "keys", "wrapping-public", "import"],
        json!({"type": "rsa-4096", "public_key": public_key}),
    )
    .await;
    setup(
        client,
        &[mount, "keys", "source"],
        json!({"type": "aes256-gcm96", "exportable": true}),
    )
    .await;

    #[derive(Deserialize)]
    struct Exported {
        keys: std::collections::BTreeMap<u32, String>,
    }
    let exported: Exported = transit
        .0
        .read(&["byok-export", "wrapping-public", "source", "1"])
        .await
        .unwrap();
    let ciphertext = STANDARD.decode(&exported.keys[&1]).unwrap();
    transit
        .import(
            "imported",
            &ImportKey {
                key_type: KeyType::Aes256Gcm96,
                ciphertext: &ciphertext,
                hash_function: ImportHash::Sha256,
                allow_rotation: false,
            },
        )
        .await
        .unwrap();
    transit
        .import_version("imported", &ciphertext, ImportHash::Sha256)
        .await
        .unwrap();
    assert_eq!(
        transit.read_key("imported").await.unwrap().latest_version,
        2
    );

    let encrypted = transit
        .encrypt(
            "source",
            &[EncryptInput {
                plaintext: b"BYOK test data",
                key_version: Some(1),
                options: CipherOptions::default(),
            }],
        )
        .await
        .unwrap()
        .remove(0)
        .unwrap();
    let decrypted = transit
        .decrypt(
            "imported",
            &[DecryptInput {
                ciphertext: &encrypted.ciphertext,
                options: CipherOptions::default(),
            }],
        )
        .await
        .unwrap()
        .remove(0)
        .unwrap();
    assert_eq!(decrypted.expose_secret(), b"BYOK test data");
}

#[tokio::test]
#[ignore = "requires the disposable OpenBao dev server"]
async fn real_kv_versions_destroy() {
    let client = dev_client();
    let mount = "cv-integration-kv";
    setup(
        &client,
        &["sys", "mounts", mount],
        json!({"type": "kv", "options": {"version": "2"}}),
    )
    .await;
    let kv = client.kv(mount).unwrap();
    let path = "project/example";
    let v1 = KvSecret::from_serializable(&json!({"value": "first"})).unwrap();
    let v2 = KvSecret::from_serializable(&json!({"value": "second"})).unwrap();
    assert_eq!(kv.put(path, &v1, Some(0)).await.unwrap().version, 1);
    assert_eq!(kv.put(path, &v2, Some(1)).await.unwrap().version, 2);
    assert_eq!(
        kv.get(path, Some(1))
            .await
            .unwrap()
            .secret
            .expose_as::<Value>()
            .unwrap(),
        json!({"value": "first"})
    );
    assert_eq!(
        kv.get(path, None)
            .await
            .unwrap()
            .secret
            .expose_as::<Value>()
            .unwrap(),
        json!({"value": "second"})
    );
    assert_eq!(
        kv.put(path, &v2, Some(1)).await.unwrap_err(),
        BaoError::CasConflict
    );
    kv.destroy(path, &[1]).await.unwrap();
    assert_eq!(kv.get(path, Some(1)).await.unwrap_err(), BaoError::NotFound);
    kv.delete(path, &[]).await.unwrap();
    assert_eq!(kv.get(path, None).await.unwrap_err(), BaoError::NotFound);
    let meta = kv.metadata(path).await.unwrap();
    assert_eq!(meta.current_version, 2);
    assert!(meta.versions[&1].destroyed);
    assert!(!meta.versions[&2].destroyed);
    assert!(!meta.versions[&2].deletion_time.is_empty());
}

#[tokio::test]
#[ignore = "requires the disposable OpenBao dev server"]
async fn real_pki_sign_csr() {
    use rustls::{
        crypto::aws_lc_rs,
        pki_types::{pem::PemObject, CertificateDer, PrivatePkcs8KeyDer},
        sign::CertifiedKey,
    };

    let client = dev_client();
    let mount = "cv-integration-pki";
    setup(&client, &["sys", "mounts", mount], json!({"type": "pki"})).await;
    setup(
        &client,
        &[mount, "root", "generate", "internal"],
        json!({
            "common_name": "OpenBao Integration CA", "ttl": "24h",
        }),
    )
    .await;
    setup(
        &client,
        &[mount, "roles", "node"],
        json!({
            "allowed_domains": "example.internal", "allow_subdomains": true, "max_ttl": "2h",
            "key_type": "ec", "key_bits": 256,
        }),
    )
    .await;

    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["node.example.internal".into()]).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "node.example.internal");
    let csr = params.serialize_request(&key).unwrap().pem().unwrap();
    let issued = client
        .pki(mount)
        .unwrap()
        .issue("node", &csr, Some("1h"))
        .await
        .unwrap();

    assert!(!issued.serial_number.is_empty());
    assert!(issued.expiration > 0);
    CertificateDer::from_pem_slice(issued.issuing_ca.as_bytes()).unwrap();
    let cert = CertificateDer::from_pem_slice(issued.certificate.as_bytes()).unwrap();
    let key =
        aws_lc_rs::sign::any_supported_type(&PrivatePkcs8KeyDer::from(key.serialize_der()).into())
            .unwrap();
    CertifiedKey::new(vec![cert], key).keys_match().unwrap();
}
