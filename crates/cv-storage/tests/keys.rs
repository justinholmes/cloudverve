use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, UNIX_EPOCH},
};

use cv_api::ApiError;
use cv_bao::{transit::SecretBytes, BaoError};
use cv_fabric::{transport, ClientTls, PeerIdentity, FABRIC_NAME};
use cv_iam::{Binding, IamRepo, Principal, Provenance};
use cv_kms::{Algorithm, Envelope, KeyRef, Kms, Labels, Transit, VersionUpdate, DEK_CACHE_TTL};
use cv_meta::{ManualClock, MemStore, MetaStore};
use cv_storage::{
    fabric::{
        AuthorizedCaller, CommandBinding, ServiceAuthority, ServiceCall, ServiceRequest,
        StorageMethod, VerifiedCallerContext,
    },
    keys::{
        DiskKeyBinding, KeyAuthority, KeyGrant, KeyPurpose, KeyReceiver, KeyRequest, KeyService,
    },
    model::NodeBoot,
};
use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, Issuer, KeyPair};
use rustls::{sign::SingleCertAndKey, RootCertStore};
use serde_json::json;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tonic::{transport::server::Connected, Status};
use uuid::Uuid;
use zeroize::Zeroizing;

const PROJECT: &str = "sample-project";
const RING: &str = "projects/sample-project/regions/east/kms/key-rings/ring";
const KEY: &str = "projects/sample-project/regions/east/kms/key-rings/ring/keys/key";

struct Ciphertext {
    version: String,
    aad: Vec<u8>,
    plaintext: Zeroizing<Vec<u8>>,
}

#[derive(Default)]
struct TransitMemory(Mutex<BTreeMap<String, Ciphertext>>);

#[tonic::async_trait]
impl Transit for TransitMemory {
    async fn generate(&self, _: &str, _: Algorithm) -> cv_bao::Result<()> {
        Ok(())
    }
    async fn exists(&self, _: &str) -> cv_bao::Result<bool> {
        Ok(false)
    }

    async fn encrypt(
        &self,
        backing: &str,
        plaintext: &[u8],
        aad: Option<&[u8]>,
    ) -> cv_bao::Result<String> {
        let blob = format!("vault:v1:{}", Uuid::new_v4().simple());
        self.0.lock().unwrap().insert(
            blob.clone(),
            Ciphertext {
                version: backing.into(),
                aad: aad.unwrap_or_default().to_vec(),
                plaintext: Zeroizing::new(plaintext.to_vec()),
            },
        );
        Ok(blob)
    }

    async fn decrypt_dek(
        &self,
        backing: &str,
        ciphertext: &str,
        aad: Option<&[u8]>,
        output: &mut Zeroizing<[u8; 32]>,
    ) -> cv_bao::Result<()> {
        let blobs = self.0.lock().unwrap();
        let record = blobs.get(ciphertext).ok_or(BaoError::BatchItem)?;
        if record.version != backing || record.aad != aad.unwrap_or_default() {
            return Err(BaoError::BatchItem);
        }
        output.copy_from_slice(&record.plaintext);
        Ok(())
    }

    async fn import(&self, _: &str, _: Algorithm, _: &[u8]) -> cv_bao::Result<()> {
        Err(BaoError::BatchItem)
    }
    async fn wrapping_key(&self) -> cv_bao::Result<String> {
        Err(BaoError::BatchItem)
    }
    async fn decrypt(&self, _: &str, _: &str, _: Option<&[u8]>) -> cv_bao::Result<SecretBytes> {
        Err(BaoError::BatchItem)
    }
    async fn sign(&self, _: &str, _: Algorithm, _: &[u8]) -> cv_bao::Result<String> {
        Err(BaoError::BatchItem)
    }
    async fn generate_mac(&self, _: &str, _: &[u8]) -> cv_bao::Result<String> {
        Err(BaoError::BatchItem)
    }
    async fn verify_mac(&self, _: &str, _: &[u8], _: &str) -> cv_bao::Result<bool> {
        Err(BaoError::BatchItem)
    }
    async fn public_key(&self, _: &str) -> cv_bao::Result<String> {
        Err(BaoError::BatchItem)
    }
    async fn trim(&self, _: &str) -> cv_bao::Result<()> {
        Err(BaoError::BatchItem)
    }
    async fn discard(&self, _: &str) -> cv_bao::Result<()> {
        Err(BaoError::BatchItem)
    }
}

#[derive(Default)]
struct Authority(Mutex<Option<KeyGrant>>);

#[tonic::async_trait]
impl KeyAuthority for Authority {
    async fn authorize_wrap(&self, _: &DiskKeyBinding) -> Result<(), ApiError> {
        Ok(())
    }

    async fn release_grant(&self, _: &PeerIdentity, _: &KeyRequest) -> Result<KeyGrant, ApiError> {
        self.0
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| ApiError::PermissionDenied("step unavailable".into()))
    }
}

struct TestServiceAuthority {
    caller: AuthorizedCaller,
    delegated: Mutex<Option<KeyRequest>>,
}

#[tonic::async_trait]
impl ServiceAuthority for TestServiceAuthority {
    async fn authorize(&self, call: ServiceCall<'_>) -> Result<AuthorizedCaller, Status> {
        assert_eq!(call.method, StorageMethod::ReleaseKey);
        let ServiceRequest::ReleaseKey(delivery) = call.request else {
            return Err(Status::permission_denied("wrong delegated method"));
        };
        if call.token != "bound-token"
            || call.delegation != Some("format-disk")
            || self.delegated.lock().unwrap().as_ref() != Some(&delivery.request)
        {
            return Err(Status::permission_denied("wrong key delegation"));
        }
        Ok(self.caller.clone())
    }
}

async fn peer(name: &str, assignment: Uuid) -> VerifiedCallerContext {
    let mut ca = CertificateParams::default();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let key = KeyPair::generate().unwrap();
    let mut roots = RootCertStore::empty();
    roots
        .add(ca.self_signed(&key).unwrap().der().clone())
        .unwrap();
    let issuer = Issuer::new(ca, key);
    let leaf = |name: &str| {
        let mut params = CertificateParams::new(vec![name.into(), FABRIC_NAME.into()]).unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        params.distinguished_name.push(
            DnType::CustomDnType(vec![2, 5, 4, 5]),
            assignment.to_string(),
        );
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::ServerAuth,
        ];
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &issuer).unwrap();
        let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(
            &key.serialize_der().try_into().unwrap(),
        )
        .unwrap();
        Arc::new(SingleCertAndKey::from(rustls::sign::CertifiedKey::new(
            vec![cert.der().clone()],
            key,
        )))
    };
    let server =
        TlsAcceptor::from(transport::server_tls(leaf("control-a"), roots.clone()).unwrap());
    let client = TlsConnector::from(
        ClientTls::new(roots, leaf(name), vec![b"h2".to_vec()])
            .for_node("control-a")
            .unwrap(),
    );
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let (_, server) = tokio::try_join!(
        client.connect("control-a".try_into().unwrap(), client_io),
        server.accept(server_io)
    )
    .unwrap();
    let mut request = transport::request((), name, "control-a", Duration::from_secs(3));
    request
        .metadata_mut()
        .insert("authorization", "Bearer bound-token".parse().unwrap());
    request
        .metadata_mut()
        .insert("cv-delegation", "format-disk".parse().unwrap());
    request.extensions_mut().insert(server.connect_info());
    VerifiedCallerContext::from_request(&request, "control-a").unwrap()
}

async fn release(
    service: &KeyService,
    caller: &VerifiedCallerContext,
    request: &KeyRequest,
) -> Result<Zeroizing<[u8; 32]>, Status> {
    let receiver = KeyReceiver::new(request.clone())?;
    let response = service.release(caller, receiver.request()).await?;
    receiver.open(&response)
}

async fn grant(iam: &IamRepo<dyn MetaStore>, scope: &str, role: &str, member: &str) {
    let mut policy = iam.get_iam_policy(scope).await.unwrap();
    policy.bindings.push(Binding {
        role: role.into(),
        members: vec![member.parse().unwrap()],
        import_pair: None,
    });
    iam.set_iam_policy(scope, policy).await.unwrap();
}

#[tokio::test]
async fn key_release_rejects_wrong_node_and_swapped_envelope_with_warm_cache() {
    let now = UNIX_EPOCH + Duration::from_secs(100);
    let clock = ManualClock::at(now);
    let store: Arc<dyn MetaStore> = Arc::new(MemStore::with_clock(clock.clone()));
    let iam = Arc::new(IamRepo::from_shared(store.clone()));
    iam.create_project(PROJECT).await.unwrap();
    let user = "user:owner@example.internal";
    let owner = Principal::new(user.parse().unwrap(), vec![], Provenance::Native).unwrap();
    grant(&iam, "projects/sample-project", "project.owner", user).await;
    let kms = Kms::new(store, iam.clone(), Arc::new(TransitMemory::default()))
        .with_clock(Arc::new(clock.clone()));
    kms.create_key_ring(&owner, RING, Labels::new())
        .await
        .unwrap();
    let created = kms.create_key(
        &owner, KEY,
        serde_json::from_value(json!({"key-id": "key", "purpose": "symmetric-encrypt", "algorithm": "aes256-gcm96"})).unwrap(),
        now,
    ).await.unwrap();
    let v1 = created.primary_version.unwrap();

    let authority = Arc::new(Authority::default());
    let services = Arc::new(TestServiceAuthority {
        caller: AuthorizedCaller {
            account_uid: Uuid::new_v4(),
            instance_id: Uuid::new_v4(),
            assignment_id: Uuid::new_v4(),
        },
        delegated: Mutex::new(None),
    });
    let service = KeyService::new(
        Envelope::new(kms.clone()),
        authority.clone(),
        services.clone(),
        NodeBoot {
            node_id: "control-a".into(),
            boot_id: Uuid::new_v4(),
        },
    );

    let disk = DiskKeyBinding {
        disk_name: "projects/sample-project/zones/east-a/disks/disk-a".into(),
        disk_uid: Uuid::new_v4(),
        luks_uuid: Uuid::new_v4(),
        key: KeyRef::Cmek { key: KEY.into() },
        formatter: NodeBoot {
            node_id: "node-a".into(),
            boot_id: Uuid::new_v4(),
        },
    };
    assert!(service.wrap_disk(&disk).await.is_err());
    grant(&iam, KEY, "kms.key-user", "agent:sample-project/storage").await;
    let wrapped = service.wrap_disk(&disk).await.unwrap();
    let swapped = service.wrap_disk(&disk).await.unwrap();
    let request = KeyRequest {
        operation: "create".into(),
        step: "format".into(),
        purpose: KeyPurpose::Format,
        binding: CommandBinding {
            disk_uid: disk.disk_uid,
            membership_revision: 1,
            attachment_generation: 0,
            primary_epoch: 1,
            recipient: disk.formatter.clone(),
        },
    };
    let grant = KeyGrant {
        request: request.clone(),
        recipient_assignment: services.caller.assignment_id,
        disk: disk.clone(),
        expected_disk: disk.clone(),
        envelope: wrapped.clone(),
        expected_envelope: wrapped.clone(),
    };
    let allow = |record| *authority.0.lock().unwrap() = Some(record);
    allow(grant.clone());
    *services.delegated.lock().unwrap() = Some(request.clone());
    let assigned = peer("node-a", services.caller.assignment_id).await;
    let warm = release(&service, &assigned, &request).await.unwrap();
    assert_eq!(wrapped.key_version, v1);
    assert!(release(
        &service,
        &peer("node-b", services.caller.assignment_id).await,
        &request
    )
    .await
    .is_err());
    let wrong_assignment = peer("node-a", Uuid::new_v4()).await;
    assert!(release(&service, &wrong_assignment, &request)
        .await
        .is_err());
    let recipient = KeyReceiver::new(request.clone()).unwrap();
    let sealed = service
        .release(&assigned, recipient.request())
        .await
        .unwrap();
    assert_eq!(sealed.encapsulated_key.len(), 32);
    assert_eq!(sealed.ciphertext.len(), 48);
    assert!(KeyReceiver::new(request.clone())
        .unwrap()
        .open(&sealed)
        .is_err());
    assert_eq!(*recipient.open(&sealed).unwrap(), *warm);
    let mut wrong_purpose = request.clone();
    wrong_purpose.purpose = KeyPurpose::Attach;
    assert!(release(&service, &assigned, &wrong_purpose).await.is_err());
    let mut other_boot = request.clone();
    other_boot.binding.recipient.boot_id = Uuid::new_v4();
    assert!(release(&service, &assigned, &other_boot).await.is_err());

    let mut changes = vec![KeyGrant {
        envelope: swapped,
        ..grant.clone()
    }];
    for change in [
        |disk: &mut DiskKeyBinding| disk.disk_uid = Uuid::new_v4(),
        |disk: &mut DiskKeyBinding| disk.luks_uuid = Uuid::new_v4(),
        |disk: &mut DiskKeyBinding| {
            disk.disk_name = disk.disk_name.replace("sample-project", "other-project")
        },
    ] {
        let mut substituted = grant.clone();
        change(&mut substituted.disk);
        changes.push(substituted);
    }
    for substituted in changes {
        allow(substituted);
        assert!(release(&service, &assigned, &request).await.is_err());
    }
    allow(grant.clone());
    let v2 = kms.create_version(&owner, KEY).await.unwrap();
    kms.update_primary(&owner, KEY, &v2.name).await.unwrap();
    clock.advance(DEK_CACHE_TTL + Duration::from_secs(1));
    let pinned = release(&service, &assigned, &request).await.unwrap();
    assert_eq!(*warm, *pinned);

    let mut policy = iam.get_iam_policy(KEY).await.unwrap();
    policy
        .bindings
        .retain(|binding| binding.role != "kms.key-user");
    iam.set_iam_policy(KEY, policy).await.unwrap();
    assert!(release(&service, &assigned, &request).await.is_err());

    // Disabling the pinned version leaves a warm mapping usable until cache
    // expiry, even though the primary version has moved forward.
    let mut policy = iam.get_iam_policy(KEY).await.unwrap();
    policy.bindings.push(Binding {
        role: "kms.key-user".into(),
        members: vec!["agent:sample-project/storage".parse().unwrap()],
        import_pair: None,
    });
    iam.set_iam_policy(KEY, policy).await.unwrap();
    kms.update_version(&owner, &v1, VersionUpdate::Disabled)
        .await
        .unwrap();
    assert!(release(&service, &assigned, &request).await.is_ok());
    clock.advance(DEK_CACHE_TTL + Duration::from_secs(1));
    assert!(release(&service, &assigned, &request).await.is_err());
}
