use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::SystemTime,
};

use cv_bao::{transit::SecretBytes, BaoError};
use cv_iam::{Binding, IamRepo, Principal, Provenance};
use cv_kms::{Algorithm, Kms, Transit};
use cv_meta::{MemStore, MetaStore};
use serde_json::json;
use uuid::Uuid;

use super::*;

const PROJECT: &str = "sample-project";
const RING: &str = "projects/sample-project/regions/east/kms/key-rings/ring";
const KEY: &str = "projects/sample-project/regions/east/kms/key-rings/ring/keys/key";

struct Wrapped {
    blob: String,
    aad: Vec<u8>,
    dek: Zeroizing<Vec<u8>>,
}

#[derive(Default)]
struct TestTransit {
    wrap: Mutex<Option<Wrapped>>,
    unavailable: AtomicBool,
}

#[async_trait::async_trait]
impl Transit for TestTransit {
    async fn generate(&self, _: &str, _: Algorithm) -> cv_bao::Result<()> {
        Ok(())
    }
    async fn exists(&self, _: &str) -> cv_bao::Result<bool> {
        Ok(false)
    }
    async fn encrypt(&self, _: &str, dek: &[u8], aad: Option<&[u8]>) -> cv_bao::Result<String> {
        let blob = format!("vault:v1:{}", Uuid::new_v4());
        *self.wrap.lock().unwrap() = Some(Wrapped {
            blob: blob.clone(),
            aad: aad.unwrap().to_vec(),
            dek: Zeroizing::new(dek.to_vec()),
        });
        Ok(blob)
    }
    async fn decrypt_dek(
        &self,
        _: &str,
        blob: &str,
        aad: Option<&[u8]>,
        out: &mut Zeroizing<[u8; 32]>,
    ) -> cv_bao::Result<()> {
        if self.unavailable.load(Ordering::Relaxed) {
            return Err(BaoError::Transport);
        }
        let wrap = self.wrap.lock().unwrap();
        let wrap = wrap
            .as_ref()
            .filter(|wrap| wrap.blob == blob && Some(wrap.aad.as_slice()) == aad)
            .ok_or(BaoError::BatchItem)?;
        out.copy_from_slice(&wrap.dek);
        Ok(())
    }
    async fn import(&self, _: &str, _: Algorithm, _: &[u8]) -> cv_bao::Result<()> {
        Err(BaoError::PermissionDenied)
    }
    async fn wrapping_key(&self) -> cv_bao::Result<String> {
        Err(BaoError::PermissionDenied)
    }
    async fn decrypt(&self, _: &str, _: &str, _: Option<&[u8]>) -> cv_bao::Result<SecretBytes> {
        Err(BaoError::PermissionDenied)
    }
    async fn sign(&self, _: &str, _: Algorithm, _: &[u8]) -> cv_bao::Result<String> {
        Err(BaoError::PermissionDenied)
    }
    async fn generate_mac(&self, _: &str, _: &[u8]) -> cv_bao::Result<String> {
        Err(BaoError::PermissionDenied)
    }
    async fn verify_mac(&self, _: &str, _: &[u8], _: &str) -> cv_bao::Result<bool> {
        Err(BaoError::PermissionDenied)
    }
    async fn public_key(&self, _: &str) -> cv_bao::Result<String> {
        Err(BaoError::PermissionDenied)
    }
    async fn trim(&self, _: &str) -> cv_bao::Result<()> {
        Err(BaoError::PermissionDenied)
    }
    async fn discard(&self, _: &str) -> cv_bao::Result<()> {
        Err(BaoError::PermissionDenied)
    }
}

#[tokio::test]
async fn bootstrap_envelope_binds_vm_incarnation_and_cmek_grant() {
    let store: Arc<dyn MetaStore> = Arc::new(MemStore::new());
    let iam = Arc::new(IamRepo::from_shared(store.clone()));
    let owner = Principal::new(
        "user:owner@example.internal".parse().unwrap(),
        vec![],
        Provenance::Native,
    )
    .unwrap();
    iam.create_project(PROJECT).await.unwrap();
    let project = "projects/sample-project";
    let mut policy = iam.get_iam_policy(project).await.unwrap();
    policy.bindings.push(Binding {
        role: "project.owner".into(),
        members: vec![owner.member().clone()],
        import_pair: None,
    });
    iam.set_iam_policy(project, policy).await.unwrap();
    let transit = Arc::new(TestTransit::default());
    let kms = Kms::new(store.clone(), iam.clone(), transit.clone());
    kms.create_key_ring(&owner, RING, Default::default())
        .await
        .unwrap();
    kms.create_key(
        &owner,
        KEY,
        serde_json::from_value(
            json!({"key-id": "key", "purpose": "symmetric-encrypt", "algorithm": "aes256-gcm96"}),
        )
        .unwrap(),
        SystemTime::now(),
    )
    .await
    .unwrap();
    let envelope = Envelope::new(kms.clone());
    let snapshot = GuestSnapshot {
        vm: "projects/sample-project/zones/east-a/vms/worker".into(),
        instance_id: Uuid::from_u128(7),
        zone: "east-a".into(),
        nics: vec![],
        metadata_ip: "169.254.169.254".parse().unwrap(),
    };
    let cmek = KeyRef::Cmek { key: KEY.into() };
    let user_data = b"#cloud-config\nprivate: alice";
    assert!(
        seal_bootstrap(&envelope, &snapshot, cmek.clone(), user_data)
            .await
            .is_err()
    );
    let mut policy = iam.get_iam_policy(KEY).await.unwrap();
    policy.bindings.push(Binding {
        role: "kms.key-user".into(),
        members: vec!["agent:sample-project/compute".parse().unwrap()],
        import_pair: None,
    });
    iam.set_iam_policy(KEY, policy).await.unwrap();
    let mut plan = MutationPlan {
        compares: Vec::new(),
        ops: Vec::new(),
        result: snapshot.instance_metadata(),
    };
    seal_for_intent(&envelope, &snapshot, cmek, user_data, &mut plan)
        .await
        .unwrap();
    let Op::Put { value, .. } = &plan.ops[0] else {
        panic!("expected protected payload")
    };
    let sealed: SealedBootstrap = serde_json::from_slice(value).unwrap();
    assert_eq!(
        open_bootstrap(&envelope, &snapshot, &sealed)
            .await
            .unwrap()
            .as_slice(),
        user_data
    );
    let recreated = GuestSnapshot {
        instance_id: Uuid::from_u128(8),
        ..snapshot.clone()
    };
    assert!(open_bootstrap(&envelope, &recreated, &sealed)
        .await
        .is_err());
    let other_vm = GuestSnapshot {
        vm: "projects/sample-project/zones/east-a/vms/other".into(),
        ..snapshot.clone()
    };
    assert!(open_bootstrap(&envelope, &other_vm, &sealed).await.is_err());
    transit.unavailable.store(true, Ordering::Relaxed);
    assert!(matches!(
        open_bootstrap(&Envelope::new(kms), &snapshot, &sealed).await,
        Err(ApiError::Unavailable(_))
    ));
    let receipt = serde_json::to_string(&plan.result).unwrap();
    assert!(!receipt.contains("private: alice"));
    assert!(!receipt.contains("ciphertext"));
    assert!(!format!("{sealed:?}").contains(&sealed.wrapped_dek.ciphertext));
    let mut policy = iam.get_iam_policy(KEY).await.unwrap();
    policy.bindings.clear();
    iam.set_iam_policy(KEY, policy).await.unwrap();
    assert!(
        !store
            .txn(plan.compares, plan.ops, vec![])
            .await
            .unwrap()
            .succeeded
    );
    assert!(store
        .get(&bootstrap_key(&snapshot))
        .await
        .unwrap()
        .is_none());
    assert!(open_bootstrap(&envelope, &snapshot, &sealed).await.is_err());
}
