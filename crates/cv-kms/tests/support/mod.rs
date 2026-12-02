use std::sync::Arc;

use cv_iam::{Binding, IamRepo, ImportPair, Principal, Provenance};
use cv_kms::{CreateKey, Kms, Transit};
use cv_meta::{ManualClock, MemStore, MetaStore};
use serde_json::json;

pub const PROJECT: &str = "sample-project";
pub const PROJECT_NAME: &str = "projects/sample-project";
pub const RING: &str = "projects/sample-project/regions/east/kms/key-rings/ring";
pub const KEY: &str = "projects/sample-project/regions/east/kms/key-rings/ring/keys/key";
pub const V1: &str = "projects/sample-project/regions/east/kms/key-rings/ring/keys/key/versions/1";
pub const JOB: &str = "projects/sample-project/regions/east/kms/import-jobs/job";

pub struct Fixture {
    pub kms: Kms,
    pub store: Arc<dyn MetaStore>,
    pub iam: Arc<IamRepo<dyn MetaStore>>,
    pub owner: Principal,
}

impl Fixture {
    pub async fn new(transit: Arc<dyn Transit>, clock: ManualClock) -> Self {
        let store: Arc<dyn MetaStore> = Arc::new(MemStore::with_clock(clock.clone()));
        let iam = Arc::new(IamRepo::from_shared(store.clone()));
        let owner = user("owner");
        iam.create_project(PROJECT).await.unwrap();
        let kms = Kms::new(store.clone(), iam.clone(), transit).with_clock(Arc::new(clock));
        let fixture = Self {
            kms,
            store,
            iam,
            owner,
        };
        fixture
            .grant(PROJECT_NAME, "project.owner", &fixture.owner, None)
            .await;
        fixture
    }

    pub async fn grant(
        &self,
        scope: &str,
        role: &str,
        user: &Principal,
        import_pair: Option<ImportPair>,
    ) {
        let mut policy = self.iam.get_iam_policy(scope).await.unwrap();
        policy.bindings.push(Binding {
            role: role.into(),
            members: vec![user.member().clone()],
            import_pair,
        });
        self.iam.set_iam_policy(scope, policy).await.unwrap();
    }
}

pub fn user(name: &str) -> Principal {
    Principal::new(
        format!("user:{name}@example.internal").parse().unwrap(),
        vec![],
        Provenance::Native,
    )
    .unwrap()
}

pub fn symmetric() -> CreateKey {
    serde_json::from_value(
        json!({"key-id": "key", "purpose": "symmetric-encrypt", "algorithm": "aes256-gcm96"}),
    )
    .unwrap()
}

pub fn pair() -> ImportPair {
    ImportPair {
        job: JOB.into(),
        key: KEY.into(),
    }
}
