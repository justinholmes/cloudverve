use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cv_meta::{MemStore, MetaError, MetaStore};

use crate::{
    test_permissions, Binding, IamError, IamRepo, Member, Policy, Principal, Provenance, RepoError,
};

const PROJECT: &str = "sample-project";
const RESOURCE: &str = "projects/sample-project";
const ACCOUNT: &str = "worker@sample-project.iam.cloudverve.internal";
const ACCOUNT_RESOURCE: &str =
    "projects/sample-project/serviceAccounts/worker@sample-project.iam.cloudverve.internal";

async fn project_repo() -> IamRepo<MemStore> {
    let repo = IamRepo::new(MemStore::new());
    repo.create_project(PROJECT).await.unwrap();
    repo
}

async fn account_repo() -> IamRepo<MemStore> {
    let repo = project_repo().await;
    repo.create_service_account(PROJECT, "worker")
        .await
        .unwrap();
    repo
}

fn viewer_policy(etag: String, member: Member) -> Policy {
    Policy {
        etag,
        version: Policy::VERSION,
        bindings: vec![Binding {
            role: "roles/viewer".into(),
            members: vec![member],
        }],
    }
}

async fn claimed_account(repo: &IamRepo<MemStore>) -> Principal {
    let account = repo.get_service_account(ACCOUNT).await.unwrap();
    Principal::new(
        Member::ServiceAccount {
            email: account.email,
            uid: Some(account.uid),
        },
        vec![],
        Provenance::Native,
    )
    .unwrap()
}

#[tokio::test]
async fn set_policy_stale_etag_rejected() {
    let repo = project_repo().await;
    let initial = repo.get_iam_policy(RESOURCE).await.unwrap();
    assert_eq!(initial.etag, URL_SAFE_NO_PAD.encode(0_u64.to_be_bytes()));

    let left = viewer_policy(
        initial.etag.clone(),
        "user: Alice@Example.Internal ".parse().unwrap(),
    );
    let right = viewer_policy(initial.etag, "user:bob@example.internal".parse().unwrap());
    let (left, right) = tokio::join!(
        repo.set_iam_policy(RESOURCE, left),
        repo.set_iam_policy(RESOURCE, right),
    );
    let (saved, rejected) = match (left, right) {
        (Ok(saved), Err(rejected)) | (Err(rejected), Ok(saved)) => (saved, rejected),
        results => panic!("expected one policy write to win, got {results:?}"),
    };
    assert!(matches!(rejected, RepoError::Aborted(_)));
    assert_eq!(repo.get_iam_policy(RESOURCE).await.unwrap(), saved);
}

#[tokio::test]
async fn recreated_service_account_does_not_inherit() {
    let repo = account_repo().await;
    let source = repo.get_service_account(ACCOUNT).await.unwrap();
    let initial = repo.get_iam_policy(RESOURCE).await.unwrap();
    let saved = repo
        .set_iam_policy(
            RESOURCE,
            viewer_policy(
                initial.etag,
                Member::ServiceAccount {
                    email: ACCOUNT.to_ascii_uppercase(),
                    uid: None,
                },
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        saved.bindings[0].members[0].to_string(),
        format!("serviceAccount:{ACCOUNT}?uid={}", source.uid)
    );

    let (old_key, old_secret) = repo.create_access_key(ACCOUNT).await.unwrap();
    let old_principal = repo.verify_access_key(&old_key, &old_secret).await.unwrap();
    let wanted = ["storage.objects.get"];
    assert!(test_permissions(&old_principal, &[&saved], &wanted).contains(wanted[0]));

    repo.delete_service_account(ACCOUNT).await.unwrap();
    let replacement = repo
        .create_service_account(PROJECT, "worker")
        .await
        .unwrap();
    assert_ne!(source.uid, replacement.uid);
    let policy = repo.get_iam_policy(RESOURCE).await.unwrap();
    assert_eq!(policy.etag, saved.etag);
    assert_eq!(
        policy.bindings[0].members[0].to_string(),
        format!("deleted:serviceAccount:{ACCOUNT}?uid={}", source.uid)
    );
    assert!(test_permissions(&old_principal, &[&policy], &wanted).is_empty());
    assert!(matches!(
        repo.set_iam_policy(RESOURCE, saved).await,
        Err(IamError::InvalidArgument(message)) if message == "invalid member"
    ));
    assert_eq!(
        repo.set_iam_policy(RESOURCE, policy.clone())
            .await
            .unwrap()
            .bindings,
        policy.bindings
    );
    assert!(matches!(
        repo.verify_access_key(&old_key, &old_secret).await,
        Err(RepoError::Unauthenticated)
    ));
    let (new_key, new_secret) = repo.create_access_key(ACCOUNT).await.unwrap();
    let new_principal = repo.verify_access_key(&new_key, &new_secret).await.unwrap();
    assert!(test_permissions(&new_principal, &[&policy], &wanted).is_empty());
}

#[tokio::test]
async fn project_id_never_reused() {
    let repo = project_repo().await;
    assert_eq!(repo.get_project(PROJECT).await.unwrap().id, PROJECT);
    assert!(matches!(
        repo.create_project(PROJECT).await,
        Err(RepoError::AlreadyExists(_))
    ));
    repo.delete_project(PROJECT).await.unwrap();
    assert!(matches!(
        repo.get_project(PROJECT).await,
        Err(RepoError::NotFound(_))
    ));
    assert!(matches!(
        repo.create_project(PROJECT).await,
        Err(RepoError::AlreadyExists(_))
    ));
    assert!(repo
        .store
        .get(b"/iam/project-tombstones/sample-project")
        .await
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn access_key_secret_hashed_and_verified_constant_time() {
    let repo = account_repo().await;
    let account = repo.get_service_account(ACCOUNT).await.unwrap();
    let (key, secret) = repo.create_access_key(ACCOUNT).await.unwrap();
    let id = key.strip_prefix("CVK").unwrap();
    assert_eq!(id.len(), 20);
    assert!(id
        .bytes()
        .all(|byte| byte.is_ascii_uppercase() || (b'2'..=b'7').contains(&byte)));
    assert_eq!(secret.len(), 40);

    let (entries, _) = repo.store.range(b"/iam/", 100).await.unwrap();
    for entry in &entries {
        assert!(!entry
            .value
            .windows(secret.len())
            .any(|bytes| bytes == secret.as_bytes()));
    }
    let entry = entries
        .iter()
        .find(|entry| entry.key == format!("/iam/access-keys/{key}").as_bytes())
        .unwrap();
    let stored: serde_json::Value = serde_json::from_slice(&entry.value).unwrap();
    assert!(stored["secret_hash"]
        .as_str()
        .unwrap()
        .starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
    let principal = repo.verify_access_key(&key, &secret).await.unwrap();
    assert_eq!(principal.provenance(), &Provenance::Native);
    assert_eq!(
        principal.member(),
        &Member::ServiceAccount {
            email: ACCOUNT.into(),
            uid: Some(account.uid)
        }
    );
    for (key, candidate) in [
        (key.as_str(), "0123456789012345678901234567890123456789"),
        ("CVKABCDEFGHIJKLMNOPQRST", secret.as_str()),
        (
            "CVKABCDEFGHIJKLMNOPQRST",
            "fixed dummy access key verification data",
        ),
    ] {
        assert!(matches!(
            repo.verify_access_key(key, candidate).await,
            Err(RepoError::Unauthenticated)
        ));
    }
}

#[tokio::test]
async fn max_ten_keys() {
    let repo = account_repo().await;
    let mut keys = Vec::new();
    for _ in 0..9 {
        keys.push(repo.create_access_key(ACCOUNT).await.unwrap().0);
    }
    let (left, right) = tokio::join!(
        repo.create_access_key(ACCOUNT),
        repo.create_access_key(ACCOUNT)
    );
    assert!(matches!(
        (left, right),
        (Ok(_), Err(RepoError::ResourceExhausted(_)))
            | (Err(RepoError::ResourceExhausted(_)), Ok(_))
    ));
    repo.delete_access_key(&keys[0]).await.unwrap();
    repo.create_access_key(ACCOUNT).await.unwrap();
}

#[tokio::test]
async fn deleted_key_rejected() {
    let repo = account_repo().await;
    let (key, secret) = repo.create_access_key(ACCOUNT).await.unwrap();
    repo.verify_access_key(&key, &secret).await.unwrap();
    repo.delete_access_key(&key).await.unwrap();
    assert!(matches!(
        repo.verify_access_key(&key, &secret).await,
        Err(RepoError::Unauthenticated)
    ));
    assert!(repo
        .store
        .get(format!("/iam/access-keys/{key}").as_bytes())
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn disable_and_enable_service_account() {
    let repo = account_repo().await;
    let (key, secret) = repo.create_access_key(ACCOUNT).await.unwrap();
    assert!(
        repo.disable_service_account(ACCOUNT)
            .await
            .unwrap()
            .disabled
    );
    assert!(matches!(
        repo.verify_access_key(&key, &secret).await,
        Err(RepoError::Unauthenticated)
    ));
    assert!(!repo.enable_service_account(ACCOUNT).await.unwrap().disabled);
    repo.verify_access_key(&key, &secret).await.unwrap();
}

#[tokio::test]
async fn unknown_account_rejected_but_explicit_tombstone_accepted() {
    let repo = project_repo().await;
    let resource = "projects/sample-project/zones/zone-a/instances/vm-a";
    let initial = repo.get_iam_policy(resource).await.unwrap();
    let member: Member = format!("serviceAccount:{ACCOUNT}").parse().unwrap();
    assert!(matches!(
        repo.set_iam_policy(resource, viewer_policy(initial.etag.clone(), member))
            .await,
        Err(IamError::InvalidArgument(message)) if message == "invalid member"
    ));
    let tombstone: Member = format!("deleted:serviceAccount:{ACCOUNT}?uid=old")
        .parse()
        .unwrap();
    let saved = repo
        .set_iam_policy(resource, viewer_policy(initial.etag, tombstone.clone()))
        .await
        .unwrap();
    assert_eq!(repo.get_iam_policy(resource).await.unwrap(), saved);
    assert_eq!(saved.bindings[0].members, vec![tombstone]);
    assert!(repo
        .get_iam_policy(RESOURCE)
        .await
        .unwrap()
        .bindings
        .is_empty());
}

#[tokio::test]
async fn project_deletion_revokes_account_and_key_access() {
    let repo = account_repo().await;
    let related_project = "related-project";
    let related_resource = "projects/related-project";
    repo.create_project(related_project).await.unwrap();
    let policy = repo.get_iam_policy(related_resource).await.unwrap();
    repo.set_iam_policy(
        related_resource,
        viewer_policy(
            policy.etag,
            format!("serviceAccount:{ACCOUNT}").parse().unwrap(),
        ),
    )
    .await
    .unwrap();
    let (key, secret) = repo.create_access_key(ACCOUNT).await.unwrap();
    let claimed = repo.verify_access_key(&key, &secret).await.unwrap();
    repo.delete_project(PROJECT).await.unwrap();
    assert!(matches!(
        repo.get_iam_policy(RESOURCE).await,
        Err(RepoError::NotFound(_))
    ));
    assert!(matches!(
        repo.get_service_account(ACCOUNT).await,
        Err(RepoError::NotFound(_))
    ));
    assert!(matches!(
        repo.verify_access_key(&key, &secret).await,
        Err(RepoError::Unauthenticated)
    ));
    assert!(matches!(
        repo.resolve_live_principal(&claimed).await,
        Err(IamError::Unauthenticated)
    ));
    let policy = repo.get_iam_policy(related_resource).await.unwrap();
    assert!(matches!(policy.bindings[0].members[0], Member::Deleted(_)));
}

#[tokio::test]
async fn recreated_account_does_not_inherit_resource_policy() {
    let repo = account_repo().await;
    let original = repo.get_service_account(ACCOUNT).await.unwrap();
    let caller = Principal::new(
        "user:alice@example.internal".parse().unwrap(),
        vec![],
        Provenance::Native,
    )
    .unwrap();
    let mut policy = repo.get_iam_policy(ACCOUNT_RESOURCE).await.unwrap();
    policy.bindings.push(Binding {
        role: "roles/iam.serviceAccountTokenCreator".into(),
        members: vec![caller.member().clone()],
    });
    let saved = repo.set_iam_policy(ACCOUNT_RESOURCE, policy).await.unwrap();
    let wanted = ["iam.serviceAccounts.getAccessToken"];
    let attached = repo.get_iam_policy(ACCOUNT_RESOURCE).await.unwrap();
    assert!(test_permissions(&caller, &[&attached], &wanted).contains(wanted[0]));
    let uid_key = format!("/iam/policies/serviceAccount/{}", original.uid).into_bytes();
    let stored = repo.store.get(&uid_key).await.unwrap().unwrap();

    // Records written before policies were scoped to UIDs have no proven target.
    let legacy_key = format!("/iam/policies/{ACCOUNT_RESOURCE}").into_bytes();
    repo.store
        .put(legacy_key, stored.value, None)
        .await
        .unwrap();

    repo.delete_service_account(ACCOUNT).await.unwrap();
    assert!(repo.store.get(&uid_key).await.unwrap().is_none());
    assert!(matches!(
        repo.get_iam_policy(ACCOUNT_RESOURCE).await,
        Err(IamError::NotFound(_))
    ));
    let replacement = repo
        .create_service_account(PROJECT, "worker")
        .await
        .unwrap();
    assert_ne!(replacement.uid, original.uid);
    let attached = repo.get_iam_policy(ACCOUNT_RESOURCE).await.unwrap();
    assert!(attached.bindings.is_empty());
    assert!(test_permissions(&caller, &[&attached], &wanted).is_empty());
    assert!(matches!(
        repo.set_iam_policy(ACCOUNT_RESOURCE, saved).await,
        Err(IamError::Aborted(_))
    ));
}

#[tokio::test]
async fn disabled_account_principal_rejected() {
    let repo = account_repo().await;
    let claimed = claimed_account(&repo).await;
    assert_eq!(
        repo.resolve_live_principal(&claimed).await.unwrap(),
        claimed
    );
    repo.disable_service_account(ACCOUNT).await.unwrap();
    assert!(matches!(
        repo.resolve_live_principal(&claimed).await,
        Err(IamError::Unauthenticated)
    ));
    repo.enable_service_account(ACCOUNT).await.unwrap();
    assert_eq!(
        repo.resolve_live_principal(&claimed).await.unwrap(),
        claimed
    );
}

#[tokio::test]
async fn deleted_account_principal_rejected() {
    let repo = account_repo().await;
    let claimed = claimed_account(&repo).await;
    repo.delete_service_account(ACCOUNT).await.unwrap();
    assert!(matches!(
        repo.resolve_live_principal(&claimed).await,
        Err(IamError::Unauthenticated)
    ));
    repo.create_service_account(PROJECT, "worker")
        .await
        .unwrap();
    assert!(matches!(
        repo.resolve_live_principal(&claimed).await,
        Err(IamError::Unauthenticated)
    ));
}

#[tokio::test]
async fn deleted_project_workload_identity_rejected() {
    let repo = project_repo().await;
    let claimed = Principal::new(
        format!("principal://iam.cloudverve/workloadIdentity/{PROJECT}/builder")
            .parse()
            .unwrap(),
        vec![],
        Provenance::Federated {
            issuer: "https://issuer.example.internal".into(),
        },
    )
    .unwrap();
    assert_eq!(
        repo.resolve_live_principal(&claimed).await.unwrap(),
        claimed
    );
    repo.delete_project(PROJECT).await.unwrap();
    assert!(matches!(
        repo.resolve_live_principal(&claimed).await,
        Err(IamError::Unauthenticated)
    ));
}

#[test]
fn backend_errors_hide_details() {
    let unavailable = IamError::from(MetaError::NotLeader {
        leader: Some("meta.example.internal:1234".into()),
    });
    let internal = IamError::from(MetaError::Storage("sensitive backend details".into()));
    assert!(matches!(unavailable, IamError::Unavailable));
    assert!(matches!(internal, IamError::Internal));
    assert_eq!(
        unavailable.to_string(),
        "IAM storage is temporarily unavailable"
    );
    assert_eq!(internal.to_string(), "IAM operation failed");
}
