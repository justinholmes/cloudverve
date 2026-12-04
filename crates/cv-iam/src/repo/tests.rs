mod networking;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cv_meta::{MemStore, MetaError, MetaStore};

use crate::{test_permissions, Binding, IamError, IamRepo, Member, Policy, Principal, Provenance};

const PROJECT: &str = "sample-project";
const RESOURCE: &str = "projects/sample-project";
const ACCOUNT: &str = "sample-project/worker";
const ACCOUNT_RESOURCE: &str = "projects/sample-project/service-accounts/worker";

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
            role: "project.viewer".into(),
            members: vec![member],
            import_pair: None,
        }],
    }
}

async fn claimed_account(repo: &IamRepo<MemStore>) -> Principal {
    let account = repo.get_service_account(ACCOUNT).await.unwrap();
    Principal::new(
        Member::ServiceAccount {
            account: account.id(),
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
    assert!(matches!(rejected, IamError::Aborted(_)));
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
                    account: ACCOUNT.into(),
                    uid: None,
                },
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        saved.bindings[0].members[0].to_string(),
        format!("sa:{ACCOUNT}#{}", source.uid)
    );

    let (old_key, old_secret) = repo.create_access_key(ACCOUNT).await.unwrap();
    let old_principal = repo.verify_access_key(&old_key, &old_secret).await.unwrap();
    let wanted = ["storage:objects.get"];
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
        format!("deleted:sa:{ACCOUNT}#{}", source.uid)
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
        Err(IamError::Unauthenticated)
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
        Err(IamError::AlreadyExists(_))
    ));
    repo.delete_project(PROJECT).await.unwrap();
    assert!(matches!(
        repo.get_project(PROJECT).await,
        Err(IamError::NotFound(_))
    ));
    assert!(matches!(
        repo.create_project(PROJECT).await,
        Err(IamError::AlreadyExists(_))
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
    let id = key.strip_prefix("cvk").unwrap();
    assert_eq!(id.len(), 20);
    assert!(id
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte)));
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
            account: ACCOUNT.into(),
            uid: Some(account.uid)
        }
    );
    for (key, candidate) in [
        (key.as_str(), "0123456789012345678901234567890123456789"),
        ("cvkabcdefghijklmnopqrst", secret.as_str()),
        (
            "cvkabcdefghijklmnopqrst",
            "fixed dummy access key verification data",
        ),
    ] {
        assert!(matches!(
            repo.verify_access_key(key, candidate).await,
            Err(IamError::Unauthenticated)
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
        (Ok(_), Err(IamError::ResourceExhausted(_))) | (Err(IamError::ResourceExhausted(_)), Ok(_))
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
        Err(IamError::Unauthenticated)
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
        Err(IamError::Unauthenticated)
    ));
    assert!(!repo.enable_service_account(ACCOUNT).await.unwrap().disabled);
    repo.verify_access_key(&key, &secret).await.unwrap();
}

#[tokio::test]
async fn unknown_account_rejected_but_explicit_tombstone_accepted() {
    let repo = project_repo().await;
    let resource = "projects/sample-project/zones/zone-a/vms/vm-a";
    let mut policy = repo.get_iam_policy(resource).await.unwrap();
    policy
        .bindings
        .push(binding("compute.viewer", &format!("sa:{ACCOUNT}")));
    assert!(matches!(
        repo.set_iam_policy(resource, policy.clone()).await,
        Err(IamError::InvalidArgument(message)) if message == "invalid member"
    ));
    let tombstone: Member = format!("deleted:sa:{ACCOUNT}#00000000-0000-4000-8000-000000000001")
        .parse()
        .unwrap();
    policy.bindings[0].members = vec![tombstone.clone()];
    let saved = repo.set_iam_policy(resource, policy).await.unwrap();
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
        viewer_policy(policy.etag, format!("sa:{ACCOUNT}").parse().unwrap()),
    )
    .await
    .unwrap();
    let (key, secret) = repo.create_access_key(ACCOUNT).await.unwrap();
    let claimed = repo.verify_access_key(&key, &secret).await.unwrap();
    repo.delete_project(PROJECT).await.unwrap();
    assert!(matches!(
        repo.get_iam_policy(RESOURCE).await,
        Err(IamError::NotFound(_))
    ));
    assert!(matches!(
        repo.get_service_account(ACCOUNT).await,
        Err(IamError::NotFound(_))
    ));
    assert!(matches!(
        repo.verify_access_key(&key, &secret).await,
        Err(IamError::Unauthenticated)
    ));
    assert!(matches!(
        repo.resolve_live_principal(&claimed).await,
        Err(IamError::Unauthenticated)
    ));
    let policy = repo.get_iam_policy(related_resource).await.unwrap();
    assert!(matches!(
        policy.bindings[0].members[0],
        Member::Deleted { .. }
    ));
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
        role: "iam.sa-token-creator".into(),
        members: vec![caller.member().clone()],
        import_pair: None,
    });
    let saved = repo.set_iam_policy(ACCOUNT_RESOURCE, policy).await.unwrap();
    let wanted = ["iam:service-accounts.mint-access-token"];
    let attached = repo.get_iam_policy(ACCOUNT_RESOURCE).await.unwrap();
    assert!(test_permissions(&caller, &[&attached], &wanted).contains(wanted[0]));
    let uid_key = format!("/iam/service-account-policies/{}", original.uid).into_bytes();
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
        format!("workload:{PROJECT}/builder").parse().unwrap(),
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

fn binding(role: &str, member: &str) -> Binding {
    Binding {
        role: role.into(),
        members: vec![member.parse().unwrap()],
        import_pair: None,
    }
}

fn identity(member: &str, groups: Vec<String>) -> Principal {
    Principal::new(member.parse().unwrap(), groups, Provenance::Native).unwrap()
}

#[tokio::test]
async fn delegation_requires_the_service_policy_permission_at_the_grant_scope() {
    let repo = account_repo().await;
    let caller = identity("user:alice@example.internal", vec![]);
    let vm = "projects/sample-project/zones/east/vms/worker";
    let secret = "projects/sample-project/secrets/export-key";
    let recipient = "user:bob@example.internal";
    let mut project = repo.get_iam_policy(RESOURCE).await.unwrap();
    project.bindings = [
        "iam.policy-admin",
        "iam.sa-admin",
        "compute.vm-admin",
        "secrets.admin",
    ]
    .map(|role| binding(role, "user:alice@example.internal"))
    .into();
    repo.set_iam_policy(RESOURCE, project).await.unwrap();

    for (target, role) in [
        (ACCOUNT_RESOURCE, "iam.sa-token-creator"),
        (vm, "compute.tunnel-user"),
        (secret, "secrets.accessor"),
        (RESOURCE, "iam.sa-token-creator"),
        (RESOURCE, "compute.tunnel-user"),
        (RESOURCE, "secrets.accessor"),
        (RESOURCE, "project.owner"),
    ] {
        let mut policy = repo.get_iam_policy(target).await.unwrap();
        policy.bindings.push(binding(role, recipient));
        assert!(
            matches!(
                repo.plan_policy_write(&caller, target, policy).await,
                Err(IamError::PermissionDenied(_))
            ),
            "{target} {role}"
        );
    }
    let parsed_secret = crate::ResourceName::parse(secret).unwrap();
    let wanted = ["secrets:versions.access", "secrets:versions.add"];
    let grants = repo
        .authorize(&caller, parsed_secret, &wanted, Default::default())
        .await
        .unwrap()
        .0;
    assert_eq!(
        grants.into_iter().collect::<Vec<_>>(),
        ["secrets:versions.add"]
    );

    let mut project = repo.get_iam_policy(RESOURCE).await.unwrap();
    project.bindings.extend(
        [
            "iam.sa-policy-admin",
            "compute.admin",
            "secrets.policy-admin",
            "iam.sa-token-creator",
            "compute.tunnel-user",
            "secrets.accessor",
            "project.owner",
        ]
        .map(|role| binding(role, "user:alice@example.internal")),
    );
    repo.set_iam_policy(RESOURCE, project).await.unwrap();
    for (target, role) in [
        (ACCOUNT_RESOURCE, "iam.sa-token-creator"),
        (vm, "compute.tunnel-user"),
        (secret, "secrets.accessor"),
        (RESOURCE, "project.owner"),
    ] {
        let mut policy = repo.get_iam_policy(target).await.unwrap();
        policy.bindings.push(binding(role, recipient));
        assert!(
            repo.plan_policy_write(&caller, target, policy)
                .await
                .is_ok(),
            "{target} {role}"
        );
    }
}

#[tokio::test]
async fn policy_replacement_cannot_add_perms_through_groups_or_assumable_accounts() {
    let repo = account_repo().await;
    let caller = identity(
        "user:alice@example.internal",
        vec!["operators@example.internal".into()],
    );
    let mut project = repo.get_iam_policy(RESOURCE).await.unwrap();
    project.bindings = [
        "iam.policy-admin",
        "secrets.policy-admin",
        "iam.sa-user",
        "iam.sa-admin",
    ]
    .map(|role| binding(role, "group:operators@example.internal"))
    .into();
    repo.set_iam_policy(RESOURCE, project).await.unwrap();
    repo.disable_service_account(ACCOUNT).await.unwrap();

    for member in [
        "user:alice@example.internal",
        "group:operators@example.internal",
        "authenticated",
        "sa:sample-project/worker",
    ] {
        let mut policy = repo.get_iam_policy(RESOURCE).await.unwrap();
        policy.bindings.push(binding("secrets.accessor", member));
        assert!(
            matches!(
                repo.plan_policy_write(&caller, RESOURCE, policy).await,
                Err(IamError::PermissionDenied(_))
            ),
            "{member}"
        );
    }
}

#[tokio::test]
async fn project_owner_needs_explicit_secret_payload_access() {
    use crate::ResourceName;
    let repo = project_repo().await;
    let principal = identity("user:alice@example.internal", vec![]);
    let mut project = repo.get_iam_policy(RESOURCE).await.unwrap();
    project
        .bindings
        .push(binding("project.owner", "user:alice@example.internal"));
    repo.set_iam_policy(RESOURCE, project).await.unwrap();
    let secret = "projects/sample-project/secrets/credentials";
    let name = ResourceName::parse(secret).unwrap();
    let wanted = ["secrets:versions.access"];
    assert!(repo
        .authorize(&principal, name, &wanted, Default::default())
        .await
        .unwrap()
        .0
        .is_empty());
    let mut policy = repo.get_iam_policy(secret).await.unwrap();
    policy
        .bindings
        .push(binding("secrets.accessor", "user:alice@example.internal"));
    assert!(matches!(
        repo.plan_policy_write(&principal, secret, policy).await,
        Err(IamError::PermissionDenied(_))
    ));
}

#[tokio::test]
async fn role_scope_is_checked_against_the_resource_template() {
    let repo = account_repo().await;
    create_disk_policy_fixture(
        &repo,
        "projects/sample-project/zones/local/disks/data",
        uuid::Uuid::from_u128(1),
    )
    .await;
    for (target, role) in [
        (RESOURCE, "org.admin"),
        (ACCOUNT_RESOURCE, "project.viewer"),
        (
            "projects/sample-project/zones/local/disks/data",
            "compute.vm-admin",
        ),
        (
            "projects/sample-project/secrets/data",
            "secrets.accessor-unknown",
        ),
        ("projects/sample-project/buckets/data", "secrets.accessor"),
    ] {
        let mut policy = repo.get_iam_policy(target).await.unwrap();
        policy
            .bindings
            .push(binding(role, "user:alice@example.internal"));
        assert!(
            matches!(
                repo.set_iam_policy(target, policy).await,
                Err(IamError::InvalidArgument(_))
            ),
            "{target} {role}"
        );
    }
}

#[tokio::test]
async fn node_operator_permissions_require_an_org_node_role() {
    use crate::{ResourceName, ORGANIZATION_ROOT};

    let actions = [
        "org:nodes.get",
        "org:nodes.list",
        "org:nodes.cordon",
        "org:nodes.drain",
        "org:nodes.delete",
    ];
    let repo = IamRepo::new(MemStore::new());
    let bootstrap = repo
        .plan_bootstrap_owner(PROJECT, "admin", false, false)
        .await
        .unwrap();
    repo.commit(bootstrap, IamError::Internal).await.unwrap();
    let owner = "user:owner@example.internal";
    let viewer = "user:viewer@example.internal";
    let admin = "user:admin@example.internal";

    let mut root = repo.get_iam_policy(ORGANIZATION_ROOT).await.unwrap();
    root.bindings.extend([
        binding("org.node-viewer", viewer),
        binding("org.node-admin", admin),
    ]);
    repo.set_iam_policy(ORGANIZATION_ROOT, root).await.unwrap();
    let mut project = repo.get_iam_policy(RESOURCE).await.unwrap();
    project.bindings.push(binding("project.owner", owner));
    repo.set_iam_policy(RESOURCE, project).await.unwrap();

    let org = ResourceName::parse(ORGANIZATION_ROOT).unwrap();
    for (member, expected) in [(viewer, &actions[..2]), (admin, &actions[..]), (owner, &[])] {
        let (granted, _) = repo
            .authorize(&identity(member, vec![]), org, &actions, Default::default())
            .await
            .unwrap();
        assert_eq!(
            granted,
            expected.iter().map(|action| (*action).into()).collect()
        );
    }

    for target in [RESOURCE, "projects/sample-project/zones/zone-a/vms/worker"] {
        for role in ["org.node-viewer", "org.node-admin"] {
            let mut policy = repo.get_iam_policy(target).await.unwrap();
            policy.bindings.push(binding(role, owner));
            assert!(matches!(
                repo.set_iam_policy(target, policy).await,
                Err(IamError::InvalidArgument(_))
            ));
        }
        let (granted, _) = repo
            .authorize(
                &identity(admin, vec![]),
                ResourceName::parse(target).unwrap(),
                &actions,
                Default::default(),
            )
            .await
            .unwrap();
        assert!(granted.is_empty());
    }
}

#[tokio::test]
async fn vm_attachment_requires_the_vm_disk_and_network_grants() {
    use crate::{repo::disk_record_key, resource::network_key, ResourceName};
    use cv_meta::Compare;
    let repo = project_repo().await;
    let principal = identity("user:alice@example.internal", vec![]);
    let vm = ResourceName::parse("projects/sample-project/zones/east/vms/worker").unwrap();
    let disk = ResourceName::parse("projects/sample-project/zones/east/disks/data").unwrap();
    create_disk_policy_fixture(&repo, disk.as_str(), uuid::Uuid::from_u128(1)).await;
    let project = ResourceName::parse(RESOURCE).unwrap();
    let network = networking::stored_network(&repo, networking::NETWORK).await;
    for target in [vm, disk, project] {
        assert!(matches!(
            repo.authorize_vm_attachments(&principal, vm, false, &[disk], &[network])
                .await,
            Err(IamError::PermissionDenied(_))
        ));
        let mut policy = repo.get_iam_policy(target.as_str()).await.unwrap();
        let role = if target == vm {
            "compute.vm-admin"
        } else if target == disk {
            "compute.admin"
        } else {
            "compute.network-admin"
        };
        policy
            .bindings
            .push(binding(role, "user:alice@example.internal"));
        repo.set_iam_policy(target.as_str(), policy).await.unwrap();
    }
    let fences = repo
        .authorize_vm_attachments(&principal, vm, false, &[disk], &[network])
        .await
        .unwrap();
    for key in [
        disk_record_key(disk).unwrap(),
        network_key(network).unwrap(),
    ] {
        let entry = repo.store.get(&key).await.unwrap().unwrap();
        assert!(fences.contains(&Compare::ModRevision(key, entry.mod_revision)));
    }
    // Creating a VM checks its collection parent, even for a preselected VM name.
    assert!(matches!(
        repo.authorize_vm_attachments(&principal, vm, true, &[disk], &[network])
            .await,
        Err(IamError::PermissionDenied(_))
    ));
}

#[tokio::test]
async fn bucket_reservation_pins_ownership_and_upload_identity() {
    use crate::{BucketNamespace, ResourceName, UploadAction};
    let repo = project_repo().await;
    repo.create_project("second-project").await.unwrap();
    let alice = identity("user:alice@example.internal", vec![]);
    let bob = identity("user:bob@example.internal", vec![]);
    for project in [RESOURCE, "projects/second-project"] {
        let mut policy = repo.get_iam_policy(project).await.unwrap();
        policy
            .bindings
            .push(binding("storage.admin", "user:alice@example.internal"));
        repo.set_iam_policy(project, policy).await.unwrap();
    }
    let bucket = "tenant-bucket";
    let name = ResourceName::parse("projects/sample-project/buckets/tenant-bucket").unwrap();
    let other = ResourceName::parse("projects/second-project/buckets/tenant-bucket").unwrap();
    let global = BucketNamespace::Global;
    let plan = repo
        .plan_reserve_bucket(&alice, global, name)
        .await
        .unwrap();
    let collision = repo
        .plan_reserve_bucket(&alice, global, other)
        .await
        .unwrap();
    let conflict = || IamError::AlreadyExists("bucket reserved".into());
    assert_eq!(
        repo.commit(plan, conflict()).await.unwrap().0.project,
        PROJECT
    );
    assert!(matches!(
        repo.commit(collision, conflict()).await,
        Err(IamError::AlreadyExists(_))
    ));

    let mut policy = repo.get_iam_policy(name.as_str()).await.unwrap();
    policy.bindings.push(binding(
        "storage.object-writer",
        "user:bob@example.internal",
    ));
    repo.set_iam_policy(name.as_str(), policy).await.unwrap();
    let upload = repo
        .plan_start_upload(&bob, global, bucket, "path/object", "upload-1")
        .await
        .unwrap();
    assert_eq!(
        repo.commit(upload, conflict()).await.unwrap().0.initiator,
        bob.stable_identity()
    );
    assert!(repo
        .authorize_upload(
            &bob,
            global,
            bucket,
            "path/object",
            "upload-1",
            UploadAction::ListParts
        )
        .await
        .is_ok());
    assert!(repo
        .authorize_upload(
            &alice,
            global,
            bucket,
            "path/object",
            "upload-1",
            UploadAction::Abort
        )
        .await
        .is_ok());
    assert!(matches!(
        repo.authorize_upload(
            &alice,
            global,
            bucket,
            "wrong/destination",
            "upload-1",
            UploadAction::Complete
        )
        .await,
        Err(IamError::PermissionDenied(_))
    ));

    let mut policy = repo.get_iam_policy(name.as_str()).await.unwrap();
    policy.bindings.clear();
    repo.set_iam_policy(name.as_str(), policy).await.unwrap();
    let mut unrelated = repo.get_iam_policy(other.as_str()).await.unwrap();
    unrelated.bindings.push(binding(
        "storage.object-writer",
        "user:bob@example.internal",
    ));
    repo.set_iam_policy(other.as_str(), unrelated)
        .await
        .unwrap();
    assert!(matches!(
        repo.authorize_upload(
            &bob,
            global,
            bucket,
            "path/object",
            "upload-1",
            UploadAction::ListParts
        )
        .await,
        Err(IamError::PermissionDenied(_))
    ));
}

#[tokio::test]
async fn importer_policy_requires_an_existing_key_and_jobs_record_the_pair() {
    use crate::{ImportPair, ResourceName};
    let repo = project_repo().await;
    let alice = identity("user:alice@example.internal", vec![]);
    let bob = identity("user:bob@example.internal", vec![]);
    let pair = ImportPair {
        job: "projects/sample-project/regions/r/kms/import-jobs/job".into(),
        key: "projects/sample-project/regions/r/kms/key-rings/ring/keys/key".into(),
    };
    let mut policy = repo.get_iam_policy(RESOURCE).await.unwrap();
    policy
        .bindings
        .push(binding("kms.admin", "user:alice@example.internal"));
    let mut policy = repo.set_iam_policy(RESOURCE, policy).await.unwrap();
    let mut importer = binding("kms.importer", "user:bob@example.internal");
    importer.import_pair = Some(pair.clone());
    policy.bindings.push(importer);
    assert!(matches!(
        repo.set_iam_policy(RESOURCE, policy.clone()).await,
        Err(IamError::NotFound(_))
    ));
    let conflict = || IamError::AlreadyExists("resource reserved".into());
    let key = repo
        .plan_register_key(&alice, ResourceName::parse(&pair.key).unwrap())
        .await
        .unwrap();
    repo.commit(key, conflict()).await.unwrap();
    repo.set_iam_policy(RESOURCE, policy).await.unwrap();
    let plan = repo
        .plan_create_import_job(&bob, pair.clone())
        .await
        .unwrap();
    repo.commit(plan, conflict()).await.unwrap();
    assert!(repo.authorize_key_import(&bob, &pair).await.is_ok());
    let wrong = ImportPair {
        key: format!("{}-other", pair.key),
        ..pair
    };
    assert!(matches!(
        repo.authorize_key_import(&bob, &wrong).await,
        Err(IamError::PermissionDenied(_))
    ));
}

const ATTACHMENT_VM: &str = "projects/sample-project/zones/east/vms/worker";
const ATTACHMENT_DISK: &str = "projects/sample-project/zones/east/disks/data";
const DELEGATOR: &str = "user:alice@example.internal";

async fn attachment_delegation_fixture(assumption_role: Option<&str>) -> IamRepo<MemStore> {
    let repo = account_repo().await;
    create_disk_policy_fixture(&repo, ATTACHMENT_DISK, uuid::Uuid::from_u128(1)).await;
    for (target, role, member) in [
        (ATTACHMENT_VM, "compute.admin", DELEGATOR),
        (ATTACHMENT_DISK, "compute.admin", "sa:sample-project/worker"),
    ] {
        let mut policy = repo.get_iam_policy(target).await.unwrap();
        policy.bindings.push(binding(role, member));
        repo.set_iam_policy(target, policy).await.unwrap();
    }
    if let Some(role) = assumption_role {
        let mut policy = repo.get_iam_policy(ACCOUNT_RESOURCE).await.unwrap();
        policy.bindings.push(binding(role, DELEGATOR));
        repo.set_iam_policy(ACCOUNT_RESOURCE, policy).await.unwrap();
    }
    repo
}

async fn proposed_vm_delegation(repo: &IamRepo<MemStore>) -> Policy {
    let mut policy = repo.get_iam_policy(ATTACHMENT_VM).await.unwrap();
    policy
        .bindings
        .push(binding("compute.vm-admin", "sa:sample-project/worker"));
    policy
}

#[tokio::test]
async fn assumable_account_combination_escalation_rejected() {
    for role in ["iam.sa-user", "iam.sa-token-creator", "iam.sa-key-admin"] {
        let repo = attachment_delegation_fixture(Some(role)).await;
        let caller = identity(DELEGATOR, vec![]);
        let recipient = claimed_account(&repo).await;
        let vm = crate::ResourceName::parse(ATTACHMENT_VM).unwrap();
        let disk = crate::ResourceName::parse(ATTACHMENT_DISK).unwrap();

        for identity in [&caller, &recipient] {
            assert!(matches!(
                repo.authorize_vm_attachments(identity, vm, false, &[disk], &[])
                    .await,
                Err(IamError::PermissionDenied(_))
            ));
        }
        let policy = proposed_vm_delegation(&repo).await;
        assert!(
            matches!(
                repo.plan_policy_write(&caller, ATTACHMENT_VM, policy).await,
                Err(IamError::PermissionDenied(_))
            ),
            "{role}"
        );
        assert!(matches!(
            repo.authorize_vm_attachments(&recipient, vm, false, &[disk], &[])
                .await,
            Err(IamError::PermissionDenied(_))
        ));
    }
}

#[tokio::test]
async fn vm_delegation_ignores_disks_outside_its_project_and_zone() {
    let repo = attachment_delegation_fixture(Some("iam.sa-user")).await;
    let caller = identity(DELEGATOR, vec![]);
    let mut local = repo.get_iam_policy(ATTACHMENT_DISK).await.unwrap();
    local.bindings.clear();
    repo.set_iam_policy(ATTACHMENT_DISK, local).await.unwrap();

    repo.create_project("other-project").await.unwrap();
    let mut other = repo.get_iam_policy("projects/other-project").await.unwrap();
    other
        .bindings
        .push(binding("compute.disk-user", "sa:sample-project/worker"));
    repo.set_iam_policy("projects/other-project", other)
        .await
        .unwrap();
    let remote_disks = [
        "projects/other-project/zones/east/disks/data",
        "projects/sample-project/zones/west/disks/data",
    ];
    for (index, name) in remote_disks.into_iter().enumerate() {
        create_disk_policy_fixture(&repo, name, uuid::Uuid::from_u128(index as u128 + 2)).await;
        let mut disk = repo.get_iam_policy(name).await.unwrap();
        disk.bindings
            .push(binding("compute.disk-user", "sa:sample-project/worker"));
        repo.set_iam_policy(name, disk).await.unwrap();
    }

    let proposed = proposed_vm_delegation(&repo).await;
    let plan = repo
        .plan_policy_write(&caller, ATTACHMENT_VM, proposed)
        .await
        .unwrap();
    repo.commit(plan, super::iam_changed()).await.unwrap();
    let vm = crate::ResourceName::parse(ATTACHMENT_VM).unwrap();
    let recipient = claimed_account(&repo).await;
    for name in remote_disks {
        let disk = crate::ResourceName::parse(name).unwrap();
        assert!(matches!(
            repo.authorize_vm_attachments(&recipient, vm, false, &[disk], &[])
                .await,
            Err(IamError::PermissionDenied(_)),
        ));
    }
}

#[tokio::test]
async fn non_assumable_recipient_subset_rule_ok() {
    let repo = attachment_delegation_fixture(None).await;
    let caller = identity(DELEGATOR, vec![]);
    let recipient = claimed_account(&repo).await;
    let policy = proposed_vm_delegation(&repo).await;
    let plan = repo
        .plan_policy_write(&caller, ATTACHMENT_VM, policy)
        .await
        .unwrap();
    repo.commit(plan, IamError::Internal).await.unwrap();

    let vm = crate::ResourceName::parse(ATTACHMENT_VM).unwrap();
    let disk = crate::ResourceName::parse(ATTACHMENT_DISK).unwrap();
    assert!(repo
        .authorize_vm_attachments(&recipient, vm, false, &[disk], &[])
        .await
        .is_ok());
    assert!(matches!(
        repo.authorize_vm_attachments(&caller, vm, false, &[disk], &[])
            .await,
        Err(IamError::PermissionDenied(_))
    ));
}

#[tokio::test]
async fn delegation_rechecks_new_impersonation_paths_at_commit() {
    let repo = attachment_delegation_fixture(None).await;
    let caller = identity(DELEGATOR, vec![]);
    let policy = proposed_vm_delegation(&repo).await;
    let plan = repo
        .plan_policy_write(&caller, ATTACHMENT_VM, policy.clone())
        .await
        .unwrap();

    let mut account = repo.get_iam_policy(ACCOUNT_RESOURCE).await.unwrap();
    account.bindings.push(binding("iam.sa-user", DELEGATOR));
    repo.set_iam_policy(ACCOUNT_RESOURCE, account)
        .await
        .unwrap();
    assert!(matches!(
        repo.commit(plan, IamError::Aborted("delegation changed".into()))
            .await,
        Err(IamError::Aborted(_))
    ));
    assert!(matches!(
        repo.plan_policy_write(&caller, ATTACHMENT_VM, policy).await,
        Err(IamError::PermissionDenied(_))
    ));
}

#[tokio::test]
async fn disk_scoped_compute_admin_grantable_by_disk_admin() {
    let repo = project_repo().await;
    create_disk_policy_fixture(&repo, ATTACHMENT_DISK, uuid::Uuid::from_u128(1)).await;
    let caller = identity(DELEGATOR, vec![]);
    let recipient = identity("user:bob@example.internal", vec![]);
    let mut project = repo.get_iam_policy(RESOURCE).await.unwrap();
    project
        .bindings
        .push(binding("iam.policy-admin", DELEGATOR));
    repo.set_iam_policy(RESOURCE, project).await.unwrap();
    let mut disk = repo.get_iam_policy(ATTACHMENT_DISK).await.unwrap();
    disk.bindings.push(binding("compute.admin", DELEGATOR));
    let mut disk = repo.set_iam_policy(ATTACHMENT_DISK, disk).await.unwrap();
    disk.bindings
        .push(binding("compute.admin", "user:bob@example.internal"));
    let plan = repo
        .plan_policy_write(&caller, ATTACHMENT_DISK, disk)
        .await
        .unwrap();
    repo.commit(plan, IamError::Internal).await.unwrap();

    let target = crate::ResourceName::parse(ATTACHMENT_DISK).unwrap();
    let wanted = ["compute:disks.use", "compute:vms.set-policy"];
    let (grants, _) = repo
        .authorize(&recipient, target, &wanted, Default::default())
        .await
        .unwrap();
    assert_eq!(
        grants.into_iter().collect::<Vec<_>>(),
        ["compute:disks.use"]
    );
}

#[tokio::test]
async fn assumable_account_cannot_keep_broader_permissions_at_the_binding_scope() {
    let repo = account_repo().await;
    let caller = identity(DELEGATOR, vec![]);
    let secret = "projects/sample-project/secrets/key";
    let mut account = repo.get_iam_policy(ACCOUNT_RESOURCE).await.unwrap();
    account.bindings.push(binding("iam.sa-user", DELEGATOR));
    repo.set_iam_policy(ACCOUNT_RESOURCE, account)
        .await
        .unwrap();
    let mut current = repo.get_iam_policy(secret).await.unwrap();
    current.bindings.extend([
        binding("secrets.policy-admin", DELEGATOR),
        binding("secrets.version-adder", DELEGATOR),
        binding("secrets.accessor", "sa:sample-project/worker"),
    ]);
    let mut proposed = repo.set_iam_policy(secret, current).await.unwrap();
    proposed
        .bindings
        .push(binding("secrets.version-adder", "sa:sample-project/worker"));
    assert!(matches!(
        repo.plan_policy_write(&caller, secret, proposed).await,
        Err(IamError::PermissionDenied(_))
    ));
}

#[tokio::test]
async fn wildcard_payload_access_cannot_authorize_delegation() {
    let repo = project_repo().await;
    let caller = identity(DELEGATOR, vec![]);
    let secret = "projects/sample-project/secrets/key";
    let mut current = repo.get_iam_policy(secret).await.unwrap();
    current.bindings.extend([
        binding("secrets.policy-admin", DELEGATOR),
        binding("secrets.accessor", "authenticated"),
    ]);
    let mut proposed = repo.set_iam_policy(secret, current).await.unwrap();
    let name = crate::ResourceName::parse(secret).unwrap();
    let wanted = ["secrets:versions.access"];
    assert!(repo
        .authorize(&caller, name, &wanted, Default::default())
        .await
        .unwrap()
        .0
        .contains(wanted[0]));
    proposed
        .bindings
        .push(binding("secrets.accessor", "user:bob@example.internal"));
    assert!(matches!(
        repo.plan_policy_write(&caller, secret, proposed).await,
        Err(IamError::PermissionDenied(_))
    ));
}

#[tokio::test]
async fn root_selector_cannot_be_appointed() {
    use crate::{ORGANIZATION_ROOT, PROJECT_CREATOR};
    let repo = IamRepo::new(MemStore::new());
    let plan = repo
        .plan_bootstrap_owner(PROJECT, "admin", false, false)
        .await
        .unwrap();
    let (credentials, _) = repo.commit(plan, IamError::Internal).await.unwrap();
    let mut root = repo.get_iam_policy(ORGANIZATION_ROOT).await.unwrap();
    root.bindings
        .push(binding(PROJECT_CREATOR, "authenticated"));
    assert!(matches!(
        repo.set_iam_policy(ORGANIZATION_ROOT, root).await,
        Err(IamError::InvalidArgument(_))
    ));
    assert!(repo
        .verify_access_key(&credentials.0, &credentials.1)
        .await
        .is_ok());
}

#[tokio::test]
async fn cannot_grant_role_with_permissions_caller_lacks() {
    let repo = project_repo().await;
    let alice = "user:alice@example.internal";
    let bob = "user:bob@example.internal";
    let caller = identity(alice, vec![]);
    let mut current = repo.get_iam_policy(RESOURCE).await.unwrap();
    current.bindings.extend([
        binding("iam.policy-admin", alice),
        binding("project.viewer", bob),
    ]);
    let current = repo.set_iam_policy(RESOURCE, current).await.unwrap();

    let mut addition = current.clone();
    addition
        .bindings
        .push(binding("project.viewer", "user:carol@example.internal"));
    assert!(matches!(
        repo.plan_policy_write(&caller, RESOURCE, addition).await,
        Err(IamError::PermissionDenied(_))
    ));

    let mut removal = current;
    removal
        .bindings
        .retain(|binding| binding.role != "project.viewer");
    assert!(repo
        .plan_policy_write(&caller, RESOURCE, removal)
        .await
        .is_ok());
}

#[tokio::test]
async fn keyring_grant_of_version_rights_requires_caller_holds_them() {
    let repo = project_repo().await;
    let alice = "user:alice@example.internal";
    let bob = "user:bob@example.internal";
    let caller = identity(alice, vec![]);
    let ring = "projects/sample-project/regions/r/kms/key-rings/ring";
    let key = "projects/sample-project/regions/r/kms/key-rings/ring/keys/key";
    let mut parent = repo.get_iam_policy(RESOURCE).await.unwrap();
    parent.bindings.push(binding("kms.admin", alice));
    let parent = repo.set_iam_policy(RESOURCE, parent).await.unwrap();

    let mut ring_policy = repo.get_iam_policy(ring).await.unwrap();
    ring_policy
        .bindings
        .push(binding("kms.public-key-reader", bob));
    assert!(matches!(
        repo.plan_policy_write(&caller, ring, ring_policy.clone())
            .await,
        Err(IamError::PermissionDenied(_))
    ));

    // Holding a permission for one key cannot authorize a grant over the ring.
    let mut key_policy = repo.get_iam_policy(key).await.unwrap();
    key_policy
        .bindings
        .push(binding("kms.public-key-reader", alice));
    repo.set_iam_policy(key, key_policy).await.unwrap();
    assert!(matches!(
        repo.plan_policy_write(&caller, ring, ring_policy.clone())
            .await,
        Err(IamError::PermissionDenied(_))
    ));

    let mut parent = parent;
    parent
        .bindings
        .push(binding("kms.public-key-reader", alice));
    repo.set_iam_policy(RESOURCE, parent).await.unwrap();
    assert!(repo
        .plan_policy_write(&caller, ring, ring_policy)
        .await
        .is_ok());
}

#[tokio::test]
async fn project_owner_liveness_is_fenced_in_the_creation_transaction() {
    let repo = account_repo().await;
    let owner = claimed_account(&repo).await;
    let mut plan = repo
        .plan_create_project("fenced-project", Some(owner.member()))
        .await
        .unwrap();
    plan.compares.extend(
        repo.project_owner_preconditions(owner.member())
            .await
            .unwrap(),
    );
    repo.disable_service_account(ACCOUNT).await.unwrap();
    assert!(matches!(
        repo.commit(plan, IamError::Aborted("owner changed".into()))
            .await,
        Err(IamError::Aborted(_))
    ));
    assert!(matches!(
        repo.get_project("fenced-project").await,
        Err(IamError::NotFound(_))
    ));
}

#[tokio::test]
async fn appointment_txn_size_bounded_with_10k_accounts() {
    use crate::{ORGANIZATION_ADMIN, ORGANIZATION_ROOT};
    use cv_meta_raft::{raft::Command, MetaConfig};

    fn appointment_command(plan: &super::IamMutation<Policy>) -> Command {
        Command::Txn {
            compares: plan.compares.clone(),
            success: plan.ops.clone(),
            failure: vec![],
        }
    }

    let repo = IamRepo::new(MemStore::new());
    let bootstrap = repo
        .plan_bootstrap_owner(PROJECT, "admin", false, false)
        .await
        .unwrap();
    let ((key, secret), _) = repo.commit(bootstrap, super::iam_changed()).await.unwrap();
    let admin = repo.verify_access_key(&key, &secret).await.unwrap();
    repo.create_service_account(PROJECT, "appointee")
        .await
        .unwrap();

    let mut root = repo.get_iam_policy(ORGANIZATION_ROOT).await.unwrap();
    root.bindings
        .push(binding(ORGANIZATION_ADMIN, "sa:sample-project/appointee"));
    let small = repo
        .plan_policy_write(&admin, ORGANIZATION_ROOT, root.clone())
        .await
        .unwrap();
    let small_size = postcard::experimental::serialized_size(&appointment_command(&small)).unwrap();

    for index in 0..10_000 {
        repo.create_service_account(
            PROJECT,
            &format!("account-{index:05}-with-a-canonical-service-account-name"),
        )
        .await
        .unwrap();
    }
    assert_eq!(
        repo.list_service_accounts(PROJECT).await.unwrap().len(),
        10_002
    );
    let large = repo
        .plan_policy_write(&admin, ORGANIZATION_ROOT, root)
        .await
        .unwrap();
    assert!(matches!(
        large.compares.as_slice(),
        [cv_meta::Compare::ModRevision(policy, _), cv_meta::Compare::Value(epoch, value)]
            if policy == b"/iam/policies/org" && epoch == b"/iam/epoch" && value.len() == 8
    ));
    let max_command_bytes = serde_json::from_value::<MetaConfig>(serde_json::json!({
        "node_id": 1,
        "listen": "127.0.0.1:0",
        "data_dir": "unused",
        "initial_members": {"1": "node-1"},
        "cluster_token": "iam-appointment-test",
        "peers": {},
        "peer_identities": ["node-1"],
        "tls": {"ca": "ca.pem", "cert": "cert.pem", "key": "key.pem"},
    }))
    .unwrap()
    .max_command_bytes;
    let large_size = postcard::experimental::serialized_size(&appointment_command(&large)).unwrap();
    assert_eq!(small_size, large_size);
    assert!(
        large_size < max_command_bytes,
        "{large_size} exceeds {max_command_bytes}"
    );
    let (policy, _) = repo.commit(large, super::iam_changed()).await.unwrap();
    assert!(policy.bindings.iter().flat_map(|binding| &binding.members).any(|member| {
        matches!(member, Member::ServiceAccount { account, uid: Some(_) } if account == "sample-project/appointee")
    }));
}

#[tokio::test]
async fn concurrent_policy_write_invalidates_stale_decision() {
    let repo = account_repo().await;
    let caller = identity(DELEGATOR, vec![]);
    let mut project = repo.get_iam_policy(RESOURCE).await.unwrap();
    project.bindings.push(binding("project.owner", DELEGATOR));
    let current = repo.set_iam_policy(RESOURCE, project).await.unwrap();
    let mut proposed = current.clone();
    proposed
        .bindings
        .push(binding("project.viewer", "sa:sample-project/worker"));
    let stale = repo
        .plan_policy_write(&caller, RESOURCE, proposed.clone())
        .await
        .unwrap();

    let other = "projects/sample-project/buckets/unrelated";
    let mut unrelated = repo.get_iam_policy(other).await.unwrap();
    unrelated.bindings.push(binding(
        "storage.object-reader",
        "user:unrelated@example.internal",
    ));
    repo.set_iam_policy(other, unrelated).await.unwrap();

    assert_eq!(repo.get_iam_policy(RESOURCE).await.unwrap(), current);
    assert!(matches!(
        repo.commit(stale, super::iam_changed()).await,
        Err(IamError::Aborted(_))
    ));
    assert_eq!(repo.get_iam_policy(RESOURCE).await.unwrap(), current);
    let fresh = repo
        .plan_policy_write(&caller, RESOURCE, proposed)
        .await
        .unwrap();
    repo.commit(fresh, super::iam_changed()).await.unwrap();
}

#[tokio::test]
async fn account_and_key_lifecycle_advances_iam_epoch_once_per_change() {
    async fn epoch(repo: &IamRepo<MemStore>) -> u64 {
        let value = repo.store.get(b"/iam/epoch").await.unwrap().unwrap().value;
        u64::from_be_bytes(value.try_into().unwrap())
    }

    let repo = IamRepo::new(MemStore::new());
    let bootstrap = repo
        .plan_bootstrap_owner(PROJECT, "admin", false, false)
        .await
        .unwrap();
    repo.commit(bootstrap, super::iam_changed()).await.unwrap();
    assert_eq!(epoch(&repo).await, 1);
    let rotation = repo
        .plan_bootstrap_owner(PROJECT, "admin", true, false)
        .await
        .unwrap();
    repo.commit(rotation, super::iam_changed()).await.unwrap();
    assert_eq!(epoch(&repo).await, 2);

    repo.create_service_account(PROJECT, "worker")
        .await
        .unwrap();
    assert_eq!(epoch(&repo).await, 3);
    let (key, _) = repo.create_access_key(ACCOUNT).await.unwrap();
    assert_eq!(epoch(&repo).await, 4);
    for (disabled, expected) in [(true, 5), (true, 5), (false, 6)] {
        let plan = repo
            .plan_set_access_key_disabled(ACCOUNT, &key, disabled)
            .await
            .unwrap();
        repo.commit(plan, super::iam_changed()).await.unwrap();
        assert_eq!(epoch(&repo).await, expected);
    }
    repo.disable_service_account(ACCOUNT).await.unwrap();
    assert_eq!(epoch(&repo).await, 7);
    repo.enable_service_account(ACCOUNT).await.unwrap();
    assert_eq!(epoch(&repo).await, 8);
    repo.delete_access_key(&key).await.unwrap();
    assert_eq!(epoch(&repo).await, 9);
    repo.delete_service_account(ACCOUNT).await.unwrap();
    assert_eq!(epoch(&repo).await, 10);
}

const DISK_NAME: &str = "projects/sample-project/zones/east/disks/source";
const SNAPSHOT_NAME: &str = "projects/sample-project/zones/east/disks/source/snapshots/snapshot";
const SNAPSHOT_ACTIONS: &[&str] = &[
    "compute:disks.create-snapshot",
    "compute:disks.get-snapshot",
    "compute:disks.list-snapshots",
    "compute:disks.delete-snapshot",
    "compute:disks.use-snapshot",
];

#[tokio::test]
async fn disk_policy_write_checks_project_authority_before_disk_existence() {
    let repo = project_repo().await;
    let caller = identity(DELEGATOR, vec![]);
    create_disk_policy_fixture(&repo, DISK_NAME, uuid::Uuid::from_u128(1)).await;
    let proposed = repo.get_iam_policy(DISK_NAME).await.unwrap();
    let absent = "projects/sample-project/zones/east/disks/absent";
    for name in [DISK_NAME, absent] {
        assert!(matches!(
            repo.plan_policy_write(&caller, name, proposed.clone())
                .await,
            Err(IamError::PermissionDenied(_)),
        ));
    }
    let mut project = repo.get_iam_policy(RESOURCE).await.unwrap();
    project
        .bindings
        .push(binding("iam.policy-admin", DELEGATOR));
    repo.set_iam_policy(RESOURCE, project).await.unwrap();
    assert!(repo
        .plan_policy_write(&caller, DISK_NAME, proposed.clone())
        .await
        .is_ok());
    assert!(matches!(
        repo.plan_policy_write(&caller, absent, proposed).await,
        Err(IamError::NotFound(_)),
    ));
}

async fn create_disk_policy_fixture(
    repo: &IamRepo<MemStore>,
    name: &str,
    uid: uuid::Uuid,
) -> cv_meta::Revision {
    let disk = crate::ResourceName::parse(name).unwrap();
    let mut plan = repo.plan_create_disk_policy(disk, uid).await.unwrap();
    plan.ops.push(
        super::put(
            super::disk_record_key(disk).unwrap(),
            &serde_json::json!({"name": name, "uid": uid.to_string(), "unrelated": true}),
        )
        .unwrap(),
    );
    repo.commit(plan, IamError::Internal).await.unwrap().1
}

#[tokio::test]
async fn disk_roles_and_permission_targets_match_0003() {
    use crate::ResourceName;

    let repo = project_repo().await;
    let disk = ResourceName::parse(DISK_NAME).unwrap();
    let snapshot = ResourceName::parse(SNAPSHOT_NAME).unwrap();
    let project = ResourceName::parse(RESOURCE).unwrap();
    create_disk_policy_fixture(&repo, DISK_NAME, uuid::Uuid::from_u128(1)).await;
    let mut project_policy = repo.get_iam_policy(RESOURCE).await.unwrap();
    project_policy.bindings.extend([
        binding("project.viewer", "user:viewer@example.internal"),
        binding("project.editor", "user:editor@example.internal"),
        binding("compute.vm-admin", "user:vm@example.internal"),
        binding("compute.disk-admin", "user:disk@example.internal"),
    ]);
    let project_policy = repo.set_iam_policy(RESOURCE, project_policy).await.unwrap();
    let reads = ["compute:disks.get-snapshot", "compute:disks.list-snapshots"];
    for (member, expected) in [
        ("user:viewer@example.internal", reads.as_slice()),
        ("user:editor@example.internal", reads.as_slice()),
        ("user:vm@example.internal", &[]),
        ("user:disk@example.internal", SNAPSHOT_ACTIONS),
    ] {
        let actor = identity(member, vec![]);
        for target in [project, disk, snapshot] {
            let (granted, _) = repo
                .authorize(&actor, target, SNAPSHOT_ACTIONS, Default::default())
                .await
                .unwrap();
            let expected: std::collections::BTreeSet<String> = if target == disk {
                expected.iter().map(|name| (*name).into()).collect()
            } else {
                Default::default()
            };
            assert_eq!(granted, expected, "{member} {}", target.as_str());
        }
    }
    let actor = identity("user:disk@example.internal", vec![]);
    let disk_actions = [
        "compute:disks.create",
        "compute:disks.list",
        "compute:disks.get",
        "compute:disks.delete",
        "compute:disks.update",
        "compute:disks.use",
    ];
    for (target, expected) in [
        (project, &disk_actions[..2]),
        (disk, &disk_actions[2..]),
        (snapshot, &[]),
    ] {
        let (granted, _) = repo
            .authorize(&actor, target, &disk_actions, Default::default())
            .await
            .unwrap();
        assert_eq!(
            granted,
            expected.iter().map(|name| (*name).into()).collect(),
            "{}",
            target.as_str()
        );
    }

    for role in [
        "compute.disk-admin",
        "compute.disk-viewer",
        "compute.disk-user",
    ] {
        let proposed = Policy {
            bindings: vec![binding(role, DELEGATOR)],
            ..project_policy.clone()
        };
        for target in [ATTACHMENT_VM, SNAPSHOT_NAME] {
            assert!(matches!(
                repo.set_iam_policy(target, proposed.clone()).await,
                Err(IamError::InvalidArgument(_)),
            ));
        }
    }
}

#[tokio::test]
async fn disk_policy_uid_survives_name_reuse_without_inheriting_bindings() {
    use crate::ResourceName;
    use cv_meta::{Compare, Op};
    use uuid::Uuid;

    let repo = project_repo().await;
    let caller = identity(DELEGATOR, vec![]);
    let reader = identity("user:reader@example.internal", vec![]);
    let disk = ResourceName::parse(DISK_NAME).unwrap();
    let disk_key = super::disk_record_key(disk).unwrap();
    let first = Uuid::from_u128(1);
    let mut project = repo.get_iam_policy(RESOURCE).await.unwrap();
    project.bindings.push(binding("project.owner", DELEGATOR));
    repo.set_iam_policy(RESOURCE, project).await.unwrap();

    let uncommitted = repo.plan_create_disk_policy(disk, first).await.unwrap();
    assert!(repo.get_iam_policy(DISK_NAME).await.is_err());
    let created = create_disk_policy_fixture(&repo, DISK_NAME, first).await;
    assert!(matches!(
        repo.plan_create_disk_policy(disk, first).await,
        Err(IamError::AlreadyExists(_))
    ));
    assert!(matches!(
        repo.commit(uncommitted, super::iam_changed()).await,
        Err(IamError::Aborted(_))
    ));
    let mut empty = repo.get_iam_policy(DISK_NAME).await.unwrap();
    assert_eq!(empty.etag, super::etag(created));
    assert!(empty.bindings.is_empty());

    empty.bindings.push(binding(
        "compute.disk-viewer",
        "user:reader@example.internal",
    ));
    let mut old = repo.set_iam_policy(DISK_NAME, empty).await.unwrap();
    let (grants, grant_fences) = repo
        .authorize(&reader, disk, SNAPSHOT_ACTIONS, Default::default())
        .await
        .unwrap();
    assert!(grants.contains("compute:disks.get-snapshot"));
    assert!(grant_fences.contains(&Compare::ModRevision(disk_key.clone(), created)));
    old.bindings
        .push(binding("compute.disk-user", "user:reader@example.internal"));
    let delayed = repo
        .plan_policy_write(&caller, DISK_NAME, old.clone())
        .await
        .unwrap();

    let retire = IamRepo::<MemStore>::plan_retire_disk_policy(disk, first).unwrap();
    let Op::Delete {
        key: old_policy_key,
    } = retire.clone()
    else {
        unreachable!()
    };
    assert!(
        repo.store
            .txn(
                vec![Compare::ModRevision(disk_key.clone(), created)],
                vec![
                    retire,
                    Op::Delete {
                        key: disk_key.clone()
                    }
                ],
                vec![],
            )
            .await
            .unwrap()
            .succeeded
    );
    assert!(repo.store.get(&old_policy_key).await.unwrap().is_none());
    assert!(matches!(
        repo.get_iam_policy(DISK_NAME).await,
        Err(IamError::NotFound(_))
    ));

    let recreated = create_disk_policy_fixture(&repo, DISK_NAME, Uuid::from_u128(2)).await;
    assert_eq!(
        repo.get_iam_policy(DISK_NAME).await.unwrap().etag,
        super::etag(recreated)
    );
    assert!(repo
        .authorize(&reader, disk, SNAPSHOT_ACTIONS, Default::default())
        .await
        .unwrap()
        .0
        .is_empty());
    assert!(
        !repo
            .store
            .txn(grant_fences, vec![], vec![])
            .await
            .unwrap()
            .succeeded
    );
    assert!(matches!(
        repo.commit(delayed, super::iam_changed()).await,
        Err(IamError::Aborted(_))
    ));
    assert!(matches!(
        repo.plan_policy_write(&caller, DISK_NAME, old).await,
        Err(IamError::Aborted(_))
    ));
}

#[tokio::test]
async fn clone_delegation_denies_escalation_with_either_grant_added_last() {
    const WORKER: &str = "sa:sample-project/worker";
    const GROUP: &str = "group:storage@example.internal";
    for (target, existing, delegated, complementary) in [
        (DISK_NAME, RESOURCE, "compute.admin", "project.editor"),
        (RESOURCE, DISK_NAME, "project.editor", "compute.disk-admin"),
    ] {
        let repo = project_repo().await;
        let caller = identity(DELEGATOR, vec!["storage@example.internal".into()]);
        create_disk_policy_fixture(&repo, DISK_NAME, uuid::Uuid::from_u128(1)).await;
        let mut project = repo.get_iam_policy(RESOURCE).await.unwrap();
        project.bindings.push(binding("iam.policy-admin", GROUP));
        repo.set_iam_policy(RESOURCE, project).await.unwrap();
        let mut counterpart = repo.get_iam_policy(existing).await.unwrap();
        counterpart.bindings.push(binding(complementary, GROUP));
        repo.set_iam_policy(existing, counterpart).await.unwrap();
        let mut group_proposal = repo.get_iam_policy(target).await.unwrap();
        group_proposal.bindings.push(binding(delegated, GROUP));
        assert!(
            matches!(
                repo.plan_policy_write(&caller, target, group_proposal)
                    .await,
                Err(IamError::PermissionDenied(_)),
            ),
            "{target}: {GROUP}"
        );

        for member in [WORKER, "authenticated"] {
            let repo = account_repo().await;
            let caller = identity(DELEGATOR, vec!["storage@example.internal".into()]);
            create_disk_policy_fixture(&repo, DISK_NAME, uuid::Uuid::from_u128(1)).await;
            let mut project = repo.get_iam_policy(RESOURCE).await.unwrap();
            project.bindings.push(binding("iam.policy-admin", GROUP));
            repo.set_iam_policy(RESOURCE, project).await.unwrap();
            let mut current = repo.get_iam_policy(target).await.unwrap();
            current.bindings.push(binding(delegated, GROUP));
            let mut proposed = repo.set_iam_policy(target, current).await.unwrap();
            let mut counterpart = repo.get_iam_policy(existing).await.unwrap();
            counterpart.bindings.push(binding(complementary, WORKER));
            repo.set_iam_policy(existing, counterpart).await.unwrap();

            let role = if target == DISK_NAME && member == "authenticated" {
                "compute.disk-admin"
            } else {
                delegated
            };
            proposed.bindings.push(binding(role, member));
            let delayed = repo
                .plan_policy_write(&caller, target, proposed.clone())
                .await
                .unwrap();
            let mut account = repo.get_iam_policy(ACCOUNT_RESOURCE).await.unwrap();
            account.bindings.push(binding("iam.sa-user", GROUP));
            repo.set_iam_policy(ACCOUNT_RESOURCE, account)
                .await
                .unwrap();

            assert!(matches!(
                repo.commit(delayed, super::iam_changed()).await,
                Err(IamError::Aborted(_))
            ));
            assert!(
                matches!(
                    repo.plan_policy_write(&caller, target, proposed.clone())
                        .await,
                    Err(IamError::PermissionDenied(_)),
                ),
                "{target}: {member}"
            );

            // Grant the caller the complementary authority at the required scope.
            let mut counterpart = repo.get_iam_policy(existing).await.unwrap();
            let previous_bindings = counterpart.bindings.clone();
            counterpart.bindings.push(binding(complementary, GROUP));
            let mut counterpart = repo.set_iam_policy(existing, counterpart).await.unwrap();
            let stale = repo
                .plan_policy_write(&caller, target, proposed.clone())
                .await
                .unwrap();
            counterpart.bindings = previous_bindings;
            let mut revoked = repo.set_iam_policy(existing, counterpart).await.unwrap();
            assert!(matches!(
                repo.commit(stale, super::iam_changed()).await,
                Err(IamError::Aborted(_)),
            ));
            assert!(matches!(
                repo.plan_policy_write(&caller, target, proposed.clone())
                    .await,
                Err(IamError::PermissionDenied(_)),
            ));

            revoked.bindings.push(binding(complementary, GROUP));
            repo.set_iam_policy(existing, revoked).await.unwrap();
            let allowed = repo
                .plan_policy_write(&caller, target, proposed)
                .await
                .unwrap();
            repo.commit(allowed, super::iam_changed()).await.unwrap();
        }
    }
}

#[tokio::test]
async fn cv_system_reserved_before_tenant_projects() {
    let repo = IamRepo::new(MemStore::new());
    let owner = "user:tenant@example.internal".parse().unwrap();
    let (reserved, created) = tokio::join!(
        repo.reserve_system_project(),
        repo.plan_create_project(crate::SYSTEM_PROJECT, Some(&owner)),
    );
    reserved.unwrap();
    assert!(matches!(created, Err(IamError::AlreadyExists(_))));
    repo.reserve_system_project().await.unwrap();
    assert_eq!(
        repo.get_project(crate::SYSTEM_PROJECT).await.unwrap().name,
        crate::SYSTEM_PROJECT_RESOURCE
    );
    assert!(repo
        .get_iam_policy(crate::SYSTEM_PROJECT_RESOURCE)
        .await
        .unwrap()
        .bindings
        .is_empty());
    assert!(repo.delete_project(crate::SYSTEM_PROJECT).await.is_err());
}

#[tokio::test]
async fn system_reservation_rejects_tenant_state_on_upgrade() {
    for key in [
        super::project_key(crate::SYSTEM_PROJECT),
        super::tombstone_key(crate::SYSTEM_PROJECT),
    ] {
        let repo = IamRepo::new(MemStore::new());
        let revision = repo
            .store
            .put(key.clone(), b"legacy tenant".to_vec(), None)
            .await
            .unwrap();
        assert!(matches!(
            repo.reserve_system_project().await,
            Err(IamError::FailedPrecondition(_))
        ));
        assert_eq!(
            repo.store.get(&key).await.unwrap().unwrap().mod_revision,
            revision
        );
    }
}

#[tokio::test]
async fn tenants_cannot_bind_or_impersonate_system_principals() {
    use crate::{AuthorizationContext, ResourceName, SYSTEM_PROJECT, SYSTEM_PROJECT_RESOURCE};

    let repo = account_repo().await;
    repo.reserve_system_project().await.unwrap();
    let system = repo
        .create_service_account(SYSTEM_PROJECT, "controller")
        .await
        .unwrap();
    let member = Member::ServiceAccount {
        account: system.id(),
        uid: Some(system.uid.clone()),
    };
    let caller = claimed_account(&repo).await;
    let tenant = repo.get_iam_policy(RESOURCE).await.unwrap();
    let mixed = viewer_policy(tenant.etag, member.clone());
    assert!(matches!(
        repo.set_iam_policy(RESOURCE, mixed).await,
        Err(IamError::InvalidArgument(_))
    ));
    assert!(matches!(
        repo.plan_create_project("another-project", Some(&member))
            .await,
        Err(IamError::InvalidArgument(_))
    ));

    let mut policy = repo.get_iam_policy(SYSTEM_PROJECT_RESOURCE).await.unwrap();
    policy.bindings.push(Binding {
        role: "project.owner".into(),
        members: vec![caller.member().clone()],
        import_pair: None,
    });
    // Even a project-owner grant cannot manage system accounts or bindings.
    repo.set_iam_policy(SYSTEM_PROJECT_RESOURCE, policy)
        .await
        .unwrap();
    let system_target = ResourceName::parse(&system.name).unwrap();
    let actions = [
        "iam:service-accounts.act-as",
        "iam:service-accounts.mint-access-token",
        "iam:service-accounts.mint-id-token",
        "iam:service-accounts.sign-blob",
        "iam:service-accounts.sign-jwt",
        "iam:service-account-keys.create",
        "iam:service-accounts.delete",
        "iam:service-accounts.disable",
        "iam:service-accounts.set-policy",
    ];
    let (grants, _) = repo
        .authorize(&caller, system_target, &actions, AuthorizationContext::None)
        .await
        .unwrap();
    assert!(grants.is_empty());
    assert!(matches!(
        repo.create_access_key(&system.id()).await,
        Err(IamError::PermissionDenied(_))
    ));
    let policy = repo.get_iam_policy(SYSTEM_PROJECT_RESOURCE).await.unwrap();
    assert!(matches!(
        repo.plan_policy_write(&caller, SYSTEM_PROJECT_RESOURCE, policy)
            .await,
        Err(IamError::PermissionDenied(_))
    ));

    // No tenant can register or retire an assignment, even before parsing its fields.
    let identity = crate::InstanceIdentity {
        trust: crate::TrustIdentity {
            region: "region-one".into(),
            component: crate::ComponentKind::Control,
            issuer_sha256: "unused".into(),
        },
        node_id: "control-one".into(),
        instance_id: system.uid.clone(),
        assignment_id: system.uid.clone(),
    };
    let spec = crate::InstanceSpec {
        meta_grants: vec![],
        client_id: "control-one".into(),
        tls_client_auth_san_dns: "control-one".into(),
        identity,
        resources: [crate::ServiceResource::NodeAgent].into(),
    };
    assert!(matches!(
        repo.register_system_instance(&caller, spec, &system.id(), &system.uid)
            .await,
        Err(IamError::PermissionDenied(_))
    ));
    assert!(matches!(
        repo.retire_system_assignment(&caller, &system.uid).await,
        Err(IamError::PermissionDenied(_))
    ));
}

#[tokio::test]
async fn system_roles_require_live_explicit_members_and_system_scope() {
    use crate::{AuthorizationContext, ResourceName, SYSTEM_PROJECT, SYSTEM_PROJECT_RESOURCE};

    let repo = project_repo().await;
    repo.reserve_system_project().await.unwrap();
    let system = repo
        .create_service_account(SYSTEM_PROJECT, "registry")
        .await
        .unwrap();
    let member = Member::ServiceAccount {
        account: system.id(),
        uid: Some(system.uid.clone()),
    };
    let mut policy = repo.get_iam_policy(SYSTEM_PROJECT_RESOURCE).await.unwrap();
    let binding = |member| Binding {
        role: "system.registry".into(),
        members: vec![member],
        import_pair: None,
    };
    for invalid in [
        Member::Authenticated,
        Member::ServiceAccount {
            account: system.id(),
            uid: None,
        },
        Member::ServiceAccount {
            account: system.id(),
            uid: Some("446e656b-31df-4eb8-9ccf-f33ea3f51d85".into()),
        },
    ] {
        policy.bindings = vec![binding(invalid)];
        assert!(matches!(
            repo.set_iam_policy(SYSTEM_PROJECT_RESOURCE, policy.clone())
                .await,
            Err(IamError::InvalidArgument(_))
        ));
    }
    policy.bindings = vec![binding(member.clone())];
    assert!(matches!(
        repo.set_iam_policy(RESOURCE, policy.clone()).await,
        Err(IamError::InvalidArgument(_))
    ));
    repo.disable_service_account(&system.id()).await.unwrap();
    assert!(matches!(
        repo.set_iam_policy(SYSTEM_PROJECT_RESOURCE, policy.clone())
            .await,
        Err(IamError::InvalidArgument(_))
    ));
    repo.enable_service_account(&system.id()).await.unwrap();
    repo.set_iam_policy(SYSTEM_PROJECT_RESOURCE, policy)
        .await
        .unwrap();
    let principal = Principal::new(member, vec![], Provenance::Native).unwrap();
    let wanted = [
        "system:registries.write",
        "system:registries.manage-leases",
        "system:commands.ping",
    ];
    for target in ["org", RESOURCE, SYSTEM_PROJECT_RESOURCE] {
        let (grants, _) = repo
            .authorize(
                &principal,
                ResourceName::parse(target).unwrap(),
                &wanted,
                AuthorizationContext::None,
            )
            .await
            .unwrap();
        let expected = if target == SYSTEM_PROJECT_RESOURCE {
            wanted[..2]
                .iter()
                .map(|permission| (*permission).to_string())
                .collect()
        } else {
            std::collections::BTreeSet::new()
        };
        assert_eq!(grants, expected, "{target}");
    }
}

fn system_seed() -> (crate::SystemBootstrap, crate::SystemControlSeed) {
    use crate::{
        ComponentKind, InstanceIdentity, InstanceSpec, ServiceResource, SystemBootstrap,
        SystemControlSeed, TrustIdentity,
    };
    let trust = TrustIdentity {
        region: "region-one".into(),
        component: ComponentKind::Control,
        issuer_sha256: "seed-ca-thumbprint".into(),
    };
    let bootstrap = SystemBootstrap {
        issuer: "https://issuer.example.internal".into(),
        trust: [trust.clone()].into(),
    };
    let seed = SystemControlSeed {
        account: "controller".into(),
        instance: InstanceSpec {
            meta_grants: vec![],
            client_id: "control-one".into(),
            tls_client_auth_san_dns: "control-one".into(),
            identity: InstanceIdentity {
                trust,
                node_id: "control-one".into(),
                instance_id: "9d289dc1-589f-4497-9d9c-1b1042b76795".into(),
                assignment_id: "d2db141e-95c2-42ba-9bc2-aca90970166b".into(),
            },
            resources: [ServiceResource::NodeAgent].into(),
        },
    };
    (bootstrap, seed)
}

#[tokio::test]
async fn system_bootstrap_reports_changed_original_seed_fields() {
    let repo = IamRepo::new(MemStore::new());
    let (settings, seed) = system_seed();
    repo.bootstrap_system_identity(&settings, std::slice::from_ref(&seed))
        .await
        .unwrap();
    let before = repo.authorization_precondition().await.unwrap();
    let mut issuer = settings.clone();
    issuer.issuer.push_str("/changed");
    let mut trust = settings.clone();
    trust.trust.clear();
    let mut registration = seed.clone();
    registration.instance.client_id = "control-replacement".into();
    let mut account = seed.clone();
    account.account = "replacement".into();
    let mut resource = seed.clone();
    resource
        .instance
        .resources
        .insert(crate::ServiceResource::Control);
    for (settings, seed, field) in [
        (&issuer, &seed, "issuer"),
        (&trust, &seed, "issuing CA trust"),
        (&settings, &registration, "control client IDs"),
        (&settings, &account, "control accounts"),
        (&settings, &resource, "resource grants"),
    ] {
        let result = repo
            .bootstrap_system_identity(settings, std::slice::from_ref(seed))
            .await;
        assert!(
            matches!(result, Err(IamError::FailedPrecondition(message)) if message.contains(field))
        );
        assert_eq!(repo.authorization_precondition().await.unwrap(), before);
    }
}

#[tokio::test]
async fn system_bootstrap_reuses_matching_account_and_policy() {
    use crate::{ServiceResource, SYSTEM_PROJECT, SYSTEM_PROJECT_RESOURCE};
    let repo = IamRepo::new(MemStore::new());
    repo.reserve_system_project().await.unwrap();
    let (bootstrap, seed) = system_seed();
    let account = repo
        .create_service_account(SYSTEM_PROJECT, &seed.account)
        .await
        .unwrap();
    let member = Member::ServiceAccount {
        account: account.id(),
        uid: Some(account.uid.clone()),
    };
    let mut policy = repo.get_iam_policy(SYSTEM_PROJECT_RESOURCE).await.unwrap();
    for role in ["system.registry", "system.control"] {
        policy.bindings.push(Binding {
            role: role.into(),
            members: vec![member.clone()],
            import_pair: None,
        });
    }
    let policy = repo
        .set_iam_policy(SYSTEM_PROJECT_RESOURCE, policy)
        .await
        .unwrap();
    let controls = [seed];
    repo.bootstrap_system_identity(&bootstrap, &controls)
        .await
        .unwrap();
    assert_eq!(
        repo.get_iam_policy(SYSTEM_PROJECT_RESOURCE).await.unwrap(),
        policy
    );
    assert_eq!(
        repo.get_service_account(&account.id()).await.unwrap(),
        account
    );
    let claims = repo
        .authenticate_system_instance(
            &controls[0].instance.client_id,
            &controls[0].instance.identity,
            ServiceResource::NodeAgent,
            &bootstrap.issuer,
        )
        .await
        .unwrap();
    assert_eq!(claims.member(), &member);
    let epoch = repo.authorization_precondition().await.unwrap();
    repo.bootstrap_system_identity(&bootstrap, &controls)
        .await
        .unwrap();
    assert_eq!(repo.authorization_precondition().await.unwrap(), epoch);
}

#[tokio::test]
async fn system_bootstrap_reports_conflicting_accounts_and_stale_policy() {
    use crate::{SYSTEM_PROJECT, SYSTEM_PROJECT_RESOURCE};
    let repo = IamRepo::new(MemStore::new());
    repo.reserve_system_project().await.unwrap();
    let (bootstrap, seed) = system_seed();
    let controls = [seed];
    let account = repo
        .create_service_account(SYSTEM_PROJECT, &controls[0].account)
        .await
        .unwrap();
    repo.disable_service_account(&account.id()).await.unwrap();
    let disabled = repo.bootstrap_system_identity(&bootstrap, &controls).await;
    assert!(
        matches!(disabled, Err(IamError::FailedPrecondition(message))
        if message.contains("must be a live, keyless system account"))
    );
    repo.enable_service_account(&account.id()).await.unwrap();
    let mut policy = repo.get_iam_policy(SYSTEM_PROJECT_RESOURCE).await.unwrap();
    policy.bindings.push(Binding {
        role: "system.control".into(),
        members: vec![Member::ServiceAccount {
            account: account.id(),
            uid: Some(account.uid.clone()),
        }],
        import_pair: None,
    });
    repo.set_iam_policy(SYSTEM_PROJECT_RESOURCE, policy)
        .await
        .unwrap();
    repo.delete_service_account(&account.id()).await.unwrap();
    let replacement = repo
        .create_service_account(SYSTEM_PROJECT, &controls[0].account)
        .await
        .unwrap();
    assert_ne!(replacement.uid, account.uid);
    let conflict = repo.bootstrap_system_identity(&bootstrap, &controls).await;
    assert!(
        matches!(conflict, Err(IamError::FailedPrecondition(message))
        if message.contains("system.control binding for cv-system/controller has a different UID"))
    );
}

#[tokio::test]
async fn system_bootstrap_adds_missing_control_binding_without_replacing_policy() {
    use crate::{SYSTEM_PROJECT, SYSTEM_PROJECT_RESOURCE};
    let repo = IamRepo::new(MemStore::new());
    repo.reserve_system_project().await.unwrap();
    let (bootstrap, seed) = system_seed();
    let account = repo
        .create_service_account(SYSTEM_PROJECT, "registry")
        .await
        .unwrap();
    let mut policy = repo.get_iam_policy(SYSTEM_PROJECT_RESOURCE).await.unwrap();
    let registry = Binding {
        role: "system.registry".into(),
        members: vec![Member::ServiceAccount {
            account: account.id(),
            uid: Some(account.uid.clone()),
        }],
        import_pair: None,
    };
    policy.bindings.push(registry.clone());
    repo.set_iam_policy(SYSTEM_PROJECT_RESOURCE, policy)
        .await
        .unwrap();
    repo.bootstrap_system_identity(&bootstrap, &[seed])
        .await
        .unwrap();
    let policy = repo.get_iam_policy(SYSTEM_PROJECT_RESOURCE).await.unwrap();
    assert_eq!(policy.bindings.len(), 2);
    assert_eq!(policy.bindings[0], registry);
    assert_eq!(policy.bindings[1].role, "system.control");
}

#[tokio::test]
async fn command_authorization_requires_the_certificate_nodes_current_assignment() {
    use crate::{
        AuthorizationContext, ComponentKind, ResourceName, SYSTEM_PROJECT, SYSTEM_PROJECT_RESOURCE,
    };
    let repo = IamRepo::new(MemStore::new());
    repo.reserve_system_project().await.unwrap();
    let account = repo
        .create_service_account(SYSTEM_PROJECT, "agent")
        .await
        .unwrap();
    let member = Member::ServiceAccount {
        account: account.id(),
        uid: Some(account.uid.clone()),
    };
    let principal = Principal::new(member.clone(), vec![], Provenance::Native).unwrap();
    let mut policy = repo.get_iam_policy(SYSTEM_PROJECT_RESOURCE).await.unwrap();
    policy.bindings.push(Binding {
        role: "system.node-agent".into(),
        members: vec![member],
        import_pair: None,
    });
    repo.set_iam_policy(SYSTEM_PROJECT_RESOURCE, policy)
        .await
        .unwrap();

    let (_, mut seed) = system_seed();
    seed.instance.identity.trust.component = ComponentKind::NodeAgent;
    let caller = &seed.instance.identity;
    let mut other_kind = caller.clone();
    other_kind.trust.component = ComponentKind::Control;
    let target = ResourceName::parse(SYSTEM_PROJECT_RESOURCE).unwrap();
    let wanted = ["system:commands.authorize"];
    for (context, allowed) in [
        (AuthorizationContext::None, false),
        (
            AuthorizationContext::AuthorizeCommand {
                caller,
                target_region: &caller.trust.region,
                target_node: &caller.node_id,
                target_assignment_id: &caller.assignment_id,
            },
            true,
        ),
        (
            AuthorizationContext::AuthorizeCommand {
                caller,
                target_region: "region-two",
                target_node: &caller.node_id,
                target_assignment_id: &caller.assignment_id,
            },
            false,
        ),
        (
            AuthorizationContext::AuthorizeCommand {
                caller,
                target_region: &caller.trust.region,
                target_node: "different-node",
                target_assignment_id: &caller.assignment_id,
            },
            false,
        ),
        (
            AuthorizationContext::AuthorizeCommand {
                caller,
                target_region: &caller.trust.region,
                target_node: &caller.node_id,
                target_assignment_id: "8653ed20-be70-4cc5-aaf6-6fa6341185eb",
            },
            false,
        ),
        (
            AuthorizationContext::AuthorizeCommand {
                caller: &other_kind,
                target_region: &caller.trust.region,
                target_node: &caller.node_id,
                target_assignment_id: &caller.assignment_id,
            },
            false,
        ),
    ] {
        let (grants, _) = repo
            .authorize(&principal, target, &wanted, context)
            .await
            .unwrap();
        assert_eq!(grants.contains(wanted[0]), allowed);
    }
}
