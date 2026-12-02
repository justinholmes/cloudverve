use super::*;
use crate::{resource::network_key, AuthorizationContext, ResourceKind, ResourceName, Scope};
use cv_meta::{Compare, Op};

pub(super) const NETWORK: &str = "projects/sample-project/networks/internal";
const FIREWALL: &str = "projects/sample-project/firewalls/default-ingress";
const FOREIGN_NETWORK: &str = "projects/other-project/networks/internal";
const NETWORK_ADMIN: &str = "compute.network-admin";
const NETWORK_VIEWER: &str = "compute.network-viewer";
const READS: &[&str] = &[
    "compute:networks.get",
    "compute:networks.list",
    "compute:firewalls.get",
    "compute:firewalls.list",
];
const WRITES_AND_USE: &[&str] = &[
    "compute:networks.create",
    "compute:networks.delete",
    "compute:networks.update",
    "compute:networks.use",
    "compute:firewalls.create",
    "compute:firewalls.delete",
    "compute:firewalls.update",
];
const POLL: &str = "operations:operations.get";

pub(super) async fn stored_network<'a>(
    repo: &IamRepo<MemStore>,
    name: &'a str,
) -> ResourceName<'a> {
    let network = ResourceName::parse(name).unwrap();
    let key = network_key(network).unwrap();
    let value = serde_json::to_vec(&serde_json::json!({ "name": name })).unwrap();
    repo.store.put(key, value, None).await.unwrap();
    network
}

async fn add_binding(repo: &IamRepo<MemStore>, resource: &str, role: &str, member: &str) {
    let mut policy = repo.get_iam_policy(resource).await.unwrap();
    policy.bindings.push(binding(role, member));
    repo.set_iam_policy(resource, policy).await.unwrap();
}

#[tokio::test]
async fn networking_role_catalogue_and_targets_match_0003() {
    use std::collections::BTreeSet;

    let repo = project_repo().await;
    create_disk_policy_fixture(&repo, ATTACHMENT_DISK, uuid::Uuid::from_u128(1)).await;
    let alice = identity(DELEGATOR, vec![]);
    let project = ResourceName::parse(RESOURCE).unwrap();
    let network = ResourceName::parse(NETWORK).unwrap();
    let firewall = ResourceName::parse(FIREWALL).unwrap();
    let vm = ResourceName::parse(ATTACHMENT_VM).unwrap();
    let account = ResourceName::parse(ACCOUNT_RESOURCE).unwrap();
    assert_eq!(network.kind(), ResourceKind::Network);
    assert_eq!(firewall.kind(), ResourceKind::Firewall);
    for bad in [
        "projects/sample-project/networks/Internal",
        "projects/sample-project/firewalls/-ingress",
        "projects/sample-project/networks/internal/",
        "projects/sample-project/firewalls/default/rule",
    ] {
        assert!(ResourceName::parse(bad).is_err(), "{bad}");
    }
    assert_eq!(network.policy_ancestors().collect::<Vec<_>>(), [project]);
    assert_eq!(firewall.policy_ancestors().collect::<Vec<_>>(), [project]);

    for role in [NETWORK_VIEWER, NETWORK_ADMIN] {
        let definition = crate::role(role).unwrap();
        let mut expected: BTreeSet<_> = READS.iter().copied().collect();
        if role == NETWORK_ADMIN {
            expected.extend(WRITES_AND_USE.iter().copied());
            expected.insert(POLL);
        }
        assert_eq!(definition.scopes, [Scope::Project]);
        assert_eq!(
            definition
                .permissions
                .iter()
                .copied()
                .collect::<BTreeSet<_>>(),
            expected
        );
        for resource in [ATTACHMENT_VM, ATTACHMENT_DISK, NETWORK, FIREWALL] {
            let mut policy = repo.get_iam_policy(resource).await.unwrap();
            policy.bindings.push(binding(role, DELEGATOR));
            assert!(matches!(
                repo.set_iam_policy(resource, policy).await,
                Err(IamError::InvalidArgument(_))
            ));
        }

        let mut policy = repo.get_iam_policy(RESOURCE).await.unwrap();
        policy.bindings = vec![binding(role, DELEGATOR)];
        repo.set_iam_policy(RESOURCE, policy).await.unwrap();
        for &permission in READS.iter().chain(WRITES_AND_USE) {
            let (collection, verb) = permission.split_once('.').unwrap();
            let instance = if collection == "compute:networks" {
                network
            } else {
                firewall
            };
            let required_target = if matches!(verb, "create" | "list") {
                project
            } else {
                instance
            };
            for target in [project, network, firewall, vm] {
                let (grants, _) = repo
                    .authorize(&alice, target, &[permission], AuthorizationContext::None)
                    .await
                    .unwrap();
                assert_eq!(
                    grants.contains(permission),
                    expected.contains(permission) && target == required_target,
                    "{role} {permission} {target:?}"
                );
            }
        }
        for (target, permission) in [
            (project, "compute:vms.create"),
            (project, "iam:policies.set"),
            (project, POLL),
            (vm, "compute:vms.update"),
            (vm, "compute:vms.tunnel"),
            (account, "iam:service-accounts.mint-access-token"),
            (account, "iam:service-accounts.mint-id-token"),
        ] {
            assert!(repo
                .authorize(&alice, target, &[permission], AuthorizationContext::None)
                .await
                .unwrap()
                .0
                .is_empty());
        }
    }
}

#[tokio::test]
async fn vm_attachment_requires_vm_and_network_grants_in_one_project() {
    let repo = project_repo().await;
    repo.create_project("other-project").await.unwrap();
    let vm = ResourceName::parse(ATTACHMENT_VM).unwrap();
    let network = stored_network(&repo, NETWORK).await;
    let foreign = stored_network(&repo, FOREIGN_NETWORK).await;
    let alice = identity(DELEGATOR, vec![]);
    let bob_name = "user:bob@example.internal";
    let bob = identity(bob_name, vec![]);
    add_binding(&repo, ATTACHMENT_VM, "compute.vm-admin", DELEGATOR).await;
    add_binding(&repo, RESOURCE, NETWORK_ADMIN, bob_name).await;
    for caller in [&alice, &bob] {
        for creating in [false, true] {
            assert!(matches!(
                repo.authorize_vm_attachments(caller, vm, creating, &[], &[network])
                    .await,
                Err(IamError::PermissionDenied(_))
            ));
        }
    }

    add_binding(&repo, RESOURCE, NETWORK_ADMIN, DELEGATOR).await;
    repo.authorize_vm_attachments(&alice, vm, false, &[], &[network])
        .await
        .unwrap();
    assert!(matches!(
        repo.authorize_vm_attachments(&alice, vm, true, &[], &[network])
            .await,
        Err(IamError::PermissionDenied(_))
    ));
    add_binding(&repo, RESOURCE, "project.editor", DELEGATOR).await;
    add_binding(&repo, "projects/other-project", NETWORK_ADMIN, DELEGATOR).await;
    assert!(repo
        .authorize(
            &alice,
            foreign,
            &["compute:networks.use"],
            AuthorizationContext::None
        )
        .await
        .unwrap()
        .0
        .contains("compute:networks.use"));
    for creating in [false, true] {
        assert!(matches!(
            repo.authorize_vm_attachments(&alice, vm, creating, &[], &[foreign])
                .await,
            Err(IamError::PermissionDenied(_))
        ));
    }

    let compares = repo
        .authorize_vm_attachments(&alice, vm, true, &[], &[network])
        .await
        .unwrap();
    let key = network_key(network).unwrap();
    let record = repo.store.get(&key).await.unwrap().unwrap();
    assert!(compares.contains(&Compare::ModRevision(key.clone(), record.mod_revision)));
    assert!(
        repo.store
            .txn(compares.clone(), vec![], vec![])
            .await
            .unwrap()
            .succeeded
    );
    repo.store.delete(key).await.unwrap();
    assert!(matches!(
        repo.authorize_vm_attachments(&alice, vm, true, &[], &[network])
            .await,
        Err(IamError::NotFound(_))
    ));
    stored_network(&repo, NETWORK).await;
    assert!(
        !repo
            .store
            .txn(compares, vec![], vec![])
            .await
            .unwrap()
            .succeeded
    );

    let compares = repo
        .authorize_vm_attachments(&alice, vm, true, &[], &[network])
        .await
        .unwrap();
    let mut policy = repo.get_iam_policy(RESOURCE).await.unwrap();
    policy.bindings.clear();
    repo.set_iam_policy(RESOURCE, policy).await.unwrap();
    let vm_key = b"/test/new-vm".to_vec();
    assert!(
        !repo
            .store
            .txn(
                compares,
                vec![Op::Put {
                    key: vm_key.clone(),
                    value: vec![],
                    lease: None,
                }],
                vec![]
            )
            .await
            .unwrap()
            .succeeded
    );
    assert!(repo.store.get(&vm_key).await.unwrap().is_none());
}

#[tokio::test]
async fn network_use_delegation_checks_assumable_account_vm_authority() {
    const TEAM: &str = "compute-team@example.internal";
    const GROUP: &str = "group:compute-team@example.internal";
    const RECIPIENT: &str = "sa:sample-project/worker";

    for (network_grantee, assumption_grantee, recipient_role) in [
        (DELEGATOR, DELEGATOR, "compute.vm-admin"),
        (GROUP, GROUP, "compute.vm-admin"),
        (DELEGATOR, GROUP, "compute.admin"),
    ] {
        let repo = account_repo().await;
        let caller = identity(DELEGATOR, vec![TEAM.to_string()]);
        add_binding(&repo, RESOURCE, NETWORK_ADMIN, network_grantee).await;
        let mut proposed = repo.get_iam_policy(RESOURCE).await.unwrap();
        proposed.bindings.push(binding(NETWORK_ADMIN, RECIPIENT));
        assert!(matches!(
            repo.plan_policy_write(&caller, RESOURCE, proposed).await,
            Err(IamError::PermissionDenied(_))
        ));

        add_binding(&repo, RESOURCE, "iam.policy-admin", DELEGATOR).await;
        add_binding(&repo, ATTACHMENT_VM, recipient_role, RECIPIENT).await;
        let mut proposed = repo.get_iam_policy(RESOURCE).await.unwrap();
        proposed.bindings.push(binding(NETWORK_ADMIN, RECIPIENT));
        assert!(repo
            .plan_policy_write(&caller, RESOURCE, proposed.clone())
            .await
            .is_ok());
        add_binding(&repo, ACCOUNT_RESOURCE, "iam.sa-user", assumption_grantee).await;
        assert!(matches!(
            repo.plan_policy_write(&caller, RESOURCE, proposed.clone())
                .await,
            Err(IamError::PermissionDenied(_))
        ));

        add_binding(&repo, ATTACHMENT_VM, recipient_role, DELEGATOR).await;
        assert!(repo
            .plan_policy_write(&caller, RESOURCE, proposed)
            .await
            .is_ok());
    }

    let repo = project_repo().await;
    let caller = identity(DELEGATOR, vec![]);
    add_binding(&repo, RESOURCE, "iam.policy-admin", DELEGATOR).await;
    add_binding(&repo, RESOURCE, NETWORK_VIEWER, DELEGATOR).await;
    let mut proposed = repo.get_iam_policy(RESOURCE).await.unwrap();
    proposed
        .bindings
        .push(binding(NETWORK_ADMIN, "user:bob@example.internal"));
    assert!(matches!(
        repo.plan_policy_write(&caller, RESOURCE, proposed).await,
        Err(IamError::PermissionDenied(_))
    ));
}

#[tokio::test]
async fn foreign_vm_authority_cannot_combine_with_delegated_network_use() {
    let repo = account_repo().await;
    repo.create_project("other-project").await.unwrap();
    let caller = identity(DELEGATOR, vec![]);
    let recipient = "sa:sample-project/worker";
    add_binding(&repo, RESOURCE, NETWORK_ADMIN, DELEGATOR).await;
    add_binding(&repo, RESOURCE, "iam.policy-admin", DELEGATOR).await;
    add_binding(&repo, ACCOUNT_RESOURCE, "iam.sa-user", DELEGATOR).await;
    add_binding(
        &repo,
        "projects/other-project/zones/east/vms/worker",
        "compute.vm-admin",
        recipient,
    )
    .await;
    let mut proposed = repo.get_iam_policy(RESOURCE).await.unwrap();
    proposed.bindings.push(binding(NETWORK_ADMIN, recipient));
    assert!(matches!(
        repo.plan_policy_write(&caller, RESOURCE, proposed).await,
        Err(IamError::PermissionDenied(_))
    ));
}

#[tokio::test]
async fn onward_delegation_via_assumable_policy_writer_rejected() {
    const RELAY: &str = "sa:sample-project/relay";
    const RELAY_RESOURCE: &str = "projects/sample-project/service-accounts/relay";
    const WRITER: &str = "sa:sample-project/writer";
    const WRITER_RESOURCE: &str = "projects/sample-project/service-accounts/writer";
    const WORKER: &str = "sa:sample-project/worker";

    let repo = account_repo().await;
    for account in ["relay", "writer"] {
        repo.create_service_account(PROJECT, account).await.unwrap();
    }
    let caller = identity(DELEGATOR, vec![]);
    add_binding(&repo, RESOURCE, NETWORK_ADMIN, DELEGATOR).await;
    add_binding(&repo, RESOURCE, "iam.policy-admin", DELEGATOR).await;
    add_binding(&repo, RESOURCE, "iam.policy-admin", WRITER).await;
    add_binding(&repo, ATTACHMENT_VM, "compute.vm-admin", WORKER).await;
    add_binding(&repo, RELAY_RESOURCE, "iam.sa-user", DELEGATOR).await;
    add_binding(&repo, WRITER_RESOURCE, "iam.sa-user", RELAY).await;

    let mut proposed = repo.get_iam_policy(RESOURCE).await.unwrap();
    proposed.bindings.extend([
        binding(NETWORK_ADMIN, WRITER),
        binding(NETWORK_VIEWER, WORKER),
    ]);
    let before = repo
        .plan_policy_write(&caller, RESOURCE, proposed.clone())
        .await
        .unwrap();

    // The original caller can now use the worker. The writer still cannot.
    // The proposed read grant makes the worker affected by this replacement.
    add_binding(&repo, ACCOUNT_RESOURCE, "iam.sa-user", DELEGATOR).await;
    assert!(matches!(
        repo.commit(before, IamError::Aborted("IAM changed".into()))
            .await,
        Err(IamError::Aborted(_))
    ));
    assert!(matches!(
        repo.plan_policy_write(&caller, RESOURCE, proposed).await,
        Err(IamError::PermissionDenied(_))
    ));

    // Adding the writer's policy authority in the same replacement has the same effect.
    let mut policy = repo.get_iam_policy(RESOURCE).await.unwrap();
    policy.bindings.retain(|row| {
        row.role != "iam.policy-admin"
            || row
                .members
                .iter()
                .all(|member| !member.to_string().starts_with(WRITER))
    });
    let mut combined = repo.set_iam_policy(RESOURCE, policy).await.unwrap();
    combined.bindings.push(binding(NETWORK_ADMIN, WRITER));
    let for_non_writer = repo
        .plan_policy_write(&caller, RESOURCE, combined.clone())
        .await
        .unwrap();
    combined.bindings.extend([
        binding("iam.policy-admin", WRITER),
        binding(NETWORK_VIEWER, WORKER),
    ]);
    assert!(matches!(
        repo.plan_policy_write(&caller, RESOURCE, combined).await,
        Err(IamError::PermissionDenied(_))
    ));

    // Recheck the affected account when network administration is committed first.
    repo.commit(for_non_writer, IamError::Internal)
        .await
        .unwrap();
    let mut proposed = repo.get_iam_policy(RESOURCE).await.unwrap();
    proposed.bindings.extend([
        binding("iam.policy-admin", WRITER),
        binding(NETWORK_VIEWER, WORKER),
    ]);
    assert!(matches!(
        repo.plan_policy_write(&caller, RESOURCE, proposed).await,
        Err(IamError::PermissionDenied(_))
    ));
}

#[tokio::test]
async fn combined_permissions_via_assumable_account_rejected() {
    let repo = account_repo().await;
    let caller = identity(DELEGATOR, vec![]);
    add_binding(&repo, RESOURCE, NETWORK_ADMIN, DELEGATOR).await;
    add_binding(&repo, RESOURCE, "iam.policy-admin", DELEGATOR).await;
    add_binding(&repo, ACCOUNT_RESOURCE, "iam.sa-user", DELEGATOR).await;
    add_binding(
        &repo,
        ATTACHMENT_VM,
        "compute.vm-admin",
        "sa:sample-project/worker",
    )
    .await;

    let mut proposed = repo.get_iam_policy(RESOURCE).await.unwrap();
    // This selector grants effective network use, even though the role cannot
    // itself be delegated using wildcard-derived authority.
    proposed
        .bindings
        .push(binding(NETWORK_ADMIN, "authenticated"));
    assert!(matches!(
        repo.plan_policy_write(&caller, RESOURCE, proposed.clone())
            .await,
        Err(IamError::PermissionDenied(_))
    ));
    add_binding(&repo, ATTACHMENT_VM, "compute.vm-admin", DELEGATOR).await;
    assert!(repo
        .plan_policy_write(&caller, RESOURCE, proposed)
        .await
        .is_ok());
}

#[tokio::test]
async fn onward_writer_policy_write_authority_rejected() {
    const RELAY: &str = "sa:sample-project/relay";
    const WRITER: &str = "sa:sample-project/worker";
    let repo = account_repo().await;
    let relay = repo.create_service_account(PROJECT, "relay").await.unwrap();
    let caller = identity(DELEGATOR, vec![]);
    add_binding(&repo, &relay.name, "iam.sa-user", DELEGATOR).await;
    add_binding(&repo, ACCOUNT_RESOURCE, "iam.sa-user", RELAY).await;
    add_binding(&repo, RESOURCE, "iam.policy-admin", DELEGATOR).await;
    add_binding(&repo, RESOURCE, NETWORK_ADMIN, DELEGATOR).await;
    add_binding(&repo, RESOURCE, NETWORK_ADMIN, "authenticated").await;
    add_binding(&repo, ATTACHMENT_VM, "compute.vm-admin", WRITER).await;

    let mut proposed = repo.get_iam_policy(RESOURCE).await.unwrap();
    proposed.bindings.push(binding("iam.policy-admin", WRITER));
    assert!(matches!(
        repo.plan_policy_write(&caller, RESOURCE, proposed.clone())
            .await,
        Err(IamError::PermissionDenied(_))
    ));
    add_binding(&repo, ATTACHMENT_VM, "compute.vm-admin", DELEGATOR).await;
    assert!(repo
        .plan_policy_write(&caller, RESOURCE, proposed)
        .await
        .is_ok());
}

#[tokio::test]
async fn new_actas_grant_expanding_closure_rejected() {
    let repo = account_repo().await;
    let relay = repo.create_service_account(PROJECT, "relay").await.unwrap();
    let caller = identity(DELEGATOR, vec![]);
    add_binding(&repo, &relay.name, "iam.sa-user", DELEGATOR).await;
    add_binding(&repo, ACCOUNT_RESOURCE, "iam.sa-policy-admin", DELEGATOR).await;
    add_binding(
        &repo,
        ATTACHMENT_VM,
        "compute.vm-admin",
        "sa:sample-project/worker",
    )
    .await;
    let mut proposed = repo.get_iam_policy(ACCOUNT_RESOURCE).await.unwrap();
    let target = ResourceName::parse(ACCOUNT_RESOURCE).unwrap();
    assert!(repo
        .check_delegation_closure(&caller, target, &proposed, false, &[])
        .await
        .is_ok());
    proposed
        .bindings
        .push(binding("iam.sa-user", "sa:sample-project/relay"));

    // Exercise Rule B directly. Rule A independently rejects the same request.
    let changed = repo
        .plan_set_iam_policy(
            ACCOUNT_RESOURCE,
            proposed.clone(),
            repo.iam_epoch().await.unwrap(),
        )
        .await
        .unwrap();
    assert!(matches!(
        repo.check_delegation_closure(&caller, target, &changed.result, false, &[])
            .await,
        Err(IamError::PermissionDenied(_))
    ));
    assert!(matches!(
        repo.plan_policy_write(&caller, ACCOUNT_RESOURCE, proposed)
            .await,
        Err(IamError::PermissionDenied(_))
    ));
}

#[tokio::test]
async fn unaffected_preexisting_permissions_do_not_block() {
    let repo = account_repo().await;
    let caller = identity(DELEGATOR, vec![]);
    let worker = "sa:sample-project/worker";
    add_binding(&repo, ACCOUNT_RESOURCE, "iam.sa-user", DELEGATOR).await;
    add_binding(&repo, ATTACHMENT_VM, "compute.vm-admin", worker).await;
    add_binding(&repo, RESOURCE, NETWORK_ADMIN, worker).await;
    add_binding(&repo, RESOURCE, NETWORK_VIEWER, DELEGATOR).await;
    add_binding(&repo, RESOURCE, "iam.policy-admin", DELEGATOR).await;

    let mut proposed = repo.get_iam_policy(RESOURCE).await.unwrap();
    // The viewer permissions are already effective through network-admin.
    proposed.bindings.extend([
        binding(NETWORK_VIEWER, worker),
        binding(NETWORK_VIEWER, "user:bob@example.internal"),
    ]);
    let plan = repo
        .plan_policy_write(&caller, RESOURCE, proposed)
        .await
        .unwrap();
    repo.commit(plan, IamError::Internal).await.unwrap();
}

#[tokio::test]
async fn wildcard_read_grants_do_not_cover_delegation() {
    let repo = project_repo().await;
    let caller = identity(DELEGATOR, vec![]);
    add_binding(&repo, RESOURCE, "iam.policy-admin", DELEGATOR).await;
    add_binding(&repo, RESOURCE, NETWORK_VIEWER, "authenticated").await;
    let mut proposed = repo.get_iam_policy(RESOURCE).await.unwrap();
    proposed
        .bindings
        .push(binding(NETWORK_VIEWER, "user:bob@example.internal"));
    assert!(matches!(
        repo.plan_policy_write(&caller, RESOURCE, proposed).await,
        Err(IamError::PermissionDenied(_))
    ));
}
