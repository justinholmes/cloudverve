//! IAM members, predefined roles, allow policy evaluation, and persistence.

pub mod eval;
pub mod member;
pub mod permission;
pub mod policy;
pub mod repo;
pub mod roles;

pub use eval::{
    test_permissions, test_permissions_without_wildcards, Principal, PrincipalError, Provenance,
};
pub use member::{Member, MemberParseError};
pub use permission::{permission_registry, Permission, UnknownPermission};
pub use policy::{Binding, Policy, PolicyError};
pub use repo::{
    IamError, IamMutation, IamRepo, PolicySnapshot, Project, RepoError, ServiceAccount,
    ORGANIZATION_ADMIN, ORGANIZATION_ROOT, PROJECT_CREATOR,
};
pub use roles::{role, Role};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn member(value: &str) -> Member {
        value.parse().unwrap()
    }

    fn native(member: Member) -> Principal {
        Principal::new(member, vec![], Provenance::Native).unwrap()
    }

    fn policy(role: &str, members: Vec<Member>) -> Policy {
        Policy {
            version: 1,
            bindings: vec![Binding {
                role: role.into(),
                members,
            }],
            etag: "test-etag".into(),
        }
    }

    #[test]
    fn member_canonicalization() {
        let alice = member(" user:Alice@Example.Internal ");
        assert_eq!(alice.to_string(), "user:alice@example.internal");
        assert_eq!(alice, member("user:alice@example.internal"));
        let account = member("serviceAccount:Job@Example.Internal?uid=Account-1");
        assert_eq!(
            account.to_string(),
            "serviceAccount:job@example.internal?uid=Account-1"
        );
        let workload = "principal://iam.cloudverve/workloadIdentity/proj-01/ns/default/sa/Build";
        assert_eq!(member(workload).to_string(), workload);
        let json = serde_json::to_string(&account).unwrap();
        assert_eq!(serde_json::from_str::<Member>(&json).unwrap(), account);
    }

    #[test]
    fn member_parse_rejects_unknown_prefix() {
        for invalid in [
            "domain:example.internal",
            "allUsers",
            "user:alice",
            "serviceAccount:job@example.internal?uid=",
            "principal://iam.cloudverve/workloadIdentity/UPPER/Build",
        ] {
            assert!(invalid.parse::<Member>().is_err(), "{invalid}");
        }
    }

    #[test]
    fn owner_has_every_project_permission() {
        let owner = role("roles/owner").unwrap().permissions;
        assert_eq!(
            owner.iter().copied().collect::<BTreeSet<_>>(),
            permission_registry()
                .iter()
                .copied()
                .filter(|permission| {
                    !permission.starts_with("resourcemanager.organizations.")
                        && *permission != "resourcemanager.projects.create"
                })
                .collect::<BTreeSet<_>>()
        );
    }

    #[test]
    fn editor_excludes_sensitive_permissions() {
        let editor = role("roles/editor").unwrap().permissions;
        let viewer = role("roles/viewer").unwrap().permissions;
        for permission in [
            "resourcemanager.projects.delete",
            "compute.vms.tunnel",
            "compute.instances.getSerialPortOutput",
            "secretmanager.versions.access",
            "cloudkms.cryptoKeyVersions.useToEncrypt",
            "cloudkms.cryptoKeyVersions.useToDecrypt",
            "iam.serviceAccounts.actAs",
            "iam.serviceAccounts.getAccessToken",
            "iam.serviceAccounts.signJwt",
            "iam.serviceAccountKeys.create",
        ] {
            assert!(!editor.contains(&permission), "{permission}");
            assert!(!viewer.contains(&permission), "{permission}");
        }
        for permission in permission_registry()
            .iter()
            .filter(|permission| permission.ends_with(".setIamPolicy"))
        {
            assert!(!editor.contains(permission), "{permission}");
        }
    }

    #[test]
    fn editor_includes_viewer() {
        let editor = role("roles/editor").unwrap().permissions;
        let viewer = role("roles/viewer").unwrap().permissions;
        for permission in viewer {
            assert!(editor.contains(permission), "{permission}");
        }
        for permission in [
            "iam.roles.get",
            "iam.roles.list",
            "iam.serviceAccounts.get",
            "iam.serviceAccounts.list",
            "resourcemanager.projects.getIamPolicy",
        ] {
            assert!(viewer.contains(&permission), "{permission}");
        }
        for resource in [
            "compute.instances",
            "compute.disks",
            "compute.networks",
            "compute.firewalls",
            "storage.buckets",
            "storage.objects",
            "cloudkms.keyRings",
            "cloudkms.cryptoKeys",
            "secretmanager.secrets",
        ] {
            for verb in ["create", "update", "delete"] {
                let permission = format!("{resource}.{verb}");
                assert!(editor.contains(&permission.as_str()), "{permission}");
                assert!(!viewer.contains(&permission.as_str()), "{permission}");
            }
        }
    }

    #[test]
    fn non_ascii_member_rejected() {
        for value in [
            "user:\u{212a}@example.internal",
            "serviceAccount:job@example.internal?uid=\u{212a}",
            "group:readers@\u{212a}.internal",
            "principal://iam.cloudverve/workloadIdentity/proj-01/\u{212a}",
            "\u{a0}user:k@example.internal",
        ] {
            assert!(value.parse::<Member>().is_err(), "{value}");
        }
        assert_eq!(
            member("user:Alice@XN--BCHER-KVA.example.internal").to_string(),
            "user:alice@xn--bcher-kva.example.internal"
        );
        let aliased = Member::User("\u{212a}@example.internal".into());
        assert!(serde_json::to_string(&aliased).is_err());
        assert_eq!(
            Principal::new(aliased, vec![], Provenance::Native),
            Err(PrincipalError::InvalidMember(MemberParseError::NonAscii))
        );
    }

    #[test]
    fn registry_covers_serial_output_and_s3_operations() {
        for permission in [
            "compute.instances.getSerialPortOutput",
            "storage.multipartUploads.create",
            "storage.multipartUploads.list",
            "storage.multipartUploads.abort",
            "storage.multipartUploads.listParts",
            "storage.objects.getVersion",
            "storage.objects.listVersions",
            "storage.objects.deleteVersion",
        ] {
            assert!(permission_registry().contains(permission), "{permission}");
        }
    }

    #[test]
    fn binding_grants_union_of_project_and_resource() {
        let alice = member("user:alice@example.internal");
        let project = policy("roles/compute.viewer", vec![alice.clone()]);
        let resource = policy("roles/storage.objectCreator", vec![alice]);
        let principal = native(Member::User(" Alice@Example.Internal ".into()));
        assert_eq!(
            test_permissions(
                &principal,
                &[&project, &resource],
                &[
                    "compute.instances.get",
                    "storage.objects.create",
                    "storage.objects.create",
                    "storage.objects.delete",
                    "unknown.resource.get"
                ],
            ),
            BTreeSet::from([
                "compute.instances.get".into(),
                "storage.objects.create".into()
            ])
        );
    }

    #[test]
    fn group_membership_grants() {
        let policy = policy(
            "roles/viewer",
            vec![member("group:Readers@Example.Internal")],
        );
        let alice = member("user:alice@example.internal");
        let wanted = ["storage.objects.get"];
        assert!(test_permissions(&native(alice.clone()), &[&policy], &wanted).is_empty());
        let principal = Principal::new(
            alice,
            vec![" READERS@Example.Internal ".into()],
            Provenance::Native,
        )
        .unwrap();
        assert_eq!(
            test_permissions(&principal, &[&policy], &wanted),
            BTreeSet::from([wanted[0].into()])
        );
    }

    #[test]
    fn all_authenticated_users_requires_authenticated_principal() {
        let policy = policy("roles/viewer", vec![Member::AllAuthenticatedUsers]);
        let wanted = ["storage.objects.get"];
        for value in [
            "user:alice@example.internal",
            "serviceAccount:job@example.internal?uid=Account-1",
            "principal://iam.cloudverve/workloadIdentity/proj-01/Build",
        ] {
            let principal = native(member(value));
            assert_eq!(
                test_permissions(&principal, &[&policy], &wanted),
                BTreeSet::from([wanted[0].into()])
            );
        }
        for member in [
            Member::AllAuthenticatedUsers,
            member("group:readers@example.internal"),
            Member::User(String::new()),
        ] {
            assert!(Principal::new(member, vec![], Provenance::Native).is_err());
        }
    }

    #[test]
    fn federated_excluded_from_all_authenticated_users() {
        let workload = member("principal://iam.cloudverve/workloadIdentity/proj-01/Build");
        let principal = Principal::new(
            workload.clone(),
            vec![],
            Provenance::Federated {
                issuer: "https://issuer.example.internal".into(),
            },
        )
        .unwrap();
        let broad = policy("roles/viewer", vec![Member::AllAuthenticatedUsers]);
        let direct = policy("roles/viewer", vec![workload]);
        let wanted = ["storage.objects.get"];
        assert!(test_permissions(&principal, &[&broad], &wanted).is_empty());
        assert_eq!(
            test_permissions(&principal, &[&direct], &wanted),
            BTreeSet::from([wanted[0].into()])
        );
    }

    #[test]
    fn policy_validate_rejects_unknown_role_and_dedups_members() {
        let alice = member("user:alice@example.internal");
        let mut unknown = policy("roles/unknown", vec![alice.clone()]);
        assert!(unknown.validate().is_err());
        let mut invalid = policy("roles/viewer", vec![Member::User("invalid".into())]);
        assert!(invalid.validate().is_err());
        let mut invalid_version = policy("roles/viewer", vec![alice.clone()]);
        invalid_version.version = 2;
        assert!(invalid_version.validate().is_err());
        let mut repeated = policy(
            "roles/viewer",
            vec![
                Member::User(" Alice@Example.Internal ".into()),
                alice.clone(),
            ],
        );
        repeated.bindings.push(Binding {
            role: "roles/editor".into(),
            members: vec![],
        });
        repeated.validate().unwrap();
        assert_eq!(repeated, policy("roles/viewer", vec![alice]));
        assert_eq!(
            serde_json::to_value(&repeated).unwrap(),
            serde_json::json!({"version": 1, "bindings": [{"role": "roles/viewer", "members": ["user:alice@example.internal"]}], "etag": "test-etag"})
        );
        assert!(serde_json::from_value::<Binding>(serde_json::json!({
            "role": "roles/viewer", "members": ["user:alice@example.internal"], "condition": {}
        }))
        .is_err());
    }

    #[test]
    fn service_account_uid_mismatch_does_not_match() {
        let binding = policy(
            "roles/viewer",
            vec![member("serviceAccount:job@example.internal?uid=old")],
        );
        let wanted = ["storage.objects.get"];
        for value in [
            "serviceAccount:job@example.internal?uid=new",
            "serviceAccount:job@example.internal?uid=OLD",
            "serviceAccount:other@example.internal?uid=old",
        ] {
            let principal = native(member(value));
            assert!(test_permissions(&principal, &[&binding], &wanted).is_empty());
        }
        let principal = native(member("serviceAccount:JOB@example.internal?uid=old"));
        assert_eq!(
            test_permissions(&principal, &[&binding], &wanted),
            BTreeSet::from([wanted[0].into()])
        );
    }

    #[test]
    fn uidless_service_account_is_inert() {
        let uidless = member("serviceAccount:job@example.internal");
        let principal = native(member("serviceAccount:job@example.internal?uid=current"));
        let mut policy = policy("roles/viewer", vec![uidless.clone()]);
        policy.validate().unwrap();
        assert!(test_permissions(&principal, &[&policy], &["storage.objects.get"]).is_empty());
        assert_eq!(
            Principal::new(uidless, vec![], Provenance::Native),
            Err(PrincipalError::MissingServiceAccountUid)
        );
    }

    #[test]
    fn deleted_members_are_preserved_and_inert() {
        let tombstone = member(" deleted:serviceAccount:JOB@Example.Internal?uid=Old ");
        let canonical = "deleted:serviceAccount:job@example.internal?uid=Old";
        assert_eq!(tombstone.to_string(), canonical);
        assert_eq!(
            Principal::new(tombstone.clone(), vec![], Provenance::Native),
            Err(PrincipalError::NotAnIdentity)
        );
        let mut policy = policy(
            "roles/viewer",
            vec![
                tombstone,
                member("deleted:user:alice@example.internal?uid=Old"),
                member("deleted:group:readers@example.internal?uid=Old"),
            ],
        );
        policy.validate().unwrap();
        let json = serde_json::to_string(&policy).unwrap();
        assert_eq!(serde_json::from_str::<Policy>(&json).unwrap(), policy);
        assert_eq!(policy.bindings[0].members[0].to_string(), canonical);
        let account = native(member("serviceAccount:job@example.internal?uid=Old"));
        let alice = Principal::new(
            member("user:alice@example.internal"),
            vec!["readers@example.internal".into()],
            Provenance::Native,
        )
        .unwrap();
        for principal in [account, alice] {
            assert!(test_permissions(&principal, &[&policy], &["storage.objects.get"]).is_empty());
        }
    }
}
