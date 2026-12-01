//! IAM members, predefined roles, and allow policy evaluation.

pub mod eval;
pub mod member;
pub mod permission;
pub mod policy;
pub mod roles;

pub use eval::{test_permissions, Principal};
pub use member::{Member, MemberParseError};
pub use permission::{permission_registry, Permission, UnknownPermission};
pub use policy::{Binding, Policy, PolicyError};
pub use roles::{role, Role};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn member(value: &str) -> Member {
        value.parse().unwrap()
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
    fn basic_roles_expand_by_verb() {
        let owner = role("roles/owner").unwrap().permissions;
        let editor = role("roles/editor").unwrap().permissions;
        let viewer = role("roles/viewer").unwrap().permissions;
        assert_eq!(
            owner.iter().copied().collect::<BTreeSet<_>>(),
            *permission_registry()
        );
        for permission in permission_registry() {
            let verb = permission.rsplit_once('.').unwrap().1;
            assert_eq!(
                viewer.contains(permission),
                matches!(verb, "get" | "list"),
                "{permission}"
            );
            assert_eq!(
                editor.contains(permission),
                verb != "setIamPolicy" && !permission.starts_with("iam."),
                "{permission}"
            );
        }
    }

    #[test]
    fn binding_grants_union_of_project_and_resource() {
        let alice = member("user:alice@example.internal");
        let project = policy("roles/compute.viewer", vec![alice.clone()]);
        let resource = policy("roles/storage.objectCreator", vec![alice]);
        let principal = Principal {
            member: Member::User(" Alice@Example.Internal ".into()),
            groups: vec![],
        };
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
        let mut principal = Principal {
            member: member("user:alice@example.internal"),
            groups: vec![],
        };
        let wanted = ["storage.objects.get"];
        assert!(test_permissions(&principal, &[&policy], &wanted).is_empty());
        principal.groups.push(" READERS@Example.Internal ".into());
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
            let principal = Principal {
                member: member(value),
                groups: vec![],
            };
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
            let principal = Principal {
                member,
                groups: vec!["readers@example.internal".into()],
            };
            assert!(test_permissions(&principal, &[&policy], &wanted).is_empty());
        }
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
        let policy = policy(
            "roles/viewer",
            vec![member("serviceAccount:job@example.internal?uid=old")],
        );
        let wanted = ["storage.objects.get"];
        for value in [
            "serviceAccount:job@example.internal?uid=new",
            "serviceAccount:job@example.internal",
        ] {
            let principal = Principal {
                member: member(value),
                groups: vec![],
            };
            assert!(test_permissions(&principal, &[&policy], &wanted).is_empty());
        }
        let principal = Principal {
            member: member("serviceAccount:JOB@example.internal?uid=old"),
            groups: vec![],
        };
        assert_eq!(
            test_permissions(&principal, &[&policy], &wanted),
            BTreeSet::from([wanted[0].into()])
        );
    }
}
