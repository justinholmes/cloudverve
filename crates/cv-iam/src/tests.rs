use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::{resource::resolve_secret_version, roles::Condition};

const UID: &str = "02c08df6-2631-4df0-8e31-9ba9a6ec961d";

#[test]
fn principal_spellings_round_trip() {
    let inputs = [
        (
            "user:\x0B\x0C Alice.Test+Ops@Example.Internal\t\r\n",
            "user:alice.test+ops@example.internal",
        ),
        (
            "group: Readers@Example.Internal ",
            "group:readers@example.internal",
        ),
        ("sa:billing-prod/exporter", "sa:billing-prod/exporter"),
        (
            "workload:billing-prod/vm-1234",
            "workload:billing-prod/vm-1234",
        ),
        ("agent:billing-prod/compute", "agent:billing-prod/compute"),
        ("agent:billing-prod/storage", "agent:billing-prod/storage"),
        ("agent:billing-prod/secrets", "agent:billing-prod/secrets"),
        ("authenticated", "authenticated"),
    ];
    for (input, canonical) in inputs
        .into_iter()
        .map(|(input, canonical)| (input.into(), canonical.into()))
        .chain(
            [
                format!("sa:billing-prod/exporter#{UID}"),
                format!("deleted:sa:billing-prod/exporter#{UID}"),
            ]
            .map(|name| (name.clone(), name)),
        )
    {
        let member = input.parse::<Member>().unwrap();
        assert_eq!(member.to_string(), canonical);
        assert_eq!(
            serde_json::from_str::<Member>(&serde_json::to_string(&member).unwrap()).unwrap(),
            member
        );
    }
}

#[test]
fn malformed_principals_are_rejected() {
    let invalid = [
        "user:a/b@example.internal",
        "user:a#tag@example.internal",
        "user:a:b@example.internal",
        "user:é@example.internal",
        "group:reader@example.internal\u{a0}",
        "user:a..b@example.internal",
        "user:\"alice\"@example.internal",
        "user:a@@example.internal",
        "user:a@exa_mple.internal",
        "user:a@-example.internal",
        "user:a@local.",
        " sa:billing-prod/agent",
        "sa:org/agent",
        "sa:billing-prod/Agent",
        "sa:billing-prod/agent#",
        "sa:billing-prod/agent#bad",
        "workload:billing-prod/two/parts",
        "agent:billing-prod/iam",
        "deleted:user:a@example.internal",
        "deleted:sa:billing-prod/agent",
        "domain:example.internal",
        "user:alice",
    ];
    for input in invalid.into_iter().map(str::to_owned).chain([
        format!("sa:billing-prod/exporter#{}", UID.to_ascii_uppercase()),
        format!("sa:billing-prod/exporter#{UID}#extra"),
        format!("user:{}@example.internal", "a".repeat(65)),
        format!("user:a@{}.internal", "a".repeat(64)),
        format!(
            "group:{}@{}.{}.{}",
            "a".repeat(64),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62)
        ),
        format!("workload:billing-prod/{}", "a".repeat(64)),
    ]) {
        assert!(input.parse::<Member>().is_err(), "{input}");
    }
    let email = format!(
        "user:{}@{}.{}.{}",
        "a".repeat(64),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    assert_eq!(email.len() - "user:".len(), 254);
    assert_eq!(email.parse::<Member>().unwrap().to_string(), email);
}

#[test]
fn selector_matching_respects_provenance_group_and_uid() {
    let account: Member = format!("sa:billing-prod/exporter#{UID}").parse().unwrap();
    let native = Principal::new(
        account.clone(),
        vec![" Readers@Example.Internal ".into()],
        Provenance::Native,
    )
    .unwrap();
    let external = Principal::new(
        account.clone(),
        vec![],
        Provenance::Federated {
            issuer: "external".into(),
        },
    )
    .unwrap();
    let group = "group:readers@example.internal".parse().unwrap();
    let mismatch = "sa:billing-prod/exporter#00000000-0000-4000-8000-000000000002"
        .parse()
        .unwrap();
    let uidless = "sa:billing-prod/exporter".parse().unwrap();
    let deleted = format!("deleted:sa:billing-prod/exporter#{UID}")
        .parse()
        .unwrap();
    assert!(native.matches(&account));
    assert!(native.matches(&group));
    assert!(native.matches(&Member::Authenticated));
    assert!(external.matches(&account));
    assert!(!external.matches(&Member::Authenticated));
    assert!(!external.matches(&group));
    for selector in [&mismatch, &uidless, &deleted] {
        assert!(!native.matches(selector));
    }
    for selector in [uidless, deleted, group, Member::Authenticated] {
        assert!(Principal::new(selector, vec![], Provenance::Native).is_err());
    }
}

#[test]
fn resource_names_match_only_full_canonical_templates() {
    use ResourceKind::*;
    let prefix = "projects/operations";
    for (suffix, kind) in [
        ("", Project),
        ("/service-accounts/operations", ServiceAccount),
        (
            "/service-accounts/operations/keys/cvk123",
            ServiceAccountKey,
        ),
        ("/zones/org/vms/kms", Vm),
        ("/zones/org/disks/kms", Disk),
        ("/buckets/org", Bucket),
        ("/regions/region/kms/key-rings/ring", KeyRing),
        ("/regions/region/kms/key-rings/ring/keys/key", Key),
        (
            "/regions/region/kms/key-rings/ring/keys/key/versions/1",
            KeyVersion,
        ),
        ("/regions/region/kms/import-jobs/job", ImportJob),
        ("/secrets/secret", Secret),
        (
            "/secrets/secret/versions/18446744073709551615",
            SecretVersion,
        ),
    ] {
        let input = format!("{prefix}{suffix}");
        let name = ResourceName::parse(&input).unwrap();
        assert_eq!(name.kind(), kind);
        assert_eq!(name.as_str(), input);
        assert_eq!(name.project(), Some("operations"));
    }
    for (input, kind) in [
        ("org".to_owned(), Org),
        (format!("org/operations/{UID}"), OrgOperation),
        (format!("projects/project-id/operations/{UID}"), Operation),
    ] {
        assert_eq!(ResourceName::parse(&input).unwrap().kind(), kind);
    }
    for bad in [
        "projects/org",
        "projects/9-first",
        "projects/project-",
        "projects/PROJECT",
        "org/",
        "org/keys/b",
        "projects/first-project/",
        "projects/first-project/zones//vms/id",
        "projects/first-project/regions/r/key-rings/r",
        "projects/first-project/secrets/s/versions/01",
        "projects/first-project/secrets/s/versions/18446744073709551616",
        "projects/first-project/secrets/s/versions/0",
        "projects/first-project/secrets/s/versions/latest",
    ]
    .into_iter()
    .map(str::to_owned)
    .chain([
        format!("org/operations/{}", UID.to_ascii_uppercase()),
        format!("projects/{}", "p".repeat(31)),
        format!("{prefix}/buckets/{}", "b".repeat(64)),
    ]) {
        assert!(ResourceName::parse(&bad).is_err(), "{bad}");
    }
    assert_eq!(
        resolve_secret_version("latest", Some(23), |_| panic!()),
        Some(23)
    );
    assert_eq!(
        resolve_secret_version("release-2", None, |name| (name == "release-2").then_some(2)),
        Some(2)
    );
    assert_eq!(resolve_secret_version("01", None, |_| panic!()), None);
    assert_eq!(
        resolve_secret_version("2-release", None, |_| panic!()),
        None
    );
}

fn kebab(value: &str) -> bool {
    value.split('-').all(|word| {
        !word.is_empty()
            && word
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    })
}

#[test]
fn identifier_format_ci() {
    for role in predefined_roles() {
        let (service, name) = role.name.split_once('.').unwrap();
        assert!(matches!(
            service,
            "org" | "project" | "iam" | "compute" | "storage" | "kms" | "secrets" | "system"
        ));
        assert!(kebab(name), "{}", role.name);
    }
    for permission in permission_registry() {
        let (service, name) = permission.split_once(':').unwrap();
        let (resource, verb) = name.split_once('.').unwrap();
        assert!(matches!(
            service,
            "org"
                | "projects"
                | "iam"
                | "compute"
                | "storage"
                | "kms"
                | "secrets"
                | "operations"
                | "system"
        ));
        assert!(
            kebab(resource) && resource.ends_with('s') && kebab(verb),
            "{permission}"
        );
        assert_eq!(
            permission.parse::<Permission>().unwrap().as_str(),
            *permission
        );
    }
    // Build alternate spellings without registering them as names anywhere in the workspace.
    assert!(role(&["roles", "owner"].join("/")).is_none());
    assert!(["projects", "projects", "create"]
        .join(".")
        .parse::<Permission>()
        .is_err());
    assert!(["service", "Account:worker@example.internal"]
        .concat()
        .parse::<Member>()
        .is_err());
}

#[test]
fn predefined_roles_match_spec_table() {
    let table: BTreeMap<_, _> = include_str!("role_table.txt")
        .lines()
        .map(|line| {
            let mut fields = line.trim_matches('|').split('|').map(str::trim);
            (
                fields.next().unwrap().trim_matches('`'),
                (fields.next().unwrap(), fields.next().unwrap()),
            )
        })
        .collect();
    fn expand(role: &str, table: &BTreeMap<&str, (&str, &str)>) -> BTreeSet<(String, Condition)> {
        let mut result = BTreeSet::new();
        let mut terms = table[role].1.split('`');
        terms.next();
        while let Some(grant) = terms.next() {
            let qualifier = terms.next().unwrap();
            let condition = match qualifier.trim_start() {
                value if value.starts_with("(organization operations)") => Condition::OrgOperation,
                value if value.starts_with("(the caller's own firewall") => {
                    Condition::OwnFirewallOperation
                }
                value if value.starts_with("(the caller's own") => Condition::OwnCreation,
                value if value.starts_with("(project operations)") => Condition::ProjectOperation,
                value if value.starts_with("(only uploads") => Condition::OwnUpload,
                value
                    if value
                        .starts_with("(commands targeting the authenticated agent's own node)") =>
                {
                    Condition::OwnNode
                }
                value if value.starts_with("(bound job)") => Condition::ImportJob,
                value if value.starts_with("(bound target key)") => Condition::ImportKey,
                _ => Condition::Any,
            };
            if let Some((prefix, alternatives)) = grant.split_once('{') {
                result.extend(
                    alternatives
                        .trim_end_matches('}')
                        .split(',')
                        .map(|verb| (format!("{prefix}{verb}"), condition)),
                );
            } else if grant.contains(':') {
                result.insert((grant.into(), condition));
            } else {
                result.extend(expand(grant, table));
            }
        }
        result
    }

    use Scope::*;
    let mut expected_registry = BTreeSet::new();
    for row in predefined_roles() {
        let scopes: Vec<_> = table[row.name]
            .0
            .split(", ")
            .map(|name| match name.trim_matches('`') {
                "org" => Org,
                "Project" => Project,
                "projects/cv-system" => SystemProject,
                "service account" => ServiceAccount,
                "VM" => Vm,
                "disk" => Disk,
                "bucket" => Bucket,
                "key ring" => KeyRing,
                "key" => Key,
                "secret" => Secret,
                "One import job and one target key" | "bound as a pair" => ImportPair,
                scope => panic!("unknown scope {scope}"),
            })
            .collect();
        if scopes == [ImportPair, ImportPair] {
            assert_eq!(row.scopes, [ImportPair], "{}", row.name);
        } else {
            assert_eq!(row.scopes, scopes, "{}", row.name);
        }
        let actual = row
            .grants
            .iter()
            .map(|grant| (grant.permission.to_owned(), grant.condition))
            .collect();
        let expected = expand(row.name, &table);
        assert_eq!(expected, actual, "{}", row.name);
        expected_registry.extend(expected.into_iter().map(|(permission, _)| permission));
    }
    assert_eq!(table.len(), predefined_roles().count());
    assert_eq!(
        expected_registry,
        permission_registry()
            .iter()
            .map(|name| (*name).to_owned())
            .collect()
    );
}

fn test_policy(role: &str, import_pair: Option<ImportPair>) -> Policy {
    Policy {
        version: Policy::VERSION,
        etag: String::new(),
        bindings: vec![Binding {
            role: role.to_owned(),
            members: vec![Member::Authenticated],
            import_pair,
        }],
    }
}

#[test]
fn multipart_permissions_are_bound_to_the_stored_upload() {
    let alice = Principal::new(
        "user:alice@example.internal".parse().unwrap(),
        vec![],
        Provenance::Native,
    )
    .unwrap();
    let bob = Principal::new(
        "user:bob@example.internal".parse().unwrap(),
        vec![],
        Provenance::Native,
    )
    .unwrap();
    let bucket = ResourceName::parse("projects/first-project/buckets/tenant-bucket").unwrap();
    let other = ResourceName::parse("projects/first-project/buckets/other-bucket").unwrap();
    let upload = MultipartUpload {
        initiator: "user:alice@example.internal",
        bucket: bucket.as_str(),
        object: "2026/file",
        id: "upload1",
    };
    let context = AuthorizationContext::Multipart {
        upload: &upload,
        object: "2026/file",
        id: "upload1",
    };
    let actions = [
        "storage:multipart-uploads.abort",
        "storage:multipart-uploads.complete",
        "storage:multipart-uploads.list-parts",
        "storage:multipart-uploads.upload-part",
    ];
    let writer = test_policy("storage.object-writer", None);
    let admin = test_policy("storage.object-admin", None);
    let reader = test_policy("storage.object-reader", None);
    assert_eq!(
        scoped_permissions(
            &alice,
            bucket,
            &[(bucket, &writer)],
            &actions,
            context,
            false
        )
        .len(),
        actions.len()
    );
    assert!(
        scoped_permissions(&bob, bucket, &[(bucket, &writer)], &actions, context, false).is_empty()
    );
    assert_eq!(
        scoped_permissions(&bob, bucket, &[(bucket, &admin)], &actions, context, false),
        BTreeSet::from(["storage:multipart-uploads.abort".into()])
    );
    let wrong = AuthorizationContext::Multipart {
        upload: &upload,
        object: upload.object,
        id: "other",
    };
    assert!(
        scoped_permissions(&alice, bucket, &[(bucket, &writer)], &actions, wrong, false).is_empty()
    );
    assert!(
        scoped_permissions(&bob, other, &[(other, &admin)], &actions, context, false).is_empty()
    );
    let list = [
        "storage:multipart-uploads.list",
        "storage:object-versions.get",
        "storage:object-versions.list",
        "storage:object-versions.delete",
    ];
    assert_eq!(
        scoped_permissions(
            &bob,
            bucket,
            &[(bucket, &reader)],
            &list,
            Default::default(),
            false
        ),
        BTreeSet::from([
            "storage:object-versions.get".into(),
            "storage:object-versions.list".into()
        ])
    );
    assert_eq!(
        scoped_permissions(
            &bob,
            bucket,
            &[(bucket, &admin)],
            &list,
            Default::default(),
            false
        )
        .len(),
        list.len()
    );
}

#[test]
fn importer_binding_cannot_mix_two_job_key_pairs() {
    let principal = Principal::new(
        "user:alice@example.internal".parse().unwrap(),
        vec![],
        Provenance::Native,
    )
    .unwrap();
    let project = ResourceName::parse("projects/first-project").unwrap();
    let prefix = "projects/first-project/regions/r/kms";
    let pair = |number| ImportPair {
        job: format!("{prefix}/import-jobs/job-{number}"),
        key: format!("{prefix}/key-rings/ring/keys/key-{number}"),
    };
    let first = pair(1);
    let second = pair(2);
    let mut policy = test_policy("kms.importer", Some(first.clone()));
    policy
        .bindings
        .extend(test_policy("kms.importer", Some(second.clone())).bindings);
    policy.validate_at(project).unwrap();
    let job = ResourceName::parse(&first.job).unwrap();
    let key = ResourceName::parse(&first.key).unwrap();
    let mixed = ImportPair {
        job: first.job.clone(),
        key: second.key,
    };
    for (target, permission) in [
        (job, "kms:import-jobs.create"),
        (job, "kms:import-jobs.get"),
        (key, "kms:keys.import"),
    ] {
        assert!(scoped_permissions(
            &principal,
            target,
            &[(project, &policy)],
            &[permission],
            AuthorizationContext::Import { pair: &first },
            false
        )
        .contains(permission));
        assert!(scoped_permissions(
            &principal,
            target,
            &[(project, &policy)],
            &[permission],
            AuthorizationContext::Import { pair: &mixed },
            false
        )
        .is_empty());
    }
    let mut invalid = test_policy(
        "kms.importer",
        Some(ImportPair {
            job: first.job,
            key: first.key.replace("/regions/r/", "/regions/other/"),
        }),
    );
    assert!(invalid.validate_at(project).is_err());
}
