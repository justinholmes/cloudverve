//! Map decoded tenant Forward effects to the IAM resources they affect.

use cv_fabric::service::ServiceAuthError::{self, Denied, Unavailable};
use cv_iam::{
    resource::{kms_staging_prefix, valid_uuid},
    ForwardGrant, Principal, ResourceKind, ResourceName,
};
use cv_token::RequestOrigin;
use sha2::{Digest, Sha256};

use crate::{Compare, KeyValue, MetaStore, Op};

use super::Command;

mod network;

struct Scope<'a> {
    store: &'a dyn MetaStore,
    grants: &'a [ForwardGrant],
    origin: &'a RequestOrigin,
    principal: &'a str,
    member: &'a str,
    compares: &'a mut Vec<Compare>,
    retiring: Option<NodeRetirement>,
    lease_keys: Vec<Vec<u8>>,
}

#[derive(serde::Deserialize)]
struct NodeAssignment {
    region: String,
    node_id: String,
    assignment_id: String,
}

struct NodeRetirement {
    node: Vec<u8>,
    children: Vec<u8>,
    registrations: Vec<u8>,
    retired: Vec<u8>,
    revoked: Vec<u8>,
    assignment: NodeAssignment,
}

pub(super) async fn authorize(
    store: &dyn MetaStore,
    origin: &RequestOrigin,
    principal: &Principal,
    command: &Command,
    compares: &mut Vec<Compare>,
    region: &str,
) -> Result<Vec<Vec<u8>>, ServiceAuthError> {
    let name = principal.stable_identity();
    let member = principal.member().to_string();
    let mut scope = Scope {
        store,
        grants: &origin.grants,
        origin,
        principal: &name,
        member: &member,
        compares,
        retiring: None,
        lease_keys: origin
            .grants
            .iter()
            .filter_map(|grant| {
                if !grant
                    .permissions
                    .iter()
                    .any(|permission| permission == "secrets:versions.add")
                {
                    return None;
                }
                let project = ResourceName::parse(&grant.resource).ok()?.project()?;
                Some(format!("/kms/platform-locks/{project}").into_bytes())
            })
            .collect(),
    };
    match command {
        Command::Txn {
            compares,
            success,
            failure,
        }
        | Command::TimedTxn {
            compares,
            success,
            failure,
            ..
        } => {
            // Derive retirement side effects from the committed target,
            // independent of the relay's proposed marker values.
            scope.retiring = scope.node_retirement(success, failure).await?;
            let successful = network::effects(&mut scope, success, region).await?;
            let failed = network::effects(&mut scope, failure, region).await?;
            for compare in compares {
                scope
                    .check_compare(compare, success, failure, Some((&successful, &failed)))
                    .await?;
            }
            for (branch, effects) in [(success, successful), (failure, failed)] {
                let writes_iam = branch.iter().any(|op| {
                    let key = op_key(op);
                    key != b"/iam/epoch" && key.starts_with(b"/iam/")
                });
                for op in branch {
                    if !effects.ops.contains(&op) {
                        scope.write(op, branch, writes_iam).await?;
                    }
                }
            }
        }
        Command::Put { key, value, lease } => {
            scope
                .write(
                    &Op::Put {
                        key: key.clone(),
                        value: value.clone(),
                        lease: *lease,
                    },
                    &[],
                    false,
                )
                .await?;
        }
        Command::Delete { key } => {
            scope
                .write(&Op::Delete { key: key.clone() }, &[], false)
                .await?;
        }
        Command::LeaseGrant { .. }
        | Command::LeaseKeepalive { .. }
        | Command::LeaseRevoke { .. } => {
            scope.check_leases()?;
        }
        Command::LeaseKeepaliveIf { compare, .. } => {
            scope.check_leases()?;
            scope.check_compare(compare, &[], &[], None).await?;
        }
        _ => return Err(Denied),
    }
    Ok(scope.lease_keys)
}

#[derive(Clone, Copy)]
enum Action {
    Create,
    Update,
    Delete,
    Range,
    Compare,
    Value,
}

struct Record<'a> {
    name: ResourceName<'a>,
    family: &'static str,
}

impl Scope<'_> {
    fn check_leases(&self) -> Result<(), ServiceAuthError> {
        if self.lease_keys.is_empty() {
            Err(Denied)
        } else {
            Ok(())
        }
    }

    fn has(&self, name: ResourceName<'_>, family: &str, verbs: &[&str]) -> bool {
        self.grants.iter().any(|grant| {
            let same_resource = boundary_prefix(name.as_str(), &grant.resource);
            grant.permissions.iter().any(|permission| {
                let Some((stem, verb)) = permission.split_once('.') else {
                    return false;
                };
                stem == family
                    && verbs.contains(&verb)
                    && (same_resource
                        || (stem == "projects:projects"
                            && verb == "create"
                            && grant.resource == "org"
                            && name.kind() == ResourceKind::Project))
            })
        })
    }

    fn operator(&self) -> bool {
        self.grants.iter().any(|grant| {
            grant.resource == "org" && grant.direct_role.as_deref() == Some("org.admin")
        })
    }

    async fn read_fenced(&mut self, key: &[u8]) -> Result<Option<KeyValue>, ServiceAuthError> {
        let value = self.store.get(key).await.map_err(|_| Unavailable)?;
        let fence = value.as_ref().map_or_else(
            || Compare::Missing(key.to_vec()),
            |entry| Compare::ModRevision(key.to_vec(), entry.mod_revision),
        );
        if !self.compares.contains(&fence) {
            self.compares.push(fence);
        }
        Ok(value)
    }

    async fn check_compare(
        &mut self,
        compare: &Compare,
        success: &[Op],
        failure: &[Op],
        network: Option<(&network::Effects<'_>, &network::Effects<'_>)>,
    ) -> Result<(), ServiceAuthError> {
        let children = match compare {
            Compare::All(children) => children.as_slice(),
            _ => std::slice::from_ref(compare),
        };
        for compare in children {
            if self.compares.contains(compare)
                || network.is_some_and(|(success, failure)| {
                    success.allows_compare(compare) || failure.allows_compare(compare)
                })
            {
                continue;
            }
            let (key, action) = match compare {
                Compare::BeforeDeadline(_) => continue,
                Compare::Missing(key) | Compare::Exists(key) | Compare::ModRevision(key, _) => {
                    (key, Action::Compare)
                }
                Compare::Value(key, _) => (key, Action::Value),
                Compare::All(_) => return Err(Denied),
            };
            if let Compare::ModRevision(key, _) = compare {
                if self.envelope_compare(key) {
                    continue;
                }
            }
            if matches!(compare, Compare::Missing(_))
                && [
                    b"/api/operations/".as_slice(),
                    b"/iam/access-keys/",
                    b"/control/pending-project-creates/",
                ]
                .iter()
                .any(|prefix| key.starts_with(prefix))
            {
                if let Some(value) = success.iter().chain(failure).find_map(|op| match op {
                    Op::Put {
                        key: target, value, ..
                    } if key == target => Some(value),
                    _ => None,
                }) {
                    self.check_key(key, Action::Create, Some(value)).await?;
                    continue;
                }
            }
            self.check_key(key, action, None).await?;
        }
        Ok(())
    }

    // The verifier rechecks these independently delegated CMEK roles.
    // The caller can compare the referenced rows as operation preconditions.
    fn envelope_compare(&self, key: &[u8]) -> bool {
        let Ok(key) = std::str::from_utf8(key) else {
            return false;
        };
        self.origin.services.iter().any(|service| {
            let Some((resource, target)) = &service.envelope else {
                return false;
            };
            let Ok(target) = ResourceName::parse(target) else {
                return ResourceName::parse(resource)
                    .ok()
                    .and_then(ResourceName::project)
                    .is_some_and(|project| {
                        key.strip_prefix("/kms/platform-keys/") == Some(project)
                    });
            };
            let (name, version) = if target.kind() == ResourceKind::KeyVersion {
                let Some((name, version)) = target.as_str().rsplit_once("/versions/") else {
                    return false;
                };
                (name, version.parse::<u64>().ok())
            } else {
                (target.as_str(), None)
            };
            if service.rpc == "Unwrap" && version == Some(1) {
                if let Some(project) = ResourceName::parse(resource).ok().and_then(ResourceName::project) {
                    let platform = format!("projects/{project}/regions/global/kms/key-rings/platform-managed/keys/envelope");
                    if name == platform && key.strip_prefix("/kms/platform-keys/") == Some(project) {
                        return true;
                    }
                }
            }
            key.strip_prefix("/kms/keys/") == Some(name)
                || service.rpc != "CheckCmek" && stored_version(key).is_some_and(|(row, id)| {
                    key.starts_with("/kms/versions/")
                        && row == name
                        && version.is_none_or(|version| version == id)
                })
        })
    }

    async fn write(
        &mut self,
        op: &Op,
        branch: &[Op],
        writes_iam: bool,
    ) -> Result<(), ServiceAuthError> {
        let key = op_key(op);
        if key == b"/iam/epoch" {
            let Op::Put {
                value, lease: None, ..
            } = op
            else {
                return Err(Denied);
            };
            return self.bump_epoch(value, writes_iam);
        }
        if let Op::Put { lease: Some(_), .. } = op {
            if !self.lease_keys.iter().any(|allowed| allowed == key) {
                return Err(Denied);
            }
        }
        if let Some(index) = key.strip_prefix(b"/api/expiry/") {
            let Op::Put {
                value, lease: None, ..
            } = op
            else {
                return Err(Denied);
            };
            let index = std::str::from_utf8(index).map_err(|_| Denied)?;
            let (deadline, suffix) = index.split_once('/').ok_or(Denied)?;
            let (kind, encoded) = suffix.split_once('/').ok_or(Denied)?;
            if deadline.len() != 20
                || deadline.parse::<u64>().is_err()
                || !matches!(kind, "idem" | "operation")
                || !indexed_record(kind, value)
                || hex(value) != encoded
                || !branch
                    .iter()
                    .any(|op| matches!(op, Op::Put { key, .. } if key == value))
            {
                return Err(Denied);
            }
            // The referenced record is independently checked in this branch.
            return Ok(());
        }
        match op {
            Op::Put { value, .. } => {
                let old = self.read_fenced(key).await?;
                let text = std::str::from_utf8(key).map_err(|_| Denied)?;
                if text.starts_with("/kms/versions/") {
                    check_kms_version_backing(text, old.as_ref(), value)?;
                }
                if text.starts_with("/secrets/versions/") {
                    return if self.secret_version_transition(text, old.as_ref(), value) {
                        Ok(())
                    } else {
                        Err(Denied)
                    };
                }
                let action = if old.is_some() {
                    Action::Update
                } else {
                    Action::Create
                };
                self.check_key(key, action, Some(value)).await
            }
            Op::Delete { .. } => self.check_key(key, Action::Delete, None).await,
            Op::DeletePrefix { .. } => self.check_key(key, Action::Range, None).await,
        }
    }

    fn bump_epoch(&self, value: &[u8], writes_iam: bool) -> Result<(), ServiceAuthError> {
        if !writes_iam {
            return Err(Denied);
        }
        let old = self
            .compares
            .iter()
            .find_map(|compare| match compare {
                Compare::Missing(key) if key == b"/iam/epoch" => Some(0),
                Compare::Value(key, value) if key == b"/iam/epoch" => {
                    Some(u64::from_be_bytes(value.as_slice().try_into().ok()?))
                }
                _ => None,
            })
            .ok_or(Denied)?;
        if old
            .checked_add(1)
            .is_some_and(|next| value == next.to_be_bytes())
        {
            Ok(())
        } else {
            Err(Denied)
        }
    }

    async fn check_key(
        &mut self,
        key: &[u8],
        action: Action,
        value: Option<&[u8]>,
    ) -> Result<(), ServiceAuthError> {
        let text = std::str::from_utf8(key).map_err(|_| Denied)?;
        if self
            .retiring
            .as_ref()
            .is_some_and(|retirement| retirement.covers(key, action, value))
        {
            return Ok(());
        }
        if let Some(node) = text.strip_prefix("nodes/") {
            return if self.node_operator(key, node, action, value).await? {
                Ok(())
            } else {
                Err(Denied)
            };
        }
        let allowed = if matches!(action, Action::Range) {
            self.range(text)
        } else if self.lease_keys.iter().any(|allowed| allowed == key) {
            !matches!(action, Action::Value)
        } else if let Some(suffix) = text.strip_prefix("/api/idem/") {
            self.idempotency(suffix, action)
        } else if let Some(name) = text.strip_prefix("/api/operations/") {
            let current = if matches!(action, Action::Compare) {
                self.read_fenced(key).await?
            } else {
                None
            };
            self.operation(
                name,
                action,
                value.or_else(|| current.as_ref().map(|row| row.value.as_slice())),
            )
        } else if let Some(name) = text.strip_prefix("/control/pending-project-creates/") {
            self.pending_project(name, action, value)
        } else if let Some(name) = text.strip_prefix("/kms/rotate/") {
            self.kms_schedule(name, "kms:keys", &["create", "update"], action, value)
        } else if let Some(name) = text.strip_prefix("/kms/destroy/") {
            let verbs = if matches!(action, Action::Delete) {
                &["restore"][..]
            } else {
                &["destroy"][..]
            };
            self.kms_schedule(name, "kms:versions", verbs, action, value)
        } else if let Some(suffix) = text.strip_prefix("/kms/staged/") {
            self.staging(key, suffix, action, value).await?
        } else if text.starts_with("/secrets/enabled/") {
            self.secret_enabled(text, action, value)
        } else if let Some(work) = text.strip_prefix("/secrets/work/") {
            self.secret_work(work, action, value)
        } else if let Some(request_id) = text.strip_prefix("/secrets/destroy-requests/") {
            self.secret_receipt(request_id, action, value)
        } else if let Some(name) = text.strip_prefix("/iam/policies/") {
            self.policy(name, action)
        } else if let Some(account) = text.strip_prefix("/iam/service-accounts/") {
            self.service_account(key, account, action, value).await?
        } else if text.starts_with("/iam/access-keys/") {
            self.access_key(key, action, value).await?
        } else if let Some(rest) = text.strip_prefix("/iam/system/") {
            self.operator()
                && rest.split_once('/').is_some_and(|(kind, id)| {
                    matches!(kind, "clients" | "assignments" | "instances")
                        && cv_iam::resource::valid_id(id)
                })
                && !matches!(action, Action::Value)
        } else if let Some(project) = text.strip_prefix("/kms/platform-keys/") {
            let key = format!("/kms/platform-locks/{project}");
            self.lease_keys
                .iter()
                .any(|allowed| allowed == key.as_bytes())
                && matches!(action, Action::Create | Action::Compare)
        } else if let Some(project) = text.strip_prefix("/iam/project-tombstones/") {
            let name = format!("projects/{project}");
            ResourceName::parse(&name).is_ok_and(|name| {
                self.has(name, "projects:projects", &["delete"])
                    || matches!(action, Action::Compare)
                        && self.has(name, "projects:projects", &["create"])
            }) && matches!(action, Action::Create | Action::Compare)
        } else {
            self.record(text, action)
        };
        if allowed {
            Ok(())
        } else {
            Err(Denied)
        }
    }

    fn range(&self, text: &str) -> bool {
        // Never infer that a partial identifier or a parent path is a complete
        // range for one authorized resource.
        let Some(name) = text
            .strip_prefix("/secrets/versions/")
            .or_else(|| text.strip_prefix("/secrets/wrapping/"))
            .and_then(|suffix| suffix.strip_suffix('/'))
        else {
            return false;
        };
        let Some((secret, generation)) = name.rsplit_once('/') else {
            return false;
        };
        valid_uuid(generation)
            && ResourceName::parse(secret).is_ok_and(|name| {
                name.kind() == ResourceKind::Secret
                    && self.has(name, "secrets:secrets", &["delete"])
            })
    }

    fn record(&self, text: &str, action: Action) -> bool {
        if let Some((key, version)) = stored_version(text) {
            let name = format!("{key}/versions/{version}");
            return ResourceName::parse(&name).is_ok_and(|name| {
                self.record_action(
                    Record {
                        name,
                        family: if text.starts_with("/kms/") {
                            "kms:versions"
                        } else {
                            "secrets:versions"
                        },
                    },
                    action,
                )
            });
        }
        record(text).is_some_and(|record| self.record_action(record, action))
    }

    fn record_action(&self, record: Record<'_>, action: Action) -> bool {
        use Action::*;
        let verbs: &[&str] = match (record.family, action) {
            (_, Value) => &["get"],
            (_, Compare) => &[
                "get",
                "create",
                "add",
                "update",
                "delete",
                "enable",
                "disable",
                "destroy",
                "restore",
                "import",
                "set-primary",
                "use",
                "encrypt",
                "decrypt",
                "sign",
                "verify",
                "generate-mac",
                "verify-mac",
                "access",
                "get-public-key",
            ],
            ("secrets:versions", Create) => &["add"],
            ("kms:versions", Create) => &["create", "import"],
            (_, Create) => &["create"],
            ("iam:service-accounts", Update) => &["update", "enable", "disable"],
            ("kms:keys", Update) => &["update", "set-primary", "import"],
            ("kms:versions" | "secrets:versions", Update) => {
                &["enable", "disable", "destroy", "restore", "update"]
            }
            ("secrets:secrets", Update) => &["update", "delete"],
            (_, Update) => &["update"],
            ("secrets:versions", Delete) => &["destroy"],
            (_, Delete) => &["delete"],
            (_, Range) => return false,
        };
        if record.name.project() == Some("cv-system") {
            return false;
        }
        if self.has(record.name, record.family, verbs) {
            return true;
        }
        let parent = record.name.policy_ancestors().last();
        match (record.family, action, parent) {
            ("kms:versions", Create, Some(key)) => self.has(key, "kms:keys", &["create", "import"]),
            ("kms:keys", Update, _) => self.has(record.name, "kms:versions", &["create"]),
            ("secrets:secrets", Update, _) => self.has(
                record.name,
                "secrets:versions",
                &["add", "enable", "disable", "destroy"],
            ),
            ("secrets:secrets", Compare, _) => self.has(
                record.name,
                "secrets:versions",
                &["add", "get", "access", "enable", "disable", "destroy"],
            ),
            ("kms:versions", Compare, Some(key)) => {
                self.has(
                    key,
                    "kms:keys",
                    &[
                        "create",
                        "import",
                        "encrypt",
                        "decrypt",
                        "sign",
                        "generate-mac",
                        "verify-mac",
                    ],
                ) || self.has(
                    key,
                    "kms:versions",
                    &["create", "destroy", "restore", "update"],
                )
            }
            ("kms:keys", Compare, _) => self.has(record.name, "kms:versions", &["create", "get"]),
            (_, Compare, _) if record.name.kind() == ResourceKind::Project => self
                .grants
                .iter()
                .any(|grant| boundary_prefix(&grant.resource, record.name.as_str())),
            _ => false,
        }
    }

    async fn node_retirement(
        &mut self,
        success: &[Op],
        failure: &[Op],
    ) -> Result<Option<NodeRetirement>, ServiceAuthError> {
        let mut targets = success.iter().chain(failure).filter_map(|op| match op {
            Op::Delete { key } if key.starts_with(b"nodes/") => Some(key),
            _ => None,
        });
        let Some(node) = targets.next() else {
            return Ok(None);
        };
        let org = ResourceName::parse("org").expect("organization root");
        if targets.next().is_some()
            || !failure.is_empty()
            || !self.has(org, "org:nodes", &["delete"])
        {
            return Err(Denied);
        }
        let row = self.read_fenced(node).await?.ok_or(Denied)?;
        let value: serde_json::Value = serde_json::from_slice(&row.value).map_err(|_| Denied)?;
        let assignment: NodeAssignment =
            serde_json::from_value(value["assignment"].clone()).map_err(|_| Denied)?;
        if !valid_uuid(&assignment.assignment_id)
            || !cv_iam::resource::valid_id(&assignment.region)
            || !cv_iam::resource::valid_id(&assignment.node_id)
            || node != format!("nodes/{}", assignment.node_id).as_bytes()
        {
            return Err(Denied);
        }
        let assignment_path = format!("{}/{}", assignment.region, assignment.assignment_id);
        let result = NodeRetirement {
            node: node.clone(),
            children: [node.as_slice(), b"/"].concat(),
            registrations: format!("node-registrations/{}/", assignment.node_id).into_bytes(),
            retired: format!("node-assignments-retired/{assignment_path}").into_bytes(),
            revoked: format!("pki/node-revocations/{assignment_path}").into_bytes(),
            assignment,
        };
        if [&result.retired, &result.revoked]
            .into_iter()
            .any(|marker| {
                !success
                    .iter()
                    .any(|op| matches!(op, Op::Put { key, lease: None, .. } if key == marker))
            })
        {
            return Err(Denied);
        }
        Ok(Some(result))
    }

    async fn node_operator(
        &mut self,
        key: &[u8],
        node: &str,
        action: Action,
        value: Option<&[u8]>,
    ) -> Result<bool, ServiceAuthError> {
        let org = ResourceName::parse("org").expect("organization root");
        if !cv_iam::resource::valid_id(node) {
            return Ok(false);
        }
        if matches!(action, Action::Compare) {
            return Ok(self.has(org, "org:nodes", &["cordon", "drain", "delete"]));
        }
        let Some(value) = value.filter(|_| matches!(action, Action::Update)) else {
            return Ok(false);
        };
        let original = self.read_fenced(key).await?.ok_or(Denied)?;
        let before: serde_json::Value =
            serde_json::from_slice(&original.value).map_err(|_| Denied)?;
        let after: serde_json::Value = serde_json::from_slice(value).map_err(|_| Denied)?;
        if before["operator"].as_object().is_none() {
            return Ok(false);
        }
        for (permission, field, value) in [
            ("cordon", "schedulable", serde_json::Value::Bool(false)),
            (
                "drain",
                "drain",
                serde_json::Value::String("requested".into()),
            ),
        ] {
            if self.has(org, "org:nodes", &[permission]) {
                let mut expected = before.clone();
                expected["operator"][field] = value;
                if expected == after {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn policy(&self, name: &str, action: Action) -> bool {
        let Ok(name) = ResourceName::parse(name) else {
            return false;
        };
        let (family, set, get) = match name.kind() {
            ResourceKind::Org => ("org:policies", "set", "get"),
            ResourceKind::ServiceAccount => ("iam:service-accounts", "set-policy", "get-policy"),
            ResourceKind::Vm => ("compute:vms", "set-policy", "get-policy"),
            ResourceKind::Bucket => ("storage:buckets", "set-policy", "get-policy"),
            ResourceKind::KeyRing => ("kms:key-rings", "set-policy", "get-policy"),
            ResourceKind::Key => ("kms:keys", "set-policy", "get-policy"),
            ResourceKind::Secret => ("secrets:secrets", "set-policy", "get-policy"),
            ResourceKind::Project | ResourceKind::Disk => ("iam:policies", "set", "get"),
            _ => return false,
        };
        match action {
            Action::Compare if name.project() == Some("cv-system") && self.operator() => true,
            Action::Compare => self.has(name, family, &[get, set]),
            Action::Value => self.has(name, family, &[get]),
            Action::Create | Action::Update if name.project() == Some("cv-system") => {
                self.operator()
            }
            Action::Create | Action::Update => self.has(name, family, &[set]),
            Action::Delete if name.kind() == ResourceKind::Secret => {
                self.has(name, "secrets:secrets", &["delete"])
            }
            Action::Delete | Action::Range => false,
        }
    }

    fn idempotency(&self, suffix: &str, action: Action) -> bool {
        let Some((actor, suffix)) = suffix.split_once('/') else {
            return false;
        };
        let Some((method, request)) = suffix.split_once('/') else {
            return false;
        };
        (actor == hex(&Sha256::digest(self.principal.as_bytes()))
            || actor == hex(&Sha256::digest(self.member.as_bytes())))
            && valid_uuid(request)
            && matches!(action, Action::Compare | Action::Create | Action::Update)
            && self.grants.iter().any(|grant| {
                grant
                    .permissions
                    .iter()
                    .any(|permission| permission == method && mutation_permission(permission))
            })
    }

    fn operation(&self, name: &str, action: Action, value: Option<&[u8]>) -> bool {
        let Ok(operation) = ResourceName::parse(name) else {
            return false;
        };
        if !matches!(
            operation.kind(),
            ResourceKind::Operation | ResourceKind::OrgOperation
        ) {
            return false;
        }
        if matches!(action, Action::Compare)
            && self.has(operation, "operations:operations", &["get"])
        {
            return true;
        }
        let Some(value) = value.filter(|_| matches!(action, Action::Create | Action::Compare))
        else {
            return false;
        };
        #[derive(serde::Deserialize)]
        struct Operation<'a> {
            name: &'a str,
            submitter: &'a str,
            target: &'a str,
        }
        let Ok(record) = serde_json::from_slice::<Operation<'_>>(value) else {
            return false;
        };
        if record.name != name
            || (record.submitter != self.principal && record.submitter != self.member)
        {
            return false;
        }
        let Ok(target) = ResourceName::parse(record.target) else {
            return false;
        };
        match target.kind() {
            ResourceKind::Org if operation.kind() == ResourceKind::OrgOperation => {
                self.has(target, "projects:projects", &["create"])
            }
            ResourceKind::Firewall if operation.project() == target.project() => {
                self.has(target, "compute:firewalls", &["create", "update", "delete"])
            }
            _ => false,
        }
    }

    fn pending_project(&self, name: &str, action: Action, value: Option<&[u8]>) -> bool {
        #[derive(serde::Deserialize)]
        struct Pending<'a> {
            name: &'a str,
            project: &'a str,
            owner: cv_iam::Member,
        }
        let Some(value) = value.filter(|_| matches!(action, Action::Create)) else {
            return false;
        };
        let Ok(pending) = serde_json::from_slice::<Pending<'_>>(value) else {
            return false;
        };
        let target = format!("projects/{}", pending.project);
        pending.name == name
            && pending.owner.to_string() == self.member
            && pending.project != "cv-system"
            && ResourceName::parse(name).is_ok_and(|name| name.kind() == ResourceKind::OrgOperation)
            && ResourceName::parse(&target)
                .is_ok_and(|target| self.has(target, "projects:projects", &["create"]))
    }

    fn kms_schedule(
        &self,
        suffix: &str,
        family: &str,
        verbs: &[&str],
        action: Action,
        value: Option<&[u8]>,
    ) -> bool {
        let Some((deadline, target)) = suffix.split_once('/') else {
            return false;
        };
        if deadline.len() != 20
            || deadline.parse::<u64>().is_err()
            || matches!(action, Action::Value)
            || value.is_some_and(|value| serde_json::from_slice::<&str>(value).ok() != Some(target))
        {
            return false;
        }
        ResourceName::parse(target).is_ok_and(|name| {
            name.project() != Some("cv-system")
                && matches!(
                    (family, name.kind()),
                    ("kms:keys", ResourceKind::Key) | ("kms:versions", ResourceKind::KeyVersion)
                )
                && self.has(name, family, verbs)
        })
    }

    async fn staging(
        &mut self,
        storage_key: &[u8],
        suffix: &str,
        action: Action,
        value: Option<&[u8]>,
    ) -> Result<bool, ServiceAuthError> {
        #[derive(serde::Deserialize, PartialEq)]
        struct Stage<'a> {
            key: &'a str,
            backing: &'a str,
        }
        if matches!(action, Action::Value) {
            return Ok(false);
        }
        let (deadline, backing) = suffix.split_once('/').ok_or(Denied)?;
        if deadline.len() != 20 || deadline.parse::<u64>().is_err() {
            return Ok(false);
        }
        let old = self.read_fenced(storage_key).await?;
        let before = old
            .as_ref()
            .map(|row| serde_json::from_slice::<Stage<'_>>(&row.value))
            .transpose()
            .map_err(|_| Denied)?;
        let after = value
            .map(serde_json::from_slice::<Stage<'_>>)
            .transpose()
            .map_err(|_| Denied)?;
        if before
            .as_ref()
            .zip(after.as_ref())
            .is_some_and(|(before, after)| before != after)
        {
            return Ok(false);
        }
        let Some(row) = before.or(after) else {
            return Ok(false);
        };
        let key = ResourceName::parse(row.key).map_err(|_| Denied)?;
        Ok(key.kind() == ResourceKind::Key
            && key.project() != Some("cv-system")
            && row.backing == backing
            && backing
                .strip_prefix(&kms_staging_prefix(row.key))
                .is_some_and(valid_uuid)
            && (self.has(key, "kms:keys", &["create", "import"])
                || self.has(key, "kms:versions", &["create"])))
    }

    fn secret_version_transition(&self, key: &str, old: Option<&KeyValue>, value: &[u8]) -> bool {
        let Some((secret, id)) = stored_version(key) else {
            return false;
        };
        let version = format!("{secret}/versions/{id}");
        let Ok(version) = ResourceName::parse(&version) else {
            return false;
        };
        let Ok(next) = serde_json::from_slice::<serde_json::Value>(value) else {
            return false;
        };
        let previous =
            old.and_then(|row| serde_json::from_slice::<serde_json::Value>(&row.value).ok());
        let action = match previous.as_ref() {
            None if old.is_none() && next.get("Pending").is_some() => "add",
            Some(row) if row.get("Pending").is_some() && next == "Enabled" => "add",
            Some(row) if (row == "Enabled" || row == "Disabled") && next == "Enabled" => "enable",
            Some(row) if (row == "Enabled" || row == "Disabled") && next == "Disabled" => "disable",
            Some(row)
                if (row == "Enabled" || row == "Disabled") && next.get("Destroying").is_some() =>
            {
                "destroy"
            }
            Some(row) if row.get("Destroying").is_some() && next == "Destroyed" => "destroy",
            _ => return false,
        };
        self.has(version, "secrets:versions", &[action])
    }

    fn secret_enabled(&self, key: &str, action: Action, value: Option<&[u8]>) -> bool {
        let Some((secret, id)) = stored_version(key) else {
            return false;
        };
        let target = format!("{secret}/versions/{id}");
        let permitted: &[&str] = match action {
            Action::Create | Action::Update if value == Some(b"null") => &["add", "enable"],
            Action::Delete => &["disable", "destroy"],
            Action::Compare => &["get", "access", "enable", "disable", "destroy"],
            _ => return false,
        };
        ResourceName::parse(&target)
            .is_ok_and(|target| self.has(target, "secrets:versions", permitted))
    }

    fn secret_work(&self, work: &str, action: Action, value: Option<&[u8]>) -> bool {
        if matches!(action, Action::Value) {
            return false;
        }
        let Some((kind, rest)) = work.split_once('/') else {
            return false;
        };
        let Some((timestamp, rest)) = rest.split_once('/') else {
            return false;
        };
        if timestamp.len() != 20 || timestamp.parse::<u64>().is_err() {
            return false;
        }
        let target = match kind {
            "rotate" => Some(rest),
            "delete" => rest
                .rsplit_once('/')
                .filter(|(_, id)| valid_uuid(id))
                .map(|(name, _)| name),
            "purge" => rest
                .rsplit_once('/')
                .filter(|(_, version)| version.parse::<u64>().is_ok())
                .and_then(|(name, _)| name.rsplit_once('/'))
                .filter(|(_, id)| valid_uuid(id))
                .map(|(name, _)| name),
            _ => None,
        };
        let Some(target) = target.and_then(|target| ResourceName::parse(target).ok()) else {
            return false;
        };
        if target.kind() != ResourceKind::Secret
            || value.is_some_and(|value| {
                serde_json::from_slice::<serde_json::Value>(value)
                    .ok()
                    .and_then(|row| row["name"].as_str().map(str::to_owned))
                    .as_deref()
                    != Some(target.as_str())
            })
        {
            return false;
        }
        match kind {
            "rotate" => self.has(target, "secrets:secrets", &["create", "update", "delete"]),
            "delete" => self.has(target, "secrets:secrets", &["delete"]),
            "purge" => self.has(target, "secrets:versions", &["add", "destroy"]),
            _ => false,
        }
    }

    fn secret_receipt(&self, receipt: &str, action: Action, value: Option<&[u8]>) -> bool {
        let Some(id) = receipt
            .strip_prefix(self.member)
            .and_then(|suffix| suffix.strip_prefix('/'))
        else {
            return false;
        };
        if !valid_uuid(id) {
            return false;
        }
        match action {
            Action::Compare => self.grants.iter().any(|grant| {
                grant
                    .permissions
                    .iter()
                    .any(|p| p == "secrets:versions.destroy")
            }),
            Action::Create => {
                let Some(row) =
                    value.and_then(|row| serde_json::from_slice::<serde_json::Value>(row).ok())
                else {
                    return false;
                };
                row["name"]
                    .as_str()
                    .and_then(|name| ResourceName::parse(name).ok())
                    .is_some_and(|name| {
                        name.kind() == ResourceKind::Secret
                            && self.has(name, "secrets:versions", &["destroy"])
                    })
            }
            _ => false,
        }
    }

    async fn service_account(
        &mut self,
        key: &[u8],
        account: &str,
        action: Action,
        value: Option<&[u8]>,
    ) -> Result<bool, ServiceAuthError> {
        let Some((project, account)) = account.split_once('/') else {
            return Ok(false);
        };
        let target = format!("projects/{project}/service-accounts/{account}");
        let target = ResourceName::parse(&target).map_err(|_| Denied)?;
        let family = "iam:service-accounts";
        if project == "cv-system" {
            return Ok(self.operator() && !matches!(action, Action::Value));
        }
        if matches!(action, Action::Compare)
            && self.has(
                target,
                "iam:service-account-keys",
                &["get", "create", "enable", "disable", "delete"],
            )
        {
            return Ok(true);
        }
        if matches!(action, Action::Update)
            && self.has(target, "iam:service-account-keys", &["create", "delete"])
        {
            let old = self.read_fenced(key).await?.ok_or(Denied)?;
            let mut previous =
                serde_json::from_slice::<serde_json::Value>(&old.value).map_err(|_| Denied)?;
            let mut updated = serde_json::from_slice::<serde_json::Value>(value.ok_or(Denied)?)
                .map_err(|_| Denied)?;
            previous.as_object_mut().ok_or(Denied)?.remove("key_ids");
            updated.as_object_mut().ok_or(Denied)?.remove("key_ids");
            if previous == updated {
                return Ok(true);
            }
        }
        Ok(self.record_action(
            Record {
                name: target,
                family,
            },
            action,
        ))
    }

    async fn access_key(
        &mut self,
        key: &[u8],
        action: Action,
        value: Option<&[u8]>,
    ) -> Result<bool, ServiceAuthError> {
        #[derive(serde::Deserialize)]
        struct AccessKey<'a> {
            account_id: &'a str,
        }
        let old = self.read_fenced(key).await?;
        let old_record = old.as_ref().map(|entry| entry.value.as_slice());
        let old_account = old_record
            .map(serde_json::from_slice::<AccessKey<'_>>)
            .transpose()
            .map_err(|_| Denied)?;
        let new_account = value
            .map(serde_json::from_slice::<AccessKey<'_>>)
            .transpose()
            .map_err(|_| Denied)?;
        if old_account
            .as_ref()
            .zip(new_account.as_ref())
            .is_some_and(|(old, new)| old.account_id != new.account_id)
        {
            return Ok(false);
        }
        let Some(account) = old_account.or(new_account) else {
            return Ok(false);
        };
        let Some((project, account)) = account.account_id.split_once('/') else {
            return Ok(false);
        };
        if project == "cv-system" {
            return Ok(false);
        }
        let name = format!("projects/{project}/service-accounts/{account}");
        let name = ResourceName::parse(&name).map_err(|_| Denied)?;
        let verbs: &[&str] = match action {
            Action::Create => &["create"],
            Action::Update => &["enable", "disable", "delete"],
            Action::Delete => &["delete"],
            Action::Compare => &["get", "create", "enable", "disable", "delete"],
            Action::Value | Action::Range => return Ok(false),
        };
        Ok(self.has(name, "iam:service-account-keys", verbs))
    }
}

impl NodeRetirement {
    fn covers(&self, key: &[u8], action: Action, value: Option<&[u8]>) -> bool {
        match action {
            Action::Compare => key == self.node || key == self.retired,
            Action::Delete => key == self.node,
            Action::Range => key == self.children || key == self.registrations,
            Action::Create if key == self.revoked => value == Some(b""),
            Action::Create if key == self.retired => value
                .and_then(|value| serde_json::from_slice::<NodeAssignment>(value).ok())
                .is_some_and(|assignment| {
                    assignment.region == self.assignment.region
                        && assignment.node_id == self.assignment.node_id
                        && assignment.assignment_id == self.assignment.assignment_id
                }),
            _ => false,
        }
    }
}

fn check_kms_version_backing(
    location: &str,
    committed: Option<&KeyValue>,
    value: &[u8],
) -> Result<(), ServiceAuthError> {
    #[derive(serde::Deserialize)]
    struct Version<'a> {
        name: &'a str,
    }
    #[derive(serde::Deserialize)]
    struct Record<'a> {
        #[serde(borrow)]
        version: Version<'a>,
        backing: &'a str,
    }

    let (key, id) = stored_version(location).ok_or(Denied)?;
    let name = format!("{key}/versions/{id}");
    let next: Record<'_> = serde_json::from_slice(value).map_err(|_| Denied)?;
    if next.version.name != name {
        return Err(Denied);
    }
    let scoped = next
        .backing
        .strip_prefix(&kms_staging_prefix(key))
        .is_some_and(valid_uuid);
    if let Some(committed) = committed {
        // The revision fence added by read_fenced keeps this ownership record
        // authoritative through apply. Older versions used an unscoped UUID.
        let owner: Record<'_> = serde_json::from_slice(&committed.value).map_err(|_| Denied)?;
        let legacy = next.backing.strip_prefix("cv-kms-").is_some_and(valid_uuid);
        if owner.version.name == name && owner.backing == next.backing && (scoped || legacy) {
            return Ok(());
        }
    } else if scoped {
        return Ok(());
    }
    Err(Denied)
}

fn stored_version(text: &str) -> Option<(&str, u64)> {
    if let Some(suffix) = text.strip_prefix("/kms/versions/") {
        let (key, id) = suffix.rsplit_once('/')?;
        let version = id.parse::<u64>().ok()?;
        return (version != 0
            && id.len() == 20
            && ResourceName::parse(key).ok()?.kind() == ResourceKind::Key)
            .then_some((key, version));
    }
    let suffix = text
        .strip_prefix("/secrets/versions/")
        .or_else(|| text.strip_prefix("/secrets/wrapping/"))
        .or_else(|| text.strip_prefix("/secrets/enabled/"))?;
    let (scope, inverted) = suffix.rsplit_once('/')?;
    let (secret, generation) = scope.rsplit_once('/')?;
    let id = u64::MAX - inverted.parse::<u64>().ok()?;
    (id != 0
        && inverted.len() == 20
        && valid_uuid(generation)
        && ResourceName::parse(secret).ok()?.kind() == ResourceKind::Secret)
        .then_some((secret, id))
}

fn record(text: &str) -> Option<Record<'_>> {
    use ResourceKind::*;
    let (prefix, suffix) = text.strip_prefix('/')?.split_once('/')?;
    let (name, family, kind) = match prefix {
        "compute" => {
            let name = ResourceName::parse(suffix).ok()?;
            let family = match name.kind() {
                Vm => "compute:vms",
                Network => "compute:networks",
                Firewall => "compute:firewalls",
                _ => return None,
            };
            return Some(Record { name, family });
        }
        "kms" => {
            let (table, name) = suffix.split_once('/')?;
            match table {
                "keys" => (name, "kms:keys", Key),
                "rings" => (name, "kms:key-rings", KeyRing),
                "jobs" => (name, "kms:import-jobs", ImportJob),
                "versions" => return None,
                _ => return None,
            }
        }
        "secrets" => {
            let (table, name) = suffix.split_once('/')?;
            match table {
                "records" => (name, "secrets:secrets", Secret),
                "versions" | "wrapping" => return None,
                _ => return None,
            }
        }
        "iam" => {
            let (table, name) = suffix.split_once('/')?;
            match table {
                "projects" => (text.strip_prefix("/iam/")?, "projects:projects", Project),
                "kms-keys" => (name, "kms:keys", Key),
                "kms-import-jobs" => (name, "kms:import-jobs", ImportJob),
                "uploads" => (
                    name.rsplit_once('/')?.0,
                    "storage:multipart-uploads",
                    Bucket,
                ),
                _ => return None,
            }
        }
        "storage" => (suffix.strip_prefix("disks/")?, "compute:disks", Disk),
        _ => return None,
    };
    let name = ResourceName::parse(name)
        .ok()
        .filter(|name| name.kind() == kind)?;
    Some(Record { name, family })
}

fn boundary_prefix(name: &str, parent: &str) -> bool {
    name == parent
        || name
            .strip_prefix(parent)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

fn indexed_record(kind: &str, value: &[u8]) -> bool {
    match kind {
        "idem" => value.starts_with(b"/api/idem/"),
        "operation" => value.starts_with(b"/api/operations/"),
        _ => false,
    }
}

fn op_key(op: &Op) -> &[u8] {
    match op {
        Op::Put { key, .. } | Op::Delete { key } => key,
        Op::DeletePrefix { prefix } => prefix,
    }
}

fn mutation_permission(permission: &str) -> bool {
    permission.split_once('.').is_some_and(|(_, verb)| {
        matches!(
            verb,
            "add"
                | "create"
                | "delete"
                | "disable"
                | "enable"
                | "import"
                | "update"
                | "restore"
                | "destroy"
        )
    })
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            write!(out, "{byte:02x}").expect("writing to a string");
            out
        })
}
