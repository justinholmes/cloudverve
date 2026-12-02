use cv_meta::MetaStore;

use crate::{
    eval::{applies, effective_grants, scoped_permissions},
    role,
    roles::{Condition, RoleGrant},
    AuthorizationContext, ImportPair, Provenance,
};
use std::collections::{BTreeSet, HashSet};

use super::*;

const POLICY_REVISION: &[u8] = b"/iam/policy-revision";
const ASSUME_ACCOUNT: &[&str] = &[
    "iam:service-accounts.act-as",
    "iam:service-accounts.mint-access-token",
    "iam:service-accounts.mint-id-token",
    "iam:service-accounts.sign-blob",
    "iam:service-accounts.sign-jwt",
    "iam:service-account-keys.create",
];

struct AuthorizationPolicies<'a> {
    target: ResourceName<'a>,
    policies: Vec<(ResourceName<'a>, PolicySnapshot)>,
    root_bound: bool,
    compares: Vec<Compare>,
}

impl AuthorizationPolicies<'_> {
    fn grants(
        &self,
        principal: &Principal,
        wanted: &[&str],
        context: AuthorizationContext<'_>,
    ) -> BTreeSet<String> {
        let policies: Vec<_> = self
            .policies
            .iter()
            .map(|(name, snapshot)| (*name, &snapshot.policy))
            .collect();
        scoped_permissions(
            principal,
            self.target,
            &policies,
            wanted,
            context,
            self.root_bound,
        )
    }

    fn potential(
        &self,
        principal: &Principal,
        proposed: Option<&Policy>,
    ) -> HashSet<(RoleGrant, Option<ImportPair>)> {
        self.policies
            .iter()
            .flat_map(|(name, snapshot)| {
                let policy = proposed
                    .filter(|_| *name == self.target)
                    .unwrap_or(&snapshot.policy);
                effective_grants(principal, self.target, *name, policy, self.root_bound)
                    .map(|(grant, pair)| (grant, pair.cloned()))
            })
            .collect()
    }

    fn fences(mut self) -> Vec<Compare> {
        self.compares.extend(
            self.policies
                .into_iter()
                .flat_map(|(_, snapshot)| snapshot.compares),
        );
        self.compares
    }
}

impl<S: MetaStore + ?Sized> IamRepo<S> {
    async fn authorization_policies<'a>(
        &self,
        target: ResourceName<'a>,
    ) -> Result<AuthorizationPolicies<'a>> {
        let root = ResourceName::parse(ORGANIZATION_ROOT).expect("valid organization root");
        let snapshot = self.policy_snapshot(ORGANIZATION_ROOT).await?;
        let mut compares = Vec::new();
        let mut root_bound = false;
        if let Some((project, name)) = target.account() {
            let (bound, compare) = self
                .root_service_account_membership(&format!("{project}/{name}"), &snapshot.policy)
                .await?;
            compares.push(compare);
            root_bound = bound;
        }
        let mut policies = vec![(root, snapshot)];
        let scopes = target.policy_ancestors().chain(
            (!matches!(
                target.kind(),
                ResourceKind::Org | ResourceKind::OrgOperation | ResourceKind::ServiceAccountKey
            ))
            .then_some(target),
        );
        for scope in scopes {
            match self.policy_snapshot(scope.as_str()).await {
                Ok(snapshot) => policies.push((scope, snapshot)),
                Err(IamError::NotFound(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(AuthorizationPolicies {
            target,
            policies,
            root_bound,
            compares,
        })
    }

    /// Read scoped permissions and the metadata revisions that support the decision.
    pub async fn authorize(
        &self,
        principal: &Principal,
        target: ResourceName<'_>,
        wanted: &[&str],
        context: AuthorizationContext<'_>,
    ) -> Result<(BTreeSet<String>, Vec<Compare>)> {
        let policies = self.authorization_policies(target).await?;
        let mut compares = self.live_principal_preconditions(principal).await?;
        let grants = policies.grants(principal, wanted, context);
        compares.extend(policies.fences());
        Ok((grants, compares))
    }

    /// Authorize the VM mutation and each attached resource, pinning the grant revisions.
    /// Network grants are checked at the network's parent project.
    pub async fn authorize_vm_attachments(
        &self,
        principal: &Principal,
        vm: ResourceName<'_>,
        creating: bool,
        disks: &[ResourceName<'_>],
        network_projects: &[ResourceName<'_>],
    ) -> Result<Vec<Compare>> {
        if vm.kind() != ResourceKind::Vm
            || disks.iter().any(|disk| disk.kind() != ResourceKind::Disk)
            || network_projects
                .iter()
                .any(|network| network.kind() != ResourceKind::Project)
        {
            return Err(invalid_argument("invalid VM attachment resource"));
        }
        let privilege = if creating {
            "compute:vms.create"
        } else {
            "compute:vms.update"
        };
        let vm_scope = if creating {
            vm.policy_ancestors().next().expect("VM has a project")
        } else {
            vm
        };
        let mut compares = Vec::new();
        for (resource, permission) in std::iter::once((vm_scope, privilege))
            .chain(disks.iter().map(|disk| (*disk, "compute:disks.use")))
            .chain(
                network_projects
                    .iter()
                    .map(|project| (*project, "compute:networks.use")),
            )
        {
            let (grants, fences) = self
                .authorize(
                    principal,
                    resource,
                    &[permission],
                    AuthorizationContext::None,
                )
                .await?;
            if grants.is_empty() {
                return Err(denied());
            }
            compares.extend(fences);
        }
        Ok(compares)
    }

    pub(super) async fn policy_revision_fence(&self) -> Result<Compare> {
        let revision = self
            .store
            .get(POLICY_REVISION)
            .await?
            .map_or(0, |entry| entry.mod_revision);
        Ok(Compare::ModRevision(POLICY_REVISION.to_vec(), revision))
    }

    pub(super) fn advance_policy_revision() -> Op {
        Op::Put {
            key: POLICY_REVISION.to_vec(),
            value: vec![],
            lease: None,
        }
    }

    /// Plan an authorized replacement, with delegation evaluated against the policy
    /// and identities that will still be current when the transaction commits.
    pub async fn plan_policy_write(
        &self,
        principal: &Principal,
        resource: &str,
        proposed: Policy,
    ) -> Result<IamMutation<Policy>> {
        let fence = self.policy_revision_fence().await?;
        let target = ResourceName::parse(resource).map_err(invalid_argument)?;
        let set = match target.kind() {
            ResourceKind::Org => "org:policies.set",
            ResourceKind::Project | ResourceKind::Disk => "iam:policies.set",
            ResourceKind::ServiceAccount => "iam:service-accounts.set-policy",
            ResourceKind::Vm => "compute:vms.set-policy",
            ResourceKind::Bucket => "storage:buckets.set-policy",
            ResourceKind::KeyRing => "kms:key-rings.set-policy",
            ResourceKind::Key => "kms:keys.set-policy",
            ResourceKind::Secret => "secrets:secrets.set-policy",
            _ => return Err(invalid_argument("resource has no writable policy")),
        };
        let policies = self.authorization_policies(target).await?;
        let caller = self.live_principal_preconditions(principal).await?;
        let ctx = AuthorizationContext::None;
        let disk_project = (target.kind() == ResourceKind::Disk).then(|| {
            target
                .policy_ancestors()
                .next()
                .expect("disk has a project")
        });
        let set_fences = if let Some(project) = disk_project {
            let (grants, compares) = self.authorize(principal, project, &[set], ctx).await?;
            if !grants.contains(set) {
                return Err(denied());
            }
            compares
        } else {
            if !policies.grants(principal, &[set], ctx).contains(set) {
                return Err(denied());
            }
            Vec::new()
        };
        let mut plan = self.plan_set_iam_policy(resource, proposed).await?;
        plan.compares.extend(set_fences);
        if target.kind() != ResourceKind::Org {
            let old = policies
                .policies
                .iter()
                .find(|(name, _)| *name == target)
                .map(|(_, snapshot)| &snapshot.policy)
                .ok_or_else(|| invalid_argument("policy target does not exist"))?;
            let previous = policy_memberships(old);
            let new = policy_memberships(&plan.result);
            let mut required = BTreeSet::new();
            for (name, _, _) in new.difference(&previous) {
                let role = role(name).ok_or(IamError::Internal)?;
                required.extend(
                    role.permissions
                        .iter()
                        .filter(|permission| {
                            applies(permission, target, target, policies.root_bound)
                        })
                        .filter_map(|permission| delegation_gate(permission)),
                );
            }
            let required: Vec<_> = required.into_iter().collect();
            if policies.grants(principal, &required, ctx).len() != required.len() {
                return Err(denied());
            }

            if !new.is_subset(&previous) {
                let (reachable, fences) = self.assumable_accounts(principal).await?;
                // One acting identity must satisfy all checks for a request.
                // Adding a permission to an assumable account can combine it
                // with other permissions that the original caller lacks.
                for identity in &reachable {
                    let before = policies.potential(identity, None);
                    let after = policies.potential(identity, Some(&plan.result));
                    for (grant, pair) in after.difference(&before) {
                        let unrestricted = RoleGrant {
                            permission: grant.permission,
                            condition: Condition::Any,
                        };
                        if !before.contains(&(unrestricted, None)) || pair.is_some() {
                            return Err(denied());
                        }
                    }
                }
                plan.compares.extend(fences);
            }
        }
        plan.compares.push(fence);
        plan.compares.extend(caller);
        plan.compares.extend(policies.fences());
        Ok(plan)
    }

    async fn assumable_accounts(
        &self,
        principal: &Principal,
    ) -> Result<(Vec<Principal>, Vec<Compare>)> {
        let records = self
            .store
            .range(b"/iam/service-accounts/", usize::MAX)
            .await?
            .0
            .into_iter()
            .map(|entry| {
                let record: AccountRecord = serde_json::from_slice(&entry.value)?;
                Ok((record, entry.mod_revision))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut identities = vec![principal.clone()];
        let mut fences = Vec::new();
        let mut accounts = Vec::new();
        for (record, revision) in &records {
            let account = &record.account;
            if self
                .store
                .get(&project_key(service_account_project(&account.id())?))
                .await?
                .is_none()
            {
                continue;
            }
            let target = ResourceName::parse(&account.name).map_err(invalid_argument)?;
            fences.extend(account_preconditions(&account.id(), *revision)?);
            accounts.push((account, self.authorization_policies(target).await?));
        }
        loop {
            let size = identities.len();
            accounts.retain(|(account, policies)| {
                let ctx = AuthorizationContext::None;
                let can_assume = identities
                    .iter()
                    .any(|identity| !policies.grants(identity, ASSUME_ACCOUNT, ctx).is_empty());
                let can_enable = !account.disabled
                    || identities.iter().any(|identity| {
                        !policies
                            .grants(identity, &["iam:service-accounts.enable"], ctx)
                            .is_empty()
                    });
                if !(can_assume && can_enable) {
                    return true;
                }
                let member = Member::ServiceAccount {
                    account: account.id(),
                    uid: Some(account.uid.clone()),
                };
                if !identities
                    .iter()
                    .any(|identity| *identity.member() == member)
                {
                    let identity = Principal::new(member, vec![], Provenance::Native)
                        .expect("stored account has a canonical identity");
                    identities.push(identity);
                }
                false
            });
            if size == identities.len() {
                break;
            }
        }
        Ok((identities, fences))
    }
}

fn delegation_gate(permission: &str) -> Option<&'static str> {
    if permission.starts_with("iam:service-account-keys.")
        && !matches!(
            permission,
            "iam:service-account-keys.get" | "iam:service-account-keys.list"
        )
        || ASSUME_ACCOUNT.contains(&permission)
        || permission == "iam:service-accounts.set-policy"
    {
        Some("iam:service-accounts.set-policy")
    } else if matches!(permission, "compute:vms.tunnel" | "compute:vms.set-policy") {
        Some("compute:vms.set-policy")
    } else if matches!(
        permission,
        "secrets:versions.access" | "secrets:secrets.set-policy"
    ) {
        Some("secrets:secrets.set-policy")
    } else {
        None
    }
}

fn denied() -> IamError {
    IamError::PermissionDenied("Permission denied".into())
}
