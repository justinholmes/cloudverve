use cv_meta::MetaStore;

use crate::{
    eval::{account_impersonation, delegation_grants, scoped_permissions},
    role,
    roles::{Condition, RoleGrant},
    AuthorizationContext, ImportPair,
};
use std::collections::BTreeSet;

use super::*;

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

    fn delegation_grants<'a>(
        &'a self,
        principal: &'a Principal,
    ) -> Vec<(RoleGrant, Option<&'a ImportPair>)> {
        self.policies
            .iter()
            .flat_map(|(scope, snapshot)| {
                delegation_grants(
                    principal,
                    self.target,
                    *scope,
                    &snapshot.policy,
                    self.root_bound,
                )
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

    /// Plan a policy replacement. Each added grant must be covered by the caller's
    /// existing authority at the binding scope, including inherited grants.
    pub async fn plan_policy_write(
        &self,
        principal: &Principal,
        resource: &str,
        proposed: Policy,
    ) -> Result<IamMutation<Policy>> {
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
        let old = policies
            .policies
            .iter()
            .find(|(name, _)| *name == target)
            .map(|(_, snapshot)| &snapshot.policy)
            .ok_or_else(|| invalid_argument("policy target does not exist"))?;
        let previous = policy_memberships(old);
        let new = policy_memberships(&plan.result);
        let available = policies.delegation_grants(principal);

        for (name, _, pair) in new.difference(&previous) {
            let delegated = role(name).ok_or(IamError::Internal)?;
            if delegated.grants.iter().any(|required| {
                !available
                    .iter()
                    .any(|&(held, held_pair)| covers(held, held_pair, *required, *pair))
            }) {
                return Err(denied());
            }
            if target.kind() != ResourceKind::Org {
                let gates: Vec<_> = delegated
                    .permissions
                    .iter()
                    .filter_map(|permission| delegation_gate(permission))
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                if policies.grants(principal, &gates, ctx).len() != gates.len() {
                    return Err(denied());
                }
            }
        }
        plan.compares.extend(caller);
        plan.compares.extend(policies.fences());
        Ok(plan)
    }
}

fn covers(
    held: RoleGrant,
    held_pair: Option<&ImportPair>,
    required: RoleGrant,
    required_pair: Option<&ImportPair>,
) -> bool {
    held.permission == required.permission
        && match (held.condition, required.condition) {
            (Condition::Any, _) | (Condition::OrgOperation, Condition::OwnCreation) => true,
            (Condition::ImportJob | Condition::ImportKey, _) => {
                held.condition == required.condition && held_pair == required_pair
            }
            _ => held.condition == required.condition,
        }
}

fn delegation_gate(permission: &str) -> Option<&'static str> {
    if permission.starts_with("iam:service-account-keys.")
        && !matches!(
            permission,
            "iam:service-account-keys.get" | "iam:service-account-keys.list"
        )
        || account_impersonation(permission)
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
