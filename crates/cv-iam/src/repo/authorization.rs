use cv_meta::MetaStore;

use crate::{
    eval::{account_impersonation, delegation_grants, scoped_permissions},
    resource::permission_in_scope,
    role,
    roles::{Condition, RoleGrant},
    AuthorizationContext, ImportPair, Provenance,
};
use std::collections::BTreeSet;

use super::*;

const ASSUMPTION_PERMISSIONS: &[&str] = &[
    "iam:service-accounts.act-as",
    "iam:service-accounts.mint-access-token",
    "iam:service-accounts.mint-id-token",
    "iam:service-accounts.sign-blob",
    "iam:service-accounts.sign-jwt",
    "iam:service-account-keys.create",
];
const CLONE_CREATE: &str = "compute:disks.create";
const CLONE_SOURCE: &str = "compute:disks.use-snapshot";

struct AuthorizationPolicies<'a> {
    target: ResourceName<'a>,
    policies: Vec<(ResourceName<'a>, Policy)>,
    root_bound: bool,
    disk_fences: Vec<Compare>,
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
            .map(|(name, policy)| (*name, policy))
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
        delegating: bool,
    ) -> Vec<(RoleGrant, Option<&'a ImportPair>)> {
        self.policies
            .iter()
            .flat_map(|(scope, policy)| {
                delegation_grants(
                    principal,
                    self.target,
                    *scope,
                    policy,
                    self.root_bound,
                    delegating,
                )
            })
            .collect()
    }

    fn replace(&mut self, target: ResourceName<'_>, proposed: &Policy) {
        if let Some((_, policy)) = self.policies.iter_mut().find(|(scope, _)| *scope == target) {
            *policy = proposed.clone();
        }
    }

    fn has_grant(&self, principal: &Principal, permission: &str, delegating: bool) -> bool {
        self.delegation_grants(principal, delegating)
            .iter()
            .any(|(grant, _)| grant.permission == permission)
    }
}

impl<S: MetaStore + ?Sized> IamRepo<S> {
    async fn authorization_policies<'a>(
        &self,
        target: ResourceName<'a>,
    ) -> Result<AuthorizationPolicies<'a>> {
        let root = ResourceName::parse(ORGANIZATION_ROOT).expect("valid organization root");
        let root_policy = self.read_policy(ORGANIZATION_ROOT).await?;
        let root_bound = if let Some((project, name)) = target.account() {
            self.root_service_account_membership(&format!("{project}/{name}"), &root_policy)
                .await?
        } else {
            false
        };
        let mut policies = vec![(root, root_policy)];
        let mut disk_fences = Vec::new();
        let scopes = target.policy_ancestors().chain(
            (!matches!(
                target.kind(),
                ResourceKind::Org
                    | ResourceKind::OrgOperation
                    | ResourceKind::ServiceAccountKey
                    | ResourceKind::DiskSnapshot
            ))
            .then_some(target),
        );
        for scope in scopes {
            if scope.kind() == ResourceKind::Disk {
                self.require_project(scope.project().expect("disk has a project"))
                    .await?;
                let (policy, fences) = self.read_disk_policy(scope).await?;
                policies.push((scope, policy));
                disk_fences.extend(fences);
                continue;
            }
            match self.read_policy(scope.as_str()).await {
                Ok(snapshot) => policies.push((scope, snapshot)),
                Err(IamError::NotFound(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(AuthorizationPolicies {
            target,
            policies,
            root_bound,
            disk_fences,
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
        let epoch = self.iam_epoch().await?;
        let policies = self.authorization_policies(target).await?;
        let grants = policies.grants(principal, wanted, context);
        self.live_principal_preconditions(principal).await?;
        self.check_iam_epoch(epoch).await?;
        let mut fences = policies.disk_fences;
        fences.push(epoch.compare());
        Ok((grants, fences))
    }

    /// Checks an unconditional role binding to the exact principal at a valid scope.
    /// Use this only where a service requires a direct binding to a named role.
    pub async fn authorize_direct_role(
        &self,
        principal: &Principal,
        target: ResourceName<'_>,
        role_name: &str,
    ) -> Result<(bool, Vec<Compare>)> {
        let role = role(role_name).ok_or_else(|| invalid_argument("unknown role"))?;
        let epoch = self.iam_epoch().await?;
        let policies = self.authorization_policies(target).await?;
        let granted = policies.policies.iter().any(|(scope, policy)| {
            policy.version == Policy::VERSION
                && role.scopes.iter().any(|s| s.matches(scope.kind(), false))
                && policy.bindings.iter().any(|binding| {
                    binding.role == role_name
                        && binding.import_pair.is_none()
                        && binding
                            .members
                            .iter()
                            .any(|member| !member.is_wildcard() && member == principal.member())
                })
        });
        let mut fences = self.live_principal_preconditions(principal).await?;
        self.check_iam_epoch(epoch).await?;
        fences.extend(policies.disk_fences);
        fences.push(epoch.compare());
        Ok((granted, fences))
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
        if disks
            .iter()
            .any(|disk| !same_disk_attachment_scope(vm, *disk))
        {
            return Err(denied());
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
        let epoch = self.iam_epoch().await?;
        self.live_principal_preconditions(principal).await?;
        let mut fences = vec![epoch.compare()];
        for (resource, permission) in std::iter::once((vm_scope, privilege))
            .chain(disks.iter().map(|disk| (*disk, "compute:disks.use")))
            .chain(
                network_projects
                    .iter()
                    .map(|project| (*project, "compute:networks.use")),
            )
        {
            let policies = self.authorization_policies(resource).await?;
            let grants = policies.grants(principal, &[permission], AuthorizationContext::None);
            if grants.is_empty() {
                return Err(denied());
            }
            fences.extend(policies.disk_fences);
        }
        self.check_iam_epoch(epoch).await?;
        Ok(fences)
    }

    /// Plan a policy replacement. Each added grant must be covered by the caller's
    /// existing authority at the binding scope, including inherited grants.
    pub async fn plan_policy_write(
        &self,
        principal: &Principal,
        resource: &str,
        proposed: Policy,
    ) -> Result<IamMutation<Policy>> {
        let epoch = self.iam_epoch().await?;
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
        let write_scope = if target.kind() == ResourceKind::Disk {
            target
                .policy_ancestors()
                .next()
                .expect("disk has a project")
        } else {
            target
        };
        let write_policies = self.authorization_policies(write_scope).await?;
        self.live_principal_preconditions(principal).await?;
        let ctx = AuthorizationContext::None;
        if !write_policies.grants(principal, &[set], ctx).contains(set) {
            return Err(denied());
        }
        let policies = if write_scope == target {
            write_policies
        } else {
            self.authorization_policies(target).await?
        };
        let mut plan = self.plan_set_iam_policy(resource, proposed, epoch).await?;
        let old = policies
            .policies
            .iter()
            .find(|(name, _)| *name == target)
            .map(|(_, policy)| policy)
            .ok_or_else(|| invalid_argument("policy target does not exist"))?;
        let previous = policy_memberships(old);
        let new = policy_memberships(&plan.result);
        let additions: Vec<_> = new.difference(&previous).collect();
        let available = policies.delegation_grants(principal, true);
        let recipients = if target.kind() == ResourceKind::Org {
            // Root policy writers hold org.admin, which can issue keys for every
            // appointee and enable disabled accounts. Root selectors are forbidden.
            additions
                .iter()
                .filter_map(|(_, member, _)| match member {
                    Member::ServiceAccount { .. } => Some(Principal::new(
                        (*member).clone(),
                        vec![],
                        Provenance::Native,
                    )),
                    _ => None,
                })
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|_| IamError::Internal)?
        } else if additions.iter().any(|(_, member, _)| {
            matches!(member, Member::Authenticated)
                || matches!(member, Member::ServiceAccount { .. }) && !principal.matches(member)
        }) {
            self.assumable_accounts(principal, None).await?
        } else {
            Vec::new()
        };

        let changes_clone_authority =
            matches!(target.kind(), ResourceKind::Disk | ResourceKind::Project)
                && additions.iter().any(|(name, _, _)| {
                    role(name).is_some_and(|role| {
                        role.permissions.iter().any(|permission| {
                            permission_in_scope(permission, target.kind())
                                && (matches!(
                                    *permission,
                                    CLONE_CREATE | CLONE_SOURCE | "iam:service-accounts.enable"
                                ) || ASSUMPTION_PERMISSIONS.contains(permission))
                        })
                    })
                });
        for (name, member, pair) in additions {
            let delegated = role(name).ok_or(IamError::Internal)?;
            let grants: Vec<_> = delegated
                .grants
                .iter()
                .copied()
                .filter(|grant| permission_in_scope(grant.permission, target.kind()))
                .map(|grant| (grant, *pair))
                .collect();
            let uncovered = grants.iter().any(|&grant| !holds(&available, grant));
            if uncovered {
                // Importer bindings live on the project policy, but authority to
                // delegate a pair follows the target key's enclosing key ring.
                // This grants delegation only, so it cannot be used to give
                // the caller (including through an assumable account) import access.
                let Some(pair) = pair else {
                    return Err(denied());
                };
                if principal.matches(member)
                    || recipients.iter().any(|recipient| recipient.matches(member))
                    || !self.can_delegate_import_pair(principal, pair).await?
                {
                    return Err(denied());
                }
            }
            if target.kind() != ResourceKind::Org {
                let gates: Vec<_> = grants
                    .iter()
                    .filter_map(|(grant, _)| delegation_gate(grant.permission))
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                if policies.grants(principal, &gates, ctx).len() != gates.len() {
                    return Err(denied());
                }
            }
            for recipient in recipients.iter().filter(|recipient| {
                recipient.member() != principal.member() && recipient.matches(member)
            }) {
                let current = policies.delegation_grants(recipient, false);
                if current.iter().any(|&grant| !holds(&available, grant)) {
                    return Err(denied());
                }
                self.check_attachment_delegation(principal, recipient, target, &current, &grants)
                    .await?;
            }
        }
        if changes_clone_authority {
            let fences = self
                .check_clone_delegation(principal, target, &plan.result)
                .await?;
            plan.fence_authorization(&fences)?;
        }
        plan.fence_authorization(&policies.disk_fences)?;
        Ok(plan)
    }

    async fn can_delegate_import_pair(
        &self,
        principal: &Principal,
        pair: &ImportPair,
    ) -> Result<bool> {
        let key = ResourceName::parse(&pair.key).map_err(invalid_argument)?;
        let ring = key
            .policy_ancestors()
            .last()
            .filter(|parent| parent.kind() == ResourceKind::KeyRing)
            .ok_or_else(|| invalid_argument("invalid import target key"))?;
        let permission = "kms:key-rings.set-policy";
        Ok(self
            .authorization_policies(ring)
            .await?
            .grants(principal, &[permission], AuthorizationContext::None)
            .contains(permission))
    }

    async fn assumable_accounts(
        &self,
        principal: &Principal,
        replacement: Option<(ResourceName<'_>, &Policy)>,
    ) -> Result<Vec<Principal>> {
        let records = self
            .store
            .range(b"/iam/service-accounts/", usize::MAX)
            .await?
            .0
            .into_iter()
            .map(|entry| serde_json::from_slice::<AccountRecord>(&entry.value))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut candidates = Vec::new();
        for record in &records {
            let account = &record.account;
            let id = account.id();
            if self
                .store
                .get(&project_key(service_account_project(&id)?))
                .await?
                .is_none()
            {
                continue;
            }
            let target = ResourceName::parse(&account.name).map_err(invalid_argument)?;
            let mut policies = self.authorization_policies(target).await?;
            if let Some((scope, policy)) = replacement {
                policies.replace(scope, policy);
            }
            let member = Member::ServiceAccount {
                account: id,
                uid: Some(account.uid.clone()),
            };
            let identity = Principal::new(member, vec![], Provenance::Native)
                .map_err(|_| IamError::Internal)?;
            if identity.member() != principal.member() {
                candidates.push((identity, account.disabled, policies));
            }
        }

        let mut reachable = vec![principal.clone()];
        loop {
            let size = reachable.len();
            candidates.retain(|(identity, disabled, policies)| {
                let ctx = AuthorizationContext::None;
                let can_assume = reachable.iter().any(|actor| {
                    !policies
                        .grants(actor, ASSUMPTION_PERMISSIONS, ctx)
                        .is_empty()
                });
                let can_enable = !disabled
                    || reachable.iter().any(|actor| {
                        !policies
                            .grants(actor, &["iam:service-accounts.enable"], ctx)
                            .is_empty()
                    });
                if can_assume && can_enable {
                    reachable.push(identity.clone());
                    false
                } else {
                    true
                }
            });
            if reachable.len() == size {
                return Ok(reachable);
            }
        }
    }

    /// Compare clone authority held by each identity the caller can use, under
    /// the current and proposed policies. Both grants must belong to one identity.
    async fn check_clone_delegation(
        &self,
        caller: &Principal,
        target: ResourceName<'_>,
        proposed: &Policy,
    ) -> Result<Vec<Compare>> {
        let project = target.policy_ancestors().next().unwrap_or(target);
        let mut destination = self.authorization_policies(project).await?;
        let caller_can_create = destination.has_grant(caller, CLONE_CREATE, true);
        if caller_can_create && destination.has_grant(caller, CLONE_SOURCE, true) {
            return Ok(Vec::new());
        }

        let before = self.assumable_accounts(caller, None).await?;
        let before: Vec<_> = before
            .into_iter()
            .filter(|actor| destination.has_grant(actor, CLONE_CREATE, false))
            .collect();
        let had_project_sources = before
            .iter()
            .any(|actor| destination.has_grant(actor, CLONE_SOURCE, false));
        destination.replace(target, proposed);
        let after = self
            .assumable_accounts(caller, Some((target, proposed)))
            .await?;
        let after: Vec<_> = after
            .into_iter()
            .filter(|actor| destination.has_grant(actor, CLONE_CREATE, false))
            .collect();
        if after.is_empty() {
            return Ok(Vec::new());
        }
        if !had_project_sources
            && after
                .iter()
                .any(|actor| destination.has_grant(actor, CLONE_SOURCE, false))
        {
            return Err(denied());
        }
        if had_project_sources {
            return Ok(Vec::new());
        }

        let names = if target.kind() == ResourceKind::Disk {
            vec![target.as_str().into()]
        } else {
            self.disk_policy_targets(project.project().expect("clone has a project"))
                .await?
        };
        let mut fences = Vec::new();
        for name in &names {
            let disk = ResourceName::parse(name).map_err(|_| IamError::Internal)?;
            let mut source = self.authorization_policies(disk).await?;
            if caller_can_create && source.has_grant(caller, CLONE_SOURCE, true)
                || before
                    .iter()
                    .any(|actor| source.has_grant(actor, CLONE_SOURCE, false))
            {
                continue;
            }
            source.replace(target, proposed);
            if after
                .iter()
                .any(|actor| source.has_grant(actor, CLONE_SOURCE, false))
            {
                return Err(denied());
            }
            fences.extend(source.disk_fences);
        }
        Ok(fences)
    }

    /// VM attachments combine grants on separate resources. A new VM grant to an
    /// assumable recipient must not unlock that recipient's broader disk or network
    /// grants, and a new disk or network grant must not unlock broader VM grants.
    async fn check_attachment_delegation(
        &self,
        caller: &Principal,
        recipient: &Principal,
        target: ResourceName<'_>,
        current: &[(RoleGrant, Option<&ImportPair>)],
        additions: &[(RoleGrant, Option<&ImportPair>)],
    ) -> Result<()> {
        let mut new_grants = additions
            .iter()
            .copied()
            .filter(|&grant| !holds(current, grant));
        let adds_vm = new_grants
            .clone()
            .any(|(grant, _)| vm_attachment_permission(grant.permission, target.kind()));
        let adds_disk_use = new_grants
            .clone()
            .any(|(grant, _)| grant.permission == "compute:disks.use");
        let adds_network_use =
            new_grants.any(|(grant, _)| grant.permission == "compute:networks.use");
        if !adds_vm && !adds_disk_use && !adds_network_use {
            return Ok(());
        }

        let (entries, _) = self
            .store
            .range(b"/iam/policies/projects/", usize::MAX)
            .await?;
        for entry in entries {
            let name = entry
                .key
                .strip_prefix(b"/iam/policies/")
                .ok_or(IamError::Internal)?;
            let name = std::str::from_utf8(name).map_err(|_| IamError::Internal)?;
            let resource = ResourceName::parse(name).map_err(|_| IamError::Internal)?;
            let kind = resource.kind();
            let same_disk_scope = same_disk_attachment_scope(target, resource);
            let adds_use = adds_network_use || adds_disk_use && same_disk_scope;
            if !(kind == ResourceKind::Project || adds_use && kind == ResourceKind::Vm) {
                continue;
            }
            let policies = self.authorization_policies(resource).await?;
            let available = policies.delegation_grants(caller, true);
            if policies
                .delegation_grants(recipient, false)
                .into_iter()
                .any(|grant| {
                    let permission = grant.0.permission;
                    (adds_vm
                        && (permission == "compute:networks.use"
                            || same_disk_scope && permission == "compute:disks.use")
                        || adds_use && vm_attachment_permission(permission, kind))
                        && !holds(&available, grant)
                })
            {
                return Err(denied());
            }
        }
        if adds_vm {
            let project = target.project().expect("VM grants have a project");
            for name in self.disk_policy_targets(project).await? {
                let disk = ResourceName::parse(&name).map_err(|_| IamError::Internal)?;
                if !same_disk_attachment_scope(target, disk) {
                    continue;
                }
                let policies = self.authorization_policies(disk).await?;
                if policies.has_grant(recipient, "compute:disks.use", false)
                    && !policies.has_grant(caller, "compute:disks.use", true)
                {
                    return Err(denied());
                }
            }
        }
        Ok(())
    }
}

fn same_disk_attachment_scope(left: ResourceName<'_>, right: ResourceName<'_>) -> bool {
    fn zone(resource: ResourceName<'_>) -> Option<&str> {
        resource.as_str().split('/').nth(3)
    }

    left.project() == right.project()
        && (left.kind() == ResourceKind::Project
            || right.kind() == ResourceKind::Project
            || zone(left) == zone(right))
}

fn vm_attachment_permission(permission: &str, target: ResourceKind) -> bool {
    permission == "compute:vms.update"
        || permission == "compute:vms.create" && target == ResourceKind::Project
}

fn holds(
    available: &[(RoleGrant, Option<&ImportPair>)],
    (required, required_pair): (RoleGrant, Option<&ImportPair>),
) -> bool {
    available
        .iter()
        .any(|&(held, held_pair)| covers(held, held_pair, required, required_pair))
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
