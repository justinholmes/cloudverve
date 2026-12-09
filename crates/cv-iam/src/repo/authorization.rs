use cv_meta::MetaStore;

use crate::{
    eval::{account_impersonation, delegation_grants, scoped_permissions},
    resource::{network_key, permission_in_scope},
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

#[derive(Deserialize)]
struct StoredNetwork<'a> {
    name: &'a str,
}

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
        self.grants_with_policy(principal, wanted, context, None)
    }

    fn grants_with_policy(
        &self,
        principal: &Principal,
        wanted: &[&str],
        context: AuthorizationContext<'_>,
        replacement: Option<(ResourceName<'_>, &Policy)>,
    ) -> BTreeSet<String> {
        let policies: Vec<_> = self.policy_bindings(replacement).collect();
        let mut grants = scoped_permissions(
            principal,
            self.target,
            &policies,
            wanted,
            context,
            self.root_bound,
        );
        if self.target.project() == Some(SYSTEM_PROJECT) {
            let org_admin = self.is_org_admin_with_policy(principal, replacement);
            for permission in wanted.iter().copied() {
                if org_admin && system_management_permission(self.target.kind(), permission) {
                    grants.insert(permission.into());
                } else if !org_admin && system_account_mutation(permission) {
                    grants.remove(permission);
                }
            }
        }
        grants
    }

    fn is_org_admin(&self, principal: &Principal) -> bool {
        self.is_org_admin_with_policy(principal, None)
    }

    fn is_org_admin_with_policy(
        &self,
        principal: &Principal,
        replacement: Option<(ResourceName<'_>, &Policy)>,
    ) -> bool {
        self.policy_bindings(replacement).any(|(scope, policy)| {
            scope.kind() == ResourceKind::Org
                && policy.version == Policy::VERSION
                && policy.bindings.iter().any(|binding| {
                    binding.role == ORGANIZATION_ADMIN
                        && binding.import_pair.is_none()
                        && binding.members.contains(principal.member())
                })
        })
    }

    fn policy_bindings<'a>(
        &'a self,
        replacement: Option<(ResourceName<'a>, &'a Policy)>,
    ) -> impl Iterator<Item = (ResourceName<'a>, &'a Policy)> + 'a {
        self.policies.iter().map(move |(scope, policy)| {
            let policy = replacement
                .filter(|(target, _)| target == scope)
                .map_or(policy, |(_, replacement)| replacement);
            (*scope, policy)
        })
    }

    fn delegation_grants<'a>(
        &'a self,
        principal: &'a Principal,
        delegating: bool,
    ) -> Vec<(RoleGrant, Option<&'a ImportPair>)> {
        self.delegation_grants_with_policy(principal, delegating, None)
    }

    fn delegation_grants_with_policy<'a>(
        &'a self,
        principal: &'a Principal,
        delegating: bool,
        replacement: Option<(ResourceName<'a>, &'a Policy)>,
    ) -> Vec<(RoleGrant, Option<&'a ImportPair>)> {
        self.policy_bindings(replacement)
            .flat_map(|(scope, policy)| {
                delegation_grants(
                    principal,
                    self.target,
                    scope,
                    policy,
                    self.root_bound,
                    delegating,
                )
            })
            .collect()
    }

    fn has_grant(
        &self,
        principal: &Principal,
        permission: &str,
        delegating: bool,
        replacement: Option<(ResourceName<'_>, &Policy)>,
    ) -> bool {
        self.delegation_grants_with_policy(principal, delegating, replacement)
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
        let mut fences = self.authorize_service(target, wanted).await?;
        let epoch = self.iam_epoch().await?;
        let policies = self.authorization_policies(target).await?;
        let grants = policies.grants(principal, wanted, context);
        fences.extend(self.live_principal_preconditions(principal).await?);
        self.check_iam_epoch(epoch).await?;
        if matches!(context, AuthorizationContext::None) && !grants.is_empty() {
            crate::forward::record_forward_grant(
                principal,
                crate::ForwardGrant {
                    resource: target.as_str().into(),
                    permissions: grants.iter().cloned().collect(),
                    direct_role: None,
                    iam_epoch: epoch.compare(),
                },
            );
        }
        fences.extend(policies.disk_fences);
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
        let mut service = self.authorize_service(target, &[role_name]).await?;
        let epoch = self.iam_epoch().await?;
        let policies = self.authorization_policies(target).await?;
        let granted = policies.policies.iter().any(|(scope, policy)| {
            policy.version == Policy::VERSION
                && role.scopes.iter().any(|s| s.matches(*scope, false))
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
        if granted {
            crate::forward::record_forward_grant(
                principal,
                crate::ForwardGrant {
                    resource: target.as_str().into(),
                    permissions: Vec::new(),
                    direct_role: Some(role_name.into()),
                    iam_epoch: epoch.compare(),
                },
            );
        }
        service.extend(fences);
        Ok((granted, service))
    }

    /// Authorize the VM mutation and each attached resource, pinning the grant revisions.
    /// Each network must exist in the VM project and its record must stay live through commit.
    pub async fn authorize_vm_attachments(
        &self,
        principal: &Principal,
        vm: ResourceName<'_>,
        creating: bool,
        disks: &[ResourceName<'_>],
        networks: &[ResourceName<'_>],
    ) -> Result<Vec<Compare>> {
        if vm.kind() != ResourceKind::Vm
            || disks.iter().any(|disk| disk.kind() != ResourceKind::Disk)
            || networks
                .iter()
                .any(|network| network.kind() != ResourceKind::Network)
        {
            return Err(invalid_argument("invalid VM attachment resource"));
        }
        if disks
            .iter()
            .any(|disk| !same_disk_attachment_scope(vm, *disk))
            || networks
                .iter()
                .any(|network| network.project() != vm.project())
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
                networks
                    .iter()
                    .map(|network| (*network, "compute:networks.use")),
            )
        {
            fences.extend(self.authorize_service(resource, &[permission]).await?);
            let policies = self.authorization_policies(resource).await?;
            let grants = policies.grants(principal, &[permission], AuthorizationContext::None);
            if grants.is_empty() {
                return Err(denied());
            }
            crate::forward::record_forward_grant(
                principal,
                crate::ForwardGrant {
                    resource: resource.as_str().into(),
                    permissions: vec![permission.into()],
                    direct_role: None,
                    iam_epoch: epoch.compare(),
                },
            );
            fences.extend(policies.disk_fences);
        }
        for &network in networks {
            let key = network_key(network).map_err(invalid_argument)?;
            let entry = self
                .store
                .get(&key)
                .await?
                .ok_or_else(|| IamError::NotFound("Network not found".into()))?;
            let stored: StoredNetwork<'_> = serde_json::from_slice(&entry.value)?;
            if stored.name != network.as_str() {
                return Err(IamError::Internal);
            }
            fences.push(Compare::ModRevision(key, entry.mod_revision));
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
        let service = self.authorize_service(target, &[set]).await?;
        let write_policies = self.authorization_policies(write_scope).await?;
        self.live_principal_preconditions(principal).await?;
        let ctx = AuthorizationContext::None;
        let allowed = if target.project() == Some(SYSTEM_PROJECT) {
            write_policies.is_org_admin(principal)
        } else {
            write_policies.grants(principal, &[set], ctx).contains(set)
        };
        if !allowed {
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
        let additions = new.difference(&previous);
        let available = policies.delegation_grants(principal, true);
        let mut import_delegates = Vec::new();
        let changes_clone_authority =
            matches!(target.kind(), ResourceKind::Disk | ResourceKind::Project)
                && additions.clone().any(|(name, _, _)| {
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
        for &(name, member, pair) in additions {
            if name.starts_with("system.") && policies.is_org_admin(principal) {
                continue;
            }
            let delegated = role(name).ok_or(IamError::Internal)?;
            let grants: Vec<_> = delegated
                .grants
                .iter()
                .copied()
                .filter(|grant| permission_in_scope(grant.permission, target.kind()))
                .map(|grant| (grant, pair))
                .collect();
            if !subset(&grants, &available) {
                // Importer bindings live on the project policy, but authority to
                // delegate a pair follows the target key's enclosing key ring.
                // This grants delegation only, so it cannot be used to give
                // the caller (including through an assumable account) import access.
                let Some(pair) = pair else {
                    return Err(denied());
                };
                if principal.matches(member)
                    || !self.can_delegate_import_pair(principal, pair).await?
                {
                    return Err(denied());
                }
                import_delegates.push(member);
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
            if let (ResourceKind::Org, Member::ServiceAccount { .. }) = (target.kind(), member) {
                // A root policy writer can issue credentials for each account appointee.
                let recipient = Principal::new(member.clone(), vec![], Provenance::Native)
                    .map_err(|_| IamError::Internal)?;
                if recipient.member() != principal.member()
                    && !subset(&policies.delegation_grants(&recipient, false), &available)
                {
                    return Err(denied());
                }
            }
        }
        if target.kind() != ResourceKind::Org {
            let fences = self
                .check_delegation_closure(
                    principal,
                    target,
                    &plan.result,
                    changes_clone_authority,
                    &import_delegates,
                )
                .await?;
            plan.fence_authorization(&fences)?;
        }
        plan.fence_authorization(&policies.disk_fences)?;
        self.check_iam_epoch(epoch).await?;
        plan.fence_authorization(&service)?;
        let system = target.project() == Some(SYSTEM_PROJECT);
        crate::forward::record_forward_grant(
            principal,
            crate::ForwardGrant {
                resource: if system {
                    ORGANIZATION_ROOT.into()
                } else {
                    write_scope.as_str().into()
                },
                permissions: if system { Vec::new() } else { vec![set.into()] },
                direct_role: system.then(|| ORGANIZATION_ADMIN.into()),
                iam_epoch: epoch.compare(),
            },
        );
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

    /// Compare the effective before and after grants of every account the caller
    /// can assume in the proposed state. All reads share the plan's IAM epoch.
    pub(super) async fn check_delegation_closure(
        &self,
        caller: &Principal,
        target: ResourceName<'_>,
        proposed: &Policy,
        changes_clone_authority: bool,
        import_delegates: &[&Member],
    ) -> Result<Vec<Compare>> {
        let projects: HashSet<_> = self
            .list_projects()
            .await?
            .into_iter()
            .map(|project| project.id)
            .collect();
        let records = self
            .store
            .range(b"/iam/service-accounts/", usize::MAX)
            .await?
            .0
            .into_iter()
            .map(|entry| serde_json::from_slice::<AccountRecord>(&entry.value))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut accounts = Vec::new();
        for record in &records {
            let account = &record.account;
            let id = account.id();
            if !projects.contains(service_account_project(&id)?) {
                continue;
            }
            let identity = Principal::new(
                Member::ServiceAccount {
                    account: id,
                    uid: Some(account.uid.clone()),
                },
                vec![],
                Provenance::Native,
            )
            .map_err(|_| IamError::Internal)?;
            accounts.push(AssumptionTarget {
                identity,
                disabled: account.disabled,
                policies: self
                    .authorization_policies(
                        ResourceName::parse(&account.name).map_err(invalid_argument)?,
                    )
                    .await?,
            });
        }

        let replacement = Some((target, proposed));
        let after = assumption_closure(caller, &accounts, replacement);
        if after.iter().skip(1).any(|identity| {
            import_delegates
                .iter()
                .any(|member| identity.matches(member))
        }) {
            return Err(denied());
        }
        let before = assumption_closure(caller, &accounts, None);
        let mut fences = if changes_clone_authority {
            self.check_clone_delegation(caller, target, proposed, &before, &after)
                .await?
        } else {
            Vec::new()
        };
        if after.len() == 1 {
            return Ok(fences);
        }
        let before: HashSet<_> = before.iter().map(|actor| actor.member()).collect();
        // Stored binding scopes delimit effective grants, including descendant
        // grants without a resource-level policy. Resolve UID-bound policies
        // through the live account and disk records.
        let (entries, _) = self
            .store
            .range(b"/iam/policies/projects/", usize::MAX)
            .await?;
        let mut scopes = BTreeSet::from([ORGANIZATION_ROOT, target.as_str()]);
        for entry in &entries {
            let name = entry
                .key
                .strip_prefix(b"/iam/policies/")
                .ok_or(IamError::Internal)?;
            scopes.insert(std::str::from_utf8(name).map_err(|_| IamError::Internal)?);
        }
        let mut stored_scopes = Vec::new();
        for name in scopes {
            let scope = ResourceName::parse(name).map_err(|_| IamError::Internal)?;
            if scope.kind() != ResourceKind::ServiceAccount
                && (scope.kind() != ResourceKind::Disk || scope == target)
                && scope
                    .project()
                    .is_none_or(|project| projects.contains(project))
            {
                stored_scopes.push(self.authorization_policies(scope).await?);
            }
        }
        let scopes = stored_scopes
            .iter()
            .chain(accounts.iter().map(|account| &account.policies));
        let affected: Vec<_> = after
            .into_iter()
            .skip(1)
            .filter(|identity| {
                !before.contains(identity.member())
                    || scopes.clone().any(|scope| {
                        scope.policies.iter().any(|(name, _)| *name == target)
                            && grants_changed(scope, identity, replacement)
                    })
            })
            .collect();

        if affected.is_empty() {
            return Ok(fences);
        }

        let mut disk_names = Vec::new();
        for project in &projects {
            disk_names.extend(self.disk_policy_targets(project).await?);
        }
        let mut disk_scopes = Vec::new();
        for name in &disk_names {
            let disk = ResourceName::parse(name).map_err(|_| IamError::Internal)?;
            if disk == target {
                continue;
            }
            let policies = self.authorization_policies(disk).await?;
            if policies
                .policies
                .iter()
                .any(|(scope, policy)| *scope == disk && !policy.bindings.is_empty())
            {
                disk_scopes.push(policies);
            }
        }
        for scope in scopes.chain(&disk_scopes) {
            let available = scope.delegation_grants(caller, true);
            if affected.iter().any(|identity| {
                let effective = scope.delegation_grants_with_policy(identity, false, replacement);
                effective.into_iter().any(|grant| {
                    // A VM grant cannot make existing disk use outside its
                    // project or zone usable by an already assumable account.
                    let unrelated_disk_use = target.kind() == ResourceKind::Vm
                        && grant.0.permission == "compute:disks.use"
                        && before.contains(identity.member())
                        && !same_disk_attachment_scope(target, scope.target);
                    !unrelated_disk_use && !holds(&available, grant)
                })
            }) {
                return Err(denied());
            }
            fences.extend(scope.disk_fences.iter().cloned());
        }
        Ok(fences)
    }

    /// Both clone grants must belong to the same identity. Compare the authority
    /// of the caller and the accounts they can assume before and after the write.
    async fn check_clone_delegation(
        &self,
        caller: &Principal,
        target: ResourceName<'_>,
        proposed: &Policy,
        before: &[&Principal],
        after: &[&Principal],
    ) -> Result<Vec<Compare>> {
        let project = target.policy_ancestors().next().unwrap_or(target);
        let destination = self.authorization_policies(project).await?;
        let caller_can_create = destination.has_grant(caller, CLONE_CREATE, true, None);
        if caller_can_create && destination.has_grant(caller, CLONE_SOURCE, true, None) {
            return Ok(Vec::new());
        }

        let replacement = Some((target, proposed));
        let before: Vec<_> = before
            .iter()
            .copied()
            .filter(|actor| destination.has_grant(actor, CLONE_CREATE, false, None))
            .collect();
        let after: Vec<_> = after
            .iter()
            .copied()
            .filter(|actor| destination.has_grant(actor, CLONE_CREATE, false, replacement))
            .collect();
        if after.is_empty()
            || before
                .iter()
                .any(|actor| destination.has_grant(actor, CLONE_SOURCE, false, None))
        {
            return Ok(Vec::new());
        }
        if after
            .iter()
            .any(|actor| destination.has_grant(actor, CLONE_SOURCE, false, replacement))
        {
            return Err(denied());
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
            let source = self.authorization_policies(disk).await?;
            if caller_can_create && source.has_grant(caller, CLONE_SOURCE, true, None)
                || before
                    .iter()
                    .any(|actor| source.has_grant(actor, CLONE_SOURCE, false, None))
            {
                continue;
            }
            if after
                .iter()
                .any(|actor| source.has_grant(actor, CLONE_SOURCE, false, replacement))
            {
                return Err(denied());
            }
            fences.extend(source.disk_fences);
        }
        Ok(fences)
    }
}

struct AssumptionTarget<'a> {
    identity: Principal,
    disabled: bool,
    policies: AuthorizationPolicies<'a>,
}

fn assumption_closure<'a>(
    caller: &'a Principal,
    accounts: &'a [AssumptionTarget<'_>],
    replacement: Option<(ResourceName<'_>, &Policy)>,
) -> Vec<&'a Principal> {
    let mut reachable = vec![caller];
    let mut candidates: Vec<_> = accounts
        .iter()
        .filter(|account| account.identity.member() != caller.member())
        .collect();
    loop {
        let size = reachable.len();
        candidates.retain(|account| {
            let can = |permissions| {
                reachable.iter().any(|actor| {
                    !account
                        .policies
                        .grants_with_policy(
                            actor,
                            permissions,
                            AuthorizationContext::None,
                            replacement,
                        )
                        .is_empty()
                })
            };
            if can(ASSUMPTION_PERMISSIONS)
                && (!account.disabled || can(&["iam:service-accounts.enable"]))
            {
                reachable.push(&account.identity);
                false
            } else {
                true
            }
        });
        if reachable.len() == size {
            return reachable;
        }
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

fn grants_changed(
    policies: &AuthorizationPolicies<'_>,
    identity: &Principal,
    replacement: Option<(ResourceName<'_>, &Policy)>,
) -> bool {
    let before = policies.delegation_grants(identity, false);
    let after = policies.delegation_grants_with_policy(identity, false, replacement);
    !subset(&after, &before) || !subset(&before, &after)
}

fn subset(
    required: &[(RoleGrant, Option<&ImportPair>)],
    available: &[(RoleGrant, Option<&ImportPair>)],
) -> bool {
    required.iter().all(|&grant| holds(available, grant))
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
            (Condition::Any, _)
            | (Condition::OrgOperation, Condition::OwnCreation)
            | (Condition::ProjectOperation, Condition::OwnFirewallOperation) => true,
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

fn system_account_mutation(permission: &str) -> bool {
    matches!(
        permission,
        "iam:service-accounts.create"
            | "iam:service-accounts.update"
            | "iam:service-accounts.disable"
            | "iam:service-accounts.enable"
            | "iam:service-accounts.delete"
            | "iam:service-accounts.set-policy"
            | "iam:policies.set"
    )
}

fn system_management_permission(kind: ResourceKind, permission: &str) -> bool {
    match kind {
        ResourceKind::Project => matches!(
            permission,
            "projects:projects.get"
                | "projects:projects.list"
                | "iam:policies.get"
                | "iam:policies.set"
                | "iam:service-accounts.create"
                | "iam:service-accounts.list"
        ),
        ResourceKind::ServiceAccount => {
            matches!(
                permission,
                "iam:service-accounts.get" | "iam:service-accounts.get-policy"
            ) || system_account_mutation(permission)
        }
        _ => false,
    }
}
