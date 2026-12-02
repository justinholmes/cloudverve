use std::collections::BTreeSet;

use thiserror::Error;

use crate::{
    member::canonical_email,
    resource::{permission_at_target, permission_in_scope},
    role,
    roles::{Condition, RoleGrant},
    Binding, ComponentKind, ImportPair, InstanceIdentity, Member, MemberParseError, Policy,
    ResourceKind, ResourceName,
};

/// Provenance provided by the authentication layer after verifying the identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Provenance {
    Native,
    Federated { issuer: String },
}

/// An authenticated identity and its group email addresses from a trusted source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Principal {
    member: Member,
    groups: Vec<String>,
    provenance: Provenance,
    credential_epoch: u64,
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum PrincipalError {
    #[error(transparent)]
    InvalidMember(#[from] MemberParseError),
    #[error("a service account principal requires a UID")]
    MissingServiceAccountUid,
    #[error("a binding selector cannot authenticate")]
    NotAnIdentity,
}

impl Principal {
    /// Construct a principal from a verified identity and trusted group memberships.
    /// Before evaluating policies for an authenticated request, validate current
    /// identity state with [`IamRepo::resolve_live_principal`](crate::IamRepo::resolve_live_principal).
    pub fn new(
        member: Member,
        groups: Vec<String>,
        provenance: Provenance,
    ) -> Result<Self, PrincipalError> {
        let member = member.canonicalized()?;
        match member {
            Member::ServiceAccount { uid: None, .. } => {
                return Err(PrincipalError::MissingServiceAccountUid);
            }
            Member::Group(_) | Member::Authenticated | Member::Deleted { .. } => {
                return Err(PrincipalError::NotAnIdentity);
            }
            _ => {}
        }
        Ok(Self {
            member,
            groups: groups
                .iter()
                .filter_map(|group| canonical_email(group).ok())
                .collect(),
            provenance,
            credential_epoch: 0,
        })
    }

    /// Set the epoch supplied by verified service-account credentials.
    pub fn with_credential_epoch(mut self, epoch: u64) -> Self {
        self.credential_epoch = epoch;
        self
    }

    pub fn credential_epoch(&self) -> u64 {
        self.credential_epoch
    }

    pub fn member(&self) -> &Member {
        &self.member
    }

    pub fn stable_identity(&self) -> String {
        match self.member() {
            Member::ServiceAccount { uid: Some(uid), .. } => uid.clone(),
            member => member.to_string(),
        }
    }

    pub fn groups(&self) -> &[String] {
        &self.groups
    }

    pub fn provenance(&self) -> &Provenance {
        &self.provenance
    }
}

impl Principal {
    pub(crate) fn matches(&self, member: &Member) -> bool {
        match member {
            Member::Authenticated => {
                self.provenance == Provenance::Native && !self.member.references_system_project()
            }
            Member::Group(email) => self.groups.contains(email),
            Member::Deleted { .. } | Member::ServiceAccount { uid: None, .. } => false,
            other => *other == self.member,
        }
    }
}

/// Stored identity and destination for an upload.
pub struct MultipartUpload<'a> {
    pub initiator: &'a str,
    pub bucket: &'a str,
    pub object: &'a str,
    pub id: &'a str,
}

#[derive(Clone, Copy, Default)]
pub enum AuthorizationContext<'a> {
    #[default]
    None,
    Creation {
        submitter: &'a str,
    },
    FirewallOperation {
        target: ResourceName<'a>,
        submitter: &'a str,
    },
    Multipart {
        upload: &'a MultipartUpload<'a>,
        object: &'a str,
        id: &'a str,
    },
    /// A command-decision query from an authenticated certificate to a live target assignment.
    AuthorizeCommand {
        caller: &'a InstanceIdentity,
        target_region: &'a str,
        target_node: &'a str,
        target_assignment_id: &'a str,
    },
    Import {
        pair: &'a ImportPair,
    },
}

/// Evaluate grants for a single resource and its applicable ancestor policies.
pub fn scoped_permissions(
    principal: &Principal,
    target: ResourceName<'_>,
    policies: &[(ResourceName<'_>, &Policy)],
    wanted: &[&str],
    context: AuthorizationContext<'_>,
    root_bound: bool,
) -> BTreeSet<String> {
    wanted
        .iter()
        .copied()
        .filter(|permission| {
            let requires_upload = matches!(
                *permission,
                "storage:multipart-uploads.abort"
                    | "storage:multipart-uploads.complete"
                    | "storage:multipart-uploads.list-parts"
                    | "storage:multipart-uploads.upload-part"
            );
            if requires_upload
                && !matches!(context, AuthorizationContext::Multipart { upload, object, id }
            if target.as_str() == upload.bucket && object == upload.object && id == upload.id)
            {
                return false;
            }
            policies.iter().any(|&(scope, policy)| {
                effective_grants(principal, target, scope, policy, root_bound).any(
                    |(grant, pair)| {
                        grant.permission == *permission
                            && condition_matches(grant.condition, pair, principal, target, context)
                    },
                )
            })
        })
        .map(str::to_owned)
        .collect()
}

fn effective_grants<'a>(
    principal: &'a Principal,
    target: ResourceName<'a>,
    scope: ResourceName<'a>,
    policy: &'a Policy,
    root_bound: bool,
) -> impl Iterator<Item = (RoleGrant, Option<&'a ImportPair>)> + 'a {
    let valid_scope = !principal.member().references_system_project()
        || target
            .project()
            .is_none_or(|project| project == crate::SYSTEM_PROJECT);
    binding_grants(principal, scope, policy, false)
        .filter(move |_| valid_scope)
        .filter(move |(grant, _)| applies(grant.permission, scope, target, root_bound))
}

/// Grants available at a policy scope, including grants used only by descendants.
pub(crate) fn delegation_grants<'a>(
    principal: &'a Principal,
    target: ResourceName<'a>,
    scope: ResourceName<'a>,
    policy: &'a Policy,
    root_bound: bool,
    delegating: bool,
) -> impl Iterator<Item = (RoleGrant, Option<&'a ImportPair>)> + 'a {
    binding_grants(principal, scope, policy, delegating).filter(move |(grant, _)| {
        if scope.kind() == ResourceKind::Org {
            applies(grant.permission, scope, target, root_bound)
        } else {
            permission_in_scope(grant.permission, target.kind())
                && (!root_bound || !org_managed(grant.permission))
        }
    })
}

fn binding_grants<'a>(
    principal: &'a Principal,
    scope: ResourceName<'a>,
    policy: &'a Policy,
    delegating: bool,
) -> impl Iterator<Item = (RoleGrant, Option<&'a ImportPair>)> + 'a {
    policy
        .bindings
        .iter()
        .filter_map(move |binding| {
            let role = role(&binding.role)?;
            (policy.version == Policy::VERSION
                && role
                    .scopes
                    .iter()
                    .any(|s| s.matches(scope, binding.import_pair.is_some())))
            .then_some((role, binding))
        })
        .flat_map(move |(role, binding)| {
            role.grants
                .iter()
                .copied()
                .filter(move |grant| {
                    matches_binding(
                        principal,
                        binding,
                        scope.kind() == ResourceKind::Org || delegating,
                        grant.permission,
                    )
                })
                .map(move |grant| (grant, binding.import_pair.as_ref()))
        })
}

fn matches_binding(
    principal: &Principal,
    binding: &Binding,
    explicit_scope: bool,
    permission: &str,
) -> bool {
    if permission.starts_with("system:") && !principal.member().is_system_account() {
        return false;
    }
    let explicit = explicit_scope
        || requires_explicit_member(permission)
        || org_managed(permission)
            && !matches!(
                permission,
                "iam:service-account-keys.get" | "iam:service-account-keys.list"
            );
    binding
        .members
        .iter()
        .any(|member| (!explicit || !member.is_wildcard()) && principal.matches(member))
}

pub(crate) fn requires_explicit_member(permission: &str) -> bool {
    permission.starts_with("system:")
        || permission.ends_with(".set-policy")
        || matches!(
            permission,
            "org:policies.set" | "iam:policies.set" | "iam:service-account-keys.create"
        )
        || account_impersonation(permission)
}

pub(crate) fn account_impersonation(permission: &str) -> bool {
    matches!(
        permission,
        "iam:service-accounts.act-as"
            | "iam:service-accounts.mint-access-token"
            | "iam:service-accounts.mint-id-token"
            | "iam:service-accounts.sign-blob"
            | "iam:service-accounts.sign-jwt"
    )
}

pub(crate) fn org_managed(permission: &str) -> bool {
    permission.starts_with("iam:service-account-keys.")
        || account_impersonation(permission)
        || matches!(
            permission,
            "iam:service-accounts.disable"
                | "iam:service-accounts.enable"
                | "iam:service-accounts.delete"
                | "iam:service-accounts.update"
                | "iam:service-accounts.set-policy"
        )
}

fn applies(
    permission: &str,
    scope: ResourceName<'_>,
    target: ResourceName<'_>,
    root_bound: bool,
) -> bool {
    use ResourceKind::*;
    if permission.starts_with("system:") {
        return target.as_str() == crate::SYSTEM_PROJECT_RESOURCE
            && matches!(scope.kind(), Org | Project);
    }
    if target.project() == Some(crate::SYSTEM_PROJECT)
        && (account_impersonation(permission) || permission == "iam:service-account-keys.create")
    {
        return false;
    }
    if scope.kind() == Org {
        return match target.kind() {
            Org => true,
            OrgOperation => permission == "operations:operations.get",
            Project => permission == "projects:projects.delete",
            ServiceAccount | ServiceAccountKey => org_managed(permission),
            _ => false,
        };
    }
    if target.project() != scope.project()
        || !(target == scope || target.policy_ancestors().any(|parent| parent == scope))
        || root_bound && org_managed(permission)
    {
        return false;
    }
    permission_at_target(permission, target.kind())
}

fn condition_matches(
    condition: Condition,
    bound_pair: Option<&ImportPair>,
    principal: &Principal,
    target: ResourceName<'_>,
    context: AuthorizationContext<'_>,
) -> bool {
    match condition {
        Condition::Any => true,
        Condition::OrgOperation => matches!(
            target.kind(),
            ResourceKind::Org | ResourceKind::OrgOperation
        ),
        Condition::ProjectOperation => matches!(
            target.kind(),
            ResourceKind::Project | ResourceKind::Operation
        ),
        Condition::OwnCreation => matches!(context, AuthorizationContext::Creation { submitter }
            if target.kind() == ResourceKind::OrgOperation && submitter == principal.stable_identity()),
        Condition::OwnFirewallOperation => {
            matches!(context, AuthorizationContext::FirewallOperation { target: firewall, submitter }
                if target.kind() == ResourceKind::Operation
                    && firewall.kind() == ResourceKind::Firewall
                    && target.project() == firewall.project()
                    && submitter == principal.stable_identity())
        }
        Condition::OwnNode => matches!(context, AuthorizationContext::AuthorizeCommand {
            caller, target_region, target_node, target_assignment_id,
        } if caller.trust.component == ComponentKind::NodeAgent
            && caller.trust.region == target_region
            && caller.node_id == target_node
            && caller.assignment_id == target_assignment_id),
        Condition::OwnUpload => {
            matches!(context, AuthorizationContext::Multipart { upload, object, id }
            if target.as_str() == upload.bucket && object == upload.object && id == upload.id
                && principal.stable_identity() == upload.initiator)
        }
        Condition::ImportJob => matches!(context, AuthorizationContext::Import { pair }
            if Some(pair) == bound_pair && target.as_str() == pair.job),
        Condition::ImportKey => matches!(context, AuthorizationContext::Import { pair }
            if Some(pair) == bound_pair && target.as_str() == pair.key),
    }
}

/// Evaluate unconditional permissions in policies already selected for a request.
/// Use scoped_permissions for authorization involving resource or request conditions.
pub fn test_permissions(
    principal: &Principal,
    policies: &[&Policy],
    wanted: &[&str],
) -> BTreeSet<String> {
    policies
        .iter()
        .filter(|policy| policy.version == Policy::VERSION)
        .flat_map(|policy| &policy.bindings)
        .filter_map(|binding| Some((binding, role(&binding.role)?)))
        .flat_map(|(binding, role)| {
            role.grants.iter().filter(move |grant| {
                grant.condition == Condition::Any
                    && wanted.contains(&grant.permission)
                    && matches_binding(
                        principal,
                        binding,
                        role.scopes == [crate::Scope::Org],
                        grant.permission,
                    )
            })
        })
        .map(|grant| grant.permission.to_owned())
        .collect()
}
