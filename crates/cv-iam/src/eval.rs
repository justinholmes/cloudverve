use std::collections::BTreeSet;

use thiserror::Error;

use crate::{member::canonical_email, role, Member, MemberParseError, Policy};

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
            Member::Group(_) | Member::AllAuthenticatedUsers | Member::Deleted(_) => {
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

    pub fn groups(&self) -> &[String] {
        &self.groups
    }

    pub fn provenance(&self) -> &Provenance {
        &self.provenance
    }
}

/// Return requested permissions granted by any of the supplied allow policies.
///
/// Call [`IamRepo::resolve_live_principal`](crate::IamRepo::resolve_live_principal) for
/// every authenticated request before evaluating policies.
pub fn test_permissions(
    principal: &Principal,
    policies: &[&Policy],
    wanted: &[&str],
) -> BTreeSet<String> {
    evaluate_permissions(principal, policies, wanted, true)
}

/// Evaluate permissions for a privileged operation using only non-wildcard grants.
pub fn test_permissions_without_wildcards(
    principal: &Principal,
    policies: &[&Policy],
    wanted: &[&str],
) -> BTreeSet<String> {
    evaluate_permissions(principal, policies, wanted, false)
}

fn evaluate_permissions(
    principal: &Principal,
    policies: &[&Policy],
    wanted: &[&str],
    allow_wildcards: bool,
) -> BTreeSet<String> {
    if wanted.is_empty() {
        return BTreeSet::new();
    }
    let wanted: BTreeSet<_> = wanted.iter().copied().collect();
    let mut granted = BTreeSet::new();
    for policy in policies
        .iter()
        .filter(|policy| policy.version == Policy::VERSION)
    {
        for binding in &policy.bindings {
            let Some(role) = role(&binding.role) else {
                continue;
            };
            if binding
                .members
                .iter()
                .filter(|selector| allow_wildcards || !selector.is_wildcard())
                .any(|selector| match selector.canonicalized() {
                    Ok(Member::AllAuthenticatedUsers) => principal.provenance == Provenance::Native,
                    Ok(Member::Group(email)) => principal.groups.contains(&email),
                    Ok(Member::Deleted(_) | Member::ServiceAccount { uid: None, .. }) => false,
                    Ok(selector) => selector == principal.member,
                    Err(_) => false,
                })
            {
                granted.extend(
                    role.permissions
                        .iter()
                        .filter(|permission| wanted.contains(**permission))
                        .map(|permission| (*permission).to_owned()),
                );
            }
        }
    }
    granted
}
