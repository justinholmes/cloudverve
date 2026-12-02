use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    eval::requires_explicit_member, role, Member, MemberParseError, ResourceKind, ResourceName,
};

/// A versioned allow policy attached to a project or resource.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: u32,
    pub bindings: Vec<Binding>,
    pub etag: String,
}

/// Grants a predefined role to each listed member.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub role: String,
    pub members: Vec<Member>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub import_pair: Option<ImportPair>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportPair {
    pub job: String,
    pub key: String,
}

impl ImportPair {
    pub(crate) fn valid_at(&self, project: Option<&str>) -> bool {
        let Ok(job) = ResourceName::parse(&self.job) else {
            return false;
        };
        let Ok(key) = ResourceName::parse(&self.key) else {
            return false;
        };
        job.kind() == ResourceKind::ImportJob
            && key.kind() == ResourceKind::Key
            && job.project() == project
            && key.project() == project
            && job.as_str().split('/').nth(3) == key.as_str().split('/').nth(3)
    }
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum PolicyError {
    #[error("unsupported policy version {0}")]
    UnsupportedVersion(u32),
    #[error("unknown role {0}")]
    UnknownRole(String),
    #[error("role {0} cannot be bound at this resource")]
    InvalidScope(String),
    #[error("wildcard members are forbidden for role {0}")]
    WildcardMember(String),
    #[error("system roles require an explicit UID-bound system service account")]
    SystemRoleMember,
    #[error("tenant policies cannot reference system principals")]
    SystemPrincipal,
    #[error("invalid import job and target key pair")]
    InvalidImportPair,
    #[error("invalid member for role {role}: {source}")]
    InvalidMember {
        role: String,
        source: MemberParseError,
    },
}

impl Policy {
    pub const VERSION: u32 = 1;

    /// Canonicalize members, remove duplicates within each binding, and remove empty bindings.
    /// An invalid policy is left unchanged.
    pub fn validate(&mut self) -> Result<(), PolicyError> {
        self.validate_bindings(None)
    }

    pub fn validate_at(&mut self, target: ResourceName<'_>) -> Result<(), PolicyError> {
        self.validate_bindings(Some(target))
    }

    fn validate_bindings(&mut self, target: Option<ResourceName<'_>>) -> Result<(), PolicyError> {
        if self.version != Self::VERSION {
            return Err(PolicyError::UnsupportedVersion(self.version));
        }

        let mut bindings = Vec::with_capacity(self.bindings.len());
        for binding in &self.bindings {
            let role = role(&binding.role)
                .ok_or_else(|| PolicyError::UnknownRole(binding.role.clone()))?;
            if let Some(target) = target {
                if !role
                    .scopes
                    .iter()
                    .any(|scope| scope.matches(target, binding.import_pair.is_some()))
                {
                    return Err(PolicyError::InvalidScope(binding.role.clone()));
                }
                if binding
                    .import_pair
                    .as_ref()
                    .is_some_and(|pair| !pair.valid_at(target.project()))
                {
                    return Err(PolicyError::InvalidImportPair);
                }
            }

            let system_role = role.name.starts_with("system.");
            let requires_explicit = target.is_some_and(|name| name.kind() == ResourceKind::Org)
                || role
                    .permissions
                    .iter()
                    .copied()
                    .any(requires_explicit_member);
            let mut seen = HashSet::new();
            let mut members = Vec::with_capacity(binding.members.len());
            for member in &binding.members {
                let member =
                    member
                        .canonicalized()
                        .map_err(|source| PolicyError::InvalidMember {
                            role: binding.role.clone(),
                            source,
                        })?;
                if system_role
                    && !(member.is_system_account()
                        && matches!(member, Member::ServiceAccount { uid: Some(_), .. }))
                {
                    return Err(PolicyError::SystemRoleMember);
                }
                if member.references_system_project()
                    && target.is_some_and(|target| {
                        target.kind() != ResourceKind::Org
                            && target.project() != Some(crate::SYSTEM_PROJECT)
                    })
                {
                    return Err(PolicyError::SystemPrincipal);
                }
                if requires_explicit && member.is_wildcard() {
                    return Err(PolicyError::WildcardMember(binding.role.clone()));
                }
                if seen.insert(member.clone()) {
                    members.push(member);
                }
            }
            if !members.is_empty() {
                bindings.push(Binding {
                    role: binding.role.clone(),
                    members,
                    import_pair: binding.import_pair.clone(),
                });
            }
        }
        self.bindings = bindings;
        Ok(())
    }
}
