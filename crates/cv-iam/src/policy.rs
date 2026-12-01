use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{role, Member, MemberParseError};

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
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum PolicyError {
    #[error("unsupported policy version {0}")]
    UnsupportedVersion(u32),
    #[error("unknown role {0}")]
    UnknownRole(String),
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
        if self.version != Self::VERSION {
            return Err(PolicyError::UnsupportedVersion(self.version));
        }

        let mut bindings = Vec::with_capacity(self.bindings.len());
        for binding in &self.bindings {
            if role(&binding.role).is_none() {
                return Err(PolicyError::UnknownRole(binding.role.clone()));
            }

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
                if seen.insert(member.clone()) {
                    members.push(member);
                }
            }

            if !members.is_empty() {
                bindings.push(Binding {
                    role: binding.role.clone(),
                    members,
                });
            }
        }

        self.bindings = bindings;
        Ok(())
    }
}
