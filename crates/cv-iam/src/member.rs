use std::{fmt, str::FromStr};

use serde::{de, ser, Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

use crate::resource::{account_parts, valid_uuid};

/// An identity or a selector used in an allow-policy binding.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Member {
    User(String),
    /// V1 control-plane requests cannot match group bindings before a group provider exists.
    Group(String),
    ServiceAccount {
        account: String,
        uid: Option<String>,
    },
    WorkloadIdentity {
        project: String,
        subject: String,
    },
    ServiceAgent {
        project: String,
        service: String,
    },
    Authenticated,
    /// The account and UID of a deleted service account.
    Deleted {
        account: String,
        uid: String,
    },
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum MemberParseError {
    #[error("unknown member type")]
    UnknownType,
    #[error("member must use ASCII")]
    NonAscii,
    #[error("invalid member email")]
    InvalidEmail,
    #[error("invalid member UID")]
    InvalidUid,
    #[error("invalid project or principal ID")]
    InvalidId,
}

fn trim_email(email: &str) -> &str {
    email.trim_matches([' ', '\t', '\n', '\r', '\x0B', '\x0C'])
}

pub(crate) fn canonical_email(email: &str) -> Result<String, MemberParseError> {
    require_ascii(email)?;
    let email = trim_email(email);
    let (local, domain) = email
        .split_once('@')
        .ok_or(MemberParseError::InvalidEmail)?;
    let valid_atom = |atom: &str| {
        !atom.is_empty()
            && atom
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!$%&'*+-=?^`_{|}~".contains(&byte))
    };
    let valid_label = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    };
    if email.len() > 254
        || local.len() > 64
        || !local.split('.').all(valid_atom)
        || !domain.split('.').all(valid_label)
    {
        return Err(MemberParseError::InvalidEmail);
    }
    Ok(email.to_ascii_lowercase())
}

fn require_ascii(value: &str) -> Result<(), MemberParseError> {
    if value.is_ascii() {
        Ok(())
    } else {
        Err(MemberParseError::NonAscii)
    }
}

fn validate_account(account: &str, uid: Option<&str>) -> Result<(), MemberParseError> {
    require_ascii(account)?;
    account_parts(account).ok_or(MemberParseError::InvalidId)?;
    if let Some(uid) = uid {
        require_ascii(uid)?;
        if !valid_uuid(uid) {
            return Err(MemberParseError::InvalidUid);
        }
    }
    Ok(())
}

impl Member {
    pub fn is_system_account(&self) -> bool {
        matches!(self, Self::ServiceAccount { account, .. } | Self::Deleted { account, .. }
            if account.starts_with("cv-system/"))
    }

    pub fn references_system_project(&self) -> bool {
        self.is_system_account()
            || matches!(self, Self::WorkloadIdentity { project, .. } | Self::ServiceAgent { project, .. }
                if project == crate::SYSTEM_PROJECT)
    }

    pub(crate) fn is_wildcard(&self) -> bool {
        match self {
            Self::Authenticated => true,
            Self::User(email) | Self::Group(email) => email.contains('*'),
            _ => false,
        }
    }

    pub(crate) fn canonicalized(&self) -> Result<Self, MemberParseError> {
        match self {
            Self::User(email) => return Ok(Self::User(canonical_email(email)?)),
            Self::Group(email) => return Ok(Self::Group(canonical_email(email)?)),
            Self::ServiceAccount { account, uid } => validate_account(account, uid.as_deref())?,
            Self::Deleted { account, uid } => validate_account(account, Some(uid))?,
            Self::WorkloadIdentity { project, subject } => {
                validate_account(&format!("{project}/{subject}"), None)?;
            }
            Self::ServiceAgent { project, service } => {
                validate_account(&format!("{project}/{service}"), None)?;
                if !matches!(service.as_str(), "compute" | "storage" | "secrets") {
                    return Err(MemberParseError::InvalidId);
                }
            }
            Self::Authenticated => {}
        }
        Ok(self.clone())
    }
}

impl FromStr for Member {
    type Err = MemberParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        require_ascii(value)?;
        if value == "authenticated" {
            return Ok(Self::Authenticated);
        }
        let (kind, value) = value.split_once(':').ok_or(MemberParseError::UnknownType)?;
        let member = match kind {
            "user" => Self::User(value.into()),
            "group" => Self::Group(value.into()),
            "sa" => {
                let (account, uid) = value
                    .split_once('#')
                    .map_or((value, None), |(account, uid)| {
                        (account, Some(uid.to_owned()))
                    });
                Self::ServiceAccount {
                    account: account.into(),
                    uid,
                }
            }
            "deleted" => {
                let value = value
                    .strip_prefix("sa:")
                    .ok_or(MemberParseError::UnknownType)?;
                let (account, uid) = value.split_once('#').ok_or(MemberParseError::InvalidUid)?;
                Self::Deleted {
                    account: account.into(),
                    uid: uid.into(),
                }
            }
            "workload" | "agent" => {
                let (project, id) = value.split_once('/').ok_or(MemberParseError::InvalidId)?;
                if kind == "workload" {
                    Self::WorkloadIdentity {
                        project: project.into(),
                        subject: id.into(),
                    }
                } else {
                    Self::ServiceAgent {
                        project: project.into(),
                        service: id.into(),
                    }
                }
            }
            _ => return Err(MemberParseError::UnknownType),
        };
        member.canonicalized()
    }
}

impl fmt::Display for Member {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::User(email) => {
                write!(formatter, "user:{}", trim_email(email).to_ascii_lowercase())
            }
            Self::Group(email) => write!(
                formatter,
                "group:{}",
                trim_email(email).to_ascii_lowercase()
            ),
            Self::ServiceAccount { account, uid } => {
                write!(formatter, "sa:{account}")?;
                if let Some(uid) = uid {
                    write!(formatter, "#{uid}")?;
                }
                Ok(())
            }
            Self::WorkloadIdentity { project, subject } => {
                write!(formatter, "workload:{project}/{subject}")
            }
            Self::ServiceAgent { project, service } => {
                write!(formatter, "agent:{project}/{service}")
            }
            Self::Authenticated => formatter.write_str("authenticated"),
            Self::Deleted { account, uid } => write!(formatter, "deleted:sa:{account}#{uid}"),
        }
    }
}

impl Serialize for Member {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.canonicalized().map_err(ser::Error::custom)?)
    }
}

impl<'de> Deserialize<'de> for Member {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(de::Error::custom)
    }
}
