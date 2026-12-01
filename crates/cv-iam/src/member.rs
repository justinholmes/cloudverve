use std::{fmt, str::FromStr};

use serde::{de, ser, Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

const WORKLOAD_PREFIX: &str = "principal://iam.cloudverve/workloadIdentity/";

/// An identity or a selector used in an allow-policy binding.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Member {
    User(String),
    ServiceAccount {
        email: String,
        uid: Option<String>,
    },
    Group(String),
    WorkloadIdentity {
        project: String,
        subject: String,
    },
    AllAuthenticatedUsers,
    /// A tombstone for a deleted user, service account, or group.
    Deleted(String),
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
    #[error("invalid workload identity")]
    InvalidWorkloadIdentity,
}

pub(crate) fn canonical_email(email: &str) -> Result<String, MemberParseError> {
    require_ascii(email)?;
    let email = email.trim_ascii();
    let (local, domain) = email
        .split_once('@')
        .ok_or(MemberParseError::InvalidEmail)?;
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || email
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || matches!(ch, '?' | '#' | '/'))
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

fn valid_uid(uid: &str) -> bool {
    !uid.is_empty()
        && uid
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~'))
}

fn canonical_deleted_member(value: &str) -> Result<String, MemberParseError> {
    require_ascii(value)?;
    let (kind, identity) = value.split_once(':').ok_or(MemberParseError::UnknownType)?;
    if !matches!(kind, "user" | "serviceAccount" | "group") {
        return Err(MemberParseError::UnknownType);
    }
    let (email, uid) = identity
        .split_once("?uid=")
        .ok_or(MemberParseError::InvalidUid)?;
    if !valid_uid(uid) {
        return Err(MemberParseError::InvalidUid);
    }
    let email = canonical_email(email)?;
    Ok(format!("{kind}:{email}?uid={uid}"))
}

pub(crate) fn valid_project_id(project: &str) -> bool {
    (6..=30).contains(&project.len())
        && project.as_bytes()[0].is_ascii_lowercase()
        && !project.ends_with('-')
        && project
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

impl Member {
    /// Whether this member is a wildcard selector or uses wildcard syntax.
    pub(crate) fn is_wildcard(&self) -> bool {
        match self {
            Self::AllAuthenticatedUsers => true,
            Self::User(email) | Self::Group(email) | Self::ServiceAccount { email, .. } => {
                email.contains('*')
            }
            Self::WorkloadIdentity { subject, .. } => subject.contains('*'),
            Self::Deleted(_) => false,
        }
    }

    pub(crate) fn canonicalized(&self) -> Result<Self, MemberParseError> {
        match self {
            Self::User(email) => Ok(Self::User(canonical_email(email)?)),
            Self::ServiceAccount { email, uid } => {
                if let Some(uid) = uid {
                    require_ascii(uid)?;
                    if !valid_uid(uid) {
                        return Err(MemberParseError::InvalidUid);
                    }
                }
                Ok(Self::ServiceAccount {
                    email: canonical_email(email)?,
                    uid: uid.clone(),
                })
            }
            Self::Group(email) => Ok(Self::Group(canonical_email(email)?)),
            Self::WorkloadIdentity { project, subject } => {
                require_ascii(project)?;
                require_ascii(subject)?;
                if !valid_project_id(project)
                    || subject
                        .split('/')
                        .any(|part| matches!(part, "" | "." | ".."))
                    || subject
                        .chars()
                        .any(|ch| ch.is_control() || ch.is_whitespace() || matches!(ch, '?' | '#'))
                {
                    return Err(MemberParseError::InvalidWorkloadIdentity);
                }
                Ok(self.clone())
            }
            Self::AllAuthenticatedUsers => Ok(Self::AllAuthenticatedUsers),
            Self::Deleted(value) => Ok(Self::Deleted(canonical_deleted_member(value)?)),
        }
    }
}

impl FromStr for Member {
    type Err = MemberParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        require_ascii(value)?;
        let value = value.trim_ascii();
        let member = if value == "allAuthenticatedUsers" {
            Self::AllAuthenticatedUsers
        } else if let Some(deleted) = value.strip_prefix("deleted:") {
            Self::Deleted(deleted.into())
        } else if let Some(workload) = value.strip_prefix(WORKLOAD_PREFIX) {
            let (project, subject) = workload
                .split_once('/')
                .ok_or(MemberParseError::InvalidWorkloadIdentity)?;
            Self::WorkloadIdentity {
                project: project.into(),
                subject: subject.into(),
            }
        } else {
            match value.split_once(':') {
                Some(("user", email)) => Self::User(email.into()),
                Some(("group", email)) => Self::Group(email.into()),
                Some(("serviceAccount", account)) => match account.split_once("?uid=") {
                    Some((email, uid)) => Self::ServiceAccount {
                        email: email.into(),
                        uid: Some(uid.into()),
                    },
                    None => Self::ServiceAccount {
                        email: account.into(),
                        uid: None,
                    },
                },
                _ => return Err(MemberParseError::UnknownType),
            }
        };
        member.canonicalized()
    }
}

impl fmt::Display for Member {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::User(email) => write!(
                formatter,
                "user:{}",
                email.trim_ascii().to_ascii_lowercase()
            ),
            Self::ServiceAccount { email, uid } => {
                write!(
                    formatter,
                    "serviceAccount:{}",
                    email.trim_ascii().to_ascii_lowercase()
                )?;
                if let Some(uid) = uid {
                    write!(formatter, "?uid={uid}")?;
                }
                Ok(())
            }
            Self::Group(email) => write!(
                formatter,
                "group:{}",
                email.trim_ascii().to_ascii_lowercase()
            ),
            Self::WorkloadIdentity { project, subject } => {
                write!(formatter, "{WORKLOAD_PREFIX}{project}/{subject}")
            }
            Self::AllAuthenticatedUsers => formatter.write_str("allAuthenticatedUsers"),
            Self::Deleted(value) => {
                let canonical = canonical_deleted_member(value);
                write!(
                    formatter,
                    "deleted:{}",
                    canonical.as_deref().unwrap_or(value)
                )
            }
        }
    }
}

impl Serialize for Member {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let member = self.canonicalized().map_err(ser::Error::custom)?;
        serializer.collect_str(&member)
    }
}

impl<'de> Deserialize<'de> for Member {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(de::Error::custom)
    }
}
