//! IAM persistence over a strongly consistent [MetaStore].
//!
//! - `/iam/projects/{id}` stores a live project as JSON.
//! - `/iam/project-tombstones/{id}` permanently reserves a deleted project ID.
//! - `/iam/policies/{resource}` stores a JSON policy for a project or resource.
//! - `/iam/policies/serviceAccount/{uid}` stores a service-account resource policy.
//!   The resource email resolves to the current account UID on every get and set.
//!   Older email-keyed service-account policies carry no target UID and are ignored.
//!   In both layouts, service-account binding members carry UIDs and policy etags
//!   come from the key's modification revision.
//! - `/iam/service-accounts/{email}` stores the account and its active key IDs as JSON.
//! - `/iam/access-keys/{key_id}` stores the owning email and UID and the Argon2id PHC
//!   string as JSON. The account record and key records are updated together.
//!
//! Project deletion removes the live marker and reserves the ID in one transaction.
//! Child records are retained and are inaccessible through the deleted project.
//! Account deletion removes its keys and resource policy in the same transaction.
//! Bindings in other policies retain the old UID and render as deleted on read.

use std::collections::{hash_map::Entry, HashMap, HashSet};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cv_meta::{Compare, KeyValue, MetaError, MetaStore, Op, Revision};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    member::{canonical_email, valid_project_id},
    Member, Policy, Principal,
};

mod credentials;
#[cfg(test)]
mod tests;

const SERVICE_ACCOUNT_DOMAIN_SUFFIX: &str = ".iam.cloudverve.internal";

/// A live project.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Project {
    pub id: String,
}

/// A service account. The UID identifies one incarnation of the email address.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServiceAccount {
    pub email: String,
    pub uid: String,
    pub disabled: bool,
}

impl ServiceAccount {
    fn is_enabled_identity(&self, uid: &str) -> bool {
        !self.disabled && self.uid == uid
    }
}

#[derive(Debug, Error)]
pub enum IamError {
    #[error("{0}")]
    InvalidArgument(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    AlreadyExists(String),
    #[error("{0}")]
    Aborted(String),
    #[error("{0}")]
    ResourceExhausted(String),
    #[error("invalid credentials")]
    Unauthenticated,
    #[error("IAM storage is temporarily unavailable")]
    Unavailable,
    #[error("IAM operation failed")]
    Internal,
}

impl From<MetaError> for IamError {
    fn from(error: MetaError) -> Self {
        tracing::error!(%error, "IAM metadata operation failed");
        match error {
            MetaError::NotLeader { .. } | MetaError::Unavailable(_) => Self::Unavailable,
            _ => Self::Internal,
        }
    }
}

impl From<serde_json::Error> for IamError {
    fn from(error: serde_json::Error) -> Self {
        tracing::error!(%error, "IAM metadata encoding or decoding failed");
        Self::Internal
    }
}

/// Compatibility name for repository errors.
pub type RepoError = IamError;

type Result<T> = std::result::Result<T, IamError>;

#[derive(Deserialize, Serialize)]
struct AccountRecord {
    #[serde(flatten)]
    account: ServiceAccount,
    key_ids: Vec<String>,
}

/// Repository for projects, policies, service accounts, and access keys.
pub struct IamRepo<S: MetaStore> {
    store: S,
}

impl<S: MetaStore> IamRepo<S> {
    pub fn new(store: S) -> Self {
        Self { store }
    }

    /// Validate the current IAM identity behind trusted authentication claims.
    ///
    /// M2.5 must call this on every authenticated request before evaluating policies,
    /// including requests authenticated by a previously issued token.
    pub async fn resolve_live_principal(&self, claimed: &Principal) -> Result<Principal> {
        let live = match claimed.member() {
            Member::ServiceAccount {
                email,
                uid: Some(uid),
            } => self
                .find_account(email)
                .await
                .ok()
                .flatten()
                .is_some_and(|(record, _)| record.account.is_enabled_identity(uid)),
            Member::WorkloadIdentity { project, .. } => self.require_project(project).await.is_ok(),
            Member::User(_) => true,
            _ => false,
        };
        if !live {
            return Err(IamError::Unauthenticated);
        }
        Ok(claimed.clone())
    }

    pub async fn create_project(&self, id: &str) -> Result<Project> {
        check_project_id(id)?;
        let key = project_key(id);
        let project = Project { id: id.into() };
        let result = self
            .store
            .txn(
                vec![
                    Compare::Missing(key.clone()),
                    Compare::Missing(tombstone_key(id)),
                ],
                vec![put(key, &project)?],
                vec![],
            )
            .await?;
        if !result.succeeded {
            return Err(IamError::AlreadyExists(format!(
                "project ID {id} is reserved"
            )));
        }
        Ok(project)
    }

    pub async fn get_project(&self, id: &str) -> Result<Project> {
        check_project_id(id)?;
        let entry = self.require_project(id).await?;
        Ok(serde_json::from_slice(&entry.value)?)
    }

    pub async fn delete_project(&self, id: &str) -> Result<()> {
        check_project_id(id)?;
        let key = project_key(id);
        let result = self
            .store
            .txn(
                vec![Compare::Exists(key.clone())],
                vec![
                    Op::Delete { key },
                    Op::Put {
                        key: tombstone_key(id),
                        value: vec![],
                        lease: None,
                    },
                ],
                vec![],
            )
            .await?;
        if !result.succeeded {
            return Err(project_not_found(id));
        }
        Ok(())
    }

    /// Get the policy or an empty policy with the revision-zero etag.
    ///
    /// Etags encode the big-endian modification revision as unpadded base64url.
    pub async fn get_iam_policy(&self, resource: &str) -> Result<Policy> {
        let project = resource_project(resource)?;
        let (key, _) = self.policy_location(project, resource).await?;
        let entry = self.store.get(&key).await?;
        self.require_project(project).await?;
        let Some(entry) = entry else {
            return Ok(Policy {
                version: Policy::VERSION,
                bindings: vec![],
                etag: etag(0),
            });
        };
        let mut policy: Policy = serde_json::from_slice(&entry.value)?;
        policy.etag = etag(entry.mod_revision);
        let accounts = self.policy_accounts(&policy).await?;
        for member in policy
            .bindings
            .iter_mut()
            .flat_map(|binding| &mut binding.members)
        {
            if let Member::ServiceAccount {
                email,
                uid: Some(uid),
            } = member
            {
                let live = accounts[email.as_str()]
                    .as_ref()
                    .is_some_and(|(account, _)| account.account.uid == *uid);
                if !live {
                    *member = Member::Deleted(format!("serviceAccount:{email}?uid={uid}"));
                }
            }
        }
        Ok(policy)
    }

    /// Replace a policy using its current etag and resolve live service-account members.
    ///
    /// The API must check the caller's visibility of referenced service accounts before
    /// calling this method. The repository checks account and project liveness.
    pub async fn set_iam_policy(&self, resource: &str, mut policy: Policy) -> Result<Policy> {
        let project = resource_project(resource)?;
        let revision = etag_revision(&policy.etag)?;
        policy.validate().map_err(invalid_argument)?;
        self.require_project(project).await?;
        let (key, target_compare) = self.policy_location(project, resource).await?;
        let accounts = self.policy_accounts(&policy).await?;
        let mut compares = vec![Compare::ModRevision(key.clone(), revision)];
        compares.extend(target_compare);
        let mut projects = HashSet::from([project]);
        for (email, entry) in &accounts {
            if let Some((_, revision)) = entry {
                projects.insert(service_account_project(email)?);
                compares.push(Compare::ModRevision(account_key(email), *revision));
            }
        }
        compares.extend(
            projects
                .into_iter()
                .map(|id| Compare::Exists(project_key(id))),
        );

        for member in policy
            .bindings
            .iter_mut()
            .flat_map(|binding| &mut binding.members)
        {
            if let Member::ServiceAccount { email, uid } = member {
                let account = accounts[email.as_str()]
                    .as_ref()
                    .map(|(record, _)| &record.account)
                    .filter(|account| uid.as_ref().is_none_or(|uid| *uid == account.uid))
                    .ok_or_else(|| invalid_argument("invalid member"))?;
                *uid = Some(account.uid.clone());
            }
        }
        // An email-only member and a UID-bearing member may resolve to the same identity.
        policy.validate().map_err(invalid_argument)?;
        policy.etag.clear();
        let result = self
            .store
            .txn(compares, vec![put(key, &policy)?], vec![])
            .await?;
        if !result.succeeded {
            return Err(IamError::Aborted(
                "policy etag or referenced IAM state changed".into(),
            ));
        }
        policy.etag = etag(result.revision);
        Ok(policy)
    }

    pub async fn create_service_account(
        &self,
        project: &str,
        name: &str,
    ) -> Result<ServiceAccount> {
        check_project_id(project)?;
        let email = canonical_email(&format!("{name}@{project}{SERVICE_ACCOUNT_DOMAIN_SUFFIX}"))
            .map_err(invalid_argument)?;
        let account = ServiceAccount {
            email,
            uid: credentials::new_uid()?,
            disabled: false,
        };
        let key = account_key(&account.email);
        let record = AccountRecord {
            account,
            key_ids: vec![],
        };
        let result = self
            .store
            .txn(
                vec![
                    Compare::Exists(project_key(project)),
                    Compare::Missing(key.clone()),
                ],
                vec![put(key, &record)?],
                vec![],
            )
            .await?;
        if !result.succeeded {
            self.require_project(project).await?;
            return Err(IamError::AlreadyExists(format!(
                "service account {} already exists",
                record.account.email
            )));
        }
        Ok(record.account)
    }

    pub async fn get_service_account(&self, email: &str) -> Result<ServiceAccount> {
        let email = canonical_email(email).map_err(invalid_argument)?;
        let (record, _) = self.require_account(&email).await?;
        Ok(record.account)
    }

    pub async fn delete_service_account(&self, email: &str) -> Result<()> {
        let email = canonical_email(email).map_err(invalid_argument)?;
        let project = service_account_project(&email)?;
        let (record, revision) = self.require_account(&email).await?;
        let key = account_key(&email);
        let mut deletes = Vec::with_capacity(record.key_ids.len() + 2);
        deletes.extend(record.key_ids.iter().map(|id| Op::Delete {
            key: credentials::access_key(id),
        }));
        deletes.push(Op::Delete { key: key.clone() });
        deletes.push(Op::Delete {
            key: service_account_policy_key(&record.account.uid),
        });
        self.commit_account_change(project, key, revision, deletes)
            .await
    }

    pub async fn disable_service_account(&self, email: &str) -> Result<ServiceAccount> {
        self.set_account_disabled(email, true).await
    }

    pub async fn enable_service_account(&self, email: &str) -> Result<ServiceAccount> {
        self.set_account_disabled(email, false).await
    }

    async fn set_account_disabled(&self, email: &str, disabled: bool) -> Result<ServiceAccount> {
        let email = canonical_email(email).map_err(invalid_argument)?;
        let project = service_account_project(&email)?;
        let (mut record, revision) = self.require_account(&email).await?;
        if record.account.disabled != disabled {
            record.account.disabled = disabled;
            let key = account_key(&email);
            let write = put(key.clone(), &record)?;
            self.commit_account_change(project, key, revision, vec![write])
                .await?;
        }
        Ok(record.account)
    }

    async fn commit_account_change(
        &self,
        project: &str,
        key: Vec<u8>,
        revision: Revision,
        writes: Vec<Op>,
    ) -> Result<()> {
        let result = self
            .store
            .txn(
                vec![
                    Compare::Exists(project_key(project)),
                    Compare::ModRevision(key, revision),
                ],
                writes,
                vec![],
            )
            .await?;
        if !result.succeeded {
            return Err(IamError::Aborted(
                "service account or project changed".into(),
            ));
        }
        Ok(())
    }

    async fn require_project(&self, id: &str) -> Result<KeyValue> {
        self.store
            .get(&project_key(id))
            .await?
            .ok_or_else(|| project_not_found(id))
    }

    async fn find_account(&self, email: &str) -> Result<Option<(AccountRecord, Revision)>> {
        let Ok(project) = service_account_project(email) else {
            return Ok(None);
        };
        let Some(entry) = self.store.get(&account_key(email)).await? else {
            return Ok(None);
        };
        if self.store.get(&project_key(project)).await?.is_none() {
            return Ok(None);
        }
        Ok(Some((
            serde_json::from_slice(&entry.value)?,
            entry.mod_revision,
        )))
    }

    async fn require_account(&self, email: &str) -> Result<(AccountRecord, Revision)> {
        self.find_account(email)
            .await?
            .ok_or_else(|| IamError::NotFound(format!("service account {email} not found")))
    }

    async fn policy_location(
        &self,
        project: &str,
        resource: &str,
    ) -> Result<(Vec<u8>, Option<Compare>)> {
        let mut path = resource.split('/').skip(2);
        if let (Some("serviceAccounts"), Some(email), None) =
            (path.next(), path.next(), path.next())
        {
            let email = canonical_email(email).map_err(invalid_argument)?;
            if service_account_project(&email)? != project {
                return Err(IamError::NotFound(
                    "service account resource not found".into(),
                ));
            }
            let (target, revision) = self.require_account(&email).await?;
            return Ok((
                service_account_policy_key(&target.account.uid),
                Some(Compare::ModRevision(account_key(&email), revision)),
            ));
        }
        Ok((policy_key(resource), None))
    }

    async fn policy_accounts(
        &self,
        policy: &Policy,
    ) -> Result<HashMap<String, Option<(AccountRecord, Revision)>>> {
        let mut accounts = HashMap::new();
        for member in policy.bindings.iter().flat_map(|binding| &binding.members) {
            if let Member::ServiceAccount { email, .. } = member {
                if let Entry::Vacant(entry) = accounts.entry(email.clone()) {
                    entry.insert(self.find_account(email).await?);
                }
            }
        }
        Ok(accounts)
    }
}

fn invalid_argument(error: impl ToString) -> IamError {
    IamError::InvalidArgument(error.to_string())
}

fn check_project_id(id: &str) -> Result<()> {
    if !valid_project_id(id) {
        return Err(invalid_argument("invalid project ID"));
    }
    Ok(())
}

fn resource_project(resource: &str) -> Result<&str> {
    let mut parts = resource.split('/');
    let error = || invalid_argument("invalid IAM resource name");
    if parts.next() != Some("projects") {
        return Err(error());
    }
    let project = parts.next().ok_or_else(error)?;
    check_project_id(project)?;
    while let Some(collection) = parts.next() {
        let valid_segment = |part: &str| {
            !matches!(part, "" | "." | "..")
                && !part
                    .chars()
                    .any(|ch| ch.is_control() || ch.is_whitespace() || matches!(ch, '?' | '#'))
        };
        if !valid_segment(collection) || !parts.next().is_some_and(valid_segment) {
            return Err(error());
        }
    }
    Ok(project)
}

fn service_account_project(email: &str) -> Result<&str> {
    email
        .split_once('@')
        .and_then(|(_, domain)| domain.strip_suffix(SERVICE_ACCOUNT_DOMAIN_SUFFIX))
        .filter(|project| valid_project_id(project))
        .ok_or_else(|| invalid_argument("invalid service account email"))
}

fn project_not_found(id: &str) -> IamError {
    IamError::NotFound(format!("project {id} not found"))
}

fn project_key(id: &str) -> Vec<u8> {
    format!("/iam/projects/{id}").into_bytes()
}

fn tombstone_key(id: &str) -> Vec<u8> {
    format!("/iam/project-tombstones/{id}").into_bytes()
}

fn account_key(email: &str) -> Vec<u8> {
    format!("/iam/service-accounts/{email}").into_bytes()
}

fn policy_key(resource: &str) -> Vec<u8> {
    format!("/iam/policies/{resource}").into_bytes()
}

fn service_account_policy_key(uid: &str) -> Vec<u8> {
    format!("/iam/policies/serviceAccount/{uid}").into_bytes()
}

fn etag(revision: Revision) -> String {
    URL_SAFE_NO_PAD.encode(revision.to_be_bytes())
}

fn etag_revision(etag: &str) -> Result<Revision> {
    let error = || invalid_argument("invalid policy etag");
    if etag.len() != 11 {
        return Err(error());
    }
    let mut bytes = [0; 8];
    URL_SAFE_NO_PAD
        .decode_slice(etag, &mut bytes)
        .map_err(|_| error())?;
    Ok(Revision::from_be_bytes(bytes))
}

fn put(key: Vec<u8>, value: &impl Serialize) -> Result<Op> {
    Ok(Op::Put {
        key,
        value: serde_json::to_vec(value)?,
        lease: None,
    })
}
