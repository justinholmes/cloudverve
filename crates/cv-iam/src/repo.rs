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
//! - `/iam/service-accounts/{email}` stores the account, credential epoch, and active key IDs as JSON.
//! - `/iam/access-keys/{key_id}` stores the owning email and UID and the Argon2id PHC
//!   string as JSON. The account record and key records are updated together.
//!
//! Project deletion removes the live marker and reserves the ID in one transaction.
//! Child records are retained and are inaccessible through the deleted project.
//! Account deletion removes its keys and resource policy in the same transaction.
//! Bindings in other policies retain the old UID and render as deleted on read.

use std::{
    collections::{hash_map::Entry, HashMap, HashSet},
    sync::Arc,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cv_meta::{Compare, KeyValue, MetaError, MetaStore, Op, Revision};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    member::{canonical_email, valid_project_id},
    Binding, Member, Policy, Principal,
};

mod credentials;
#[cfg(test)]
mod tests;

const SERVICE_ACCOUNT_DOMAIN_SUFFIX: &str = ".iam.cloudverve.internal";

pub const ORGANIZATION_ROOT: &str = "organizations/root";
pub const ORGANIZATION_ADMIN: &str = "roles/resourcemanager.organizationAdmin";
pub const PROJECT_CREATOR: &str = "roles/resourcemanager.projectCreator";

/// The exact policy version used to authorize a request.
pub struct PolicySnapshot {
    pub policy: Policy,
    pub compares: Vec<Compare>,
}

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
    FailedPrecondition(String),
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
    #[serde(default)]
    credential_epoch: u64,
}

impl AccountRecord {
    fn advance_credential_epoch(&mut self) -> Result<()> {
        self.credential_epoch = self.credential_epoch.checked_add(1).ok_or_else(|| {
            IamError::FailedPrecondition("Service account credential epoch exhausted".into())
        })?;
        Ok(())
    }

    fn revoke_all_keys(&mut self) -> impl Iterator<Item = Op> + '_ {
        self.key_ids.drain(..).map(|id| Op::Delete {
            key: credentials::access_key(&id),
        })
    }
}

/// IAM writes and their result, for composition into a caller's atomic transaction.
pub struct IamMutation<T> {
    pub compares: Vec<Compare>,
    pub ops: Vec<Op>,
    pub result: T,
}

impl IamMutation<Policy> {
    /// The policy etag is derived from the revision that committed the plan.
    pub fn policy_at_revision(mut policy: Policy, revision: Revision) -> Policy {
        policy.etag = etag(revision);
        policy
    }
}

/// Repository for projects, policies, service accounts, and access keys.
pub struct IamRepo<S: MetaStore + ?Sized> {
    store: Arc<S>,
}

impl<S: MetaStore> IamRepo<S> {
    pub fn new(store: S) -> Self {
        Self::from_shared(Arc::new(store))
    }
}

impl<S: MetaStore + ?Sized> IamRepo<S> {
    pub fn from_shared(store: Arc<S>) -> Self {
        Self { store }
    }

    /// Validate the current IAM identity behind trusted authentication claims.
    ///
    /// M2.5 must call this on every authenticated request before evaluating policies,
    /// including requests authenticated by a previously issued token.
    pub async fn resolve_live_principal(&self, claimed: &Principal) -> Result<Principal> {
        self.live_principal_preconditions(claimed)
            .await
            .map_err(|_| IamError::Unauthenticated)?;
        Ok(claimed.clone())
    }

    /// Capture the account and home project versions that establish caller liveness.
    pub async fn live_principal_preconditions(&self, claimed: &Principal) -> Result<Vec<Compare>> {
        match claimed.member() {
            Member::ServiceAccount {
                email,
                uid: Some(uid),
            } => {
                let (account, revision) = self
                    .find_account(email)
                    .await?
                    .ok_or(IamError::Unauthenticated)?;
                if !account.account.is_enabled_identity(uid)
                    || account.credential_epoch != claimed.credential_epoch()
                {
                    return Err(IamError::Unauthenticated);
                }
                account_preconditions(email, revision)
            }
            Member::WorkloadIdentity { project, .. } => {
                let entry = self
                    .store
                    .get(&project_key(project))
                    .await?
                    .ok_or(IamError::Unauthenticated)?;
                Ok(vec![Compare::ModRevision(entry.key, entry.mod_revision)])
            }
            Member::User(_) => Ok(vec![]),
            _ => Err(IamError::Unauthenticated),
        }
    }

    pub async fn create_project(&self, id: &str) -> Result<Project> {
        let plan = self.plan_create_project(id, None)?;
        self.commit(plan, project_reserved(id))
            .await
            .map(|(project, _)| project)
    }

    /// Plan a project and its initial owner binding in the same transaction.
    pub fn plan_create_project(
        &self,
        id: &str,
        owner: Option<&Member>,
    ) -> Result<IamMutation<Project>> {
        check_project_id(id)?;
        let key = project_key(id);
        let project = Project { id: id.into() };
        let mut ops = vec![put(key.clone(), &project)?];
        if let Some(owner) = owner {
            let mut policy = Policy {
                version: Policy::VERSION,
                bindings: vec![Binding {
                    role: "roles/owner".into(),
                    members: vec![owner.clone()],
                }],
                etag: String::new(),
            };
            policy.validate().map_err(invalid_argument)?;
            ops.push(put(policy_key(&format!("projects/{id}")), &policy)?);
        }
        Ok(IamMutation {
            compares: vec![Compare::Missing(key), Compare::Missing(tombstone_key(id))],
            ops,
            result: project,
        })
    }

    /// A live project and its tombstone both reserve the identifier permanently.
    pub async fn project_id_reserved(&self, id: &str) -> Result<bool> {
        check_project_id(id)?;
        // Check the live marker first so a concurrent deletion is observed by either read.
        Ok(self.store.get(&project_key(id)).await?.is_some()
            || self.store.get(&tombstone_key(id)).await?.is_some())
    }

    pub async fn get_project(&self, id: &str) -> Result<Project> {
        check_project_id(id)?;
        let entry = self.require_project(id).await?;
        Ok(serde_json::from_slice(&entry.value)?)
    }

    pub async fn delete_project(&self, id: &str) -> Result<()> {
        self.commit(self.plan_delete_project(id).await?, project_not_found(id))
            .await
            .map(|((), _)| ())
    }

    pub async fn plan_delete_project(&self, id: &str) -> Result<IamMutation<()>> {
        check_project_id(id)?;
        let key = project_key(id);
        let mut compares = vec![Compare::Exists(key.clone())];
        compares.extend(
            self.protect_root_admins(|member| match member {
                Member::ServiceAccount { email, .. } => {
                    service_account_project(email).ok() == Some(id)
                }
                Member::WorkloadIdentity { project, .. } => project == id,
                _ => false,
            })
            .await?,
        );
        Ok(IamMutation {
            compares,
            ops: vec![
                Op::Delete { key },
                Op::Put {
                    key: tombstone_key(id),
                    value: vec![],
                    lease: None,
                },
            ],
            result: (),
        })
    }

    /// Get the policy or an empty policy with the revision-zero etag.
    ///
    /// Etags encode the big-endian modification revision as unpadded base64url.
    pub async fn get_iam_policy(&self, resource: &str) -> Result<Policy> {
        let mut policy = self.policy_snapshot(resource).await?.policy;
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

    /// Read a policy and its exact revision for an authorization decision.
    /// Stored identities already carry UIDs and may be evaluated without rendering tombstones.
    pub async fn policy_snapshot(&self, resource: &str) -> Result<PolicySnapshot> {
        let (key, mut compares) = if resource == ORGANIZATION_ROOT {
            (policy_key(resource), Vec::new())
        } else {
            let project = resource_project(resource)?;
            let (key, target_compare) = self.policy_location(project, resource).await?;
            let mut compares = vec![Compare::Exists(project_key(project))];
            compares.extend(target_compare);
            (key, compares)
        };
        let entry = self.store.get(&key).await?;
        if resource != ORGANIZATION_ROOT {
            self.require_project(resource_project(resource)?).await?;
        }
        let revision = entry.as_ref().map_or(0, |entry| entry.mod_revision);
        let mut policy = match entry {
            Some(entry) => serde_json::from_slice(&entry.value)?,
            None => Policy {
                version: Policy::VERSION,
                bindings: vec![],
                etag: String::new(),
            },
        };
        policy.etag = etag(revision);
        compares.push(Compare::ModRevision(key, revision));
        Ok(PolicySnapshot { policy, compares })
    }

    async fn protect_root_admins(&self, removes: impl Fn(&Member) -> bool) -> Result<Vec<Compare>> {
        let mut root = self.policy_snapshot(ORGANIZATION_ROOT).await?;
        if organization_admins(&root.policy).any(&removes) {
            root.compares
                .extend(self.require_remaining_admin(&root.policy, removes).await?);
        }
        Ok(root.compares)
    }

    async fn require_remaining_admin(
        &self,
        policy: &Policy,
        removes: impl Fn(&Member) -> bool,
    ) -> Result<Vec<Compare>> {
        for member in
            organization_admins(policy).filter(|member| !member.is_wildcard() && !removes(member))
        {
            match member {
                Member::User(_) => return Ok(vec![]),
                Member::ServiceAccount {
                    email,
                    uid: Some(uid),
                } => {
                    let Some((account, revision)) = self.find_account(email).await? else {
                        continue;
                    };
                    if account.account.is_enabled_identity(uid) {
                        if let Some(key) = self.active_access_key_precondition(&account).await? {
                            let mut compares = account_preconditions(email, revision)?;
                            compares.push(key);
                            return Ok(compares);
                        }
                    }
                }
                _ => {}
            }
        }
        Err(IamError::FailedPrecondition(
            "The organization must retain a usable administrator".into(),
        ))
    }

    /// Replace a policy using its current etag and resolve live service-account members.
    ///
    /// The API must check the caller's visibility of referenced service accounts before
    /// calling this method. The repository checks account and project liveness.
    pub async fn set_iam_policy(&self, resource: &str, policy: Policy) -> Result<Policy> {
        let plan = self.plan_set_iam_policy(resource, policy).await?;
        let (policy, revision) = self
            .commit(
                plan,
                IamError::Aborted("policy etag or referenced IAM state changed".into()),
            )
            .await?;
        Ok(IamMutation::policy_at_revision(policy, revision))
    }

    /// Plan an etag-checked policy replacement and recheck referenced account revisions at commit.
    pub async fn plan_set_iam_policy(
        &self,
        resource: &str,
        mut policy: Policy,
    ) -> Result<IamMutation<Policy>> {
        let revision = etag_revision(&policy.etag)?;
        policy.validate().map_err(invalid_argument)?;
        let root = if resource == ORGANIZATION_ROOT {
            let root = self.policy_snapshot(ORGANIZATION_ROOT).await?.policy;
            if root.etag != policy.etag {
                return Err(IamError::Aborted(
                    "policy etag or referenced IAM state changed".into(),
                ));
            }
            Some(root)
        } else {
            None
        };
        let (key, target_compare, project) = if root.is_some() {
            if policy
                .bindings
                .iter()
                .flat_map(|binding| &binding.members)
                .any(Member::is_wildcard)
            {
                return Err(invalid_argument(
                    "organization bindings require non-wildcard members",
                ));
            }
            if organization_admins(&policy).any(|member| matches!(member, Member::Group(_))) {
                return Err(invalid_argument(
                    "organization administrator bindings require individual identities",
                ));
            }
            (policy_key(resource), None, None)
        } else {
            if policy.bindings.iter().any(|binding| {
                matches!(binding.role.as_str(), ORGANIZATION_ADMIN | PROJECT_CREATOR)
            }) {
                return Err(invalid_argument(
                    "organization roles must be bound on organizations/root",
                ));
            }
            let project = resource_project(resource)?;
            self.require_project(project).await?;
            let (key, target_compare) = self.policy_location(project, resource).await?;
            (key, target_compare, Some(project))
        };
        let mut accounts = self.policy_accounts(&policy).await?;
        let mut compares = vec![Compare::ModRevision(key.clone(), revision)];
        compares.extend(target_compare);
        let mut projects: HashSet<_> = project.into_iter().collect();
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
        let mut ops = Vec::new();
        if let Some(root) = root {
            let previous = policy_memberships(&root);
            let additions = policy_memberships(&policy);
            let mut promoted = HashSet::new();
            for (_, member) in additions.difference(&previous) {
                if let Member::ServiceAccount { email, .. } = member {
                    promoted.insert(email.as_str());
                }
            }
            compares.extend(self.require_remaining_admin(&policy, |member| {
                matches!(member, Member::ServiceAccount { email, .. } if promoted.contains(email.as_str()))
            }).await?);
            for email in promoted {
                let Some((account, _)) = accounts.get_mut(email).and_then(Option::as_mut) else {
                    return Err(IamError::Internal);
                };
                account.advance_credential_epoch()?;
                ops.extend(account.revoke_all_keys());
                ops.push(put(account_key(email), account)?);
            }
        }
        policy.etag.clear();
        ops.push(put(key, &policy)?);
        Ok(IamMutation {
            compares,
            ops,
            result: policy,
        })
    }

    pub async fn create_service_account(
        &self,
        project: &str,
        name: &str,
    ) -> Result<ServiceAccount> {
        let plan = self.plan_create_service_account(project, name)?;
        let email = plan.result.email.clone();
        match self.commit(plan, account_exists(&email)).await {
            Err(error @ IamError::AlreadyExists(_)) => {
                self.require_project(project).await?;
                Err(error)
            }
            result => result.map(|(account, _)| account),
        }
    }

    pub fn plan_create_service_account(
        &self,
        project: &str,
        name: &str,
    ) -> Result<IamMutation<ServiceAccount>> {
        let account = new_account(project, name)?;
        let key = account_key(&account.account.email);
        Ok(IamMutation {
            compares: vec![
                Compare::Exists(project_key(project)),
                Compare::Missing(key.clone()),
            ],
            ops: vec![put(key, &account)?],
            result: account.account,
        })
    }

    pub async fn list_service_accounts(&self, project: &str) -> Result<Vec<ServiceAccount>> {
        check_project_id(project)?;
        self.require_project(project).await?;
        let (entries, _) = self
            .store
            .range(b"/iam/service-accounts/", usize::MAX)
            .await?;
        let domain = format!("@{project}{SERVICE_ACCOUNT_DOMAIN_SUFFIX}");
        let accounts = entries
            .into_iter()
            .filter(|entry| entry.key.ends_with(domain.as_bytes()))
            .map(|entry| Ok(serde_json::from_slice::<AccountRecord>(&entry.value)?.account))
            .collect::<Result<Vec<_>>>()?;
        self.require_project(project).await?;
        Ok(accounts)
    }

    pub async fn get_service_account(&self, email: &str) -> Result<ServiceAccount> {
        let email = canonical_email(email).map_err(invalid_argument)?;
        let (record, _) = self.require_account(&email).await?;
        Ok(record.account)
    }

    /// Pin the account record before checking authorization for a resource-scoped action.
    /// A delete and recreation changes the revision even when the email is reused.
    pub async fn service_account_precondition(&self, email: &str) -> Result<Compare> {
        let email = canonical_email(email).map_err(invalid_argument)?;
        service_account_project(&email)?;
        let key = account_key(&email);
        let revision = self
            .store
            .get(&key)
            .await?
            .map_or(0, |entry| entry.mod_revision);
        Ok(Compare::ModRevision(key, revision))
    }

    /// Match a service account against the supplied root policy snapshot.
    /// Group resolution is unavailable. A native wildcard still classifies accounts as protected.
    pub async fn root_service_account_membership(
        &self,
        email: &str,
        policy: &Policy,
    ) -> Result<(bool, Compare)> {
        let email = canonical_email(email).map_err(invalid_argument)?;
        let account = self.find_account(&email).await?;
        let revision = account.as_ref().map_or(0, |(_, revision)| *revision);
        let privileged = account.is_some_and(|(account, _)| {
            policy
                .bindings
                .iter()
                .flat_map(|binding| &binding.members)
                .any(|member| {
                    is_account(member, &account.account) || *member == Member::AllAuthenticatedUsers
                })
        });
        Ok((
            privileged,
            Compare::ModRevision(account_key(&email), revision),
        ))
    }

    pub async fn delete_service_account(&self, email: &str) -> Result<()> {
        let plan = self.plan_delete_service_account(email).await?;
        self.commit(plan, account_changed()).await.map(|((), _)| ())
    }

    pub async fn plan_delete_service_account(&self, email: &str) -> Result<IamMutation<()>> {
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
        let mut plan = account_mutation(project, key, revision, deletes, ());
        plan.compares.extend(
            self.protect_root_admins(|member| is_account(member, &record.account))
                .await?,
        );
        Ok(plan)
    }

    pub async fn disable_service_account(&self, email: &str) -> Result<ServiceAccount> {
        self.set_account_disabled(email, true).await
    }

    pub async fn enable_service_account(&self, email: &str) -> Result<ServiceAccount> {
        self.set_account_disabled(email, false).await
    }

    async fn set_account_disabled(&self, email: &str, disabled: bool) -> Result<ServiceAccount> {
        let plan = self.plan_set_account_disabled(email, disabled).await?;
        self.commit(plan, account_changed())
            .await
            .map(|(account, _)| account)
    }

    pub async fn plan_set_account_disabled(
        &self,
        email: &str,
        disabled: bool,
    ) -> Result<IamMutation<ServiceAccount>> {
        let email = canonical_email(email).map_err(invalid_argument)?;
        let project = service_account_project(&email)?;
        let (mut record, revision) = self.require_account(&email).await?;
        let key = account_key(&email);
        let mut writes = Vec::new();
        if record.account.disabled != disabled {
            record.account.disabled = disabled;
            writes.push(put(key.clone(), &record)?);
        }
        let mut plan = account_mutation(project, key, revision, writes, record.account);
        if disabled && !plan.ops.is_empty() {
            plan.compares.extend(
                self.protect_root_admins(|member| is_account(member, &plan.result))
                    .await?,
            );
        }
        Ok(plan)
    }

    async fn commit<T>(&self, plan: IamMutation<T>, conflict: IamError) -> Result<(T, Revision)> {
        let committed = self.store.txn(plan.compares, plan.ops, vec![]).await?;
        committed
            .succeeded
            .then_some((plan.result, committed.revision))
            .ok_or(conflict)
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

fn is_account(member: &Member, account: &ServiceAccount) -> bool {
    matches!(member, Member::ServiceAccount { email, uid: Some(uid) }
        if *email == account.email && *uid == account.uid)
}

fn policy_memberships(policy: &Policy) -> HashSet<(&str, &Member)> {
    policy
        .bindings
        .iter()
        .flat_map(|binding| {
            binding
                .members
                .iter()
                .map(|member| (binding.role.as_str(), member))
        })
        .collect()
}

fn account_preconditions(email: &str, revision: Revision) -> Result<Vec<Compare>> {
    Ok(vec![
        Compare::ModRevision(account_key(email), revision),
        Compare::Exists(project_key(service_account_project(email)?)),
    ])
}

fn organization_admins(policy: &Policy) -> impl Iterator<Item = &Member> {
    policy
        .bindings
        .iter()
        .filter(|binding| binding.role == ORGANIZATION_ADMIN)
        .flat_map(|binding| &binding.members)
}

fn account_mutation<T>(
    project: &str,
    key: Vec<u8>,
    revision: Revision,
    ops: Vec<Op>,
    result: T,
) -> IamMutation<T> {
    IamMutation {
        compares: vec![
            Compare::Exists(project_key(project)),
            Compare::ModRevision(key, revision),
        ],
        ops,
        result,
    }
}

fn new_account(project: &str, name: &str) -> Result<AccountRecord> {
    check_project_id(project)?;
    let email = canonical_email(&format!("{name}@{project}{SERVICE_ACCOUNT_DOMAIN_SUFFIX}"))
        .map_err(invalid_argument)?;
    Ok(AccountRecord {
        account: ServiceAccount {
            email,
            uid: credentials::new_uid()?,
            disabled: false,
        },
        key_ids: vec![],
        credential_epoch: 0,
    })
}

fn account_changed() -> IamError {
    IamError::Aborted("service account or project changed".into())
}

fn account_exists(email: &str) -> IamError {
    IamError::AlreadyExists(format!("service account {email} already exists"))
}

fn project_reserved(id: &str) -> IamError {
    IamError::AlreadyExists(format!("project ID {id} is reserved"))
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
