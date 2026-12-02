//! IAM persistence and transactional policy and credential updates.

use std::{
    collections::{hash_map::Entry, HashMap, HashSet},
    sync::Arc,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cv_meta::{Compare, KeyValue, MetaError, MetaStore, Op, Revision};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    resource::{account_parts, valid_id, valid_project_id},
    Binding, Member, Policy, Principal, ResourceKind, ResourceName,
};

mod authorization;
mod credentials;
mod resources;
pub use credentials::AccessKeyMetadata;
pub use resources::{BucketNamespace, BucketOwnership, UploadAction, UploadRecord};
#[cfg(test)]
mod tests;

pub const ORGANIZATION_ROOT: &str = "org";
pub const ORGANIZATION_ADMIN: &str = "org.admin";
pub const PROJECT_CREATOR: &str = "org.project-creator";

/// The exact policy version used to authorize a request.
pub struct PolicySnapshot {
    pub policy: Policy,
    pub compares: Vec<Compare>,
}

/// A live project.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Project {
    pub id: String,
    pub name: String,
}

/// A service account. The UID identifies one incarnation of its name.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServiceAccount {
    pub name: String,
    pub uid: String,
    pub disabled: bool,
}

impl ServiceAccount {
    /// The project/name identity used in principal strings.
    pub fn id(&self) -> String {
        let (project, name) = ResourceName::parse(&self.name)
            .expect("stored service account has a canonical name")
            .account()
            .expect("stored name identifies a service account");
        format!("{project}/{name}")
    }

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
    PermissionDenied(String),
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
    root_bound: bool,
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
                account: account_id,
                uid: Some(uid),
            } => {
                let (account, revision) = self
                    .find_account(account_id)
                    .await?
                    .ok_or(IamError::Unauthenticated)?;
                if !account.account.is_enabled_identity(uid)
                    || account.credential_epoch != claimed.credential_epoch()
                {
                    return Err(IamError::Unauthenticated);
                }
                account_preconditions(account_id, revision)
            }
            Member::WorkloadIdentity { project, .. } | Member::ServiceAgent { project, .. } => {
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
        let project = Project {
            id: id.into(),
            name: format!("projects/{id}"),
        };
        let mut ops = vec![put(key.clone(), &project)?];
        if let Some(owner) = owner {
            let mut policy = Policy {
                version: Policy::VERSION,
                bindings: vec![Binding {
                    role: "project.owner".into(),
                    members: vec![owner.clone()],
                    import_pair: None,
                }],
                etag: String::new(),
            };
            policy.validate().map_err(invalid_argument)?;
            ops.push(put(policy_key(&format!("projects/{id}")), &policy)?);
            ops.push(Self::advance_policy_revision());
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

    pub async fn list_projects(&self) -> Result<Vec<Project>> {
        let (entries, _) = self.store.range(b"/iam/projects/", usize::MAX).await?;
        entries
            .into_iter()
            .map(|entry| Ok(serde_json::from_slice(&entry.value)?))
            .collect()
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
                Member::ServiceAccount {
                    account: account_id,
                    ..
                } => service_account_project(account_id).ok() == Some(id),
                Member::WorkloadIdentity { project, .. } | Member::ServiceAgent { project, .. } => {
                    project == id
                }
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
                account: account_id,
                uid: Some(uid),
            } = member
            {
                let live = accounts[account_id.as_str()]
                    .as_ref()
                    .is_some_and(|(account, _)| account.account.uid == *uid);
                if !live {
                    *member = Member::Deleted {
                        account: account_id.clone(),
                        uid: uid.clone(),
                    };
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
            let (key, target_compare) = self.policy_location(resource).await?;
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
        if organization_admins(&root.policy)
            .any(|member| *member == Member::Authenticated || removes(member))
        {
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
        for member in organization_admins(policy).filter(|member| !removes(member)) {
            match member {
                Member::User(_) => return Ok(vec![]),
                Member::ServiceAccount {
                    account: account_id,
                    uid: Some(uid),
                } => {
                    let Some((account, revision)) = self.find_account(account_id).await? else {
                        continue;
                    };
                    if account.account.is_enabled_identity(uid) {
                        if let Some(key) = self.active_access_key_precondition(&account).await? {
                            let mut compares = account_preconditions(account_id, revision)?;
                            compares.push(key);
                            return Ok(compares);
                        }
                    }
                }
                _ => {}
            }
        }
        if organization_admins(policy).any(|member| *member == Member::Authenticated) {
            let (entries, _) = self
                .store
                .range(b"/iam/service-accounts/", usize::MAX)
                .await?;
            for entry in entries {
                let account: AccountRecord = serde_json::from_slice(&entry.value)?;
                let id = account.account.id();
                let member = Member::ServiceAccount {
                    account: id.clone(),
                    uid: Some(account.account.uid.clone()),
                };
                if removes(&member)
                    || self
                        .store
                        .get(&project_key(service_account_project(&id)?))
                        .await?
                        .is_none()
                {
                    continue;
                }
                if let Some(key) = self.active_access_key_precondition(&account).await? {
                    let mut compares = account_preconditions(&id, entry.mod_revision)?;
                    compares.push(key);
                    return Ok(compares);
                }
            }
        }
        Err(IamError::FailedPrecondition(
            "The organization must retain a usable administrator".into(),
        ))
    }

    /// Replace a policy using its current etag and resolve live service-account members.
    ///
    /// This entry point is for trusted control-plane writes. Requests from a principal
    /// use `plan_policy_write` to enforce authorization and delegation.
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
    async fn plan_set_iam_policy(
        &self,
        resource: &str,
        mut policy: Policy,
    ) -> Result<IamMutation<Policy>> {
        let policy_fence = self.policy_revision_fence().await?;
        let revision = etag_revision(&policy.etag)?;
        let resource_name = ResourceName::parse(resource).map_err(invalid_argument)?;
        policy
            .validate_at(resource_name)
            .map_err(invalid_argument)?;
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
            (policy_key(resource), None, None)
        } else {
            let project = resource_project(resource)?;
            self.require_project(project).await?;
            let (key, target_compare) = self.policy_location(resource).await?;
            (key, target_compare, Some(project))
        };
        let mut accounts = self.policy_accounts(&policy).await?;
        let mut compares = vec![Compare::ModRevision(key.clone(), revision), policy_fence];
        compares.extend(target_compare);
        let mut projects: HashSet<_> = project.into_iter().collect();
        for (account_id, entry) in &accounts {
            if let Some((_, revision)) = entry {
                projects.insert(service_account_project(account_id)?);
                compares.push(Compare::ModRevision(account_key(account_id), *revision));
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
            if let Member::ServiceAccount {
                account: account_id,
                uid,
            } = member
            {
                let account = accounts[account_id.as_str()]
                    .as_ref()
                    .map(|(record, _)| &record.account)
                    .filter(|account| uid.as_ref().is_none_or(|uid| *uid == account.uid))
                    .ok_or_else(|| invalid_argument("invalid member"))?;
                *uid = Some(account.uid.clone());
            }
        }
        for pair in policy
            .bindings
            .iter()
            .filter_map(|binding| binding.import_pair.as_ref())
        {
            compares.push(self.import_target_precondition(pair).await?);
        }
        // A UID-less member and a UID-bearing member may resolve to the same identity.
        policy.validate().map_err(invalid_argument)?;
        let mut ops = vec![Self::advance_policy_revision()];
        if let Some((project, name)) = resource_name.account() {
            let root = self.policy_snapshot(ORGANIZATION_ROOT).await?;
            let (bound, account) = self
                .root_service_account_membership(&format!("{project}/{name}"), &root.policy)
                .await?;
            compares.extend(root.compares);
            compares.push(account);
            if bound {
                compares.extend(
                    self.require_remaining_admin(&root.policy, |_| false)
                        .await?,
                );
            }
        }
        if let Some(root) = root {
            let previous = policy_memberships(&root);
            let additions = policy_memberships(&policy);
            let mut promoted = HashSet::new();
            let mut promotes_authenticated = false;
            for (_, member, _) in additions.difference(&previous) {
                match member {
                    Member::ServiceAccount { account, .. } => {
                        promoted.insert(account.clone());
                    }
                    Member::Authenticated => promotes_authenticated = true,
                    _ => {}
                }
            }
            if promotes_authenticated {
                let (entries, _) = self
                    .store
                    .range(b"/iam/service-accounts/", usize::MAX)
                    .await?;
                for entry in entries {
                    let account: AccountRecord = serde_json::from_slice(&entry.value)?;
                    let id = account.account.id();
                    if self
                        .store
                        .get(&project_key(service_account_project(&id)?))
                        .await?
                        .is_none()
                    {
                        continue;
                    }
                    compares.extend(account_preconditions(&id, entry.mod_revision)?);
                    if promoted.insert(id.clone()) {
                        accounts.insert(id, Some((account, entry.mod_revision)));
                    }
                }
            }
            compares.extend(self.require_remaining_admin(&policy, |member| {
                matches!(member, Member::ServiceAccount { account: account_id, .. } if promoted.contains(account_id))
            }).await?);
            for account_id in promoted {
                let Some((account, _)) = accounts.get_mut(&account_id).and_then(Option::as_mut)
                else {
                    return Err(IamError::Internal);
                };
                account.root_bound = true;
                account.advance_credential_epoch()?;
                ops.extend(account.revoke_all_keys());
                ops.push(put(account_key(&account_id), account)?);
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
        let account_id = plan.result.id();
        match self.commit(plan, account_exists(&account_id)).await {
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
        let key = account_key(&account.account.id());
        Ok(IamMutation {
            compares: vec![
                Compare::Exists(project_key(project)),
                Compare::Missing(key.clone()),
            ],
            ops: vec![put(key, &account)?, Self::advance_policy_revision()],
            result: account.account,
        })
    }

    pub async fn list_service_accounts(&self, project: &str) -> Result<Vec<ServiceAccount>> {
        check_project_id(project)?;
        self.require_project(project).await?;
        let (entries, _) = self
            .store
            .range(
                format!("/iam/service-accounts/{project}/").as_bytes(),
                usize::MAX,
            )
            .await?;
        let accounts = entries
            .into_iter()
            .map(|entry| Ok(serde_json::from_slice::<AccountRecord>(&entry.value)?.account))
            .collect::<Result<Vec<_>>>()?;
        self.require_project(project).await?;
        Ok(accounts)
    }

    pub async fn get_service_account(&self, account_id: &str) -> Result<ServiceAccount> {
        let account_id = canonical_account_id(account_id)?;
        let (record, _) = self.require_account(account_id).await?;
        Ok(record.account)
    }

    /// Pin the account record before checking authorization for a resource-scoped action.
    /// A delete and recreation changes the revision even when the account_id is reused.
    pub async fn service_account_precondition(&self, account_id: &str) -> Result<Compare> {
        let account_id = canonical_account_id(account_id)?;
        let key = account_key(account_id);
        let revision = self
            .store
            .get(&key)
            .await?
            .map_or(0, |entry| entry.mod_revision);
        Ok(Compare::ModRevision(key, revision))
    }

    /// Match a service account against the supplied root policy snapshot.
    /// Account protection persists after appointment.
    pub async fn root_service_account_membership(
        &self,
        account_id: &str,
        policy: &Policy,
    ) -> Result<(bool, Compare)> {
        let account_id = canonical_account_id(account_id)?;
        let account = self.find_account(account_id).await?;
        let revision = account.as_ref().map_or(0, |(_, revision)| *revision);
        let privileged = account.is_some_and(|(account, _)| {
            account.root_bound
                || policy
                    .bindings
                    .iter()
                    .flat_map(|binding| &binding.members)
                    .any(|member| {
                        is_account(member, &account.account) || *member == Member::Authenticated
                    })
        });
        Ok((
            privileged,
            Compare::ModRevision(account_key(account_id), revision),
        ))
    }

    pub async fn delete_service_account(&self, account_id: &str) -> Result<()> {
        let plan = self.plan_delete_service_account(account_id).await?;
        self.commit(plan, account_changed()).await.map(|((), _)| ())
    }

    pub async fn plan_delete_service_account(&self, account_id: &str) -> Result<IamMutation<()>> {
        let account_id = canonical_account_id(account_id)?;
        let project = service_account_project(account_id)?;
        let (record, revision) = self.require_account(account_id).await?;
        let key = account_key(account_id);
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

    pub async fn disable_service_account(&self, account_id: &str) -> Result<ServiceAccount> {
        self.set_account_disabled(account_id, true).await
    }

    pub async fn enable_service_account(&self, account_id: &str) -> Result<ServiceAccount> {
        self.set_account_disabled(account_id, false).await
    }

    async fn set_account_disabled(
        &self,
        account_id: &str,
        disabled: bool,
    ) -> Result<ServiceAccount> {
        let plan = self.plan_set_account_disabled(account_id, disabled).await?;
        self.commit(plan, account_changed())
            .await
            .map(|(account, _)| account)
    }

    pub async fn plan_set_account_disabled(
        &self,
        account_id: &str,
        disabled: bool,
    ) -> Result<IamMutation<ServiceAccount>> {
        let account_id = canonical_account_id(account_id)?;
        let project = service_account_project(account_id)?;
        let (mut record, revision) = self.require_account(account_id).await?;
        let key = account_key(account_id);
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

    async fn find_account(&self, account_id: &str) -> Result<Option<(AccountRecord, Revision)>> {
        let Ok(project) = service_account_project(account_id) else {
            return Ok(None);
        };
        let Some(entry) = self.store.get(&account_key(account_id)).await? else {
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

    async fn require_account(&self, account_id: &str) -> Result<(AccountRecord, Revision)> {
        self.find_account(account_id)
            .await?
            .ok_or_else(|| IamError::NotFound(format!("service account {account_id} not found")))
    }

    async fn policy_location(&self, resource: &str) -> Result<(Vec<u8>, Option<Compare>)> {
        let resource = ResourceName::parse(resource).map_err(invalid_argument)?;
        if let Some((project, name)) = resource
            .account()
            .filter(|_| resource.kind() == ResourceKind::ServiceAccount)
        {
            let account_id = format!("{project}/{name}");
            let (target, revision) = self.require_account(&account_id).await?;
            return Ok((
                service_account_policy_key(&target.account.uid),
                Some(Compare::ModRevision(account_key(&account_id), revision)),
            ));
        }
        Ok((policy_key(resource.as_str()), None))
    }

    async fn policy_accounts(
        &self,
        policy: &Policy,
    ) -> Result<HashMap<String, Option<(AccountRecord, Revision)>>> {
        let mut accounts = HashMap::new();
        for member in policy.bindings.iter().flat_map(|binding| &binding.members) {
            if let Member::ServiceAccount {
                account: account_id,
                ..
            } = member
            {
                if let Entry::Vacant(entry) = accounts.entry(account_id.clone()) {
                    entry.insert(self.find_account(account_id).await?);
                }
            }
        }
        Ok(accounts)
    }
}

fn is_account(member: &Member, account: &ServiceAccount) -> bool {
    matches!(member, Member::ServiceAccount { account: account_id, uid: Some(uid) }
        if *account_id == account.id() && *uid == account.uid)
}

fn policy_memberships(policy: &Policy) -> HashSet<(&str, &Member, Option<&crate::ImportPair>)> {
    policy
        .bindings
        .iter()
        .flat_map(|binding| {
            binding
                .members
                .iter()
                .map(|member| (binding.role.as_str(), member, binding.import_pair.as_ref()))
        })
        .collect()
}

fn account_preconditions(account_id: &str, revision: Revision) -> Result<Vec<Compare>> {
    Ok(vec![
        Compare::ModRevision(account_key(account_id), revision),
        Compare::Exists(project_key(service_account_project(account_id)?)),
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
    if !valid_id(name) {
        return Err(invalid_argument("invalid service account ID"));
    }
    Ok(AccountRecord {
        account: ServiceAccount {
            name: format!("projects/{project}/service-accounts/{name}"),
            uid: credentials::new_uid()?,
            disabled: false,
        },
        key_ids: vec![],
        root_bound: false,
        credential_epoch: 0,
    })
}

fn account_changed() -> IamError {
    IamError::Aborted("service account or project changed".into())
}

fn account_exists(account_id: &str) -> IamError {
    IamError::AlreadyExists(format!("service account {account_id} already exists"))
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
    ResourceName::parse(resource)
        .ok()
        .and_then(ResourceName::project)
        .ok_or_else(|| invalid_argument("invalid IAM resource name"))
}

fn canonical_account_id(account: &str) -> Result<&str> {
    service_account_project(account)?;
    Ok(account)
}

fn service_account_project(account: &str) -> Result<&str> {
    account_parts(account)
        .map(|(project, _)| project)
        .ok_or_else(|| invalid_argument("invalid service account ID"))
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

fn account_key(account_id: &str) -> Vec<u8> {
    format!("/iam/service-accounts/{account_id}").into_bytes()
}

fn policy_key(resource: &str) -> Vec<u8> {
    format!("/iam/policies/{resource}").into_bytes()
}

fn service_account_policy_key(uid: &str) -> Vec<u8> {
    format!("/iam/service-account-policies/{uid}").into_bytes()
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
