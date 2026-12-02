use std::{
    sync::{Arc, LazyLock},
    thread::available_parallelism,
};

use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cv_meta::{Compare, KeyValue, MetaStore, Op, Revision};
use data_encoding::BASE32_NOPAD;
use serde::{Deserialize, Serialize};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError};

use crate::{
    Binding, Member, Policy, Principal, Provenance, ORGANIZATION_ADMIN, ORGANIZATION_ROOT,
};

use super::{
    account_changed, account_key, account_mutation, canonical_account_id, invalid_argument,
    is_account, new_account, organization_admins, policy_key, put, service_account_project,
    AccountRecord, IamError, IamMutation, IamRepo, Result, ServiceAccount,
};

const MAX_KEYS: usize = 10;
const SECRET_LEN: usize = 40;
const MAX_QUEUED_HASHES: usize = 64;
// The dummy record uses the same fields and Argon2id parameters as issued keys.
const DUMMY_RECORD: &[u8] = concat!(
    r#"{"account_id":"dummy-project/account","#,
    r#""uid":"00000000-0000-4000-8000-000000000000","#,
    r#""secret_hash":"$argon2id$v=19$m=19456,t=2,p=1$ZHVtbXktaWFtLXNhbHQhIQ$AK1jEPyT0LAT2CBThhUCQU4llHp826uRDYWYjOsCh3s"}"#,
)
.as_bytes();

static HASH_ADMISSION: LazyLock<HashAdmission> = LazyLock::new(|| {
    let max_concurrent_hashes = available_parallelism().map_or(2, |cpus| cpus.get().clamp(2, 8));
    HashAdmission::new(max_concurrent_hashes, MAX_QUEUED_HASHES)
});

struct HashAdmission {
    active: Arc<Semaphore>,
    queued: Semaphore,
}

impl HashAdmission {
    fn new(max_concurrent_hashes: usize, max_queued: usize) -> Self {
        Self {
            active: Arc::new(Semaphore::new(max_concurrent_hashes)),
            queued: Semaphore::new(max_queued),
        }
    }

    async fn run<T: Send + 'static>(
        &self,
        hash: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        Self::run_admitted(self.acquire().await?, hash)
            .await
            .map(|(result, _)| result)
    }

    async fn acquire(&self) -> Result<OwnedSemaphorePermit> {
        match Arc::clone(&self.active).try_acquire_owned() {
            Ok(permit) => Ok(permit),
            Err(TryAcquireError::NoPermits) => {
                let _queued = self.queued.try_acquire().map_err(|_| {
                    IamError::ResourceExhausted("access-key hashing queue is full".into())
                })?;
                Arc::clone(&self.active)
                    .acquire_owned()
                    .await
                    .map_err(|_| IamError::Internal)
            }
            Err(TryAcquireError::Closed) => Err(IamError::Internal),
        }
    }

    async fn run_admitted<T: Send + 'static>(
        active: OwnedSemaphorePermit,
        hash: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<(T, OwnedSemaphorePermit)> {
        tokio::task::spawn_blocking(move || {
            // Keep the slot until hashing exits, including if the request is cancelled.
            Ok((hash()?, active))
        })
        .await
        .map_err(|error| {
            tracing::error!(%error, "access-key hashing task failed");
            IamError::Internal
        })?
    }
}

#[derive(Deserialize, Serialize)]
struct AccessKeyRecord {
    account_id: String,
    uid: String,
    secret_hash: String,
    #[serde(default)]
    disabled: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessKeyMetadata {
    pub name: String,
    pub key_id: String,
    pub disabled: bool,
}

impl AccessKeyMetadata {
    fn new(account: &str, id: &str, disabled: bool) -> Self {
        Self {
            name: format!("{account}/keys/{id}"),
            key_id: id.into(),
            disabled,
        }
    }
}

const BOOTSTRAP_KEY: &[u8] = b"/iam/bootstrap-owner";

impl<S: MetaStore + ?Sized> IamRepo<S> {
    /// Create an access key and return its ID and one-time plaintext secret.
    ///
    /// Uses a Tokio blocking task for password hashing.
    pub async fn create_access_key(&self, account_id: &str) -> Result<(String, String)> {
        self.issue_access_key(account_id, None).await
    }

    async fn issue_access_key(
        &self,
        account_id: &str,
        expected_uid: Option<&str>,
    ) -> Result<(String, String)> {
        let account_id = canonical_account_id(account_id)?;
        let project = service_account_project(account_id)?;
        let (mut account, mut revision) = self.require_account(account_id).await?;
        let uid = account.account.uid.clone();
        if expected_uid.is_some_and(|uid| !account.account.is_enabled_identity(uid)) {
            return Err(account_changed());
        }
        let key = NewAccessKey::prepare(&account).await?;
        loop {
            let plan = key.plan(project, &mut account, revision)?;
            match self.commit(plan, account_changed()).await {
                Ok(_) => return Ok((key.id, key.secret)),
                Err(error @ IamError::Aborted(_)) => {
                    (account, revision) = self.require_account(account_id).await?;
                    if account.account.uid != uid
                        || (expected_uid.is_some() && account.account.disabled)
                        || self.store.get(&access_key(&key.id)).await?.is_some()
                    {
                        return Err(error);
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Prepare a key creation for an atomic commit. Keep the plaintext out of any
    /// durable replay result. It is returned to the caller that creates the key.
    pub async fn plan_create_access_key(
        &self,
        account_id: &str,
    ) -> Result<IamMutation<(String, String)>> {
        let account_id = canonical_account_id(account_id)?;
        let project = service_account_project(account_id)?;
        let (mut account, revision) = self.require_account(account_id).await?;
        let key = NewAccessKey::prepare(&account).await?;
        let IamMutation { compares, ops, .. } = key.plan(project, &mut account, revision)?;
        Ok(IamMutation {
            compares,
            ops,
            result: (key.id, key.secret),
        })
    }

    /// Plan the bootstrap project, account, root policy, and first key, or rotate
    /// the original bootstrap administrator's keys.
    pub async fn plan_bootstrap_owner(
        &self,
        project: &str,
        name: &str,
        force_new_key: bool,
        keep_existing_keys: bool,
    ) -> Result<IamMutation<(String, String)>> {
        if let Some(marker) = self.store.get(BOOTSTRAP_KEY).await? {
            if !force_new_key {
                return Err(IamError::AlreadyExists(
                    "administrator already initialized".into(),
                ));
            }
            let owner: ServiceAccount = serde_json::from_slice(&marker.value)?;
            return self
                .plan_bootstrap_rotation(owner, keep_existing_keys)
                .await;
        }

        let mut account = new_account(project, name)?;
        account.root_bound = true;
        let member = account_member(&account.account);
        let project_plan = self.plan_create_project(project, Some(&member))?;
        let NewAccessKey { id, secret, write } = NewAccessKey::prepare(&account).await?;
        account.key_ids.push(id.clone());
        let account_key = account_key(&account.account.id());
        let root = policy_key(ORGANIZATION_ROOT);
        let mut compares = project_plan.compares;
        compares.extend([
            Compare::Missing(BOOTSTRAP_KEY.to_vec()),
            Compare::Missing(root.clone()),
            Compare::Missing(account_key.clone()),
            Compare::Missing(access_key(&id)),
        ]);
        let mut ops = project_plan.ops;
        ops.extend([
            put(BOOTSTRAP_KEY.to_vec(), &account.account)?,
            put(root, &bootstrap_root_policy(member))?,
            put(account_key, &account)?,
            write,
        ]);
        Ok(IamMutation {
            compares,
            ops,
            result: (id, secret),
        })
    }

    async fn plan_bootstrap_rotation(
        &self,
        owner: ServiceAccount,
        keep_existing_keys: bool,
    ) -> Result<IamMutation<(String, String)>> {
        let owner_id = owner.id();
        let project = service_account_project(&owner_id)?;
        let (mut account, revision) = self.require_account(&owner_id).await?;
        if !account.account.is_enabled_identity(&owner.uid) {
            return Err(inactive_bootstrap_admin());
        }
        let member = account_member(&owner);
        let root = self.policy_snapshot(ORGANIZATION_ROOT).await?;
        if !has_binding(&root.policy, ORGANIZATION_ADMIN, &member) {
            return Err(inactive_bootstrap_admin());
        }
        let mut compares = root.compares;
        let mut ops = Vec::new();
        account.advance_credential_epoch()?;
        if !keep_existing_keys {
            ops.extend(account.revoke_all_keys());
        }
        let key = NewAccessKey::prepare(&account).await?;
        let plan = key.plan(project, &mut account, revision)?;
        compares.extend(plan.compares);
        ops.extend(plan.ops);
        Ok(IamMutation {
            compares,
            ops,
            result: (key.id, key.secret),
        })
    }

    /// Resolve an ambiguous bootstrap commit using the exact key record from the plan.
    pub async fn bootstrap_key_committed(
        &self,
        plan: &IamMutation<(String, String)>,
    ) -> Result<bool> {
        let key = access_key(&plan.result.0);
        let expected = plan
            .ops
            .iter()
            .find_map(|op| match op {
                Op::Put {
                    key: written,
                    value,
                    ..
                } if *written == key => Some(value),
                _ => None,
            })
            .ok_or(IamError::Internal)?;
        Ok(self
            .store
            .get(&key)
            .await?
            .is_some_and(|entry| entry.value == *expected))
    }

    /// Authenticate an access key for its original, currently enabled account.
    ///
    /// Hits and misses decode a credential record and perform the same bounded Argon2id
    /// work with constant-time digest comparison. The metadata lookup can still take
    /// different amounts of time for a hit and a miss.
    ///
    /// Creation and verification share a process-wide limit of 2–8 hashing jobs based
    /// on available parallelism. Up to 64 additional jobs can wait for a slot.
    pub async fn verify_access_key(&self, key_id: &str, secret: &str) -> Result<Principal> {
        let permit = HASH_ADMISSION.acquire().await?;
        let valid_id = valid_key_id(key_id);
        let lookup = if valid_id {
            key_id
        } else {
            "cvk00000000000000000000"
        };
        let entry = self.store.get(&access_key(lookup)).await?;
        let bytes = entry
            .as_ref()
            .map_or(DUMMY_RECORD, |entry| entry.value.as_slice());
        let record: AccessKeyRecord = serde_json::from_slice(bytes)?;
        let candidate: Option<[u8; SECRET_LEN]> = secret.as_bytes().try_into().ok();
        let (matches, _permit) = verify_secret(
            permit,
            record.secret_hash,
            candidate.unwrap_or([0; SECRET_LEN]),
        )
        .await?;

        let entry = entry
            .filter(|_| matches && candidate.is_some() && valid_id && !record.disabled)
            .ok_or(IamError::Unauthenticated)?;
        let (account, _) = self
            .find_account(&record.account_id)
            .await?
            .ok_or(IamError::Unauthenticated)?;
        // The account's key list reflects a revocation that happened during verification.
        if !account.account.is_enabled_identity(&record.uid)
            || !account.key_ids.iter().any(|id| id == key_id)
            || self
                .store
                .get(&entry.key)
                .await?
                .is_none_or(|current| current.mod_revision != entry.mod_revision)
        {
            return Err(IamError::Unauthenticated);
        }
        Principal::new(
            Member::ServiceAccount {
                account: record.account_id,
                uid: Some(record.uid),
            },
            vec![],
            Provenance::Native,
        )
        .map(|principal| principal.with_credential_epoch(account.credential_epoch))
        .map_err(|_| IamError::Internal)
    }

    pub async fn get_access_key(&self, account: &str, id: &str) -> Result<AccessKeyMetadata> {
        let (owner, _) = self.require_account(account).await?;
        let (_, record) = self.scoped_key(&owner, id).await?;
        Ok(AccessKeyMetadata::new(
            &owner.account.name,
            id,
            record.disabled,
        ))
    }

    pub async fn list_access_keys(&self, account: &str) -> Result<Vec<AccessKeyMetadata>> {
        let (owner, _) = self.require_account(account).await?;
        let mut keys = Vec::new();
        for id in &owner.key_ids {
            match self.scoped_key(&owner, id).await {
                Ok((_, key)) => keys.push(AccessKeyMetadata::new(
                    &owner.account.name,
                    id,
                    key.disabled,
                )),
                Err(IamError::NotFound(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(keys)
    }

    async fn scoped_key(
        &self,
        owner: &AccountRecord,
        id: &str,
    ) -> Result<(KeyValue, AccessKeyRecord)> {
        let entry = self.require_access_key(id).await?;
        let record: AccessKeyRecord = serde_json::from_slice(&entry.value)?;
        if record.account_id != owner.account.id()
            || record.uid != owner.account.uid
            || !owner.key_ids.iter().any(|key| key == id)
        {
            return Err(key_not_found());
        }
        Ok((entry, record))
    }

    pub async fn plan_set_access_key_disabled(
        &self,
        account: &str,
        id: &str,
        disabled: bool,
    ) -> Result<IamMutation<AccessKeyMetadata>> {
        let (mut owner, revision) = self.require_account(account).await?;
        let (entry, mut record) = self.scoped_key(&owner, id).await?;
        let mut compares = super::account_preconditions(account, revision)?;
        compares.push(Compare::ModRevision(entry.key.clone(), entry.mod_revision));
        let mut ops = Vec::new();
        if record.disabled != disabled {
            record.disabled = disabled;
            ops.push(put(entry.key, &record)?);
            if disabled {
                owner.key_ids.retain(|key| key != id);
                compares.extend(self.protect_key_removal(&owner).await?);
            }
        }
        Ok(IamMutation {
            compares,
            ops,
            result: AccessKeyMetadata::new(&owner.account.name, id, disabled),
        })
    }

    async fn protect_key_removal(&self, owner: &AccountRecord) -> Result<Vec<Compare>> {
        let mut root = self.policy_snapshot(ORGANIZATION_ROOT).await?;
        let owns_removed_key = |member: &Member| is_account(member, &owner.account);
        if organization_admins(&root.policy)
            .any(|member| *member == Member::Authenticated || owns_removed_key(member))
        {
            if let Some(key) = self.active_access_key_precondition(owner).await? {
                root.compares.push(key);
            } else {
                root.compares.extend(
                    self.require_remaining_admin(&root.policy, owns_removed_key)
                        .await?,
                );
            }
        }
        Ok(root.compares)
    }

    /// Plan revocation within the specified account's scope.
    pub async fn plan_revoke_access_key(
        &self,
        account_id: &str,
        key_id: &str,
    ) -> Result<IamMutation<()>> {
        let account_id = canonical_account_id(account_id)?;
        let entry = self.require_access_key(key_id).await?;
        let record = serde_json::from_slice::<AccessKeyRecord>(&entry.value)?;
        if record.account_id != account_id {
            return Err(key_not_found());
        }
        self.plan_key_revocation(key_id, &entry, &record).await
    }

    pub async fn delete_access_key(&self, key_id: &str) -> Result<()> {
        let entry = self.require_access_key(key_id).await?;
        let record = serde_json::from_slice::<AccessKeyRecord>(&entry.value)?;
        loop {
            let plan = self.plan_key_revocation(key_id, &entry, &record).await?;
            match self.commit(plan, account_changed()).await {
                Err(IamError::Aborted(_)) => {
                    if self
                        .store
                        .get(&entry.key)
                        .await?
                        .is_none_or(|current| current.mod_revision != entry.mod_revision)
                    {
                        return Err(key_not_found());
                    }
                }
                result => return result.map(|((), _)| ()),
            }
        }
    }

    async fn require_access_key(&self, key_id: &str) -> Result<KeyValue> {
        if !crate::resource::valid_id(key_id) {
            return Err(invalid_argument("invalid access key ID"));
        }
        self.store
            .get(&access_key(key_id))
            .await?
            .ok_or_else(key_not_found)
    }

    async fn plan_key_revocation(
        &self,
        key_id: &str,
        entry: &KeyValue,
        record: &AccessKeyRecord,
    ) -> Result<IamMutation<()>> {
        let project = service_account_project(&record.account_id)?;
        let (mut account, revision) = self
            .find_account(&record.account_id)
            .await?
            .ok_or_else(key_not_found)?;
        let index = account
            .key_ids
            .iter()
            .position(|id| id == key_id)
            .filter(|_| account.account.uid == record.uid)
            .ok_or_else(key_not_found)?;
        account.key_ids.remove(index);
        let owner_key = account_key(&record.account_id);
        let mut plan = account_mutation(
            project,
            owner_key.clone(),
            revision,
            vec![
                put(owner_key, &account)?,
                Op::Delete {
                    key: entry.key.clone(),
                },
            ],
            (),
        );
        plan.compares
            .push(Compare::ModRevision(entry.key.clone(), entry.mod_revision));
        plan.compares
            .extend(self.protect_key_removal(&account).await?);
        Ok(plan)
    }

    pub(super) async fn active_access_key_precondition(
        &self,
        account: &AccountRecord,
    ) -> Result<Option<Compare>> {
        if account.account.disabled {
            return Ok(None);
        }
        for key_id in &account.key_ids {
            let Some(entry) = self.store.get(&access_key(key_id)).await? else {
                continue;
            };
            let record: AccessKeyRecord = serde_json::from_slice(&entry.value)?;
            if !record.disabled
                && record.uid == account.account.uid
                && record.account_id == account.account.id()
            {
                return Ok(Some(Compare::ModRevision(entry.key, entry.mod_revision)));
            }
        }
        Ok(None)
    }
}

fn key_not_found() -> IamError {
    IamError::NotFound("access key not found".into())
}

fn account_member(account: &ServiceAccount) -> Member {
    Member::ServiceAccount {
        account: account.id(),
        uid: Some(account.uid.clone()),
    }
}

fn bootstrap_root_policy(member: Member) -> Policy {
    Policy {
        version: Policy::VERSION,
        bindings: vec![Binding {
            role: ORGANIZATION_ADMIN.into(),
            members: vec![member],
            import_pair: None,
        }],
        etag: String::new(),
    }
}

fn has_binding(policy: &Policy, role: &str, member: &Member) -> bool {
    policy
        .bindings
        .iter()
        .any(|binding| binding.role == role && binding.members.contains(member))
}

fn inactive_bootstrap_admin() -> IamError {
    IamError::FailedPrecondition("bootstrap administrator is no longer active".into())
}

struct NewAccessKey {
    id: String,
    secret: String,
    write: Op,
}

impl NewAccessKey {
    async fn prepare(account: &AccountRecord) -> Result<Self> {
        check_key_limit(account)?;
        let encoded = BASE32_NOPAD.encode(&random_bytes::<13>()?);
        let id = format!("cvk{}", encoded[..20].to_ascii_lowercase());
        let secret = URL_SAFE_NO_PAD.encode(random_bytes::<30>()?);
        let salt =
            SaltString::encode_b64(&random_bytes::<16>()?).map_err(|_| IamError::Internal)?;
        let secret_hash = hash_secret(secret.clone(), salt).await?;
        let record = AccessKeyRecord {
            account_id: account.account.id(),
            uid: account.account.uid.clone(),
            secret_hash,
            disabled: false,
        };
        let write = put(access_key(&id), &record)?;
        Ok(Self { id, secret, write })
    }

    fn plan(
        &self,
        project: &str,
        account: &mut AccountRecord,
        revision: Revision,
    ) -> Result<IamMutation<()>> {
        check_key_limit(account)?;
        account.key_ids.push(self.id.clone());
        let owner_key = account_key(&account.account.id());
        let mut plan = account_mutation(
            project,
            owner_key.clone(),
            revision,
            vec![put(owner_key, account)?, self.write.clone()],
            (),
        );
        plan.compares.push(Compare::Missing(access_key(&self.id)));
        Ok(plan)
    }
}

fn check_key_limit(account: &AccountRecord) -> Result<()> {
    if account.key_ids.len() >= MAX_KEYS {
        return Err(IamError::ResourceExhausted(
            "service account already has ten access keys".into(),
        ));
    }
    Ok(())
}

pub(super) fn access_key(id: &str) -> Vec<u8> {
    format!("/iam/access-keys/{id}").into_bytes()
}

fn valid_key_id(id: &str) -> bool {
    id.strip_prefix("cvk").is_some_and(|encoded| {
        encoded.len() == 20
            && encoded
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte))
    })
}

pub(super) fn new_uid() -> Result<String> {
    let uuid = uuid::Builder::from_random_bytes(random_bytes()?).into_uuid();
    Ok(uuid.to_string())
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    aws_lc_rs::rand::fill(&mut bytes).map_err(|_| IamError::Internal)?;
    Ok(bytes)
}

async fn hash_secret(secret: String, salt: SaltString) -> Result<String> {
    HASH_ADMISSION
        .run(move || {
            Argon2::default()
                .hash_password(secret.as_bytes(), &salt)
                .map(|hashed| hashed.to_string())
                .map_err(|_| IamError::Internal)
        })
        .await
}

async fn verify_secret(
    permit: OwnedSemaphorePermit,
    hash: String,
    secret: [u8; SECRET_LEN],
) -> Result<(bool, OwnedSemaphorePermit)> {
    HashAdmission::run_admitted(permit, move || {
        let hash = PasswordHash::new(&hash).map_err(|_| IamError::Internal)?;
        Ok(Argon2::default().verify_password(&secret, &hash).is_ok())
    })
    .await
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        task::{Context, Poll, Waker},
    };

    use super::*;

    #[tokio::test]
    async fn hash_admission_rejects_when_saturated() {
        let admission = HashAdmission::new(1, 1);
        let active = Arc::clone(&admission.active).try_acquire_owned().unwrap();
        let mut queued = std::pin::pin!(admission.run(|| Ok(42)));
        let mut rejected = std::pin::pin!(admission.run(|| -> Result<()> {
            panic!("a rejected job must not hash");
        }));

        let mut context = Context::from_waker(Waker::noop());
        assert!(queued.as_mut().poll(&mut context).is_pending());
        assert!(matches!(
            rejected.as_mut().poll(&mut context),
            Poll::Ready(Err(IamError::ResourceExhausted(_)))
        ));
        drop(active);
        assert_eq!(queued.await.unwrap(), 42);
    }
}
