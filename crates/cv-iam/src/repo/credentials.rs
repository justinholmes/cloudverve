use std::{
    sync::{Arc, LazyLock},
    thread::available_parallelism,
};

use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cv_meta::{Compare, MetaStore, Op};
use data_encoding::BASE32_NOPAD;
use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, TryAcquireError};

use crate::{member::canonical_email, Member, Principal, Provenance};

use super::{
    account_key, invalid_argument, project_key, put, service_account_project, AccountRecord,
    IamError, IamRepo, Result,
};

const MAX_KEYS: usize = 10;
const SECRET_LEN: usize = 40;
const MAX_QUEUED_HASHES: usize = 64;
// The dummy record uses the same fields and Argon2id parameters as issued keys.
const DUMMY_RECORD: &[u8] = concat!(
    r#"{"email":"dummy@project.iam.cloudverve.internal","#,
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
        let active = match Arc::clone(&self.active).try_acquire_owned() {
            Ok(permit) => permit,
            Err(TryAcquireError::NoPermits) => {
                let _queued = self.queued.try_acquire().map_err(|_| {
                    IamError::ResourceExhausted("access-key hashing queue is full".into())
                })?;
                Arc::clone(&self.active)
                    .acquire_owned()
                    .await
                    .map_err(|_| IamError::Internal)?
            }
            Err(TryAcquireError::Closed) => return Err(IamError::Internal),
        };
        tokio::task::spawn_blocking(move || {
            // Keep the slot until hashing exits, including if the request is cancelled.
            let _active = active;
            hash()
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
    email: String,
    uid: String,
    secret_hash: String,
}

impl<S: MetaStore> IamRepo<S> {
    /// Create an access key and return its ID and one-time plaintext secret.
    ///
    /// Uses a Tokio blocking task for password hashing.
    pub async fn create_access_key(&self, email: &str) -> Result<(String, String)> {
        let email = canonical_email(email).map_err(invalid_argument)?;
        let project = service_account_project(&email)?;
        let (mut account, mut revision) = self.require_account(&email).await?;
        check_key_limit(&account)?;

        let encoded = BASE32_NOPAD.encode(&random_bytes::<13>()?);
        let id = format!("CVK{}", &encoded[..20]);
        let secret = URL_SAFE_NO_PAD.encode(random_bytes::<30>()?);
        let salt =
            SaltString::encode_b64(&random_bytes::<16>()?).map_err(|_| IamError::Internal)?;
        let secret_hash = hash_secret(secret.clone(), salt).await?;
        let record = AccessKeyRecord {
            email: email.clone(),
            uid: account.account.uid.clone(),
            secret_hash,
        };
        let key = access_key(&id);
        let owner_key = account_key(&email);
        let write_key = put(key.clone(), &record)?;
        loop {
            account.key_ids.push(id.clone());
            let result = self
                .store
                .txn(
                    vec![
                        Compare::Exists(project_key(project)),
                        Compare::ModRevision(owner_key.clone(), revision),
                        Compare::Missing(key.clone()),
                    ],
                    vec![put(owner_key.clone(), &account)?, write_key.clone()],
                    vec![],
                )
                .await?;
            if result.succeeded {
                return Ok((id, secret));
            }
            (account, revision) = self.require_account(&email).await?;
            if account.account.uid != record.uid || self.store.get(&key).await?.is_some() {
                return Err(IamError::Aborted(
                    "service account changed or key ID collided".into(),
                ));
            }
            check_key_limit(&account)?;
        }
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
        let matches =
            verify_secret(record.secret_hash, candidate.unwrap_or([0; SECRET_LEN])).await?;

        if !matches || candidate.is_none() || !valid_id || entry.is_none() {
            return Err(IamError::Unauthenticated);
        }
        let (account, _) = self
            .find_account(&record.email)
            .await?
            .ok_or(IamError::Unauthenticated)?;
        // The account's key list reflects a revocation that happened during verification.
        if !account.account.is_enabled_identity(&record.uid)
            || !account.key_ids.iter().any(|id| id == key_id)
        {
            return Err(IamError::Unauthenticated);
        }
        Principal::new(
            Member::ServiceAccount {
                email: record.email,
                uid: Some(record.uid),
            },
            vec![],
            Provenance::Native,
        )
        .map_err(|_| IamError::Internal)
    }

    pub async fn delete_access_key(&self, key_id: &str) -> Result<()> {
        if !valid_key_id(key_id) {
            return Err(invalid_argument("invalid access key ID"));
        }
        let key = access_key(key_id);
        let missing = || IamError::NotFound(format!("access key {key_id} not found"));
        let entry = self.store.get(&key).await?.ok_or_else(missing)?;
        let record: AccessKeyRecord = serde_json::from_slice(&entry.value)?;
        let project = service_account_project(&record.email)?;
        let owner_key = account_key(&record.email);

        loop {
            let (mut account, revision) = self
                .find_account(&record.email)
                .await?
                .ok_or_else(missing)?;
            let index = account
                .key_ids
                .iter()
                .position(|id| id == key_id)
                .ok_or_else(missing)?;
            if account.account.uid != record.uid {
                return Err(missing());
            }
            account.key_ids.remove(index);
            let result = self
                .store
                .txn(
                    vec![
                        Compare::Exists(project_key(project)),
                        Compare::ModRevision(owner_key.clone(), revision),
                        Compare::ModRevision(key.clone(), entry.mod_revision),
                    ],
                    vec![
                        put(owner_key.clone(), &account)?,
                        Op::Delete { key: key.clone() },
                    ],
                    vec![],
                )
                .await?;
            if result.succeeded {
                return Ok(());
            }
            if self
                .store
                .get(&key)
                .await?
                .is_none_or(|current| current.mod_revision != entry.mod_revision)
            {
                return Err(missing());
            }
        }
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
    id.strip_prefix("CVK").is_some_and(|encoded| {
        encoded.len() == 20
            && encoded
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || (b'2'..=b'7').contains(&byte))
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

async fn verify_secret(hash: String, secret: [u8; SECRET_LEN]) -> Result<bool> {
    HASH_ADMISSION
        .run(move || {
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
