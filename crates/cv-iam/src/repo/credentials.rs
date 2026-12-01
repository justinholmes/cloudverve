use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cv_meta::{Compare, MetaStore, Op};
use data_encoding::BASE32_NOPAD;
use serde::{Deserialize, Serialize};

use crate::{member::canonical_email, Member, Principal, Provenance};

use super::{
    account_key, invalid_argument, project_key, put, service_account_project, AccountRecord,
    IamRepo, RepoError, Result,
};

const MAX_KEYS: usize = 10;
const SECRET_LEN: usize = 40;
// Argon2id at the same parameters, salt length, and output length as issued keys.
const DUMMY_HASH: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$ZHVtbXktaWFtLXNhbHQhIQ$AK1jEPyT0LAT2CBThhUCQU4llHp826uRDYWYjOsCh3s";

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
            SaltString::encode_b64(&random_bytes::<16>()?).map_err(|_| RepoError::Credential)?;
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
                return Err(RepoError::Aborted(
                    "service account changed or key ID collided".into(),
                ));
            }
            check_key_limit(&account)?;
        }
    }

    /// Authenticate an access key for its original, currently enabled account.
    ///
    /// Uses a Tokio blocking task for constant-time hash comparison and verification.
    pub async fn verify_access_key(&self, key_id: &str, secret: &str) -> Result<Principal> {
        // Use one lookup and one Argon2id verification even for a missing or malformed ID.
        let lookup = if valid_key_id(key_id) {
            key_id
        } else {
            "invalid"
        };
        let entry = self.store.get(&access_key(lookup)).await?;
        let record: Option<AccessKeyRecord> = entry
            .map(|entry| serde_json::from_slice(&entry.value))
            .transpose()?;
        let hash = record
            .as_ref()
            .map_or(DUMMY_HASH, |record| &record.secret_hash);
        let candidate: Option<[u8; SECRET_LEN]> = secret.as_bytes().try_into().ok();
        let matches = verify_secret(hash.to_owned(), candidate.unwrap_or([0; SECRET_LEN])).await?;

        let record = record
            .filter(|_| matches && candidate.is_some() && lookup == key_id)
            .ok_or(RepoError::Unauthenticated)?;
        let (account, _) = self
            .find_account(&record.email)
            .await?
            .ok_or(RepoError::Unauthenticated)?;
        // The account's key list reflects a revocation that happened during verification.
        if account.account.uid != record.uid
            || account.account.disabled
            || !account.key_ids.iter().any(|id| id == key_id)
        {
            return Err(RepoError::Unauthenticated);
        }
        Principal::new(
            Member::ServiceAccount {
                email: record.email,
                uid: Some(record.uid),
            },
            vec![],
            Provenance::Native,
        )
        .map_err(|_| RepoError::Credential)
    }

    pub async fn delete_access_key(&self, key_id: &str) -> Result<()> {
        if !valid_key_id(key_id) {
            return Err(invalid_argument("invalid access key ID"));
        }
        let key = access_key(key_id);
        let missing = || RepoError::NotFound(format!("access key {key_id} not found"));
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
        return Err(RepoError::ResourceExhausted(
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
    aws_lc_rs::rand::fill(&mut bytes).map_err(|_| RepoError::Credential)?;
    Ok(bytes)
}

async fn hash_secret(secret: String, salt: SaltString) -> Result<String> {
    tokio::task::spawn_blocking(move || {
        Argon2::default()
            .hash_password(secret.as_bytes(), &salt)
            .map(|hashed| hashed.to_string())
            .map_err(|_| RepoError::Credential)
    })
    .await
    .map_err(|_| RepoError::Credential)?
}

async fn verify_secret(hash: String, secret: [u8; SECRET_LEN]) -> Result<bool> {
    tokio::task::spawn_blocking(move || {
        let hash = PasswordHash::new(&hash).map_err(|_| RepoError::Credential)?;
        Ok(Argon2::default().verify_password(&secret, &hash).is_ok())
    })
    .await
    .map_err(|_| RepoError::Credential)?
}
