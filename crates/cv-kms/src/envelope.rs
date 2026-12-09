//! Local data keys wrapped by OpenBao Transit.

use aws_lc_rs::{
    aead::{Aad, Nonce, RandomizedNonceKey, AES_256_GCM, NONCE_LEN},
    digest::{digest, SHA256},
    rand,
};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    cmek::{service_agent, CmekResolver},
    crypto::{bound_aad, split_tag},
    dek_cache::{DekCache, Digest},
};

use super::*;

pub use crate::dek_cache::DEK_CACHE_TTL;

const PLATFORM_KEYS: &str = "/kms/platform-keys/";
const PLATFORM_LOCKS: &str = "/kms/platform-locks/";
const PLATFORM_LOCK_TTL: u32 = 60;
const PLATFORM_POLL: Duration = Duration::from_millis(25);
pub(super) const DEK_LEN: usize = 32;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum KeyRef {
    PlatformManaged { project: String },
    Cmek { key: String },
}

/// A resource name and the immutable context that distinguishes its incarnation.
/// The caller must authorize access to the resource before using an envelope.
#[derive(Clone, Copy)]
pub struct EnvelopeResource<'a> {
    name: ResourceName<'a>,
    context: &'a [u8],
}

impl<'a> EnvelopeResource<'a> {
    pub fn new(name: &'a str, context: &'a [u8]) -> Result<Self> {
        let name = ResourceName::parse(name).map_err(|_| invalid("Invalid envelope resource"))?;
        if !matches!(
            name.kind(),
            ResourceKind::Vm
                | ResourceKind::Disk
                | ResourceKind::Bucket
                | ResourceKind::Secret
                | ResourceKind::SecretVersion
        ) {
            return Err(invalid("Invalid envelope resource"));
        }
        Ok(Self { name, context })
    }

    fn project(self) -> Result<&'a str> {
        self.name.project().ok_or_else(internal)
    }

    fn aad(self, version: &str) -> Vec<u8> {
        let mut binding = b"cloudverve-envelope\0".to_vec();
        binding.extend_from_slice(self.name.as_str().as_bytes());
        binding.push(0);
        binding.extend_from_slice(self.context);
        bound_aad(version, Some(&binding))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WrappedDek {
    pub key_version: String,
    pub ciphertext: String,
}

/// Shared key material is cleared when the cache and all active users release it.
#[derive(Clone)]
pub struct DekHandle(Arc<DekMaterial>);

struct DekMaterial {
    bytes: Zeroizing<[u8; DEK_LEN]>,
    #[cfg(test)]
    zeroized: Option<Arc<std::sync::atomic::AtomicBool>>,
}

impl Drop for DekMaterial {
    fn drop(&mut self) {
        self.bytes.zeroize();
        #[cfg(test)]
        if let Some(zeroized) = &self.zeroized {
            zeroized.store(
                self.bytes.iter().all(|&byte| byte == 0),
                std::sync::atomic::Ordering::SeqCst,
            );
        }
    }
}

impl DekHandle {
    fn empty() -> Self {
        Self(Arc::new(DekMaterial {
            bytes: Zeroizing::new([0; DEK_LEN]),
            #[cfg(test)]
            zeroized: None,
        }))
    }

    fn material_mut(&mut self) -> &mut DekMaterial {
        Arc::get_mut(&mut self.0).expect("DEK is still being initialized")
    }

    #[cfg(test)]
    pub(super) fn with_drop_hook(zeroized: Arc<std::sync::atomic::AtomicBool>) -> Self {
        let mut dek = Self::empty();
        let material = dek.material_mut();
        material.bytes.fill(7);
        material.zeroized = Some(zeroized);
        dek
    }

    pub fn expose_secret(&self) -> &[u8; DEK_LEN] {
        &self.0.bytes
    }

    /// Seals locally with AES-256-GCM. The output contains a nonce, ciphertext and tag.
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let mut output = Zeroizing::new(Vec::with_capacity(
            NONCE_LEN + plaintext.len() + AES_256_GCM.tag_len(),
        ));
        output.resize(NONCE_LEN, 0);
        output.extend_from_slice(plaintext);
        let (nonce, tag) = self
            .aead()?
            .seal_in_place_separate_tag(Aad::from(aad), &mut output[NONCE_LEN..])
            .map_err(|_| internal())?;
        output[..NONCE_LEN].copy_from_slice(nonce.as_ref());
        output.extend_from_slice(tag.as_ref());
        Ok(std::mem::take(&mut *output))
    }

    pub fn open(&self, sealed: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let (nonce, ciphertext) = sealed.split_at_checked(NONCE_LEN).ok_or_else(internal)?;
        let mut output = Zeroizing::new(ciphertext.to_vec());
        let len = self
            .aead()?
            .open_in_place(
                Nonce::try_assume_unique_for_key(nonce).map_err(|_| internal())?,
                Aad::from(aad),
                &mut output,
            )
            .map_err(|_| internal())?
            .len();
        output.truncate(len);
        Ok(output)
    }

    fn aead(&self) -> Result<RandomizedNonceKey> {
        RandomizedNonceKey::new(&AES_256_GCM, self.expose_secret()).map_err(|_| internal())
    }
}

#[derive(Clone)]
pub struct Envelope {
    kms: Kms,
    service: Option<cv_fabric::service::InProcessClient>,
    cache: Arc<DekCache>,
}

impl Envelope {
    pub fn new(kms: Kms) -> Self {
        Self {
            cache: DekCache::new(kms.clock.clone()),
            service: None,
            kms,
        }
    }

    pub fn with_service(mut self, service: cv_fabric::service::InProcessClient) -> Self {
        self.service = Some(service);
        self
    }

    async fn authorize(
        &self,
        method: &'static str,
        permission: &'static str,
        target: String,
        key: &str,
    ) -> Result<Vec<Compare>> {
        let Some(service) = &self.service else {
            return Ok(Vec::new());
        };
        service
            .authorize(method, permission, &(target, key.to_owned()))
            .await
            .and_then(|evidence| evidence.commit_fences())
            .map_err(service_error)
    }

    /// Validates a CMEK selection and returns fences for the resource write.
    pub async fn check_cmek(&self, name: &str, key: &str) -> Result<Vec<Compare>> {
        let resource = EnvelopeResource::new(name, &[])?;
        let mut fences = self
            .authorize(
                "CheckCmek",
                "system:envelopes.check-cmek",
                name.to_owned(),
                key,
            )
            .await?;
        fences.extend(
            CmekResolver::new(self.kms.clone())
                .check(&service_agent(resource.name)?, key)
                .await?,
        );
        Ok(fences)
    }

    pub async fn new_dek(
        &self,
        resource: EnvelopeResource<'_>,
        key: KeyRef,
    ) -> Result<(DekHandle, WrappedDek)> {
        let key_scope = match &key {
            KeyRef::PlatformManaged { project } => project,
            KeyRef::Cmek { key } => key,
        };
        let mut service = self
            .authorize(
                "NewDek",
                "system:envelopes.new-dek",
                resource.name.as_str().to_owned(),
                key_scope,
            )
            .await?;
        let started = self.kms.clock.now();
        let version = match key {
            KeyRef::PlatformManaged { project } if project == resource.project()? => {
                let version = self.ensure_platform_key(&project).await?;
                service.push(version.fence());
                self.kms.commit(service, vec![]).await?;
                version
            }
            KeyRef::PlatformManaged { .. } => {
                return Err(invalid("Platform key must belong to the resource project"));
            }
            KeyRef::Cmek { key } => {
                let (record, mut fences) = self.cmek(resource, &key).await?;
                let primary = record
                    .0
                    .key
                    .primary_version
                    .as_deref()
                    .ok_or_else(|| precondition("Key has no primary version"))?;
                let version = self.kms.enabled(&key, primary).await?;
                fences.extend(service);
                fences.extend([record.fence(), version.fence()]);
                self.kms.commit(fences, vec![]).await?;
                version
            }
        };
        let aad = resource.aad(&version.0.version.name);
        let mut dek = DekHandle::empty();
        rand::fill(dek.material_mut().bytes.as_mut()).map_err(|_| internal())?;
        let ciphertext =
            bao(self
                .kms
                .transit
                .encrypt(&version.0.backing, dek.expose_secret(), Some(&aad)))
            .await?;
        check_ciphertext(&ciphertext)?;
        let wrapped = WrappedDek {
            key_version: version.0.version.name,
            ciphertext,
        };
        self.cache.insert(
            sha256(wrapped.ciphertext.as_bytes()),
            sha256(&aad),
            dek.clone(),
            started,
        );
        Ok((dek, wrapped))
    }

    pub async fn unwrap(
        &self,
        resource: EnvelopeResource<'_>,
        wrapped: &WrappedDek,
    ) -> Result<DekHandle> {
        let started = self.kms.clock.now();
        let (key, _) = version_parts(&wrapped.key_version)?;
        check_ciphertext(&wrapped.ciphertext)?;
        let platform = key == platform_key(resource.project()?);
        let aad = resource.aad(&wrapped.key_version);
        let digest = sha256(wrapped.ciphertext.as_bytes());
        let binding = sha256(&aad);
        let mut fences = self
            .authorize(
                "Unwrap",
                "system:envelopes.unwrap",
                resource.name.as_str().to_owned(),
                &wrapped.key_version,
            )
            .await?;
        if !platform {
            let (record, grant_fences) = self.cmek(resource, key).await?;
            fences.extend(grant_fences);
            fences.push(record.fence());
        }
        if let Some(dek) = self.cache.get(digest, binding) {
            if platform {
                if !fences.is_empty() {
                    self.kms.commit(fences, vec![]).await?;
                }
                return Ok(dek);
            }
            drop(dek);
            self.kms.commit(fences.clone(), vec![]).await?;
            // The deadline can pass while MetaStore checks the grant.
            if let Some(dek) = self.cache.get(digest, binding) {
                return Ok(dek);
            }
        }

        let version = if platform {
            let version = self.read_platform_key(resource.project()?).await?;
            if version.0.version.name != wrapped.key_version {
                return Err(invalid("Invalid platform wrapping version"));
            }
            version
        } else {
            self.kms.enabled(key, &wrapped.key_version).await?
        };
        fences.push(version.fence());
        self.kms.commit(fences, vec![]).await?;
        let mut dek = DekHandle::empty();
        bao(self.kms.transit.decrypt_dek(
            &version.0.backing,
            &wrapped.ciphertext,
            Some(&aad),
            &mut dek.material_mut().bytes,
        ))
        .await?;
        self.cache.insert(digest, binding, dek.clone(), started);
        Ok(dek)
    }

    async fn cmek(
        &self,
        resource: EnvelopeResource<'_>,
        key: &str,
    ) -> Result<(Entry<KeyRecord>, Vec<Compare>)> {
        CmekResolver::new(self.kms.clone())
            .resolve(&service_agent(resource.name)?, key)
            .await
    }

    async fn read_platform_key(&self, project: &str) -> Result<Entry<VersionRecord>> {
        let entry: Entry<VersionRecord> = self.kms.read(location(PLATFORM_KEYS, project)).await?;
        self.kms.require_enabled(&entry.0.version)?;
        Ok(entry)
    }

    async fn ensure_platform_key(&self, project: &str) -> Result<Entry<VersionRecord>> {
        let ready = location(PLATFORM_KEYS, project);
        let lock = location(PLATFORM_LOCKS, project);
        let wait_until = tokio::time::Instant::now() + 2 * OPENBAO_TIMEOUT;
        loop {
            if let Some(row) = self.kms.store.get(&ready).await? {
                let record: VersionRecord = decode(&row)?;
                self.kms.require_enabled(&record.version)?;
                return Ok(Entry(record, row));
            }
            if self.kms.store.get(&lock).await?.is_none() {
                let lease = self.kms.store.lease_grant(PLATFORM_LOCK_TTL).await?;
                let claimed = self
                    .kms
                    .store
                    .txn(
                        vec![
                            Compare::Missing(ready.clone()),
                            Compare::Missing(lock.clone()),
                        ],
                        vec![Op::Put {
                            key: lock.clone(),
                            value: vec![],
                            lease: Some(lease),
                        }],
                        vec![],
                    )
                    .await;
                let provisioned = match claimed {
                    Ok(txn) if txn.succeeded => self
                        .provision_platform_key(
                            project,
                            ready.clone(),
                            Compare::ModRevision(lock.clone(), txn.revision),
                        )
                        .await
                        .map(|()| true),
                    Ok(_) => Ok(false),
                    Err(error) => Err(error.into()),
                };
                let _ = self.kms.store.lease_revoke(lease).await;
                if provisioned? {
                    return self.read_platform_key(project).await;
                }
            }
            if tokio::time::Instant::now() >= wait_until {
                return Err(ApiError::Unavailable(
                    "Platform wrapping key provisioning is in progress. Retry with backoff.".into(),
                ));
            }
            tokio::time::sleep(PLATFORM_POLL).await;
        }
    }

    async fn provision_platform_key(
        &self,
        project: &str,
        ready: Vec<u8>,
        lock: Compare,
    ) -> Result<()> {
        let backing = format!("cv-pm-{project}");
        // A retry after an interrupted create can adopt the same backing key.
        if !bao(self.kms.transit.exists(&backing)).await? {
            bao(self.kms.transit.generate(&backing, Algorithm::Aes256Gcm96)).await?;
        }
        let record = VersionRecord {
            version: KeyVersion {
                name: version_name(&platform_key(project), 1),
                state: VersionState::Enabled,
                restore_until: None,
            },
            backing,
        };
        self.kms
            .commit(
                vec![lock, Compare::Missing(ready.clone())],
                vec![put(ready, &record)?],
            )
            .await?;
        Ok(())
    }
}

pub(super) fn platform_key(project: &str) -> String {
    format!("projects/{project}/regions/global/kms/key-rings/platform-managed/keys/envelope")
}

fn check_ciphertext(ciphertext: &str) -> Result<()> {
    if !matches!(split_tag(ciphertext), Some((1, _))) {
        return Err(invalid("Invalid wrapped DEK"));
    }
    Ok(())
}

fn sha256(data: &[u8]) -> Digest {
    let mut output = [0; 32];
    output.copy_from_slice(digest(&SHA256, data).as_ref());
    output
}
