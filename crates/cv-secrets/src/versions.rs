use cv_api::{values::SecretVersionState as State, ApiError};
use cv_iam::{
    resource::{parse_version, resolve_secret_version},
    Principal,
};
use cv_kms::{EnvelopeResource, KeyRef, WrappedDek};
use cv_meta::{Compare, Revision};

use crate::payload::{invalid_stored_payload, read_legacy, StoredPayload};
use crate::{
    active, changed, invalid_metadata, now, put, secret_name, Entry, Op, Payload, Record, Result,
    Secrets, Version, Work,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const RESERVATION_SECONDS: u64 = 60;
const MAX_WRITE_ATTEMPTS: usize = 8;
const DESTROY_PERMISSION: &str = "secrets:versions.destroy";

#[derive(Deserialize, Serialize)]
struct DestroyReceipt {
    name: String,
    selector: String,
    generation: Uuid,
    id: u64,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
pub(crate) enum VersionStatus {
    Pending { due: u64 },
    Enabled,
    Disabled,
    Destroying { due: u64, seal: bool },
    Destroyed,
}

impl VersionStatus {
    pub fn public_state(self) -> Option<State> {
        match self {
            Self::Pending { .. } | Self::Destroying { seal: true, .. } => None,
            Self::Enabled => Some(State::Enabled),
            Self::Disabled | Self::Destroying { seal: false, .. } => Some(State::Disabled),
            Self::Destroyed => Some(State::Destroyed),
        }
    }

    pub fn cleanup(self) -> Option<u64> {
        match self {
            Self::Pending { due } | Self::Destroying { due, .. } => Some(due),
            _ => None,
        }
    }
}

pub(crate) struct VersionKey<'a> {
    pub name: &'a str,
    pub generation: Uuid,
    pub id: u64,
}

impl<'a> VersionKey<'a> {
    pub fn new(record: &'a Entry<Record>, id: u64) -> Self {
        Self {
            name: &record.value.secret.name,
            generation: record.value.generation,
            id,
        }
    }

    pub fn row(&self) -> Vec<u8> {
        self.index_row("versions")
    }

    pub fn wrapping(&self) -> Vec<u8> {
        self.index_row("wrapping")
    }

    fn index_row(&self, index: &str) -> Vec<u8> {
        format!("{}{:020}", self.prefix(index), u64::MAX - self.id).into_bytes()
    }

    pub fn prefix(&self, index: &str) -> String {
        format!("/secrets/{index}/{}/{}/", self.name, self.generation)
    }

    pub fn id_from_row(row: &[u8]) -> Result<u64> {
        let suffix = row
            .rsplit(|byte| *byte == b'/')
            .next()
            .ok_or_else(invalid_metadata)?;
        let inverted: u64 = std::str::from_utf8(suffix)
            .ok()
            .and_then(|value| value.parse().ok())
            .ok_or_else(invalid_metadata)?;
        Ok(u64::MAX - inverted)
    }

    pub fn path(&self) -> Result<String> {
        let prefix = self
            .name
            .strip_prefix("projects/")
            .ok_or_else(invalid_metadata)?;
        let (project, secret) = prefix
            .split_once("/secrets/")
            .ok_or_else(invalid_metadata)?;
        Ok(format!(
            "cloudverve/secrets/{project}/{secret}/{}/{}",
            self.generation, self.id
        ))
    }

    fn canonical(&self) -> String {
        format!("{}/versions/{}", self.name, self.id)
    }

    fn enabled(&self) -> Vec<u8> {
        self.index_row("enabled")
    }

    fn view(&self, status: VersionStatus) -> Result<Version> {
        Ok(Version {
            name: self.canonical(),
            state: status.public_state().ok_or_else(version_missing)?,
        })
    }
}

pub enum VersionAction {
    Enable,
    Disable,
    Destroy,
}

impl VersionAction {
    fn permission(&self) -> &'static str {
        match self {
            Self::Enable => "secrets:versions.enable",
            Self::Disable => "secrets:versions.disable",
            Self::Destroy => DESTROY_PERMISSION,
        }
    }
}

impl Secrets {
    pub async fn add_version(
        &self,
        caller: &Principal,
        name: &str,
        payload: Payload,
    ) -> Result<Version> {
        let payload = payload.validate()?;
        let (key, revision, due, cmek) = self.reserve(caller, name).await?;
        let path = key.path()?;
        let stored = if let Some(envelope) = &self.envelope {
            let wrapping_key = match &cmek {
                Some(key) => KeyRef::Cmek { key: key.clone() },
                None => KeyRef::PlatformManaged {
                    project: secret_name(name)?
                        .project()
                        .ok_or_else(invalid_metadata)?
                        .into(),
                },
            };
            let canonical = key.canonical();
            let resource = EnvelopeResource::new(&canonical, key.generation.as_bytes())?;
            let (dek, wrapped) = envelope.new_dek(resource, wrapping_key).await?;
            StoredPayload::encrypt(&payload, &dek, wrapped, &path)?
        } else {
            StoredPayload::legacy(payload)
        };
        self.payloads.put(&path, &stored).await?;
        let wrapping = stored.envelope.map(|encrypted| encrypted.wrapped_dek);
        for _ in 0..MAX_WRITE_ATTEMPTS {
            let (record, mut compares) = self.open(caller, name, "secrets:versions.add").await?;
            if record.value.generation != key.generation || record.value.secret.cmek != cmek {
                return Err(changed());
            }
            compares.push(Compare::ModRevision(key.row(), revision));
            let mut ops = vec![
                record.save()?,
                put(key.row(), &VersionStatus::Enabled)?,
                put(key.enabled(), &())?,
                Work::purge(&key, due).remove(),
            ];
            if let Some(wrapped) = &wrapping {
                ops.push(put(key.wrapping(), wrapped)?);
            }
            if self.store.txn(compares, ops, vec![]).await?.succeeded {
                return key.view(VersionStatus::Enabled);
            }
        }
        Err(changed())
    }

    async fn reserve<'a>(
        &self,
        caller: &Principal,
        name: &'a str,
    ) -> Result<(VersionKey<'a>, Revision, u64, Option<String>)> {
        for _ in 0..MAX_WRITE_ATTEMPTS {
            let (mut record, compares) = self.open(caller, name, "secrets:versions.add").await?;
            let id = record.value.last_version.checked_add(1).ok_or_else(|| {
                ApiError::ResourceExhausted("Secret version IDs exhausted".into())
            })?;
            record.value.last_version = id;
            let key = VersionKey {
                name,
                generation: record.value.generation,
                id,
            };
            let due = crate::maintenance::unix_seconds(now()).saturating_add(RESERVATION_SECONDS);
            let ops = vec![
                record.save()?,
                put(key.row(), &VersionStatus::Pending { due })?,
                Work::purge(&key, due).put()?,
            ];
            let txn = self.store.txn(compares, ops, vec![]).await?;
            if txn.succeeded {
                return Ok((key, txn.revision, due, record.value.secret.cmek));
            }
        }
        Err(changed())
    }

    pub async fn list_versions(&self, caller: &Principal, name: &str) -> Result<Vec<Version>> {
        let (record, compares) = self.open(caller, name, "secrets:versions.list").await?;
        let prefix = VersionKey::new(&record, 0).prefix("versions");
        let (rows, _) = self.store.range(prefix.as_bytes(), usize::MAX).await?;
        let mut versions = Vec::new();
        for row in rows {
            let entry = Entry::<VersionStatus>::decode(row)?;
            if entry.value.public_state().is_some() {
                let id = VersionKey::id_from_row(&entry.row.key)?;
                versions.push(VersionKey::new(&record, id).view(entry.value)?);
            }
        }
        self.commit(compares, vec![]).await?;
        Ok(versions)
    }

    pub async fn get_version(
        &self,
        caller: &Principal,
        name: &str,
        selector: &str,
    ) -> Result<Version> {
        let (record, id, entry, compares) = self
            .select(caller, name, selector, "secrets:versions.get")
            .await?;
        self.commit(compares, vec![]).await?;
        VersionKey::new(&record, id).view(entry.value)
    }

    pub async fn access(
        &self,
        caller: &Principal,
        name: &str,
        selector: &str,
    ) -> Result<(Version, Payload)> {
        let selected = self
            .select(caller, name, selector, "secrets:versions.access")
            .await?;
        self.access_selected(selected).await
    }

    /// Pin a numbered version under the Secrets metadata permission.
    pub async fn pin_version(
        &self,
        caller: &Principal,
        name: &str,
        version: std::num::NonZeroU64,
    ) -> Result<Uuid> {
        let (record, _, _, mut compares) = self
            .select(caller, name, &version.to_string(), "secrets:versions.get")
            .await?;
        let key = crate::generation_key(record.value.generation);
        let ops = match self.entry::<String>(&key).await? {
            Some(index) if index.value == name => {
                compares.push(index.compare());
                vec![]
            }
            Some(_) => return Err(invalid_metadata()),
            None => {
                compares.push(Compare::Missing(key.clone()));
                vec![put(key, &name)?]
            }
        };
        self.commit(compares, ops).await?;
        Ok(record.value.generation)
    }

    /// Access the exact resource generation and numbered version under IAM.
    pub async fn access_pinned(
        &self,
        caller: &Principal,
        generation: Uuid,
        version: std::num::NonZeroU64,
    ) -> Result<Payload> {
        let index = crate::generation_entry(&*self.store, generation).await?;
        let mut selected = self
            .select(
                caller,
                &index.value,
                &version.to_string(),
                "secrets:versions.access",
            )
            .await?;
        if selected.0.value.generation != generation || selected.1 != version.get() {
            return Err(crate::secret_missing());
        }
        selected.3.push(index.compare());
        let (_, payload) = self.access_selected(selected).await?;
        Ok(payload)
    }

    async fn access_selected(
        &self,
        (record, id, entry, mut compares): (Entry<Record>, u64, Entry<VersionStatus>, Vec<Compare>),
    ) -> Result<(Version, Payload)> {
        let key = VersionKey::new(&record, id);
        let version = key.view(entry.value)?;
        if version.state != State::Enabled {
            return Err(ApiError::FailedPrecondition(
                "Secret version must be enabled".into(),
            ));
        }
        check_expiry(&record.value.secret)?;
        let wrapping = self.entry::<WrappedDek>(&key.wrapping()).await?;
        compares.push(match &wrapping {
            Some(entry) => entry.compare(),
            None => Compare::Missing(key.wrapping()),
        });
        let path = key.path()?;
        let stored = self.payloads.get(&path).await;
        // Recheck the snapshot and IAM before returning payload bytes, even when the
        // backend call overlaps revocation, expiry, alias changes, or destruction.
        self.commit(compares.clone(), vec![]).await?;
        check_expiry(&record.value.secret)?;
        let StoredPayload { data, envelope } = stored?;
        let payload = match (data, envelope, wrapping) {
            (Some(data), None, None) => read_legacy(data)?,
            (None, Some(encrypted), Some(wrapping)) if encrypted.wrapped_dek == wrapping.value => {
                let resource = EnvelopeResource::new(&version.name, key.generation.as_bytes())?;
                let dek = self.envelope()?.unwrap(resource, &wrapping.value).await;
                self.commit(compares, vec![]).await?;
                check_expiry(&record.value.secret)?;
                encrypted.decrypt(&dek?, &path)?
            }
            _ => return Err(invalid_stored_payload()),
        };
        Ok((version, payload))
    }

    pub async fn change_version(
        &self,
        caller: &Principal,
        name: &str,
        selector: &str,
        action: VersionAction,
    ) -> Result<Version> {
        if matches!(action, VersionAction::Destroy) {
            return self.destroy_version(caller, name, selector, None).await;
        }
        let (record, id, mut entry, compares) = self
            .select(caller, name, selector, action.permission())
            .await?;
        let key = VersionKey::new(&record, id);
        if !matches!(
            entry.value,
            VersionStatus::Enabled | VersionStatus::Disabled
        ) {
            return Err(ApiError::FailedPrecondition(
                "Secret version cannot change state after destruction starts".into(),
            ));
        }
        let index = if matches!(action, VersionAction::Enable) {
            entry.value = VersionStatus::Enabled;
            put(key.enabled(), &())?
        } else {
            entry.value = VersionStatus::Disabled;
            Op::Delete { key: key.enabled() }
        };
        self.commit(compares, vec![record.save()?, index, entry.save()?])
            .await?;
        key.view(entry.value)
    }

    /// An alias requires a request ID. Its receipt binds retries to the original version
    /// and secret generation, even if the alias moves or the secret is recreated.
    pub async fn destroy_version(
        &self,
        caller: &Principal,
        name: &str,
        selector: &str,
        request_id: Option<Uuid>,
    ) -> Result<Version> {
        validate_selector(selector)?;
        if crate::model::valid_alias(selector) && request_id.is_none() {
            return Err(ApiError::InvalidArgument(
                "request_id is required to destroy a version by alias".into(),
            ));
        }
        let record = self.find_secret(name).await?;
        let receipt_key = request_id
            .map(|id| format!("/secrets/destroy-requests/{}/{id}", caller.member()).into_bytes());
        let receipt = match &receipt_key {
            Some(key) => self.entry::<DestroyReceipt>(key).await?,
            None => None,
        };
        let id = if let Some(receipt) = &receipt {
            if receipt.value.name != name || receipt.value.selector != selector {
                self.authorize(caller, name, DESTROY_PERMISSION).await?;
                return Err(ApiError::Aborted(
                    "request_id already identifies another destroy request".into(),
                ));
            }
            Some(receipt.value.id)
        } else {
            self.resolve_id(record.as_ref(), selector).await?
        };
        let (record, id, mut entry, mut compares) = self
            .select_id(caller, name, record, id, DESTROY_PERMISSION)
            .await?;
        let key = VersionKey::new(&record, id);
        let mut ops = Vec::new();
        if let Some(receipt) = receipt {
            if receipt.value.generation != key.generation {
                return Err(version_missing());
            }
        } else if let Some(receipt_key) = receipt_key {
            compares.push(Compare::Missing(receipt_key.clone()));
            ops.push(put(
                receipt_key,
                &DestroyReceipt {
                    name: name.into(),
                    selector: selector.into(),
                    generation: key.generation,
                    id,
                },
            )?);
        }

        let due = match entry.value {
            VersionStatus::Destroyed => {
                self.commit(compares, ops).await?;
                return key.view(entry.value);
            }
            VersionStatus::Destroying { due, .. } => due,
            _ => {
                let due = crate::maintenance::unix_seconds(now());
                entry.value = VersionStatus::Destroying { due, seal: false };
                ops.extend([
                    record.save()?,
                    Op::Delete { key: key.enabled() },
                    entry.save()?,
                    Work::purge(&key, due).put()?,
                ]);
                due
            }
        };
        self.commit(compares, ops).await?;
        self.finish_purge(&key, due, None).await?;
        key.view(VersionStatus::Destroyed)
    }

    async fn select(
        &self,
        caller: &Principal,
        name: &str,
        selector: &str,
        permission: &str,
    ) -> Result<(
        Entry<Record>,
        u64,
        Entry<VersionStatus>,
        Vec<cv_meta::Compare>,
    )> {
        validate_selector(selector)?;
        let record = self.find_secret(name).await?;
        let id = self.resolve_id(record.as_ref(), selector).await?;
        self.select_id(caller, name, record, id, permission).await
    }

    async fn resolve_id(
        &self,
        record: Option<&Entry<Record>>,
        selector: &str,
    ) -> Result<Option<u64>> {
        let latest = match (record, selector) {
            (Some(record), "latest") if !record.value.deleting => {
                let prefix = VersionKey::new(record, 0).prefix("enabled");
                let (rows, _) = self.store.range(prefix.as_bytes(), 1).await?;
                rows.first()
                    .map(|row| VersionKey::id_from_row(&row.key))
                    .transpose()?
            }
            _ => None,
        };
        Ok(resolve_secret_version(selector, latest, |alias| {
            let value = record?.value.secret.version_aliases.get(alias)?;
            parse_version(value)
        }))
    }

    async fn select_id(
        &self,
        caller: &Principal,
        name: &str,
        record: Option<Entry<Record>>,
        id: Option<u64>,
        permission: &str,
    ) -> Result<(Entry<Record>, u64, Entry<VersionStatus>, Vec<Compare>)> {
        let version_name = id.map(|id| format!("{name}/versions/{id}"));
        let mut compares = self
            .authorize(caller, version_name.as_deref().unwrap_or(name), permission)
            .await?;
        compares.push(self.project_fence(secret_name(name)?).await?);
        let record = active(record)?;
        let id = id.ok_or_else(version_missing)?;
        let key = VersionKey::new(&record, id);
        let entry = self
            .entry::<VersionStatus>(&key.row())
            .await?
            .filter(|entry| entry.value.public_state().is_some())
            .ok_or_else(version_missing)?;
        compares.extend([record.compare(), entry.compare()]);
        // Verify the alias and version reads came from a coherent snapshot before
        // making a state decision or issuing a backend request.
        self.commit(compares.clone(), vec![]).await?;
        Ok((record, id, entry, compares))
    }
}

fn validate_selector(selector: &str) -> Result<()> {
    if !crate::model::valid_alias(selector) && parse_version(selector).is_none() {
        return Err(ApiError::InvalidArgument(
            "Invalid secret version selector".into(),
        ));
    }
    Ok(())
}

fn version_missing() -> ApiError {
    ApiError::NotFound("Secret version not found".into())
}

fn check_expiry(secret: &crate::Secret) -> Result<()> {
    if secret.expired(now()) {
        Err(ApiError::FailedPrecondition("Secret has expired".into()))
    } else {
        Ok(())
    }
}
