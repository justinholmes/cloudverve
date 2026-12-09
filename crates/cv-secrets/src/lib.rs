//! Project-scoped secret metadata and immutable OpenBao KV v2 payloads.

mod maintenance;
mod model;
mod payload;
mod routes;
mod versions;

pub use maintenance::{RotationEvent, RotationSink, TracingRotationSink};
pub use model::{Replication, Rotation, Secret, SecretSettings, Version};
pub use payload::{Payload, MAX_PAYLOAD_BYTES};
pub use routes::router;
pub use versions::VersionAction;

use std::{num::NonZeroU64, sync::Arc};

use cv_api::ApiError;
use cv_bao::BaoClient;
use cv_iam::{
    AuthorizationContext, IamMutation, IamRepo, Policy, Principal, ResourceKind, ResourceName,
};
use cv_kms::Envelope;
use cv_meta::{Compare, KeyValue, MetaStore, Op};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use uuid::Uuid;

use maintenance::Work;
use model::now;
use payload::{KvPayloads, PayloadStore};
use versions::{VersionKey, VersionStatus};

type Result<T> = std::result::Result<T, ApiError>;

#[derive(Clone)]
pub struct Secrets {
    store: Arc<dyn MetaStore>,
    iam: Arc<IamRepo<dyn MetaStore>>,
    payloads: Arc<dyn PayloadStore>,
    envelope: Option<Envelope>,
    rotation: Arc<dyn RotationSink>,
    purge_cursor: Arc<tokio::sync::Mutex<Option<maintenance::PurgeCursor>>>,
}

#[derive(Deserialize, Serialize)]
struct Record {
    secret: Secret,
    generation: Uuid,
    last_version: u64,
    deleting: bool,
}

struct Entry<T> {
    value: T,
    row: KeyValue,
}

impl<T> Entry<T> {
    fn compare(&self) -> Compare {
        Compare::ModRevision(self.row.key.clone(), self.row.mod_revision)
    }
}

impl<T: DeserializeOwned> Entry<T> {
    fn decode(row: KeyValue) -> Result<Self> {
        let value = serde_json::from_slice(&row.value).map_err(|_| invalid_metadata())?;
        Ok(Self { value, row })
    }
}

impl<T: Serialize> Entry<T> {
    fn save(&self) -> Result<Op> {
        put(self.row.key.clone(), &self.value)
    }
}

impl Secrets {
    pub fn new(
        store: Arc<dyn MetaStore>,
        client: BaoClient,
        mount: String,
        rotation: Arc<dyn RotationSink>,
        envelope: Envelope,
    ) -> std::result::Result<Self, cv_bao::BaoError> {
        client.kv(&mount)?;
        Ok(Self::with_payloads(
            store,
            Arc::new(KvPayloads { client, mount }),
            rotation,
            Some(envelope),
        ))
    }

    fn with_payloads(
        store: Arc<dyn MetaStore>,
        payloads: Arc<dyn PayloadStore>,
        rotation: Arc<dyn RotationSink>,
        envelope: Option<Envelope>,
    ) -> Self {
        Self {
            iam: Arc::new(IamRepo::from_shared(store.clone())),
            store,
            payloads,
            envelope,
            rotation,
            purge_cursor: Arc::default(),
        }
    }

    pub fn with_iam_service(mut self, service: Arc<dyn cv_iam::IamAuthorization>) -> Self {
        self.iam = Arc::new(self.iam.as_ref().clone().with_service(service));
        self
    }

    pub async fn create(
        &self,
        caller: &Principal,
        project: &str,
        id: &str,
        settings: SecretSettings,
    ) -> Result<Secret> {
        let name = format!("projects/{project}/secrets/{id}");
        let target = secret_name(&name)?;
        let parent = format!("projects/{project}");
        let mut compares = self
            .authorize(caller, &parent, "secrets:secrets.create")
            .await?;
        compares.push(self.project_fence(target).await?);
        let mut secret = Secret::new(name.clone());
        secret.apply(settings)?;
        if !secret.version_aliases.is_empty() {
            return Err(ApiError::InvalidArgument(
                "Secret version alias targets do not exist".into(),
            ));
        }
        if let Some(key) = &secret.cmek {
            compares.extend(self.envelope()?.check_cmek(&name, key).await?);
        }
        let key = secret_key(&name);
        compares.push(Compare::Missing(key.clone()));
        let mut ops = Vec::new();
        if let Some(rotation) = &secret.rotation {
            ops.push(Work::rotation(&name, rotation).put()?);
        }
        let record = Record {
            secret,
            generation: Uuid::new_v4(),
            last_version: 0,
            deleting: false,
        };
        let index = generation_key(record.generation);
        compares.push(Compare::Missing(index.clone()));
        ops.push(put(index, &name)?);
        ops.push(put(key.clone(), &record)?);
        if !self.store.txn(compares, ops, vec![]).await?.succeeded {
            if self.store.get(&key).await?.is_some() {
                return Err(ApiError::AlreadyExists("Secret already exists".into()));
            }
            return Err(changed());
        }
        Ok(record.secret)
    }

    pub async fn get(&self, caller: &Principal, name: &str) -> Result<Secret> {
        let (entry, compares) = self.open(caller, name, "secrets:secrets.get").await?;
        self.commit(compares, vec![]).await?;
        Ok(entry.value.secret)
    }

    pub async fn list(&self, caller: &Principal, project: &str) -> Result<Vec<Secret>> {
        let parent = format!("projects/{project}");
        let target = resource(&parent)?;
        if target.kind() != ResourceKind::Project {
            return Err(invalid_name());
        }
        let mut compares = self
            .authorize(caller, &parent, "secrets:secrets.list")
            .await?;
        compares.push(self.project_fence(target).await?);
        let prefix = format!("/secrets/records/{parent}/secrets/");
        let (rows, _) = self.store.range(prefix.as_bytes(), usize::MAX).await?;
        let mut secrets = Vec::new();
        for row in rows {
            let entry = Entry::<Record>::decode(row)?;
            if !entry.value.deleting {
                secrets.push(entry.value.secret);
            }
        }
        self.commit(compares, vec![]).await?;
        Ok(secrets)
    }

    pub async fn update(
        &self,
        caller: &Principal,
        name: &str,
        settings: SecretSettings,
    ) -> Result<Secret> {
        let (mut entry, mut compares) = self.open(caller, name, "secrets:secrets.update").await?;
        if let Some(key) = &settings.cmek {
            compares.extend(self.envelope()?.check_cmek(name, key).await?);
        }
        let previous = entry.value.secret.rotation.clone();
        entry.value.secret.apply(settings)?;
        let secret = &entry.value.secret;
        for selector in secret.version_aliases.values() {
            let id = cv_iam::resource::parse_version(selector).ok_or_else(invalid_metadata)?;
            let version = self
                .entry::<VersionStatus>(&VersionKey::new(&entry, id).row())
                .await?;
            if version.is_none_or(|entry| entry.value.public_state().is_none()) {
                return Err(ApiError::InvalidArgument(
                    "Secret version alias target does not exist".into(),
                ));
            }
        }
        let mut ops = vec![entry.save()?];
        if previous != secret.rotation {
            if let Some(rotation) = &previous {
                ops.push(Work::rotation(name, rotation).remove());
            }
            if let Some(rotation) = &secret.rotation {
                ops.push(Work::rotation(name, rotation).put()?);
            }
        }
        self.commit(compares, ops).await?;
        Ok(entry.value.secret)
    }

    pub async fn get_policy(&self, caller: &Principal, name: &str) -> Result<Policy> {
        let (_, compares) = self
            .open(caller, name, "secrets:secrets.get-policy")
            .await?;
        let policy = self.iam.get_iam_policy(name).await?;
        self.commit(compares, vec![]).await?;
        Ok(policy)
    }

    pub async fn set_policy(
        &self,
        caller: &Principal,
        name: &str,
        policy: Policy,
    ) -> Result<Policy> {
        let entry = self.find_secret(name).await?;
        let mut plan = self.iam.plan_policy_write(caller, name, policy).await?;
        plan.compares
            .push(self.project_fence(secret_name(name)?).await?);
        plan.compares.push(active(entry)?.compare());
        let result = self.store.txn(plan.compares, plan.ops, vec![]).await?;
        if !result.succeeded {
            return Err(changed());
        }
        Ok(IamMutation::policy_at_revision(
            plan.result,
            result.revision,
        ))
    }

    async fn open(
        &self,
        caller: &Principal,
        name: &str,
        permission: &str,
    ) -> Result<(Entry<Record>, Vec<Compare>)> {
        let entry = self.find_secret(name).await?;
        let mut compares = self.authorize(caller, name, permission).await?;
        compares.push(self.project_fence(secret_name(name)?).await?);
        let entry = active(entry)?;
        compares.push(entry.compare());
        Ok((entry, compares))
    }

    async fn find_secret(&self, name: &str) -> Result<Option<Entry<Record>>> {
        secret_name(name)?;
        self.entry(&secret_key(name)).await
    }

    fn envelope(&self) -> Result<&Envelope> {
        self.envelope.as_ref().ok_or_else(|| {
            ApiError::FailedPrecondition("Per-secret CMEK requires a configured KMS backend".into())
        })
    }

    async fn project_fence(&self, target: ResourceName<'_>) -> Result<Compare> {
        let project = target.project().ok_or_else(invalid_name)?;
        Ok(self.iam.project_existence_precondition(project).await?)
    }

    async fn authorize(
        &self,
        caller: &Principal,
        name: &str,
        permission: &str,
    ) -> Result<Vec<Compare>> {
        let (grants, compares) = self
            .iam
            .authorize(
                caller,
                resource(name)?,
                &[permission],
                AuthorizationContext::None,
            )
            .await?;
        if grants.contains(permission) {
            Ok(compares)
        } else {
            Err(ApiError::PermissionDenied("Permission denied".into()))
        }
    }

    async fn entry<T: DeserializeOwned>(&self, key: &[u8]) -> Result<Option<Entry<T>>> {
        self.store.get(key).await?.map(Entry::decode).transpose()
    }

    async fn commit(&self, compares: Vec<Compare>, ops: Vec<Op>) -> Result<()> {
        if self.store.txn(compares, ops, vec![]).await?.succeeded {
            Ok(())
        } else {
            Err(changed())
        }
    }
}

fn put(key: Vec<u8>, data: &impl Serialize) -> Result<Op> {
    Ok(Op::Put {
        key,
        value: serde_json::to_vec(data).map_err(|_| invalid_metadata())?,
        lease: None,
    })
}

fn secret_key(name: &str) -> Vec<u8> {
    format!("/secrets/records/{name}").into_bytes()
}

fn generation_key(id: Uuid) -> Vec<u8> {
    format!("/secrets/generations/{id}").into_bytes()
}

/// The canonical resource name and registration fences for one immutable version.
/// Storage uses these in the transaction that first commits a credential pin.
pub async fn registered_version(
    store: &dyn MetaStore,
    id: Uuid,
    version: NonZeroU64,
) -> Result<(String, Vec<Compare>)> {
    let index = generation_entry(store, id).await?;
    let record = store
        .get(&secret_key(&index.value))
        .await?
        .map(Entry::decode)
        .transpose()?;
    let record = active(record)?;
    if record.value.generation != id || record.value.secret.name != index.value {
        return Err(secret_missing());
    }
    let key = VersionKey::new(&record, version.get());
    let entry = store.get(&key.row()).await?.ok_or_else(secret_missing)?;
    let entry = Entry::<VersionStatus>::decode(entry)?;
    if entry.value.public_state().is_none() {
        return Err(secret_missing());
    }
    let compares = vec![index.compare(), record.compare(), entry.compare()];
    Ok((index.value, compares))
}

async fn generation_entry(store: &dyn MetaStore, id: Uuid) -> Result<Entry<String>> {
    let row = store
        .get(&generation_key(id))
        .await?
        .ok_or_else(secret_missing)?;
    let entry = Entry::<String>::decode(row)?;
    secret_name(&entry.value)?;
    Ok(entry)
}

fn resource(name: &str) -> Result<ResourceName<'_>> {
    ResourceName::parse(name).map_err(|_| invalid_name())
}

fn secret_name(name: &str) -> Result<ResourceName<'_>> {
    let target = resource(name)?;
    if target.kind() == ResourceKind::Secret {
        Ok(target)
    } else {
        Err(invalid_name())
    }
}

fn invalid_name() -> ApiError {
    ApiError::InvalidArgument("Invalid secret resource name".into())
}

fn invalid_metadata() -> ApiError {
    ApiError::Internal("Invalid secret metadata".into())
}

fn changed() -> ApiError {
    ApiError::Aborted("Secret or authorization changed; retry the request".into())
}

fn secret_missing() -> ApiError {
    ApiError::NotFound("Secret not found".into())
}

fn active(entry: Option<Entry<Record>>) -> Result<Entry<Record>> {
    entry
        .filter(|entry| !entry.value.deleting)
        .ok_or_else(secret_missing)
}

#[cfg(test)]
mod tests;
