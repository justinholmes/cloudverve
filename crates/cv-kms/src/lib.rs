//! Project-scoped KMS metadata, authorization and OpenBao Transit operations.

pub mod cmek;
mod crypto;
mod dek_cache;
pub mod envelope;
mod model;
pub mod routes;
mod transit;
mod worker;

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use cv_api::ApiError;
use cv_bao::BaoError;
use cv_iam::{
    resource::{parse_version, valid_id},
    AuthorizationContext, IamMutation, IamRepo, ImportPair, Policy, Principal, ResourceKind,
    ResourceName,
};
use cv_meta::{Clock, Compare, KeyValue, MetaStore, Op, Revision, SystemClock};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use uuid::Uuid;

pub use envelope::{DekHandle, Envelope, EnvelopeResource, KeyRef, WrappedDek, DEK_CACHE_TTL};
pub use model::*;
pub use transit::{BaoTransit, Transit};

type Result<T> = std::result::Result<T, ApiError>;

const KEYS: &str = "/kms/keys/";
const RINGS: &str = "/kms/rings/";
const VERSIONS: &str = "/kms/versions/";
const JOBS: &str = "/kms/jobs/";
const STAGED: &str = "/kms/staged/";
const DESTROY: &str = "/kms/destroy/";
const TRIM: &str = "/kms/trim/";
const ROTATE: &str = "/kms/rotate/";
const DAY: u64 = 86_400;
const OPENBAO_TIMEOUT: Duration = Duration::from_secs(20);
pub const DEFAULT_CLOCK_SKEW_ALLOWANCE: Duration = Duration::from_secs(60);

/// The service checks IAM for each tenant operation before accessing Transit.
#[derive(Clone)]
pub struct Kms {
    store: Arc<dyn MetaStore>,
    iam: Arc<IamRepo<dyn MetaStore>>,
    transit: Arc<dyn Transit>,
    clock: Arc<dyn Clock>,
    clock_skew_allowance: Duration,
}

fn service_error(error: cv_fabric::service::ServiceAuthError) -> ApiError {
    match error {
        cv_fabric::service::ServiceAuthError::Unavailable => {
            ApiError::Unavailable("Internal service authorization unavailable".into())
        }
        _ => ApiError::PermissionDenied("Internal service request denied".into()),
    }
}

#[derive(Serialize, Deserialize)]
struct KeyRecord {
    key: Key,
    latest: u64,
    trimmed_through: u64,
}

#[derive(Serialize, Deserialize)]
struct VersionRecord {
    version: KeyVersion,
    backing: String,
}

#[derive(Deserialize, Serialize)]
struct Staging {
    backing: String,
    #[serde(default)]
    key: String,
    phase: StagePhase,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
enum StagePhase {
    Pending,
    Provisioned,
    Abandoned { resolved: bool },
}

struct Entry<T>(T, KeyValue);

impl<T> Entry<T> {
    fn fence(&self) -> Compare {
        Compare::ModRevision(self.1.key.clone(), self.1.mod_revision)
    }

    fn write(&self) -> Result<Op>
    where
        T: Serialize,
    {
        put(self.1.key.clone(), &self.0)
    }
}

impl Kms {
    pub fn new(
        store: Arc<dyn MetaStore>,
        iam: Arc<IamRepo<dyn MetaStore>>,
        transit: Arc<dyn Transit>,
    ) -> Self {
        Self {
            store,
            iam,
            transit,
            clock: Arc::new(SystemClock),
            clock_skew_allowance: DEFAULT_CLOCK_SKEW_ALLOWANCE,
        }
    }

    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Allows for a fast replica clock when projecting scheduled destruction on reads.
    pub fn with_clock_skew_allowance(mut self, allowance: Duration) -> Self {
        self.clock_skew_allowance = allowance;
        self
    }

    pub async fn create_key_ring(
        &self,
        caller: &Principal,
        name: &str,
        labels: Labels,
    ) -> Result<KeyRing> {
        let ring = resource(name, ResourceKind::KeyRing)?;
        let parent = ring.policy_ancestors().next().ok_or_else(internal)?;
        let mut fences = self
            .authorize(caller, parent, "kms:key-rings.create")
            .await?;
        let location = location(RINGS, name);
        self.require_missing(&mut fences, &location).await?;
        let ring = KeyRing {
            name: name.into(),
            labels,
        };
        self.commit(fences, vec![put(location, &ring)?]).await?;
        Ok(ring)
    }

    pub async fn get_key_ring(&self, caller: &Principal, name: &str) -> Result<KeyRing> {
        self.authorize(
            caller,
            resource(name, ResourceKind::KeyRing)?,
            "kms:key-rings.get",
        )
        .await?;
        Ok(self.read::<KeyRing>(location(RINGS, name)).await?.0)
    }

    pub async fn list_key_rings(
        &self,
        caller: &Principal,
        project: &str,
        region: &str,
    ) -> Result<Vec<KeyRing>> {
        let parent = format!("projects/{project}");
        let parent = resource(&parent, ResourceKind::Project)?;
        if !valid_id(region) {
            return Err(invalid("Invalid KMS region"));
        }
        self.authorize(caller, parent, "kms:key-rings.list").await?;
        self.list(&format!(
            "{RINGS}{}/regions/{region}/kms/key-rings/",
            parent.as_str()
        ))
        .await
    }

    pub async fn create_key(
        &self,
        caller: &Principal,
        name: &str,
        input: CreateKey,
        now: SystemTime,
    ) -> Result<Key> {
        let target = resource(name, ResourceKind::Key)?;
        if target
            .project()
            .is_some_and(|project| envelope::platform_key(project) == name)
        {
            return Err(invalid("Key name is reserved for platform encryption"));
        }
        if target.as_str().rsplit('/').next() != Some(input.key_id.as_str()) {
            return Err(invalid("Key ID does not match the key name"));
        }
        let mut plan = self.iam.plan_register_key(caller, target).await?;
        let ring = target.policy_ancestors().last().ok_or_else(internal)?;
        self.read::<KeyRing>(location(RINGS, ring.as_str())).await?;
        if !input.algorithm.supports(input.purpose) {
            return Err(invalid(
                "Algorithm does not support the requested key purpose",
            ));
        }
        if !(1..=120).contains(&input.destroy_schedule_days) {
            return Err(invalid("Destroy schedule must be between 1 and 120 days"));
        }
        let now = seconds(now)?;
        let mut key = Key {
            name: name.into(),
            purpose: input.purpose,
            algorithm: input.algorithm,
            protection: input.protection,
            labels: input.labels,
            destroy_schedule_days: input.destroy_schedule_days,
            primary_version: Some(version_name(name, 1)),
            rotation_interval: None,
            rotate_at: None,
        };
        key.schedule(input.rotation_interval, now)?;
        let record = KeyRecord {
            key,
            latest: 1,
            trimmed_through: 0,
        };
        let key_location = location(KEYS, name);
        plan.compares.push(Compare::Missing(key_location.clone()));
        plan.ops.push(put(key_location, &record)?);
        if let Some(at) = record.key.rotate_at {
            plan.ops.push(put(deadline(ROTATE, at, name), &name)?);
        }
        self.provision(
            &mut plan.compares,
            &mut plan.ops,
            name,
            1,
            record.key.algorithm,
            None,
        )
        .await?;
        self.commit(plan.compares, plan.ops).await?;
        Ok(record.key)
    }

    pub async fn get_key(&self, caller: &Principal, name: &str) -> Result<Key> {
        self.authorize(caller, resource(name, ResourceKind::Key)?, "kms:keys.get")
            .await?;
        Ok(self.read::<KeyRecord>(location(KEYS, name)).await?.0.key)
    }

    pub async fn list_keys(&self, caller: &Principal, ring: &str) -> Result<Vec<Key>> {
        self.authorize(
            caller,
            resource(ring, ResourceKind::KeyRing)?,
            "kms:keys.list",
        )
        .await?;
        self.read::<KeyRing>(location(RINGS, ring)).await?;
        let records: Vec<KeyRecord> = self.list(&format!("{KEYS}{ring}/keys/")).await?;
        Ok(records.into_iter().map(|record| record.key).collect())
    }

    pub async fn update_key(
        &self,
        caller: &Principal,
        name: &str,
        input: UpdateKey,
        now: SystemTime,
    ) -> Result<Key> {
        let mut fences = self
            .authorize(
                caller,
                resource(name, ResourceKind::Key)?,
                "kms:keys.update",
            )
            .await?;
        let mut entry = self.read::<KeyRecord>(location(KEYS, name)).await?;
        let mut ops = Vec::new();
        if let Some(labels) = input.labels {
            entry.0.key.labels = labels;
        }
        if let Some(interval) = input.rotation_interval {
            let previous = entry.0.key.rotate_at;
            entry.0.key.schedule(interval, seconds(now)?)?;
            ops.extend(rotation_ops(previous, &entry.0.key)?);
        }
        fences.push(entry.fence());
        ops.push(entry.write()?);
        self.commit(fences, ops).await?;
        Ok(entry.0.key)
    }

    pub async fn update_primary(
        &self,
        caller: &Principal,
        key: &str,
        version: &str,
    ) -> Result<Key> {
        let mut fences = self
            .authorize(caller, resource(key, ResourceKind::Key)?, "kms:keys.update")
            .await?;
        let version = self.enabled(key, version).await?;
        let mut entry = self.read::<KeyRecord>(location(KEYS, key)).await?;
        fences.extend([entry.fence(), version.fence()]);
        entry.0.key.primary_version = Some(version.0.version.name);
        self.commit(fences, vec![entry.write()?]).await?;
        Ok(entry.0.key)
    }

    pub async fn create_version(&self, caller: &Principal, name: &str) -> Result<KeyVersion> {
        let fences = self
            .authorize(
                caller,
                resource(name, ResourceKind::Key)?,
                "kms:versions.create",
            )
            .await?;
        let key = self.read::<KeyRecord>(location(KEYS, name)).await?;
        self.append(key, fences, None, None).await
    }

    pub async fn get_version(&self, caller: &Principal, name: &str) -> Result<KeyVersion> {
        self.authorize(
            caller,
            resource(name, ResourceKind::KeyVersion)?,
            "kms:versions.get",
        )
        .await?;
        Ok(self.read_version(name).await?.0.version.effective_at(
            time_since_epoch(self.clock.wall_time())?,
            self.clock_skew_allowance,
        ))
    }

    pub async fn list_versions(&self, caller: &Principal, key: &str) -> Result<Vec<KeyVersion>> {
        self.authorize(
            caller,
            resource(key, ResourceKind::Key)?,
            "kms:versions.list",
        )
        .await?;
        self.read::<KeyRecord>(location(KEYS, key)).await?;
        let records: Vec<VersionRecord> = self.list(&format!("{VERSIONS}{key}/")).await?;
        let now = time_since_epoch(self.clock.wall_time())?;
        Ok(records
            .into_iter()
            .map(|record| record.version.effective_at(now, self.clock_skew_allowance))
            .collect())
    }

    pub async fn update_version(
        &self,
        caller: &Principal,
        name: &str,
        state: VersionUpdate,
    ) -> Result<KeyVersion> {
        let mut fences = self
            .authorize(
                caller,
                resource(name, ResourceKind::KeyVersion)?,
                "kms:versions.update",
            )
            .await?;
        let mut entry = self.read_version(name).await?;
        if !matches!(
            entry.0.version.state,
            VersionState::Enabled | VersionState::Disabled
        ) {
            return Err(precondition(
                "Only enabled and disabled versions can be updated",
            ));
        }
        entry.0.version.state = match state {
            VersionUpdate::Enabled => VersionState::Enabled,
            VersionUpdate::Disabled => VersionState::Disabled,
        };
        fences.push(entry.fence());
        self.commit(fences, vec![entry.write()?]).await?;
        Ok(entry.0.version)
    }

    pub async fn destroy_version(
        &self,
        caller: &Principal,
        name: &str,
        now: SystemTime,
    ) -> Result<KeyVersion> {
        let mut fences = self
            .authorize(
                caller,
                resource(name, ResourceKind::KeyVersion)?,
                "kms:versions.destroy",
            )
            .await?;
        let mut entry = self.read_version(name).await?;
        if !matches!(
            entry.0.version.state,
            VersionState::Enabled | VersionState::Disabled
        ) {
            return Err(precondition(
                "Only enabled and disabled versions can be scheduled for destruction",
            ));
        }
        let (key, _) = version_parts(name)?;
        let config = self.read::<KeyRecord>(location(KEYS, key)).await?;
        let at = seconds(now)?
            .checked_add(DAY * u64::from(config.0.key.destroy_schedule_days))
            .ok_or_else(internal)?;
        entry.0.version.state = VersionState::DestroyScheduled;
        entry.0.version.restore_until = Some(at);
        fences.push(entry.fence());
        self.commit(
            fences,
            vec![entry.write()?, put(deadline(DESTROY, at, name), &name)?],
        )
        .await?;
        Ok(entry.0.version)
    }

    pub async fn restore_version(&self, caller: &Principal, name: &str) -> Result<KeyVersion> {
        let mut fences = self
            .authorize(
                caller,
                resource(name, ResourceKind::KeyVersion)?,
                "kms:versions.restore",
            )
            .await?;
        let mut entry = self.read_version(name).await?;
        let deadline_passed = || precondition("restore deadline passed");
        let at = match (entry.0.version.state, entry.0.version.restore_until) {
            (VersionState::DestroyScheduled, Some(at)) => at,
            (VersionState::Destroyed, _) => return Err(deadline_passed()),
            _ => return Err(precondition("Version restoration window is closed")),
        };
        let deadline_ms = at.checked_mul(1_000).ok_or_else(internal)?;
        entry.0.version.state = VersionState::Disabled;
        entry.0.version.restore_until = None;
        fences.extend([entry.fence(), Compare::BeforeDeadline(deadline_ms)]);
        let result = self
            .store
            .txn(
                fences,
                vec![entry.write()?, delete(deadline(DESTROY, at, name))],
                vec![],
            )
            .await?;
        if result.deadline_elapsed {
            return Err(deadline_passed());
        }
        if !result.succeeded {
            return Err(changed());
        }
        Ok(entry.0.version)
    }

    pub async fn create_import_job(
        &self,
        caller: &Principal,
        pair: ImportPair,
    ) -> Result<ImportJob> {
        let plan = self.iam.plan_create_import_job(caller, pair).await?;
        let ImportPair { job, key } = plan.result;
        let public_key = bao(self.transit.wrapping_key()).await?;
        let entry = ImportJob {
            name: job,
            target_key: key,
            public_key,
        };
        let mut ops = plan.ops;
        ops.push(put(location(JOBS, &entry.name), &entry)?);
        self.commit(plan.compares, ops).await?;
        Ok(entry)
    }

    pub async fn get_import_job(&self, caller: &Principal, name: &str) -> Result<ImportJob> {
        self.iam
            .get_import_job(caller, resource(name, ResourceKind::ImportJob)?)
            .await?;
        Ok(self.read::<ImportJob>(location(JOBS, name)).await?.0)
    }

    pub async fn import_version(
        &self,
        caller: &Principal,
        pair: ImportPair,
        purpose: Purpose,
        algorithm: Algorithm,
        wrapped: &[u8],
    ) -> Result<KeyVersion> {
        let fences = self.iam.authorize_key_import(caller, &pair).await?;
        let key = self.read::<KeyRecord>(location(KEYS, &pair.key)).await?;
        if key.0.key.purpose != purpose
            || key.0.key.algorithm != algorithm
            || !algorithm.supports(purpose)
        {
            return Err(invalid(
                "Import purpose and algorithm must match the target key",
            ));
        }
        if wrapped.len() < 528 || !wrapped.len().is_multiple_of(8) {
            return Err(invalid("Invalid RSA-OAEP and AES-KWP wrapped key"));
        }
        self.append(key, fences, Some(wrapped), None).await
    }

    pub async fn get_policy(&self, caller: &Principal, name: &str) -> Result<Policy> {
        let (target, location, get, _) = policy_target(name)?;
        self.authorize(caller, target, get).await?;
        self.require_present(&location).await?;
        Ok(self.iam.get_iam_policy(name).await?)
    }

    pub(crate) async fn plan_policy(
        &self,
        caller: &Principal,
        name: &str,
        policy: Policy,
    ) -> Result<IamMutation<Policy>> {
        let (target, location, _, set) = policy_target(name)?;
        let fences = self.authorize(caller, target, set).await?;
        self.require_present(&location).await?;
        let mut plan = self.iam.plan_policy_write(caller, name, policy).await?;
        plan.fence_authorization(&fences)?;
        Ok(plan)
    }

    pub async fn set_policy(
        &self,
        caller: &Principal,
        name: &str,
        policy: Policy,
    ) -> Result<Policy> {
        let plan = self.plan_policy(caller, name, policy).await?;
        let revision = self.commit(plan.compares, plan.ops).await?;
        Ok(IamMutation::policy_at_revision(plan.result, revision))
    }

    async fn authorize(
        &self,
        caller: &Principal,
        target: ResourceName<'_>,
        permission: &str,
    ) -> Result<Vec<Compare>> {
        let (grants, fences) = self
            .iam
            .authorize(caller, target, &[permission], AuthorizationContext::None)
            .await?;
        if !grants.contains(permission) {
            return Err(ApiError::PermissionDenied("Permission denied".into()));
        }
        Ok(fences)
    }

    async fn append(
        &self,
        mut entry: Entry<KeyRecord>,
        mut fences: Vec<Compare>,
        wrapped: Option<&[u8]>,
        rotate_at: Option<u64>,
    ) -> Result<KeyVersion> {
        let id = entry
            .0
            .latest
            .checked_add(1)
            .ok_or_else(|| precondition("Key version IDs exhausted"))?;
        entry.0.latest = id;
        let key = entry.0.key.name.clone();
        let mut ops = Vec::new();
        if let Some(next_rotation) = rotate_at {
            let previous = entry.0.key.rotate_at.replace(next_rotation);
            entry.0.key.primary_version = Some(version_name(&key, id));
            ops.extend(rotation_ops(previous, &entry.0.key)?);
        }
        fences.push(entry.fence());
        ops.push(entry.write()?);
        let version = self
            .provision(
                &mut fences,
                &mut ops,
                &key,
                id,
                entry.0.key.algorithm,
                wrapped,
            )
            .await?;
        self.commit(fences, ops).await?;
        Ok(version)
    }

    async fn provision(
        &self,
        fences: &mut Vec<Compare>,
        ops: &mut Vec<Op>,
        key: &str,
        id: u64,
        algorithm: Algorithm,
        wrapped: Option<&[u8]>,
    ) -> Result<KeyVersion> {
        let backing = format!(
            "{}{}",
            cv_iam::resource::kms_staging_prefix(key),
            Uuid::new_v4()
        );
        let expires = seconds(self.clock.wall_time())?
            .checked_add(120)
            .ok_or_else(internal)?;
        let staging = deadline(STAGED, expires, &backing);
        let mut record = Staging {
            backing,
            key: key.into(),
            phase: StagePhase::Pending,
        };
        // Publish the cleanup intent before issuing the one request to Transit.
        let rev = self
            .commit(fences.clone(), vec![put(staging.clone(), &record)?])
            .await?;
        let result = match wrapped {
            Some(wrapped) => {
                bao_request(self.transit.import(&record.backing, algorithm, wrapped)).await
            }
            None => bao_request(self.transit.generate(&record.backing, algorithm)).await,
        };
        let published = Compare::ModRevision(staging.clone(), rev);
        if let Err(error) = result {
            if error == BaoError::ImportRejected {
                // This rejection happens before material is written.
                let _ = self.commit(vec![published], vec![delete(staging)]).await;
            }
            return Err(bao_error(error));
        }
        record.phase = StagePhase::Provisioned;
        let rev = self
            .commit(vec![published], vec![put(staging.clone(), &record)?])
            .await?;
        let version = KeyVersion {
            name: version_name(key, id),
            state: VersionState::Enabled,
            restore_until: None,
        };
        fences.push(Compare::ModRevision(staging.clone(), rev));
        let version_location = version_location(key, id);
        fences.push(Compare::Missing(version_location.clone()));
        ops.push(put(
            version_location,
            &VersionRecord {
                version: version.clone(),
                backing: record.backing,
            },
        )?);
        ops.push(delete(staging));
        Ok(version)
    }

    async fn enabled(&self, key: &str, version: &str) -> Result<Entry<VersionRecord>> {
        if version_parts(version)?.0 != key {
            return Err(invalid("Version must belong to the target key"));
        }
        let entry = self.read_version(version).await?;
        self.require_enabled(&entry.0.version)?;
        Ok(entry)
    }

    fn require_enabled(&self, version: &KeyVersion) -> Result<()> {
        let effective = version.clone().effective_at(
            time_since_epoch(self.clock.wall_time())?,
            self.clock_skew_allowance,
        );
        if effective.state != VersionState::Enabled {
            return Err(precondition("Key version must be enabled"));
        }
        Ok(())
    }

    async fn read_version(&self, name: &str) -> Result<Entry<VersionRecord>> {
        let (key, id) = version_parts(name)?;
        self.read(version_location(key, id)).await
    }

    async fn read<T: DeserializeOwned>(&self, location: Vec<u8>) -> Result<Entry<T>> {
        let entry = self.require_present(&location).await?;
        Ok(Entry(decode(&entry)?, entry))
    }

    async fn require_present(&self, location: &[u8]) -> Result<KeyValue> {
        self.store
            .get(location)
            .await?
            .ok_or_else(|| ApiError::NotFound("KMS resource not found".into()))
    }

    async fn require_missing(&self, fences: &mut Vec<Compare>, location: &[u8]) -> Result<()> {
        if self.store.get(location).await?.is_some() {
            return Err(ApiError::AlreadyExists(
                "KMS resource already exists".into(),
            ));
        }
        fences.push(Compare::Missing(location.to_vec()));
        Ok(())
    }

    async fn list<T: DeserializeOwned>(&self, prefix: &str) -> Result<Vec<T>> {
        let mut results = Vec::new();
        let mut cursor = None;
        loop {
            let (entries, _) = self
                .store
                .range_after(prefix.as_bytes(), cursor.as_deref(), 64)
                .await?;
            if entries.is_empty() {
                return Ok(results);
            }
            for entry in &entries {
                results.push(decode(entry)?);
            }
            cursor = entries.into_iter().last().map(|entry| entry.key);
        }
    }

    async fn commit(&self, fences: Vec<Compare>, ops: Vec<Op>) -> Result<Revision> {
        let txn = self.store.txn(fences, ops, vec![]).await?;
        if !txn.succeeded {
            return Err(changed());
        }
        Ok(txn.revision)
    }
}

fn policy_target(name: &str) -> Result<(ResourceName<'_>, Vec<u8>, &'static str, &'static str)> {
    let target = ResourceName::parse(name).map_err(|_| invalid("Invalid KMS resource name"))?;
    Ok(match target.kind() {
        ResourceKind::KeyRing => (
            target,
            location(RINGS, name),
            "kms:key-rings.get-policy",
            "kms:key-rings.set-policy",
        ),
        ResourceKind::Key => (
            target,
            location(KEYS, name),
            "kms:keys.get-policy",
            "kms:keys.set-policy",
        ),
        _ => return Err(invalid("Resource has no KMS policy")),
    })
}

fn rotation_ops(previous: Option<u64>, key: &Key) -> Result<Vec<Op>> {
    if previous == key.rotate_at {
        return Ok(vec![]);
    }
    let mut ops = Vec::new();
    if let Some(at) = previous {
        ops.push(delete(deadline(ROTATE, at, &key.name)));
    }
    if let Some(at) = key.rotate_at {
        ops.push(put(deadline(ROTATE, at, &key.name), &key.name)?);
    }
    Ok(ops)
}

fn resource(name: &str, kind: ResourceKind) -> Result<ResourceName<'_>> {
    ResourceName::parse(name)
        .ok()
        .filter(|target| target.kind() == kind)
        .ok_or_else(|| invalid("Invalid KMS resource name"))
}

fn version_parts(name: &str) -> Result<(&str, u64)> {
    resource(name, ResourceKind::KeyVersion)?;
    let (key, id) = name.rsplit_once("/versions/").ok_or_else(internal)?;
    Ok((key, parse_version(id).ok_or_else(internal)?))
}

fn version_name(key: &str, id: u64) -> String {
    format!("{key}/versions/{id}")
}

fn version_location(key: &str, id: u64) -> Vec<u8> {
    format!("{VERSIONS}{key}/{id:020}").into_bytes()
}

fn location(prefix: &str, name: &str) -> Vec<u8> {
    format!("{prefix}{name}").into_bytes()
}

fn deadline(prefix: &str, at: u64, name: &str) -> Vec<u8> {
    format!("{prefix}{at:020}/{name}").into_bytes()
}

fn delete(key: Vec<u8>) -> Op {
    Op::Delete { key }
}

fn put(key: Vec<u8>, value: &impl Serialize) -> Result<Op> {
    Ok(Op::Put {
        key,
        value: serde_json::to_vec(value).map_err(|_| internal())?,
        lease: None,
    })
}

fn decode<T: DeserializeOwned>(entry: &KeyValue) -> Result<T> {
    serde_json::from_slice(&entry.value).map_err(|_| internal())
}

fn seconds(now: SystemTime) -> Result<u64> {
    Ok(time_since_epoch(now)?.as_secs())
}

fn time_since_epoch(now: SystemTime) -> Result<Duration> {
    now.duration_since(UNIX_EPOCH).map_err(|_| internal())
}

fn changed() -> ApiError {
    ApiError::Aborted("KMS resource or IAM changed during the request".into())
}

fn invalid(message: &str) -> ApiError {
    ApiError::InvalidArgument(message.into())
}

fn precondition(message: &str) -> ApiError {
    ApiError::FailedPrecondition(message.into())
}

fn internal() -> ApiError {
    ApiError::Internal("KMS operation failed".into())
}

async fn bao<T>(request: impl std::future::Future<Output = cv_bao::Result<T>>) -> Result<T> {
    bao_request(request).await.map_err(bao_error)
}

async fn bao_request<T>(
    request: impl std::future::Future<Output = cv_bao::Result<T>>,
) -> cv_bao::Result<T> {
    tokio::time::timeout(OPENBAO_TIMEOUT, request)
        .await
        .map_err(|_| BaoError::Timeout)?
}

fn bao_error(error: BaoError) -> ApiError {
    let unavailable = || ApiError::Unavailable("OpenBao unavailable. Retry with backoff.".into());
    match error {
        BaoError::Transport | BaoError::Timeout => unavailable(),
        BaoError::Http(status) if status.is_server_error() || status.as_u16() == 429 => {
            unavailable()
        }
        BaoError::BatchItem => invalid("OpenBao rejected the cryptographic input"),
        BaoError::ImportRejected => invalid("OpenBao rejected the wrapped key material"),
        BaoError::Http(status) if status.as_u16() == 400 => {
            invalid("OpenBao rejected the cryptographic input")
        }
        _ => internal(),
    }
}
