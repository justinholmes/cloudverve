//! Persistent storage records and tenant reads.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::SystemTime,
};

use cv_api::{ApiError, Idempotency, MutationPlan, Operations};
use cv_iam::{
    repo::disk_record_key, resource::valid_id, AuthorizationContext, IamRepo, Principal,
    ResourceKind, ResourceName,
};
use cv_meta::{Compare, KeyValue, MetaStore, Op, Revision};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    model::{DiskRecord, NodeBoot, SnapshotRecord},
    placement::{Metric, Placement, Reservation, Usage},
    views::{DiskView, SnapshotView},
};

pub(crate) const RETRIES: usize = 8;
pub(crate) const DISKS: &str = "/storage/disks/";
pub(crate) const SNAPSHOTS: &str = "/storage/snapshots/";

pub struct StorageRepo {
    pub(crate) store: Arc<dyn MetaStore>,
    pub(crate) iam: IamRepo<dyn MetaStore>,
    pub(crate) idempotency: Idempotency<dyn MetaStore>,
    pub(crate) operations: Operations<dyn MetaStore>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VmRecord {
    pub name: String,
    pub uid: Uuid,
    pub region: String,
    pub compute: NodeBoot,
    pub ram_bytes: u64,
    pub vcpus: u64,
    pub disks: Vec<Uuid>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProjectQuota {
    pub disks: u64,
    pub disk_gib: u64,
    pub snapshots: u64,
    pub snapshot_gib: u64,
    pub vms: u64,
}

impl ProjectQuota {
    pub(crate) fn limits(self) -> Usage {
        [
            (Metric::DiskCount, self.disks),
            (Metric::DiskGib, self.disk_gib),
            (Metric::SnapshotCount, self.snapshots),
            (Metric::SnapshotGib, self.snapshot_gib),
            (Metric::VmCount, self.vms),
        ]
        .into()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct DiskState {
    pub active_operation: Option<String>,
    pub attachment_generation: u64,
    pub primary_epoch: u64,
    pub placement: Placement,
    pub held: Reservation,
    pub snapshots: BTreeSet<String>,
    pub repair_operation: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct SnapshotState {
    pub pins: BTreeSet<String>,
    pub held: Reservation,
}

impl StorageRepo {
    pub fn new(store: Arc<dyn MetaStore>) -> StorageRepo {
        Self {
            iam: IamRepo::from_shared(store.clone()),
            idempotency: Idempotency::new(store.clone()),
            operations: Operations::new(store.clone()),
            store,
        }
    }

    /// Configure project quota from the trusted control plane. A lower quota
    /// stops new charges while existing reservations remain accounted for.
    pub async fn set_project_quota(
        &self,
        project: &str,
        quota: ProjectQuota,
    ) -> Result<(), ApiError> {
        let project_name = format!("projects/{project}");
        parse(&project_name, ResourceKind::Project)?;
        let exists = self.iam.project_existence_precondition(project).await?;
        let result = self
            .store
            .txn(vec![exists], vec![put(quota_key(project), &quota)?], vec![])
            .await?;
        if !result.succeeded {
            return Err(conflict());
        }
        Ok(())
    }

    pub async fn get_disk(&self, caller: &Principal, name: &str) -> Result<DiskView, ApiError> {
        let disk = parse(name, ResourceKind::Disk)?;
        for _ in 0..RETRIES {
            let mut draft = Draft::new(&*self.store);
            let result = async {
                self.authorize(&mut draft, caller, disk, "compute:disks.get")
                    .await?;
                let record: DiskRecord = draft.require(&disk_key(disk)?).await?;
                if record.name != disk.as_str() {
                    return Err(internal());
                }
                Ok(DiskView::from_record(&record))
            }
            .await;
            match result {
                Ok(view) if draft.validate().await? => return Ok(view),
                Ok(_) | Err(ApiError::Aborted(_)) => continue,
                Err(error) => return Err(error),
            }
        }
        Err(conflict())
    }

    pub async fn list_disks(
        &self,
        caller: &Principal,
        project: &str,
        zone: &str,
    ) -> Result<Vec<DiskView>, ApiError> {
        if !valid_id(zone) {
            return Err(invalid("Invalid zone"));
        }
        let name = format!("projects/{project}");
        let scope = parse(&name, ResourceKind::Project)?;
        let prefix = format!("{DISKS}{name}/zones/{zone}/disks/");
        for _ in 0..RETRIES {
            let mut draft = Draft::new(&*self.store);
            match self
                .authorize(&mut draft, caller, scope, "compute:disks.list")
                .await
            {
                Err(ApiError::Aborted(_)) => continue,
                result => result?,
            }
            let (records, _) = self.store.range(prefix.as_bytes(), usize::MAX).await?;
            if draft.validate().await? {
                return records
                    .iter()
                    .map(|entry| {
                        let disk: DiskRecord = decode(&entry.value)?;
                        let name = parse(&disk.name, ResourceKind::Disk).map_err(|_| internal())?;
                        if disk_key(name)?.as_bytes() != entry.key {
                            return Err(internal());
                        }
                        Ok(DiskView::from_record(&disk))
                    })
                    .collect();
            }
        }
        Err(conflict())
    }

    pub async fn get_snapshot(
        &self,
        caller: &Principal,
        name: &str,
    ) -> Result<SnapshotView, ApiError> {
        let snapshot = parse(name, ResourceKind::DiskSnapshot)?;
        self.snapshot_views(caller, snapshot_parent(snapshot), Some(name))
            .await?
            .pop()
            .ok_or_else(not_found)
    }

    pub async fn list_snapshots(
        &self,
        caller: &Principal,
        disk: &str,
    ) -> Result<Vec<SnapshotView>, ApiError> {
        self.snapshot_views(caller, parse(disk, ResourceKind::Disk)?, None)
            .await
    }

    async fn snapshot_views(
        &self,
        caller: &Principal,
        disk: ResourceName<'_>,
        snapshot: Option<&str>,
    ) -> Result<Vec<SnapshotView>, ApiError> {
        for _ in 0..RETRIES {
            let mut draft = Draft::new(&*self.store);
            let permission = if snapshot.is_some() {
                "compute:disks.get-snapshot"
            } else {
                "compute:disks.list-snapshots"
            };
            let result = async {
                self.authorize(&mut draft, caller, disk, permission)
                    .await
                    .map_err(|error| match error {
                        ApiError::PermissionDenied(_) => ApiError::hidden_storage_denial(),
                        ApiError::NotFound(_) => not_found(),
                        other => other,
                    })?;
                let parent: DiskRecord = draft.require(&disk_key(disk)?).await?;
                if parent.name != disk.as_str() {
                    return Err(internal());
                }
                let snapshots: Vec<SnapshotRecord> = if let Some(name) = snapshot {
                    vec![draft.require(&snapshot_key(name)).await?]
                } else {
                    let prefix = format!("{SNAPSHOTS}{}/snapshots/", disk.as_str());
                    let (entries, _) = self.store.range(prefix.as_bytes(), usize::MAX).await?;
                    entries
                        .iter()
                        .map(|entry| decode(&entry.value))
                        .collect::<Result<_, _>>()?
                };
                Ok(snapshots
                    .iter()
                    .filter(|record| {
                        record.disk_uid == parent.uid
                            && parse(&record.name, ResourceKind::DiskSnapshot)
                                .is_ok_and(|name| snapshot_parent(name) == disk)
                            && snapshot.is_none_or(|name| record.name == name)
                    })
                    .map(SnapshotView::from_record)
                    .collect())
            }
            .await;
            match result {
                Ok(views) if draft.validate().await? => return Ok(views),
                Ok(_) | Err(ApiError::Aborted(_)) => continue,
                Err(error) => return Err(error),
            }
        }
        Err(conflict())
    }

    pub(crate) async fn authorize(
        &self,
        draft: &mut Draft<'_>,
        caller: &Principal,
        target: ResourceName<'_>,
        permission: &str,
    ) -> Result<(), ApiError> {
        let (grants, compares) = self
            .iam
            .authorize(caller, target, &[permission], AuthorizationContext::None)
            .await?;
        if !grants.contains(permission) {
            return Err(denied());
        }
        draft.compares.extend(compares);
        if let Some(project) = target.project() {
            draft
                .compares
                .push(self.iam.project_existence_precondition(project).await?);
        }
        Ok(())
    }

    pub(crate) async fn quota(
        &self,
        draft: &mut Draft<'_>,
        project: &str,
        usage: Usage,
        previous: &Reservation,
    ) -> Result<Reservation, ApiError> {
        let quota: ProjectQuota = draft
            .read(&quota_key(project))
            .await?
            .ok_or_else(capacity)?;
        let key = format!("/storage/budgets/quota/{project}");
        let mut charge = Reservation::default();
        charge.charge(key.clone(), usage);
        crate::placement::check_limits(draft, &charge, &key, previous, quota.limits()).await?;
        Ok(charge)
    }
}

#[derive(Clone)]
pub(crate) struct Draft<'a> {
    store: &'a dyn MetaStore,
    reads: BTreeMap<String, Option<KeyValue>>,
    writes: BTreeMap<String, Option<Vec<u8>>>,
    pub(crate) compares: Vec<Compare>,
    pub(crate) ops: Vec<Op>,
}

impl<'a> Draft<'a> {
    pub(crate) fn new(store: &'a dyn MetaStore) -> Self {
        Self {
            store,
            reads: BTreeMap::new(),
            writes: BTreeMap::new(),
            compares: Vec::new(),
            ops: Vec::new(),
        }
    }

    pub(crate) async fn entry(&mut self, key: &str) -> Result<Option<&KeyValue>, ApiError> {
        if !self.reads.contains_key(key) {
            self.reads
                .insert(key.into(), self.store.get(key.as_bytes()).await?);
        }
        Ok(self.reads[key].as_ref())
    }

    pub(crate) async fn read<T: DeserializeOwned>(
        &mut self,
        key: &str,
    ) -> Result<Option<T>, ApiError> {
        if let Some(value) = self.writes.get(key) {
            return value.as_deref().map(decode).transpose();
        }
        self.entry(key)
            .await?
            .map(|entry| decode(&entry.value))
            .transpose()
    }

    pub(crate) async fn require<T: DeserializeOwned>(&mut self, key: &str) -> Result<T, ApiError> {
        self.read(key).await?.ok_or_else(not_found)
    }

    pub(crate) fn put(&mut self, key: &str, value: &impl Serialize) -> Result<(), ApiError> {
        self.writes.insert(key.into(), Some(encode(value)?));
        Ok(())
    }

    pub(crate) fn delete(&mut self, key: &str) {
        self.writes.insert(key.into(), None);
    }

    fn fenced(&self) -> Vec<Compare> {
        let mut compares = self.compares.clone();
        for (key, entry) in &self.reads {
            let compare = match entry {
                Some(entry) => Compare::ModRevision(entry.key.clone(), entry.mod_revision),
                None => Compare::Missing(key.as_bytes().to_vec()),
            };
            if !compares.contains(&compare) {
                compares.push(compare);
            }
        }
        compares
    }

    pub(crate) async fn validate(&self) -> Result<bool, ApiError> {
        Ok(self
            .store
            .txn(self.fenced(), vec![], vec![])
            .await?
            .succeeded)
    }

    pub(crate) fn finish<T>(mut self, mut plan: MutationPlan<T>) -> MutationPlan<T> {
        plan.compares.extend(self.fenced());
        plan.ops.append(&mut self.ops);
        plan.ops
            .extend(self.writes.into_iter().map(|(key, value)| match value {
                Some(value) => Op::Put {
                    key: key.into_bytes(),
                    value,
                    lease: None,
                },
                None => Op::Delete {
                    key: key.into_bytes(),
                },
            }));
        plan
    }
}

pub(crate) fn parse(name: &str, kind: ResourceKind) -> Result<ResourceName<'_>, ApiError> {
    ResourceName::parse(name)
        .ok()
        .filter(|resource| resource.kind() == kind)
        .ok_or_else(|| invalid("Invalid storage resource name"))
}

pub(crate) fn snapshot_parent(snapshot: ResourceName<'_>) -> ResourceName<'_> {
    snapshot.parent_disk().expect("canonical snapshot parent")
}

pub(crate) fn project(resource: ResourceName<'_>) -> &str {
    resource.project().expect("storage resource has a project")
}

pub(crate) fn project_scope(resource: ResourceName<'_>) -> ResourceName<'_> {
    resource
        .policy_ancestors()
        .next()
        .expect("storage resource has a project scope")
}

pub(crate) fn zone(resource: ResourceName<'_>) -> &str {
    resource
        .as_str()
        .split('/')
        .nth(3)
        .expect("zonal storage resource")
}

pub(crate) fn same_scope(left: ResourceName<'_>, right: ResourceName<'_>) -> Result<(), ApiError> {
    if project(left) != project(right) || zone(left) != zone(right) {
        return Err(denied());
    }
    Ok(())
}

pub(crate) fn disk_key(resource: ResourceName<'_>) -> Result<String, ApiError> {
    String::from_utf8(disk_record_key(resource)?).map_err(|_| internal())
}

pub(crate) fn snapshot_key(name: &str) -> String {
    format!("{SNAPSHOTS}{name}")
}

pub(crate) fn disk_state_key(uid: Uuid) -> String {
    format!("/storage/disk-state/{uid}")
}

pub(crate) fn snapshot_state_key(uid: Uuid) -> String {
    format!("/storage/snapshot-state/{uid}")
}

pub(crate) fn vm_key(name: &str) -> String {
    format!("/storage/vms/{name}")
}

pub(crate) fn vm_uid_key(uid: Uuid) -> String {
    format!("/storage/vm-uids/{uid}")
}

pub(crate) fn vm_reservation_key(uid: Uuid) -> String {
    format!("/storage/vm-reservations/{uid}")
}

fn quota_key(project: &str) -> String {
    format!("/storage/quotas/{project}")
}

pub(crate) fn revision(entry: Option<&KeyValue>) -> Revision {
    entry.map_or(0, |entry| entry.mod_revision)
}

pub(crate) fn encode(value: &impl Serialize) -> Result<Vec<u8>, ApiError> {
    serde_json::to_vec(value).map_err(|_| internal())
}

pub(crate) fn decode<T: DeserializeOwned>(value: &[u8]) -> Result<T, ApiError> {
    serde_json::from_slice(value).map_err(|_| internal())
}

pub(crate) fn put(key: String, value: &impl Serialize) -> Result<Op, ApiError> {
    Ok(Op::Put {
        key: key.into_bytes(),
        value: encode(value)?,
        lease: None,
    })
}

pub(crate) fn unix_ms() -> Result<u64, ApiError> {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| internal())?
        .as_millis()
        .try_into()
        .map_err(|_| internal())
}

pub(crate) fn capacity() -> ApiError {
    ApiError::InsufficientCapacity("Insufficient qualified capacity".into())
}

pub(crate) fn conflict() -> ApiError {
    ApiError::Aborted("Storage state changed during planning".into())
}

pub(crate) fn denied() -> ApiError {
    ApiError::PermissionDenied("Permission denied".into())
}

pub(crate) fn internal() -> ApiError {
    ApiError::Internal("Invalid storage metadata".into())
}

pub(crate) fn invalid(message: &str) -> ApiError {
    ApiError::InvalidArgument(message.into())
}

pub(crate) fn precondition(message: &str) -> ApiError {
    ApiError::FailedPrecondition(message.into())
}

pub(crate) fn not_found() -> ApiError {
    ApiError::storage_not_found()
}

pub(crate) fn exists() -> ApiError {
    ApiError::AlreadyExists("Storage resource already exists".into())
}

pub(crate) fn hide_resource_denial(error: ApiError) -> ApiError {
    match error {
        ApiError::NotFound(_) | ApiError::PermissionDenied(_) => not_found(),
        other => other,
    }
}
