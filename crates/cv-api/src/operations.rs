//! Operations are stored by canonical resource name.

mod restore;
pub use restore::{firewall_restore_batches, is_api_restore_key};

use std::{
    collections::BTreeSet,
    sync::Arc,
    time::{Duration, SystemTime},
};

use cv_iam::{ResourceKind, ResourceName, ORGANIZATION_ROOT};
use cv_meta::{Compare, KeyValue, MetaStore, Op};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::{
    expiry::{deadline, index_key, index_put, put, unix_ms, OPERATION_PREFIX},
    ApiError, ErrorDetail, MutationPlan,
};

const DEFAULT_RETENTION: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// A long-running mutation and its current state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Operation {
    pub name: String,
    pub state: OperationState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorDetail>,
    #[serde(
        default,
        deserialize_with = "optional_json",
        skip_serializing_if = "Option::is_none"
    )]
    pub response: Option<Value>,
    #[serde(
        default,
        deserialize_with = "optional_json",
        skip_serializing_if = "Option::is_none"
    )]
    pub metadata: Option<Value>,
}

impl Operation {
    /// Publish only fields derived from the canonical, committed storage target.
    pub fn storage_view(self, target: &str) -> Result<Self, ApiError> {
        let name = ResourceName::parse(&self.name).map_err(|_| not_found())?;
        let target_name = ResourceName::parse(target).map_err(|_| not_found())?;
        if name.kind() != ResourceKind::Operation
            || name.project() != target_name.project()
            || !matches!(
                target_name.kind(),
                ResourceKind::Disk | ResourceKind::DiskSnapshot | ResourceKind::Vm
            )
        {
            return Err(not_found());
        }
        let response = (self.is_done() && self.error.is_none() && self.response.is_some())
            .then(|| serde_json::json!({"target": target}));
        let error = self.error.map(|error| {
            let message = "Storage operation failed".into();
            match error.status.as_str() {
                "FAILED_PRECONDITION" => ApiError::FailedPrecondition(message),
                "PERMISSION_DENIED" => ApiError::PermissionDenied(message),
                "UNAVAILABLE" => ApiError::Unavailable(message),
                "RESOURCE_EXHAUSTED"
                    if error.reason == Some(crate::error::ErrorReason::InsufficientCapacity) =>
                {
                    ApiError::InsufficientCapacity(message)
                }
                _ => ApiError::Internal(message),
            }
            .detail()
        });
        Ok(Self {
            name: self.name,
            state: self.state,
            error,
            response,
            metadata: Some(serde_json::json!({"target": target})),
        })
    }

    pub fn is_done(&self) -> bool {
        self.state == OperationState::Done
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OperationState {
    Pending,
    Running,
    Done,
}

/// Firewall mutation kinds whose submitters can receive conditional read access.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FirewallMutationKind {
    Create,
    Update,
    Delete,
}

/// Stored firewall operation context. Set `submitter` from the verified
/// caller's `cv_iam::Principal::stable_identity()`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperationAccess {
    pub target: String,
    pub submitter: String,
    pub firewall_mutation: FirewallMutationKind,
}

/// Identity used to authorize delegation for an already committed firewall mutation.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct FirewallOperationOrigin {
    pub resource_uid: Uuid,
    pub credential_epoch: u64,
}

fn optional_json<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

/// The state to write when updating an operation.
pub enum OperationUpdate {
    Pending,
    Running,
    Succeeded(Value),
    Failed(ApiError),
}

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
pub(crate) struct PendingWork {
    pub submitted_at_ms: u64,
    pub retry_at_ms: u64,
    attempts: u32,
}

impl PendingWork {
    #[cfg(feature = "iam")]
    fn new(now_ms: u64) -> Self {
        Self {
            submitted_at_ms: now_ms,
            ..Self::default()
        }
    }

    #[cfg(feature = "iam")]
    fn back_off(&mut self, now_ms: u64) {
        let seconds = (1_u64 << self.attempts.min(9)).min(300);
        self.attempts = self.attempts.saturating_add(1);
        self.retry_at_ms = now_ms.saturating_add(seconds * 1000);
    }
}

#[derive(Serialize, Deserialize)]
struct OperationRecord {
    #[serde(flatten)]
    operation: Operation,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    submitter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    firewall_mutation: Option<FirewallMutationKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    firewall_origin: Option<FirewallOperationOrigin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_work: Option<PendingWork>,
    #[serde(default)]
    replay_until_ms: u64,
    #[serde(default)]
    expires_at_ms: Option<u64>,
}

impl OperationRecord {
    fn decode(value: &[u8]) -> Result<Self, ApiError> {
        serde_json::from_slice(value)
            .map_err(|_| ApiError::Internal("Invalid stored operation".into()))
    }

    fn encode(&self) -> Result<Vec<u8>, ApiError> {
        serde_json::to_vec(self).map_err(|_| ApiError::Internal("Cannot encode operation".into()))
    }
}

pub struct Operations<S: ?Sized> {
    store: Arc<S>,
    retention: Duration,
}

impl<S: ?Sized> Clone for Operations<S> {
    fn clone(&self) -> Self {
        Self {
            store: self.store.clone(),
            retention: self.retention,
        }
    }
}

impl<S: MetaStore + ?Sized> Operations<S> {
    pub fn new(store: Arc<S>) -> Self {
        Self::with_retention(store, DEFAULT_RETENTION)
    }

    /// Configures how long a terminal operation stays available, subject to its replay deadlines.
    pub fn with_retention(store: Arc<S>, retention: Duration) -> Self {
        Self { store, retention }
    }

    /// Plans a pending operation under the canonical target's parent project.
    /// Pass this plan to `Idempotency::execute` so the operation is durable before any worker starts.
    ///
    /// The pending record is the durable outbox for the work. Workers must resume
    /// pending operations after restart and deduplicate external effects downstream
    /// using the operation name and, for multi-step work, a stable step ID.
    pub fn plan_create(
        &self,
        target: &str,
        metadata: Option<Value>,
    ) -> Result<MutationPlan<Operation>, ApiError> {
        let project = target_project(target).ok_or_else(|| {
            ApiError::InvalidArgument("Operation target must belong to a project".into())
        })?;
        self.plan_create_at(
            &format!("projects/{project}"),
            target,
            metadata,
            None,
            None,
            None,
        )
    }

    /// Plans a pending firewall mutation with conditional access for its submitter.
    pub fn plan_create_firewall(
        &self,
        access: OperationAccess,
        metadata: Option<Value>,
    ) -> Result<MutationPlan<Operation>, ApiError> {
        self.plan_firewall_record(access, None, metadata)
    }

    pub fn plan_create_firewall_with_origin(
        &self,
        access: OperationAccess,
        origin: FirewallOperationOrigin,
        metadata: Option<Value>,
    ) -> Result<MutationPlan<Operation>, ApiError> {
        if origin.resource_uid.is_nil() {
            return Err(ApiError::InvalidArgument(
                "Missing firewall resource UID".into(),
            ));
        }
        self.plan_firewall_record(access, Some(origin), metadata)
    }

    fn plan_firewall_record(
        &self,
        access: OperationAccess,
        origin: Option<FirewallOperationOrigin>,
        metadata: Option<Value>,
    ) -> Result<MutationPlan<Operation>, ApiError> {
        let target = ResourceName::parse(&access.target)
            .ok()
            .filter(|target| target.kind() == ResourceKind::Firewall)
            .ok_or_else(|| ApiError::InvalidArgument("Invalid firewall operation target".into()))?;
        if access.submitter.is_empty() {
            return Err(ApiError::InvalidArgument(
                "Missing operation submitter".into(),
            ));
        }
        let project = target.project().expect("firewalls belong to a project");
        self.plan_create_at(
            &format!("projects/{project}"),
            target.as_str(),
            metadata,
            Some(access.submitter),
            Some(access.firewall_mutation),
            origin,
        )
    }

    #[cfg(feature = "iam")]
    pub(crate) fn plan_create_organization(
        &self,
        metadata: Option<Value>,
        submitter: String,
    ) -> Result<MutationPlan<Operation>, ApiError> {
        self.plan_create_at(
            ORGANIZATION_ROOT,
            ORGANIZATION_ROOT,
            metadata,
            Some(submitter),
            None,
            None,
        )
    }

    fn plan_create_at(
        &self,
        parent: &str,
        target: &str,
        metadata: Option<Value>,
        submitter: Option<String>,
        firewall_mutation: Option<FirewallMutationKind>,
        firewall_origin: Option<FirewallOperationOrigin>,
    ) -> Result<MutationPlan<Operation>, ApiError> {
        let random = Uuid::new_v4();
        // A custom UUID distinguishes the firewall lookup contract even after
        // the operation expires. The canonical project operation path is the same.
        let id = if firewall_origin.is_some() {
            uuid::Builder::from_custom_bytes(*random.as_bytes()).into_uuid()
        } else {
            random
        };
        let operation = Operation {
            name: format!("{parent}/operations/{id}"),
            state: OperationState::Pending,
            error: None,
            response: None,
            metadata,
        };
        let key = operation_key(&operation.name)?;
        let pending_work = (parent == ORGANIZATION_ROOT && submitter.is_some())
            .then(|| {
                unix_ms(SystemTime::now()).map(|submitted_at_ms| PendingWork {
                    submitted_at_ms,
                    ..PendingWork::default()
                })
            })
            .transpose()?;
        let record = OperationRecord {
            operation: operation.clone(),
            pending_work,
            target: Some(target.into()),
            submitter,
            firewall_mutation,
            firewall_origin,
            replay_until_ms: 0,
            expires_at_ms: None,
        };
        Ok(MutationPlan {
            compares: vec![Compare::Missing(key.clone())],
            ops: vec![put(key, record.encode()?)],
            result: operation,
        })
    }

    /// Plans a replay result pointing to an existing operation. The operation's
    /// revision and retention are updated atomically with the new replay record.
    pub async fn plan_reference(&self, name: &str) -> Result<MutationPlan<Operation>, ApiError> {
        let key = operation_key(name)?;
        let (record, entry) = self.read(&key).await?;
        Ok(MutationPlan {
            compares: vec![
                Compare::ModRevision(key.clone(), entry.mod_revision),
                Compare::Value(key.clone(), entry.value.clone()),
            ],
            ops: vec![put(key, entry.value)],
            result: record.operation,
        })
    }

    /// Creates a standalone pending operation.
    pub async fn create(
        &self,
        target: &str,
        metadata: Option<Value>,
    ) -> Result<Operation, ApiError> {
        let plan = self.plan_create(target, metadata)?;
        let committed = self.store.txn(plan.compares, plan.ops, vec![]).await?;
        committed
            .succeeded
            .then_some(plan.result)
            .ok_or_else(|| ApiError::AlreadyExists("Operation already exists".into()))
    }

    /// Advances the operation and indexes retention when it becomes terminal.
    /// Pending operations remain durable for worker recovery.
    pub async fn update(
        &self,
        name: &str,
        metadata: Option<Value>,
        update: OperationUpdate,
    ) -> Result<Operation, ApiError> {
        let plan = self.plan_update(name, metadata, update).await?;
        if plan.ops.is_empty() {
            return Ok(plan.result);
        }
        self.store
            .txn(plan.compares, plan.ops, vec![])
            .await?
            .succeeded
            .then_some(plan.result)
            .ok_or_else(|| ApiError::Aborted("Operation changed during update".into()))
    }

    /// Plan an operation transition to commit with its effects and the worker's lease fence.
    pub async fn plan_update(
        &self,
        name: &str,
        metadata: Option<Value>,
        update: OperationUpdate,
    ) -> Result<MutationPlan<Operation>, ApiError> {
        let key = operation_key(name)?;
        let (mut record, entry) = self.read(&key).await?;
        let (state, error, response) = match update {
            OperationUpdate::Pending => (OperationState::Pending, None, None),
            OperationUpdate::Running => (OperationState::Running, None, None),
            OperationUpdate::Succeeded(response) => (OperationState::Done, None, Some(response)),
            OperationUpdate::Failed(error) => (OperationState::Done, Some(error.detail()), None),
        };
        let operation = Operation {
            name: record.operation.name.clone(),
            state,
            error,
            response,
            metadata,
        };
        let compares = vec![Compare::ModRevision(key.clone(), entry.mod_revision)];
        if operation == record.operation {
            return Ok(MutationPlan {
                compares,
                ops: vec![],
                result: operation,
            });
        }
        if record.operation.is_done() {
            return Err(ApiError::Aborted("Operation is already complete".into()));
        }
        record.operation = operation.clone();
        let mut ops = Vec::new();
        if operation.is_done() {
            record.pending_work = None;
            let expires = deadline(SystemTime::now(), self.retention)?.max(record.replay_until_ms);
            record.expires_at_ms = Some(expires);
            ops.push(index_put(expires, &key)?);
        }
        ops.push(put(key.clone(), record.encode()?));
        Ok(MutationPlan {
            compares,
            ops,
            result: operation,
        })
    }

    pub async fn get(&self, name: &str) -> Result<Operation, ApiError> {
        let (operation, _) = self.get_with_target(name).await?;
        Ok(operation)
    }

    pub async fn get_with_target(
        &self,
        name: &str,
    ) -> Result<(Operation, Option<String>), ApiError> {
        let (record, _) = self.read(&operation_key(name)?).await?;
        Ok((record.operation, record.target))
    }

    pub async fn get_with_firewall_access(
        &self,
        name: &str,
    ) -> Result<
        (
            Operation,
            Option<OperationAccess>,
            Option<FirewallOperationOrigin>,
        ),
        ApiError,
    > {
        let (record, _) = self.read(&operation_key(name)?).await?;
        let access = match (record.target, record.submitter, record.firewall_mutation) {
            (Some(target), Some(submitter), Some(firewall_mutation)) => Some(OperationAccess {
                target,
                submitter,
                firewall_mutation,
            }),
            _ => None,
        };
        Ok((record.operation, access, record.firewall_origin))
    }

    #[cfg(feature = "iam")]
    pub(crate) async fn get_with_submitter(
        &self,
        name: &str,
    ) -> Result<(Operation, Option<String>), ApiError> {
        let (record, _) = self.read(&operation_key(name)?).await?;
        Ok((record.operation, record.submitter))
    }

    #[cfg(feature = "iam")]
    pub(crate) async fn work_state(
        &self,
        name: &str,
    ) -> Result<(Operation, Option<PendingWork>), ApiError> {
        let (record, _) = self.read(&operation_key(name)?).await?;
        Ok((record.operation, record.pending_work))
    }

    #[cfg(feature = "iam")]
    pub(crate) async fn plan_retry(
        &self,
        name: &str,
        now_ms: u64,
    ) -> Result<Option<MutationPlan<()>>, ApiError> {
        let key = operation_key(name)?;
        let (mut record, entry) = self.read(&key).await?;
        if record.operation.is_done() {
            return Ok(None);
        }
        record.operation.state = OperationState::Pending;
        record
            .pending_work
            .get_or_insert_with(|| PendingWork::new(now_ms))
            .back_off(now_ms);
        Ok(Some(MutationPlan {
            compares: vec![Compare::ModRevision(key.clone(), entry.mod_revision)],
            ops: vec![put(key, record.encode()?)],
            result: (),
        }))
    }

    async fn read(&self, key: &[u8]) -> Result<(OperationRecord, KeyValue), ApiError> {
        let entry = self.store.get(key).await?.ok_or_else(not_found)?;
        let record = OperationRecord::decode(&entry.value)?;
        if let Some(expires) = record.expires_at_ms {
            if expires <= unix_ms(SystemTime::now())? {
                return Err(not_found());
            }
        }
        Ok((record, entry))
    }
}

pub(crate) fn retain_for_replay<T>(
    plan: &mut MutationPlan<T>,
    target: &str,
    replay_until_ms: u64,
) -> Result<(), ApiError> {
    let mut seen = BTreeSet::new();
    let mut indexes = Vec::new();
    for op in &mut plan.ops {
        let Op::Put { key, value, lease } = op else {
            continue;
        };
        if !key.starts_with(OPERATION_PREFIX) {
            continue;
        }
        let record = OperationRecord::decode(value)?;
        let create = plan
            .compares
            .iter()
            .any(|compare| matches!(compare, Compare::Missing(expected) if expected == key));
        let reference = plan.compares.iter().any(|compare| matches!(compare, Compare::Value(expected, contents) if expected == key && contents == value))
            && plan.compares.iter().any(|compare| matches!(compare, Compare::ModRevision(expected, _) if expected == key));
        let parent_matches = if ResourceName::parse(&record.operation.name)
            .is_ok_and(|name| name.kind() == ResourceKind::OrgOperation)
        {
            target == ORGANIZATION_ROOT
                && record
                    .submitter
                    .as_ref()
                    .is_some_and(|caller| !caller.is_empty())
        } else {
            target_project(&record.operation.name) == target_project(target)
        };
        if lease.is_some()
            || !seen.insert(key.clone())
            || operation_key(&record.operation.name)? != *key
            || record.target.as_deref() != Some(target)
            || !parent_matches
            || !(reference
                || create && !record.operation.is_done() && record.expires_at_ms.is_none())
        {
            return Err(ApiError::InvalidArgument(
                "Invalid operation mutation plan".into(),
            ));
        }
        let mut record = record;
        record.replay_until_ms = record.replay_until_ms.max(replay_until_ms);
        if let Some(previous) = record.expires_at_ms {
            let expires = previous.max(replay_until_ms);
            if expires != previous {
                indexes.push(Op::Delete {
                    key: index_key(previous, key)?,
                });
            }
            indexes.push(index_put(expires, key)?);
            record.expires_at_ms = Some(expires);
        }
        *value = record.encode()?;
    }
    plan.ops.extend(indexes);
    Ok(())
}

pub(crate) fn not_found() -> ApiError {
    ApiError::NotFound("Operation not found".into())
}

pub(crate) fn originated_firewall_id(id: &str) -> bool {
    id.parse::<Uuid>()
        .is_ok_and(|id| id.get_version() == Some(uuid::Version::Custom))
}

fn operation_key(name: &str) -> Result<Vec<u8>, ApiError> {
    let invalid = || ApiError::InvalidArgument("Invalid operation name".into());
    let name = ResourceName::parse(name).map_err(|_| invalid())?;
    if !matches!(
        name.kind(),
        ResourceKind::Operation | ResourceKind::OrgOperation
    ) {
        return Err(invalid());
    }
    Ok(format!("/api/operations/{}", name.as_str()).into_bytes())
}

fn target_project(target: &str) -> Option<&str> {
    ResourceName::parse(target).ok()?.project()
}
