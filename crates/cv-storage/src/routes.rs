//! Authenticated tenant block storage routes.

use std::sync::Arc;

use axum::{
    extract::{rejection::JsonRejection, Path, State},
    http::StatusCode,
    middleware,
    routing::get,
    Extension, Json, Router,
};
use cv_api::{
    auth::{authenticate, invalid_bearer},
    ApiError, AuthenticatedPrincipal, CanonicalRequest, IdemScope, MutationPlan, Operation,
    TokenVerifier,
};
use cv_iam::{IamMutation, Policy, Principal, ResourceKind};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::{
    admission::CreateDisk,
    operation::{journal_key, stage_audit, Journal, MutationKind, ADMITTED_STEP},
    repo::{
        conflict, disk_key, hide_resource_denial, invalid, not_found, parse, project_scope,
        same_scope, snapshot_key, snapshot_parent, vm_key, vm_uid_key, Draft, RETRIES,
    },
    views::{DiskView, SnapshotView},
    AdmissionChecks, MutationRequest, StorageMutation, StorageRepo,
};

const DISKS: &str = "/v1/projects/{project}/zones/{zone}/disks";
const DISK: &str = "/v1/projects/{project}/zones/{zone}/disks/{disk}";
const SNAPSHOTS: &str = "/v1/projects/{project}/zones/{zone}/disks/{disk}/snapshots";
const SNAPSHOT: &str = "/v1/projects/{project}/zones/{zone}/disks/{disk}/snapshots/{snapshot}";

#[derive(Clone)]
struct Routes {
    storage: Arc<StorageRepo>,
    checks: Arc<dyn AdmissionChecks>,
}

pub fn router(
    storage: Arc<StorageRepo>,
    checks: Arc<dyn AdmissionChecks>,
    verifier: Arc<dyn TokenVerifier>,
) -> Router {
    Router::new()
        .route(DISKS, get(list_disks).post(create_disk))
        .route(DISK, get(get_disk).post(disk_action).delete(delete_disk))
        .route(SNAPSHOTS, get(list_snapshots).post(create_snapshot))
        .route(SNAPSHOT, get(get_snapshot).delete(delete_snapshot))
        .route_layer(middleware::from_fn_with_state(verifier, authenticate))
        .with_state(Routes { storage, checks })
}

#[derive(Deserialize)]
struct ZonePath {
    project: String,
    zone: String,
}

#[derive(Deserialize)]
struct DiskPath {
    #[serde(flatten)]
    zone: ZonePath,
    disk: String,
}

impl ZonePath {
    fn disk(&self, disk: &str) -> Result<String, ApiError> {
        let name = format!("projects/{}/zones/{}/disks/{disk}", self.project, self.zone);
        parse(&name, ResourceKind::Disk)?;
        Ok(name)
    }
}

impl DiskPath {
    fn name(&self) -> Result<String, ApiError> {
        self.zone.disk(&self.disk)
    }

    fn snapshot(&self, snapshot: &str) -> Result<String, ApiError> {
        let name = format!("{}/snapshots/{snapshot}", self.name()?);
        parse(&name, ResourceKind::DiskSnapshot)?;
        Ok(name)
    }
}

#[derive(Deserialize)]
struct SnapshotPath {
    #[serde(flatten)]
    disk: DiskPath,
    snapshot: String,
}

#[derive(Deserialize)]
struct CreateRequest {
    request_id: Uuid,
    disk_id: String,
    disk: CreateDisk,
    source_snapshot: Option<String>,
}

#[derive(Deserialize)]
struct CreateSnapshot {
    request_id: Uuid,
    snapshot_id: String,
}

#[derive(Deserialize)]
struct RequestId {
    request_id: Uuid,
}

#[derive(Deserialize)]
struct SetPolicy {
    request_id: Uuid,
    policy: Policy,
}

#[derive(Deserialize)]
struct DiskMutation {
    request_id: Uuid,
    #[serde(flatten)]
    mutation: StorageMutation,
}

fn caller(principal: AuthenticatedPrincipal) -> Result<Principal, ApiError> {
    principal.as_iam_principal().ok_or_else(invalid_bearer)
}

fn body<T>(input: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    input
        .map(|Json(value)| value)
        .map_err(|_| invalid("Invalid storage request body"))
}

async fn list_disks(
    State(state): State<Routes>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    Path(path): Path<ZonePath>,
) -> Result<Json<Vec<DiskView>>, ApiError> {
    state
        .storage
        .list_disks(&caller(principal)?, &path.project, &path.zone)
        .await
        .map(Json)
        .map_err(hide_resource_denial)
}

async fn get_disk(
    State(state): State<Routes>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    Path(path): Path<DiskPath>,
) -> Result<Json<DiskView>, ApiError> {
    state
        .storage
        .get_disk(&caller(principal)?, &path.name()?)
        .await
        .map(Json)
        .map_err(hide_resource_denial)
}

async fn list_snapshots(
    State(state): State<Routes>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    Path(path): Path<DiskPath>,
) -> Result<Json<Vec<SnapshotView>>, ApiError> {
    state
        .storage
        .list_snapshots(&caller(principal)?, &path.name()?)
        .await
        .map(Json)
}

async fn get_snapshot(
    State(state): State<Routes>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    Path(path): Path<SnapshotPath>,
) -> Result<Json<SnapshotView>, ApiError> {
    state
        .storage
        .get_snapshot(&caller(principal)?, &path.disk.snapshot(&path.snapshot)?)
        .await
        .map(Json)
}

async fn create_disk(
    State(state): State<Routes>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    Path(path): Path<ZonePath>,
    input: Result<Json<CreateRequest>, JsonRejection>,
) -> MutationResponse {
    let input = body(input)?;
    let mutation = match input.source_snapshot {
        Some(source) => StorageMutation::Clone {
            source,
            disk: input.disk,
        },
        None => StorageMutation::Create { disk: input.disk },
    };
    state
        .mutate(
            principal,
            path.disk(&input.disk_id)?,
            input.request_id,
            mutation,
        )
        .await
}

async fn delete_disk(
    State(state): State<Routes>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    Path(path): Path<DiskPath>,
    input: Result<Json<RequestId>, JsonRejection>,
) -> MutationResponse {
    state
        .mutate(
            principal,
            path.name()?,
            body(input)?.request_id,
            StorageMutation::Delete,
        )
        .await
}

async fn create_snapshot(
    State(state): State<Routes>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    Path(path): Path<DiskPath>,
    input: Result<Json<CreateSnapshot>, JsonRejection>,
) -> MutationResponse {
    let input = body(input)?;
    state
        .mutate(
            principal,
            path.snapshot(&input.snapshot_id)?,
            input.request_id,
            StorageMutation::CreateSnapshot,
        )
        .await
}

async fn delete_snapshot(
    State(state): State<Routes>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    Path(path): Path<SnapshotPath>,
    input: Result<Json<RequestId>, JsonRejection>,
) -> MutationResponse {
    state
        .mutate(
            principal,
            path.disk.snapshot(&path.snapshot)?,
            body(input)?.request_id,
            StorageMutation::DeleteSnapshot,
        )
        .await
}

async fn disk_action(
    State(state): State<Routes>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    Path(mut path): Path<DiskPath>,
    request: axum::extract::Request,
) -> Result<axum::response::Response, ApiError> {
    use axum::{extract::FromRequest, response::IntoResponse};

    let (disk, action) = path.disk.split_once(':').ok_or_else(not_found)?;
    match action.to_owned().as_str() {
        "get-policy" => {
            path.disk = disk.to_owned();
            let policy = state
                .storage
                .disk_policy(&caller(principal)?, &path.name()?, None)
                .await?;
            Ok(Json(policy).into_response())
        }
        "set-policy" => {
            path.disk = disk.to_owned();
            let input = body(Json::<SetPolicy>::from_request(request, &()).await)?;
            let policy = state
                .storage
                .disk_policy(&caller(principal)?, &path.name()?, Some(input))
                .await?;
            Ok(Json(policy).into_response())
        }
        action @ ("attach" | "detach" | "transfer" | "grow" | "performance") => {
            path.disk = disk.to_owned();
            let input = body(Json::<DiskMutation>::from_request(request, &()).await)?;
            if !matches!(
                (input.mutation.kind(), action),
                (MutationKind::Attach, "attach")
                    | (MutationKind::Detach, "detach")
                    | (MutationKind::Transfer, "transfer")
                    | (MutationKind::Grow, "grow")
                    | (MutationKind::Performance, "performance")
            ) {
                return Err(invalid("Storage action and request body differ"));
            }
            Ok(state
                .mutate(principal, path.name()?, input.request_id, input.mutation)
                .await?
                .into_response())
        }
        _ => Err(not_found()),
    }
}

type MutationResponse = Result<(StatusCode, Json<Operation>), ApiError>;

impl Routes {
    async fn mutate(
        &self,
        principal: AuthenticatedPrincipal,
        target: String,
        request_id: Uuid,
        mutation: StorageMutation,
    ) -> MutationResponse {
        let caller = caller(principal)?;
        let request = MutationRequest {
            request_id,
            target,
            mutation,
        };
        let operation = self
            .storage
            .admit_tenant(&caller, &request, &*self.checks)
            .await?;
        Ok((StatusCode::ACCEPTED, Json(operation)))
    }
}

impl StorageRepo {
    /// Admit or replay a tenant mutation and reauthorize its committed result.
    pub async fn admit_tenant(
        &self,
        caller: &Principal,
        request: &MutationRequest,
        checks: &dyn AdmissionChecks,
    ) -> Result<Operation, ApiError> {
        let operation = self
            .admit(caller, request, checks)
            .await
            .map_err(hide_resource_denial)?;
        self.tenant_operation(caller, request, &operation.name)
            .await
            .map_err(hide_resource_denial)
    }

    async fn disk_policy(
        &self,
        caller: &Principal,
        target: &str,
        input: Option<SetPolicy>,
    ) -> Result<Policy, ApiError> {
        let name = parse(target, ResourceKind::Disk)?;
        let permission = if input.is_some() {
            "iam:policies.set"
        } else {
            "iam:policies.get"
        };
        let mut draft = Draft::new(&*self.store);
        self.authorize(&mut draft, caller, project_scope(name), permission)
            .await
            .map_err(hide_resource_denial)?;
        let record: crate::model::DiskRecord = draft.require(&disk_key(name)?).await?;
        if record.name != target {
            return Err(not_found());
        }
        if let Some(input) = input {
            let request = CanonicalRequest::new(
                input.request_id,
                target,
                json!({"uid": record.uid, "policy": input.policy}),
            )?;
            let scope = IdemScope {
                principal: caller.stable_identity(),
                method: "storage.set-policy",
            };
            let (policy, revision) = self
                .idempotency
                .execute_with_revision(&scope, &request, conflict(), || {
                    let mut write = draft.clone();
                    async move {
                        let plan = self
                            .iam
                            .plan_policy_write(caller, target, input.policy)
                            .await
                            .map_err(|error| policy_error(ApiError::from(error)))?;
                        stage_audit(
                            &mut write,
                            caller.stable_identity(),
                            record.uid,
                            "set-policy",
                            "succeeded",
                            record.attachment.as_ref().map_or(0, |a| a.generation),
                        )?;
                        Ok(write.finish(MutationPlan {
                            compares: plan.compares,
                            ops: plan.ops,
                            result: plan.result,
                        }))
                    }
                })
                .await?;
            let mut current = Draft::new(&*self.store);
            self.authorize(&mut current, caller, project_scope(name), permission)
                .await
                .map_err(hide_resource_denial)?;
            let live: crate::model::DiskRecord = current.require(&disk_key(name)?).await?;
            if live.uid != record.uid || live.name != target || !current.validate().await? {
                return Err(conflict());
            }
            Ok(IamMutation::policy_at_revision(policy, revision))
        } else {
            let policy = self
                .iam
                .get_iam_policy(target)
                .await
                .map_err(|error| policy_error(ApiError::from(error)))?;
            if !draft.validate().await? {
                return Err(conflict());
            }
            Ok(policy)
        }
    }

    async fn tenant_operation(
        &self,
        caller: &Principal,
        request: &MutationRequest,
        name: &str,
    ) -> Result<Operation, ApiError> {
        for _ in 0..RETRIES {
            let mut draft = Draft::new(&*self.store);
            let journal: Journal = draft.require(&journal_key(name)).await?;
            if journal.target != request.target
                || journal.kind != request.mutation.kind()
                || journal.submitter_identity.as_ref() != Some(&caller.into())
                || journal.submitter != caller.stable_identity()
            {
                return Err(not_found());
            }
            let admitted = self.read_intent(name, ADMITTED_STEP).await?;
            let (operation, committed_target) = self.operations.get_with_target(name).await?;
            if operation.name != name
                || committed_target.as_deref() != Some(journal.target.as_str())
            {
                return Err(not_found());
            }
            self.tenant_authority(&mut draft, caller, request, &admitted, &operation)
                .await?;
            if draft.validate().await? {
                return operation.storage_view(&journal.target);
            }
        }
        Err(conflict())
    }

    async fn tenant_authority(
        &self,
        draft: &mut Draft<'_>,
        caller: &Principal,
        request: &MutationRequest,
        admitted: &crate::operation::CommittedStep,
        operation: &Operation,
    ) -> Result<(), ApiError> {
        use StorageMutation::*;
        let intent = admitted.transition.disks.first().ok_or_else(not_found)?;
        let disk = parse(&intent.name, ResourceKind::Disk)?;
        let parent = project_scope(disk);
        let current: Option<crate::model::DiskRecord> = draft.read(&disk_key(disk)?).await?;
        let missing_allowed = operation.is_done()
            && matches!(request.mutation, Create { .. } | Clone { .. } | Delete);
        match current {
            Some(record) if record.uid == intent.intended.uid && record.name == intent.name => {}
            None if missing_allowed => {}
            _ => return Err(not_found()),
        }
        let target = &request.target;
        let (scope, permission) = match &request.mutation {
            Create { .. } | Clone { .. } => (parent, "compute:disks.create"),
            Grow { .. } | Performance { .. } => (disk, "compute:disks.update"),
            Delete => (
                if draft.entry(&disk_key(disk)?).await?.is_some() {
                    disk
                } else {
                    parent
                },
                "compute:disks.delete",
            ),
            CreateSnapshot => (disk, "compute:disks.create-snapshot"),
            DeleteSnapshot => (disk, "compute:disks.delete-snapshot"),
            Attach { .. } | Detach | Transfer { .. } => (disk, ""),
        };
        if !permission.is_empty() {
            self.authorize(draft, caller, scope, permission).await?;
        }
        match &request.mutation {
            Attach { vm } | Transfer { destination_vm: vm } => {
                self.authorize(draft, caller, disk, "compute:disks.use")
                    .await?;
                let uid = intent
                    .intended
                    .attachment
                    .as_ref()
                    .ok_or_else(not_found)?
                    .vm_uid;
                self.tenant_vm(draft, caller, disk, vm, uid).await?;
            }
            Clone { source, .. } => {
                let snapshot = parse(source, ResourceKind::DiskSnapshot)?;
                same_scope(disk, snapshot)?;
                let source_disk = snapshot_parent(snapshot);
                self.authorize(draft, caller, source_disk, "compute:disks.use-snapshot")
                    .await?;
                let original = admitted.snapshot.as_ref().ok_or_else(not_found)?;
                let parent: crate::model::DiskRecord =
                    draft.require(&disk_key(source_disk)?).await?;
                if parent.uid != original.disk_uid || original.name != *source {
                    return Err(not_found());
                }
                if let Some(record) = draft
                    .read::<crate::model::SnapshotRecord>(&snapshot_key(source))
                    .await?
                {
                    if record.uid != original.uid
                        || record.disk_uid != parent.uid
                        || record.name != *source
                    {
                        return Err(not_found());
                    }
                }
            }
            CreateSnapshot | DeleteSnapshot => {
                let original = admitted.snapshot.as_ref().ok_or_else(not_found)?;
                if let Some(record) = draft
                    .read::<crate::model::SnapshotRecord>(&snapshot_key(target))
                    .await?
                {
                    if record.uid != original.uid
                        || record.disk_uid != intent.intended.uid
                        || record.name != *target
                    {
                        return Err(not_found());
                    }
                }
            }
            _ => {}
        }
        if matches!(request.mutation, Detach | Transfer { .. }) {
            let uid = intent
                .old
                .as_ref()
                .and_then(|old| old.attachment.as_ref())
                .ok_or_else(not_found)?
                .vm_uid;
            let vm: String = draft.require(&vm_uid_key(uid)).await?;
            self.tenant_vm(draft, caller, disk, &vm, uid).await?;
        }
        Ok(())
    }

    async fn tenant_vm(
        &self,
        draft: &mut Draft<'_>,
        caller: &Principal,
        disk: cv_iam::ResourceName<'_>,
        vm: &str,
        uid: Uuid,
    ) -> Result<(), ApiError> {
        let name = parse(vm, ResourceKind::Vm)?;
        same_scope(disk, name)?;
        self.authorize(draft, caller, name, "compute:vms.update")
            .await?;
        let record: crate::repo::VmRecord = draft.require(&vm_key(vm)).await?;
        if record.name != vm || record.uid != uid {
            return Err(not_found());
        }
        Ok(())
    }
}

fn policy_error(error: ApiError) -> ApiError {
    match error {
        ApiError::InvalidArgument(_) => invalid("Invalid disk policy"),
        ApiError::Aborted(_) => conflict(),
        other => hide_resource_denial(other),
    }
}
