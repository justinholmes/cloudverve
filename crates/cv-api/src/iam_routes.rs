//! Project and service-account HTTP routes. IAM storage and policy evaluation are
//! provided by the repository and the caller's authentication and policy adapters.

mod project_creates;

use std::{collections::HashSet, future::Future, sync::Arc};

use axum::{
    extract::{
        rejection::{JsonRejection, PathRejection, QueryRejection},
        FromRequest, Path, Query, State,
    },
    http::{header::CACHE_CONTROL, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use cv_iam::resource::{valid_id, valid_project_id};
use cv_iam::{
    permission_registry, AccessKeyMetadata, IamEpochRetries, IamError, IamMutation, IamRepo,
    Policy, PreparedAccessKey, Project, ResourceName, ServiceAccount, ORGANIZATION_ROOT,
};
use cv_meta::{Compare, MetaStore};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    auth::authenticate, authorize, ApiError, AuthenticatedPrincipal, CanonicalRequest, IdemScope,
    Idempotency, MutationPlan, Operation, PolicySource, TokenVerifier,
};

pub use project_creates::ProjectCreates;

struct IamState {
    repo: Arc<IamRepo<dyn MetaStore>>,
    idempotency: Idempotency<dyn MetaStore>,
    creates: ProjectCreates,
    policies: Arc<dyn PolicySource>,
}

/// Project creation and organization policy use the organization root.
pub fn router(
    store: Arc<dyn MetaStore>,
    repo: Arc<IamRepo<dyn MetaStore>>,
    verifier: Arc<dyn TokenVerifier>,
    policies: Arc<dyn PolicySource>,
) -> Router {
    let state = Arc::new(IamState {
        repo: repo.clone(),
        idempotency: Idempotency::new(store.clone()),
        creates: ProjectCreates::new(store, repo),
        policies,
    });
    Router::new()
        .route("/v1/projects", get(list_projects).post(create_project))
        .route("/v1/org:get-policy", post(get_org_policy))
        .route("/v1/org:set-policy", post(set_org_policy))
        .route("/v1/org:test-permissions", post(test_org_permissions))
        .route("/v1/org/operations/{name}", get(get_creation_operation))
        .route(
            "/v1/projects/{project}",
            get(get_project).delete(delete_project).post(project_action),
        )
        .route(
            "/v1/projects/{project}/service-accounts",
            get(list_accounts).post(create_account),
        )
        .route(
            "/v1/projects/{project}/service-accounts/{account}",
            get(get_account)
                .patch(update_account)
                .delete(delete_account)
                .post(account_action),
        )
        .route(
            "/v1/projects/{project}/service-accounts/{account}/keys",
            get(list_keys).post(create_key),
        )
        .route(
            "/v1/projects/{project}/service-accounts/{account}/keys/{key}",
            get(get_key).delete(revoke_key).post(key_action),
        )
        .route_layer(middleware::from_fn_with_state(verifier, authenticate))
        .method_not_allowed_fallback(|| async {
            ApiError::MethodNotAllowed("Method not allowed".into())
        })
        .with_state(state)
}

impl From<IamError> for ApiError {
    fn from(error: IamError) -> Self {
        match error {
            IamError::InvalidArgument(message) => Self::InvalidArgument(message),
            IamError::NotFound(_) => Self::NotFound("Resource not found".into()),
            IamError::AlreadyExists(message) => Self::AlreadyExists(message),
            IamError::Aborted(message) => Self::Aborted(message),
            IamError::FailedPrecondition(message) => Self::FailedPrecondition(message),
            IamError::PermissionDenied(message) => Self::PermissionDenied(message),
            IamError::ResourceExhausted(message) => Self::ResourceExhausted(message),
            IamError::Unauthenticated => Self::Unauthenticated("Invalid credentials".into()),
            IamError::Unavailable => Self::Unavailable("IAM service unavailable".into()),
            IamError::Internal => Self::Internal("IAM operation failed".into()),
        }
    }
}

fn mutation_plan<T>(plan: IamMutation<T>) -> MutationPlan<T> {
    MutationPlan {
        compares: plan.compares,
        ops: plan.ops,
        result: plan.result,
    }
}

struct AccountFence {
    account: String,
    compare: Compare,
}

impl AccountFence {
    async fn check(self, repo: &IamRepo<dyn MetaStore>) -> Result<(), ApiError> {
        if repo.service_account_precondition(&self.account).await? != self.compare {
            return Err(changed());
        }
        Ok(())
    }
}

impl IamState {
    async fn authorize(
        &self,
        principal: &AuthenticatedPrincipal,
        resource: &str,
        permission: &str,
    ) -> Result<(), ApiError> {
        authorize(principal, resource, permission, self.policies.as_ref()).await
    }

    async fn authorize_resource(
        &self,
        principal: &AuthenticatedPrincipal,
        resource: &str,
        permission: &str,
    ) -> Result<Option<AccountFence>, ApiError> {
        let fence = self.account_fence(resource).await;
        // Surface snapshot failures only after authorization.
        self.authorize(principal, resource, permission).await?;
        fence
    }

    async fn account_fence(&self, resource: &str) -> Result<Option<AccountFence>, ApiError> {
        let name = ResourceName::parse(resource)
            .map_err(|error| ApiError::InvalidArgument(error.to_string()))?;
        let Some((project, name)) = name.account() else {
            return Ok(None);
        };
        let account = format!("{project}/{name}");
        let compare = self.repo.service_account_precondition(&account).await?;
        Ok(Some(AccountFence { account, compare }))
    }

    async fn authorize_write(
        &self,
        principal: &AuthenticatedPrincipal,
        resource: &str,
        permission: &str,
    ) -> Result<Vec<Compare>, ApiError> {
        let epoch = self.repo.authorization_precondition().await;
        let mut compares = self
            .policies
            .authorize_mutation(principal, resource, permission)
            .await?;
        let epoch = epoch?;
        if !compares.contains(&epoch) {
            compares.push(epoch);
        }
        Ok(compares)
    }

    async fn mutate<T, F>(
        &self,
        mutation: &Mutation,
        conflict: ApiError,
        plan: impl FnOnce() -> F,
    ) -> Result<T, ApiError>
    where
        T: Serialize + DeserializeOwned,
        F: Future<Output = Result<IamMutation<T>, IamError>>,
    {
        self.idempotency
            .execute_with_revision(&mutation.scope, &mutation.request, conflict, || async {
                let mut plan = plan().await?;
                plan.fence_authorization(&mutation.authorization)?;
                Ok(mutation_plan(plan))
            })
            .await
            .map(|(result, _)| result)
    }

    async fn delete<F>(
        &self,
        principal: &AuthenticatedPrincipal,
        resource: &str,
        mutation: Mutation,
        plan: impl FnOnce() -> F,
    ) -> Result<StatusCode, ApiError>
    where
        F: Future<Output = Result<IamMutation<()>, IamError>>,
    {
        match self
            .authorize_write(principal, resource, mutation.scope.method)
            .await
        {
            Ok(compares) => {
                self.mutate(&mutation.with_authorization(compares), changed(), plan)
                    .await?
            }
            Err(error @ ApiError::PermissionDenied(_)) => {
                // The same identity can recover its successful deletion receipt
                // after the resource's policy is no longer accessible.
                if !self
                    .idempotency
                    .has_delete_receipt(&mutation.scope, &mutation.request)
                    .await?
                {
                    return Err(error);
                }
            }
            Err(error) => return Err(error),
        }
        Ok(StatusCode::NO_CONTENT)
    }
}

struct Mutation {
    scope: IdemScope,
    request: CanonicalRequest,
    authorization: Vec<Compare>,
}

impl Mutation {
    fn new(
        principal: &AuthenticatedPrincipal,
        method: &'static str,
        target: &str,
        request_id: Uuid,
        payload: Value,
    ) -> Result<Self, ApiError> {
        Ok(Self {
            scope: IdemScope {
                principal: principal.member.clone(),
                method,
            },
            request: CanonicalRequest::new(request_id, target, payload)?,
            authorization: Vec::new(),
        })
    }

    fn with_authorization(mut self, compares: Vec<Compare>) -> Self {
        self.authorization = compares;
        self
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateProject {
    request_id: Uuid,
    project_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateAccount {
    request_id: Uuid,
    account_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestId {
    request_id: Uuid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetPolicy {
    request_id: Uuid,
    policy: Policy,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TestPermissions {
    permissions: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateAccount {
    request_id: Uuid,
    disabled: bool,
}

fn path<T>(path: Result<Path<T>, PathRejection>) -> Result<T, ApiError> {
    path.map(|Path(value)| value)
        .map_err(|_| ApiError::InvalidArgument("Invalid resource name".into()))
}

fn body<T>(body: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    body.map(|Json(value)| value)
        .map_err(|_| ApiError::InvalidArgument("Invalid JSON request body".into()))
}

fn request_id(query: Result<Query<RequestId>, QueryRejection>) -> Result<Uuid, ApiError> {
    query
        .map(|Query(query)| query.request_id)
        .map_err(|_| ApiError::InvalidArgument("A UUID request_id is required".into()))
}

fn changed() -> ApiError {
    ApiError::Aborted("IAM resource changed during the request".into())
}

fn project_name(id: &str) -> Result<String, ApiError> {
    if !valid_project_id(id) {
        return Err(ApiError::InvalidArgument("Invalid project ID".into()));
    }
    Ok(format!("projects/{id}"))
}

struct AccountTarget {
    resource: String,
    account: String,
}

impl AccountTarget {
    fn new(project: &str, name: &str) -> Result<Self, ApiError> {
        let resource = format!("projects/{project}/service-accounts/{name}");
        let parsed = ResourceName::parse(&resource)
            .map_err(|error| ApiError::InvalidArgument(error.to_string()))?;
        if parsed.kind() != cv_iam::ResourceKind::ServiceAccount {
            return Err(ApiError::InvalidArgument(
                "Invalid service account name".into(),
            ));
        }
        Ok(Self {
            resource,
            account: format!("{project}/{name}"),
        })
    }

    fn name(&self) -> &str {
        &self.resource
    }
}

async fn create_project(
    State(state): State<Arc<IamState>>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    input: Result<Json<CreateProject>, JsonRejection>,
) -> Result<(StatusCode, Json<Operation>), ApiError> {
    const RPC: &str = "projects:projects.create";
    let compares = state
        .authorize_write(&principal, ORGANIZATION_ROOT, RPC)
        .await?;
    let input = body(input)?;
    project_name(&input.project_id)?;
    let owner = principal
        .member
        .parse()
        .map_err(|_| ApiError::Internal("Invalid authenticated member".into()))?;
    let mutation = Mutation::new(
        &principal,
        RPC,
        ORGANIZATION_ROOT,
        input.request_id,
        json!({"project_id": input.project_id}),
    )?;
    let operation = state
        .creates
        .submit(
            &state.idempotency,
            &mutation.with_authorization(compares),
            &input.project_id,
            owner,
        )
        .await?;
    Ok((StatusCode::ACCEPTED, Json(operation)))
}

async fn list_projects(
    State(state): State<Arc<IamState>>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
) -> Result<Json<Value>, ApiError> {
    let mut visible = Vec::new();
    for project in state.repo.list_projects().await? {
        match state
            .authorize(&principal, &project.name, "projects:projects.list")
            .await
        {
            Ok(()) => visible.push(project),
            Err(ApiError::PermissionDenied(_)) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(Json(json!({"projects": visible})))
}

async fn get_project(
    State(state): State<Arc<IamState>>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    project: Result<Path<String>, PathRejection>,
) -> Result<Json<Project>, ApiError> {
    let project = path(project)?;
    state
        .authorize(
            &principal,
            &project_name(&project)?,
            "projects:projects.get",
        )
        .await?;
    Ok(Json(state.repo.get_project(&project).await?))
}

async fn delete_project(
    State(state): State<Arc<IamState>>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    project: Result<Path<String>, PathRejection>,
    query: Result<Query<RequestId>, QueryRejection>,
) -> Result<StatusCode, ApiError> {
    let project = path(project)?;
    let target = project_name(&project)?;
    let mutation = Mutation::new(
        &principal,
        "projects:projects.delete",
        &target,
        request_id(query)?,
        Value::Null,
    )?;
    state
        .delete(&principal, &target, mutation, || {
            // The IAM plan retires regional network allocations in the same
            // transaction as the project tombstone and deletion receipt.
            state.repo.plan_delete_project(&project)
        })
        .await
}

async fn get_org_policy(
    State(state): State<Arc<IamState>>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    request: axum::extract::Request,
) -> Result<Response, ApiError> {
    policy_action(
        &state,
        &principal,
        ORGANIZATION_ROOT,
        "org:policies",
        "get-policy",
        request,
    )
    .await
}

async fn set_org_policy(
    State(state): State<Arc<IamState>>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    request: axum::extract::Request,
) -> Result<Response, ApiError> {
    policy_action(
        &state,
        &principal,
        ORGANIZATION_ROOT,
        "org:policies",
        "set-policy",
        request,
    )
    .await
}

async fn test_org_permissions(
    State(state): State<Arc<IamState>>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    request: axum::extract::Request,
) -> Result<Response, ApiError> {
    policy_action(
        &state,
        &principal,
        ORGANIZATION_ROOT,
        "org:policies",
        "test-permissions",
        request,
    )
    .await
}

async fn get_creation_operation(
    State(state): State<Arc<IamState>>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    name: Result<Path<String>, PathRejection>,
) -> Result<Json<Operation>, ApiError> {
    let name = format!("{ORGANIZATION_ROOT}/operations/{}", path(name)?);
    ResourceName::parse(&name).map_err(|error| ApiError::InvalidArgument(error.to_string()))?;
    Ok(Json(
        state
            .creates
            .get_visible(&name, &principal, state.policies.as_ref())
            .await?,
    ))
}

async fn project_action(
    State(state): State<Arc<IamState>>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    project: Result<Path<String>, PathRejection>,
    request: axum::extract::Request,
) -> Result<Response, ApiError> {
    let project = path(project)?;
    let (project, action) = split_action(&project)?;
    let resource = project_name(project)?;
    policy_action(
        &state,
        &principal,
        &resource,
        "iam:policies",
        action,
        request,
    )
    .await
}

async fn account_action(
    State(state): State<Arc<IamState>>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    account: Result<Path<(String, String)>, PathRejection>,
    request: axum::extract::Request,
) -> Result<Response, ApiError> {
    let (project, account) = path(account)?;
    let (name, action) = split_action(&account)?;
    let target = AccountTarget::new(&project, name)?;
    if matches!(action, "enable" | "disable") {
        let input = body(Json::<RequestId>::from_request(request, &()).await)?;
        return Ok(change_account(
            &state,
            &principal,
            &target,
            input.request_id,
            action == "disable",
        )
        .await?
        .into_response());
    }
    policy_action(
        &state,
        &principal,
        target.name(),
        "iam:service-accounts",
        action,
        request,
    )
    .await
}

fn split_action(segment: &str) -> Result<(&str, &str), ApiError> {
    segment
        .rsplit_once(':')
        .ok_or_else(|| ApiError::NotFound("Route not found".into()))
}

async fn policy_action(
    state: &IamState,
    principal: &AuthenticatedPrincipal,
    resource: &str,
    service: &str,
    action: &str,
    request: axum::extract::Request,
) -> Result<Response, ApiError> {
    let (get, set, inspect) = match service {
        "org:policies" => ("org:policies.get", "org:policies.set", "org:policies.get"),
        "iam:policies" => (
            "iam:policies.get",
            "iam:policies.set",
            "projects:projects.get",
        ),
        _ => (
            "iam:service-accounts.get-policy",
            "iam:service-accounts.set-policy",
            "iam:service-accounts.get",
        ),
    };
    match action {
        "get-policy" => {
            let fence = state.authorize_resource(principal, resource, get).await?;
            let policy = state.repo.get_iam_policy(resource).await?;
            if let Some(fence) = fence {
                fence.check(&state.repo).await?;
            }
            Ok(Json(policy).into_response())
        }
        "test-permissions" => {
            let fence = state
                .authorize_resource(principal, resource, inspect)
                .await?;
            state.repo.get_iam_policy(resource).await?;
            let input = body(Json::<TestPermissions>::from_request(request, &()).await)?;
            let requested: HashSet<_> = input.permissions.iter().map(String::as_str).collect();
            let wanted: Vec<_> = permission_registry()
                .iter()
                .copied()
                .filter(|permission| requested.contains(permission))
                .collect();
            let granted = state
                .policies
                .granted_permissions(principal, resource, &wanted)
                .await?;
            if let Some(fence) = fence {
                fence.check(&state.repo).await?;
            }
            Ok(Json(json!({"permissions": granted})).into_response())
        }
        "set-policy" => {
            let authorization = state.authorize_write(principal, resource, set).await?;
            let SetPolicy {
                request_id,
                mut policy,
            } = body(Json::<SetPolicy>::from_request(request, &()).await)?;
            policy
                .validate()
                .map_err(|error| ApiError::InvalidArgument(error.to_string()))?;
            let mutation = Mutation::new(
                principal,
                set,
                resource,
                request_id,
                json!({"policy": policy}),
            )?
            .with_authorization(authorization);
            let (policy, revision) = state
                .idempotency
                .execute_with_revision(&mutation.scope, &mutation.request, changed(), || async {
                    let caller = principal
                        .as_iam_principal()
                        .ok_or_else(crate::auth::invalid_bearer)?;
                    let mut plan = state
                        .repo
                        .plan_policy_write(&caller, resource, policy)
                        .await?;
                    plan.fence_authorization(&mutation.authorization)?;
                    Ok(mutation_plan(plan))
                })
                .await?;
            Ok(Json(IamMutation::policy_at_revision(policy, revision)).into_response())
        }
        _ => Err(ApiError::NotFound("Route not found".into())),
    }
}

async fn create_account(
    State(state): State<Arc<IamState>>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    project: Result<Path<String>, PathRejection>,
    input: Result<Json<CreateAccount>, JsonRejection>,
) -> Result<(StatusCode, Json<ServiceAccount>), ApiError> {
    const RPC: &str = "iam:service-accounts.create";
    let project = path(project)?;
    let parent = project_name(&project)?;
    let authorization = state.authorize_write(&principal, &parent, RPC).await?;
    let input = body(input)?;
    let target = AccountTarget::new(&project, &input.account_id)?;
    let mutation = Mutation::new(
        &principal,
        RPC,
        target.name(),
        input.request_id,
        Value::Null,
    )?
    .with_authorization(authorization);
    let account = state
        .mutate(&mutation, changed(), || async {
            match state.repo.get_service_account(&target.account).await {
                Ok(_) => {
                    return Err(IamError::AlreadyExists(
                        "Service account already exists".into(),
                    ))
                }
                Err(IamError::NotFound(_)) => {}
                Err(error) => return Err(error),
            }
            state
                .repo
                .plan_create_service_account(&project, &input.account_id)
                .await
        })
        .await?;
    Ok((StatusCode::CREATED, Json(account)))
}

async fn list_accounts(
    State(state): State<Arc<IamState>>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    project: Result<Path<String>, PathRejection>,
) -> Result<Json<Value>, ApiError> {
    let project = path(project)?;
    state
        .authorize(
            &principal,
            &project_name(&project)?,
            "iam:service-accounts.list",
        )
        .await?;
    Ok(Json(
        json!({"service_accounts": state.repo.list_service_accounts(&project).await?}),
    ))
}

async fn get_account(
    State(state): State<Arc<IamState>>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    account: Result<Path<(String, String)>, PathRejection>,
) -> Result<Json<ServiceAccount>, ApiError> {
    let (project, name) = path(account)?;
    let target = AccountTarget::new(&project, &name)?;
    let fence = state
        .authorize_resource(&principal, target.name(), "iam:service-accounts.get")
        .await?;
    let account = state.repo.get_service_account(&target.account).await?;
    if let Some(fence) = fence {
        fence.check(&state.repo).await?;
    }
    Ok(Json(account))
}

async fn update_account(
    State(state): State<Arc<IamState>>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    account: Result<Path<(String, String)>, PathRejection>,
    input: Result<Json<UpdateAccount>, JsonRejection>,
) -> Result<Json<ServiceAccount>, ApiError> {
    let (project, name) = path(account)?;
    let target = AccountTarget::new(&project, &name)?;
    let input = body(input)?;
    change_account(
        &state,
        &principal,
        &target,
        input.request_id,
        input.disabled,
    )
    .await
}

async fn change_account(
    state: &IamState,
    principal: &AuthenticatedPrincipal,
    target: &AccountTarget,
    request_id: Uuid,
    disabled: bool,
) -> Result<Json<ServiceAccount>, ApiError> {
    let permission = if disabled {
        "iam:service-accounts.disable"
    } else {
        "iam:service-accounts.enable"
    };
    let resource = target.name();
    let authorization = state
        .authorize_write(principal, resource, permission)
        .await?;
    let mutation = Mutation::new(
        principal,
        "iam:service-accounts.update",
        resource,
        request_id,
        json!({"disabled": disabled}),
    )?
    .with_authorization(authorization);
    let account = state
        .mutate(&mutation, changed(), || {
            state
                .repo
                .plan_set_account_disabled(&target.account, disabled)
        })
        .await?;
    Ok(Json(account))
}

async fn delete_account(
    State(state): State<Arc<IamState>>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    account: Result<Path<(String, String)>, PathRejection>,
    query: Result<Query<RequestId>, QueryRejection>,
) -> Result<StatusCode, ApiError> {
    let (project, name) = path(account)?;
    let target = AccountTarget::new(&project, &name)?;
    let resource = target.name();
    let mutation = Mutation::new(
        &principal,
        "iam:service-accounts.delete",
        resource,
        request_id(query)?,
        Value::Null,
    )?;
    state
        .delete(&principal, resource, mutation, || {
            state.repo.plan_delete_service_account(&target.account)
        })
        .await
}

async fn list_keys(
    State(state): State<Arc<IamState>>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    account: Result<Path<(String, String)>, PathRejection>,
) -> Result<Json<Value>, ApiError> {
    let (project, account) = path(account)?;
    let target = AccountTarget::new(&project, &account)?;
    let fence = state
        .authorize_resource(&principal, target.name(), "iam:service-account-keys.list")
        .await?;
    let keys = state.repo.list_access_keys(&target.account).await?;
    if let Some(fence) = fence {
        fence.check(&state.repo).await?;
    }
    Ok(Json(json!({"keys": keys})))
}

async fn get_key(
    State(state): State<Arc<IamState>>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    input: Result<Path<(String, String, String)>, PathRejection>,
) -> Result<Json<AccessKeyMetadata>, ApiError> {
    let (project, account, id) = path(input)?;
    let target = AccountTarget::new(&project, &account)?;
    let resource = key_name(&target, &id)?;
    let fence = state
        .authorize_resource(&principal, &resource, "iam:service-account-keys.get")
        .await?;
    let key = state.repo.get_access_key(&target.account, &id).await?;
    if let Some(fence) = fence {
        fence.check(&state.repo).await?;
    }
    Ok(Json(key))
}

async fn key_action(
    State(state): State<Arc<IamState>>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    input: Result<Path<(String, String, String)>, PathRejection>,
    request: Result<Json<RequestId>, JsonRejection>,
) -> Result<Json<AccessKeyMetadata>, ApiError> {
    let (project, account, action) = path(input)?;
    let (id, action) = split_action(&action)?;
    let (disabled, permission) = match action {
        "disable" => (true, "iam:service-account-keys.disable"),
        "enable" => (false, "iam:service-account-keys.enable"),
        _ => return Err(ApiError::NotFound("Route not found".into())),
    };
    let target = AccountTarget::new(&project, &account)?;
    let resource = key_name(&target, id)?;
    let authorization = state
        .authorize_write(&principal, &resource, permission)
        .await?;
    let mutation = Mutation::new(
        &principal,
        permission,
        &resource,
        body(request)?.request_id,
        Value::Null,
    )?
    .with_authorization(authorization);
    Ok(Json(
        state
            .mutate(&mutation, changed(), || {
                state
                    .repo
                    .plan_set_access_key_disabled(&target.account, id, disabled)
            })
            .await?,
    ))
}

fn key_name(target: &AccountTarget, id: &str) -> Result<String, ApiError> {
    if !valid_id(id) {
        return Err(ApiError::InvalidArgument(
            "Invalid service account key name".into(),
        ));
    }
    Ok(format!("{}/keys/{id}", target.name()))
}

async fn revoke_key(
    State(state): State<Arc<IamState>>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    key: Result<Path<(String, String, String)>, PathRejection>,
    query: Result<Query<RequestId>, QueryRejection>,
) -> Result<StatusCode, ApiError> {
    let (project, name, key) = path(key)?;
    let target = AccountTarget::new(&project, &name)?;
    let resource = key_name(&target, &key)?;
    let mutation = Mutation::new(
        &principal,
        "iam:service-account-keys.delete",
        &resource,
        request_id(query)?,
        Value::Null,
    )?;
    state
        .delete(&principal, &resource, mutation, || {
            state.repo.plan_revoke_access_key(&target.account, &key)
        })
        .await
}

#[derive(Serialize)]
struct AccessKey {
    name: String,
    key_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    secret: Option<String>,
}

async fn create_key(
    State(state): State<Arc<IamState>>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    account: Result<Path<(String, String)>, PathRejection>,
    input: Result<Json<RequestId>, JsonRejection>,
) -> Result<impl IntoResponse, ApiError> {
    const RPC: &str = "iam:service-account-keys.create";
    let (project, name) = path(account)?;
    let target = AccountTarget::new(&project, &name)?;
    let resource = target.name();
    // Preflight authorization limits who can use the hash workers. Its epoch
    // is discarded so unrelated changes during hashing cannot stale the write.
    state.authorize(&principal, resource, RPC).await?;
    let mutation = Mutation::new(
        &principal,
        RPC,
        resource,
        body(input)?.request_id,
        Value::Null,
    )?;
    let mut prepared = None;
    let mut retries = IamEpochRetries::default();
    let mut retrying = false;
    let (key_id, secret) = loop {
        let mut attempt = None;
        let mut planned_key = false;
        let result = state
            .idempotency
            .execute_with_revision(&mutation.scope, &mutation.request, changed(), || async {
                let (uid, key) = if let Some(prepared) = &prepared {
                    prepared
                } else {
                    let account = state.repo.get_service_account(&target.account).await?;
                    let key = PreparedAccessKey::generate().await?;
                    prepared.insert((account.uid, key))
                };
                let epoch = state.repo.authorization_precondition().await?;
                attempt = Some(epoch.clone());
                let authorization = match state
                    .policies
                    .authorize_mutation(&principal, resource, RPC)
                    .await
                {
                    Err(ApiError::PermissionDenied(_) | ApiError::Unauthenticated(_))
                        if retrying =>
                    {
                        return Err(changed());
                    }
                    result => result?,
                };
                let mut plan = state
                    .repo
                    .plan_prepared_access_key(&target.account, uid, key)
                    .await?;
                plan.fence_authorization(&[epoch])?;
                plan.fence_authorization(&authorization)?;
                planned_key = true;
                Ok(MutationPlan {
                    compares: plan.compares,
                    ops: plan.ops,
                    result: plan.result.0,
                })
            })
            .await;
        match result {
            Ok((key_id, _)) => {
                let secret = prepared.as_ref().and_then(|(_, key)| {
                    let (id, secret) = key.credentials();
                    (planned_key && *id == key_id).then(|| secret.clone())
                });
                break (key_id, secret);
            }
            Err(error @ ApiError::Aborted(_)) => {
                let Some(epoch) = attempt else {
                    return Err(error);
                };
                if !state
                    .repo
                    .retry_epoch_conflict(&epoch, &mut retries)
                    .await?
                {
                    return Err(error);
                }
                retrying = true;
            }
            Err(error) => return Err(error),
        }
    };
    Ok((
        StatusCode::CREATED,
        [(CACHE_CONTROL, "no-store")],
        Json(AccessKey {
            name: format!("{resource}/keys/{key_id}"),
            key_id,
            secret,
        }),
    ))
}
