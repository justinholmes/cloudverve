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
use cv_iam::{
    permission_registry, IamError, IamMutation, IamRepo, Member, Policy, Project, ServiceAccount,
    ORGANIZATION_ROOT,
};
use cv_meta::{Compare, MetaStore};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    auth::authenticate, authorize, operations::valid_project_id, ApiError, AuthenticatedPrincipal,
    CanonicalRequest, IdemScope, Idempotency, MutationPlan, Operation, PolicySource, TokenVerifier,
};

pub use project_creates::ProjectCreates;

struct IamState {
    repo: Arc<IamRepo<dyn MetaStore>>,
    idempotency: Idempotency<dyn MetaStore>,
    creates: ProjectCreates,
    policies: Arc<dyn PolicySource>,
}

/// The create authority is the existing project whose policy governs new project creation.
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
        .route("/v1/projects", post(create_project))
        .route(
            "/v1/organizations/{organization}",
            post(organization_action),
        )
        .route(
            "/v1/organizations/root/operations/{name}",
            get(get_creation_operation),
        )
        .route(
            "/v1/projects/{project}",
            get(get_project).delete(delete_project).post(project_action),
        )
        .route(
            "/v1/projects/{project}/serviceAccounts",
            get(list_accounts).post(create_account),
        )
        .route(
            "/v1/projects/{project}/serviceAccounts/{account}",
            get(get_account)
                .patch(update_account)
                .delete(delete_account)
                .post(account_action),
        )
        .route(
            "/v1/projects/{project}/serviceAccounts/{account}/keys",
            post(create_key),
        )
        .route(
            "/v1/projects/{project}/serviceAccounts/{account}/keys/{key}",
            axum::routing::delete(revoke_key),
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
    email: String,
    compare: Compare,
}

impl AccountFence {
    async fn check(self, repo: &IamRepo<dyn MetaStore>) -> Result<(), ApiError> {
        if repo.service_account_precondition(&self.email).await? != self.compare {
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
        let Some((_, email)) = resource.split_once("/serviceAccounts/") else {
            return Ok(None);
        };
        let compare = self.repo.service_account_precondition(email).await?;
        Ok(Some(AccountFence {
            email: email.into(),
            compare,
        }))
    }

    async fn authorize_write(
        &self,
        principal: &AuthenticatedPrincipal,
        resource: &str,
        permission: &str,
    ) -> Result<Vec<Compare>, ApiError> {
        let fence = self.account_fence(resource).await;
        let mut compares = self
            .policies
            .authorize_mutation(principal, resource, permission)
            .await?;
        if let Some(fence) = fence? {
            if matches!(
                permission,
                "iam.serviceAccountKeys.create" | "iam.serviceAccountKeys.delete"
            ) {
                let (root_caller, root_compares) =
                    self.repo.root_credential_principal(&fence.email).await?;
                compares.extend(root_compares);
                if root_caller.is_some_and(|member| member.to_string() != principal.member) {
                    compares.extend(
                        self.policies
                            .authorize_mutation(
                                principal,
                                ORGANIZATION_ROOT,
                                "resourcemanager.organizations.setIamPolicy",
                            )
                            .await?,
                    );
                }
            }
            compares.push(fence.compare);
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
                let mut plan = mutation_plan(plan().await?);
                plan.compares.extend(mutation.authorization.iter().cloned());
                Ok(plan)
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
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateProject {
    request_id: Uuid,
    project_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateAccount {
    request_id: Uuid,
    account_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RequestId {
    request_id: Uuid,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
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
#[serde(rename_all = "camelCase", deny_unknown_fields)]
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
        .map_err(|_| ApiError::InvalidArgument("A UUID requestId is required".into()))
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
    project: String,
    email: String,
}

impl AccountTarget {
    fn new(project: &str, email: &str) -> Result<Self, ApiError> {
        let invalid =
            || ApiError::InvalidArgument("Invalid service account email for this project".into());
        let Ok(Member::ServiceAccount { email, uid: None }) =
            format!("serviceAccount:{email}").parse()
        else {
            return Err(invalid());
        };
        if !email.ends_with(&format!("@{project}.iam.cloudverve.internal")) {
            return Err(invalid());
        }
        Ok(Self {
            project: project_name(project)?,
            email,
        })
    }

    fn name(&self) -> String {
        format!("{}/serviceAccounts/{}", self.project, self.email)
    }
}

async fn create_project(
    State(state): State<Arc<IamState>>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    input: Result<Json<CreateProject>, JsonRejection>,
) -> Result<(StatusCode, Json<Operation>), ApiError> {
    const RPC: &str = "resourcemanager.projects.create";
    let compares = state
        .authorize_write(&principal, ORGANIZATION_ROOT, RPC)
        .await?;
    let input = body(input)?;
    project_name(&input.project_id)?;
    let owner = principal
        .member
        .parse()
        .map_err(|_| ApiError::Internal("Invalid authenticated member".into()))?;
    let payload = json!({"projectId": input.project_id});
    let mut mutation = Mutation::new(
        &principal,
        RPC,
        ORGANIZATION_ROOT,
        input.request_id,
        payload.clone(),
    )?;
    mutation.request = mutation
        .request
        .with_previous_target("projects/control-admin", payload)?;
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
            "resourcemanager.projects.get",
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
        "resourcemanager.projects.delete",
        &target,
        request_id(query)?,
        Value::Null,
    )?;
    state
        .delete(&principal, &target, mutation, || {
            state.repo.plan_delete_project(&project)
        })
        .await
}

async fn organization_action(
    State(state): State<Arc<IamState>>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    organization: Result<Path<String>, PathRejection>,
    request: axum::extract::Request,
) -> Result<Response, ApiError> {
    let organization = path(organization)?;
    let (name, action) = split_action(&organization)?;
    if name != "root" {
        return Err(ApiError::NotFound("Route not found".into()));
    }
    policy_action(
        &state,
        &principal,
        ORGANIZATION_ROOT,
        "resourcemanager.organizations",
        action,
        request,
    )
    .await
}

async fn get_creation_operation(
    State(state): State<Arc<IamState>>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    name: Result<Path<Uuid>, PathRejection>,
) -> Result<Json<Operation>, ApiError> {
    let name = format!("{ORGANIZATION_ROOT}/operations/{}", path(name)?);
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
        "resourcemanager.projects",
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
    let (email, action) = split_action(&account)?;
    let target = AccountTarget::new(&project, email)?;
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
        &target.name(),
        "iam.serviceAccounts",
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
    match action {
        "getIamPolicy" => {
            let fence = state
                .authorize_resource(principal, resource, &format!("{service}.getIamPolicy"))
                .await?;
            let policy = state.repo.get_iam_policy(resource).await?;
            if let Some(fence) = fence {
                fence.check(&state.repo).await?;
            }
            Ok(Json(policy).into_response())
        }
        "testIamPermissions" => {
            let permission = if resource == ORGANIZATION_ROOT {
                "resourcemanager.organizations.getIamPolicy".to_owned()
            } else {
                format!("{service}.get")
            };
            let fence = state
                .authorize_resource(principal, resource, &permission)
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
        "setIamPolicy" => {
            let rpc = match service {
                "resourcemanager.organizations" => "resourcemanager.organizations.setIamPolicy",
                "resourcemanager.projects" => "resourcemanager.projects.setIamPolicy",
                _ => "iam.serviceAccounts.setIamPolicy",
            };
            let authorization = state.authorize_write(principal, resource, rpc).await?;
            let SetPolicy {
                request_id,
                mut policy,
            } = body(Json::<SetPolicy>::from_request(request, &()).await)?;
            policy
                .validate()
                .map_err(|error| ApiError::InvalidArgument(error.to_string()))?;
            let mutation = Mutation::new(
                principal,
                rpc,
                resource,
                request_id,
                json!({"policy": policy}),
            )?
            .with_authorization(authorization);
            let (policy, revision) = state
                .idempotency
                .execute_with_revision(&mutation.scope, &mutation.request, changed(), || async {
                    let mut checked = HashSet::new();
                    let mut compares = Vec::new();
                    for member in policy.bindings.iter().flat_map(|binding| &binding.members) {
                        let Member::ServiceAccount { email, .. } = member else {
                            continue;
                        };
                        if !checked.insert(email) {
                            continue;
                        }
                        let project = email
                            .split_once('@')
                            .and_then(|(_, domain)| domain.strip_suffix(".iam.cloudverve.internal"))
                            .ok_or_else(|| {
                                ApiError::InvalidArgument("Invalid policy member".into())
                            })?;
                        let target = AccountTarget::new(project, email)?;
                        compares.extend(
                            state
                                .authorize_write(
                                    principal,
                                    &target.name(),
                                    "iam.serviceAccounts.get",
                                )
                                .await?,
                        );
                    }
                    let mut plan =
                        mutation_plan(state.repo.plan_set_iam_policy(resource, policy).await?);
                    plan.compares.extend(mutation.authorization.iter().cloned());
                    plan.compares.extend(compares);
                    Ok(plan)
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
    const RPC: &str = "iam.serviceAccounts.create";
    let project = path(project)?;
    let parent = project_name(&project)?;
    let authorization = state.authorize_write(&principal, &parent, RPC).await?;
    let input = body(input)?;
    let target = AccountTarget::new(
        &project,
        &format!("{}@{project}.iam.cloudverve.internal", input.account_id),
    )?;
    let mutation = Mutation::new(
        &principal,
        RPC,
        &target.name(),
        input.request_id,
        Value::Null,
    )?
    .with_authorization(authorization);
    let account = state
        .mutate(&mutation, changed(), || async {
            match state.repo.get_service_account(&target.email).await {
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
            "iam.serviceAccounts.list",
        )
        .await?;
    Ok(Json(
        json!({"serviceAccounts": state.repo.list_service_accounts(&project).await?}),
    ))
}

async fn get_account(
    State(state): State<Arc<IamState>>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    account: Result<Path<(String, String)>, PathRejection>,
) -> Result<Json<ServiceAccount>, ApiError> {
    let (project, email) = path(account)?;
    let target = AccountTarget::new(&project, &email)?;
    let fence = state
        .authorize_resource(&principal, &target.name(), "iam.serviceAccounts.get")
        .await?;
    let account = state.repo.get_service_account(&target.email).await?;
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
    let (project, email) = path(account)?;
    let target = AccountTarget::new(&project, &email)?;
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
        "iam.serviceAccounts.disable"
    } else {
        "iam.serviceAccounts.enable"
    };
    let resource = target.name();
    let authorization = state
        .authorize_write(principal, &resource, permission)
        .await?;
    let mutation = Mutation::new(
        principal,
        "iam.serviceAccounts.update",
        &resource,
        request_id,
        json!({"disabled": disabled}),
    )?
    .with_authorization(authorization);
    let account = state
        .mutate(&mutation, changed(), || {
            state
                .repo
                .plan_set_account_disabled(&target.email, disabled)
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
    let (project, email) = path(account)?;
    let target = AccountTarget::new(&project, &email)?;
    let resource = target.name();
    let mutation = Mutation::new(
        &principal,
        "iam.serviceAccounts.delete",
        &resource,
        request_id(query)?,
        Value::Null,
    )?;
    state
        .delete(&principal, &resource, mutation, || {
            state.repo.plan_delete_service_account(&target.email)
        })
        .await
}

async fn revoke_key(
    State(state): State<Arc<IamState>>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    key: Result<Path<(String, String, String)>, PathRejection>,
    query: Result<Query<RequestId>, QueryRejection>,
) -> Result<StatusCode, ApiError> {
    let (project, email, key) = path(key)?;
    let target = AccountTarget::new(&project, &email)?;
    let resource = target.name();
    let mutation = Mutation::new(
        &principal,
        "iam.serviceAccountKeys.delete",
        &format!("{resource}/keys/{key}"),
        request_id(query)?,
        Value::Null,
    )?;
    state
        .delete(&principal, &resource, mutation, || {
            state.repo.plan_revoke_access_key(&target.email, &key)
        })
        .await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AccessKey {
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
    const RPC: &str = "iam.serviceAccountKeys.create";
    let (project, email) = path(account)?;
    let target = AccountTarget::new(&project, &email)?;
    let resource = target.name();
    let authorization = state.authorize_write(&principal, &resource, RPC).await?;
    let mutation = Mutation::new(
        &principal,
        RPC,
        &resource,
        body(input)?.request_id,
        Value::Null,
    )?
    .with_authorization(authorization);
    let mut candidate = None;
    let (key_id, _) = state
        .idempotency
        .execute_with_revision(&mutation.scope, &mutation.request, changed(), || async {
            let IamMutation {
                mut compares,
                ops,
                result: (id, secret),
            } = state.repo.plan_create_access_key(&target.email).await?;
            candidate = Some((id.clone(), secret));
            compares.extend(mutation.authorization.iter().cloned());
            Ok(MutationPlan {
                compares,
                ops,
                result: id,
            })
        })
        .await?;
    let secret = candidate.and_then(|(id, secret)| (id == key_id).then_some(secret));
    Ok((
        StatusCode::CREATED,
        [(CACHE_CONTROL, "no-store")],
        Json(AccessKey { key_id, secret }),
    ))
}
