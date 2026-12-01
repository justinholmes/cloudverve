use std::sync::Arc;

use axum::{
    extract::{rejection::PathRejection, Path, State},
    middleware,
    routing::get,
    Extension, Json, Router,
};
use cv_meta::MetaStore;
use uuid::Uuid;

use crate::{
    auth::authenticate, authorize, operations::valid_project_id, ApiError, AuthenticatedPrincipal,
    Operation, Operations, PolicySource, TokenVerifier,
};

/// Permission checked on the operation's parent project.
pub const GET_OPERATION_PERMISSION: &str = "longrunning.operations.get";

pub struct ApiState<S: ?Sized> {
    operations: Operations<S>,
    verifier: Arc<dyn TokenVerifier>,
    policies: Arc<dyn PolicySource>,
    legacy_creation_parent: Option<&'static str>,
}

impl<S: ?Sized> Clone for ApiState<S> {
    fn clone(&self) -> Self {
        Self {
            operations: self.operations.clone(),
            verifier: self.verifier.clone(),
            policies: self.policies.clone(),
            legacy_creation_parent: self.legacy_creation_parent,
        }
    }
}

impl<S: MetaStore + ?Sized> ApiState<S> {
    pub fn new(
        store: Arc<S>,
        verifier: Arc<dyn TokenVerifier>,
        policies: Arc<dyn PolicySource>,
    ) -> Self {
        Self {
            operations: Operations::new(store),
            verifier,
            policies,
            legacy_creation_parent: None,
        }
    }

    /// Restrict legacy creation operations without submitter metadata to organization operators.
    pub fn with_legacy_creation_parent(mut self, project: &'static str) -> Self {
        self.legacy_creation_parent = Some(project);
        self
    }
}

/// Builds the public health endpoint and the authenticated operation route.
pub fn router<S: MetaStore + ?Sized + 'static>(state: ApiState<S>) -> Router {
    Router::new()
        .route(
            "/v1/projects/{project}/operations/{name}",
            get(get_operation::<S>),
        )
        .route_layer(middleware::from_fn_with_state(
            state.verifier.clone(),
            authenticate,
        ))
        .route("/healthz", get(|| async { "ok" }))
        .method_not_allowed_fallback(|| async {
            ApiError::MethodNotAllowed("Method not allowed".into())
        })
        .fallback(|| async { ApiError::NotFound("Route not found".into()) })
        .with_state(state)
}

async fn get_operation<S: MetaStore + ?Sized>(
    State(state): State<ApiState<S>>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    path: Result<Path<(String, Uuid)>, PathRejection>,
) -> Result<Json<Operation>, ApiError> {
    let invalid_name = || ApiError::InvalidArgument("Invalid operation name".into());
    let Path((project, id)) = path.map_err(|_| invalid_name())?;
    if !valid_project_id(&project) {
        return Err(invalid_name());
    }
    let target = format!("projects/{project}");
    let (permission_target, permission) = if state.legacy_creation_parent == Some(project.as_str())
    {
        ("organizations/root", "resourcemanager.projects.create")
    } else {
        (target.as_str(), GET_OPERATION_PERMISSION)
    };
    authorize(
        &principal,
        permission_target,
        permission,
        state.policies.as_ref(),
    )
    .await?;
    let name = format!("{target}/operations/{id}");
    let operation = state
        .operations
        .get(&name)
        .await
        .map_err(|error| match error {
            ApiError::Unavailable(_) => error,
            _ => crate::operations::not_found(),
        })?;
    Ok(Json(operation))
}
