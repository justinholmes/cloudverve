use std::sync::Arc;

use axum::{
    extract::{rejection::PathRejection, Path, State},
    middleware,
    routing::get,
    Extension, Json, Router,
};
use cv_iam::{resource::valid_project_id, ResourceName};
use cv_meta::MetaStore;

use crate::{
    auth::{authenticate, permission_result},
    ApiError, AuthenticatedPrincipal, Operation, Operations, PolicyDecision, PolicySource,
    TokenVerifier,
};

/// Permission checked on the operation's parent project.
pub const GET_OPERATION_PERMISSION: &str = "operations:operations.get";

pub struct ApiState<S: ?Sized> {
    operations: Operations<S>,
    verifier: Arc<dyn TokenVerifier>,
    policies: Arc<dyn PolicySource>,
}

impl<S: ?Sized> Clone for ApiState<S> {
    fn clone(&self) -> Self {
        Self {
            operations: self.operations.clone(),
            verifier: self.verifier.clone(),
            policies: self.policies.clone(),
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
        }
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
    path: Result<Path<(String, String)>, PathRejection>,
) -> Result<Json<Operation>, ApiError> {
    let invalid_name = || ApiError::InvalidArgument("Invalid operation name".into());
    let Path((project, id)) = path.map_err(|_| invalid_name())?;
    if !valid_project_id(&project) {
        return Err(invalid_name());
    }
    let target = format!("projects/{project}");
    let name = format!("{target}/operations/{id}");
    ResourceName::parse(&name).map_err(|_| invalid_name())?;
    let decision = state
        .policies
        .has_permission(&principal, &target, GET_OPERATION_PERMISSION)
        .await;
    if decision != PolicyDecision::Deny {
        permission_result(decision)?;
        let (operation, committed_target) =
            state
                .operations
                .get_with_target(&name)
                .await
                .map_err(|error| match error {
                    ApiError::Unavailable(_) => error,
                    _ => crate::operations::not_found(),
                })?;
        if let Some(target) = committed_target.as_deref().filter(|target| {
            ResourceName::parse(target).is_ok_and(|name| {
                matches!(
                    name.kind(),
                    cv_iam::ResourceKind::Disk
                        | cv_iam::ResourceKind::DiskSnapshot
                        | cv_iam::ResourceKind::Vm
                )
            })
        }) {
            if operation.name != name {
                return Err(crate::operations::not_found());
            }
            return operation.storage_view(target).map(Json);
        }
        return Ok(Json(operation));
    }

    let hidden = || {
        if crate::operations::originated_firewall_id(&id) {
            crate::operations::not_found()
        } else {
            ApiError::PermissionDenied("Permission denied".into())
        }
    };
    let (operation, access, origin) = state
        .operations
        .get_with_firewall_access(&name)
        .await
        .map_err(|error| match error {
            ApiError::Unavailable(_) => error,
            _ => hidden(),
        })?;
    let access = access.ok_or_else(hidden)?;
    if origin.is_some() {
        let target =
            ResourceName::parse(&access.target).map_err(|_| crate::operations::not_found())?;
        if target.kind() == cv_iam::ResourceKind::Firewall
            && target.project() == Some(project.as_str())
            && principal
                .as_iam_principal()
                .is_some_and(|caller| caller.stable_identity() == access.submitter)
        {
            return Ok(Json(operation));
        }
        return Err(crate::operations::not_found());
    }
    permission_result(
        state
            .policies
            .can_read_firewall_operation(&principal, &name, &access)
            .await,
    )?;
    Ok(Json(operation))
}
