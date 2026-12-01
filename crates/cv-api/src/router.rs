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
    auth::authenticate, authorize, ApiError, AuthenticatedPrincipal, Operation, Operations,
    PolicySource, TokenVerifier,
};

/// Permission checked on the canonical operation resource name.
pub const GET_OPERATION_PERMISSION: &str = "longrunning.operations.get";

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
        .route("/v1/operations/{name}", get(get_operation::<S>))
        .route_layer(middleware::from_fn_with_state(
            state.verifier.clone(),
            authenticate,
        ))
        .route("/healthz", get(|| async { "ok" }))
        .fallback(|| async { ApiError::NotFound("Route not found".into()) })
        .with_state(state)
}

async fn get_operation<S: MetaStore + ?Sized>(
    State(state): State<ApiState<S>>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Json<Operation>, ApiError> {
    let Path(id) = path.map_err(|_| ApiError::InvalidArgument("Invalid operation name".into()))?;
    let name = format!("operations/{id}");
    authorize(
        &principal,
        &name,
        GET_OPERATION_PERMISSION,
        state.policies.as_ref(),
    )
    .await?;
    Ok(Json(state.operations.get(&name).await?))
}
