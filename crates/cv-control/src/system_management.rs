use std::sync::Arc;

use axum::{
    extract::{Path, State},
    http::StatusCode,
    middleware,
    routing::{delete, post},
    Extension, Json, Router,
};
use cv_api::{auth::authenticate, ApiError, AuthenticatedPrincipal, TokenVerifier};
use cv_iam::{InstanceRegistration, InstanceSpec};
use serde::Deserialize;

use crate::auth::IamAuth;

pub fn router(auth: Arc<IamAuth>) -> Router {
    let verifier: Arc<dyn TokenVerifier> = auth.clone();
    Router::new()
        .route(
            "/v1/projects/cv-system/instance-registrations",
            post(register),
        )
        .route(
            "/v1/projects/cv-system/assignments/{assignment}",
            delete(retire),
        )
        .route_layer(middleware::from_fn_with_state(verifier, authenticate))
        .with_state(auth)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistrationRequest {
    instance: InstanceSpec,
    account: String,
    account_uid: String,
}

async fn register(
    State(auth): State<Arc<IamAuth>>,
    Extension(caller): Extension<AuthenticatedPrincipal>,
    Json(request): Json<RegistrationRequest>,
) -> Result<(StatusCode, Json<InstanceRegistration>), ApiError> {
    let caller = caller
        .as_iam_principal()
        .ok_or(cv_iam::IamError::Unauthenticated)?;
    let result = auth
        .repo
        .register_system_instance(
            &caller,
            request.instance,
            &request.account,
            &request.account_uid,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(result)))
}

async fn retire(
    State(auth): State<Arc<IamAuth>>,
    Extension(caller): Extension<AuthenticatedPrincipal>,
    Path(assignment): Path<String>,
) -> Result<StatusCode, ApiError> {
    let caller = caller
        .as_iam_principal()
        .ok_or(cv_iam::IamError::Unauthenticated)?;
    auth.repo
        .retire_system_assignment(&caller, &assignment)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
