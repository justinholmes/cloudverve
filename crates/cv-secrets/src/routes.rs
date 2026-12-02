use std::sync::Arc;

use axum::{
    body::{Body, Bytes},
    extract::{
        rejection::{JsonRejection, PathRejection},
        DefaultBodyLimit, FromRequest, Path, Request, State,
    },
    http::{
        header::{CACHE_CONTROL, CONTENT_TYPE},
        StatusCode,
    },
    middleware,
    response::{IntoResponse, Response},
    routing::get,
    Extension, Json, Router,
};
use cv_api::{
    auth::{authenticate, invalid_bearer},
    ApiError, AuthenticatedPrincipal, TokenVerifier,
};
use cv_iam::{resource::valid_id, Policy, Principal};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    Payload, Result, Secret, SecretSettings, Secrets, Version, VersionAction, MAX_PAYLOAD_BYTES,
};

pub fn router(service: Secrets, verifier: Arc<dyn TokenVerifier>) -> Router {
    Router::new()
        .route(
            "/v1/projects/{project}/secrets",
            get(list_secrets).post(create_secret),
        )
        .route(
            "/v1/projects/{project}/secrets/{secret}",
            get(get_secret)
                .patch(update_secret)
                .delete(delete_secret)
                .post(secret_action),
        )
        .route(
            "/v1/projects/{project}/secrets/{secret}/versions",
            get(list_versions)
                .post(add_version)
                .layer(DefaultBodyLimit::max(
                    MAX_PAYLOAD_BYTES.div_ceil(3) * 4 + 1024,
                )),
        )
        .route(
            "/v1/projects/{project}/secrets/{secret}/versions/{version}",
            get(get_version).post(version_action),
        )
        .route_layer(middleware::from_fn_with_state(verifier, authenticate))
        .method_not_allowed_fallback(|| async {
            ApiError::MethodNotAllowed("Method not allowed".into())
        })
        .with_state(service)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    secret_id: String,
    secret: SecretSettings,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyRequest {
    policy: Policy,
}

#[derive(Serialize)]
struct SecretsList {
    secrets: Vec<Secret>,
}

#[derive(Serialize)]
struct VersionsList {
    versions: Vec<Version>,
}

#[derive(Serialize)]
struct AccessResponse {
    name: String,
    payload: Payload,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DestroyRequest {
    request_id: Option<Uuid>,
}

async fn create_secret(
    State(service): State<Secrets>,
    Extension(caller): Extension<AuthenticatedPrincipal>,
    path: ResultPath<String>,
    input: ResultJson<Create>,
) -> Result<(StatusCode, Json<Secret>)> {
    let Create { secret_id, secret } = json(input)?;
    let secret = service
        .create(&principal(caller)?, &path_value(path)?, &secret_id, secret)
        .await?;
    Ok((StatusCode::CREATED, Json(secret)))
}

async fn list_secrets(
    State(service): State<Secrets>,
    Extension(caller): Extension<AuthenticatedPrincipal>,
    path: ResultPath<String>,
) -> Result<Json<SecretsList>> {
    let secrets = service
        .list(&principal(caller)?, &path_value(path)?)
        .await?;
    Ok(Json(SecretsList { secrets }))
}

async fn get_secret(
    State(service): State<Secrets>,
    Extension(caller): Extension<AuthenticatedPrincipal>,
    path: ResultPath<(String, String)>,
) -> Result<Json<Secret>> {
    let (project, secret) = path_value(path)?;
    service
        .get(&principal(caller)?, &name(&project, &secret))
        .await
        .map(Json)
}

async fn update_secret(
    State(service): State<Secrets>,
    Extension(caller): Extension<AuthenticatedPrincipal>,
    path: ResultPath<(String, String)>,
    input: ResultJson<SecretSettings>,
) -> Result<Json<Secret>> {
    let (project, secret) = path_value(path)?;
    service
        .update(&principal(caller)?, &name(&project, &secret), json(input)?)
        .await
        .map(Json)
}

async fn delete_secret(
    State(service): State<Secrets>,
    Extension(caller): Extension<AuthenticatedPrincipal>,
    path: ResultPath<(String, String)>,
) -> Result<StatusCode> {
    let (project, secret) = path_value(path)?;
    service
        .delete(&principal(caller)?, &name(&project, &secret))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn secret_action(
    State(service): State<Secrets>,
    Extension(caller): Extension<AuthenticatedPrincipal>,
    path: ResultPath<(String, String)>,
    request: Request,
) -> Result<Json<Policy>> {
    let (project, segment) = path_value(path)?;
    let caller = principal(caller)?;
    let (secret, action) = action(&segment)?;
    let name = name(&project, secret);
    match action {
        "get-policy" => service.get_policy(&caller, &name).await.map(Json),
        "set-policy" => {
            let PolicyRequest { policy } = json(Json::from_request(request, &service).await)?;
            service.set_policy(&caller, &name, policy).await.map(Json)
        }
        _ => Err(unknown_action()),
    }
}

async fn list_versions(
    State(service): State<Secrets>,
    Extension(caller): Extension<AuthenticatedPrincipal>,
    path: ResultPath<(String, String)>,
) -> Result<Json<VersionsList>> {
    let (project, secret) = path_value(path)?;
    let versions = service
        .list_versions(&principal(caller)?, &name(&project, &secret))
        .await?;
    Ok(Json(VersionsList { versions }))
}

async fn add_version(
    State(service): State<Secrets>,
    Extension(caller): Extension<AuthenticatedPrincipal>,
    path: ResultPath<(String, String)>,
    input: ResultJson<Payload>,
) -> Result<(StatusCode, Json<Version>)> {
    let (project, secret) = path_value(path)?;
    let version = service
        .add_version(&principal(caller)?, &name(&project, &secret), json(input)?)
        .await?;
    Ok((StatusCode::CREATED, Json(version)))
}

async fn get_version(
    State(service): State<Secrets>,
    Extension(caller): Extension<AuthenticatedPrincipal>,
    path: ResultPath<(String, String, String)>,
) -> Result<Json<Version>> {
    let (project, secret, version) = path_value(path)?;
    service
        .get_version(&principal(caller)?, &name(&project, &secret), &version)
        .await
        .map(Json)
}

async fn version_action(
    State(service): State<Secrets>,
    Extension(caller): Extension<AuthenticatedPrincipal>,
    path: ResultPath<(String, String, String)>,
    request: Request,
) -> Result<Response> {
    let (project, secret, segment) = path_value(path)?;
    let (selector, action) = action(&segment)?;
    let name = name(&project, &secret);
    let caller = principal(caller)?;
    let action = match action {
        "access" => {
            let (version, payload) = service.access(&caller, &name, selector).await?;
            let mut body = Zeroizing::new(Vec::with_capacity(
                version.name.len() + payload.encoded_len() + 64,
            ));
            serde_json::to_writer(
                &mut *body,
                &AccessResponse {
                    name: version.name,
                    payload,
                },
            )
            .map_err(|_| ApiError::Internal("Unable to encode secret payload".into()))?;
            return Ok((
                [
                    (CACHE_CONTROL, "no-store"),
                    (CONTENT_TYPE, "application/json"),
                ],
                Body::from(Bytes::from_owner(body)),
            )
                .into_response());
        }
        "enable" => VersionAction::Enable,
        "disable" => VersionAction::Disable,
        "destroy" => {
            let body = Bytes::from_request(request, &service)
                .await
                .map_err(|_| invalid_json())?;
            let request_id = if body.is_empty() {
                None
            } else {
                let input: DestroyRequest =
                    serde_json::from_slice(&body).map_err(|_| invalid_json())?;
                input.request_id
            };
            let version = service
                .destroy_version(&caller, &name, selector, request_id)
                .await?;
            return Ok(Json(version).into_response());
        }
        _ => return Err(unknown_action()),
    };
    let version = service
        .change_version(&caller, &name, selector, action)
        .await?;
    Ok(Json(version).into_response())
}

type ResultPath<T> = std::result::Result<Path<T>, PathRejection>;
type ResultJson<T> = std::result::Result<Json<T>, JsonRejection>;

fn path_value<T>(input: ResultPath<T>) -> Result<T> {
    input
        .map(|Path(value)| value)
        .map_err(|_| crate::invalid_name())
}

fn json<T: DeserializeOwned>(input: ResultJson<T>) -> Result<T> {
    input.map(|Json(value)| value).map_err(|_| invalid_json())
}

fn invalid_json() -> ApiError {
    ApiError::InvalidArgument("Invalid secrets JSON body".into())
}

fn principal(value: AuthenticatedPrincipal) -> Result<Principal> {
    value.as_iam_principal().ok_or_else(invalid_bearer)
}

fn name(project: &str, secret: &str) -> String {
    format!("projects/{project}/secrets/{secret}")
}

fn action(segment: &str) -> Result<(&str, &str)> {
    let (id, action) = segment.rsplit_once(':').ok_or_else(unknown_action)?;
    // Version selectors can be 20-digit numbers or aliases and are further
    // validated by the facade.
    if !valid_id(id) {
        return Err(crate::invalid_name());
    }
    Ok((id, action))
}

fn unknown_action() -> ApiError {
    ApiError::NotFound("Unknown secret action".into())
}
