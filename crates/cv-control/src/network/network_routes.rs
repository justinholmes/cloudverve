use std::{collections::BTreeMap, sync::Arc};

use axum::{
    extract::{
        rejection::{JsonRejection, PathRejection, QueryRejection},
        Path, Query, State,
    },
    http::StatusCode,
    middleware,
    routing::get,
    Extension, Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cv_api::{
    auth::{authenticate, invalid_bearer},
    authorize, ApiError, AuthenticatedPrincipal, CanonicalRequest, IdemScope, Idempotency,
    PolicySource, TokenVerifier,
};
use cv_iam::{
    resource::{network_key, valid_id},
    ResourceKind,
};
use cv_meta::MetaStore;
use cv_net::model::{Ipv4Cidr, Network};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use super::ipam::{
    changed, decode_network, invalid, missing_network, network_prefix, project_id, resource,
    NetworkChange, NetworkRepo, NewNetwork,
};

struct NetworkRoutes<S: MetaStore + ?Sized> {
    repo: Arc<NetworkRepo<S>>,
    idempotency: Idempotency<S>,
    policies: Arc<dyn PolicySource>,
}

pub fn network_routes<S: MetaStore + ?Sized + 'static>(
    repo: Arc<NetworkRepo<S>>,
    verifier: Arc<dyn TokenVerifier>,
    policies: Arc<dyn PolicySource>,
) -> Router {
    let state = Arc::new(NetworkRoutes {
        idempotency: Idempotency::new(repo.store.clone()),
        repo,
        policies,
    });
    Router::new()
        .route(
            "/v1/projects/{project}/networks",
            get(list::<S>).post(create::<S>),
        )
        .route(
            "/v1/projects/{project}/networks/{network}",
            get(read::<S>).patch(update::<S>).delete(delete::<S>),
        )
        .route_layer(middleware::from_fn_with_state(verifier, authenticate))
        .method_not_allowed_fallback(|| async {
            ApiError::MethodNotAllowed("Method not allowed".into())
        })
        .with_state(state)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateNetwork {
    network_id: String,
    cidr: Ipv4Cidr,
    #[serde(default)]
    labels: BTreeMap<String, String>,
    request_id: Uuid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateLabels {
    labels: BTreeMap<String, String>,
    request_id: Uuid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteNetwork {
    request_id: Uuid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    page_size: Option<usize>,
    page_token: Option<String>,
}

#[derive(Serialize)]
struct NetworkPage {
    networks: Vec<Network>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_page_token: Option<String>,
}

async fn list<S: MetaStore + ?Sized>(
    State(state): State<Arc<NetworkRoutes<S>>>,
    Extension(caller): Extension<AuthenticatedPrincipal>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<Page>, QueryRejection>,
) -> Result<Json<NetworkPage>, ApiError> {
    let Path(project) = path.map_err(|_| invalid("Invalid project ID"))?;
    project_id(&project)?;
    authorize(
        &caller,
        &format!("projects/{project}"),
        "compute:networks.list",
        state.policies.as_ref(),
    )
    .await?;
    let Query(Page {
        page_size,
        page_token,
    }) = query.map_err(|_| invalid("Invalid network page"))?;
    let limit = page_size.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(invalid("Network page size must be between 1 and 100"));
    }
    let cursor = page_token
        .as_deref()
        .map(|token| page_cursor(&project, token))
        .transpose()?;
    state.repo.require_live_project(&project).await?;
    let (mut entries, _) = state
        .repo
        .store
        .range_after(&network_prefix(&project), cursor.as_deref(), limit + 1)
        .await?;
    let more = entries.len() > limit;
    entries.truncate(limit);
    let next_page_token = entries
        .last()
        .filter(|_| more)
        .map(|entry| URL_SAFE_NO_PAD.encode(&entry.key));
    let networks = entries
        .iter()
        .map(|entry| decode_network(entry, &project))
        .collect::<Result<_, _>>()?;
    Ok(Json(NetworkPage {
        networks,
        next_page_token,
    }))
}

fn page_cursor(project: &str, token: &str) -> Result<Vec<u8>, ApiError> {
    let bad_page = || invalid("Invalid network page token");
    if token.len() > 200 {
        return Err(bad_page());
    }
    let key = URL_SAFE_NO_PAD.decode(token).map_err(|_| bad_page())?;
    let name = std::str::from_utf8(&key)
        .ok()
        .and_then(|key| key.strip_prefix("/compute/"))
        .ok_or_else(bad_page)?;
    let name = resource(name, ResourceKind::Network).map_err(|_| bad_page())?;
    if name.project() != Some(project) {
        return Err(bad_page());
    }
    Ok(key)
}

async fn read<S: MetaStore + ?Sized>(
    State(state): State<Arc<NetworkRoutes<S>>>,
    Extension(caller): Extension<AuthenticatedPrincipal>,
    path: Result<Path<(String, String)>, PathRejection>,
) -> Result<Json<Network>, ApiError> {
    let Path((project, id)) = path.map_err(|_| invalid("Invalid network name"))?;
    let name = network_name(&project, &id)?;
    authorize(
        &caller,
        &name,
        "compute:networks.get",
        state.policies.as_ref(),
    )
    .await?;
    state.repo.require_live_project(&project).await?;
    let key = network_key(resource(&name, ResourceKind::Network)?)
        .map_err(|_| invalid("Invalid network name"))?;
    let entry = state
        .repo
        .store
        .get(&key)
        .await?
        .ok_or_else(missing_network)?;
    Ok(Json(decode_network(&entry, &project)?))
}

async fn create<S: MetaStore + ?Sized>(
    State(state): State<Arc<NetworkRoutes<S>>>,
    Extension(caller): Extension<AuthenticatedPrincipal>,
    path: Result<Path<String>, PathRejection>,
    body: Result<Json<CreateNetwork>, JsonRejection>,
) -> Result<(StatusCode, Json<Network>), ApiError> {
    let Path(project) = path.map_err(|_| invalid("Invalid project ID"))?;
    let Json(body) = body.map_err(json_error)?;
    let name = network_name(&project, &body.network_id)?;
    let request = CanonicalRequest::new(
        body.request_id,
        &name,
        json!({"cidr": body.cidr, "labels": body.labels}),
    )?;
    let change = NetworkChange::Create(NewNetwork {
        name,
        cidr: body.cidr,
        labels: body.labels,
    });
    let result = state
        .mutate(
            &caller,
            &format!("projects/{project}"),
            "compute:networks.create",
            &request,
            change,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(result.ok_or_else(super::ipam::corrupt)?),
    ))
}

async fn update<S: MetaStore + ?Sized>(
    State(state): State<Arc<NetworkRoutes<S>>>,
    Extension(caller): Extension<AuthenticatedPrincipal>,
    path: Result<Path<(String, String)>, PathRejection>,
    body: Result<Json<UpdateLabels>, JsonRejection>,
) -> Result<Json<Network>, ApiError> {
    let Path((project, id)) = path.map_err(|_| invalid("Invalid network name"))?;
    let name = network_name(&project, &id)?;
    let Json(body) = body.map_err(json_error)?;
    let request = CanonicalRequest::new(body.request_id, &name, json!({"labels": body.labels}))?;
    let change = NetworkChange::UpdateLabels {
        name: name.clone(),
        labels: body.labels,
    };
    let result = state
        .mutate(&caller, &name, "compute:networks.update", &request, change)
        .await?;
    Ok(Json(result.ok_or_else(super::ipam::corrupt)?))
}

async fn delete<S: MetaStore + ?Sized>(
    State(state): State<Arc<NetworkRoutes<S>>>,
    Extension(caller): Extension<AuthenticatedPrincipal>,
    path: Result<Path<(String, String)>, PathRejection>,
    query: Result<Query<DeleteNetwork>, QueryRejection>,
) -> Result<StatusCode, ApiError> {
    let Path((project, id)) = path.map_err(|_| invalid("Invalid network name"))?;
    let name = network_name(&project, &id)?;
    let Query(body) = query.map_err(|_| invalid("Invalid request ID"))?;
    let request = CanonicalRequest::new(body.request_id, &name, serde_json::Value::Null)?;
    let change = NetworkChange::Delete { name: name.clone() };
    state
        .mutate(&caller, &name, "compute:networks.delete", &request, change)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

impl<S: MetaStore + ?Sized> NetworkRoutes<S> {
    async fn mutate(
        &self,
        caller: &AuthenticatedPrincipal,
        target: &str,
        permission: &'static str,
        request: &CanonicalRequest,
        change: NetworkChange,
    ) -> Result<Option<Network>, ApiError> {
        let principal = caller.as_iam_principal().ok_or_else(invalid_bearer)?;
        let scope = IdemScope {
            principal: principal.stable_identity(),
            method: permission,
        };
        let conflict = changed();
        for _ in 0..3 {
            let authorization = self
                .policies
                .authorize_mutation(caller, target, permission)
                .await?;
            let result = self
                .idempotency
                .execute_with_revision(&scope, request, conflict.clone(), || async {
                    let mut plan = self.repo.plan_network(&principal, change.clone()).await?;
                    for compare in authorization {
                        if !plan.compares.contains(&compare) {
                            plan.compares.push(compare);
                        }
                    }
                    Ok(plan)
                })
                .await;
            match result {
                Err(error) if error == conflict => continue,
                result => return result.map(|(result, _)| result),
            }
        }
        Err(conflict)
    }
}

fn network_name(project: &str, network: &str) -> Result<String, ApiError> {
    project_id(project)?;
    if !valid_id(network) {
        return Err(invalid("Invalid network ID"));
    }
    Ok(format!("projects/{project}/networks/{network}"))
}

fn json_error(error: JsonRejection) -> ApiError {
    if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
        return ApiError::ResourceExhausted("Network request exceeds the body size limit".into());
    }
    invalid("Invalid network request body")
}
