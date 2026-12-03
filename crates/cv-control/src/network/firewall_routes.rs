//! Authenticated, idempotent desired firewall API.

use std::sync::Arc;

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
    Operation, PolicySource, TokenVerifier,
};
use cv_iam::{resource::valid_id, ResourceKind};
use cv_meta::MetaStore;
use cv_net::model::{Action, Direction, FirewallRule, Ipv4Cidr, Protocol};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    convergence::{decode_rule, missing_rule, rule_key, rule_prefix},
    ipam::{changed, invalid, project_id, resource},
    DesiredFirewall, FirewallChange, NetworkController,
};

struct FirewallRoutes<S: MetaStore + ?Sized> {
    controller: Arc<NetworkController<S>>,
    idempotency: Idempotency<S>,
    policies: Arc<dyn PolicySource>,
}

pub fn firewall_routes<S: MetaStore + ?Sized + 'static>(
    repo: Arc<NetworkController<S>>,
    verifier: Arc<dyn TokenVerifier>,
    policies: Arc<dyn PolicySource>,
) -> Router {
    let state = Arc::new(FirewallRoutes {
        idempotency: Idempotency::new(repo.repo.store.clone()),
        controller: repo,
        policies,
    });
    Router::new()
        .route(
            "/v1/projects/{project}/firewalls",
            get(list::<S>).post(create::<S>),
        )
        .route(
            "/v1/projects/{project}/firewalls/{firewall}",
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
struct RuleWrite {
    firewall_id: Option<String>,
    priority: u16,
    direction: Direction,
    action: Action,
    protocol: Protocol,
    source: Option<Ipv4Cidr>,
    destination: Option<Ipv4Cidr>,
    destination_ports: Option<(u16, u16)>,
    request_id: Uuid,
}

impl RuleWrite {
    fn rule(self, name: String) -> FirewallRule {
        FirewallRule {
            name,
            priority: self.priority,
            direction: self.direction,
            action: self.action,
            protocol: self.protocol,
            source: self.source,
            destination: self.destination,
            destination_ports: self.destination_ports,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteRule {
    request_id: Uuid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    page_size: Option<usize>,
    page_token: Option<String>,
}

#[derive(Serialize)]
struct FirewallPage {
    firewalls: Vec<DesiredFirewall>,
    generation: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_page_token: Option<String>,
}

async fn list<S: MetaStore + ?Sized>(
    State(state): State<Arc<FirewallRoutes<S>>>,
    Extension(caller): Extension<AuthenticatedPrincipal>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<Page>, QueryRejection>,
) -> Result<Json<FirewallPage>, ApiError> {
    let Path(project) = path.map_err(|_| invalid("Invalid project ID"))?;
    project_id(&project)?;
    authorize(
        &caller,
        &format!("projects/{project}"),
        "compute:firewalls.list",
        state.policies.as_ref(),
    )
    .await?;
    let Query(Page {
        page_size,
        page_token,
    }) = query.map_err(|_| invalid("Invalid firewall page"))?;
    let limit = page_size.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(invalid("Firewall page size must be between 1 and 100"));
    }
    let cursor = page_token
        .as_deref()
        .map(|token| page_cursor(&project, token))
        .transpose()?;
    let repo = &state.controller.repo;
    let mut compares = state.controller.project_fences(&project).await?;
    let (generation, policy_fence) = state.controller.policy_version(&project).await?;
    let (mut entries, _) = repo
        .store
        .range_after(&rule_prefix(&project), cursor.as_deref(), limit + 1)
        .await?;
    compares.push(policy_fence);
    state.controller.commit(compares, vec![]).await?;
    let more = entries.len() > limit;
    entries.truncate(limit);
    let next_page_token = entries
        .last()
        .filter(|_| more)
        .map(|entry| URL_SAFE_NO_PAD.encode(&entry.key));
    let firewalls = entries
        .iter()
        .map(|entry| {
            Ok(DesiredFirewall {
                rule: decode_rule(&project, entry)?,
                generation,
            })
        })
        .collect::<Result<_, ApiError>>()?;
    Ok(Json(FirewallPage {
        firewalls,
        generation,
        next_page_token,
    }))
}

async fn read<S: MetaStore + ?Sized>(
    State(state): State<Arc<FirewallRoutes<S>>>,
    Extension(caller): Extension<AuthenticatedPrincipal>,
    path: Result<Path<(String, String)>, PathRejection>,
) -> Result<Json<DesiredFirewall>, ApiError> {
    let Path((project, id)) = path.map_err(|_| invalid("Invalid firewall name"))?;
    let name = firewall_name(&project, &id)?;
    authorize(
        &caller,
        &name,
        "compute:firewalls.get",
        state.policies.as_ref(),
    )
    .await?;
    let repo = &state.controller.repo;
    let mut compares = state.controller.project_fences(&project).await?;
    let (generation, policy_fence) = state.controller.policy_version(&project).await?;
    let entry = repo.store.get(&rule_key(&name)).await?;
    compares.push(policy_fence);
    state.controller.commit(compares, vec![]).await?;
    let rule = decode_rule(&project, &entry.ok_or_else(missing_rule)?)?;
    Ok(Json(DesiredFirewall { rule, generation }))
}

async fn create<S: MetaStore + ?Sized>(
    State(state): State<Arc<FirewallRoutes<S>>>,
    Extension(caller): Extension<AuthenticatedPrincipal>,
    path: Result<Path<String>, PathRejection>,
    body: Result<Json<RuleWrite>, JsonRejection>,
) -> Result<(StatusCode, Json<Operation>), ApiError> {
    let Path(project) = path.map_err(|_| invalid("Invalid project ID"))?;
    let Json(body) = body.map_err(json_error)?;
    let id = body
        .firewall_id
        .as_deref()
        .ok_or_else(|| invalid("Firewall ID is required"))?;
    let name = firewall_name(&project, id)?;
    let request_id = body.request_id;
    state
        .mutate(
            &caller,
            &format!("projects/{project}"),
            request_id,
            FirewallChange::Create(body.rule(name)),
        )
        .await
}

async fn update<S: MetaStore + ?Sized>(
    State(state): State<Arc<FirewallRoutes<S>>>,
    Extension(caller): Extension<AuthenticatedPrincipal>,
    path: Result<Path<(String, String)>, PathRejection>,
    body: Result<Json<RuleWrite>, JsonRejection>,
) -> Result<(StatusCode, Json<Operation>), ApiError> {
    let Path((project, id)) = path.map_err(|_| invalid("Invalid firewall name"))?;
    let name = firewall_name(&project, &id)?;
    let Json(body) = body.map_err(json_error)?;
    if body.firewall_id.is_some() {
        return Err(invalid("Firewall ID cannot appear in an update"));
    }
    let request_id = body.request_id;
    state
        .mutate(
            &caller,
            &name,
            request_id,
            FirewallChange::Update(body.rule(name.clone())),
        )
        .await
}

async fn delete<S: MetaStore + ?Sized>(
    State(state): State<Arc<FirewallRoutes<S>>>,
    Extension(caller): Extension<AuthenticatedPrincipal>,
    path: Result<Path<(String, String)>, PathRejection>,
    query: Result<Query<DeleteRule>, QueryRejection>,
) -> Result<(StatusCode, Json<Operation>), ApiError> {
    let Path((project, id)) = path.map_err(|_| invalid("Invalid firewall name"))?;
    let name = firewall_name(&project, &id)?;
    let Query(body) = query.map_err(|_| invalid("Invalid request ID"))?;
    state
        .mutate(
            &caller,
            &name,
            body.request_id,
            FirewallChange::Delete { name: name.clone() },
        )
        .await
}

impl<S: MetaStore + ?Sized> FirewallRoutes<S> {
    async fn mutate(
        &self,
        caller: &AuthenticatedPrincipal,
        scope: &str,
        request_id: Uuid,
        change: FirewallChange,
    ) -> Result<(StatusCode, Json<Operation>), ApiError> {
        self.controller
            .repo
            .recovery_gate()
            .check(&super::recovery::RecoveryScope::Allocation)
            .await?;
        let principal = caller.as_iam_principal().ok_or_else(invalid_bearer)?;
        let (target, permission, _) = change.access();
        let params = match &change {
            FirewallChange::Create(rule) | FirewallChange::Update(rule) => {
                serde_json::to_value(rule).map_err(|_| super::ipam::corrupt())?
            }
            FirewallChange::Delete { .. } => serde_json::Value::Null,
        };
        let request = CanonicalRequest::new(request_id, target, params)?;
        let receipt_scope = IdemScope {
            principal: principal.stable_identity(),
            method: permission,
        };
        let conflict = changed();
        for _ in 0..3 {
            let authorization = self
                .policies
                .authorize_mutation(caller, scope, permission)
                .await?;
            let result = self
                .idempotency
                .execute_with_revision(&receipt_scope, &request, conflict.clone(), || async {
                    let mut plan = self
                        .controller
                        .plan_firewall(&principal, change.clone())
                        .await?;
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
                result => {
                    return result.map(|(operation, _)| (StatusCode::ACCEPTED, Json(operation)))
                }
            }
        }
        Err(conflict)
    }
}

fn firewall_name(project: &str, id: &str) -> Result<String, ApiError> {
    project_id(project)?;
    if !valid_id(id) {
        return Err(invalid("Invalid firewall ID"));
    }
    Ok(format!("projects/{project}/firewalls/{id}"))
}

fn page_cursor(project: &str, token: &str) -> Result<Vec<u8>, ApiError> {
    let bad_page = || invalid("Invalid firewall page token");
    if token.len() > 200 {
        return Err(bad_page());
    }
    let key = URL_SAFE_NO_PAD.decode(token).map_err(|_| bad_page())?;
    let name = std::str::from_utf8(&key)
        .ok()
        .and_then(|key| key.strip_prefix("/compute/"))
        .ok_or_else(bad_page)?;
    if resource(name, ResourceKind::Firewall)
        .map_err(|_| bad_page())?
        .project()
        != Some(project)
    {
        return Err(bad_page());
    }
    Ok(key)
}

fn json_error(error: JsonRejection) -> ApiError {
    if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
        return ApiError::ResourceExhausted("Firewall request exceeds the body size limit".into());
    }
    invalid("Invalid firewall request body")
}
