use std::{error::Error, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use axum::{
    extract::{
        rejection::{PathRejection, QueryRejection},
        Path, Query, State,
    },
    http::StatusCode,
    middleware,
    routing::get,
    Extension, Json, Router,
};
use cv_api::{
    auth::authenticate, authorize, ApiError, AuthenticatedPrincipal, PolicySource, TokenVerifier,
};
use cv_control::{listener::TlsFiles, service_tokens::ServiceTokens};
use cv_fabric::transport;
use cv_iam::{resource::valid_uuid, IamRepo, ORGANIZATION_ROOT};
use cv_meta::MetaStore;
use cv_registry::{
    service::RegistryService, IssuerRetirement, NodeStatus, RegistryError, RegistryRepo,
    DEFAULT_LEASE_TTL_S,
};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tonic::transport::Server;
use uuid::Uuid;

pub type RegionalRegistry = Arc<RegistryRepo<dyn MetaStore>>;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub region: String,
    pub node_id: String,
    listen: SocketAddr,
    trust_roots: PathBuf,
    identity: TlsFiles,
    #[serde(default = "default_ttl")]
    lease_ttl_seconds: u32,
}

impl Settings {
    pub fn check_meta_isolation(&self, meta: &cv_meta::TlsPaths) -> Result<(), Box<dyn Error>> {
        let roots = cv_tls::load_roots(&self.trust_roots)?;
        let peers = cv_tls::load_roots(&meta.ca)?;
        if roots.roots.iter().any(|root| {
            peers
                .roots
                .iter()
                .any(|peer| root.subject_public_key_info == peer.subject_public_key_info)
        }) {
            return Err("MetaStore peers and the registry require distinct issuing CA keys".into());
        }
        let registry = cv_tls::load_cert_chain(&self.identity.cert)?;
        let peer = cv_tls::load_cert_chain(&meta.cert)?;
        let (_, registry) = x509_parser::parse_x509_certificate(registry[0].as_ref())
            .map_err(|_| "invalid registry certificate")?;
        let (_, peer) = x509_parser::parse_x509_certificate(peer[0].as_ref())
            .map_err(|_| "invalid MetaStore peer certificate")?;
        if registry.public_key().raw == peer.public_key().raw {
            return Err("MetaStore peers and the registry require distinct leaf keys".into());
        }
        Ok(())
    }
}

fn default_ttl() -> u32 {
    DEFAULT_LEASE_TTL_S
}

pub struct FabricRegistry {
    listener: TcpListener,
    tls: Arc<rustls::ServerConfig>,
    service: RegistryService<dyn MetaStore>,
    pub repo: RegionalRegistry,
}

impl FabricRegistry {
    pub async fn bind(
        settings: Settings,
        store: Arc<dyn MetaStore>,
        registry_store: Arc<dyn MetaStore>,
        issuer_retirement: Option<Arc<dyn IssuerRetirement>>,
        tokens: &ServiceTokens,
    ) -> Result<Self, Box<dyn Error>> {
        let make_repo = |store| -> Result<_, RegistryError> {
            Ok(Arc::new(
                RegistryRepo::new(store, settings.region.clone())?
                    .with_lease_ttl(settings.lease_ttl_seconds)?
                    .with_issuer_retirement(issuer_retirement.clone()),
            ))
        };
        let repo = make_repo(store.clone())?;
        let service = RegistryService::new(
            settings.node_id,
            repo.clone(),
            IamRepo::from_shared(store),
            tokens.trust(),
            tokens.issuer_keys()?,
        )?
        .with_mutation_repo(make_repo(registry_store)?);
        let roots = cv_tls::load_roots(&settings.trust_roots)?;
        let identity = cv_tls::load_cert_resolver(&settings.identity.cert, &settings.identity.key)?;
        let tls = transport::server_tls(identity, roots)?;
        let listener = TcpListener::bind(settings.listen).await?;
        Ok(Self {
            listener,
            tls,
            service,
            repo,
        })
    }

    pub async fn serve(self) -> Result<(), tonic::transport::Error> {
        Server::builder()
            .timeout(transport::RPC_TIMEOUT)
            .max_connection_age(Duration::from_secs(30 * 60))
            .max_connection_age_grace(transport::RPC_TIMEOUT)
            .add_service(self.service.into_rpc())
            .serve_with_incoming(transport::incoming(self.listener, self.tls))
            .await
    }
}

struct Nodes {
    repo: RegionalRegistry,
    policies: Arc<dyn PolicySource>,
}

pub fn router(
    repo: RegionalRegistry,
    verifier: Arc<dyn TokenVerifier>,
    policies: Arc<dyn PolicySource>,
) -> Router {
    Router::new()
        .route("/v1/org/nodes", get(list))
        .route(
            "/v1/org/nodes/{node}",
            get(get_node).delete(delete).post(node_action),
        )
        .route_layer(middleware::from_fn_with_state(verifier, authenticate))
        .with_state(Arc::new(Nodes { repo, policies }))
}

async fn list(
    State(state): State<Arc<Nodes>>,
    Extension(caller): Extension<AuthenticatedPrincipal>,
) -> Result<Json<NodeList>, ApiError> {
    authorize(
        &caller,
        ORGANIZATION_ROOT,
        "org:nodes.list",
        state.policies.as_ref(),
    )
    .await?;
    let nodes = state.repo.list().await.map_err(api_error)?;
    Ok(Json(NodeList { nodes }))
}

#[derive(Serialize)]
struct NodeList {
    nodes: Vec<NodeStatus>,
}

async fn get_node(
    State(state): State<Arc<Nodes>>,
    Extension(caller): Extension<AuthenticatedPrincipal>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<NodeStatus>, ApiError> {
    authorize(
        &caller,
        ORGANIZATION_ROOT,
        "org:nodes.get",
        state.policies.as_ref(),
    )
    .await?;
    let node = node_id(path)?;
    let status = state
        .repo
        .get(&node)
        .await
        .map_err(api_error)?
        .ok_or_else(|| ApiError::NotFound("Node not found".into()))?;
    Ok(Json(status))
}

async fn node_action(
    State(state): State<Arc<Nodes>>,
    Extension(caller): Extension<AuthenticatedPrincipal>,
    path: Result<Path<String>, PathRejection>,
) -> Result<StatusCode, ApiError> {
    let Path(path) = path.map_err(|_| ApiError::InvalidArgument("Invalid node action".into()))?;
    let (node, action) = path
        .split_once(':')
        .ok_or_else(|| ApiError::NotFound("Unknown node action".into()))?;
    let permission = match action {
        "cordon" => "org:nodes.cordon",
        "drain" => "org:nodes.drain",
        _ => return Err(ApiError::NotFound("Unknown node action".into())),
    };
    let authorization = state
        .policies
        .authorize_mutation(&caller, ORGANIZATION_ROOT, permission)
        .await?;
    match action {
        "cordon" => state.repo.cordon_fenced(node, &authorization).await,
        _ => state.repo.drain_fenced(node, &authorization).await,
    }
    .map_err(api_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct DeleteNode {
    assignment_id: Option<String>,
}

async fn delete(
    State(state): State<Arc<Nodes>>,
    Extension(caller): Extension<AuthenticatedPrincipal>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<DeleteNode>, QueryRejection>,
) -> Result<StatusCode, ApiError> {
    let authorization = state
        .policies
        .authorize_mutation(&caller, ORGANIZATION_ROOT, "org:nodes.delete")
        .await?;
    let node = node_id(path)?;
    let invalid = || ApiError::InvalidArgument("A canonical assignment_id UUID is required".into());
    let Query(request) = query.map_err(|_| invalid())?;
    if let Some(id) = request.assignment_id {
        if !valid_uuid(&id) {
            return Err(invalid());
        }
        let assignment = Uuid::parse_str(&id).map_err(|_| invalid())?;
        state
            .repo
            .delete_fenced(&node, assignment, &authorization)
            .await
            .map_err(api_error)?;
    } else {
        state
            .repo
            .delete_legacy_fenced(&node, &authorization)
            .await
            .map_err(|error| match error {
                RegistryError::AssignmentMismatch => invalid(),
                error => api_error(error),
            })?;
    }
    Ok(StatusCode::NO_CONTENT)
}

fn node_id(path: Result<Path<String>, PathRejection>) -> Result<String, ApiError> {
    path.map(|Path(node)| node)
        .map_err(|_| ApiError::InvalidArgument("Invalid node ID".into()))
}

fn api_error(error: RegistryError) -> ApiError {
    match error {
        RegistryError::InvalidNodeId => ApiError::InvalidArgument("Invalid node ID".into()),
        RegistryError::NotAdmitted | RegistryError::Retired => {
            ApiError::NotFound("Node not found".into())
        }
        RegistryError::AssignmentMismatch => ApiError::FailedPrecondition(error.to_string()),
        RegistryError::IssuerNotFenced => ApiError::FailedPrecondition(error.to_string()),
        RegistryError::IssuerUnavailable(_) => ApiError::Unavailable(error.to_string()),
        RegistryError::AuthorizationChanged => {
            ApiError::Aborted("Authorization or node record changed".into())
        }
        RegistryError::Store(error) => error.into(),
        _ => {
            tracing::error!(%error, "Node API failed");
            ApiError::Internal("Node operation failed".into())
        }
    }
}
