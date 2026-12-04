use std::{
    any::Any,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use cv_fabric::{
    service::{
        AssignmentAuthorizer, IamServiceAuthorizer, IssuerKeys, NodeTarget, RpcTarget,
        ServiceAuthError, ServiceCaller, ServiceGrant, ServiceMethod, ServiceTrust,
        ServiceVerifier,
    },
    transport::BoundPeer,
    CredentialKind,
};
use cv_iam::{ComponentKind, IamError, IamRepo, Member, ResourceName, ServiceResource};
use cv_meta::{Compare, MetaStore};
use sha2::{Digest, Sha256};
use tokio::time::timeout_at;
use tonic::{Request, Status};

use super::{
    network_command_method,
    rpc::{CommandAuthorization, CommandDecision},
};
use crate::{NodeAssignment, RegistryError, RegistryRepo};

/// Digest BTree-ordered encoded comparisons so the recheck binds every fence.
pub fn command_fence_digest(compares: &[Compare]) -> Result<[u8; 32], serde_json::Error> {
    let mut records = compares
        .iter()
        .map(serde_json::to_vec)
        .collect::<Result<Vec<_>, _>>()?;
    records.sort_unstable();
    records.dedup();
    Ok(Sha256::digest(serde_json::to_vec(&records)?).into())
}

pub struct CommandAuthorizationService<S: MetaStore + ?Sized> {
    iam: IamRepo<S>,
    issuer: Arc<IssuerKeys>,
    verifier: ServiceVerifier,
}

impl<S: MetaStore + ?Sized + 'static> CommandAuthorizationService<S> {
    pub fn new(
        iam: IamRepo<S>,
        issuer: Arc<IssuerKeys>,
        trust: Arc<ServiceTrust>,
        registry: Arc<RegistryRepo<S>>,
    ) -> Self {
        let authorizer =
            IamServiceAuthorizer::new(iam.clone(), Arc::new(RegistryAssignment(registry)));
        let verifier = ServiceVerifier::new(trust, issuer.clone(), Arc::new(authorizer));
        Self {
            iam,
            issuer,
            verifier,
        }
    }

    pub(super) async fn decide(
        &self,
        repo: &RegistryRepo<S>,
        peer: &BoundPeer,
        request: Request<CommandAuthorization>,
    ) -> Result<CommandDecision, Status> {
        timeout_at(peer.deadline(), self.decide_current(repo, peer, request))
            .await
            .map_err(|_| Status::deadline_exceeded("command decision deadline elapsed"))?
            .map_err(Into::into)
    }

    async fn decide_current(
        &self,
        repo: &RegistryRepo<S>,
        peer: &BoundPeer,
        request: Request<CommandAuthorization>,
    ) -> Result<CommandDecision, ServiceAuthError> {
        let observed = SystemTime::now();
        let query = request.get_ref();
        if query.target_region != repo.region()
            || query.target_node != peer.node_id()
            || peer
                .assignment_id()
                .map_err(|_| ServiceAuthError::InvalidCredentials)?
                .as_deref()
                != Some(query.target_assignment_id.as_str())
            || query.target_generation == 0
        {
            return Err(ServiceAuthError::Denied);
        }
        let agent = self
            .verifier
            .authorize(
                &request,
                ServiceMethod {
                    rpc: "AuthorizeCommand",
                    audience: ServiceResource::Registry,
                    component: ComponentKind::NodeAgent,
                    credential: CredentialKind::Node,
                    grant: ServiceGrant::Iam(
                        "system:commands.authorize"
                            .parse()
                            .expect("registered command permission"),
                    ),
                },
                RpcTarget::system(Some(NodeTarget {
                    region: &query.target_region,
                    node_id: &query.target_node,
                    assignment_id: &query.target_assignment_id,
                })),
            )
            .await?;
        let (permission, compute) =
            caller_permission(&query.method).ok_or(ServiceAuthError::Denied)?;
        let registration = self
            .iam
            .system_assignment(&query.caller_assignment_id)
            .await
            .map_err(iam_status)?;
        let identity = &registration.instance.identity;
        if identity.trust.component != ComponentKind::Control
            || identity.trust.region != repo.region()
        {
            return Err(ServiceAuthError::Denied);
        }
        let (principal, mut compares) = self
            .iam
            .authenticate_system_assignment(
                identity,
                ServiceResource::NodeAgent,
                self.issuer.issuer(),
            )
            .await
            .map_err(iam_status)?;
        let Member::ServiceAccount {
            account,
            uid: Some(uid),
        } = principal.member()
        else {
            return Err(ServiceAuthError::Denied);
        };
        if query.caller_principal != format!("sa:{account}")
            || query.caller_uid != *uid
            || query.credential_epoch != principal.credential_epoch()
        {
            return Err(ServiceAuthError::Denied);
        }
        let (grants, iam) = self
            .iam
            .authorize(
                &principal,
                ResourceName::parse("projects/cv-system").expect("system project"),
                &[permission],
                cv_iam::AuthorizationContext::None,
            )
            .await
            .map_err(iam_status)?;
        if !grants.contains(permission) {
            return Err(ServiceAuthError::Denied);
        }
        let caller = assignment(
            &identity.trust.region,
            &identity.node_id,
            &identity.assignment_id,
        )?;
        let target = assignment(
            &query.target_region,
            &query.target_node,
            &query.target_assignment_id,
        )?;
        compares.extend(iam);
        compares.extend_from_slice(agent.compares());
        compares.extend(
            repo.command_fences(&caller, &target, query.target_generation, compute)
                .await
                .map_err(registry_status)?,
        );
        if !query.expected_fences.is_empty()
            && query.expected_fences
                != command_fence_digest(&compares).map_err(|_| ServiceAuthError::Unavailable)?
        {
            return Err(ServiceAuthError::Denied);
        }
        let comparisons_json =
            serde_json::to_vec(&compares).map_err(|_| ServiceAuthError::Unavailable)?;
        let revision = repo
            .check_command_fences(compares)
            .await
            .map_err(registry_status)?
            .ok_or(ServiceAuthError::Denied)?;
        let deadline = observed + Duration::from_secs(30);
        if SystemTime::now() >= deadline || peer.ensure_current().is_err() {
            return Err(ServiceAuthError::Unavailable);
        }
        let valid_until_unix_ms = deadline
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|duration| duration.as_millis().try_into().ok())
            .ok_or(ServiceAuthError::Unavailable)?;
        Ok(CommandDecision {
            query: Some(request.into_inner()),
            allowed: true,
            valid_until_unix_ms,
            decision_revision: revision,
            comparisons_json,
        })
    }
}

fn caller_permission(name: &str) -> Option<(&'static str, bool)> {
    match name {
        "Ping" | "PingStream" => Some(("system:commands.ping", false)),
        "Describe" => Some(("system:commands.describe", false)),
        _ => network_command_method(name).and_then(|method| match method.grant {
            ServiceGrant::Iam(permission) => Some((permission.as_str(), true)),
            ServiceGrant::MetaRegistration => None,
        }),
    }
}

struct RegistryAssignment<S: MetaStore + ?Sized>(Arc<RegistryRepo<S>>);

#[tonic::async_trait]
impl<S: MetaStore + ?Sized> AssignmentAuthorizer for RegistryAssignment<S> {
    async fn authorize(
        &self,
        caller: &ServiceCaller,
        _: ServiceMethod,
        _: RpcTarget<'_>,
        _: &(dyn Any + Sync),
    ) -> Result<Vec<Compare>, ServiceAuthError> {
        let identity = caller.instance();
        let node = assignment(
            &identity.trust.region,
            &identity.node_id,
            &identity.assignment_id,
        )?;
        self.0
            .assignment_compares(&node)
            .await
            .map_err(registry_status)
    }
}

fn assignment(region: &str, node: &str, id: &str) -> Result<NodeAssignment, ServiceAuthError> {
    NodeAssignment::new(
        region,
        node,
        id.parse().map_err(|_| ServiceAuthError::Denied)?,
    )
    .map_err(|_| ServiceAuthError::Denied)
}

fn iam_status(error: IamError) -> ServiceAuthError {
    match error {
        IamError::Unauthenticated
        | IamError::PermissionDenied(_)
        | IamError::InvalidArgument(_) => ServiceAuthError::Denied,
        _ => ServiceAuthError::Unavailable,
    }
}

fn registry_status(error: RegistryError) -> ServiceAuthError {
    match error {
        RegistryError::Store(_) => ServiceAuthError::Unavailable,
        _ => ServiceAuthError::Denied,
    }
}
