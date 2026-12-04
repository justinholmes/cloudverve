use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use cv_fabric::{
    service::{
        IamServiceAuthorizer, IssuerKeys, NodeTarget, RpcTarget, ServiceAuthError, ServiceGrant,
        ServiceMethod, ServiceTrust, ServiceVerifier,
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
    command_method, network_command_method, node_assignment,
    rpc::{CommandAuthorization, CommandDecision},
    RegistryAssignments,
};
use crate::{RegistryError, RegistryRepo};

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
            IamServiceAuthorizer::new(iam.clone(), Arc::new(RegistryAssignments(registry)));
        let verifier = ServiceVerifier::new(trust, issuer.clone(), Arc::new(authorizer));
        Self {
            iam,
            issuer,
            verifier,
        }
    }

    pub(super) fn verifier(&self) -> &ServiceVerifier {
        &self.verifier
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
        let method = command_method(&query.method).ok_or(ServiceAuthError::Denied)?;
        let ServiceGrant::Iam(permission) = method.grant else {
            return Err(ServiceAuthError::Denied);
        };
        let permission = permission.as_str();
        let compute = network_command_method(&query.method).is_some();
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
        let caller = node_assignment(
            &identity.trust.region,
            &identity.node_id,
            &identity.assignment_id,
        )?;
        let target = node_assignment(
            &query.target_region,
            &query.target_node,
            &query.target_assignment_id,
        )?;
        let (_, session) = repo
            .command_fences(&caller, &target, query.target_generation, compute)
            .await
            .map_err(registry_status)?;
        compares.extend(iam);
        compares.extend_from_slice(agent.compares());
        compares.extend(session);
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

fn iam_status(error: IamError) -> ServiceAuthError {
    match error {
        IamError::Unauthenticated
        | IamError::PermissionDenied(_)
        | IamError::InvalidArgument(_) => ServiceAuthError::Denied,
        _ => ServiceAuthError::Unavailable,
    }
}

pub(super) fn registry_status(error: RegistryError) -> ServiceAuthError {
    match error {
        RegistryError::Store(_) => ServiceAuthError::Unavailable,
        _ => ServiceAuthError::Denied,
    }
}
