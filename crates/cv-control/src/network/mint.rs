use std::{collections::BTreeSet, sync::Arc};

use cv_fabric::{
    network::{
        self,
        workload_identity_server::{WorkloadIdentity, WorkloadIdentityServer},
    },
    transport::BoundPeer,
};
use cv_iam::{
    AuthorizationContext, ComponentKind, IamError, Member, Principal, ResourceKind, ResourceName,
    ServiceResource,
};
use cv_meta::Compare;
use cv_net::{
    metadata::MintDelegation,
    model::{AttachmentKey, MintWorkloadIdentityReply, MintWorkloadIdentityRequest},
};
use cv_registry::{NodeAssignment, RegistryError};
use cv_token::DelegationScope;
use tonic::{Request, Response, Status};
use uuid::Uuid;

use crate::service_tokens::{ExchangeError, IssuedClaims, IssuingClient, ServiceTokens};

const METHOD_PERMISSION: &str = "system:workload-identities.mint";
const CALLER_RESOURCE: ServiceResource = ServiceResource::Control;

/// Resolved from committed VM intent, forwarding admission, the originating
/// operation and restore gate. The fences must cover them and be comparable
/// in the registry's authoritative regional store.
pub struct CommittedWorkload {
    pub attachment: AttachmentKey,
    pub compute_assignment: Uuid,
    pub compute_registration: Uuid,
    pub node: NodeAssignment,
    pub registry_generation: u64,
    pub vm: String,
    pub vm_uid: Uuid,
    pub origin: WorkloadOrigin,
    pub subject: String,
    pub fences: Vec<Compare>,
}

/// The authorized VM mutation that committed this workload assignment.
#[derive(Clone)]
pub struct WorkloadOrigin {
    pub operation: Uuid,
    pub principal: Principal,
    pub change: VmChange,
    pub valid_until: i64,
}

#[derive(Clone, Copy)]
pub enum VmChange {
    Create,
    Update,
}

#[tonic::async_trait]
pub trait WorkloadState: Send + Sync {
    /// Return a record only for a live attachment with an open restore gate.
    /// Read the immutable workload subject and UID from the VM incarnation.
    /// Read the origin from the authorized committed operation for the assignment.
    async fn live_attachment(
        &self,
        region: &str,
        attachment: Uuid,
    ) -> Result<Option<CommittedWorkload>, cv_api::ApiError>;
}

struct AuthorizedWorkload {
    caller: IssuingClient,
    workload: CommittedWorkload,
    scope: DelegationScope,
}

pub struct WorkloadIssuer {
    service_tokens: Arc<ServiceTokens>,
    state: Arc<dyn WorkloadState>,
    audiences: BTreeSet<String>,
    recipient: NodeAssignment,
}

#[allow(clippy::result_large_err)]
impl WorkloadIssuer {
    pub fn new(
        service_tokens: Arc<ServiceTokens>,
        state: Arc<dyn WorkloadState>,
        audiences: BTreeSet<String>,
        recipient: NodeAssignment,
    ) -> Result<Self, cv_api::ApiError> {
        if recipient.assignment_id().is_nil()
            || audiences.is_empty()
            || audiences.iter().any(|audience| {
                audience.is_empty()
                    || audience
                        .chars()
                        .any(|ch| ch.is_control() || ch.is_whitespace())
                    || ServiceResource::is_internal_audience(audience)
            })
        {
            return Err(cv_api::ApiError::InvalidArgument(
                "Invalid workload audience allowlist".into(),
            ));
        }
        Ok(Self {
            service_tokens,
            state,
            audiences,
            recipient,
        })
    }

    pub fn rpc(self: Arc<Self>) -> WorkloadIdentityServer<WorkloadMintRpc> {
        WorkloadIdentityServer::new(WorkloadMintRpc::new(self))
            .max_decoding_message_size(network::MAX_MESSAGE_BYTES)
            .max_encoding_message_size(network::MAX_MESSAGE_BYTES)
    }

    /// Provision a short-lived delegation with the committed assignment over
    /// the authenticated control channel. The guest never receives this token.
    pub async fn provision_delegation(&self, attachment: Uuid) -> Result<MintDelegation, Status> {
        let authorization = self
            .service_tokens
            .iam()
            .authorization_precondition()
            .await
            .map_err(iam_status)?;
        let workload = self.load_workload(attachment).await?;
        self.authorize_origin(vm_resource(&workload.vm)?, &workload.origin)
            .await?;
        self.check_workload(&workload).await?;
        self.issue_delegation(authorization, &workload, &self.scope(&workload), async {
            self.check_workload(&workload)
                .await
                .map_err(IssuanceError::from)
        })
        .await
    }

    pub async fn delegate(&self, attachment: Uuid) -> Result<String, Status> {
        Ok(std::mem::take(
            &mut *self.provision_delegation(attachment).await?.token,
        ))
    }

    pub async fn mint(
        &self,
        peer: &BoundPeer,
        request: MintWorkloadIdentityRequest,
    ) -> Result<MintWorkloadIdentityReply, Status> {
        let authorized = self
            .authorize_request(
                peer,
                AttachmentKey {
                    id: request.attachment_id,
                    generation: request.assignment_generation,
                },
                request.registry_generation,
                Some(&request.audience),
            )
            .await?;
        let vm = vm_resource(&authorized.workload.vm)?;
        let subject = format!(
            "workload:{}/{}",
            vm.project().ok_or_else(unavailable)?,
            authorized.workload.subject
        );
        let member: Member = subject.parse().map_err(|_| unavailable())?;
        if member.to_string() != subject {
            return Err(unavailable());
        }
        let token = self
            .service_tokens
            .finish_issuance(
                &authorized.caller,
                IssuedClaims::Workload {
                    subject: &member,
                    audience: &request.audience,
                },
                self.recheck_request(peer, &authorized),
            )
            .await
            .map_err(issuance_status)?;
        peer.ensure_current()?;
        Ok(MintWorkloadIdentityReply { token })
    }

    async fn refresh_delegation(
        &self,
        peer: &BoundPeer,
        attachment: AttachmentKey,
        registry_generation: u64,
    ) -> Result<MintDelegation, Status> {
        let authorized = self
            .authorize_request(peer, attachment, registry_generation, None)
            .await?;
        let renewal = self
            .issue_delegation(
                authorized.caller.authorization.clone(),
                &authorized.workload,
                &authorized.scope,
                async {
                    self.service_tokens
                        .require_active_assignment(&authorized.caller.identity)
                        .await?;
                    self.recheck_request(peer, &authorized).await
                },
            )
            .await?;
        peer.ensure_current()?;
        Ok(renewal)
    }

    async fn issue_delegation(
        &self,
        authorization: Compare,
        workload: &CommittedWorkload,
        scope: &DelegationScope,
        recheck: impl std::future::Future<Output = Result<(), IssuanceError>>,
    ) -> Result<MintDelegation, Status> {
        let (token, expires_at_unix_s) = self
            .service_tokens
            .issue_delegation(authorization, scope, workload.origin.valid_until, recheck)
            .await
            .map_err(issuance_status)?;
        Ok(MintDelegation {
            recipient_assignment: self.recipient.assignment_id(),
            token: token.into(),
            expires_at_unix_s,
            renewable: expires_at_unix_s < workload.origin.valid_until,
        })
    }

    async fn authorize_request(
        &self,
        peer: &BoundPeer,
        attachment: AttachmentKey,
        registry_generation: u64,
        audience: Option<&str>,
    ) -> Result<AuthorizedWorkload, Status> {
        peer.ensure_current()?;
        if peer.recipient() != self.recipient.node_id() {
            return Err(denied());
        }
        if attachment.id.is_nil() || attachment.generation == 0 || registry_generation == 0 {
            return Err(Status::invalid_argument("Invalid workload request"));
        }
        let leaf = peer.chain().first().ok_or_else(invalid_client)?;
        let bearer = peer.bearer_token().ok_or_else(invalid_client)?;
        let caller = self
            .service_tokens
            .authenticate(leaf, None, CALLER_RESOURCE)
            .await
            .map_err(exchange_status)?;
        self.service_tokens
            .verify_caller_token(&caller, leaf.as_ref(), bearer, CALLER_RESOURCE)
            .map_err(exchange_status)?;
        let system =
            ResourceName::parse(cv_iam::SYSTEM_PROJECT_RESOURCE).expect("valid system project");
        if caller.identity.trust.component != ComponentKind::Compute
            || audience.is_some_and(|audience| !self.audiences.contains(audience))
        {
            return Err(denied());
        }
        let (grants, _) = self
            .service_tokens
            .iam()
            .authorize(
                &caller.principal,
                system,
                &[METHOD_PERMISSION],
                AuthorizationContext::None,
            )
            .await
            .map_err(|error| exchange_status(error.into()))?;
        if !grants.contains(METHOD_PERMISSION) {
            return Err(denied());
        }
        let workload = self.load_workload(attachment.id).await?;
        if workload.node.region() != caller.identity.trust.region
            || workload.node.node_id() != peer.node_id()
            || Uuid::parse_str(&caller.identity.assignment_id).ok()
                != Some(workload.compute_assignment)
            || Uuid::parse_str(&caller.identity.instance_id).ok()
                != Some(workload.compute_registration)
            || workload.registry_generation != registry_generation
            || workload.attachment != attachment
        {
            return Err(denied());
        }
        let scope = self.scope(&workload);
        self.verify_request_delegation(peer, &scope, workload.origin.valid_until)?;
        self.authorize_origin(vm_resource(&workload.vm)?, &workload.origin)
            .await?;
        self.check_workload(&workload).await?;
        Ok(AuthorizedWorkload {
            caller,
            workload,
            scope,
        })
    }

    async fn recheck_request(
        &self,
        peer: &BoundPeer,
        authorized: &AuthorizedWorkload,
    ) -> Result<(), IssuanceError> {
        self.check_workload(&authorized.workload).await?;
        peer.ensure_current()?;
        self.verify_request_delegation(
            peer,
            &authorized.scope,
            authorized.workload.origin.valid_until,
        )?;
        let leaf = peer.chain().first().ok_or_else(invalid_client)?;
        let bearer = peer.bearer_token().ok_or_else(invalid_client)?;
        self.service_tokens.verify_caller_token(
            &authorized.caller,
            leaf.as_ref(),
            bearer,
            CALLER_RESOURCE,
        )?;
        Ok(())
    }

    fn verify_request_delegation(
        &self,
        peer: &BoundPeer,
        scope: &DelegationScope,
        valid_until: i64,
    ) -> Result<(), Status> {
        let delegation = peer.delegation().ok_or_else(network::delegation_rejected)?;
        self.service_tokens
            .verify_delegation(delegation, scope, valid_until)
            .map_err(|error| match error {
                ExchangeError::InvalidClient => network::delegation_rejected(),
                other => exchange_status(other),
            })
    }

    async fn load_workload(&self, attachment: Uuid) -> Result<CommittedWorkload, Status> {
        let region = self.recipient.region();
        let workload = self
            .state
            .live_attachment(region, attachment)
            .await
            .map_err(|_| unavailable())?
            .ok_or_else(denied)?;
        if workload.node.region() != region
            || workload.attachment.id != attachment
            || workload.vm_uid.is_nil()
            || workload.fences.is_empty()
        {
            return Err(denied());
        }
        Ok(workload)
    }

    fn scope(&self, workload: &CommittedWorkload) -> DelegationScope {
        DelegationScope::new(
            &workload.origin.principal,
            workload.origin.operation,
            METHOD_PERMISSION,
            workload.vm_uid,
            workload.compute_registration,
            self.recipient.assignment_id(),
        )
    }

    async fn authorize_origin(
        &self,
        vm: ResourceName<'_>,
        origin: &WorkloadOrigin,
    ) -> Result<(), Status> {
        let (target, permission) = match origin.change {
            VmChange::Create => (
                vm.policy_ancestors()
                    .find(|name| name.kind() == ResourceKind::Project)
                    .ok_or_else(unavailable)?,
                "compute:vms.create",
            ),
            VmChange::Update => (vm, "compute:vms.update"),
        };
        self.service_tokens
            .authorize_delegation_origin(&origin.principal, target, permission)
            .await
            .map_err(iam_status)
    }

    async fn check_workload(&self, workload: &CommittedWorkload) -> Result<(), Status> {
        let registry = self
            .service_tokens
            .registry(workload.node.region())
            .map_err(exchange_status)?;
        match registry
            .check_workload_session(
                &workload.node,
                workload.registry_generation,
                &workload.fences,
            )
            .await
        {
            Ok(true) => Ok(()),
            Ok(false) | Err(RegistryError::NotAdmitted | RegistryError::Retired) => Err(denied()),
            Err(_) => Err(unavailable()),
        }
    }
}

pub struct WorkloadMintRpc {
    issuer: Arc<WorkloadIssuer>,
}

impl WorkloadMintRpc {
    pub(crate) fn new(issuer: Arc<WorkloadIssuer>) -> Self {
        Self { issuer }
    }
}

#[tonic::async_trait]
impl WorkloadIdentity for WorkloadMintRpc {
    async fn mint_workload_identity(
        &self,
        request: Request<network::MintWorkloadIdentityRequest>,
    ) -> Result<Response<network::MintWorkloadIdentityReply>, Status> {
        network::preflight_message(request.get_ref())?;
        let peer = BoundPeer::from_request(&request, self.issuer.recipient.node_id())?;
        let request = request.into_inner();
        let reply = self
            .issuer
            .mint(
                &peer,
                MintWorkloadIdentityRequest {
                    attachment_id: Uuid::from_slice(&request.attachment_id)
                        .map_err(|_| Status::invalid_argument("Invalid attachment ID"))?,
                    assignment_generation: request.assignment_generation,
                    registry_generation: request.registry_generation,
                    audience: request.audience,
                },
            )
            .await?;
        let reply = network::MintWorkloadIdentityReply { token: reply.token };
        network::preflight_message(&reply)?;
        Ok(Response::new(reply))
    }
    async fn refresh_workload_delegation(
        &self,
        request: Request<network::RefreshWorkloadDelegationRequest>,
    ) -> Result<Response<network::RefreshWorkloadDelegationReply>, Status> {
        network::preflight_message(request.get_ref())?;
        let peer = BoundPeer::from_request(&request, self.issuer.recipient.node_id())?;
        let request = request.into_inner();
        let mut delegation = self
            .issuer
            .refresh_delegation(
                &peer,
                AttachmentKey {
                    id: Uuid::from_slice(&request.attachment_id)
                        .map_err(|_| Status::invalid_argument("Invalid attachment ID"))?,
                    generation: request.assignment_generation,
                },
                request.registry_generation,
            )
            .await?;
        let reply = network::RefreshWorkloadDelegationReply {
            token: std::mem::take(&mut *delegation.token),
            expires_at_unix_s: delegation.expires_at_unix_s,
            renewable: delegation.renewable,
        };
        network::preflight_message(&reply)?;
        Ok(Response::new(reply))
    }
}

#[allow(clippy::result_large_err)]
fn invalid_client() -> Status {
    Status::unauthenticated("Invalid workload issuer credentials")
}

fn denied() -> Status {
    Status::permission_denied("Workload identity mint denied")
}

fn unavailable() -> Status {
    Status::unavailable("Workload identity mint unavailable")
}

#[allow(clippy::result_large_err)]
fn vm_resource(vm: &str) -> Result<ResourceName<'_>, Status> {
    ResourceName::parse(vm)
        .ok()
        .filter(|vm| vm.kind() == ResourceKind::Vm)
        .ok_or_else(unavailable)
}

fn iam_status(error: IamError) -> Status {
    match error {
        IamError::Unauthenticated | IamError::PermissionDenied(_) | IamError::NotFound(_) => {
            denied()
        }
        _ => unavailable(),
    }
}

fn exchange_status(error: ExchangeError) -> Status {
    match error {
        ExchangeError::InvalidClient => invalid_client(),
        ExchangeError::InvalidTarget => denied(),
        _ => unavailable(),
    }
}

// Both the issuer and workload gate can stop release after the signature.
enum IssuanceError {
    Exchange(ExchangeError),
    Status(Status),
}

impl From<ExchangeError> for IssuanceError {
    fn from(error: ExchangeError) -> Self {
        Self::Exchange(error)
    }
}

impl From<Status> for IssuanceError {
    fn from(status: Status) -> Self {
        Self::Status(status)
    }
}

fn issuance_status(error: IssuanceError) -> Status {
    match error {
        IssuanceError::Exchange(error) => exchange_status(error),
        IssuanceError::Status(status) => status,
    }
}
