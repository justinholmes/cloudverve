//! Authenticated node reports and live command eligibility checks.

use std::{any::Any, sync::Arc};

use cv_fabric::{
    service::{
        AssignmentAuthorizer, AuthorizedService, IssuerKeys, NodeTarget, RpcTarget,
        ServiceAuthError, ServiceCaller, ServiceGrant, ServiceMethod, ServiceTrust,
    },
    transport::{parse_address, BoundPeer, MAX_MESSAGE_BYTES},
    CredentialKind,
};
use cv_iam::{ComponentKind, IamRepo, ServiceResource};
use cv_meta::{Compare, MetaError, MetaStore};
use cv_node_inventory::{Inventory, MAX_INVENTORY_BYTES};
use tonic::{Request, Response, Status};
use uuid::Uuid;

mod command;
pub use command::{command_fence_digest, CommandAuthorizationService};

use crate::{AgentFields, NodeAssignment, RegistrationRequest, RegistryError, RegistryRepo, Role};

#[allow(clippy::result_large_err)]
pub mod rpc {
    tonic::include_proto!("cloudverve.registry.v1");
}

use rpc::{
    registry_server::{Registry, RegistryServer},
    CommandAuthorization, CommandCheck, CommandDecision, CommandTarget, Empty, Event,
    InventoryReport, Observation, ObserveRequest, RegisterRequest, Registration, Session,
};

pub struct RegistryService<S: MetaStore + ?Sized> {
    node_id: String,
    repo: Arc<RegistryRepo<S>>,
    mutations: Arc<RegistryRepo<S>>,
    command_authorization: CommandAuthorizationService<S>,
}

struct RegistryAssignments<S: MetaStore + ?Sized>(Arc<RegistryRepo<S>>);

#[async_trait::async_trait]
impl<S: MetaStore + ?Sized> AssignmentAuthorizer for RegistryAssignments<S> {
    async fn authorize(
        &self,
        caller: &ServiceCaller,
        _: ServiceMethod,
        _: RpcTarget<'_>,
        _: &(dyn Any + Sync),
    ) -> Result<Vec<Compare>, ServiceAuthError> {
        let instance = caller.instance();
        let assignment = node_assignment(
            &instance.trust.region,
            &instance.node_id,
            &instance.assignment_id,
        )?;
        self.0
            .assignment_fences(&assignment)
            .await
            .map_err(|error| match error {
                RegistryError::Retired => ServiceAuthError::Denied,
                RegistryError::NotAdmitted | RegistryError::WrongRegion => ServiceAuthError::Denied,
                _ => ServiceAuthError::Unavailable,
            })
    }
}

fn node_assignment(region: &str, node: &str, id: &str) -> Result<NodeAssignment, ServiceAuthError> {
    NodeAssignment::new(
        region,
        node,
        id.parse()
            .map_err(|_| ServiceAuthError::InvalidCredentials)?,
    )
    .map_err(|_| ServiceAuthError::InvalidCredentials)
}

pub fn command_method(name: &str) -> Option<ServiceMethod> {
    let (rpc, permission, component) = match name {
        "Ping" => ("Ping", "system:commands.ping", ComponentKind::Control),
        "PingStream" => ("PingStream", "system:commands.ping", ComponentKind::Control),
        "Describe" => (
            "Describe",
            "system:commands.describe",
            ComponentKind::Control,
        ),
        "Execute" => (
            "Execute",
            "system:commands.execute-storage",
            ComponentKind::StorageWorker,
        ),
        "ValidateDrbd" => (
            "ValidateDrbd",
            "system:commands.validate-drbd",
            ComponentKind::StorageWorker,
        ),
        _ => return network_command_method(name),
    };
    Some(ServiceMethod {
        rpc,
        audience: ServiceResource::NodeAgent,
        credential: CredentialKind::Command,
        component,
        grant: ServiceGrant::Iam(permission.parse().expect("registered command permission")),
    })
}

#[allow(clippy::result_large_err)]
impl<S: MetaStore + ?Sized + 'static> RegistryService<S> {
    pub fn new(
        node_id: String,
        repo: Arc<RegistryRepo<S>>,
        iam: IamRepo<S>,
        trust: Arc<ServiceTrust>,
        issuer: Arc<IssuerKeys>,
    ) -> Result<Self, RegistryError> {
        crate::model::validate_node_id(&node_id)?;
        let command_authorization =
            CommandAuthorizationService::new(iam, issuer, trust, repo.clone());
        Ok(Self {
            node_id,
            mutations: repo.clone(),
            repo,
            command_authorization,
        })
    }

    pub fn with_mutation_repo(mut self, repo: Arc<RegistryRepo<S>>) -> Self {
        self.mutations = repo;
        self
    }

    pub fn into_rpc(self) -> RegistryServer<Self> {
        RegistryServer::new(self)
            .max_decoding_message_size(MAX_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_MESSAGE_BYTES)
    }

    async fn authorize<T: Any + Sync>(
        &self,
        request: &Request<T>,
        rpc: &'static str,
        permission: &'static str,
        target: Option<NodeTarget<'_>>,
    ) -> Result<(NodeAssignment, AuthorizedService), Status> {
        let peer = BoundPeer::from_request(request, &self.node_id)?;
        let id = peer
            .assignment_id()?
            .ok_or(ServiceAuthError::InvalidCredentials)?;
        let own_node = NodeTarget {
            region: self.repo.region(),
            node_id: peer.node_id(),
            assignment_id: &id,
        };
        let evidence = self
            .command_authorization
            .verifier()
            .authorize(
                request,
                ServiceMethod {
                    rpc,
                    audience: ServiceResource::Registry,
                    credential: CredentialKind::Node,
                    component: ComponentKind::NodeAgent,
                    grant: ServiceGrant::Iam(
                        permission.parse().expect("registered registry permission"),
                    ),
                },
                RpcTarget::system(Some(target.unwrap_or(own_node))),
            )
            .await?;
        if target.is_some_and(|target| target.region != self.repo.region()) {
            return Err(ServiceAuthError::Denied.into());
        }
        peer.ensure_current()?;
        Ok((
            node_assignment(own_node.region, own_node.node_id, own_node.assignment_id)?,
            evidence,
        ))
    }

    async fn observe_assignment(&self, assignment: &NodeAssignment) -> Result<Observation, Status> {
        let record = self
            .repo
            .record(assignment.node_id())
            .await
            .map_err(registry_status)?;
        if record.assignment != *assignment {
            return Err(Status::permission_denied(
                "certificate assignment is not current",
            ));
        }
        Ok(Observation {
            generation: record.agent.map_or(0, |agent| agent.generation),
            region: record.assignment.region().to_owned(),
            zone: record.operator.zone,
            roles: wire_roles(record.operator.roles),
            lease_ttl_seconds: self.repo.lease_ttl_s(),
        })
    }
}

#[tonic::async_trait]
impl<S: MetaStore + ?Sized + 'static> Registry for RegistryService<S> {
    async fn observe(
        &self,
        request: Request<ObserveRequest>,
    ) -> Result<Response<Observation>, Status> {
        let (assignment, _) = self
            .authorize(&request, "Observe", "system:nodes.register", None)
            .await?;
        Ok(Response::new(self.observe_assignment(&assignment).await?))
    }

    async fn register(
        &self,
        request: Request<RegisterRequest>,
    ) -> Result<Response<Registration>, Status> {
        let (assignment, evidence) = self
            .authorize(&request, "Register", "system:nodes.register", None)
            .await?;
        let body = request.into_inner();
        let request_id = body
            .request_id
            .parse::<Uuid>()
            .ok()
            .filter(|id| !id.is_nil())
            .ok_or_else(|| Status::invalid_argument("invalid registration request ID"))?;
        if body.fabric_address.len() > 255 || parse_address(&body.fabric_address).is_err() {
            return Err(Status::invalid_argument("invalid fabric address"));
        }
        if body.version.is_empty()
            || body.version.len() > 128
            || body.version.chars().any(char::is_control)
        {
            return Err(Status::invalid_argument("invalid agent version"));
        }
        let generation = self
            .mutations
            .register_fenced(
                &assignment,
                &RegistrationRequest {
                    expected_generation: body.expected_generation,
                    request_id,
                    agent: AgentFields {
                        fabric_address: body.fabric_address,
                        version: body.version,
                    },
                    inventory: decode_inventory(&body.inventory_json)?,
                },
                evidence.compares(),
            )
            .await
            .map_err(registry_status)?;
        Ok(Response::new(Registration { generation }))
    }

    async fn renew(&self, request: Request<Session>) -> Result<Response<Observation>, Status> {
        let (assignment, evidence) = self
            .authorize(&request, "Renew", "system:nodes.renew", None)
            .await?;
        let generation = request.into_inner().generation;
        let ttl = self
            .mutations
            .renew_fenced(&assignment, generation, evidence.compares())
            .await
            .map_err(registry_status)?;
        let mut observation = self.observe_assignment(&assignment).await?;
        if observation.generation != generation {
            return Err(Status::aborted("registration was replaced"));
        }
        observation.lease_ttl_seconds = ttl;
        Ok(Response::new(observation))
    }

    async fn publish_inventory(
        &self,
        request: Request<InventoryReport>,
    ) -> Result<Response<Empty>, Status> {
        let (assignment, evidence) = self
            .authorize(
                &request,
                "PublishInventory",
                "system:nodes.publish-inventory",
                None,
            )
            .await?;
        let body = request.into_inner();
        let inventory = decode_inventory(&body.inventory_json)?;
        self.mutations
            .publish_inventory_fenced(
                &assignment,
                body.generation,
                &inventory,
                evidence.compares(),
            )
            .await
            .map_err(registry_status)?;
        Ok(Response::new(Empty {}))
    }

    async fn report_event(&self, request: Request<Event>) -> Result<Response<Empty>, Status> {
        let (assignment, evidence) = self
            .authorize(&request, "ReportEvent", "system:nodes.report-event", None)
            .await?;
        let event = request.into_inner();
        if event.message.is_empty() || event.message.len() > 4096 {
            return Err(Status::invalid_argument("invalid event message length"));
        }
        if !self
            .repo
            .is_live_session(&assignment, event.generation, evidence.compares())
            .await
            .map_err(registry_status)?
        {
            return Err(Status::failed_precondition(
                "event requires a live registration",
            ));
        }
        let mut message = String::new();
        for character in event.message.chars() {
            if message.len() + character.len_utf8() > 512 {
                break;
            }
            let character = if character.is_control()
                || matches!(character, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            {
                ' '
            } else {
                character
            };
            message.push(character);
        }
        tracing::info!(node_id = assignment.node_id(), event = ?message, "node event");
        Ok(Response::new(Empty {}))
    }

    async fn authorize_command(
        &self,
        request: Request<CommandAuthorization>,
    ) -> Result<Response<CommandDecision>, Status> {
        let peer = BoundPeer::from_request(&request, &self.node_id)?;
        peer.require_kind(CredentialKind::Node)?;
        Ok(Response::new(
            self.command_authorization
                .decide(&self.repo, &peer, request)
                .await?,
        ))
    }

    async fn check_command(
        &self,
        request: Request<CommandCheck>,
    ) -> Result<Response<CommandTarget>, Status> {
        let (target, evidence) = self
            .authorize(&request, "CheckCommand", "system:commands.authorize", None)
            .await?;
        let check = request.into_inner();
        let caller = match check.caller_assignment_id {
            Some(id) => node_assignment(self.repo.region(), &check.caller_node_id, &id)?,
            None => NodeAssignment::legacy(self.repo.region(), &check.caller_node_id)
                .map_err(|_| ServiceAuthError::Denied)?,
        };
        let (roles, mut compares) = self
            .repo
            .command_fences(&caller, &target, check.target_generation, false)
            .await
            .map_err(command::registry_status)?;
        compares.extend_from_slice(evidence.compares());
        self.repo
            .check_command_fences(compares)
            .await
            .map_err(command::registry_status)?
            .ok_or(ServiceAuthError::Denied)?;
        Ok(Response::new(CommandTarget {
            roles: wire_roles(roles),
        }))
    }
}

/// Method grants shared by the compute service and registry command authorization.
pub fn network_command_method(name: &str) -> Option<cv_fabric::service::ServiceMethod> {
    use cv_fabric::service::{ServiceGrant, ServiceMethod};
    use cv_iam::{ComponentKind, ServiceResource};

    let (rpc, permission) = match name {
        "EnsureProjectNetwork" => (
            "EnsureProjectNetwork",
            "system:commands.ensure-project-network",
        ),
        "AttachVmNetwork" => ("AttachVmNetwork", "system:commands.attach-vm-network"),
        "DetachVmNetwork" => ("DetachVmNetwork", "system:commands.detach-vm-network"),
        "ApplyProjectFirewall" => (
            "ApplyProjectFirewall",
            "system:commands.apply-project-firewall",
        ),
        "RemoveProjectNetwork" => (
            "RemoveProjectNetwork",
            "system:commands.remove-project-network",
        ),
        "DescribeProjectNetwork" => (
            "DescribeProjectNetwork",
            "system:commands.describe-project-network",
        ),
        _ => return None,
    };
    Some(ServiceMethod {
        rpc,
        audience: ServiceResource::NodeAgent,
        credential: CredentialKind::Command,
        component: ComponentKind::Control,
        grant: ServiceGrant::Iam(
            permission
                .parse()
                .expect("registered compute command permission"),
        ),
    })
}

pub fn wire_roles(roles: Vec<Role>) -> Vec<String> {
    roles
        .into_iter()
        .map(|role| {
            match role {
                Role::Control => "control",
                Role::Compute => "compute",
                Role::Storage => "storage",
                Role::Lb => "lb",
            }
            .to_owned()
        })
        .collect()
}

#[allow(clippy::result_large_err)]
pub fn parse_roles(roles: &[String]) -> Result<Vec<Role>, Status> {
    roles
        .iter()
        .map(|role| match role.as_str() {
            "control" => Ok(Role::Control),
            "compute" => Ok(Role::Compute),
            "storage" => Ok(Role::Storage),
            "lb" => Ok(Role::Lb),
            _ => Err(Status::data_loss("registry returned an unknown node role")),
        })
        .collect()
}

#[allow(clippy::result_large_err)]
fn decode_inventory(bytes: &[u8]) -> Result<Inventory, Status> {
    if bytes.len() > MAX_INVENTORY_BYTES {
        return Err(Status::resource_exhausted("inventory exceeds 1 MiB"));
    }
    serde_json::from_slice(bytes).map_err(|_| Status::invalid_argument("invalid inventory"))
}

fn registry_status(error: RegistryError) -> Status {
    use RegistryError::*;
    match error {
        NotAdmitted | Retired | WrongRegion => {
            Status::permission_denied("node assignment is not admitted")
        }
        StaleGeneration { .. } | AuthorizationChanged => {
            Status::aborted("registration generation changed")
        }
        LeaseExpired | NotRegistered => {
            Status::failed_precondition("registration lease is not live")
        }
        Store(MetaError::ReRegistrationRequired) => {
            Status::failed_precondition("re-register required")
        }
        RegistrationConflict => {
            Status::already_exists("registration ID reused with different arguments")
        }
        Inventory(cv_node_inventory::Error::Oversized { .. })
        | RegistrationTooLarge { .. }
        | Store(MetaError::TooLarge) => {
            Status::resource_exhausted("registry request exceeds its storage budget")
        }
        InvalidNodeId | InvalidRegion | InvalidZone | InvalidUnderlay => {
            Status::invalid_argument("invalid node assignment")
        }
        Store(MetaError::NotLeader { .. } | MetaError::Unavailable(_)) => {
            Status::unavailable("registry unavailable")
        }
        _ => {
            tracing::error!(%error, "registry operation failed");
            Status::internal("registry operation failed")
        }
    }
}
