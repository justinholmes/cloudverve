//! Authenticated node reports and live command eligibility checks.

use std::sync::Arc;

use cv_fabric::{
    transport::{parse_address, BoundPeer, MAX_MESSAGE_BYTES},
    CredentialKind,
};
use cv_iam::resource::valid_uuid;
use cv_meta::{MetaError, MetaStore};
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
    command_authorization: Option<CommandAuthorizationService<S>>,
}

#[allow(clippy::result_large_err)]
impl<S: MetaStore + ?Sized> RegistryService<S> {
    pub fn new(node_id: String, repo: Arc<RegistryRepo<S>>) -> Result<Self, RegistryError> {
        crate::model::validate_node_id(&node_id)?;
        Ok(Self {
            node_id,
            repo,
            command_authorization: None,
        })
    }

    pub fn with_command_authorization(
        mut self,
        authorization: CommandAuthorizationService<S>,
    ) -> Self {
        self.command_authorization = Some(authorization);
        self
    }

    pub fn into_rpc(self) -> RegistryServer<Self> {
        RegistryServer::new(self)
            .max_decoding_message_size(MAX_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_MESSAGE_BYTES)
    }

    fn assignment_for(&self, node_id: &str, id: Option<&str>) -> Result<NodeAssignment, Status> {
        match id {
            Some(id) if valid_uuid(id) => {
                let id = id
                    .parse()
                    .map_err(|_| Status::unauthenticated("invalid assignment UUID"))?;
                NodeAssignment::new(self.repo.region(), node_id, id)
            }
            Some(_) => return Err(Status::unauthenticated("invalid assignment UUID")),
            None => NodeAssignment::legacy(self.repo.region(), node_id),
        }
        .map_err(registry_status)
    }

    async fn assignment(&self, peer: BoundPeer) -> Result<NodeAssignment, Status> {
        peer.require_kind(CredentialKind::Node)?;
        let assignment = self.assignment_for(peer.node_id(), peer.assignment_id()?.as_deref())?;
        if self
            .repo
            .credential_revoked(&assignment)
            .await
            .map_err(registry_status)?
        {
            return Err(Status::permission_denied("node credential is retired"));
        }
        peer.ensure_current()?;
        Ok(assignment)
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
        let assignment = self
            .assignment(BoundPeer::from_request(&request, &self.node_id)?)
            .await?;
        Ok(Response::new(self.observe_assignment(&assignment).await?))
    }

    async fn register(
        &self,
        request: Request<RegisterRequest>,
    ) -> Result<Response<Registration>, Status> {
        let assignment = self
            .assignment(BoundPeer::from_request(&request, &self.node_id)?)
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
            .repo
            .register(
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
            )
            .await
            .map_err(registry_status)?;
        Ok(Response::new(Registration { generation }))
    }

    async fn renew(&self, request: Request<Session>) -> Result<Response<Observation>, Status> {
        let assignment = self
            .assignment(BoundPeer::from_request(&request, &self.node_id)?)
            .await?;
        let generation = request.into_inner().generation;
        let ttl = self
            .repo
            .renew(&assignment, generation)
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
        let assignment = self
            .assignment(BoundPeer::from_request(&request, &self.node_id)?)
            .await?;
        let body = request.into_inner();
        let inventory = decode_inventory(&body.inventory_json)?;
        self.repo
            .publish_inventory(&assignment, body.generation, &inventory)
            .await
            .map_err(registry_status)?;
        Ok(Response::new(Empty {}))
    }

    async fn report_event(&self, request: Request<Event>) -> Result<Response<Empty>, Status> {
        let assignment = self
            .assignment(BoundPeer::from_request(&request, &self.node_id)?)
            .await?;
        let event = request.into_inner();
        if event.message.is_empty() || event.message.len() > 4096 {
            return Err(Status::invalid_argument("invalid event message length"));
        }
        if !self
            .repo
            .is_live_session(&assignment, event.generation)
            .await
            .map_err(registry_status)?
        {
            return Err(Status::failed_precondition(
                "event requires a live registration",
            ));
        }
        tracing::info!(node_id = assignment.node_id(), event = ?event.message, "node event");
        Ok(Response::new(Empty {}))
    }

    async fn authorize_command(
        &self,
        request: Request<CommandAuthorization>,
    ) -> Result<Response<CommandDecision>, Status> {
        let peer = BoundPeer::from_request(&request, &self.node_id)?;
        peer.require_kind(CredentialKind::Node)?;
        let authorization = self
            .command_authorization
            .as_ref()
            .ok_or(cv_fabric::service::ServiceAuthError::Unavailable)?;
        Ok(Response::new(
            authorization.decide(&self.repo, &peer, request).await?,
        ))
    }

    async fn check_command(
        &self,
        request: Request<CommandCheck>,
    ) -> Result<Response<CommandTarget>, Status> {
        // The authenticated agent is the command target. The caller field is a
        // read-only query about a peer the agent authenticated on its own transport.
        let target = self
            .assignment(BoundPeer::from_request(&request, &self.node_id)?)
            .await?;
        let check = request.into_inner();
        let denied = || Status::permission_denied("command eligibility could not be established");
        let caller = self
            .assignment_for(&check.caller_node_id, check.caller_assignment_id.as_deref())
            .map_err(|_| denied())?;
        let roles = match self
            .repo
            .command_roles(&caller, &target, check.target_generation)
            .await
        {
            Ok(Some(roles)) => roles,
            Ok(None)
            | Err(
                RegistryError::NotAdmitted | RegistryError::Retired | RegistryError::InvalidNodeId,
            ) => return Err(denied()),
            Err(error) => return Err(registry_status(error)),
        };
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

fn wire_roles(roles: Vec<Role>) -> Vec<String> {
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
