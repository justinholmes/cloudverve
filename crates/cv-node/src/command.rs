use std::{
    any::Any,
    collections::{BTreeMap, BTreeSet},
    pin::Pin,
    sync::Arc,
};

use cv_fabric::{
    network as pb,
    node::{
        compute_network_server::{ComputeNetwork, ComputeNetworkServer},
        node_server::{Node, NodeServer},
        DescribeReply, DescribeRequest, PingReply, PingRequest,
    },
    service::{
        AuthorizationDecision, NodeTarget, RpcTarget, ServiceAuthError, ServiceAuthorizer,
        ServiceCaller, ServiceMethod, ServiceVerifier,
    },
    transport::{BoundPeer, MAX_MESSAGE_BYTES},
    CredentialKind,
};
use cv_node_inventory::Role;
use cv_registry::service::{command_method, wire_roles};
use cv_storage::fabric::service_headers;
use futures::{stream::try_unfold, Stream};
use tokio::{
    sync::watch,
    time::{timeout_at, Instant},
};
use tonic::{Request, Response, Status, Streaming};

use crate::{
    clients::RegistryClients,
    network::{Mutation, NetworkCommands},
};

pub struct CommandAuthorizer {
    pub registry: RegistryClients,
    pub generation: watch::Receiver<Option<u64>>,
    pub methods: BTreeMap<String, BTreeSet<String>>,
}

#[tonic::async_trait]
impl ServiceAuthorizer for CommandAuthorizer {
    async fn authorize(
        &self,
        caller: &ServiceCaller,
        method: ServiceMethod,
        target: RpcTarget<'_>,
        _: &(dyn Any + Sync),
    ) -> Result<AuthorizationDecision, ServiceAuthError> {
        if !self
            .methods
            .get(&caller.instance().trust.issuer_sha256)
            .is_some_and(|methods| methods.contains(method.rpc))
        {
            return Err(ServiceAuthError::Denied);
        }
        let query = cv_fabric::service::CommandQuery::for_call(caller, method, target)?
            .ok_or(ServiceAuthError::Denied)?;
        let generation = (*self.generation.borrow()).ok_or(ServiceAuthError::Denied)?;
        let decision = self.registry.authorize_command(&query, generation).await?;
        if *self.generation.borrow() != Some(generation) {
            return Err(ServiceAuthError::Denied);
        }
        Ok(
            AuthorizationDecision::allow_until(decision.valid_until, vec![])?
                .with_registry_command(decision),
        )
    }
}

#[derive(Clone)]
pub struct Commands {
    node_id: Arc<str>,
    region: Arc<str>,
    assignment: Arc<str>,
    started: Instant,
    verifier: ServiceVerifier,
    roles: watch::Receiver<Vec<Role>>,
    network: Option<Arc<ComputeCommands>>,
}

struct ComputeCommands {
    writer: NetworkCommands,
    generation: watch::Receiver<Option<u64>>,
}

impl Commands {
    pub fn new(
        node_id: &str,
        region: &str,
        assignment: &str,
        verifier: ServiceVerifier,
        roles: watch::Receiver<Vec<Role>>,
    ) -> Self {
        Self {
            node_id: node_id.into(),
            region: region.into(),
            assignment: assignment.into(),
            started: Instant::now(),
            verifier,
            roles,
            network: None,
        }
    }

    pub fn with_network(
        mut self,
        writer: NetworkCommands,
        generation: watch::Receiver<Option<u64>>,
    ) -> Self {
        self.network = Some(Arc::new(ComputeCommands { writer, generation }));
        self
    }

    pub fn network_path_health(&self) -> Option<cv_net::overlay::PathHealth> {
        self.network.as_ref()?.writer.path_health()
    }

    async fn authorize_compute<T>(
        &self,
        request: &Request<T>,
    ) -> Result<(BoundPeer, &ComputeCommands), Status> {
        let peer = BoundPeer::from_request(request, &self.node_id)?;
        peer.require_kind(CredentialKind::Command)?;
        if !self.roles.borrow().contains(&Role::Compute) {
            return Err(Status::permission_denied(
                "command requires the compute role",
            ));
        }
        let commands = self
            .network
            .as_deref()
            .ok_or_else(|| Status::unavailable("compute network writer is unavailable"))?;
        Ok((peer, commands))
    }

    async fn mutate_network<T: Mutation>(
        &self,
        request: Request<T>,
    ) -> Result<Response<T::Reply>, Status> {
        let (peer, commands) = self.authorize_compute(&request).await?;
        commands
            .writer
            .mutate(
                request,
                &peer,
                &self.node_id,
                &commands.generation,
                &self.verifier,
            )
            .await
    }

    pub fn into_network_rpc(self) -> ComputeNetworkServer<Self> {
        ComputeNetworkServer::new(self)
            .max_decoding_message_size(MAX_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_MESSAGE_BYTES)
    }

    pub fn into_rpc(self) -> NodeServer<Self> {
        NodeServer::new(self)
            .max_decoding_message_size(MAX_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_MESSAGE_BYTES)
    }

    pub(crate) async fn authorize_storage_method<T>(
        &self,
        request: Request<T>,
        method: &'static str,
    ) -> Result<(), Status> {
        let peer = BoundPeer::from_request(&request, &self.node_id)?;
        let (_, delegation) = service_headers(&request)?;
        peer.require_kind(CredentialKind::Command)?;
        if method == "Execute" && delegation.is_none() {
            return Err(Status::permission_denied("storage delegation required"));
        }
        self.authorize(&request.map(|_| ()), &peer, method).await
    }

    async fn authorize<T: Any + Sync>(
        &self,
        request: &Request<T>,
        peer: &BoundPeer,
        method: &'static str,
    ) -> Result<(), Status> {
        peer.ensure_current()?;
        peer.require_kind(CredentialKind::Command)?;
        let target = RpcTarget::system(Some(NodeTarget {
            region: &self.region,
            node_id: &self.node_id,
            assignment_id: &self.assignment,
        }));
        timeout_at(
            peer.deadline(),
            self.verifier.authorize(
                request,
                command_method(method).expect("agent method"),
                target,
            ),
        )
        .await
        .map_err(|_| ServiceAuthError::Unavailable)??;
        peer.ensure_current()
    }
}

#[tonic::async_trait]
impl Node for Commands {
    async fn ping(&self, request: Request<PingRequest>) -> Result<Response<PingReply>, Status> {
        let peer = BoundPeer::from_request(&request, &self.node_id)?;
        self.authorize(&request, &peer, "Ping").await?;
        Ok(Response::new(PingReply {}))
    }

    async fn describe(
        &self,
        request: Request<DescribeRequest>,
    ) -> Result<Response<DescribeReply>, Status> {
        let peer = BoundPeer::from_request(&request, &self.node_id)?;
        self.authorize(&request, &peer, "Describe").await?;
        Ok(Response::new(DescribeReply {
            node_id: self.node_id.to_string(),
            version: env!("CARGO_PKG_VERSION").into(),
            roles: wire_roles(self.roles.borrow().clone()),
            uptime_seconds: self.started.elapsed().as_secs(),
        }))
    }

    type PingStreamStream = Pin<Box<dyn Stream<Item = Result<PingReply, Status>> + Send>>;

    async fn ping_stream(
        &self,
        request: Request<Streaming<PingRequest>>,
    ) -> Result<Response<Self::PingStreamStream>, Status> {
        let peer = BoundPeer::from_request(&request, &self.node_id)?;
        let (metadata, extensions, requests) = request.into_parts();
        let credentials = Request::from_parts(metadata, extensions, ());
        self.authorize(&credentials, &peer, "PingStream").await?;
        let state = (self.clone(), peer, credentials, requests);
        let stream = try_unfold(
            state,
            |(service, peer, credentials, mut requests)| async move {
                let message = timeout_at(peer.deadline(), requests.message())
                    .await
                    .map_err(|_| Status::deadline_exceeded("command stream deadline elapsed"))??;
                let Some(message) = message else {
                    return Ok(None);
                };
                let request = Request::from_parts(
                    credentials.metadata().clone(),
                    credentials.extensions().clone(),
                    message,
                );
                service.authorize(&request, &peer, "PingStream").await?;
                Ok(Some((PingReply {}, (service, peer, credentials, requests))))
            },
        );
        Ok(Response::new(Box::pin(stream)))
    }
}

#[tonic::async_trait]
impl ComputeNetwork for Commands {
    async fn ensure_project_network(
        &self,
        request: Request<pb::EnsureProjectNetworkCommand>,
    ) -> Result<Response<pb::ProjectObservation>, Status> {
        self.mutate_network(request).await
    }

    async fn attach_vm_network(
        &self,
        request: Request<pb::AttachVmNetworkCommand>,
    ) -> Result<Response<pb::ProjectObservation>, Status> {
        self.mutate_network(request).await
    }

    async fn detach_vm_network(
        &self,
        request: Request<pb::DetachVmNetworkCommand>,
    ) -> Result<Response<pb::WithdrawalProof>, Status> {
        self.mutate_network(request).await
    }

    async fn apply_project_firewall(
        &self,
        request: Request<pb::ApplyProjectFirewallCommand>,
    ) -> Result<Response<pb::PolicyAck>, Status> {
        self.mutate_network(request).await
    }

    async fn remove_project_network(
        &self,
        request: Request<pb::RemoveProjectNetworkCommand>,
    ) -> Result<Response<pb::ProjectObservation>, Status> {
        self.mutate_network(request).await
    }

    async fn describe_project_network(
        &self,
        request: Request<pb::DescribeProjectNetworkRequest>,
    ) -> Result<Response<pb::ProjectObservation>, Status> {
        let (peer, commands) = self.authorize_compute(&request).await?;
        commands
            .writer
            .describe(
                request,
                &peer,
                &self.node_id,
                &commands.generation,
                &self.verifier,
            )
            .await
    }
}
