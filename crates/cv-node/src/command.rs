use std::{error::Error, pin::Pin, sync::Arc};

use cv_fabric::{
    network as pb,
    node::{
        compute_network_server::{ComputeNetwork, ComputeNetworkServer},
        node_server::{Node, NodeServer},
        DescribeReply, DescribeRequest, PingReply, PingRequest,
    },
    transport::{BoundPeer, MAX_MESSAGE_BYTES},
    CredentialKind,
};
use cv_registry::service::rpc::{CommandCheck, CommandTarget};
use futures::{stream::try_unfold, Stream};
use rustls::{
    pki_types::UnixTime,
    server::{danger::ClientCertVerifier, WebPkiClientVerifier},
    RootCertStore,
};
use tokio::{
    sync::watch,
    time::{timeout_at, Instant},
};
use tonic::{Request, Response, Status, Streaming};

use crate::{
    clients::RegistryClients,
    config::{CommandGrant, CommandMethod},
    network::{Mutation, NetworkCommands},
};

struct Grant {
    node_id: String,
    verifier: Arc<dyn ClientCertVerifier>,
    methods: Vec<CommandMethod>,
}

pub struct CommandAuthority(Vec<Grant>);

impl CommandAuthority {
    pub fn load(
        grants: Vec<CommandGrant>,
        ordinary_roots: &RootCertStore,
    ) -> Result<(Self, RootCertStore), Box<dyn Error>> {
        let mut authorities = Vec::new();
        let mut tls_roots = ordinary_roots.clone();
        for grant in grants {
            let roots = cv_tls::load_roots(&grant.ca_pem)?;
            if roots.roots.iter().any(|root| {
                ordinary_roots.roots.iter().any(|ordinary| {
                    root.subject_public_key_info == ordinary.subject_public_key_info
                })
            }) {
                return Err("command grants require a separate issuing CA".into());
            }
            tls_roots.extend(roots.roots.clone());
            let verifier = WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
            )
            .build()?;
            authorities.push(Grant {
                node_id: grant.node_id,
                verifier,
                methods: grant.methods,
            });
        }
        Ok((Self(authorities), tls_roots))
    }

    fn permits(&self, peer: &BoundPeer, method: CommandMethod) -> bool {
        let [leaf, intermediates @ ..] = peer.chain() else {
            return false;
        };
        self.0.iter().any(|grant| {
            grant.node_id == peer.node_id()
                && grant.methods.contains(&method)
                && grant
                    .verifier
                    .verify_client_cert(leaf, intermediates, UnixTime::now())
                    .is_ok()
        })
    }
}

#[derive(Clone)]
pub struct Commands {
    node_id: Arc<str>,
    started: Instant,
    authority: Arc<CommandAuthority>,
    registry: RegistryClients,
    generation: watch::Receiver<Option<u64>>,
    network: Option<Arc<NetworkCommands>>,
}

impl Commands {
    pub fn new(
        node_id: &str,
        authority: CommandAuthority,
        registry: RegistryClients,
        generation: watch::Receiver<Option<u64>>,
    ) -> Self {
        Self {
            node_id: node_id.into(),
            started: Instant::now(),
            authority: Arc::new(authority),
            registry,
            generation,
            network: None,
        }
    }

    pub fn with_network(mut self, commands: NetworkCommands) -> Self {
        self.network = Some(Arc::new(commands));
        self
    }

    pub fn network_path_health(&self) -> Option<cv_net::overlay::PathHealth> {
        self.network.as_ref()?.path_health()
    }

    async fn authorize_compute<T>(
        &self,
        request: &Request<T>,
        method: CommandMethod,
    ) -> Result<(BoundPeer, &NetworkCommands), Status> {
        let peer = BoundPeer::from_request(request, &self.node_id)?;
        let target = self.authorize(&peer, method).await?;
        if !target.roles.iter().any(|role| role == "compute") {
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
        method: CommandMethod,
    ) -> Result<Response<T::Reply>, Status> {
        let (peer, commands) = self.authorize_compute(&request, method).await?;
        commands
            .mutate(request, &peer, &self.node_id, &self.generation)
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

    async fn authorize(
        &self,
        peer: &BoundPeer,
        method: CommandMethod,
    ) -> Result<CommandTarget, Status> {
        let denied = || Status::permission_denied("command authorization could not be established");
        peer.ensure_current()?;
        peer.require_kind(CredentialKind::Command)?;
        if !self.authority.permits(peer, method) {
            return Err(denied());
        }
        let generation = (*self.generation.borrow()).ok_or_else(denied)?;
        let check = CommandCheck {
            caller_node_id: peer.node_id().into(),
            target_generation: generation,
            caller_assignment_id: peer.assignment_id()?,
        };
        let target = timeout_at(
            peer.deadline(),
            self.registry.call(check, |mut client, request| async move {
                client.check_command(request).await
            }),
        )
        .await
        .map_err(|_| denied())?
        .map_err(|_| denied())?;
        if *self.generation.borrow() != Some(generation) {
            return Err(denied());
        }
        peer.ensure_current()?;
        Ok(target)
    }
}

#[tonic::async_trait]
impl Node for Commands {
    async fn ping(&self, request: Request<PingRequest>) -> Result<Response<PingReply>, Status> {
        let peer = BoundPeer::from_request(&request, &self.node_id)?;
        self.authorize(&peer, CommandMethod::Ping).await?;
        Ok(Response::new(PingReply {}))
    }

    async fn describe(
        &self,
        request: Request<DescribeRequest>,
    ) -> Result<Response<DescribeReply>, Status> {
        let peer = BoundPeer::from_request(&request, &self.node_id)?;
        let target = self.authorize(&peer, CommandMethod::Describe).await?;
        Ok(Response::new(DescribeReply {
            node_id: self.node_id.to_string(),
            version: env!("CARGO_PKG_VERSION").into(),
            roles: target.roles,
            uptime_seconds: self.started.elapsed().as_secs(),
        }))
    }

    type PingStreamStream = Pin<Box<dyn Stream<Item = Result<PingReply, Status>> + Send>>;

    async fn ping_stream(
        &self,
        request: Request<Streaming<PingRequest>>,
    ) -> Result<Response<Self::PingStreamStream>, Status> {
        let peer = BoundPeer::from_request(&request, &self.node_id)?;
        self.authorize(&peer, CommandMethod::PingStream).await?;
        let state = (self.clone(), peer, request.into_inner());
        let stream = try_unfold(state, |(service, peer, mut requests)| async move {
            let message = timeout_at(peer.deadline(), requests.message())
                .await
                .map_err(|_| Status::deadline_exceeded("command stream deadline elapsed"))??;
            if message.is_none() {
                return Ok(None);
            }
            service.authorize(&peer, CommandMethod::PingStream).await?;
            Ok(Some((PingReply {}, (service, peer, requests))))
        });
        Ok(Response::new(Box::pin(stream)))
    }
}

#[tonic::async_trait]
impl ComputeNetwork for Commands {
    async fn ensure_project_network(
        &self,
        request: Request<pb::EnsureProjectNetworkCommand>,
    ) -> Result<Response<pb::ProjectObservation>, Status> {
        self.mutate_network(request, CommandMethod::EnsureProjectNetwork)
            .await
    }

    async fn attach_vm_network(
        &self,
        request: Request<pb::AttachVmNetworkCommand>,
    ) -> Result<Response<pb::ProjectObservation>, Status> {
        self.mutate_network(request, CommandMethod::AttachVmNetwork)
            .await
    }

    async fn detach_vm_network(
        &self,
        request: Request<pb::DetachVmNetworkCommand>,
    ) -> Result<Response<pb::WithdrawalProof>, Status> {
        self.mutate_network(request, CommandMethod::DetachVmNetwork)
            .await
    }

    async fn apply_project_firewall(
        &self,
        request: Request<pb::ApplyProjectFirewallCommand>,
    ) -> Result<Response<pb::PolicyAck>, Status> {
        self.mutate_network(request, CommandMethod::ApplyProjectFirewall)
            .await
    }

    async fn remove_project_network(
        &self,
        request: Request<pb::RemoveProjectNetworkCommand>,
    ) -> Result<Response<pb::ProjectObservation>, Status> {
        self.mutate_network(request, CommandMethod::RemoveProjectNetwork)
            .await
    }

    async fn describe_project_network(
        &self,
        request: Request<pb::DescribeProjectNetworkRequest>,
    ) -> Result<Response<pb::ProjectObservation>, Status> {
        let (peer, commands) = self
            .authorize_compute(&request, CommandMethod::DescribeProjectNetwork)
            .await?;
        commands
            .describe(request, &peer, &self.node_id, &self.generation)
            .await
    }
}
