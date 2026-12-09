use std::{any::Any, sync::Arc};

use cv_fabric::{
    service::{
        AuthorizationDecision, AuthorizedService, CommandQuery, RegistryCommandDecision, RpcTarget,
        ServiceAuthError, ServiceAuthorizer, ServiceCaller, ServiceMethod, ServiceTokenManager,
    },
    transport::{FabricEndpoint, MAX_MESSAGE_BYTES},
    CredentialKind,
};
use cv_iam::ServiceResource;
use cv_registry::service::{command_fence_digest, rpc::registry_client::RegistryClient};
use rustls::RootCertStore;
use tokio::sync::watch;
use tonic::Status;

use super::CommitAuthority;
use crate::clients::{OpenClient, RegistryClients};

/// Supplies the verifier's exact registry decision and rechecks its fences at
/// the host writer. The node agent's TLS credential and registry token travel
/// on the same M4 service channel.
pub struct RegistryCommandClient {
    registry: RegistryClients,
    generation: watch::Receiver<Option<u64>>,
}

impl RegistryCommandClient {
    pub async fn connect(
        tokens: &Arc<ServiceTokenManager>,
        endpoint: FabricEndpoint,
        roots: RootCertStore,
        registry_assignment_id: String,
        node: String,
        generation: watch::Receiver<Option<u64>>,
    ) -> Result<Self, ServiceAuthError> {
        let channel = tokens
            .bind(
                ServiceResource::Registry,
                endpoint.clone(),
                roots,
                CredentialKind::Node,
                cv_fabric::ServerBinding {
                    component: "registry".into(),
                    assignment_id: registry_assignment_id,
                },
            )
            .await?;
        let client = RegistryClient::new(channel)
            .max_encoding_message_size(MAX_MESSAGE_BYTES)
            .max_decoding_message_size(MAX_MESSAGE_BYTES);
        let open: OpenClient = Arc::new(move || Box::pin(std::future::ready(Ok(client.clone()))));
        Ok(Self {
            registry: RegistryClients::from_openers(&node, vec![(endpoint.node_id, open)]),
            generation,
        })
    }

    async fn decide(
        &self,
        query: &CommandQuery,
        generation: u64,
        expected_fences: Vec<u8>,
    ) -> Result<RegistryCommandDecision, ServiceAuthError> {
        if *self.generation.borrow() != Some(generation) {
            return Err(ServiceAuthError::Denied);
        }
        let decision = self
            .registry
            .command_decision(query, generation, expected_fences)
            .await?;
        if *self.generation.borrow() != Some(generation) {
            return Err(ServiceAuthError::Denied);
        }
        Ok(decision)
    }
}

#[tonic::async_trait]
impl ServiceAuthorizer for RegistryCommandClient {
    async fn authorize(
        &self,
        caller: &ServiceCaller,
        method: ServiceMethod,
        target: RpcTarget<'_>,
        _: &(dyn Any + Sync),
    ) -> Result<AuthorizationDecision, ServiceAuthError> {
        let query =
            CommandQuery::for_call(caller, method, target)?.ok_or(ServiceAuthError::Denied)?;
        let generation = (*self.generation.borrow()).ok_or(ServiceAuthError::Denied)?;
        let decision = self.decide(&query, generation, Vec::new()).await?;
        Ok(
            AuthorizationDecision::allow_until(decision.valid_until, vec![])?
                .with_registry_command(decision),
        )
    }
}

#[tonic::async_trait]
impl CommitAuthority for RegistryCommandClient {
    async fn check(
        &self,
        query: &CommandQuery,
        generation: u64,
        evidence: &AuthorizedService,
    ) -> Result<(), Status> {
        if *self.generation.borrow() != Some(generation) {
            return Err(ServiceAuthError::Denied.into());
        }
        self.registry.check(query, generation, evidence).await?;
        if *self.generation.borrow() != Some(generation) {
            return Err(ServiceAuthError::Denied.into());
        }
        Ok(())
    }
}

#[tonic::async_trait]
impl CommitAuthority for RegistryClients {
    async fn check(
        &self,
        query: &CommandQuery,
        generation: u64,
        evidence: &AuthorizedService,
    ) -> Result<(), Status> {
        if evidence.command_revision().is_none() || evidence.compares().is_empty() {
            return Err(ServiceAuthError::Denied.into());
        }
        let digest =
            command_fence_digest(evidence.compares()).map_err(|_| ServiceAuthError::Unavailable)?;
        let decision = self
            .command_decision(query, generation, digest.to_vec())
            .await?;
        if command_fence_digest(&decision.compares).map_err(|_| ServiceAuthError::Unavailable)?
            != digest
        {
            return Err(ServiceAuthError::Denied.into());
        }
        Ok(())
    }
}
