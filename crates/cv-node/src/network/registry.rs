use std::{
    any::Any,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use cv_fabric::{
    service::{
        AuthorizationDecision, AuthorizedService, CommandQuery, RegistryCommandDecision, RpcTarget,
        ServiceAuthError, ServiceAuthorizer, ServiceCaller, ServiceChannel, ServiceMethod,
        ServiceTokenManager,
    },
    transport::{self, FabricEndpoint, MAX_MESSAGE_BYTES, RPC_TIMEOUT},
    CredentialKind,
};
use cv_iam::ServiceResource;
use cv_registry::service::{
    command_fence_digest,
    rpc::{registry_client::RegistryClient, CommandAuthorization},
};
use rustls::RootCertStore;
use tokio::{sync::watch, time::Instant};
use tonic::{Code, Status};

use super::CommitAuthority;

/// Supplies the verifier's exact registry decision and rechecks its fences at
/// the host writer. The node agent's TLS credential and registry token travel
/// on the same M4 service channel.
pub struct RegistryCommandClient {
    client: RegistryClient<ServiceChannel>,
    node: String,
    endpoint: String,
    generation: watch::Receiver<Option<u64>>,
}

impl RegistryCommandClient {
    pub async fn connect(
        tokens: &Arc<ServiceTokenManager>,
        endpoint: FabricEndpoint,
        roots: RootCertStore,
        node: String,
        generation: watch::Receiver<Option<u64>>,
    ) -> Result<Self, ServiceAuthError> {
        let channel = tokens
            .bind(
                ServiceResource::Registry,
                endpoint.clone(),
                roots,
                CredentialKind::Node,
            )
            .await?;
        Ok(Self {
            client: RegistryClient::new(channel)
                .max_encoding_message_size(MAX_MESSAGE_BYTES)
                .max_decoding_message_size(MAX_MESSAGE_BYTES),
            node,
            endpoint: endpoint.node_id,
            generation,
        })
    }

    async fn decide(
        &self,
        query: &CommandQuery,
        generation: u64,
        expected_fences: Vec<u8>,
    ) -> Result<RegistryCommandDecision, ServiceAuthError> {
        if query.target_node != self.node || *self.generation.borrow() != Some(generation) {
            return Err(ServiceAuthError::Denied);
        }
        let check = CommandAuthorization {
            caller_assignment_id: query.caller_assignment.clone(),
            caller_principal: query.principal.clone(),
            caller_uid: query.uid.clone(),
            credential_epoch: query.credential_epoch,
            method: query.method.into(),
            target_region: query.target_region.clone(),
            target_node: query.target_node.clone(),
            target_assignment_id: query.target_assignment.clone(),
            target_generation: generation,
            expected_fences,
        };
        let started = Instant::now();
        let request = transport::request(check.clone(), &self.node, &self.endpoint, RPC_TIMEOUT);
        let reply = self
            .client
            .clone()
            .authorize_command(request)
            .await
            .map_err(|error| match error.code() {
                Code::PermissionDenied | Code::Unauthenticated => ServiceAuthError::Denied,
                _ => ServiceAuthError::Unavailable,
            })?
            .into_inner();
        if !reply.allowed
            || reply.query.as_ref() != Some(&check)
            || *self.generation.borrow() != Some(generation)
        {
            return Err(ServiceAuthError::Denied);
        }
        let expires = UNIX_EPOCH
            .checked_add(Duration::from_millis(reply.valid_until_unix_ms))
            .ok_or(ServiceAuthError::Unavailable)?;
        let remaining = expires
            .duration_since(SystemTime::now())
            .map_err(|_| ServiceAuthError::Unavailable)?;
        let valid_until = (Instant::now() + remaining.min(Duration::from_secs(30)))
            .min(started + Duration::from_secs(30));
        let compares = serde_json::from_slice(&reply.comparisons_json)
            .map_err(|_| ServiceAuthError::Unavailable)?;
        Ok(RegistryCommandDecision {
            query: query.clone(),
            allowed: true,
            valid_until,
            revision: reply.decision_revision,
            compares,
        })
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
        if evidence.command_revision().is_none() || evidence.compares().is_empty() {
            return Err(ServiceAuthError::Denied.into());
        }
        let digest =
            command_fence_digest(evidence.compares()).map_err(|_| ServiceAuthError::Unavailable)?;
        let decision = self.decide(query, generation, digest.to_vec()).await?;
        if command_fence_digest(&decision.compares).map_err(|_| ServiceAuthError::Unavailable)?
            != digest
        {
            return Err(ServiceAuthError::Denied.into());
        }
        Ok(())
    }
}
