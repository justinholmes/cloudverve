use std::{sync::Arc, time::SystemTime};

use async_trait::async_trait;
use cv_fabric::{
    certificate_node_id,
    network::{self, workload_identity_client::WorkloadIdentityClient},
    transport::{self, FabricEndpoint, DELEGATION, RPC_TIMEOUT},
    valid_node_id, ClientTls,
};
use cv_iam::ServiceResource;
use cv_token::{verify_certificate_bound, VerificationKey};
use rustls::{
    pki_types::CertificateDer,
    sign::{CertifiedKey, SingleCertAndKey},
    RootCertStore,
};
use tokio::{sync::watch, time::timeout};
use tonic::{
    metadata::{Ascii, MetadataValue},
    transport::Channel,
};
use uuid::Uuid;

use super::{
    DelegationRefreshError, GuestIdentityClient, LiveBinding, MintDelegation,
    MintDelegationRefresher,
};
use crate::kernel::NetError;

pub struct MintEndpoint {
    pub fabric: FabricEndpoint,
    pub assignment: Uuid,
    pub server_roots: RootCertStore,
    pub token_issuer: String,
}

/// One immutable leaf, reconnectable channel and certificate-bound bearer.
/// Publish a replacement through the watch only after verifying its bearer.
pub struct PinnedMintCredentials {
    leaf: CertificateDer<'static>,
    channel: Channel,
    bearer: MetadataValue<Ascii>,
    registry_generation: u64,
    sender: String,
    recipient: String,
    recipient_assignment: Uuid,
}

impl PinnedMintCredentials {
    pub fn new(
        endpoint: &MintEndpoint,
        identity: Arc<CertifiedKey>,
        token: &str,
        keys: &[VerificationKey],
        registry_generation: u64,
    ) -> Result<Self, NetError> {
        if registry_generation == 0 || endpoint.assignment.is_nil() {
            return Err(unavailable());
        }
        let (leaf, sender, tls) = pin_tls(endpoint, identity, token, keys)?;
        let bearer = private_header(&format!("Bearer {token}"))?;
        let channel = endpoint
            .fabric
            .control_channel(&tls, &endpoint.assignment.to_string())
            .map_err(|_| unavailable())?;
        Ok(Self {
            leaf,
            channel,
            bearer,
            registry_generation,
            sender,
            recipient: endpoint.fabric.node_id.clone(),
            recipient_assignment: endpoint.assignment,
        })
    }

    pub fn leaf(&self) -> &CertificateDer<'static> {
        &self.leaf
    }
}

fn pin_tls(
    endpoint: &MintEndpoint,
    identity: Arc<CertifiedKey>,
    token: &str,
    keys: &[VerificationKey],
) -> Result<(CertificateDer<'static>, String, ClientTls), NetError> {
    identity.keys_match().map_err(|_| unavailable())?;
    let leaf = identity.cert.first().ok_or_else(unavailable)?.clone();
    let node = certificate_node_id(&leaf)
        .ok_or_else(unavailable)?
        .to_owned();
    verify_certificate_bound(
        keys,
        token,
        &endpoint.token_issuer,
        ServiceResource::Control,
        &node,
        leaf.as_ref(),
    )
    .map_err(|_| unavailable())?;
    let tls = ClientTls::new(
        endpoint.server_roots.clone(),
        Arc::new(SingleCertAndKey::from(identity)),
        vec![b"h2".to_vec()],
    );
    Ok((leaf, node, tls))
}

pub struct FabricGuestIdentity {
    sender: String,
    issuer: String,
    session: watch::Receiver<Option<Arc<PinnedMintCredentials>>>,
}

impl FabricGuestIdentity {
    pub fn new(
        sender: String,
        issuer: String,
        session: watch::Receiver<Option<Arc<PinnedMintCredentials>>>,
    ) -> Result<Self, NetError> {
        if !valid_node_id(&sender) || !valid_node_id(&issuer) {
            return Err(NetError::InvalidArgument(
                "Invalid workload issuer endpoint".into(),
            ));
        }
        Ok(Self {
            sender,
            issuer,
            session,
        })
    }
    fn credentials(
        &self,
        delegation: &MintDelegation,
    ) -> Result<Arc<PinnedMintCredentials>, DelegationRefreshError> {
        let session = self
            .session
            .borrow()
            .clone()
            .ok_or(DelegationRefreshError::Unavailable)?;
        self.check_credentials(&session, delegation)?;
        Ok(session)
    }

    fn check_credentials(
        &self,
        session: &PinnedMintCredentials,
        delegation: &MintDelegation,
    ) -> Result<(), DelegationRefreshError> {
        if session.sender != self.sender
            || session.recipient != self.issuer
            || session.recipient_assignment != delegation.recipient_assignment
            || delegation.remaining(SystemTime::now()).is_zero()
        {
            return Err(DelegationRefreshError::AuthorityWithdrawn);
        }
        Ok(())
    }

    fn request<T>(
        &self,
        session: &PinnedMintCredentials,
        delegation: &MintDelegation,
        body: T,
    ) -> Result<tonic::Request<T>, NetError> {
        let mut request = transport::request(body, &self.sender, &self.issuer, RPC_TIMEOUT);
        request
            .metadata_mut()
            .insert("authorization", session.bearer.clone());
        request
            .metadata_mut()
            .insert(DELEGATION, private_header(delegation.token.as_str())?);
        Ok(request)
    }
    async fn request_refresh(
        &self,
        session: &PinnedMintCredentials,
        binding: &LiveBinding,
        current: &MintDelegation,
    ) -> Result<network::RefreshWorkloadDelegationReply, tonic::Status> {
        let request = self
            .request(
                session,
                current,
                network::RefreshWorkloadDelegationRequest {
                    attachment_id: binding.attachment.id.as_bytes().to_vec(),
                    assignment_generation: binding.attachment.generation,
                    registry_generation: session.registry_generation,
                },
            )
            .map_err(|_| network::delegation_rejected())?;
        WorkloadIdentityClient::new(session.channel.clone())
            .max_decoding_message_size(network::MAX_MESSAGE_BYTES)
            .max_encoding_message_size(network::MAX_MESSAGE_BYTES)
            .refresh_workload_delegation(request)
            .await
            .map(tonic::Response::into_inner)
    }

    async fn rotated_credentials(
        &self,
        rejected: &PinnedMintCredentials,
        current: &MintDelegation,
    ) -> Result<Arc<PinnedMintCredentials>, DelegationRefreshError> {
        let mut updates = self.session.clone();
        let budget = current.remaining(SystemTime::now()).min(RPC_TIMEOUT);
        let latest = timeout(
            budget,
            updates.wait_for(|bundle| {
                bundle
                    .as_ref()
                    .is_some_and(|bundle| bundle.bearer != rejected.bearer)
            }),
        )
        .await
        .map_err(|_| DelegationRefreshError::Unavailable)?
        .map_err(|_| DelegationRefreshError::Unavailable)?;
        let rotated = latest.clone().ok_or(DelegationRefreshError::Unavailable)?;
        self.check_credentials(&rotated, current)?;
        Ok(rotated)
    }
}

#[async_trait]
impl GuestIdentityClient for FabricGuestIdentity {
    async fn mint(
        &self,
        binding: &LiveBinding,
        audience: &str,
        delegation: &MintDelegation,
    ) -> Result<String, NetError> {
        let session = self.credentials(delegation).map_err(|_| unavailable())?;
        let body = network::MintWorkloadIdentityRequest {
            attachment_id: binding.attachment.id.as_bytes().to_vec(),
            assignment_generation: binding.attachment.generation,
            registry_generation: session.registry_generation,
            audience: audience.to_owned(),
        };
        network::preflight_message(&body).map_err(|_| unavailable())?;
        let request = self.request(&session, delegation, body)?;
        let response = WorkloadIdentityClient::new(session.channel.clone())
            .max_decoding_message_size(network::MAX_MESSAGE_BYTES)
            .max_encoding_message_size(network::MAX_MESSAGE_BYTES)
            .mint_workload_identity(request)
            .await
            .map_err(|_| unavailable())?;
        let token = response.into_inner().token;
        if token.is_empty() {
            return Err(unavailable());
        }
        Ok(token)
    }
}

#[async_trait]
impl MintDelegationRefresher for FabricGuestIdentity {
    async fn refresh(
        &self,
        binding: &LiveBinding,
        current: &MintDelegation,
    ) -> Result<MintDelegation, DelegationRefreshError> {
        let session = self.credentials(current)?;
        let reply = match self.request_refresh(&session, binding, current).await {
            Err(status) if caller_credentials_rejected(&status) => {
                let rotated = self.rotated_credentials(&session, current).await?;
                self.request_refresh(&rotated, binding, current).await
            }
            result => result,
        }
        .map_err(refresh_error)?;
        Ok(MintDelegation {
            recipient_assignment: current.recipient_assignment,
            token: reply.token.into(),
            expires_at_unix_s: reply.expires_at_unix_s,
            renewable: reply.renewable,
        })
    }
}

fn caller_credentials_rejected(status: &tonic::Status) -> bool {
    status.code() == tonic::Code::Unauthenticated && !network::is_delegation_rejected(status)
}

fn refresh_error(status: tonic::Status) -> DelegationRefreshError {
    match status.code() {
        tonic::Code::Unavailable
        | tonic::Code::DeadlineExceeded
        | tonic::Code::Aborted
        | tonic::Code::ResourceExhausted => DelegationRefreshError::Unavailable,
        _ if caller_credentials_rejected(&status) => DelegationRefreshError::Unavailable,
        _ => DelegationRefreshError::AuthorityWithdrawn,
    }
}

fn private_header(value: &str) -> Result<MetadataValue<Ascii>, NetError> {
    let mut header: MetadataValue<Ascii> = value.parse().map_err(|_| unavailable())?;
    header.set_sensitive(true);
    Ok(header)
}

fn unavailable() -> NetError {
    NetError::Kernel("Workload issuer unavailable".into())
}

#[cfg(test)]
mod tests;
