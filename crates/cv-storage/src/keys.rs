//! Delivery of disk DEKs against committed storage assignments.

use std::{sync::Arc, time::Duration};

use cv_api::ApiError;
use cv_fabric::{transport::MAX_MESSAGE_BYTES, ClientTls, CredentialKind, PeerIdentity};
use cv_iam::{ResourceKind, ResourceName};
use cv_kms::{DekHandle, Envelope, EnvelopeResource, KeyRef, WrappedDek};
use serde::{Deserialize, Serialize};
use tonic::{Request, Response, Status};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    fabric::{
        authenticated_request, decode, encode, wire, CommandBinding, ServiceAuthority,
        ServiceRequest, StorageEndpoint, StorageTokens, VerifiedCallerContext,
    },
    key_hpke,
    model::{DiskUid, NodeBoot},
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiskKeyBinding {
    pub disk_name: String,
    pub disk_uid: DiskUid,
    pub luks_uuid: Uuid,
    pub key: KeyRef,
    pub formatter: NodeBoot,
}

impl DiskKeyBinding {
    fn context(&self) -> [u8; 32] {
        let mut bytes = [0; 32];
        bytes[..16].copy_from_slice(self.disk_uid.as_bytes());
        bytes[16..].copy_from_slice(self.luks_uuid.as_bytes());
        bytes
    }

    fn resource<'a>(&'a self, context: &'a [u8]) -> Result<EnvelopeResource<'a>, ApiError> {
        let name = ResourceName::parse(&self.disk_name).map_err(|_| denied())?;
        if name.kind() != ResourceKind::Disk || self.disk_uid.is_nil() || self.luks_uuid.is_nil() {
            return Err(denied());
        }
        EnvelopeResource::new(&self.disk_name, context)
    }

    fn check_version(&self, wrapped: &WrappedDek) -> Result<(), ApiError> {
        let name = ResourceName::parse(&self.disk_name).map_err(|_| denied())?;
        let project = name.project().ok_or_else(denied)?;
        let key = match &self.key {
            KeyRef::PlatformManaged { project: selected } if selected == project => {
                format!("projects/{project}/regions/global/kms/key-rings/platform-managed/keys/envelope")
            }
            KeyRef::Cmek { key } => key.clone(),
            KeyRef::PlatformManaged { .. } => return Err(denied()),
        };
        let (parent, version) = wrapped
            .key_version
            .rsplit_once("/versions/")
            .ok_or_else(denied)?;
        if parent != key
            || version
                .parse::<u64>()
                .ok()
                .filter(|v| *v > 0)
                .is_none_or(|v| v.to_string() != version)
        {
            return Err(denied());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyPurpose {
    Format,
    Attach,
    CloneSource,
    CloneDestination,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRequest {
    pub operation: String,
    pub step: String,
    pub binding: CommandBinding,
    pub purpose: KeyPurpose,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyDeliveryRequest {
    pub request: KeyRequest,
    pub recipient_public_key: [u8; 32],
}

pub struct KeyReceiver {
    request: KeyDeliveryRequest,
    secret: Zeroizing<[u8; 32]>,
}

#[allow(clippy::result_large_err)]
impl KeyReceiver {
    pub fn new(request: KeyRequest) -> Result<Self, Status> {
        let (recipient_public_key, secret) = key_hpke::generate()
            .ok_or_else(|| Status::internal("could not generate ephemeral storage key"))?;
        Ok(Self {
            request: KeyDeliveryRequest {
                request,
                recipient_public_key,
            },
            secret,
        })
    }

    pub fn request(&self) -> &KeyDeliveryRequest {
        &self.request
    }

    pub fn open(self, reply: &wire::ReleaseReply) -> Result<Zeroizing<[u8; 32]>, Status> {
        key_hpke::open(
            &self.secret,
            &encode(&self.request)?,
            &reply.encapsulated_key,
            &reply.ciphertext,
        )
        .ok_or_else(|| Status::data_loss("sealed storage key could not be opened"))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyGrant {
    /// The exact authorized request retained by the operation step.
    pub request: KeyRequest,
    pub recipient_assignment: Uuid,
    /// Read from the live disk, or the captured parent for a snapshot source.
    pub disk: DiskKeyBinding,
    pub envelope: WrappedDek,
    /// Identity and envelope pinned by the operation step. Compare these
    /// independently with the disk or snapshot record before key delivery.
    pub expected_disk: DiskKeyBinding,
    pub expected_envelope: WrappedDek,
}

#[tonic::async_trait]
pub trait KeyAuthority: Send + Sync {
    async fn authorize_wrap(&self, binding: &DiskKeyBinding) -> Result<(), ApiError>;

    /// Read the committed step and record at a single authoritative revision.
    /// For a clone source the captured parent context is used for unwrap.
    async fn release_grant(
        &self,
        peer: &PeerIdentity,
        request: &KeyRequest,
    ) -> Result<KeyGrant, ApiError>;
}

pub struct KeyService {
    envelope: Envelope,
    authority: Arc<dyn KeyAuthority>,
    services: Arc<dyn ServiceAuthority>,
    recipient: NodeBoot,
}

impl KeyService {
    pub fn new(
        envelope: Envelope,
        authority: Arc<dyn KeyAuthority>,
        services: Arc<dyn ServiceAuthority>,
        recipient: NodeBoot,
    ) -> Self {
        Self {
            envelope,
            authority,
            services,
            recipient,
        }
    }

    pub async fn wrap_disk(&self, binding: &DiskKeyBinding) -> Result<WrappedDek, ApiError> {
        self.authority.authorize_wrap(binding).await?;
        let context = binding.context();
        let (_, wrapped) = self
            .envelope
            .new_dek(binding.resource(&context)?, binding.key.clone())
            .await?;
        self.authority.authorize_wrap(binding).await?;
        binding.check_version(&wrapped)?;
        Ok(wrapped)
    }

    async fn checked_grant(
        &self,
        peer: &PeerIdentity,
        request: &KeyRequest,
        assignment: Uuid,
    ) -> Result<KeyGrant, ApiError> {
        if peer.kind() != CredentialKind::Node
            || peer.node_id() != request.binding.recipient.node_id
            || request.binding.recipient.boot_id.is_nil()
        {
            return Err(denied());
        }
        let grant = self.authority.release_grant(peer, request).await?;
        if grant.request != *request
            || assignment != grant.recipient_assignment
            || grant.disk != grant.expected_disk
            || grant.envelope != grant.expected_envelope
            || (request.purpose != KeyPurpose::CloneSource
                && grant.disk.disk_uid != request.binding.disk_uid)
            || (matches!(
                request.purpose,
                KeyPurpose::Format | KeyPurpose::CloneDestination
            ) && grant.disk.formatter != request.binding.recipient)
        {
            return Err(denied());
        }
        grant.disk.check_version(&grant.envelope)?;
        Ok(grant)
    }

    async fn release_bound(
        &self,
        peer: &PeerIdentity,
        request: &KeyRequest,
        assignment: Uuid,
    ) -> Result<DekHandle, ApiError> {
        let grant = self.checked_grant(peer, request, assignment).await?;
        let context = grant.disk.context();
        let key = self
            .envelope
            .unwrap(grant.disk.resource(&context)?, &grant.envelope)
            .await?;
        if self.checked_grant(peer, request, assignment).await? != grant {
            return Err(denied());
        }
        Ok(key)
    }

    pub async fn release(
        &self,
        caller: &VerifiedCallerContext,
        delivery: &KeyDeliveryRequest,
    ) -> Result<wire::ReleaseReply, Status> {
        let request = ServiceRequest::ReleaseKey(delivery);
        let authority = self.services.as_ref();
        let verified = caller
            .authorize(authority, &self.recipient, request)
            .await?;
        let dek = tokio::time::timeout_at(
            caller.deadline(),
            self.release_bound(caller.peer(), &delivery.request, verified.assignment_id),
        )
        .await
        .map_err(|_| Status::deadline_exceeded("storage key release deadline elapsed"))?
        .map_err(|error| match error {
            ApiError::Unavailable(_) => Status::unavailable("storage key authority unavailable"),
            ApiError::Internal(_) => Status::internal("storage key release failed"),
            ApiError::FailedPrecondition(_) => {
                Status::failed_precondition("storage key unavailable")
            }
            _ => Status::permission_denied("storage key release is not authorized"),
        })?;
        if caller
            .authorize(authority, &self.recipient, request)
            .await?
            != verified
        {
            return Err(Status::permission_denied("storage key caller changed"));
        }
        let (encapsulated_key, ciphertext) = key_hpke::seal(
            &delivery.recipient_public_key,
            &encode(delivery)?,
            dek.expose_secret(),
        )
        .ok_or_else(|| Status::invalid_argument("invalid storage key delivery recipient"))?;
        Ok(wire::ReleaseReply {
            encapsulated_key: encapsulated_key.to_vec(),
            ciphertext: ciphertext.to_vec(),
        })
    }
}

fn denied() -> ApiError {
    ApiError::PermissionDenied("storage key release is not authorized".into())
}

pub struct KeyRpc {
    service: Arc<KeyService>,
}

impl KeyRpc {
    pub fn new(service: Arc<KeyService>) -> Self {
        Self { service }
    }

    pub fn into_rpc(self) -> wire::storage_keys_server::StorageKeysServer<Self> {
        wire::storage_keys_server::StorageKeysServer::new(self)
            .max_decoding_message_size(MAX_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_MESSAGE_BYTES)
    }
}

#[tonic::async_trait]
impl wire::storage_keys_server::StorageKeys for KeyRpc {
    async fn release(
        &self,
        req: Request<wire::ReleaseRequest>,
    ) -> Result<Response<wire::ReleaseReply>, Status> {
        let caller = VerifiedCallerContext::from_request(&req, &self.service.recipient.node_id)?;
        let delivery = decode(&req.get_ref().request)?;
        Ok(Response::new(
            self.service.release(&caller, &delivery).await?,
        ))
    }
}

pub struct KeyClient {
    client: wire::storage_keys_client::StorageKeysClient<tonic::transport::Channel>,
    endpoint: StorageEndpoint,
    sender: String,
    tokens: Arc<dyn StorageTokens>,
}

impl KeyClient {
    #[allow(clippy::result_large_err)]
    pub fn new(
        sender: String,
        endpoint: StorageEndpoint,
        tls: &ClientTls,
        tokens: Arc<dyn StorageTokens>,
    ) -> Result<Self, Status> {
        if !cv_fabric::valid_node_id(&sender) || endpoint.assignment_id.is_nil() {
            return Err(Status::invalid_argument(
                "invalid storage key endpoint identity",
            ));
        }
        let tls = tls
            .for_node_assignment(
                &endpoint.fabric.node_id,
                "control",
                &endpoint.assignment_id.to_string(),
            )
            .map_err(|_| Status::unavailable("invalid storage key TLS endpoint"))?;
        let channel = endpoint
            .fabric
            .channel_with_tls(tls)
            .map_err(|_| Status::unavailable("could not open storage key channel"))?;
        Ok(Self {
            client: wire::storage_keys_client::StorageKeysClient::new(channel)
                .max_decoding_message_size(MAX_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_MESSAGE_BYTES),
            endpoint,
            sender,
            tokens,
        })
    }

    pub async fn release(
        &self,
        request: &KeyRequest,
        budget: Duration,
    ) -> Result<Zeroizing<[u8; 32]>, Status> {
        if request.binding.recipient.node_id != self.sender {
            return Err(Status::permission_denied("storage key recipient mismatch"));
        }
        let deadline = tokio::time::Instant::now() + budget;
        let receiver = KeyReceiver::new(request.clone())?;
        let credentials = tokio::time::timeout_at(
            deadline,
            self.tokens.credentials(
                self.endpoint.assignment_id,
                ServiceRequest::ReleaseKey(receiver.request()),
            ),
        )
        .await
        .map_err(|_| Status::deadline_exceeded("storage key credential deadline elapsed"))??;
        let budget = deadline.saturating_duration_since(tokio::time::Instant::now());
        if budget.is_zero() {
            return Err(Status::deadline_exceeded(
                "storage key request deadline elapsed",
            ));
        }
        let wire = wire::ReleaseRequest {
            request: encode(receiver.request())?,
        };
        let response = self
            .client
            .clone()
            .release(authenticated_request(
                wire,
                &self.sender,
                &self.endpoint.fabric.node_id,
                budget,
                credentials,
            ))
            .await?
            .into_inner();
        receiver.open(&response)
    }
}
