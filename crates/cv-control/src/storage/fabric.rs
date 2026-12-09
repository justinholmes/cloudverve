//! Certificate-bound storage command transport and admission validation.

use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

use async_trait::async_trait;
use cv_api::{
    values::{AttachMethod, ReplicaLayout},
    ApiError,
};
use cv_fabric::{
    service::{ServiceChannel, ServiceTokenManager},
    transport::{self, FabricEndpoint, MAX_MESSAGE_BYTES},
};
use cv_kms::{Envelope, KeyRef};
use cv_meta::{Compare, MetaStore};
use cv_registry::RegistryRepo;
use cv_storage::{
    admission::QuorumObservation,
    fabric::{
        decode, encode, remaining, wire, StorageCommand, StorageReceipt, NVME_TAKEOVER_VERSION,
    },
    lifecycle::LifecycleTransport,
    model::{DeploymentProfile, NodeBoot},
    online::OnlineTransport,
    placement::Placement,
    AdmissionChecks,
};
use cv_storage_model::DrbdResource;
use rustls::RootCertStore;
use tonic::{metadata::AsciiMetadataValue, Status};
use uuid::Uuid;

#[async_trait]
pub trait StorageDelegations: Send + Sync {
    /// Issue a 0007 delegation for the initiating identity and committed
    /// effect, scoped to the recipient assignment and command lifetime.
    async fn execute(
        &self,
        command: &StorageCommand,
        assignment: Uuid,
    ) -> Result<AsciiMetadataValue, Status>;
}

pub struct CommandTransport {
    sender: String,
    registry: Arc<RegistryRepo<dyn MetaStore>>,
    roots: RootCertStore,
    tokens: Arc<ServiceTokenManager>,
    delegation: Arc<dyn StorageDelegations>,
}

impl CommandTransport {
    pub fn new(
        sender: String,
        registry: Arc<RegistryRepo<dyn MetaStore>>,
        roots: RootCertStore,
        tokens: Arc<ServiceTokenManager>,
        delegation: Arc<dyn StorageDelegations>,
    ) -> Result<Self, ApiError> {
        if !cv_fabric::valid_node_id(&sender) {
            return Err(ApiError::InvalidArgument(
                "Invalid storage controller identity".into(),
            ));
        }
        Ok(Self {
            sender,
            registry,
            roots,
            tokens,
            delegation,
        })
    }

    async fn connect(
        &self,
        node: &NodeBoot,
        budget: Duration,
    ) -> Result<
        (
            wire::node_storage_client::NodeStorageClient<ServiceChannel>,
            Uuid,
        ),
        Status,
    > {
        tokio::time::timeout(budget, async {
            let node_state = self
                .registry
                .registered_node(&node.node_id)
                .await
                .map_err(|_| Status::unavailable("Storage registry unavailable"))?
                .ok_or_else(|| Status::permission_denied("Storage node has no live session"))?;
            if node_state
                .status
                .inventory
                .and_then(|inventory| inventory.boot_id)
                != Some(node.boot_id)
            {
                return Err(Status::permission_denied("Storage node boot changed"));
            }
            let record = node_state.status.record;
            let assignment = record.assignment.assignment_id();
            let agent = record
                .agent
                .ok_or_else(|| Status::unavailable("Storage registry session unavailable"))?;
            let endpoint = FabricEndpoint {
                address: agent.fields.fabric_address,
                node_id: node.node_id.clone(),
            };
            let channel = self
                .tokens
                .bind_node_assignment(endpoint, self.roots.clone(), assignment.to_string())
                .await?;
            let client = wire::node_storage_client::NodeStorageClient::new(channel)
                .max_decoding_message_size(MAX_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_MESSAGE_BYTES);
            Ok((client, assignment))
        })
        .await
        .map_err(|_| Status::deadline_exceeded("Storage connection deadline elapsed"))?
    }

    async fn execute(&self, command: StorageCommand) -> Result<StorageReceipt, Status> {
        let budget = remaining(command.deadline_unix_ms)?.min(transport::RPC_TIMEOUT);
        let (mut client, assignment) = self.connect(&command.binding.recipient, budget).await?;
        let mut delegation = tokio::time::timeout(
            remaining(command.deadline_unix_ms)?,
            self.delegation.execute(&command, assignment),
        )
        .await
        .map_err(|_| Status::deadline_exceeded("Storage delegation deadline elapsed"))??;
        delegation.set_sensitive(true);
        let mut request = transport::request(
            wire::ExecuteRequest {
                command: encode(&command)?,
            },
            &self.sender,
            &command.binding.recipient.node_id,
            remaining(command.deadline_unix_ms)?.min(transport::RPC_TIMEOUT),
        );
        request.metadata_mut().insert("cv-delegation", delegation);
        let response = client.execute(request).await?.into_inner();
        let receipt: StorageReceipt = decode(&response.receipt)?;
        if !receipt.matches(&command) {
            return Err(Status::data_loss(
                "Storage receipt does not match the command",
            ));
        }
        Ok(receipt)
    }

    async fn validate(
        &self,
        node: &NodeBoot,
        candidate: &DrbdResource,
        deadline: u64,
    ) -> Result<(), Status> {
        let budget = remaining(deadline)?.min(transport::RPC_TIMEOUT);
        let (mut client, _) = self.connect(node, budget).await?;
        let request = transport::request(
            wire::ValidateDrbdRequest {
                candidate: encode(candidate)?,
                deadline_unix_ms: deadline,
                recipient: encode(node)?,
            },
            &self.sender,
            &node.node_id,
            remaining(deadline)?.min(transport::RPC_TIMEOUT),
        );
        client.validate_drbd(request).await?;
        Ok(())
    }
}

#[async_trait]
impl LifecycleTransport for CommandTransport {
    async fn check_nvme_takeover(&self, node: &NodeBoot) -> Result<(), Status> {
        let (mut client, _) = self.connect(node, transport::RPC_TIMEOUT).await?;
        client
            .check_nvme_takeover(transport::request(
                wire::CheckNvmeTakeoverRequest {
                    recipient: encode(node)?,
                    version: NVME_TAKEOVER_VERSION,
                },
                &self.sender,
                &node.node_id,
                transport::RPC_TIMEOUT,
            ))
            .await?;
        Ok(())
    }

    async fn execute(&self, command: StorageCommand) -> Result<StorageReceipt, Status> {
        self.execute(command).await
    }
}

#[async_trait]
impl OnlineTransport for CommandTransport {
    async fn execute(&self, command: StorageCommand) -> Result<StorageReceipt, Status> {
        self.execute(command).await
    }
}

#[async_trait]
pub trait DrbdAdmission: Send + Sync {
    /// Resolve the candidate using the same reserved devices and authenticated
    /// peer layout that the lifecycle adapter will apply after commit.
    async fn resource(&self, placement: &Placement) -> Result<DrbdResource, ApiError>;

    /// Read-only observations from the live assigned kernels. StorageRepo
    /// checks boot IDs, freshness, exact topology and quorum before admission.
    async fn quorum(
        &self,
        placement: &Placement,
        membership_revision: u64,
    ) -> Result<Vec<QuorumObservation>, ApiError>;
}

pub struct FabricAdmission {
    transport: Arc<CommandTransport>,
    envelope: Envelope,
    profile: DeploymentProfile,
    drbd: Arc<dyn DrbdAdmission>,
}

impl FabricAdmission {
    pub fn new(
        transport: Arc<CommandTransport>,
        envelope: Envelope,
        profile: DeploymentProfile,
        drbd: Arc<dyn DrbdAdmission>,
    ) -> Self {
        Self {
            transport,
            envelope,
            profile,
            drbd,
        }
    }
}

#[async_trait]
impl AdmissionChecks for FabricAdmission {
    fn region(&self) -> &str {
        self.transport.registry.region()
    }

    fn deployment_profile(&self) -> DeploymentProfile {
        self.profile
    }

    async fn validate_placement(&self, placement: &Placement) -> Result<(), ApiError> {
        if placement.layout == ReplicaLayout::Single {
            return Ok(());
        }
        let candidate = self.drbd.resource(placement).await?;
        let deadline = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()
            .and_then(|now| u64::try_from(now.as_millis()).ok())
            .and_then(|now| now.checked_add(15_000))
            .ok_or_else(|| ApiError::Unavailable("Storage validation clock unavailable".into()))?;
        let consumer = placement
            .consumer
            .iter()
            .filter(|consumer| consumer.method == AttachMethod::DrbdDiskless);
        for node in placement
            .members
            .iter()
            .map(|member| &member.boot)
            .chain(consumer.map(|consumer| &consumer.boot))
        {
            self.transport
                .validate(node, &candidate, deadline)
                .await
                .map_err(|status| match status.code() {
                    tonic::Code::FailedPrecondition | tonic::Code::InvalidArgument => {
                        ApiError::FailedPrecondition("Assigned node could not validate DRBD".into())
                    }
                    _ => ApiError::Unavailable("Storage validation unavailable".into()),
                })?;
        }
        Ok(())
    }

    async fn diskless_quorum(
        &self,
        placement: &Placement,
        membership_revision: u64,
    ) -> Result<Vec<QuorumObservation>, ApiError> {
        self.drbd.quorum(placement, membership_revision).await
    }

    async fn key_preconditions(
        &self,
        disk_name: &str,
        key: &KeyRef,
    ) -> Result<Vec<Compare>, ApiError> {
        match key {
            KeyRef::PlatformManaged { .. } => Ok(Vec::new()),
            KeyRef::Cmek { key } => self.envelope.check_cmek(disk_name, key).await,
        }
    }
}
