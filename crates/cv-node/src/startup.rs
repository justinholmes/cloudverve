use std::{
    any::Any, collections::BTreeSet, error::Error, net::SocketAddr, path::Path, sync::Arc,
    time::Duration,
};

use cv_fabric::{
    service::{NodeTarget, RpcTarget, ServiceAuthError, ServiceVerifier},
    transport::{self, MAX_MESSAGE_BYTES},
};
use cv_iam::Member;
use cv_registry::service::command_method;
use cv_storage::{
    fabric::{
        wire::{
            node_storage_server::{NodeStorage, NodeStorageServer},
            ExecuteReply, ExecuteRequest, ValidateDrbdReply, ValidateDrbdRequest,
        },
        AuthorizedCaller, IntentAuthority, MappedDisk, NvmePaths, NvmeTarget, ServiceAuthority,
        ServiceCall, ServiceRequest, StorageCommand, StorageFailure, StorageObservation,
    },
    keys::KeyRequest,
    model::IoLimits,
};
use cv_storage_model::{SecretRef, SecretSource};
use tonic::{
    transport::{server::Router, Server},
    Request, Response, Status,
};
use zeroize::Zeroizing;

use crate::{
    command::Commands,
    storage::{
        commands::StorageAgent,
        drbd::{Drbd, DrbdCredentials, DrbdRelease, StorageNetwork},
        host::{LinuxStorage, NodeKeys, Workloads},
        lvm::ThinVolumes,
        nvme::{Credentials, Initiator, Target},
        state::{descriptor_path, prepare_state_directory},
        HostDeadline,
    },
};

const JOURNAL_CAPACITY: usize = 4096;

pub fn command_server(commands: Commands, storage: Result<StorageAgent, Box<dyn Error>>) -> Router {
    let server = Server::builder()
        .timeout(transport::RPC_TIMEOUT)
        .max_connection_age(Duration::from_secs(30 * 60))
        .max_connection_age_grace(transport::RPC_TIMEOUT)
        .add_service(commands.clone().into_rpc());
    match storage {
        Ok(storage) => server.add_service(storage.into_rpc()),
        Err(error) => {
            tracing::error!(%error, "Could not initialize node storage services");
            server.add_service(
                NodeStorageServer::new(UnavailableStorage(commands))
                    .max_decoding_message_size(MAX_MESSAGE_BYTES)
                    .max_encoding_message_size(MAX_MESSAGE_BYTES),
            )
        }
    }
}

pub fn open_storage(
    node_id: &str,
    region: &str,
    assignment: &str,
    verifier: ServiceVerifier,
    state_directory: &Path,
) -> Result<StorageAgent, Box<dyn Error>> {
    let directory = prepare_state_directory(state_directory)?;
    let state_directory = descriptor_path(&directory);
    let closed = Arc::new(Uncommissioned);
    let host = LinuxStorage::new(
        state_directory.clone(),
        ThinVolumes::new(BTreeSet::new())?,
        Drbd::unassigned(state_directory.clone(), closed.clone(), closed.clone())?,
        Target::new(
            "/sys/kernel/config/nvmet".into(),
            state_directory.clone(),
            BTreeSet::new(),
            closed.clone(),
            closed.clone(),
        ),
        Initiator::new(closed.clone()),
        closed.clone(),
        closed.clone(),
    );
    Ok(StorageAgent::from_host(
        node_id.into(),
        directory,
        JOURNAL_CAPACITY,
        closed,
        Arc::new(host),
        Arc::new(CommandService {
            region: region.into(),
            assignment: assignment.into(),
            verifier,
        }),
    )?)
}

struct UnavailableStorage(Commands);

#[tonic::async_trait]
impl NodeStorage for UnavailableStorage {
    async fn execute(
        &self,
        request: Request<ExecuteRequest>,
    ) -> Result<Response<ExecuteReply>, Status> {
        self.0.authorize_storage_method(request, "Execute").await?;
        Err(StorageFailure::NodeStateUnavailable.status())
    }

    async fn validate_drbd(
        &self,
        request: Request<ValidateDrbdRequest>,
    ) -> Result<Response<ValidateDrbdReply>, Status> {
        self.0
            .authorize_storage_method(request, "ValidateDrbd")
            .await?;
        Err(StorageFailure::NodeStateUnavailable.status())
    }
}

struct CommandService {
    region: String,
    assignment: String,
    verifier: ServiceVerifier,
}

#[tonic::async_trait]
impl ServiceAuthority for CommandService {
    async fn authorize(&self, call: ServiceCall<'_>) -> Result<AuthorizedCaller, Status> {
        let (rpc, decoded): (_, &(dyn Any + Sync)) = match call.request {
            ServiceRequest::ExecuteMethod => ("Execute", &()),
            ServiceRequest::ValidateDrbdMethod => ("ValidateDrbd", &()),
            ServiceRequest::Execute(command) => ("Execute", command),
            ServiceRequest::ValidateDrbd(candidate) => ("ValidateDrbd", candidate),
            ServiceRequest::ReleaseKey(_) => return Err(ServiceAuthError::Denied.into()),
        };
        let method = command_method(rpc).expect("registered storage command method");
        let target = RpcTarget::system(Some(NodeTarget {
            region: &self.region,
            node_id: call.recipient.node_id.as_str(),
            assignment_id: &self.assignment,
        }));
        let decision = self
            .verifier
            .authorize_bound(call.transport, method, target, decoded)
            .await?;
        let caller = decision.caller();
        let Member::ServiceAccount { uid: Some(uid), .. } = caller.principal().member() else {
            return Err(ServiceAuthError::InvalidCredentials.into());
        };
        let parse = |value: &str| {
            value
                .parse()
                .map_err(|_| ServiceAuthError::InvalidCredentials)
        };
        Ok(AuthorizedCaller {
            account_uid: parse(uid)?,
            instance_id: parse(&caller.instance().instance_id)?,
            assignment_id: parse(&caller.instance().assignment_id)?,
        })
    }
}

// Production has no qualified storage deployment adapters. Keep both committed
// intent and host dependencies closed until commissioning is implemented.
struct Uncommissioned;

impl Uncommissioned {
    fn unavailable() -> Status {
        Status::failed_precondition("live storage commissioning is closed")
    }
}

#[tonic::async_trait]
impl IntentAuthority for Uncommissioned {
    async fn validate(&self, _: &StorageCommand) -> Result<(), Status> {
        Err(Self::unavailable())
    }
}

impl StorageNetwork for Uncommissioned {
    fn verify_drbd(&self, _: SocketAddr, _: &[SocketAddr]) -> Result<(), Status> {
        Err(Self::unavailable())
    }

    fn verify_nvmet(&self, _: SocketAddr) -> Result<(), Status> {
        Err(Self::unavailable())
    }
}

impl DrbdCredentials for Uncommissioned {
    fn release(&self, _: DrbdRelease<'_>) -> Result<Zeroizing<String>, Status> {
        Err(Self::unavailable())
    }
}

impl SecretSource for Uncommissioned {
    fn resolve(&self, _: &SecretRef) -> Option<String> {
        None
    }
}

impl Credentials for Uncommissioned {
    fn tls_psk(&self, _: &SecretRef, _: &NvmePaths, _: &NvmeTarget) -> Option<u32> {
        None
    }

    fn mutually_authenticated(&self, _: &Path, _: &NvmePaths, _: &NvmeTarget) -> bool {
        false
    }
}

#[tonic::async_trait]
impl NodeKeys for Uncommissioned {
    async fn release(&self, _: &KeyRequest, _: u64) -> Result<Zeroizing<[u8; 32]>, Status> {
        Err(Self::unavailable())
    }
}

#[tonic::async_trait]
impl Workloads for Uncommissioned {
    async fn observe(
        &self,
        _: &StorageCommand,
        _: Option<&MappedDisk>,
        _: HostDeadline,
    ) -> Result<Option<StorageObservation>, Status> {
        Err(Self::unavailable())
    }

    async fn apply(
        &self,
        _: &StorageCommand,
        _: Option<&MappedDisk>,
        _: HostDeadline,
    ) -> Result<(), Status> {
        Err(Self::unavailable())
    }

    async fn limits(&self, _: &MappedDisk, _: HostDeadline) -> Result<IoLimits, Status> {
        Err(Self::unavailable())
    }
}
