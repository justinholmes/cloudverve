//! Internal-only storage RPCs. Tenant routes never return these proofs or keys.

use cv_api::ApiError;
use cv_fabric::{
    service::{RpcTarget, ServiceGrant, ServiceMethod, ServiceVerifier},
    transport::{BoundPeer, MAX_MESSAGE_BYTES},
    CredentialKind,
};
use cv_iam::{ComponentKind, ServiceResource};
use cv_storage::{
    fabric::{decode, encode, wire},
    fence::{FenceCoordinator, FenceRequest},
    keys::KeyRpc,
};
use tonic::{Request, Response, Status};

use wire::{storage_keys_server::StorageKeys, storage_recovery_server::StorageRecovery};

pub struct ControlKeys {
    pub(super) verifier: ServiceVerifier,
    pub(super) inner: KeyRpc,
}

#[tonic::async_trait]
impl StorageKeys for ControlKeys {
    async fn release(
        &self,
        request: Request<wire::ReleaseRequest>,
    ) -> Result<Response<wire::ReleaseReply>, Status> {
        let method = ServiceMethod {
            rpc: "Release",
            audience: ServiceResource::Control,
            credential: CredentialKind::Node,
            component: ComponentKind::NodeAgent,
            grant: ServiceGrant::Iam(
                "system:storage-keys.release"
                    .parse()
                    .expect("registered permission"),
            ),
        };
        self.verifier
            .authorize(&request, method, RpcTarget::system(None))
            .await?;
        self.inner.release(request).await
    }
}

pub struct ControlRecovery {
    pub(super) recipient: String,
    pub(super) verifier: ServiceVerifier,
    pub(super) fence: FenceCoordinator,
}

impl ControlRecovery {
    pub(super) fn into_rpc(self) -> wire::storage_recovery_server::StorageRecoveryServer<Self> {
        wire::storage_recovery_server::StorageRecoveryServer::new(self)
            .max_decoding_message_size(MAX_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_MESSAGE_BYTES)
    }

    async fn authorize<T: Send + Sync + 'static>(
        &self,
        request: &Request<T>,
        method: &'static str,
    ) -> Result<cv_fabric::service::AuthorizedService, Status> {
        let peer = BoundPeer::from_request(request, &self.recipient)?;
        let method = ServiceMethod {
            rpc: method,
            audience: ServiceResource::Control,
            credential: CredentialKind::Node,
            component: ComponentKind::StorageWorker,
            grant: ServiceGrant::Iam(
                "system:commands.execute-storage"
                    .parse()
                    .expect("registered permission"),
            ),
        };
        tokio::time::timeout_at(
            peer.deadline(),
            self.verifier
                .authorize(request, method, RpcTarget::system(None)),
        )
        .await
        .map_err(|_| Status::deadline_exceeded("Storage authorization deadline elapsed"))?
        .map_err(Into::into)
    }
}

#[tonic::async_trait]
impl StorageRecovery for ControlRecovery {
    async fn fence_for_recovery(
        &self,
        request: Request<wire::FenceForRecoveryRequest>,
    ) -> Result<Response<wire::FenceForRecoveryReply>, Status> {
        let service = self.authorize(&request, "FenceForRecovery").await?;
        let request: FenceRequest = decode(&request.into_inner().request)?;
        let proof = self
            .fence
            .fence_for_recovery_fenced(service.caller().principal(), request, service.compares())
            .await
            .map_err(status)?;
        Ok(Response::new(wire::FenceForRecoveryReply {
            proof: encode(&proof)?,
        }))
    }

    async fn stop_attachment(
        &self,
        request: Request<wire::StopAttachmentRequest>,
    ) -> Result<Response<wire::StopAttachmentReply>, Status> {
        let service = self.authorize(&request, "StopAttachment").await?;
        let request = request.into_inner();
        let disk = request
            .disk_uid
            .parse()
            .map_err(|_| Status::invalid_argument("Invalid disk UID"))?;
        let vm = request
            .vm_uid
            .parse()
            .map_err(|_| Status::invalid_argument("Invalid VM UID"))?;
        self.fence
            .stop_attachment_fenced(service.caller().principal(), disk, vm, service.compares())
            .await
            .map_err(status)?;
        Ok(Response::new(wire::StopAttachmentReply {}))
    }
}

fn status(error: ApiError) -> Status {
    match error {
        ApiError::Unavailable(_) | ApiError::Internal(_) => {
            Status::unavailable("Storage recovery unavailable")
        }
        ApiError::Aborted(_) => Status::aborted("Storage recovery state changed"),
        ApiError::FailedPrecondition(_) => {
            Status::failed_precondition("Storage recovery evidence unavailable")
        }
        _ => Status::permission_denied("Storage recovery denied"),
    }
}
