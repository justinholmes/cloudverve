//! Control-plane entry points for storage admission and journal reconciliation.

pub mod fabric;
pub mod internal;

use std::{sync::Arc, time::Duration};

use async_trait::async_trait;
use cv_api::{ApiError, MutationPlan, Operation, TokenVerifier};
use cv_iam::Principal;
use cv_kms::KeyRef;
use cv_meta::{Compare, MetaStore};
use cv_storage::{
    admission::QuorumObservation,
    clone::CloneWorker,
    fabric::{wire, IntentAuthority, ServiceAuthority},
    fence::FenceCoordinator,
    keys::{KeyRpc, KeyService},
    lifecycle::{LifecycleConfig, LifecycleWorker},
    model::{DeploymentProfile, NodeBoot},
    online::{OnlineHost, OnlineWorker},
    operation::MutationKind,
    placement::Placement,
    repair::RepairWorker,
    snapshot::SnapshotWorker,
    AdmissionChecks, MutationRequest, StorageMutation, StorageRepo, VmAllocation,
};
use serde::{Deserialize, Serialize};
use tokio::time::{interval, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

pub type StorageError = ApiError;

const COMMISSIONING_GATE: &str =
    "Storage commissioning requires authenticated DRBD peers (#106) and a qualified deployment";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StorageSettings {
    pub region: String,
    #[serde(default)]
    pub commission: bool,
}

impl StorageSettings {
    pub fn validate(&self) -> Result<(), StorageError> {
        if !cv_iam::resource::valid_id(&self.region) {
            return Err(ApiError::InvalidArgument("Invalid storage region".into()));
        }
        if self.commission {
            return Err(ApiError::FailedPrecondition(COMMISSIONING_GATE.into()));
        }
        Ok(())
    }
}

struct CommissioningGate {
    region: String,
    profile: DeploymentProfile,
}

#[async_trait]
impl AdmissionChecks for CommissioningGate {
    fn region(&self) -> &str {
        &self.region
    }

    fn deployment_profile(&self) -> DeploymentProfile {
        self.profile
    }

    fn check_commissioning(&self) -> Result<(), ApiError> {
        Err(ApiError::Unavailable(COMMISSIONING_GATE.into()))
    }

    async fn validate_placement(&self, _: &Placement) -> Result<(), ApiError> {
        self.check_commissioning()
    }

    async fn diskless_quorum(
        &self,
        _: &Placement,
        _: u64,
    ) -> Result<Vec<QuorumObservation>, ApiError> {
        Err(ApiError::Unavailable(COMMISSIONING_GATE.into()))
    }

    async fn key_preconditions(&self, _: &str, _: &KeyRef) -> Result<Vec<Compare>, ApiError> {
        Err(ApiError::Unavailable(COMMISSIONING_GATE.into()))
    }
}

pub struct StorageRuntime {
    repo: Arc<StorageRepo>,
    checks: Arc<dyn AdmissionChecks>,
    workers: Option<Workers>,
}

struct Workers {
    lifecycle: Arc<LifecycleWorker>,
    online: OnlineWorker,
    clone: CloneWorker,
    snapshot: SnapshotWorker,
    repair: RepairWorker,
}

impl StorageRuntime {
    /// The current binary serves metadata while live commissioning is closed.
    pub fn metadata(
        store: Arc<dyn MetaStore>,
        settings: StorageSettings,
        profile: DeploymentProfile,
    ) -> Result<Self, StorageError> {
        settings.validate()?;
        Ok(Self {
            repo: Arc::new(StorageRepo::new(store)),
            checks: Arc::new(CommissioningGate {
                region: settings.region,
                profile,
            }),
            workers: None,
        })
    }

    /// Assemble workers for a controller with an authenticated command fabric
    /// and qualified deployment adapters. The executable's commissioning gate
    /// controls whether such a deployment can be activated.
    pub fn with_fabric(
        repo: Arc<StorageRepo>,
        checks: Arc<dyn AdmissionChecks>,
        fabric: Arc<fabric::CommandTransport>,
        lifecycle: Arc<dyn LifecycleConfig>,
        online: Arc<dyn OnlineHost>,
    ) -> Result<Self, StorageError> {
        checks.check_commissioning()?;
        let worker = Arc::new(LifecycleWorker::new(
            repo.clone(),
            fabric.clone(),
            lifecycle,
        ));
        Ok(Self {
            workers: Some(Workers {
                lifecycle: worker.clone(),
                online: OnlineWorker::new(repo.clone(), online, fabric),
                clone: CloneWorker::new(worker.as_ref().clone()),
                snapshot: SnapshotWorker::new(worker.as_ref().clone()),
                repair: RepairWorker::new(worker),
            }),
            repo,
            checks,
        })
    }

    pub fn router(&self, verifier: Arc<dyn TokenVerifier>) -> axum::Router {
        cv_storage::routes::router(self.repo.clone(), self.checks.clone(), verifier)
    }

    /// The VM allocator commits this plan with its outer admission transaction
    /// and calls this hook again after a failed comparison.
    pub async fn plan_vm_create(
        &self,
        caller: &Principal,
        allocation: &VmAllocation,
    ) -> Result<MutationPlan<Operation>, StorageError> {
        self.repo
            .plan_vm_admission(caller, allocation, &*self.checks)
            .await
    }

    /// A stopped VM reopens its disk through the ordinary attach journal,
    /// including mapping, key release, limiter and writer checks.
    pub async fn start_vm_disk(
        &self,
        caller: &Principal,
        request_id: uuid::Uuid,
        disk: String,
        vm: String,
    ) -> Result<Operation, StorageError> {
        self.repo
            .admit_tenant(
                caller,
                &MutationRequest {
                    request_id,
                    target: disk,
                    mutation: StorageMutation::Attach { vm },
                },
                &*self.checks,
            )
            .await
    }

    /// Agent intent checks use the same committed repository as admission.
    pub fn intent_authority(&self) -> Arc<dyn IntentAuthority> {
        self.repo.clone()
    }

    /// Mount on the internal authenticated listener. The key service verifies
    /// the caller and committed grant before and after unwrapping.
    pub fn key_rpc(
        &self,
        envelope: cv_kms::Envelope,
        services: Arc<dyn ServiceAuthority>,
        verifier: cv_fabric::service::ServiceVerifier,
        recipient: NodeBoot,
    ) -> Result<wire::storage_keys_server::StorageKeysServer<internal::ControlKeys>, StorageError>
    {
        self.checks.check_commissioning()?;
        let keys = KeyService::new(envelope, self.repo.clone(), services, recipient);
        let rpc = internal::ControlKeys {
            verifier,
            inner: KeyRpc::new(Arc::new(keys)),
        };
        let limit = cv_fabric::transport::MAX_MESSAGE_BYTES;
        Ok(wire::storage_keys_server::StorageKeysServer::new(rpc)
            .max_decoding_message_size(limit)
            .max_encoding_message_size(limit))
    }

    pub fn recovery_rpc(
        &self,
        verifier: cv_fabric::service::ServiceVerifier,
        recipient: String,
    ) -> Result<
        wire::storage_recovery_server::StorageRecoveryServer<internal::ControlRecovery>,
        StorageError,
    > {
        let workers = self
            .workers
            .as_ref()
            .ok_or_else(|| ApiError::Unavailable(COMMISSIONING_GATE.into()))?;
        if !cv_fabric::valid_node_id(&recipient) {
            return Err(ApiError::InvalidArgument(
                "Invalid storage controller identity".into(),
            ));
        }
        Ok(internal::ControlRecovery {
            recipient,
            verifier,
            fence: FenceCoordinator::new(workers.lifecycle.clone()),
        }
        .into_rpc())
    }

    pub async fn run(self, shutdown: CancellationToken) -> Result<(), StorageError> {
        let Some(workers) = self.workers else {
            shutdown.cancelled().await;
            return Ok(());
        };
        let mut retry = interval(Duration::from_secs(1));
        retry.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => return Ok(()),
                _ = retry.tick() => {}
            }
            let pending = match self.repo.pending_operations().await {
                Ok(pending) => pending,
                Err(ApiError::Unavailable(_)) => continue,
                Err(error) => return Err(error),
            };
            for operation in pending {
                if shutdown.is_cancelled() {
                    return Ok(());
                }
                let claim = match self.repo.claim_pending(&operation).await {
                    Ok(Some(claim)) => claim,
                    Ok(None) | Err(ApiError::Unavailable(_)) => continue,
                    Err(error) => return Err(error),
                };
                let result = async {
                    let step = self.repo.current_step(&operation).await?;
                    // NodeStorage checks the committed step and inspects the
                    // exact host postcondition even for a completed receipt.
                    match step.kind {
                        MutationKind::Grow | MutationKind::Performance => {
                            workers.online.reconcile(&claim).await
                        }
                        MutationKind::Clone => workers.clone.reconcile(&claim).await,
                        MutationKind::CreateSnapshot | MutationKind::DeleteSnapshot => {
                            workers.snapshot.reconcile(&claim).await
                        }
                        MutationKind::Repair => workers.repair.reconcile(&claim).await,
                        _ => workers.lifecycle.reconcile(&claim).await,
                    }
                };
                let result = tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => None,
                    result = result => Some(result),
                };
                let release = self.repo.release_claim(claim).await;
                if result.is_none() {
                    return Ok(());
                }
                if let Some(Err(error)) = result {
                    tracing::warn!(%operation, status = %error.detail().status, "Storage operation remains pending");
                }
                if let Err(error) = release {
                    tracing::warn!(%operation, status = %error.detail().status, "Storage claim will expire");
                }
            }
        }
    }
}
