//! Authorization, ordering, and durable execution of node storage commands.

use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fs::{self, File},
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

use cv_fabric::transport::MAX_MESSAGE_BYTES;
use cv_iam::{ResourceKind, ResourceName};
use cv_storage::{
    fabric::{
        decode, encode, remaining, wire, AuthorizedCaller, CommandBinding, IntentAuthority,
        ServiceAuthority, ServiceRequest, StorageAction, StorageCommand, StorageFailure,
        StorageMethod, StorageObservation, StorageReceipt, VerifiedCallerContext,
    },
    model::NodeBoot,
};
use cv_storage_model::DrbdResource;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use tonic::{Request, Response, Status};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::idempotency::{EffectState, Execution, Idempotency, Reconciliation, Scope};

use super::{
    drbd::CredentialFingerprint,
    load_json, persist_json,
    state::{descriptor_path, open_state_directory},
    HostDeadline,
};

#[tonic::async_trait]
pub trait StorageHost: Send + Sync {
    async fn validate_drbd(
        &self,
        candidate: &DrbdResource,
        deadline: HostDeadline,
    ) -> Result<(), Status>;

    /// Read the installed fingerprint for exclusion or verify the new consumer credential.
    async fn drbd_peer_credentials(
        &self,
        command: &StorageCommand,
        _deadline: HostDeadline,
    ) -> Result<BTreeSet<CredentialFingerprint>, Status> {
        if matches!(command.action, StorageAction::ExcludeDrbd { .. }) {
            Ok(BTreeSet::new())
        } else {
            Err(cv_storage::fabric::StorageFailure::DrbdCredentialUnavailable.status())
        }
    }

    /// Positively inspect kernel and local durable state. An absent postcondition
    /// permits retry only for an operation that reconciles partial mutations.
    async fn observe(
        &self,
        command: &StorageCommand,
        deadline: HostDeadline,
    ) -> Result<Option<StorageObservation>, Status>;

    /// Converge the owned objects from the inspected state. The command journal
    /// and the local access gate have already been persisted.
    async fn apply(&self, command: &StorageCommand, deadline: HostDeadline) -> Result<(), Status>;

    /// When convergence itself verifies a postcondition, it may return that
    /// observation without replaying the credential checks in the same attempt.
    async fn apply_with_observation(
        &self,
        command: &StorageCommand,
        deadline: HostDeadline,
    ) -> Result<Option<StorageObservation>, Status> {
        self.apply(command, deadline).await?;
        Ok(None)
    }
}

#[derive(Clone)]
pub struct StorageAgent {
    inner: Arc<Agent>,
}

struct Agent {
    local: NodeBoot,
    state_dir: PathBuf,
    _state_directory: File,
    host: Arc<dyn StorageHost>,
    intent: Arc<dyn IntentAuthority>,
    services: Arc<dyn ServiceAuthority>,
    journal: Idempotency<StorageReceipt>,
    access: Mutex<()>,
}

#[derive(Debug, Serialize, Deserialize)]
struct DiskGate {
    accepted: CommandBinding,
    retired: bool,
    #[serde(default)]
    fence_pending: bool,
    #[serde(default)]
    active_hosts: BTreeSet<String>,
    #[serde(default)]
    active_generation: u64,
    #[serde(default)]
    retired_hosts: BTreeSet<String>,
    #[serde(default)]
    excluded_boots: BTreeSet<Uuid>,
    #[serde(default)]
    excluded_endpoints: BTreeSet<SocketAddr>,
    #[serde(default)]
    removed_drbd_endpoints: BTreeSet<SocketAddr>,
    #[serde(default)]
    retired_peers: Vec<RetiredDrbdPeer>,
    #[serde(default)]
    retired_writers: Vec<cv_storage::fabric::DrbdWriter>,
}

#[cfg(test)]
pub(super) fn record_consumer_fence(
    path: &Path,
    excluded: &StorageCommand,
    retired: &BTreeSet<CredentialFingerprint>,
) {
    let mut gate = DiskGate::new(excluded);
    assert_eq!(
        cv_storage::fabric::StorageFailure::from_status(
            &gate.check(excluded, &BTreeSet::new()).unwrap_err()
        ),
        Some(cv_storage::fabric::StorageFailure::DrbdFingerprintUnavailable)
    );
    gate.check(excluded, retired).unwrap();
    gate.accept(excluded, retired);
    gate.accept(excluded, retired);
    persist_json(path, &gate).unwrap();
}

#[cfg(test)]
pub(super) fn verify_consumer_rotation(
    path: &Path,
    retired: &BTreeSet<CredentialFingerprint>,
    configure: &StorageCommand,
    rotated: &BTreeSet<CredentialFingerprint>,
    after_key_loss: &BTreeSet<CredentialFingerprint>,
) {
    let gate = load_json::<DiskGate>(path).unwrap().unwrap();
    assert_eq!(gate.retired_peers.len(), 1);
    assert!(gate.check(configure, retired).is_err());
    gate.check(configure, rotated).unwrap();
    assert!(retired.is_disjoint(after_key_loss));
    let error = gate.check(configure, after_key_loss).unwrap_err();
    assert_eq!(
        StorageFailure::from_status(&error),
        Some(StorageFailure::DrbdFingerprintKeyMismatch)
    );
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
struct RetiredDrbdPeer {
    writer: cv_storage::fabric::DrbdWriter,
    kernel_id: u8,
    address: SocketAddr,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    credentials: BTreeSet<CredentialFingerprint>,
}

#[allow(clippy::result_large_err)]
impl DiskGate {
    fn new(command: &StorageCommand) -> Self {
        Self {
            accepted: command.binding.clone(),
            retired: false,
            fence_pending: false,
            active_hosts: BTreeSet::new(),
            retired_hosts: BTreeSet::new(),
            excluded_boots: BTreeSet::new(),
            active_generation: 0,
            excluded_endpoints: BTreeSet::new(),
            removed_drbd_endpoints: BTreeSet::new(),
            retired_peers: vec![],
            retired_writers: vec![],
        }
    }

    fn check(
        &self,
        command: &StorageCommand,
        credentials: &BTreeSet<CredentialFingerprint>,
    ) -> Result<(), Status> {
        self.check_inner(command, Some(credentials))
    }

    fn check_inner(
        &self,
        command: &StorageCommand,
        credentials: Option<&BTreeSet<CredentialFingerprint>>,
    ) -> Result<(), Status> {
        let new = &command.binding;
        let old = &self.accepted;
        let stale = || Status::failed_precondition("stale storage command binding");
        if new.disk_uid != old.disk_uid
            || new.recipient.node_id != old.recipient.node_id
            || new.membership_revision < old.membership_revision
            || new.attachment_generation < old.attachment_generation
            || new.primary_epoch < old.primary_epoch
            || self.retired
                && !matches!(
                    command.action,
                    StorageAction::Retire
                        | StorageAction::RemoveDrbd(_)
                        | StorageAction::RemoveBacking(_)
                        | StorageAction::RemoveQualifiedBacking { .. }
                )
        {
            return Err(stale());
        }
        use StorageAction::*;
        match &command.action {
            InitializeDrbd(resource) | AdjustDrbd(resource) | RepairDrbd { resource, .. } => {
                if resource.nodes.iter().any(|node| {
                    self.removed_drbd_endpoints.contains(&node.address)
                        || self
                            .retired_peers
                            .iter()
                            .any(|old| old.kernel_id == node.node_id || old.address == node.address)
                }) {
                    return Err(stale());
                }
            }
            ConfigureDrbdConsumer {
                resource,
                attachment,
                consumer_id,
            } => {
                let consumer = resource
                    .nodes
                    .iter()
                    .find(|node| {
                        node.node_id == *consumer_id
                            && node.role == cv_storage_model::DrbdRole::Consumer
                    })
                    .ok_or_else(stale)?;
                if attachment.disk_uid != new.disk_uid
                    || attachment.generation != new.attachment_generation
                    || !attachment.is_diskless()
                    || credentials.is_some_and(BTreeSet::is_empty)
                    || resource
                        .nodes
                        .iter()
                        .any(|node| self.removed_drbd_endpoints.contains(&node.address))
                {
                    return Err(stale());
                }
                for old in &self.retired_peers {
                    let mut reused = resource
                        .nodes
                        .iter()
                        .filter(|node| node.node_id == old.kernel_id || node.address == old.address)
                        .peekable();
                    if reused.peek().is_none() {
                        continue;
                    }
                    if old
                        .writer
                        .attachment
                        .as_ref()
                        .is_none_or(|retired| retired.generation >= attachment.generation)
                        || new.membership_revision < old.writer.membership_revision
                        || old.credentials.is_empty()
                        || reused.any(|node| node.node_id != consumer.node_id)
                    {
                        return Err(stale());
                    }
                    if let Some(candidate) = credentials {
                        let key_id = candidate
                            .first()
                            .and_then(|fingerprint| fingerprint.key_id());
                        if key_id.is_none()
                            || candidate
                                .iter()
                                .chain(&old.credentials)
                                .any(|fingerprint| fingerprint.key_id() != key_id)
                        {
                            return Err(StorageFailure::DrbdFingerprintKeyMismatch.status());
                        }
                        if !candidate.is_disjoint(&old.credentials) {
                            return Err(stale());
                        }
                    }
                }
            }
            RetireDrbdWriter { writer, .. } => {
                if writer.node.node_id != new.recipient.node_id
                    || (writer.node.boot_id != new.recipient.boot_id
                        && writer.primary_epoch >= new.primary_epoch)
                    || writer.membership_revision != new.membership_revision
                    || writer.primary_epoch > new.primary_epoch
                    || writer.attachment.as_ref().is_some_and(|attachment| {
                        attachment.compute != writer.node
                            || attachment.disk_uid != new.disk_uid
                            || attachment.generation > new.attachment_generation
                    })
                {
                    return Err(stale());
                }
            }
            ExcludeDrbd {
                resource,
                writer,
                peer_id,
            } => {
                if writer.attachment.is_some() && credentials.is_some_and(BTreeSet::is_empty) {
                    return Err(
                        cv_storage::fabric::StorageFailure::DrbdFingerprintUnavailable.status(),
                    );
                }
                if writer.node.node_id == new.recipient.node_id
                    || writer.membership_revision != new.membership_revision
                    || writer.primary_epoch > new.primary_epoch
                    || !resource.nodes.iter().any(|node| {
                        node.node_id == *peer_id
                            && (node.role == cv_storage_model::DrbdRole::Consumer)
                                == writer.attachment.is_some()
                    })
                    || writer.attachment.as_ref().is_some_and(|attachment| {
                        attachment.compute != writer.node
                            || attachment.disk_uid != new.disk_uid
                            || attachment.generation > new.attachment_generation
                    })
                {
                    return Err(stale());
                }
            }
            _ => {}
        }
        if matches!(
            command.action,
            Promote(_)
                | Map(_)
                | Resize(_)
                | GrowMapping(_)
                | ReconnectGrowNvme(_)
                | NotifyResize { .. }
                | PresentVm { .. }
                | Export(_)
                | ExportPath { .. }
                | ResizeExport(_)
                | ConfigureDrbdConsumer { .. }
        ) && self.retired_writers.iter().any(|writer| {
            writer.node.node_id == new.recipient.node_id
                && new.membership_revision <= writer.membership_revision
                && writer.attachment.as_ref().map_or(
                    new.primary_epoch <= writer.primary_epoch,
                    |attachment| {
                        new.attachment_generation < attachment.generation
                            || (new.attachment_generation == attachment.generation
                                && (new.recipient.boot_id == attachment.compute.boot_id
                                    || new.primary_epoch <= writer.primary_epoch))
                    },
                )
        }) {
            return Err(stale());
        }
        if self.fence_pending
            && matches!(
                command.action,
                StorageAction::Promote(_)
                    | StorageAction::Export(_)
                    | StorageAction::ExportPath { .. }
                    | StorageAction::ResizeExport(_)
                    | StorageAction::Resize(_)
                    | StorageAction::GrowMapping(_)
                    | StorageAction::ReconnectGrowNvme(_)
                    | StorageAction::NotifyResize { .. }
                    | StorageAction::Format { .. }
                    | StorageAction::Map(_)
                    | StorageAction::PresentVm { .. }
                    | StorageAction::ConfigureDrbdConsumer { .. }
            )
        {
            return Err(Status::failed_precondition(
                "storage fence is still pending",
            ));
        }
        let drbd = match &command.action {
            StorageAction::InitializeDrbd(resource)
            | StorageAction::AdjustDrbd(resource)
            | StorageAction::RepairDrbd { resource, .. }
            | StorageAction::SeedDrbd(resource)
            | StorageAction::Promote(resource)
            | StorageAction::Demote(resource) => Some(resource),
            StorageAction::Export(change)
            | StorageAction::ExportPath { change, .. }
            | StorageAction::ResizeExport(change) => change.drbd_resource.as_ref(),
            StorageAction::CheckGrow(grow) | StorageAction::GrowBacking(grow) => grow.drbd.as_ref(),
            StorageAction::ResizeDrbd(grow) => Some(&grow.resource),
            StorageAction::Format { drbd_resource, .. } => drbd_resource.as_ref(),
            StorageAction::GrowMapping(grow) => match &grow.mapping.path {
                cv_storage::fabric::AttachmentPath::DrbdDiskless(resource) => Some(resource),
                _ => None,
            },
            StorageAction::Map(request) | StorageAction::Resize(request) => match &request.path {
                cv_storage::fabric::AttachmentPath::DrbdDiskless(resource) => Some(resource),
                _ => None,
            },
            _ => None,
        };
        // An exclusion and subsequent membership change are authorized against
        // the full peer identities by committed intent. Host selectors alone
        // cannot identify a returning peer's boot.
        if drbd.is_some_and(|resource| {
            self.excluded_boots.contains(&new.recipient.boot_id)
                || resource
                    .nodes
                    .iter()
                    .any(|node| self.excluded_endpoints.contains(&node.address))
        }) {
            return Err(stale());
        }
        if let Some((change, _, false)) = command.action.target(new) {
            let hosts = change
                .config
                .subsystems
                .iter()
                .filter(|subsystem| subsystem.nqn == change.subsystem_nqn)
                .flat_map(|subsystem| &subsystem.hosts);
            if hosts
                .into_iter()
                .any(|host| self.retired_hosts.contains(&host.nqn))
            {
                return Err(stale());
            }
        }
        Ok(())
    }

    fn accept(&mut self, command: &StorageCommand, credentials: &BTreeSet<CredentialFingerprint>) {
        self.fence_pending |= matches!(
            command.action,
            StorageAction::Fence(_) | StorageAction::FencePath { .. }
        );
        match &command.action {
            StorageAction::Fence(_) | StorageAction::FencePath { .. }
                if command.binding.attachment_generation > self.active_generation =>
            {
                self.retired_hosts.append(&mut self.active_hosts);
            }
            StorageAction::Export(change) | StorageAction::ExportPath { change, .. } => {
                self.active_generation = command.binding.attachment_generation;
                self.active_hosts.extend(
                    change
                        .config
                        .subsystems
                        .iter()
                        .filter(|subsystem| subsystem.nqn == change.subsystem_nqn)
                        .flat_map(|subsystem| subsystem.hosts.iter().map(|host| host.nqn.clone())),
                );
            }
            StorageAction::Exclude { peer, endpoint } => {
                self.excluded_boots.insert(peer.boot_id);
                self.excluded_endpoints.insert(*endpoint);
            }
            StorageAction::ExcludeDrbd {
                resource,
                writer,
                peer_id,
            } => {
                if let Some(peer) = resource.nodes.iter().find(|node| node.node_id == *peer_id) {
                    let retired = RetiredDrbdPeer {
                        writer: writer.clone(),
                        kernel_id: *peer_id,
                        address: peer.address,
                        credentials: credentials.clone(),
                    };
                    if let Some(old) = self.retired_peers.iter_mut().find(|old| {
                        old.writer == retired.writer
                            && old.kernel_id == retired.kernel_id
                            && old.address == retired.address
                    }) {
                        if old.credentials.is_empty() {
                            old.credentials.clone_from(credentials);
                        }
                    } else {
                        self.retired_peers.push(retired);
                    }
                }
            }
            StorageAction::RetireDrbdWriter { writer, .. } => {
                if !self.retired_writers.contains(writer) {
                    self.retired_writers.push(writer.clone());
                }
            }
            _ => {}
        }
        self.accepted = command.binding.clone();
    }
}

impl StorageAgent {
    pub fn open(
        local: NodeBoot,
        state_dir: &Path,
        journal_capacity: usize,
        intent: Arc<dyn IntentAuthority>,
        host: Arc<dyn StorageHost>,
        services: Arc<dyn ServiceAuthority>,
    ) -> io::Result<Self> {
        Self::open_in(
            local,
            open_state_directory(state_dir, false)?,
            journal_capacity,
            intent,
            host,
            services,
        )
    }

    fn open_in(
        local: NodeBoot,
        directory: File,
        journal_capacity: usize,
        intent: Arc<dyn IntentAuthority>,
        host: Arc<dyn StorageHost>,
        services: Arc<dyn ServiceAuthority>,
    ) -> io::Result<Self> {
        if local.boot_id.is_nil() || !cv_fabric::valid_node_id(&local.node_id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid node boot identity",
            ));
        }
        let journal = Idempotency::open_reconciling_in(
            directory.try_clone()?,
            OsStr::new("commands.json"),
            journal_capacity,
        )?;
        Ok(Self {
            inner: Arc::new(Agent {
                local,
                state_dir: descriptor_path(&directory),
                _state_directory: directory,
                host,
                intent,
                services,
                journal,
                access: Mutex::new(()),
            }),
        })
    }

    pub(crate) fn from_host(
        node_id: String,
        directory: File,
        journal_capacity: usize,
        intent: Arc<dyn IntentAuthority>,
        host: Arc<dyn StorageHost>,
        services: Arc<dyn ServiceAuthority>,
    ) -> io::Result<Self> {
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
        let boot_id = Uuid::parse_str(boot.trim()).map_err(io::Error::other)?;
        Self::open_in(
            NodeBoot { node_id, boot_id },
            directory,
            journal_capacity,
            intent,
            host,
            services,
        )
    }

    pub fn into_rpc(self) -> wire::node_storage_server::NodeStorageServer<StorageRpc> {
        wire::node_storage_server::NodeStorageServer::new(StorageRpc { agent: self })
            .max_decoding_message_size(MAX_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_MESSAGE_BYTES)
    }

    pub async fn execute(
        &self,
        caller: Arc<VerifiedCallerContext>,
        command: StorageCommand,
    ) -> Result<StorageReceipt, Status> {
        self.authorize_method(&caller, ServiceRequest::ExecuteMethod)
            .await?;
        self.execute_authorized(caller, command).await
    }

    async fn authorize_method(
        &self,
        caller: &VerifiedCallerContext,
        method: ServiceRequest<'_>,
    ) -> Result<(), Status> {
        caller
            .authorize(self.inner.services.as_ref(), &self.inner.local, method)
            .await?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) async fn lock_access(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.inner.access.lock().await
    }

    async fn execute_authorized(
        &self,
        caller: Arc<VerifiedCallerContext>,
        command: StorageCommand,
    ) -> Result<StorageReceipt, Status> {
        let deadline = HostDeadline::new(remaining(command.deadline_unix_ms)?, caller.deadline());
        let agent = self.inner.clone();
        // The access lock and journal operation outlive a cancelled client call.
        tokio::spawn(async move { agent.execute(caller, command, deadline).await })
            .await
            .map_err(|_| Status::unavailable("storage command outcome is uncertain"))?
    }
}

impl Agent {
    async fn authorize(
        &self,
        caller: &VerifiedCallerContext,
        command: &StorageCommand,
        deadline: HostDeadline,
    ) -> Result<AuthorizedCaller, Status> {
        deadline.check()?;
        if command.binding.recipient != self.local || command.binding.disk_uid.is_nil() {
            return Err(Status::permission_denied(
                "incorrect storage recipient or disk",
            ));
        }
        let caller = deadline
            .run(caller.authorize(
                self.services.as_ref(),
                &self.local,
                ServiceRequest::Execute(command),
            ))
            .await?;
        deadline.run(self.intent.validate(command)).await?;
        Ok(caller)
    }

    async fn execute(
        self: Arc<Self>,
        caller: Arc<VerifiedCallerContext>,
        command: StorageCommand,
        deadline: HostDeadline,
    ) -> Result<StorageReceipt, Status> {
        let _access = deadline.run(async { Ok(self.access.lock().await) }).await?;
        let verified = self.authorize(&caller, &command, deadline).await?;
        let named_operation = ResourceName::parse(&command.operation)
            .is_ok_and(|name| name.kind() == ResourceKind::Operation);
        if !named_operation
            && (command.worker_claim_id.is_some() || !valid_step_id(&command.operation))
        {
            return Err(Status::invalid_argument("invalid storage operation name"));
        }
        if !valid_step_id(&command.step)
            || !valid_step_id(command.effect_step_id())
            || !valid_step_id(command.node_effect_id())
        {
            return Err(Status::invalid_argument("invalid storage step ID"));
        }
        let path = self.gate_path(&command);
        if let StorageAction::ObserveOnline(action) = &command.action {
            if command.worker_claim_id.is_none() || !action.is_online_postcondition() {
                return Err(Status::permission_denied(
                    "invalid online postcondition check",
                ));
            }
            let mut probe = command.clone();
            probe.action = *action.clone();
            load_json::<DiskGate>(&path)?
                .unwrap_or_else(|| DiskGate::new(&probe))
                .check_inner(&probe, None)?;
            let receipt = self
                .observe(&probe, deadline)
                .await?
                .ok_or_else(|| Status::failed_precondition("storage postcondition is absent"))?;
            self.recheck(&caller, &command, &verified, deadline).await?;
            return Ok(receipt);
        }
        load_json::<DiskGate>(&path)?
            .unwrap_or_else(|| DiskGate::new(&command))
            .check_inner(&command, None)?;

        // Copy ranges are replayed from committed, verified offsets. Keep
        // payloads entirely out of the persistent node receipt journal.
        if matches!(
            command.action,
            StorageAction::ReadCopy(_) | StorageAction::WriteCopy(_)
        ) {
            let receipt = self
                .apply(&command, &BTreeSet::new(), &caller, &verified, deadline)
                .await?;
            self.recheck(&caller, &command, &verified, deadline).await?;
            return Ok(receipt);
        }

        let scope = Scope {
            // The committed node effect is shared across authorized controller
            // failover. IAM is checked by the endpoint on every attempt.
            caller: "storage-authority".into(),
            target: self.local.node_id.clone(),
            method: StorageMethod::Execute.path().into(),
        };
        let key = format!(
            "{:x}",
            Sha256::digest(encode(&(
                command.binding.disk_uid,
                &command.operation,
                command.effect_step_id(),
                command.action.name(),
                command.node_effect_id(),
            ))?)
        );
        let effect = effect_arguments(&command.action);
        let drbd_pins = effect
            .drbd_resources()
            .any(|(resource, _)| !resource.peers.is_empty());
        let arguments = Zeroizing::new(encode(&(
            command.binding.disk_uid,
            command.binding.membership_revision,
            command.binding.attachment_generation,
            &effect,
        ))?);
        let command = Arc::new(command);
        let pending_command = command.clone();
        let pending_agent = self.clone();
        let pending_caller = caller.clone();
        let pending_verified = verified.clone();
        let run_command = command.clone();
        let run_agent = self.clone();
        let run_caller = caller.clone();
        let run_verified = verified.clone();

        let recorded = self
            .journal
            .execute_effect(
                scope,
                &key,
                (&arguments, drbd_pins),
                move |previous| async move {
                    pending_agent
                        .recheck(
                            &pending_caller,
                            &pending_command,
                            &pending_verified,
                            deadline,
                        )
                        .await?;
                    if let Some(observed) =
                        pending_agent.observe(&pending_command, deadline).await?
                    {
                        if let EffectState::Completed(recorded) = previous {
                            if recorded.binding == observed.binding
                                && recorded.step == observed.step
                                && matches!(
                                    pending_command.action,
                                    StorageAction::Inspect { .. } | StorageAction::Measure
                                )
                            {
                                return Ok(Reconciliation::Completed(Ok(recorded)));
                            }
                        }
                        let credentials = pending_agent
                            .credentials(&pending_command, deadline)
                            .await?;
                        pending_agent.accept(&pending_command, &credentials, deadline, true)?;
                        return Ok(Reconciliation::Completed(Ok(observed)));
                    }
                    if let EffectState::Completed(recorded) = previous {
                        let boot_reissue = recorded.binding.recipient.boot_id
                            != pending_command.binding.recipient.boot_id
                            && recorded.step != pending_command.step;
                        let epoch_reissue = pending_command.effect_step_id.is_some()
                            && recorded.step != pending_command.step
                            && recorded.binding.disk_uid == pending_command.binding.disk_uid
                            && recorded.binding.recipient == pending_command.binding.recipient
                            && recorded.binding.membership_revision
                                == pending_command.binding.membership_revision
                            && recorded.binding.attachment_generation
                                == pending_command.binding.attachment_generation
                            && recorded.binding.primary_epoch
                                < pending_command.binding.primary_epoch
                            && matches!(pending_command.action, StorageAction::GrowMapping(_));
                        if !boot_reissue
                            && !epoch_reissue
                            && !matches!(
                                pending_command.action,
                                StorageAction::Map(_)
                                    | StorageAction::ReconnectGrowNvme(_)
                                    | StorageAction::CheckGrow(_)
                                    | StorageAction::SetLimits(_)
                                    | StorageAction::HoldBarrier(_)
                                    | StorageAction::FinishBarrier { .. }
                                    | StorageAction::AbortBarrier(_)
                                    | StorageAction::CaptureSnapshot { .. }
                                    | StorageAction::RemoveSnapshot { .. }
                                    | StorageAction::SealCopy { .. }
                                    | StorageAction::CloseCopySource(_)
                                    | StorageAction::CloseClone { .. }
                            )
                        {
                            return Err(Status::failed_precondition(
                                "completed storage postcondition is absent",
                            ));
                        }
                    }
                    Ok(Reconciliation::NotApplied)
                },
                move || async move {
                    let credentials = match run_agent.credentials(&run_command, deadline).await {
                        Ok(credentials) => credentials,
                        Err(error) => return Execution::Uncertain(error),
                    };
                    match run_agent
                        .apply(
                            &run_command,
                            &credentials,
                            &run_caller,
                            &run_verified,
                            deadline,
                        )
                        .await
                    {
                        Ok(receipt) => Execution::Completed(Ok(receipt)),
                        Err(error) => Execution::Uncertain(error),
                    }
                },
            )
            .await?;
        self.recheck(&caller, &command, &verified, deadline).await?;
        if !recorded.matches(&command) {
            return Err(Status::data_loss(
                "storage journal receipt does not match command",
            ));
        }
        Ok(recorded)
    }

    fn gate_path(&self, command: &StorageCommand) -> PathBuf {
        self.state_dir
            .join(format!("gate-{}.json", command.binding.disk_uid))
    }

    async fn credentials(
        &self,
        command: &StorageCommand,
        deadline: HostDeadline,
    ) -> Result<BTreeSet<CredentialFingerprint>, Status> {
        if matches!(
            command.action,
            StorageAction::ConfigureDrbdConsumer { .. } | StorageAction::ExcludeDrbd { .. }
        ) {
            deadline
                .run(self.host.drbd_peer_credentials(command, deadline))
                .await
        } else {
            Ok(BTreeSet::new())
        }
    }

    async fn recheck(
        &self,
        caller: &VerifiedCallerContext,
        command: &StorageCommand,
        verified: &AuthorizedCaller,
        deadline: HostDeadline,
    ) -> Result<(), Status> {
        if self.authorize(caller, command, deadline).await? != *verified {
            return Err(Status::permission_denied("storage caller scope changed"));
        }
        Ok(())
    }

    async fn observe(
        &self,
        command: &StorageCommand,
        deadline: HostDeadline,
    ) -> Result<Option<StorageReceipt>, Status> {
        let Some(observation) = deadline.run(self.host.observe(command, deadline)).await? else {
            return Ok(None);
        };
        Self::receipt(command, observation).map(Some)
    }

    #[allow(clippy::result_large_err)]
    fn receipt(
        command: &StorageCommand,
        observation: StorageObservation,
    ) -> Result<StorageReceipt, Status> {
        if !observation.matches(command) {
            return Err(Status::failed_precondition(
                "storage observation differs from command",
            ));
        }
        Ok(StorageReceipt {
            operation: command.operation.clone(),
            step: command.step.clone(),
            binding: command.binding.clone(),
            observation,
        })
    }

    #[allow(clippy::result_large_err)]
    fn accept(
        &self,
        command: &StorageCommand,
        credentials: &BTreeSet<CredentialFingerprint>,
        deadline: HostDeadline,
        complete: bool,
    ) -> Result<(), Status> {
        let path = self.gate_path(command);
        let mut gate = load_json::<DiskGate>(&path)?.unwrap_or_else(|| DiskGate::new(command));
        gate.check(command, credentials)?;
        gate.accept(command, credentials);
        if complete {
            match command.action {
                StorageAction::Retire => gate.retired = true,
                StorageAction::Fence(_) | StorageAction::FencePath { .. } => {
                    gate.fence_pending = false
                }
                _ => {}
            }
        }
        deadline.check()?;
        deadline.with_sync(|| persist_json(&path, &gate))
    }

    async fn apply(
        &self,
        command: &StorageCommand,
        credentials: &BTreeSet<CredentialFingerprint>,
        caller: &VerifiedCallerContext,
        verified: &AuthorizedCaller,
        deadline: HostDeadline,
    ) -> Result<StorageReceipt, Status> {
        self.recheck(caller, command, verified, deadline).await?;
        self.accept(command, credentials, deadline, false)?;
        self.recheck(caller, command, verified, deadline).await?;
        let receipt = if let Some(observation) = deadline
            .run(self.host.apply_with_observation(command, deadline))
            .await?
        {
            Self::receipt(command, observation)?
        } else {
            self.observe(command, deadline)
                .await?
                .ok_or_else(|| Status::failed_precondition("storage postcondition is absent"))?
        };
        if matches!(
            command.action,
            StorageAction::Retire | StorageAction::Fence(_) | StorageAction::FencePath { .. }
        ) {
            self.accept(command, credentials, deadline, true)?;
        }
        Ok(receipt)
    }
}

fn effect_arguments(action: &StorageAction) -> StorageAction {
    let mut effect = action.clone().without_unused_drbd_credentials();
    if let StorageAction::Export(change)
    | StorageAction::ResizeExport(change)
    | StorageAction::Fence(change)
    | StorageAction::ExportPath { change, .. }
    | StorageAction::FencePath { change, .. } = &mut effect
    {
        // The full-node apply snapshot includes unchanged siblings and can
        // differ after reboot. Bind only the selected disk's target effect.
        let nqn = &change.subsystem_nqn;
        change.config.subsystems.retain(|sub| &sub.nqn == nqn);
        let groups: BTreeSet<_> = change
            .config
            .subsystems
            .iter()
            .flat_map(|sub| sub.namespaces.iter().map(|ns| ns.ana_group))
            .collect();
        change
            .config
            .ports
            .retain(|port| port.subsystems.contains(nqn));
        for port in &mut change.config.ports {
            port.subsystems.retain(|sub| sub == nqn);
            port.ana_groups.retain(|id, _| groups.contains(id));
        }
    }
    effect
}

fn valid_step_id(id: &str) -> bool {
    (1..=63).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub struct StorageRpc {
    agent: StorageAgent,
}

#[tonic::async_trait]
impl wire::node_storage_server::NodeStorage for StorageRpc {
    async fn execute(
        &self,
        request: Request<wire::ExecuteRequest>,
    ) -> Result<Response<wire::ExecuteReply>, Status> {
        let caller =
            VerifiedCallerContext::from_request(&request, &self.agent.inner.local.node_id)?;
        self.agent
            .authorize_method(&caller, ServiceRequest::ExecuteMethod)
            .await?;
        let command: StorageCommand = decode(&request.get_ref().command)?;
        let receipt = self
            .agent
            .execute_authorized(Arc::new(caller), command)
            .await?;
        Ok(Response::new(wire::ExecuteReply {
            receipt: encode(&receipt)?,
        }))
    }

    async fn validate_drbd(
        &self,
        request: Request<wire::ValidateDrbdRequest>,
    ) -> Result<Response<wire::ValidateDrbdReply>, Status> {
        let local = &self.agent.inner.local;
        let caller = VerifiedCallerContext::from_request(&request, &local.node_id)?;
        self.agent
            .authorize_method(&caller, ServiceRequest::ValidateDrbdMethod)
            .await?;
        let data = request.get_ref();
        let recipient: NodeBoot = decode(&data.recipient)?;
        if recipient != *local {
            return Err(Status::permission_denied(
                "incorrect storage recipient boot",
            ));
        }
        let deadline = HostDeadline::new(remaining(data.deadline_unix_ms)?, caller.deadline());
        let candidate = decode(&data.candidate)?;
        let _access = deadline
            .run(async { Ok(self.agent.inner.access.lock().await) })
            .await?;
        deadline
            .run(caller.authorize(
                self.agent.inner.services.as_ref(),
                local,
                ServiceRequest::ValidateDrbd(&candidate),
            ))
            .await?;
        deadline
            .run(self.agent.inner.host.validate_drbd(&candidate, deadline))
            .await?;
        Ok(Response::new(wire::ValidateDrbdReply {}))
    }
}

#[cfg(test)]
mod tests {
    use cv_storage::{fabric::DrbdWriter, model::Attachment};
    use cv_storage_model::{
        DrbdCredentialRef, DrbdNode, DrbdPeer, DrbdRole, OnNoQuorum, Protocol, Quorum,
    };

    use super::*;

    #[test]
    fn diskless_reuse_requires_a_new_attachment_and_rotated_peer_credentials() {
        let boot = |node_id: &str| NodeBoot {
            node_id: node_id.into(),
            boot_id: Uuid::new_v4(),
        };
        let storage = boot("storage-a");
        let consumer = boot("compute-a");
        let binding = CommandBinding {
            disk_uid: Uuid::new_v4(),
            membership_revision: 1,
            attachment_generation: 2,
            primary_epoch: 2,
            recipient: storage,
        };
        let resource = |version: u64| cv_storage_model::DrbdResource {
            name: "cv-test".into(),
            port: 7789,
            protocol: Protocol::C,
            quorum: Quorum::Majority,
            on_no_quorum: OnNoQuorum::IoError,
            volumes: vec![],
            nodes: vec![
                DrbdNode {
                    node_id: 1,
                    host: "storage-a".into(),
                    address: "192.0.2.10:7789".parse().unwrap(),
                    role: DrbdRole::Diskful,
                    backing: Default::default(),
                },
                DrbdNode {
                    node_id: 2,
                    host: "compute-a".into(),
                    address: "192.0.2.11:7789".parse().unwrap(),
                    role: DrbdRole::Consumer,
                    backing: Default::default(),
                },
            ],
            peers: vec![DrbdPeer {
                node_ids: [1, 2],
                credential: DrbdCredentialRef {
                    id: Uuid::new_v4(),
                    version: version.try_into().unwrap(),
                },
            }],
        };
        let old: Attachment = serde_json::from_value(serde_json::json!({
            "disk_uid": binding.disk_uid, "vm_uid": Uuid::new_v4(), "compute": consumer, "method": "drbd-diskless", "generation": 1,
        })).unwrap();
        let mut gate: DiskGate =
            serde_json::from_value(serde_json::json!({"accepted": binding, "retired": false}))
                .unwrap();
        let command = |action| StorageCommand {
            operation: "reuse".into(),
            step: "step".into(),
            effect_step_id: None,
            node_effect_id: None,
            binding: binding.clone(),
            deadline_unix_ms: u64::MAX,
            worker_claim_id: None,
            action,
        };
        let exclude = command(StorageAction::ExcludeDrbd {
            resource: resource(1),
            writer: DrbdWriter {
                node: consumer,
                membership_revision: 1,
                primary_epoch: 1,
                attachment: Some(old.clone()),
            },
            peer_id: 2,
        });
        let fingerprints = |byte| {
            BTreeSet::from([CredentialFingerprint::Keyed {
                key_id: [1; 32],
                digest: [byte; 32],
            }])
        };
        let old_credentials = fingerprints(2);
        let new_credentials = fingerprints(3);
        gate.check(&exclude, &old_credentials).unwrap();
        gate.accept(&exclude, &old_credentials);
        let configure = |attachment, version| {
            command(StorageAction::ConfigureDrbdConsumer {
                resource: resource(version),
                attachment,
                consumer_id: 2,
            })
        };
        assert!(gate
            .check(&configure(old.clone(), 2), &new_credentials)
            .is_err());
        let replacement = Attachment {
            generation: 2,
            ..old
        };
        assert!(gate
            .check(&configure(replacement.clone(), 1), &old_credentials)
            .is_err());
        assert!(gate
            .check(&configure(replacement.clone(), 2), &old_credentials)
            .is_err());
        assert!(gate
            .check(
                &command(StorageAction::AdjustDrbd(resource(2))),
                &new_credentials
            )
            .is_err());
        gate.check(&configure(replacement, 2), &new_credentials)
            .unwrap();
    }
}
