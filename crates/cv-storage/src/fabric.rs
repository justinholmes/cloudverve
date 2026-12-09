//! Storage command and service identity contracts for the M4 fabric.

use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use cv_fabric::{
    transport::{self, BoundPeer, FabricEndpoint, MAX_MESSAGE_BYTES},
    ClientTls, CredentialKind, PeerIdentity,
};
use cv_kms::WrappedDek;
use cv_storage_model::{DrbdResource, DrbdRole, ExportEvidence, Geometry, NvmetConfig, SecretRef};
use prost::Message;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use tonic::{metadata::MetadataValue, Code, Request, Status};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    keys::KeyDeliveryRequest,
    model::SnapshotCopy,
    snapshot::{
        BarrierObservation, BarrierRequest, CaptureBarrier, CaptureReceipt, SnapshotVolume,
    },
};

use crate::model::{DiskUid, IoLimits, NodeBoot};

#[allow(clippy::result_large_err)]
pub mod wire {
    tonic::include_proto!("cloudverve.storage.v1");
}

macro_rules! sensitive_field {
    ($ty:path, $field:ident) => {
        impl std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($ty), "([redacted])"))
            }
        }

        impl Drop for $ty {
            fn drop(&mut self) {
                self.$field.zeroize();
            }
        }
    };
}

sensitive_field!(wire::ExecuteRequest, command);
sensitive_field!(wire::ExecuteReply, receipt);
sensitive_field!(wire::ValidateDrbdRequest, candidate);

/// Version 2 verifies the survivor and the existing LUKS mapping before deletion.
pub const NVME_TAKEOVER_VERSION: u32 = 2;

impl wire::StorageFailureReason {
    pub fn status(self, message: &'static str) -> Status {
        let details = wire::StorageFailure {
            reason: self as i32,
        };
        Status::with_details(
            tonic::Code::FailedPrecondition,
            message,
            details.encode_to_vec().into(),
        )
    }

    pub fn matches(self, status: &Status) -> bool {
        status.code() == tonic::Code::FailedPrecondition
            && wire::StorageFailure::decode(status.details())
                .is_ok_and(|details| details.reason == self as i32)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandBinding {
    pub disk_uid: DiskUid,
    pub membership_revision: u64,
    pub attachment_generation: u64,
    pub primary_epoch: u64,
    pub recipient: NodeBoot,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageCommand {
    pub operation: String,
    pub step: String,
    /// Stable step component from M6.3's CommittedStep::effect_step_id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect_step_id: Option<String>,
    /// Stable discriminator for multiple effects of the same action on one
    /// disk in a step. Omit when that action has only one effect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_effect_id: Option<String>,
    pub binding: CommandBinding,
    pub deadline_unix_ms: u64,
    /// Present on commands whose authority is a leased journal effect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_claim_id: Option<Uuid>,
    pub action: StorageAction,
}

impl StorageCommand {
    pub fn effect_step_id(&self) -> &str {
        self.effect_step_id.as_deref().unwrap_or(&self.step)
    }

    pub fn node_effect_id(&self) -> &str {
        self.node_effect_id
            .as_deref()
            .unwrap_or(self.effect_step_id())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageReceipt {
    pub operation: String,
    pub step: String,
    pub binding: CommandBinding,
    pub observation: StorageObservation,
}

impl StorageReceipt {
    pub fn matches(&self, command: &StorageCommand) -> bool {
        self.binding == command.binding
            && self.operation == command.operation
            && self.step == command.step
            && self.observation.matches(command)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum StorageAction {
    Inspect {
        volume_group: String,
    },
    PrepareBacking(BackingVolume),
    RemoveBacking(BackingVolume),
    PrepareQualifiedBacking {
        pool_id: String,
        volume: BackingVolume,
    },
    RemoveQualifiedBacking {
        pool_id: String,
        volume: BackingVolume,
    },
    ResizeBacking(BackingVolume),
    CheckGrow(BackingGrow),
    GrowBacking(BackingGrow),
    ResizeDrbd(DrbdGrow),
    ResizeExport(TargetChange),
    InitializeDrbd(DrbdResource),
    InspectDrbd(DrbdResource),
    VerifyQuorumLoss(DrbdResource),
    SeedDrbd(DrbdResource),
    AdjustDrbd(DrbdResource),
    RepairDrbd {
        resource: DrbdResource,
        previous: DrbdResource,
        retired_id: u8,
        replacement_id: u8,
    },
    ConfigureDrbdConsumer {
        resource: DrbdResource,
        attachment: crate::model::Attachment,
        consumer_id: u8,
    },
    RetireDrbdWriter {
        resource: DrbdResource,
        writer: DrbdWriter,
        luks_uuid: Uuid,
    },
    Promote(DrbdResource),
    Demote(DrbdResource),
    RemoveDrbd(DrbdResource),
    Fence(TargetChange),
    Export(TargetChange),
    FencePath {
        change: TargetChange,
        generation: u64,
    },
    ExportPath {
        change: TargetChange,
        generation: u64,
    },
    Format {
        volume: CryptVolume,
        drbd_resource: Option<DrbdResource>,
    },
    Map(MapRequest),
    /// Connect and verify the retained paths before deleting fenced endpoints.
    DisconnectNvme {
        paths: NvmePaths,
        endpoints: Vec<SocketAddr>,
        luks_uuid: Uuid,
    },
    Unmap(MapRequest),
    Resize(MapRequest),
    GrowMapping(GrowMapping),
    ReconnectGrowNvme(GrowMapping),
    NotifyResize {
        vm_uid: Uuid,
        visible_bytes: u64,
    },
    SetLimits(IoLimits),
    /// Read an online effect's live postcondition without applying it.
    ObserveOnline(Box<StorageAction>),
    PresentVm {
        vm_uid: Uuid,
        limits: IoLimits,
    },
    WithdrawVm {
        vm_uid: Uuid,
    },
    Measure,
    MeasureQos,
    InspectBarrier(BarrierRequest),
    HoldBarrier(BarrierRequest),
    FinishBarrier {
        request: BarrierRequest,
        captures: Vec<CaptureReceipt>,
    },
    AbortBarrier(BarrierRequest),
    CaptureSnapshot {
        barrier: CaptureBarrier,
        volume: SnapshotVolume,
        length_bytes: u64,
    },
    RemoveSnapshot {
        volume: SnapshotVolume,
        copy: Option<SnapshotCopy>,
    },
    ReadCopy(crate::clone::CopyRead),
    WriteCopy(crate::clone::CopyWrite),
    SealCopy {
        volume: SnapshotVolume,
        bytes: u64,
    },
    CloseCopySource(crate::clone::CopyRead),
    CloseClone {
        luks_uuid: Uuid,
    },

    Exclude {
        peer: NodeBoot,
        endpoint: SocketAddr,
    },
    ExcludeDrbd {
        resource: DrbdResource,
        writer: DrbdWriter,
        peer_id: u8,
    },
    Retire,
}

impl StorageAction {
    pub fn is_online_postcondition(&self) -> bool {
        matches!(
            self,
            Self::CheckGrow(_)
                | Self::GrowBacking(_)
                | Self::ResizeDrbd(_)
                | Self::ResizeExport(_)
                | Self::GrowMapping(_)
                | Self::NotifyResize { .. }
                | Self::SetLimits(_)
        )
    }

    /// Fence and teardown actions operate on the DRBD layout and never resolve peer pins.
    pub fn without_unused_drbd_credentials(mut self) -> Self {
        match &mut self {
            Self::InspectDrbd(resource)
            | Self::VerifyQuorumLoss(resource)
            | Self::RetireDrbdWriter { resource, .. }
            | Self::Demote(resource)
            | Self::RemoveDrbd(resource)
            | Self::ExcludeDrbd { resource, .. } => resource.peers.clear(),
            Self::Fence(change) | Self::FencePath { change, .. } => {
                change.drbd_resource = None;
            }
            Self::Unmap(request) => {
                if let AttachmentPath::DrbdDiskless(resource) = &mut request.path {
                    resource.peers.clear();
                }
            }
            _ => {}
        }
        self
    }

    /// The DRBD resources retained by the action, and whether they select the recipient.
    pub fn drbd_resources(&self) -> impl Iterator<Item = (&DrbdResource, bool)> {
        use StorageAction::*;
        let action = match self {
            ObserveOnline(action) if action.is_online_postcondition() => action.as_ref(),
            _ => self,
        };
        let primary = match action {
            InitializeDrbd(resource)
            | InspectDrbd(resource)
            | VerifyQuorumLoss(resource)
            | SeedDrbd(resource)
            | AdjustDrbd(resource)
            | Promote(resource)
            | Demote(resource)
            | RemoveDrbd(resource)
            | RepairDrbd { resource, .. }
            | ConfigureDrbdConsumer { resource, .. }
            | RetireDrbdWriter { resource, .. }
            | ExcludeDrbd { resource, .. } => Some(resource),
            ResizeDrbd(grow) => Some(&grow.resource),
            CheckGrow(grow) | GrowBacking(grow) => grow.drbd.as_ref(),
            Export(change)
            | ResizeExport(change)
            | Fence(change)
            | ExportPath { change, .. }
            | FencePath { change, .. } => change.drbd_resource.as_ref(),
            Format { drbd_resource, .. } => drbd_resource.as_ref(),
            Map(request) | Unmap(request) | Resize(request) => match &request.path {
                AttachmentPath::DrbdDiskless(resource) => Some(resource),
                _ => None,
            },
            GrowMapping(grow) | ReconnectGrowNvme(grow) => match &grow.mapping.path {
                AttachmentPath::DrbdDiskless(resource) => Some(resource),
                _ => None,
            },
            InspectBarrier(request)
            | HoldBarrier(request)
            | FinishBarrier { request, .. }
            | AbortBarrier(request) => request.resource.as_ref(),
            WriteCopy(write) => match &write.destination {
                crate::clone::CopyDestination::Clone { drbd, .. } => drbd.as_ref(),
                _ => None,
            },
            _ => None,
        };
        let secondary = match action {
            RepairDrbd { previous, .. } => Some(previous),
            _ => None,
        };
        primary
            .into_iter()
            .map(|resource| (resource, true))
            .chain(secondary.into_iter().map(|resource| (resource, false)))
    }

    /// Stable action component of a node effect identity. Variant arguments
    /// are fingerprinted separately so retries cannot change them.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Inspect { .. } => "inspect",
            Self::PrepareBacking(_) | Self::PrepareQualifiedBacking { .. } => "prepare-backing",
            Self::RemoveBacking(_) | Self::RemoveQualifiedBacking { .. } => "remove-backing",
            Self::ResizeBacking(_) => "resize-backing",
            Self::CheckGrow(_) => "check-grow",
            Self::GrowBacking(_) => "grow-backing",
            Self::ResizeDrbd(_) => "resize-drbd",
            Self::ResizeExport(_) => "resize-export",
            Self::InitializeDrbd(_) => "initialize-drbd",
            Self::InspectDrbd(_) => "inspect-drbd",
            Self::VerifyQuorumLoss(_) => "verify-quorum-loss",
            Self::SeedDrbd(_) => "seed-drbd",
            Self::AdjustDrbd(_) => "adjust-drbd",
            Self::RepairDrbd { .. } => "repair-drbd",
            Self::ConfigureDrbdConsumer { .. } => "configure-drbd-consumer",
            Self::RetireDrbdWriter { .. } => "retire-drbd-writer",
            Self::Promote(_) => "promote",
            Self::Demote(_) => "demote",
            Self::RemoveDrbd(_) => "remove-drbd",
            Self::Fence(_) => "fence",
            Self::Export(_) => "export",
            Self::FencePath { .. } => "fence-path",
            Self::ExportPath { .. } => "export-path",
            Self::Format { .. } => "format",
            Self::Map(_) => "map",
            Self::DisconnectNvme { .. } => "disconnect-nvme",
            Self::Unmap(_) => "unmap",
            Self::Resize(_) => "resize",
            Self::GrowMapping(_) => "grow-mapping",
            Self::ReconnectGrowNvme(_) => "reconnect-grow-nvme",
            Self::NotifyResize { .. } => "notify-resize",
            Self::SetLimits(_) => "set-limits",
            Self::ObserveOnline(_) => "observe-online",
            Self::PresentVm { .. } => "present-vm",
            Self::WithdrawVm { .. } => "withdraw-vm",
            Self::Measure => "measure",
            Self::MeasureQos => "measure-qos",
            Self::InspectBarrier(_) => "inspect-barrier",
            Self::HoldBarrier(_) => "hold-barrier",
            Self::FinishBarrier { .. } => "finish-barrier",
            Self::AbortBarrier(_) => "abort-barrier",
            Self::CaptureSnapshot { .. } => "capture-snapshot",
            Self::RemoveSnapshot { .. } => "remove-snapshot",
            Self::ReadCopy(_) => "read-copy",
            Self::WriteCopy(_) => "write-copy",
            Self::SealCopy { .. } => "seal-copy",
            Self::CloseCopySource(_) => "close-copy-source",
            Self::CloseClone { .. } => "close-clone",
            Self::Exclude { .. } => "exclude",
            Self::ExcludeDrbd { .. } => "exclude-drbd",
            Self::Retire => "retire",
        }
    }

    pub fn target(&self, binding: &CommandBinding) -> Option<(&TargetChange, u64, bool)> {
        match self {
            Self::Fence(change) => Some((change, binding.attachment_generation, true)),
            Self::Export(change) => Some((change, binding.attachment_generation, false)),
            Self::ResizeExport(change) => change.generation().map(|gen| (change, gen, false)),
            Self::FencePath { change, generation } => Some((change, *generation, true)),
            Self::ExportPath { change, generation } => Some((change, *generation, false)),
            _ => None,
        }
    }
}

/// Stable typed failures carried in the storage RPC status details.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageFailure {
    DrbdCredentialUnavailable,
    DrbdTopologyUnavailable,
    DrbdFingerprintUnavailable,
    DrbdFingerprintKeyMismatch,
    LegacyDrbdJournal,
}

impl StorageFailure {
    pub(crate) fn worker_error(self) -> cv_api::ApiError {
        if self == Self::DrbdFingerprintUnavailable {
            cv_api::ApiError::Unavailable(self.status().message().into())
        } else {
            cv_api::ApiError::FailedPrecondition(self.status().message().into())
        }
    }

    pub fn status(self) -> Status {
        let (code, message, details): (_, _, &'static [u8]) = match self {
            Self::DrbdCredentialUnavailable => (
                Code::FailedPrecondition,
                "DRBD peer credential unavailable",
                b"cv.storage.drbd-credential-unavailable",
            ),
            Self::DrbdTopologyUnavailable => (
                Code::FailedPrecondition,
                "committed DRBD topology is unavailable",
                b"cv.storage.drbd-topology-unavailable",
            ),
            Self::DrbdFingerprintUnavailable => (
                Code::Unavailable,
                "live DRBD credential fingerprint is unavailable",
                b"cv.storage.drbd-fingerprint-unavailable",
            ),
            Self::DrbdFingerprintKeyMismatch => (
                Code::FailedPrecondition,
                "DRBD credential fingerprints belong to an unknown key",
                b"cv.storage.drbd-fingerprint-key-mismatch",
            ),
            Self::LegacyDrbdJournal => (
                Code::FailedPrecondition,
                "storage effect uses a legacy DRBD journal entry",
                b"cv.storage.legacy-drbd-journal",
            ),
        };
        Status::with_details(code, message, details.into())
    }

    pub fn from_status(status: &Status) -> Option<Self> {
        match (status.code(), status.details()) {
            (Code::FailedPrecondition, b"cv.storage.drbd-credential-unavailable") => {
                Some(Self::DrbdCredentialUnavailable)
            }
            (Code::FailedPrecondition, b"cv.storage.drbd-topology-unavailable") => {
                Some(Self::DrbdTopologyUnavailable)
            }
            (Code::Unavailable, b"cv.storage.drbd-fingerprint-unavailable") => {
                Some(Self::DrbdFingerprintUnavailable)
            }
            (Code::FailedPrecondition, b"cv.storage.drbd-fingerprint-key-mismatch") => {
                Some(Self::DrbdFingerprintKeyMismatch)
            }
            (Code::FailedPrecondition, b"cv.storage.legacy-drbd-journal") => {
                Some(Self::LegacyDrbdJournal)
            }
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackingVolume {
    pub volume_group: String,
    pub thin_pool: String,
    pub size_bytes: u64,
}

/// A retired write authority remains retired if its kernel endpoint is reused.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DrbdWriter {
    pub node: NodeBoot,
    pub membership_revision: u64,
    pub primary_epoch: u64,
    pub attachment: Option<crate::model::Attachment>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackingGrow {
    pub target: BackingVolume,
    pub previous_bytes: u64,
    pub drbd: Option<DrbdResource>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrbdGrow {
    pub resource: DrbdResource,
    pub size_bytes: u64,
    /// Exactly one diskful member initiates the cluster-wide resize.
    pub initiate: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetChange {
    pub config: NvmetConfig,
    /// Explicitly names the subsystem to attest, including after deletion.
    pub subsystem_nqn: String,
    pub drbd_resource: Option<DrbdResource>,
    /// The validated backing to install in the stable device-mapper table.
    pub serving_device: Option<PathBuf>,
}

impl TargetChange {
    pub(crate) fn generation(&self) -> Option<u64> {
        self.config
            .subsystems
            .iter()
            .find(|sub| sub.nqn == self.subsystem_nqn)
            .map(|sub| sub.fence_generation)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CryptVolume {
    pub device: PathBuf,
    pub luks_uuid: Uuid,
    pub envelope: WrappedDek,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapRequest {
    pub luks_uuid: Uuid,
    pub envelope: WrappedDek,
    pub visible_bytes: u64,
    pub path: AttachmentPath,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrowMapping {
    pub mapping: MapRequest,
    pub previous_visible_bytes: u64,
    pub path_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum AttachmentPath {
    NvmeTcp(NvmePaths),
    DrbdDiskless(DrbdResource),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NvmePaths {
    pub subsystem_nqn: String,
    pub namespace_uuid: Uuid,
    pub nsid: u32,
    pub geometry: Geometry,
    pub host_nqn: String,
    pub host_id: Uuid,
    pub host_secret: SecretRef,
    pub tls_required: bool,
    pub targets: Vec<NvmeTarget>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NvmeTarget {
    pub endpoint: SocketAddr,
    pub controller_secret: SecretRef,
    pub tls_psk: Option<SecretRef>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MappedDisk {
    pub device: PathBuf,
    pub visible_bytes: u64,
    pub binding: CommandBinding,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum StorageObservation {
    OwnedBacking(Option<u64>),
    GrowHealthy,
    DrbdGeometry(u64),
    GuestGeometry {
        vm_uid: Uuid,
        visible_bytes: u64,
    },
    Drbd(DrbdObservation),
    DrbdAbsent,
    Fenced {
        subsystem_nqn: String,
        generation: u64,
    },
    Exported {
        subsystem_nqn: String,
        generation: u64,
        #[serde(default)]
        evidence: Option<ExportEvidence>,
    },
    Formatted {
        luks_uuid: Uuid,
    },
    Mapped(MappedDisk),
    NvmeDisconnected,
    Unmapped,
    VmDeviceReady {
        vm_uid: Uuid,
    },
    VmDeviceWithdrawn {
        vm_uid: Uuid,
    },
    LimitsApplied(IoLimits),
    QosMeasured(crate::qos::QosMetrics),
    Measured {
        read_bytes: u64,
        write_bytes: u64,
        read_ios: u64,
        write_ios: u64,
    },
    BarrierAbsent,
    Barrier(BarrierObservation),
    SnapshotCaptured(CaptureReceipt),
    SnapshotRemoved(Uuid),
    CopyRead(crate::clone::CopyChunk),
    CopyWritten(crate::clone::ChunkProof),
    CopySealed(SnapshotCopy),
    CopySourceClosed(Uuid),
    CloneClosed(Uuid),
    Excluded {
        peer: NodeBoot,
        endpoint: SocketAddr,
    },
    DrbdExcluded {
        writer: DrbdWriter,
        original: DrbdObservation,
        state: DrbdObservation,
    },
    DrbdWriterRetired {
        writer: DrbdWriter,
        state: DrbdObservation,
    },
    Retired,
}

impl StorageObservation {
    pub fn matches(&self, command: &StorageCommand) -> bool {
        use StorageAction as A;
        use StorageObservation as O;
        let action = match &command.action {
            A::ObserveOnline(action) if action.is_online_postcondition() => action.as_ref(),
            action => action,
        };
        match (action, self) {
            (A::Inspect { .. }, O::OwnedBacking(_))
            | (A::RemoveBacking(_) | A::RemoveQualifiedBacking { .. }, O::OwnedBacking(None))
            | (
                A::InspectDrbd(_) | A::InitializeDrbd(_) | A::AdjustDrbd(_) | A::RepairDrbd { .. },
                O::Drbd(_),
            )
            | (A::CheckGrow(_), O::GrowHealthy)
            | (A::RemoveDrbd(_), O::DrbdAbsent)
            | (A::DisconnectNvme { .. }, O::NvmeDisconnected)
            | (A::Unmap(_), O::Unmapped)
            | (A::Measure, O::Measured { .. })
            | (A::MeasureQos, O::QosMeasured(_))
            | (A::Retire, O::Retired) => true,
            (
                A::PrepareBacking(volume)
                | A::PrepareQualifiedBacking { volume, .. }
                | A::ResizeBacking(volume),
                O::OwnedBacking(Some(bytes)),
            ) => *bytes == volume.size_bytes,
            (A::GrowBacking(grow), O::OwnedBacking(Some(bytes))) => {
                *bytes == grow.target.size_bytes
            }
            (A::ResizeDrbd(grow), O::DrbdGeometry(bytes)) => grow.size_bytes == *bytes,
            (
                A::NotifyResize {
                    vm_uid,
                    visible_bytes,
                },
                O::GuestGeometry {
                    vm_uid: observed_vm,
                    visible_bytes: observed_size,
                },
            ) => vm_uid == observed_vm && visible_bytes == observed_size,
            (A::Promote(resource), O::Drbd(state)) => state.primary && state.can_serve(resource),
            (A::SeedDrbd(_), O::Drbd(state)) => state.local_disk_state == "UpToDate",
            (A::VerifyQuorumLoss(_), O::Drbd(state)) => !state.quorum && !state.io_suspended,
            (A::Demote(_), O::Drbd(state)) => !state.primary,
            (A::ConfigureDrbdConsumer { consumer_id, .. }, O::Drbd(state)) => {
                state.local_node_id.is_some()
                    && (state.local_node_id != Some(*consumer_id) || !state.primary)
            }
            (
                A::RetireDrbdWriter { writer, .. },
                O::DrbdWriterRetired {
                    writer: retired,
                    state,
                },
            ) => writer == retired && !state.primary && state.local_node_id.is_some(),
            (
                A::Fence(_) | A::FencePath { .. },
                O::Fenced {
                    subsystem_nqn,
                    generation,
                },
            ) => action
                .target(&command.binding)
                .is_some_and(|(change, expected, _)| {
                    change.subsystem_nqn == *subsystem_nqn && expected == *generation
                }),
            (
                A::Export(_) | A::ExportPath { .. } | A::ResizeExport(_),
                O::Exported {
                    subsystem_nqn,
                    generation,
                    evidence: Some(evidence),
                },
            ) => action
                .target(&command.binding)
                .is_some_and(|(change, expected, _)| {
                    change.subsystem_nqn == *subsystem_nqn
                        && expected == *generation
                        && evidence.namespace.disk_uid == command.binding.disk_uid
                        && change
                            .config
                            .subsystems
                            .iter()
                            .find(|sub| sub.nqn == *subsystem_nqn)
                            .is_some_and(|sub| {
                                let mut expected_hosts: Vec<_> =
                                    sub.hosts.iter().map(|host| &host.nqn).collect();
                                expected_hosts.sort_unstable();
                                evidence.allowed_hosts.iter().eq(expected_hosts)
                                    && sub.namespaces.first().is_some_and(|ns| {
                                        ns.enabled
                                            && ns.disk_uid == evidence.namespace.disk_uid
                                            && ns.nsid == evidence.namespace.nsid
                                            && ns.geometry == evidence.namespace.geometry
                                    })
                            })
                }),
            (A::Format { volume, .. }, O::Formatted { luks_uuid }) => {
                volume.luks_uuid == *luks_uuid
            }
            (A::Map(request) | A::Resize(request), O::Mapped(disk)) => {
                disk.binding == command.binding && disk.visible_bytes == request.visible_bytes
            }
            (A::GrowMapping(request), O::Mapped(disk)) => {
                disk.binding == command.binding
                    && disk.visible_bytes == request.mapping.visible_bytes
            }
            (A::ReconnectGrowNvme(request), O::Mapped(disk)) => {
                matches!(request.mapping.path, AttachmentPath::NvmeTcp(_))
                    && disk.binding == command.binding
                    && [
                        request.previous_visible_bytes,
                        request.mapping.visible_bytes,
                    ]
                    .contains(&disk.visible_bytes)
            }
            (A::SetLimits(expected), O::LimitsApplied(actual)) => expected == actual,
            (A::PresentVm { vm_uid, .. }, O::VmDeviceReady { vm_uid: observed }) => {
                vm_uid == observed
            }
            (A::WithdrawVm { vm_uid }, O::VmDeviceWithdrawn { vm_uid: observed }) => {
                vm_uid == observed
            }
            (A::InspectBarrier(request), O::BarrierAbsent)
            | (A::InspectBarrier(request) | A::HoldBarrier(request), O::Barrier(_)) => {
                request.barrier.matches(&command.binding)
            }
            (
                A::FinishBarrier { request, captures },
                O::Barrier(BarrierObservation::Completed { captures: actual }),
            ) => request.barrier.matches(&command.binding) && captures == actual,
            (
                A::AbortBarrier(request) | A::FinishBarrier { request, .. },
                O::Barrier(BarrierObservation::Aborted),
            )
            | (A::AbortBarrier(request), O::Barrier(BarrierObservation::Completed { .. })) => {
                request.barrier.matches(&command.binding)
            }
            (
                A::CaptureSnapshot {
                    barrier,
                    volume,
                    length_bytes,
                },
                O::SnapshotCaptured(capture),
            ) => {
                capture.binding == command.binding
                    && barrier.matches(&command.binding)
                    && capture.barrier == *barrier
                    && capture.snapshot_uid == volume.snapshot_uid
                    && volume.disk_uid == command.binding.disk_uid
                    && volume.barrier_id == barrier.id
                    && capture.copy.node_id == command.binding.recipient.node_id
                    && volume.accepts(&capture.copy)
                    && capture.copy.length_bytes == *length_bytes
            }
            (A::RemoveSnapshot { volume, .. }, O::SnapshotRemoved(uid)) => {
                volume.snapshot_uid == *uid && volume.disk_uid == command.binding.disk_uid
            }
            (A::ReadCopy(read), O::CopyRead(chunk)) => read.matches(chunk),
            (A::WriteCopy(write), O::CopyWritten(proof)) => write.chunk.proof == *proof,
            (A::SealCopy { volume, bytes }, O::CopySealed(copy)) => {
                volume.disk_uid == command.binding.disk_uid
                    && volume.accepts(copy)
                    && copy.node_id == command.binding.recipient.node_id
                    && copy.length_bytes == *bytes
            }
            (A::CloseCopySource(read), O::CopySourceClosed(uid)) => {
                read.volume.snapshot_uid == *uid
            }
            (A::CloseClone { luks_uuid }, O::CloneClosed(uuid)) => luks_uuid == uuid,
            (
                A::Exclude { peer, endpoint },
                O::Excluded {
                    peer: excluded,
                    endpoint: actual,
                },
            ) => peer == excluded && endpoint == actual,
            (
                A::ExcludeDrbd {
                    writer, peer_id, ..
                },
                O::DrbdExcluded {
                    writer: observed,
                    original,
                    state,
                },
            ) => {
                writer == observed
                    && state.local_node_id != Some(*peer_id)
                    && state.local_node_id == original.local_node_id
                    && original.peers.iter().any(|peer| peer.node_id == *peer_id)
                    && state
                        .peers
                        .iter()
                        .all(|endpoint| endpoint.node_id != *peer_id)
            }
            _ => false,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrbdObservation {
    #[serde(default)]
    pub local_node_id: Option<u8>,
    pub primary: bool,
    pub quorum: bool,
    pub io_suspended: bool,
    pub local_disk_state: String,
    pub peers: Vec<DrbdPeerObservation>,
}

impl DrbdObservation {
    pub fn can_serve(&self, resource: &DrbdResource) -> bool {
        let Some(local) = resource
            .nodes
            .iter()
            .find(|node| Some(node.node_id) == self.local_node_id)
        else {
            return false;
        };
        if !self.quorum || self.io_suspended || self.peers.iter().any(|peer| peer.primary) {
            return false;
        }
        match local.role {
            DrbdRole::Diskful => self.local_disk_state == "UpToDate",
            DrbdRole::Tiebreaker => false,
            DrbdRole::Consumer => {
                self.local_disk_state == "Diskless"
                    && resource
                        .nodes
                        .iter()
                        .filter(|node| node.node_id != local.node_id)
                        .all(|node| {
                            self.peers.iter().any(|peer| {
                                peer.node_id == node.node_id
                                    && peer.connected
                                    && match node.role {
                                        DrbdRole::Diskful => peer.disk_state == "UpToDate",
                                        DrbdRole::Tiebreaker => peer.disk_state == "Diskless",
                                        DrbdRole::Consumer => false,
                                    }
                            })
                        })
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrbdPeerObservation {
    pub node_id: u8,
    pub connected: bool,
    pub primary: bool,
    pub disk_state: String,
    pub generation: Option<String>,
}

#[tonic::async_trait]
pub trait IntentAuthority: Send + Sync {
    /// Read the current committed step, including the exact action and binding.
    async fn validate(&self, command: &StorageCommand) -> Result<(), Status>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageMethod {
    Execute,
    ValidateDrbd,
    ReleaseKey,
}

impl StorageMethod {
    pub const fn path(self) -> &'static str {
        match self {
            Self::Execute => "/cloudverve.storage.v1.NodeStorage/Execute",
            Self::ValidateDrbd => "/cloudverve.storage.v1.NodeStorage/ValidateDrbd",
            Self::ReleaseKey => "/cloudverve.storage.v1.StorageKeys/Release",
        }
    }

    pub const fn audience(self) -> &'static str {
        match self {
            Self::Execute | Self::ValidateDrbd => "cv:node-agent",
            Self::ReleaseKey => "cv:control",
        }
    }

    pub const fn permission(self) -> &'static str {
        match self {
            Self::Execute => "system:commands.execute-storage",
            Self::ValidateDrbd => "system:commands.validate-drbd",
            Self::ReleaseKey => "system:storage-keys.release",
        }
    }

    pub const fn credential_kind(self) -> CredentialKind {
        match self {
            Self::Execute | Self::ValidateDrbd => CredentialKind::Command,
            Self::ReleaseKey => CredentialKind::Node,
        }
    }
}

#[derive(Clone, Copy)]
pub struct ServiceCall<'a> {
    pub transport: &'a BoundPeer,
    pub peer: &'a PeerIdentity,
    pub method: StorageMethod,
    pub token: &'a str,
    pub delegation: Option<&'a str>,
    pub recipient: &'a NodeBoot,
    pub request: ServiceRequest<'a>,
}

#[derive(Clone, Copy)]
pub enum ServiceRequest<'a> {
    Execute(&'a StorageCommand),
    ValidateDrbd(&'a DrbdResource),
    ReleaseKey(&'a KeyDeliveryRequest),
}

impl ServiceRequest<'_> {
    pub const fn method(self) -> StorageMethod {
        match self {
            Self::Execute(_) => StorageMethod::Execute,
            Self::ValidateDrbd(_) => StorageMethod::ValidateDrbd,
            Self::ReleaseKey(_) => StorageMethod::ReleaseKey,
        }
    }
}

/// Certified transport evidence. Dispatch always rechecks this evidence and
/// the exact decoded request with the endpoint's own service authority.
pub struct VerifiedCallerContext {
    transport: BoundPeer,
    peer: PeerIdentity,
    token: Zeroizing<String>,
    delegation: Option<Zeroizing<String>>,
    recipient: String,
}

impl VerifiedCallerContext {
    #[allow(clippy::result_large_err)]
    pub fn from_request<T>(request: &Request<T>, local: &str) -> Result<Self, Status> {
        let (token, delegation) = service_headers(request)?;
        Ok(Self {
            transport: BoundPeer::from_request(request, local)?,
            peer: PeerIdentity::from_request(request)?,
            token: Zeroizing::new(token.to_owned()),
            delegation: delegation.map(|value| Zeroizing::new(value.to_owned())),
            recipient: local.into(),
        })
    }

    pub fn peer(&self) -> &PeerIdentity {
        &self.peer
    }

    pub fn deadline(&self) -> tokio::time::Instant {
        self.transport.deadline()
    }

    pub async fn authorize(
        &self,
        authority: &dyn ServiceAuthority,
        recipient: &NodeBoot,
        request: ServiceRequest<'_>,
    ) -> Result<AuthorizedCaller, Status> {
        self.transport.ensure_current()?;
        if recipient.node_id != self.recipient {
            return Err(Status::permission_denied("storage recipient mismatch"));
        }
        let method = request.method();
        self.peer.require_kind(method.credential_kind())?;
        if method != StorageMethod::ValidateDrbd && self.delegation.is_none() {
            return Err(Status::permission_denied("storage delegation required"));
        }
        let call = ServiceCall {
            transport: &self.transport,
            peer: &self.peer,
            method,
            token: &self.token,
            delegation: self.delegation.as_ref().map(|value| value.as_str()),
            recipient,
            request,
        };
        let caller = tokio::time::timeout_at(self.deadline(), authority.authorize(call))
            .await
            .map_err(|_| Status::deadline_exceeded("storage authorization deadline elapsed"))??;
        self.transport.ensure_current()?;
        if caller.account_uid.is_nil()
            || caller.instance_id.is_nil()
            || caller.assignment_id.is_nil()
            || self.transport.assignment_id()?.as_deref() != Some(&caller.assignment_id.to_string())
        {
            return Err(Status::unauthenticated(
                "storage caller assignment mismatch",
            ));
        }
        Ok(caller)
    }
}

/// The scope uses the stable account UID and instance registration established
/// by service authentication. It survives certificate and token rotation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizedCaller {
    pub account_uid: Uuid,
    pub instance_id: Uuid,
    pub assignment_id: Uuid,
}

/// Adapter for the shared 0007 verifier and authoritative per-method IAM.
/// Node commands also require the registry's current command decision.
#[tonic::async_trait]
pub trait ServiceAuthority: Send + Sync {
    async fn authorize(&self, call: ServiceCall<'_>) -> Result<AuthorizedCaller, Status>;
}

#[allow(clippy::result_large_err)]
pub fn service_headers<T>(request: &Request<T>) -> Result<(&str, Option<&str>), Status> {
    let value = |key| {
        let mut values = request.metadata().get_all(key).into_iter();
        let first = values.next().map(|value| value.to_str()).transpose();
        match (first, values.next()) {
            (Ok(value), None) => Ok(value),
            _ => Err(Status::unauthenticated("invalid service credentials")),
        }
    };
    let token = value("authorization")?
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|value| !value.is_empty() && !value.bytes().any(|byte| byte.is_ascii_whitespace()))
        .ok_or_else(|| Status::unauthenticated("service token required"))?;
    Ok((token, value("cv-delegation")?))
}

#[allow(clippy::result_large_err)]
pub fn remaining(deadline_unix_ms: u64) -> Result<Duration, Status> {
    let deadline = UNIX_EPOCH
        .checked_add(Duration::from_millis(deadline_unix_ms))
        .ok_or_else(|| Status::invalid_argument("invalid storage deadline"))?;
    deadline
        .duration_since(SystemTime::now())
        .ok()
        .filter(|budget| !budget.is_zero())
        .ok_or_else(|| Status::deadline_exceeded("storage command deadline elapsed"))
}

#[allow(clippy::result_large_err)]
pub fn encode(value: &impl Serialize) -> Result<Vec<u8>, Status> {
    serde_json::to_vec(value).map_err(|_| Status::internal("could not encode storage payload"))
}

#[allow(clippy::result_large_err)]
pub fn decode<T: DeserializeOwned>(value: &[u8]) -> Result<T, Status> {
    serde_json::from_slice(value).map_err(|_| Status::invalid_argument("invalid storage payload"))
}

#[allow(clippy::result_large_err)]
pub fn decode_command(bytes: &[u8]) -> Result<StorageCommand, Status> {
    // A version-1 disconnect has exactly paths and endpoints. Recognize it
    // without allowing the legacy shape into command authorization or execution.
    #[derive(Deserialize)]
    struct LegacyCommand {
        action: LegacyAction,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "kebab-case", deny_unknown_fields)]
    enum LegacyAction {
        DisconnectNvme {
            #[serde(rename = "paths")]
            _paths: serde::de::IgnoredAny,
            #[serde(rename = "endpoints")]
            _endpoints: serde::de::IgnoredAny,
        },
    }

    decode(bytes).map_err(|error| {
        if serde_json::from_slice::<LegacyCommand>(bytes)
            .is_ok_and(|command| matches!(command.action, LegacyAction::DisconnectNvme { .. }))
        {
            nvme_takeover_version_mismatch()
        } else {
            error
        }
    })
}

pub fn nvme_takeover_version_mismatch() -> Status {
    wire::StorageFailureReason::NvmeTakeoverVersionMismatch
        .status("Worker and compute node require matching NVMe takeover command versions")
}

#[derive(Clone)]
pub struct StorageEndpoint {
    pub fabric: FabricEndpoint,
    pub assignment_id: Uuid,
}

#[tonic::async_trait]
pub trait StorageEndpoints: Send + Sync {
    /// Resolve the boot and its current assignment in the client's trust domain.
    async fn resolve(&self, node: &NodeBoot) -> Result<StorageEndpoint, Status>;
}

#[tonic::async_trait]
pub trait StorageTokens: Send + Sync {
    /// Build credentials using the same client certificate as the TLS resolver.
    async fn credentials(
        &self,
        assignment_id: Uuid,
        request: ServiceRequest<'_>,
    ) -> Result<RpcCredentials, Status>;
}

pub struct RpcCredentials {
    pub authorization: MetadataValue<tonic::metadata::Ascii>,
    pub delegation: Option<MetadataValue<tonic::metadata::Ascii>>,
}

pub fn authenticated_request<T>(
    body: T,
    sender: &str,
    target: &str,
    budget: Duration,
    credentials: RpcCredentials,
) -> Request<T> {
    let mut request = transport::request(body, sender, target, budget);
    let mut authorization = credentials.authorization;
    authorization.set_sensitive(true);
    request
        .metadata_mut()
        .insert("authorization", authorization);
    if let Some(mut delegation) = credentials.delegation {
        delegation.set_sensitive(true);
        request.metadata_mut().insert("cv-delegation", delegation);
    }
    request
}

pub struct StorageFabric {
    sender: String,
    tls: ClientTls,
    endpoints: Arc<dyn StorageEndpoints>,
    tokens: Arc<dyn StorageTokens>,
}

impl StorageFabric {
    #[allow(clippy::result_large_err)]
    pub fn new(
        sender: String,
        tls: ClientTls,
        endpoints: Arc<dyn StorageEndpoints>,
        tokens: Arc<dyn StorageTokens>,
    ) -> Result<Self, Status> {
        if !cv_fabric::valid_node_id(&sender) {
            return Err(Status::invalid_argument("invalid fabric sender"));
        }
        Ok(Self {
            sender,
            tls,
            endpoints,
            tokens,
        })
    }

    async fn client(
        &self,
        node: &NodeBoot,
    ) -> Result<
        (
            wire::node_storage_client::NodeStorageClient<tonic::transport::Channel>,
            Uuid,
        ),
        Status,
    > {
        let endpoint = self.endpoints.resolve(node).await?;
        if endpoint.fabric.node_id != node.node_id || endpoint.assignment_id.is_nil() {
            return Err(Status::permission_denied(
                "storage endpoint does not match recipient",
            ));
        }
        let tls = self
            .tls
            .for_node_assignment(
                &node.node_id,
                "node-agent",
                &endpoint.assignment_id.to_string(),
            )
            .map_err(|_| Status::unavailable("invalid storage TLS endpoint"))?;
        let channel = endpoint
            .fabric
            .channel_with_tls(tls)
            .map_err(|_| Status::unavailable("could not open storage channel"))?;
        Ok((
            wire::node_storage_client::NodeStorageClient::new(channel)
                .max_decoding_message_size(MAX_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_MESSAGE_BYTES),
            endpoint.assignment_id,
        ))
    }

    async fn connect(
        &self,
        node: &NodeBoot,
        request: ServiceRequest<'_>,
    ) -> Result<
        (
            wire::node_storage_client::NodeStorageClient<tonic::transport::Channel>,
            RpcCredentials,
        ),
        Status,
    > {
        let (client, assignment) = self.client(node).await?;
        let credentials = self.tokens.credentials(assignment, request).await?;
        Ok((client, credentials))
    }

    pub async fn check_nvme_takeover(&self, node: &NodeBoot) -> Result<(), Status> {
        let (mut client, _) = self.client(node).await?;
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

    pub async fn execute(
        &self,
        node: &NodeBoot,
        command: StorageCommand,
    ) -> Result<StorageReceipt, Status> {
        remaining(command.deadline_unix_ms)?;
        if command.binding.recipient != *node {
            return Err(Status::permission_denied("storage recipient mismatch"));
        }
        let (mut client, credentials) = self
            .connect(node, ServiceRequest::Execute(&command))
            .await?;
        let budget = remaining(command.deadline_unix_ms)?.min(transport::RPC_TIMEOUT);
        let request = authenticated_request(
            wire::ExecuteRequest {
                command: encode(&command)?,
            },
            &self.sender,
            &node.node_id,
            budget,
            credentials,
        );
        let response = client.execute(request).await?.into_inner();
        let receipt: StorageReceipt = decode(&response.receipt)?;
        if !receipt.matches(&command) {
            return Err(Status::data_loss(
                "storage receipt does not match the command",
            ));
        }
        Ok(receipt)
    }

    pub async fn validate_drbd(
        &self,
        node: &NodeBoot,
        candidate: &DrbdResource,
        deadline_unix_ms: u64,
    ) -> Result<(), Status> {
        remaining(deadline_unix_ms)?;
        let (mut client, credentials) = self
            .connect(node, ServiceRequest::ValidateDrbd(candidate))
            .await?;
        let budget = remaining(deadline_unix_ms)?.min(transport::RPC_TIMEOUT);
        client
            .validate_drbd(authenticated_request(
                wire::ValidateDrbdRequest {
                    candidate: encode(candidate)?,
                    deadline_unix_ms,
                    recipient: encode(node)?,
                },
                &self.sender,
                &node.node_id,
                budget,
                credentials,
            ))
            .await?;
        Ok(())
    }
}
