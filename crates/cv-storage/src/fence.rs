//! Storage-only fencing and the internal recovery entry point.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use cv_api::{
    values::{AttachMethod, ReplicaLayout},
    ApiError, MutationPlan,
};
use cv_iam::{Member, Principal, ResourceKind, SYSTEM_PROJECT_RESOURCE};
use cv_meta::Revision;
use cv_registry::RegistryRepo;
use cv_storage_model::{DrbdResource, DrbdRole, NamespaceBacking};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    fabric::{
        CommandBinding, DrbdObservation, DrbdWriter, StorageAction, StorageObservation,
        TargetChange,
    },
    lifecycle::{binding, LifecycleWorker, TargetMode},
    model::{
        Attachment, DiskLifecycle, DiskRecord, DiskUid, NodeBoot, ReplicaRole, ServingPrimary,
    },
    operation::{
        journal_key, stage_admission, CommittedStep, DiskIdentity, DiskIntent, Journal,
        JournalInitiator, MutationKind, StepPhase, StepTransition, SubmitterIdentity, WorkerClaim,
        ADMITTED_STEP,
    },
    placement,
    repo::{
        conflict, decode, denied, disk_key, disk_state_key, internal, parse, precondition, unix_ms,
        vm_key, vm_uid_key, zone, DiskState, Draft, VmRecord, DISKS,
    },
};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FenceRequest {
    pub disk_uid: DiskUid,
    pub vm_uid: Uuid,
    pub destination: NodeBoot,
    pub method: AttachMethod,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EndpointExclusion {
    pub writer: DrbdWriter,
    pub binding: CommandBinding,
    pub original: DrbdObservation,
    /// The removed peer's kernel connection and paths are absent. The
    /// recipient's durable gate prevents any command from reinstalling them.
    pub state: DrbdObservation,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FenceProof {
    pub operation: String,
    pub step: String,
    pub old: DiskIdentity,
    pub intended: DiskIdentity,
    pub binding: CommandBinding,
    pub endpoint_exclusions: Vec<EndpointExclusion>,
    pub outgoing_kernel: Option<DrbdObservation>,
    pub writer_fence: Option<WriterFenceEvidence>,
    pub committed_revision: Revision,
}

/// Exact scope supplied to a qualified infrastructure fencing provider.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WriterFenceScope {
    pub disk_uid: DiskUid,
    pub layout: ReplicaLayout,
    pub members: Vec<(NodeBoot, ReplicaRole)>,
    pub writer: DrbdWriter,
}

/// Evidence from an independent fence that blocks writes and keeps this
/// instance quarantined on return until it has reconciled the current epoch.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IsolatedWriter {
    pub scope: WriterFenceScope,
    pub attestation_id: Uuid,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum WriterFenceEvidence {
    Kernel {
        binding: CommandBinding,
        writer: DrbdWriter,
        state: DrbdObservation,
    },
    Isolated(IsolatedWriter),
}

pub(crate) fn writer_scope(
    disk: &DiskIntent,
    old: &DiskIdentity,
    node: &NodeBoot,
) -> WriterFenceScope {
    WriterFenceScope {
        disk_uid: old.uid,
        layout: disk.placement.layout,
        members: disk
            .placement
            .members
            .iter()
            .map(|member| (member.boot.clone(), member.record.role))
            .collect(),
        writer: DrbdWriter {
            node: node.clone(),
            membership_revision: old.membership_revision,
            primary_epoch: old.primary_epoch,
            attachment: old
                .attachment
                .clone()
                .filter(|attachment| attachment.is_diskless() && attachment.compute == *node),
        },
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Replication {
    pub resource: DrbdResource,
    /// Maps committed registry node IDs to DRBD's stable kernel node IDs.
    pub nodes: BTreeMap<String, u8>,
}

impl Replication {
    pub(crate) fn validate(
        &self,
        disk: &DiskIntent,
        consumer: Option<&Attachment>,
    ) -> Result<(), ApiError> {
        self.resource
            .validate()
            .map_err(|_| precondition("DRBD resource differs from committed membership"))?;
        self.validate_membership(disk, consumer)
    }

    pub(crate) fn validate_layout(
        &self,
        disk: &DiskIntent,
        consumer: Option<&Attachment>,
    ) -> Result<(), ApiError> {
        self.resource
            .validate_layout()
            .map_err(|_| precondition("DRBD resource differs from committed membership"))?;
        self.validate_membership(disk, consumer)
    }

    fn validate_membership(
        &self,
        disk: &DiskIntent,
        consumer: Option<&Attachment>,
    ) -> Result<(), ApiError> {
        let roles = disk
            .placement
            .members
            .iter()
            .map(|member| {
                (
                    member.boot.node_id.as_str(),
                    match member.record.role {
                        ReplicaRole::Diskful => DrbdRole::Diskful,
                        ReplicaRole::Tiebreaker => DrbdRole::Tiebreaker,
                    },
                )
            })
            .chain(
                consumer.map(|consumer| (consumer.compute.node_id.as_str(), DrbdRole::Consumer)),
            );
        if self.resource.name != format!("cv-{}", disk.intended.uid.simple())
            || self.resource.volumes.len() != 1
            || self.resource.volumes[0].number != 0
            || self.nodes.len() != disk.placement.members.len() + usize::from(consumer.is_some())
            || self.resource.nodes.len() != self.nodes.len()
            || self.nodes.values().collect::<BTreeSet<_>>().len() != self.nodes.len()
            || roles.into_iter().any(|(id, role)| {
                !self
                    .resource
                    .nodes
                    .iter()
                    .any(|node| self.nodes.get(id) == Some(&node.node_id) && node.role == role)
            })
        {
            return Err(precondition(
                "DRBD resource differs from committed membership",
            ));
        }
        Ok(())
    }

    pub(crate) fn node_id(&self, node: &NodeBoot) -> Option<u8> {
        self.nodes.get(&node.node_id).copied()
    }

    pub(crate) fn full_member(&self, node: &NodeBoot, state: &DrbdObservation) -> bool {
        self.full_member_ignoring(node, state, None)
    }

    pub(crate) fn complete_member(&self, node: &NodeBoot, state: &DrbdObservation) -> bool {
        let local = self.node_id(node);
        self.full_member(node, state)
            && state.peers.len() + 1 == self.resource.nodes.len()
            && self
                .resource
                .nodes
                .iter()
                .filter(|member| Some(member.node_id) != local)
                .all(|member| {
                    state.peers.iter().any(|peer| {
                        peer.node_id == member.node_id
                            && peer.connected
                            && peer.disk_state
                                == if member.role == DrbdRole::Diskful {
                                    "UpToDate"
                                } else {
                                    "Diskless"
                                }
                    })
                })
    }

    pub(crate) fn full_member_after_exclusion(
        &self,
        node: &NodeBoot,
        state: &DrbdObservation,
        excluded: &NodeBoot,
    ) -> bool {
        self.full_member_ignoring(node, state, self.node_id(excluded))
    }

    pub(crate) fn retained_original_quorum(
        &self,
        node: &NodeBoot,
        state: &DrbdObservation,
        retiring: &NodeBoot,
    ) -> bool {
        let local = self.node_id(node);
        let actual: BTreeSet<_> = state.peers.iter().map(|peer| peer.node_id).collect();
        !state.primary
            && actual.len() == state.peers.len()
            && self
                .resource
                .nodes
                .iter()
                .filter(|node| Some(node.node_id) != local)
                .map(|node| node.node_id)
                .collect::<BTreeSet<_>>()
                == actual
            && self.full_member_after_exclusion(node, state, retiring)
    }

    fn full_member_ignoring(
        &self,
        node: &NodeBoot,
        state: &DrbdObservation,
        excluded: Option<u8>,
    ) -> bool {
        let local_id = self.node_id(node);
        let local = self
            .resource
            .nodes
            .iter()
            .find(|member| Some(member.node_id) == local_id);
        local.is_some_and(|local| {
            state.local_node_id == local_id
                && state.quorum
                && !state.io_suspended
                && state.local_disk_state
                    == if local.role == DrbdRole::Diskful {
                        "UpToDate"
                    } else {
                        "Diskless"
                    }
                && self
                    .resource
                    .nodes
                    .iter()
                    .filter(|peer| {
                        peer.node_id != local.node_id
                            && Some(peer.node_id) != excluded
                            && peer.role != DrbdRole::Consumer
                    })
                    .all(|peer| {
                        state.peers.iter().any(|seen| {
                            seen.node_id == peer.node_id
                                && seen.connected
                                && seen.disk_state
                                    == if peer.role == DrbdRole::Diskful {
                                        "UpToDate"
                                    } else {
                                        "Diskless"
                                    }
                        })
                    })
        })
    }
}

pub(crate) async fn exclude(
    worker: &LifecycleWorker,
    claim: &WorkerClaim,
    step: &CommittedStep,
    disk: &DiskIntent,
    replication: &Replication,
    retiring: &NodeBoot,
) -> Result<Vec<EndpointExclusion>, ApiError> {
    let peer_id = replication.node_id(retiring).ok_or_else(internal)?;
    let old = disk.old.as_ref().unwrap_or(&disk.intended);
    let scope = writer_scope(disk, old, retiring);
    let mut proofs = Vec::new();
    for node in disk
        .placement
        .members
        .iter()
        .map(|member| &member.boot)
        .chain(
            old.attachment
                .as_ref()
                .filter(|consumer| {
                    consumer.method == AttachMethod::DrbdDiskless
                        && replication.node_id(&consumer.compute).is_some()
                })
                .map(|attachment| &attachment.compute),
        )
        .filter(|node| node.node_id != retiring.node_id)
    {
        let binding = binding(&disk.intended, node);
        let action = StorageAction::ExcludeDrbd {
            resource: replication.resource.clone(),
            writer: scope.writer.clone(),
            peer_id,
        };
        match worker
            .command(
                claim,
                step,
                binding.clone(),
                action,
                &format!("exclude-peer-{peer_id}"),
            )
            .await?
        {
            StorageObservation::DrbdExcluded {
                writer,
                original,
                state,
            } if replication.node_id(node) == state.local_node_id => {
                proofs.push(EndpointExclusion {
                    writer,
                    binding,
                    original,
                    state,
                });
            }
            _ => return Err(precondition("DRBD exclusion is unverified")),
        }
    }
    Ok(proofs)
}

pub(crate) fn validate_takeover(
    disk: &DiskIntent,
    replication: &Replication,
    old: &NodeBoot,
    proofs: &[EndpointExclusion],
    witness: &WriterFenceEvidence,
) -> Result<(), ApiError> {
    let candidate = disk.intended.primary.as_ref().ok_or_else(internal)?;
    let remaining: Vec<_> = disk
        .placement
        .members
        .iter()
        .filter(|member| member.boot != *old)
        .collect();
    let required_diskful = match disk.placement.layout {
        ReplicaLayout::TwoDiskful => 1,
        ReplicaLayout::ThreeDiskful => 2,
        ReplicaLayout::Single => {
            return Err(precondition("Local disks have no takeover candidate"))
        }
    };
    let original_tiebreaker = remaining
        .iter()
        .any(|member| member.record.role == ReplicaRole::Tiebreaker);
    let old_identity = disk.old.as_ref().ok_or_else(internal)?;
    let scope = writer_scope(disk, old_identity, old);
    let fenced = match witness {
        WriterFenceEvidence::Kernel {
            binding: acknowledged,
            writer,
            state,
        } => {
            *writer == scope.writer
                && *acknowledged == binding(&disk.intended, old)
                && !state.primary
                && !state.quorum
                && !state.io_suspended
                && state.local_node_id == replication.node_id(old)
        }
        WriterFenceEvidence::Isolated(proof) => {
            proof.scope == scope && !proof.attestation_id.is_nil()
        }
    };
    if !fenced
        || remaining
            .iter()
            .filter(|member| member.record.role == ReplicaRole::Diskful)
            .count()
            != required_diskful
        || (disk.placement.layout == ReplicaLayout::TwoDiskful && !original_tiebreaker)
        || !remaining.iter().any(|member| {
            member.boot == candidate.node && member.record.role == ReplicaRole::Diskful
        })
        || proofs.len() != remaining.len()
        || remaining.iter().any(|member| {
            proofs
                .iter()
                .filter(|proof| {
                    proof.writer == scope.writer
                        && proof.binding == binding(&disk.intended, &member.boot)
                        && replication.retained_original_quorum(&member.boot, &proof.original, old)
                        && proof.original.peers.iter().any(|peer| {
                            Some(peer.node_id) == replication.node_id(old)
                                && !peer.connected
                                && !peer.primary
                        })
                        && !proof.state.primary
                        && replication.full_member_after_exclusion(&member.boot, &proof.state, old)
                        && proof
                            .state
                            .peers
                            .iter()
                            .all(|peer| peer.node_id != replication.node_id(old).unwrap_or(u8::MAX))
                })
                .count()
                != 1
        })
    {
        return Err(precondition(
            "Takeover requires current quorate survivors and every former peer exclusion",
        ));
    }
    Ok(())
}

pub(crate) fn is_excluded(step: &CommittedStep, node: &NodeBoot) -> bool {
    step.receipts.iter().any(|receipt| {
        receipt
            .proof
            .get("kernel")
            .and_then(|proofs| {
                serde_json::from_value::<Vec<EndpointExclusion>>(proofs.clone()).ok()
            })
            .is_some_and(|proofs| {
                proofs
                    .iter()
                    .any(|proof| proof.writer.node.node_id == node.node_id)
            })
    })
}

pub(crate) fn validate_target(
    record: &DiskRecord,
    change: &TargetChange,
    mode: TargetMode,
    generation: u64,
) -> Result<(), ApiError> {
    if change.subsystem_nqn != format!("nqn.2014-08.org.nvmexpress:uuid:{}", record.uid)
        || change.config.validate_node_exports().is_err()
    {
        return Err(precondition(
            "Target configuration differs from the reserved disk",
        ));
    }
    let sub = change
        .config
        .subsystems
        .iter()
        .find(|sub| sub.nqn == change.subsystem_nqn);
    let valid = match mode {
        TargetMode::Remove => sub.is_none() && change.serving_device.is_none(),
        TargetMode::Fence => {
            change.serving_device.is_none()
                && sub.is_some_and(|sub| sub.hosts.is_empty() && sub.fence_generation == generation)
        }
        TargetMode::Passive | TargetMode::Serving => sub.is_some_and(|sub| {
            let serving = mode == TargetMode::Serving;
            sub.hosts.len() == 1
                && sub.fence_generation == generation
                && sub.namespaces.len() == 1
                && sub.namespaces[0].disk_uid == record.uid
                && sub.namespaces[0].enabled
                && (sub.namespaces[0].backing == NamespaceBacking::Serving) == serving
                && change.serving_device.is_some() == serving
        }),
    };
    if !valid {
        return Err(precondition(
            "Target would grant access outside its committed serving role",
        ));
    }
    Ok(())
}

pub(crate) fn validate_export_path(
    change: &TargetChange,
    mapping: &crate::fabric::MapRequest,
) -> Result<(), ApiError> {
    let crate::fabric::AttachmentPath::NvmeTcp(paths) = &mapping.path else {
        return Err(precondition("NVMe export requires a matching compute path"));
    };
    let valid = change.subsystem_nqn == paths.subsystem_nqn
        && change
            .config
            .subsystems
            .iter()
            .find(|sub| sub.nqn == change.subsystem_nqn)
            .is_some_and(|sub| {
                sub.hosts.first().is_some_and(|host| {
                    host.nqn == paths.host_nqn
                        && host.dhchap_key.as_ref() == Some(&paths.host_secret)
                        && change
                            .config
                            .ports
                            .iter()
                            .filter(|port| port.subsystems.contains(&sub.nqn))
                            .all(|port| {
                                paths.targets.iter().any(|target| {
                                    target.endpoint
                                        == std::net::SocketAddr::new(port.traddr, port.trsvcid)
                                        && host.dhchap_ctrl_key.as_ref()
                                            == Some(&target.controller_secret)
                                        && port.tls_psks.is_some() == paths.tls_required
                                })
                            })
                }) && sub.namespaces.first().is_some_and(|namespace| {
                    namespace.disk_uid == paths.namespace_uuid
                        && namespace.nsid == paths.nsid
                        && namespace.geometry == paths.geometry
                })
            });
    if !valid {
        return Err(precondition(
            "NVMe export and initiator do not share the committed identity",
        ));
    }
    Ok(())
}

pub struct FenceCoordinator {
    worker: Arc<LifecycleWorker>,
}

impl FenceCoordinator {
    pub fn new(worker: Arc<LifecycleWorker>) -> Self {
        Self { worker }
    }

    /// Record and fence a same-VM handoff. The pending operation can continue
    /// into promotion and attachment convergence after this method returns.
    /// `caller` comes from the authenticated internal service boundary.
    pub async fn fence_for_recovery(
        &self,
        caller: &Principal,
        request: FenceRequest,
    ) -> Result<FenceProof, ApiError> {
        self.fence_for_recovery_fenced(caller, request, &[]).await
    }

    /// Compare the authenticated service decision in the admission transaction.
    pub async fn fence_for_recovery_fenced(
        &self,
        caller: &Principal,
        request: FenceRequest,
        authorization: &[cv_meta::Compare],
    ) -> Result<FenceProof, ApiError> {
        let op = self
            .admit(
                caller,
                request.disk_uid,
                Handoff::Compute(request),
                authorization,
            )
            .await?;
        self.fence_operation(&op).await
    }

    pub async fn promote_storage(
        &self,
        caller: &Principal,
        disk_uid: DiskUid,
        destination: NodeBoot,
    ) -> Result<FenceProof, ApiError> {
        let op = self
            .admit(caller, disk_uid, Handoff::Storage(destination), &[])
            .await?;
        self.fence_operation(&op).await
    }

    /// Close a stopped VM's mapping and transport session. The retained
    /// attachment can subsequently reopen its mapping with the same identity.
    pub async fn stop_attachment(
        &self,
        caller: &Principal,
        disk_uid: DiskUid,
        vm_uid: Uuid,
    ) -> Result<(), ApiError> {
        self.stop_attachment_fenced(caller, disk_uid, vm_uid, &[])
            .await
    }

    pub async fn stop_attachment_fenced(
        &self,
        caller: &Principal,
        disk_uid: DiskUid,
        vm_uid: Uuid,
        authorization: &[cv_meta::Compare],
    ) -> Result<(), ApiError> {
        let operation = self
            .admit(caller, disk_uid, Handoff::Stop(vm_uid), authorization)
            .await?;
        let claim = self.worker.repo.claim(&operation).await?;
        let result = self.worker.reconcile(&claim).await;
        let released = self.worker.repo.release_claim(claim).await;
        result.and(released)
    }

    async fn fence_operation(&self, op: &str) -> Result<FenceProof, ApiError> {
        let claim = self.worker.repo.claim(op).await?;
        let result = async {
            loop {
                let step = self.worker.repo.claimed_step(&claim).await?;
                match step.transition.phase {
                    StepPhase::Admitted
                    | StepPhase::Prepare
                    | StepPhase::Fence
                    | StepPhase::TakeoverFence => {
                        if let Err(error) = self.worker.advance(&claim, &step).await {
                            self.worker.config.pending(op, step.transition.phase);
                            return Err(error);
                        }
                    }
                    StepPhase::Promote => {
                        let disk = step.transition.disks.first().ok_or_else(internal)?;
                        let old = disk.old.clone().ok_or_else(internal)?;
                        let intended = disk.intended.clone();
                        let binding = binding(
                            &intended,
                            &intended.primary.as_ref().ok_or_else(internal)?.node,
                        );
                        let exclusions = step
                            .receipts
                            .first()
                            .and_then(|receipt| receipt.proof.get("kernel"))
                            .map(|value| serde_json::from_value(value.clone()))
                            .transpose()
                            .map_err(|_| internal())?
                            .unwrap_or_default();
                        let outgoing_kernel = step
                            .receipts
                            .first()
                            .and_then(|receipt| receipt.proof.get("outgoing_kernel"))
                            .filter(|value| !value.is_null())
                            .map(|value| serde_json::from_value(value.clone()))
                            .transpose()
                            .map_err(|_| internal())?;
                        return Ok(FenceProof {
                            operation: op.into(),
                            step: step.step_id.clone(),
                            old,
                            intended,
                            binding,
                            endpoint_exclusions: exclusions,
                            outgoing_kernel,
                            writer_fence: step
                                .receipts
                                .first()
                                .and_then(|receipt| receipt.proof.get("writer_fence"))
                                .filter(|value| !value.is_null())
                                .map(|value| serde_json::from_value(value.clone()))
                                .transpose()
                                .map_err(|_| internal())?,
                            committed_revision: self
                                .worker
                                .repo
                                .step_revision(op, &step.step_id)
                                .await?,
                        });
                    }
                    _ => {
                        return Err(precondition(
                            "The handoff has already advanced past fencing",
                        ))
                    }
                }
            }
        }
        .await;
        let released = self.worker.repo.release_claim(claim).await;
        match (result, released) {
            (Ok(proof), Ok(())) => Ok(proof),
            (Err(error), _) | (_, Err(error)) => Err(error),
        }
    }

    /// Record a repair member exclusion under the repair operation's lease and
    /// current disk revision. The proof remains scoped to this journal attempt.
    pub async fn exclude_member(
        &self,
        claim: &WorkerClaim,
        node: &NodeBoot,
    ) -> Result<FenceProof, ApiError> {
        let repo = &self.worker.repo;
        let step = repo.claimed_step(claim).await?;
        if step.transition.phase != StepPhase::Fence || step.transition.disks.len() != 1 {
            return Err(precondition(
                "Member exclusion requires a committed one-disk fence intent",
            ));
        }
        let disk = &step.transition.disks[0];
        if !disk
            .placement
            .members
            .iter()
            .any(|member| member.boot == *node)
        {
            return Err(precondition(
                "Exclusion target is outside committed membership",
            ));
        }
        let old = disk.old.clone().ok_or_else(internal)?;
        let mut draft = Draft::new(&*repo.store);
        let (_, unchanged) = repo.load_claimed_step(&mut draft, claim).await?;
        let repair: DiskState = draft.require(&disk_state_key(disk.intended.uid)).await?;
        if step.step_id != unchanged.step_id
            || repair.repair_operation.as_deref() != Some(claim.operation_id())
        {
            return Err(precondition(
                "Member exclusion requires the disk's active repair guard",
            ));
        }
        let consumer = old
            .attachment
            .as_ref()
            .filter(|attachment| attachment.method == AttachMethod::DrbdDiskless);
        let replication =
            crate::repair::repair_fence_topology(&mut draft, claim.operation_id(), disk, consumer)
                .await?;
        if !draft.validate().await? {
            return Err(conflict());
        }
        let endpoint_exclusions =
            exclude(&self.worker, claim, &step, disk, &replication, node).await?;
        if endpoint_exclusions.iter().any(|proof| {
            !replication.full_member_after_exclusion(
                &proof.binding.recipient,
                &proof.original,
                node,
            ) || !replication.full_member_after_exclusion(
                &proof.binding.recipient,
                &proof.state,
                node,
            )
        }) {
            return Err(precondition(
                "Member exclusion lost the original storage quorum",
            ));
        }
        let writer_fence = if old
            .primary
            .as_ref()
            .is_some_and(|primary| primary.node == *node)
        {
            let scope = writer_scope(disk, &old, node);
            let bound = binding(&disk.intended, node);
            let record = step
                .observed_disks
                .iter()
                .find(|record| record.uid == old.uid)
                .ok_or_else(internal)?;
            let observed = self
                .worker
                .command(
                    claim,
                    &step,
                    bound.clone(),
                    StorageAction::InspectDrbd(replication.resource.clone()),
                    "repair-inspect-outgoing",
                )
                .await;
            match observed {
                Ok(StorageObservation::Drbd(state))
                    if !state.primary && state.local_node_id == replication.node_id(node) =>
                {
                    let retired = self
                        .worker
                        .command(
                            claim,
                            &step,
                            bound.clone(),
                            StorageAction::RetireDrbdWriter {
                                resource: replication.resource.clone(),
                                writer: scope.writer,
                                luks_uuid: record.luks_uuid,
                            },
                            "repair-retire-writer",
                        )
                        .await?;
                    match retired {
                        StorageObservation::DrbdWriterRetired { writer, state }
                            if !state.primary
                                && !state.quorum
                                && !state.io_suspended
                                && state.local_node_id == replication.node_id(node) =>
                        {
                            Some(WriterFenceEvidence::Kernel {
                                binding: bound,
                                writer,
                                state,
                            })
                        }
                        _ => {
                            return Err(precondition(
                                "The excluded primary lacks durable kernel retirement",
                            ))
                        }
                    }
                }
                Err(ApiError::Unavailable(_)) => {
                    let proof = self
                        .worker
                        .config
                        .isolate_writer(&scope)
                        .await?
                        .filter(|proof| proof.scope == scope && !proof.attestation_id.is_nil())
                        .ok_or_else(|| {
                            precondition("The excluded primary lacks independent isolation")
                        })?;
                    Some(WriterFenceEvidence::Isolated(proof))
                }
                _ => {
                    return Err(precondition(
                        "The excluded primary is not proven non-serving",
                    ))
                }
            }
        } else {
            None
        };
        let outgoing_kernel = match &writer_fence {
            Some(WriterFenceEvidence::Kernel { state, .. }) => Some(state.clone()),
            _ => None,
        };
        let region = &disk
            .placement
            .members
            .first()
            .ok_or_else(internal)?
            .record
            .region;
        let registry = RegistryRepo::new(repo.store.clone(), region).map_err(|_| internal())?;
        for proof in &endpoint_exclusions {
            let recipient = &proof.binding.recipient;
            let endpoint = registry
                .registered_node(&recipient.node_id)
                .await
                .map_err(|_| ApiError::Unavailable("DRBD peer registration is unavailable".into()))?
                .ok_or_else(|| precondition("DRBD peer registration expired during exclusion"))?;
            if endpoint
                .status
                .inventory
                .and_then(|inventory| inventory.boot_id)
                != Some(recipient.boot_id)
            {
                return Err(precondition("DRBD peer rebooted during exclusion"));
            }
            draft.compares.extend(endpoint.compares);
        }
        let mut proof = FenceProof {
            operation: step.operation_id,
            step: step.step_id,
            old,
            intended: disk.intended.clone(),
            binding: binding(&disk.intended, node),
            endpoint_exclusions,
            outgoing_kernel,
            writer_fence,
            committed_revision: 0,
        };
        let key = format!(
            "/storage/exclusions/{}/{}/{}",
            proof.operation, proof.step, node.node_id
        );
        draft.entry(&key).await?;
        draft.put(&key, &proof)?;
        let plan = draft.finish(MutationPlan {
            compares: vec![],
            ops: vec![],
            result: (),
        });
        let result = repo.store.txn(plan.compares, plan.ops, vec![]).await?;
        if !result.succeeded {
            return Err(conflict());
        }
        proof.committed_revision = result.revision;
        Ok(proof)
    }

    async fn admit(
        &self,
        caller: &Principal,
        uid: DiskUid,
        handoff: Handoff,
        authorization: &[cv_meta::Compare],
    ) -> Result<String, ApiError> {
        let repo = &self.worker.repo;
        if !matches!(caller.member(), Member::ServiceAccount { uid: Some(_), .. }) {
            return Err(denied());
        }
        let mut draft = Draft::new(&*repo.store);
        draft.compares.extend_from_slice(authorization);
        let system = parse(SYSTEM_PROJECT_RESOURCE, ResourceKind::Project)?;
        repo.authorize(
            &mut draft,
            caller,
            system,
            "system:commands.execute-storage",
        )
        .await?;
        draft
            .compares
            .extend(repo.iam.live_principal_preconditions(caller).await?);
        let initiator = JournalInitiator {
            principal: caller.member().to_string(),
            credential_epoch: caller.credential_epoch(),
        };
        let (entries, _) = repo.store.range(DISKS.as_bytes(), usize::MAX).await?;
        let disk = entries
            .iter()
            .map(|entry| decode::<DiskRecord>(&entry.value))
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .find(|disk| disk.uid == uid)
            .ok_or_else(crate::repo::not_found)?;
        let name = parse(&disk.name, ResourceKind::Disk)?;
        let record: DiskRecord = draft.require(&disk_key(name)?).await?;
        if record.uid != uid {
            return Err(conflict());
        }
        let key = disk_state_key(uid);
        let mut state: DiskState = draft.require(&key).await?;
        if let Some(op) = &state.active_operation {
            let journal: Journal = draft.require(&journal_key(op)).await?;
            let admitted = repo.read_intent(op, ADMITTED_STEP).await?;
            if journal.initiator.as_ref() == Some(&initiator)
                && handoff.matches(&admitted)
                && draft.validate().await?
            {
                return Ok(op.clone());
            }
            return Err(precondition("Disk already has a pending operation"));
        }
        if state.repair_operation.is_some() || record.lifecycle != DiskLifecycle::Attached {
            return Err(precondition(
                "Recovery requires an attached disk without pending work",
            ));
        }
        let old = DiskIdentity::current(&record, state.attachment_generation, state.primary_epoch);
        let mut intended = old.clone();
        let mut placement = state.placement.clone();
        let attachment = old.attachment.as_ref().ok_or_else(internal)?;
        let kind = match handoff {
            Handoff::Compute(request) => {
                if request.vm_uid != attachment.vm_uid {
                    return Err(precondition("Recovery requires the recorded VM UID"));
                }
                let vm_name: String = draft.require(&vm_uid_key(request.vm_uid)).await?;
                let vm: VmRecord = draft.require(&vm_key(&vm_name)).await?;
                if vm.uid != request.vm_uid || vm.name != vm_name {
                    return Err(conflict());
                }
                let registry =
                    RegistryRepo::new(repo.store.clone(), &vm.region).map_err(|_| internal())?;
                let nodes = registry
                    .placement_snapshot(zone(name))
                    .await
                    .map_err(|_| precondition("Recovery placement is unavailable"))?;
                let (compute, _) =
                    placement::compute(&mut draft, &nodes, &request.destination, true, 0, 0)
                        .await?;
                if compute.method != request.method {
                    return Err(precondition(
                        "Recovery method differs from the assigned compute capability",
                    ));
                }
                let outgoing = if request.method == AttachMethod::NvmeTcp
                    && old.diskless_primary().is_none()
                    && placement.layout != ReplicaLayout::Single
                {
                    old.primary.as_ref().map(|primary| &primary.node)
                } else {
                    None
                };
                placement::refresh_members_except(
                    &mut draft,
                    &mut placement,
                    &nodes,
                    unix_ms()?,
                    outgoing,
                )?;
                placement.consumer = Some(compute);
                state.attachment_generation = state
                    .attachment_generation
                    .checked_add(1)
                    .ok_or_else(internal)?;
                let next = Attachment {
                    disk_uid: uid,
                    vm_uid: request.vm_uid,
                    compute: request.destination,
                    method: request.method,
                    generation: state.attachment_generation,
                };
                next.validate_for(&record)?;
                intended.attachment_generation = next.generation;
                intended.attachment = Some(next);
                MutationKind::Recover
            }
            Handoff::Storage(destination) => {
                if attachment.method != AttachMethod::NvmeTcp
                    || placement.layout == ReplicaLayout::Single
                    || old
                        .primary
                        .as_ref()
                        .is_none_or(|primary| primary.node == destination)
                    || !placement.members.iter().any(|member| {
                        member.boot == destination && member.record.role == ReplicaRole::Diskful
                    })
                {
                    return Err(precondition(
                        "Storage promotion requires another assigned diskful candidate",
                    ));
                }
                intended.primary_epoch =
                    intended.primary_epoch.checked_add(1).ok_or_else(internal)?;
                intended.primary = Some(ServingPrimary {
                    node: destination,
                    epoch: intended.primary_epoch,
                });
                MutationKind::PromoteStorage
            }
            Handoff::Stop(vm_uid) => {
                if vm_uid != attachment.vm_uid {
                    return Err(precondition("Stop requires the recorded VM UID"));
                }
                MutationKind::StopAttachment
            }
        };
        let plan = repo.operations.plan_create(name.as_str(), None)?;
        let op = plan.result.name.clone();
        let mut record = record;
        if kind != MutationKind::StopAttachment {
            record.lifecycle = DiskLifecycle::Attaching;
        }
        state.active_operation = Some(op.clone());
        state.placement.clone_from(&placement);
        draft.put(&disk_key(name)?, &record)?;
        draft.put(&key, &state)?;
        let journal = Journal {
            kind,
            target: name.as_str().into(),
            submitter: caller.stable_identity(),
            initiator: Some(initiator),
            submitter_identity: Some(SubmitterIdentity::from(caller)),
            disks: [(name.as_str().into(), uid)].into(),
            snapshot: None,
            vm: None,
            limit_targets: BTreeMap::new(),
            step: ADMITTED_STEP.into(),
            done: false,
        };
        let step = CommittedStep {
            operation_id: op.clone(),
            step_id: ADMITTED_STEP.into(),
            reissue: None,
            primary_recovery: None,
            kind,
            transition: StepTransition {
                phase: StepPhase::Admitted,
                disks: vec![DiskIntent {
                    name: name.as_str().into(),
                    old: Some(old),
                    intended,
                    placement,
                    cmek: None,
                }],
                required_evidence: vec![],
            },
            snapshot: None,
            vm: None,
            observed_disks: vec![record],
            observed_snapshot: None,
            receipts: vec![],
        };
        stage_admission(&mut draft, &step, &journal)?;
        let plan = draft.finish(plan);
        if !repo
            .store
            .txn(plan.compares, plan.ops, vec![])
            .await?
            .succeeded
        {
            return Err(conflict());
        }
        Ok(op)
    }
}

enum Handoff {
    Compute(FenceRequest),
    Storage(NodeBoot),
    Stop(Uuid),
}

impl Handoff {
    fn matches(&self, admitted: &CommittedStep) -> bool {
        admitted
            .transition
            .disks
            .first()
            .is_some_and(|disk| match self {
                Self::Compute(request) => {
                    admitted.kind == MutationKind::Recover
                        && disk.intended.attachment.as_ref().is_some_and(|attachment| {
                            attachment.vm_uid == request.vm_uid
                                && attachment.compute == request.destination
                                && attachment.method == request.method
                        })
                }
                Self::Storage(destination) => {
                    admitted.kind == MutationKind::PromoteStorage
                        && disk
                            .intended
                            .primary
                            .as_ref()
                            .is_some_and(|primary| primary.node == *destination)
                }
                Self::Stop(vm_uid) => {
                    admitted.kind == MutationKind::StopAttachment
                        && disk
                            .intended
                            .attachment
                            .as_ref()
                            .is_some_and(|attachment| attachment.vm_uid == *vm_uid)
                }
            })
    }
}
