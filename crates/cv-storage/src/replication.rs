//! Committed DRBD assignments, independent of worker leases and node boots.

use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    num::NonZeroU64,
};

use cv_api::{ApiError, MutationPlan};
use cv_iam::{ResourceKind, ResourceName};
use cv_storage_model::{DrbdResource, DrbdRole};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    fabric::{StorageAction, StorageCommand, StorageFailure},
    fence::Replication,
    model::Attachment,
    operation::{CommittedStep, DiskIntent, WorkerClaim},
    repo::{conflict, encode, precondition, Draft},
    StorageRepo,
};

fn topology_key(disk: &DiskIntent, consumer: Option<&Attachment>) -> Result<String, ApiError> {
    let mut nodes: Vec<_> = disk
        .placement
        .members
        .iter()
        .map(|member| &member.boot.node_id)
        .collect();
    nodes.sort_unstable();
    let identity = (
        disk.intended.membership_revision,
        nodes,
        consumer.map(|a| (&a.compute.node_id, a.generation)),
    );
    Ok(format!(
        "/storage/drbd-topology/{}/{:x}",
        disk.intended.uid,
        Sha256::digest(encode(&identity)?)
    ))
}

fn resource_key(uid: Uuid, resource: &DrbdResource) -> Result<String, ApiError> {
    Ok(format!(
        "/storage/drbd-resource/{uid}/{:x}",
        Sha256::digest(encode(resource)?)
    ))
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
struct ResourceAssignment {
    nodes: BTreeMap<String, u8>,
    membership_revision: u64,
    consumer_generation: Option<u64>,
}

#[derive(Deserialize, Serialize)]
struct RegisteredSecret {
    disk: Uuid,
    peers: [String; 2],
    consumer_generation: Option<u64>,
    versions: BTreeSet<NonZeroU64>,
}

fn pin_key(id: Uuid) -> String {
    format!("/storage/drbd-pin/{id}")
}

pub(crate) async fn load(
    draft: &mut Draft<'_>,
    disk: &DiskIntent,
    consumer: Option<&Attachment>,
) -> Result<Option<Replication>, ApiError> {
    draft.read(&topology_key(disk, consumer)?).await
}

pub(crate) async fn require(
    draft: &mut Draft<'_>,
    disk: &DiskIntent,
    consumer: Option<&Attachment>,
) -> Result<Replication, ApiError> {
    load(draft, disk, consumer)
        .await?
        .ok_or_else(|| StorageFailure::DrbdTopologyUnavailable.worker_error())
}

/// Name of the Secrets resource assigned to a disk and unordered pair of
/// placement nodes. Consumer links are scoped to their attachment generation.
pub fn drbd_peer_secret_name(
    disk: &str,
    uid: Uuid,
    mut peers: [&str; 2],
    consumer_generation: Option<u64>,
) -> Result<String, ApiError> {
    let disk = ResourceName::parse(disk)
        .ok()
        .filter(|disk| disk.kind() == ResourceKind::Disk)
        .ok_or_else(|| precondition("Invalid DRBD disk assignment"))?;
    peers.sort_unstable();
    let digest = Sha256::digest(encode(&(uid, peers, consumer_generation))?);
    Ok(format!(
        "projects/{}/secrets/cv-drbd-{}",
        crate::repo::project(disk),
        &format!("{digest:x}")[..48]
    ))
}

/// Carry exact pins for links whose endpoints survive a topology change.
pub(crate) fn carry_peers(next: &mut Replication, prior: &Replication) {
    for peer in &mut next.resource.peers {
        if !next
            .resource
            .nodes
            .iter()
            .filter(|node| peer.node_ids.contains(&node.node_id))
            .all(|node| prior.resource.nodes.contains(node))
        {
            continue;
        }
        if let Some(old) = prior
            .resource
            .peers
            .iter()
            .find(|old| old.node_ids.iter().all(|id| peer.node_ids.contains(id)))
        {
            peer.clone_from(old);
        }
    }
}

pub(crate) async fn stage(
    store: &dyn cv_meta::MetaStore,
    draft: &mut Draft<'_>,
    disk: &DiskIntent,
    consumer: Option<&Attachment>,
    topology: &Replication,
) -> Result<(), ApiError> {
    topology.validate(disk, consumer)?;
    let uid = disk.intended.uid;
    let names: BTreeMap<_, _> = topology
        .nodes
        .iter()
        .map(|(name, id)| (*id, name))
        .collect();
    for peer in &topology.resource.peers {
        let pin = &peer.credential;
        let key = pin_key(pin.id);
        let mut pair = peer.node_ids.map(|id| names[&id].clone());
        pair.sort_unstable();
        let generation = consumer
            .filter(|attachment| pair.contains(&attachment.compute.node_id))
            .map(|attachment| attachment.generation);
        let mut registered = draft
            .read::<RegisteredSecret>(&key)
            .await?
            .unwrap_or_else(|| RegisteredSecret {
                disk: uid,
                peers: pair.clone(),
                consumer_generation: generation,
                versions: BTreeSet::new(),
            });
        if registered.disk != uid
            || registered.peers != pair
            || registered.consumer_generation != generation
        {
            return Err(precondition(
                "DRBD secret belongs to a different peer assignment",
            ));
        }
        if registered.versions.insert(pin.version) {
            let (name, fences) = cv_secrets::registered_version(store, pin.id, pin.version)
                .await
                .map_err(|error| match error {
                    ApiError::NotFound(_) => {
                        precondition("DRBD version is not registered in Secrets")
                    }
                    error => error,
                })?;
            if name
                != drbd_peer_secret_name(
                    &disk.name,
                    uid,
                    pair.each_ref().map(String::as_str),
                    generation,
                )?
            {
                return Err(precondition(
                    "DRBD secret is outside the disk's assigned Secrets resource",
                ));
            }
            draft.compares.extend(fences);
            draft.put(&key, &registered)?;
        }
    }
    let key = resource_key(uid, &topology.resource)?;
    let assignment = ResourceAssignment {
        nodes: topology.nodes.clone(),
        membership_revision: disk.intended.membership_revision,
        consumer_generation: consumer.map(|a| a.generation),
    };
    if let Some(saved) = draft.read::<ResourceAssignment>(&key).await? {
        if saved != assignment {
            return Err(precondition(
                "DRBD host selectors have a different committed assignment",
            ));
        }
    } else {
        draft.put(&key, &assignment)?;
    }
    let key = topology_key(disk, consumer)?;
    draft.entry(&key).await?;
    draft.put(&key, topology)?;
    Ok(())
}

pub(crate) async fn validate_command(
    draft: &mut Draft<'_>,
    command: &StorageCommand,
) -> Result<(), ApiError> {
    // These actions use the controller's exact dispatch authorization and the
    // node's ownership or fence checks. They cannot release a credential.
    if matches!(
        command.action,
        StorageAction::Demote(_)
            | StorageAction::RemoveDrbd(_)
            | StorageAction::Unmap(_)
            | StorageAction::Fence(_)
            | StorageAction::FencePath { .. }
            | StorageAction::InspectDrbd(_)
            | StorageAction::VerifyQuorumLoss(_)
            | StorageAction::RetireDrbdWriter { .. }
            | StorageAction::ExcludeDrbd { .. }
    ) {
        return Ok(());
    }
    for (resource, local) in command.action.drbd_resources() {
        check_pins(draft, command.binding.disk_uid, resource).await?;
        let assignment: Option<ResourceAssignment> = draft
            .read(&resource_key(command.binding.disk_uid, resource)?)
            .await?;
        if assignment.is_none_or(|assignment| {
            if !local {
                return false;
            }
            !assignment
                .nodes
                .contains_key(&command.binding.recipient.node_id)
                || match &command.action {
                    StorageAction::ConfigureDrbdConsumer {
                        attachment,
                        consumer_id,
                        ..
                    } => {
                        assignment.nodes.get(&attachment.compute.node_id) != Some(consumer_id)
                            || assignment.consumer_generation != Some(attachment.generation)
                            || assignment.membership_revision != command.binding.membership_revision
                    }
                    StorageAction::Promote(_)
                    | StorageAction::InitializeDrbd(_)
                    | StorageAction::AdjustDrbd(_)
                    | StorageAction::RepairDrbd { .. } => {
                        assignment.membership_revision != command.binding.membership_revision
                            || assignment.consumer_generation.is_some_and(|generation| {
                                generation != command.binding.attachment_generation
                            })
                    }
                    _ => false,
                }
        }) {
            return Err(precondition(
                "DRBD command differs from the committed peer assignment",
            ));
        }
    }
    Ok(())
}

async fn check_pins(
    draft: &mut Draft<'_>,
    uid: Uuid,
    resource: &DrbdResource,
) -> Result<(), ApiError> {
    resource
        .validate()
        .map_err(|_| precondition("Invalid DRBD resource"))?;
    for peer in &resource.peers {
        let pin = &peer.credential;
        let owner: Option<RegisteredSecret> = draft.read(&pin_key(pin.id)).await?;
        if owner.is_none_or(|registered| {
            registered.disk != uid || !registered.versions.contains(&pin.version)
        }) {
            return Err(precondition(
                "DRBD version differs from the committed disk assignment",
            ));
        }
    }
    Ok(())
}

impl StorageRepo {
    /// Verify the exact local peer link against the immutable committed assignment.
    pub async fn authorize_drbd_peer(
        &self,
        binding: &crate::fabric::CommandBinding,
        resource: &DrbdResource,
        local: u8,
        peer: &cv_storage_model::DrbdPeer,
    ) -> Result<(), ApiError> {
        let mut draft = Draft::new(&*self.store);
        let uid = binding.disk_uid;
        check_pins(&mut draft, uid, resource).await?;
        let assignment: ResourceAssignment = draft.require(&resource_key(uid, resource)?).await?;
        if assignment.nodes.get(&binding.recipient.node_id) != Some(&local)
            || assignment.membership_revision != binding.membership_revision
            || assignment
                .consumer_generation
                .is_some_and(|generation| generation != binding.attachment_generation)
            || !peer.node_ids.contains(&local)
            || !resource.peers.contains(peer)
            || !draft.validate().await?
        {
            return Err(precondition(
                "DRBD release is outside the committed peer assignment",
            ));
        }
        Ok(())
    }

    pub(crate) async fn pin_replication(
        &self,
        claim: &WorkerClaim,
        step: &CommittedStep,
        disk: &DiskIntent,
        consumer: Option<&Attachment>,
        plan: impl Future<Output = Result<Replication, ApiError>>,
    ) -> Result<Replication, ApiError> {
        let mut draft = Draft::new(&*self.store);
        let (journal, current) = self.load_claimed_step(&mut draft, claim).await?;
        if current.step_id != step.step_id {
            return Err(conflict());
        }
        if !current.transition.disks.iter().any(|committed| {
            committed.name == disk.name
                && committed.intended.uid == disk.intended.uid
                && committed.intended.membership_revision == disk.intended.membership_revision
                && committed.placement.members == disk.placement.members
                && consumer.is_none_or(|consumer| {
                    [Some(&committed.intended), committed.old.as_ref()]
                        .into_iter()
                        .flatten()
                        .any(|identity| identity.attachment.as_ref() == Some(consumer))
                })
        }) {
            return Err(precondition(
                "DRBD topology is outside the controller's committed disk assignment",
            ));
        }
        if let Some(topology) = load(&mut draft, disk, consumer).await? {
            topology.validate(disk, consumer)?;
            return Ok(topology);
        }

        self.fence_submitter(&mut draft, &journal).await?;
        let mut topology = plan.await?;
        if consumer.is_some() {
            if let Some(base) = load(&mut draft, disk, None).await? {
                carry_peers(&mut topology, &base);
            }
        }
        stage(&*self.store, &mut draft, disk, consumer, &topology).await?;
        let plan = draft.finish(MutationPlan {
            compares: vec![],
            ops: vec![],
            result: (),
        });
        if !self
            .store
            .txn(plan.compares, plan.ops, vec![])
            .await?
            .succeeded
        {
            return Err(conflict());
        }
        Ok(topology)
    }
}

/// For online planning, node selectors are matched to the committed placement
/// when there is no existing lifecycle assignment for the disk.
pub(crate) fn online_topology(resource: DrbdResource) -> Replication {
    Replication {
        nodes: resource
            .nodes
            .iter()
            .map(|node| (node.host.clone(), node.node_id))
            .collect(),
        resource,
    }
}

pub(crate) fn has_consumer(resource: &DrbdResource) -> bool {
    resource
        .nodes
        .iter()
        .any(|node| node.role == DrbdRole::Consumer)
}
