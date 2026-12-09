use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    sync::Arc,
};

use cv_api::{ApiError, MutationPlan};
use cv_iam::{
    repo::network_retirement::{
        self, project_allocation_key, vni_key, ProjectAllocation, VniReservation,
    },
    resource::{network_key, valid_id, valid_project_id},
    IamRepo, Principal, ResourceKind, ResourceName,
};
use cv_meta::{Compare, KeyValue, MetaError, MetaStore, Op};
use cv_net::model::{
    Attachment, AttachmentKey, GuestNic, GuestSnapshot, Ipv4Cidr, Network, NodeSession,
    ProjectSnapshot, WithdrawalProof,
};
use cv_registry::{RegistryError, RegistryRepo, Role};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use uuid::Uuid;

use super::{
    recovery::{RecoveryAuthority, RecoveryGate, RecoveryScope},
    topology::{preflight_snapshot, preflight_topology},
};

const MAX_VNI: u32 = 16_777_215;

#[derive(Clone, Debug)]
pub enum NetworkChange {
    Create(NewNetwork),
    UpdateLabels {
        name: String,
        labels: BTreeMap<String, String>,
    },
    Delete {
        name: String,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct NewNetwork {
    pub name: String,
    pub cidr: Ipv4Cidr,
    pub labels: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct NicRequest {
    pub nic: String,
    pub network: String,
    pub ip: Option<Ipv4Addr>,
    pub primary: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct VmNetworkIntent {
    pub vm: String,
    pub instance_id: Uuid,
    pub creating: bool,
    pub node: String,
    pub nics: Vec<NicRequest>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct VmNetworkPlan {
    pub attachments: Vec<Attachment>,
    pub guest: GuestSnapshot,
    pub workload_subject: String,
}

/// Only controller code can load evidence after authenticated, complete
/// dataplane withdrawal has been verified and committed.
#[derive(Clone, Debug)]
pub struct VerifiedWithdrawal {
    proof: WithdrawalProof,
    committed: Compare,
}

impl VerifiedWithdrawal {
    fn committed_proof(entry: KeyValue) -> Result<Self, ApiError> {
        let proof: WithdrawalProof = decode(&entry)?;
        if entry.key != withdrawal_key(&proof.project, proof.attachment) {
            return Err(corrupt());
        }
        Ok(Self {
            proof,
            committed: fence(&entry),
        })
    }

    fn covers(&self, project: &str, old: &Attachment) -> bool {
        self.proof.project == project
            && self.proof.attachment == old.key
            && self.proof.node == old.node
            && self.proof.intent_revision > old.intent_revision
    }
}

pub(super) fn withdrawal_key(project: &str, key: AttachmentKey) -> Vec<u8> {
    attachment_record_key(project, "withdrawals", key)
}

pub(super) fn attachment_record_key(
    project: &str,
    collection: &str,
    key: AttachmentKey,
) -> Vec<u8> {
    project_key(
        project,
        collection,
        &format!("{}/{}", key.id, key.generation),
    )
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UnderlayEndpoint {
    pub interface: String,
    pub address: Ipv4Addr,
    /// Operator-authorized ingress path for this source on each target node.
    pub ingress_paths: BTreeMap<String, String>,
    pub path_mtu: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkSettings {
    pub region: String,
    pub minimum_underlay_mtu: u32,
    pub metadata_ip: Ipv4Addr,
    #[serde(default)]
    pub dns_upstreams: Vec<Ipv4Addr>,
    #[serde(default)]
    pub reserved_ranges: Vec<Ipv4Cidr>,
    #[serde(default)]
    pub endpoints: BTreeMap<String, UnderlayEndpoint>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct GatewayMac {
    pub node: String,
    pub mac: [u8; 6],
    pub(super) assignment: Uuid,
    generation: u64,
    pub address: Ipv4Addr,
}

pub(super) struct AdmittedNode {
    pub(super) session: NodeSession,
    pub(super) assignment: Uuid,
    pub(super) fences: [Compare; 3],
}

pub(super) struct ProjectState {
    pub overlay: ProjectAllocation,
    pub(super) overlay_fence: Compare,
    pub networks: BTreeMap<String, (Network, Compare)>,
    pub attachments: BTreeMap<(String, String), (Attachment, Compare)>,
    pub gateway_macs: BTreeMap<String, GatewayMac>,
}

pub struct NetworkRepo<S: MetaStore + ?Sized> {
    pub(super) store: Arc<S>,
    pub(super) iam: IamRepo<S>,
    pub(super) registry: RegistryRepo<S>,
    pub(super) recovery: RecoveryGate<S>,
    pub(super) settings: NetworkSettings,
    exclusions: Vec<(u32, u32)>,
}

impl<S: MetaStore + ?Sized> NetworkRepo<S> {
    pub async fn new(store: Arc<S>, settings: NetworkSettings) -> Result<Self, ApiError> {
        if !valid_id(&settings.region)
            || settings.minimum_underlay_mtu <= 50
            || !service_address(settings.metadata_ip)
            || settings
                .dns_upstreams
                .iter()
                .any(|&ip| !service_address(ip) || ip == settings.metadata_ip)
        {
            return Err(invalid("Invalid regional networking settings"));
        }
        let mut endpoint_ips = BTreeSet::new();
        for (node, endpoint) in &settings.endpoints {
            if !cv_fabric::valid_node_id(node)
                || !interface_name(&endpoint.interface)
                || !service_address(endpoint.address)
                || endpoint.address == settings.metadata_ip
                || !endpoint_ips.insert(endpoint.address)
                || endpoint.ingress_paths.iter().any(|(target, path)| {
                    !settings.endpoints.contains_key(target) || !interface_name(path)
                })
            {
                return Err(invalid("Invalid configured underlay endpoint"));
            }
        }
        let mut exclusions = settings
            .reserved_ranges
            .iter()
            .copied()
            .map(bounds)
            .collect::<Result<Vec<_>, _>>()?;
        exclusions.extend(
            endpoint_ips
                .into_iter()
                .chain(settings.dns_upstreams.iter().copied())
                .map(|addr| (u32::from(addr), u32::from(addr))),
        );
        exclusions.sort_unstable();
        let registry = RegistryRepo::new(store.clone(), settings.region.clone())
            .map_err(|_| invalid("Invalid networking region"))?;
        let repo = Self {
            iam: IamRepo::from_shared(store.clone()),
            recovery: RecoveryGate::new(store.clone(), settings.region.clone()),
            store,
            registry,
            settings,
            exclusions,
        };
        let mut conflicts = Vec::new();
        for project in repo.iam.list_projects().await? {
            for entry in repo.scan(network_prefix(&project.id)).await? {
                repo.check_metadata_subnet(&decode_network(&entry, &project.id)?)?;
            }
            for entry in repo.scan(attachment_prefix(&project.id)).await? {
                let attachment = decode_attachment(&entry, &project.id)?;
                conflicts.extend(repo.platform_conflict(&attachment));
            }
        }
        reject_platform_conflicts(conflicts)?;
        Ok(repo)
    }

    /// Bind the restore authority and this connection's authenticated store
    /// UUID from deployment configuration independent of MetaStore snapshots.
    pub fn with_recovery_authority(
        mut self,
        authority: Arc<dyn RecoveryAuthority>,
        store_id: Uuid,
    ) -> Self {
        self.recovery.set_authority(authority, store_id);
        self
    }

    pub fn recovery_gate(&self) -> &RecoveryGate<S> {
        &self.recovery
    }

    pub async fn plan_network(
        &self,
        caller: &Principal,
        change: NetworkChange,
    ) -> Result<MutationPlan<Option<Network>>, ApiError> {
        let (name, permission) = match &change {
            NetworkChange::Create(new) => (new.name.as_str(), "compute:networks.create"),
            NetworkChange::UpdateLabels { name, .. } => (name.as_str(), "compute:networks.update"),
            NetworkChange::Delete { name } => (name.as_str(), "compute:networks.delete"),
        };
        let target = resource(name, ResourceKind::Network)?;
        let project = target.project().ok_or_else(corrupt)?;
        let scope = if matches!(change, NetworkChange::Create(_)) {
            target.policy_ancestors().next().ok_or_else(corrupt)?
        } else {
            target
        };
        let (grants, mut compares) = self
            .iam
            .authorize(caller, scope, &[permission], Default::default())
            .await?;
        if !grants.contains(permission) {
            return Err(ApiError::PermissionDenied("Permission denied".into()));
        }
        compares.push(self.iam.project_revision_precondition(project).await?);
        compares.extend(self.recovery.fences(&RecoveryScope::Allocation).await?);
        let key = network_key(target).map_err(|_| corrupt())?;
        let mut state = self.load(project).await?;
        let previous = state.networks.remove(name);
        let mut ops = Vec::new();
        let result = match &change {
            NetworkChange::Create(new) => {
                if previous.is_some() {
                    return Err(exists("Network already exists"));
                }
                let (first, last) = bounds(new.cidr)?;
                if last - first < 3
                    || (first..=last).contains(&u32::from(self.settings.metadata_ip))
                {
                    return Err(invalid(
                        "Subnet must hold a gateway and a guest and exclude the metadata address",
                    ));
                }
                self.check_metadata_subnets(&state)?;
                let network = Network {
                    name: new.name.clone(),
                    cidr: new.cidr,
                    gateway: (first + 1).into(),
                    labels: new.labels.clone(),
                };
                if self.select_ip(&network, None, &BTreeSet::new()).is_err() {
                    return Err(invalid(
                        "Subnet has no guest address outside platform ranges",
                    ));
                }
                for (other, _) in state.networks.values() {
                    let (start, end) = bounds(other.cidr)?;
                    if first <= end && start <= last {
                        return Err(invalid("Network CIDR overlaps a project subnet"));
                    }
                }
                compares.push(Compare::Missing(key.clone()));
                if state.overlay.vni.is_none() {
                    self.reserve_vni(project, &mut state.overlay, &mut compares, &mut ops)
                        .await?;
                }
                Some(network)
            }
            NetworkChange::UpdateLabels { labels, .. } => {
                let (mut network, compare) = previous.ok_or_else(missing_network)?;
                compares.push(compare);
                network.labels.clone_from(labels);
                Some(network)
            }
            NetworkChange::Delete { .. } => {
                let (_, compare) = previous.ok_or_else(missing_network)?;
                if state
                    .attachments
                    .values()
                    .any(|(attachment, _)| attachment.network == name)
                {
                    return Err(ApiError::FailedPrecondition(
                        "Network still has attachments".into(),
                    ));
                }
                compares.push(compare);
                ops.push(Op::Delete { key: key.clone() });
                None
            }
        };
        if let Some(network) = &result {
            ops.push(put(key.clone(), network)?);
            state.networks.insert(
                network.name.clone(),
                (network.clone(), Compare::Missing(key)),
            );
        }
        state.advance()?;
        ops.push(audit(
            project,
            name,
            &caller.stable_identity(),
            permission,
            state.overlay.revision,
        )?);
        self.finish(project, state, compares, ops, result)
    }

    /// Compose this plan with any VM lifecycle or KMS selection comparisons
    /// before passing it to Idempotency under the original request ID.
    pub async fn plan_vm_network(
        &self,
        caller: &Principal,
        intent: &VmNetworkIntent,
        withdrawn: &[VerifiedWithdrawal],
    ) -> Result<MutationPlan<VmNetworkPlan>, ApiError> {
        let vm = resource(&intent.vm, ResourceKind::Vm)?;
        let project = vm.project().ok_or_else(corrupt)?;
        let nics: BTreeMap<_, _> = intent
            .nics
            .iter()
            .map(|nic| (nic.nic.as_str(), nic))
            .collect();
        if intent.instance_id.is_nil()
            || !cv_fabric::valid_node_id(&intent.node)
            || (!intent.nics.is_empty()
                && intent.nics.iter().filter(|nic| nic.primary).count() != 1)
            || nics.len() != intent.nics.len()
            || nics.keys().any(|nic| !valid_id(nic))
        {
            return Err(invalid("Invalid VM network intent"));
        }
        let networks = intent
            .nics
            .iter()
            .map(|nic| nic.network.as_str())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|name| resource(name, ResourceKind::Network))
            .collect::<Result<Vec<_>, _>>()?;
        let mut compares = self
            .iam
            .authorize_vm_attachments(caller, vm, intent.creating, &[], &networks)
            .await?;
        compares.push(self.iam.project_revision_precondition(project).await?);
        compares.extend(self.recovery.fences(&RecoveryScope::Allocation).await?);
        let mut state = self.load(project).await?;
        if !intent.nics.is_empty() {
            self.check_platform_reservations(&state)?;
        }
        let key = vm_key(vm)?;
        let previous = self.store.get(&key).await?;
        let old: Vec<_> = state
            .attachments
            .iter()
            .filter(|((name, _), _)| name == &intent.vm)
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        let mut ops = Vec::new();
        let (workload_subject, previous_metadata_ip) = match (intent.creating, previous) {
            (true, None) => {
                if !old.is_empty() {
                    return Err(withdrawal_required());
                }
                compares.push(Compare::Missing(key.clone()));
                let identity = format!(
                    "/compute/projects/{project}/vm-identities/{}",
                    intent.instance_id
                )
                .into_bytes();
                if self.store.get(&identity).await?.is_some() {
                    return Err(exists("VM instance identity is already reserved"));
                }
                let subject = format!("vm-{}", intent.instance_id);
                compares.push(Compare::Missing(identity.clone()));
                ops.push(put(identity, &(&intent.vm, &subject))?);
                (subject, self.settings.metadata_ip)
            }
            (true, Some(_)) => return Err(exists("VM already has committed network intent")),
            (false, None) => return Err(ApiError::NotFound("VM network intent not found".into())),
            (false, Some(entry)) => {
                let stored = decode_vm(&entry, vm)?;
                if stored.guest.instance_id != intent.instance_id
                    || !stored
                        .attachments
                        .iter()
                        .eq(old.iter().map(|(_, (attachment, _))| attachment))
                {
                    return Err(changed());
                }
                compares.push(fence(&entry));
                (stored.workload_subject, stored.guest.metadata_ip)
            }
        };
        for network in networks {
            let (_, compare) = state.networks.get(network.as_str()).ok_or_else(changed)?;
            // IAM and IPAM must have read the same incarnation of each network.
            if !compares.contains(compare) {
                return Err(changed());
            }
        }

        state.advance()?;
        let mut kept = BTreeSet::new();
        let mut replacing = BTreeMap::new();
        let mut minimum_revision = state.overlay.revision;
        for (key, (attachment, compare)) in old {
            let desired = nics.get(attachment.nic.as_str());
            let proof = withdrawn
                .iter()
                .find(|proof| proof.covers(project, &attachment));
            if proof.is_none()
                && desired.is_some_and(|nic| {
                    nic.network == attachment.network
                        && nic.primary == attachment.primary
                        && intent.node == attachment.node
                        && nic.ip.is_none_or(|ip| ip == attachment.ip)
                })
            {
                kept.insert(attachment.nic.clone());
                continue;
            }
            let proof = proof.ok_or_else(withdrawal_required)?;
            if desired.is_some_and(|nic| {
                nic.network == attachment.network && nic.ip.is_some_and(|ip| ip != attachment.ip)
            }) {
                return Err(invalid(
                    "An attached NIC keeps its IP while it stays on the same network",
                ));
            }
            minimum_revision = minimum_revision.max(next(proof.proof.intent_revision)?);
            state.attachments.remove(&key);
            compares.extend([compare, proof.committed.clone()]);
            if desired.is_some() {
                replacing.insert(attachment.nic.clone(), attachment);
            } else {
                ops.push(Op::Delete {
                    key: attachment_key(vm, &attachment.nic)?,
                });
            }
        }
        state.overlay.revision = minimum_revision;
        let mut pending: Vec<_> = intent
            .nics
            .iter()
            .filter(|nic| !kept.contains(&nic.nic))
            .map(|nic| {
                let previous = replacing.get(&nic.nic);
                let retained = previous.filter(|old| old.network == nic.network);
                (nic, previous.is_some(), retained)
            })
            .collect();
        let metadata_ip = match self.check_metadata_subnets(&state) {
            Ok(()) => self.settings.metadata_ip,
            // Cleanup and existing reservations can keep the previously committed address.
            Err(_) if pending.is_empty() => previous_metadata_ip,
            Err(error) => return Err(error),
        };
        if !pending.is_empty() {
            let admitted = self
                .admitted_session(&intent.node, Some(vm_zone(vm)?))
                .await?;
            compares.extend(admitted.fences);
            let address = self.settings.endpoints[&intent.node].address;
            let previous = state.gateway_macs.get(&intent.node);
            let mut gateway = if let Some(gateway) = previous.filter(|gateway| {
                gateway.assignment == admitted.assignment && gateway.address == address
            }) {
                gateway.clone()
            } else {
                if state.members().contains(intent.node.as_str()) {
                    return Err(withdrawal_required());
                }
                GatewayMac {
                    node: intent.node.clone(),
                    mac: state.allocate_mac()?,
                    assignment: admitted.assignment,
                    generation: admitted.session.generation,
                    address,
                }
            };
            gateway.generation = admitted.session.generation;
            let key = project_key(project, "gateway-macs", &intent.node);
            ops.push(put(key, &gateway)?);
            state.gateway_macs.insert(intent.node.clone(), gateway);
        }
        // Keep existing reservations ahead of new explicit and automatic requests.
        pending.sort_by_key(|(nic, _, retained)| (retained.is_none(), nic.ip.is_none()));
        let mut occupied: BTreeSet<_> = state
            .attachments
            .values()
            .map(|(attachment, _)| u32::from(attachment.ip))
            .collect();
        for (nic, replacing, retained) in pending {
            let network = &state.networks.get(&nic.network).ok_or_else(changed)?.0;
            let requested = retained.map(|old| old.ip).or(nic.ip);
            let ip = self.select_ip(network, requested, &occupied)?;
            occupied.insert(u32::from(ip));
            let mac = match retained {
                Some(old) => old.mac,
                None => state.allocate_mac()?,
            };
            let attachment = Attachment {
                key: AttachmentKey {
                    id: Uuid::new_v4(),
                    generation: state.overlay.revision,
                },
                vm: intent.vm.clone(),
                nic: nic.nic.clone(),
                network: nic.network.clone(),
                ip,
                mac,
                node: intent.node.clone(),
                primary: nic.primary,
                intent_revision: state.overlay.revision,
            };
            let key = attachment_key(vm, &nic.nic)?;
            let identity = project_key(project, "attachment-ids", &attachment.key.id.to_string());
            compares.push(Compare::Missing(identity.clone()));
            if !replacing {
                compares.push(Compare::Missing(key.clone()));
            }
            ops.extend([
                put(identity, &attachment.key)?,
                put(key.clone(), &attachment)?,
            ]);
            state.attachments.insert(
                (intent.vm.clone(), nic.nic.clone()),
                (attachment, Compare::Missing(key)),
            );
        }
        let result = self.vm_result(
            vm,
            intent.instance_id,
            workload_subject,
            metadata_ip,
            &state,
        )?;
        ops.push(put(key, &result)?);
        ops.push(audit(
            project,
            &intent.vm,
            &caller.stable_identity(),
            if intent.creating {
                "compute:vms.create"
            } else {
                "compute:vms.update"
            },
            state.overlay.revision,
        )?);
        self.finish(project, state, compares, ops, result)
    }

    /// Release one NIC after durable withdrawal. The VM intent (including its
    /// immutable identity) survives; M7 can retire the VM with its own plan.
    pub async fn plan_release(
        &self,
        proof: &VerifiedWithdrawal,
    ) -> Result<MutationPlan<()>, ApiError> {
        let project = &proof.proof.project;
        let project_fence = self.iam.project_revision_precondition(project).await?;
        let mut gate = self.recovery.fences(&RecoveryScope::Allocation).await?;
        let mut state = self.load(project).await?;
        let Some((entry_key, (attachment, compare))) = state
            .attachments
            .iter()
            .find(|(_, (attachment, _))| proof.covers(project, attachment))
            .map(|(key, entry)| (key.clone(), entry.clone()))
        else {
            return Err(withdrawal_required());
        };
        let vm = resource(&attachment.vm, ResourceKind::Vm)?;
        let entry = self.store.get(&vm_key(vm)?).await?.ok_or_else(changed)?;
        let stored = decode_vm(&entry, vm)?;
        state.attachments.remove(&entry_key);
        let result = self.vm_result(
            vm,
            stored.guest.instance_id,
            stored.workload_subject,
            stored.guest.metadata_ip,
            &state,
        )?;
        if !result.attachments.is_empty() && !result.attachments.iter().any(|nic| nic.primary) {
            return Err(ApiError::FailedPrecondition(
                "Release the remaining NICs or replace the primary NIC in one VM mutation".into(),
            ));
        }
        state.advance()?;
        state.overlay.revision = state
            .overlay
            .revision
            .max(next(proof.proof.intent_revision)?);
        let ops = vec![
            Op::Delete {
                key: attachment_key(vm, &attachment.nic)?,
            },
            put(entry.key.clone(), &result)?,
            audit(
                project,
                &attachment.vm,
                "controller",
                "release",
                state.overlay.revision,
            )?,
        ];
        gate.extend([
            project_fence,
            compare,
            proof.committed.clone(),
            fence(&entry),
        ]);
        self.finish(project, state, gate, ops, ())
    }

    pub async fn plan_project_retirement(
        &self,
        project: &str,
    ) -> Result<MutationPlan<()>, ApiError> {
        let owner = self.iam.project_revision_precondition(project).await?;
        let mut plan =
            network_retirement::plan_project_retirement(self.store.as_ref(), project).await?;
        plan.compares.push(owner);
        plan.compares
            .extend(self.recovery.fences(&RecoveryScope::Allocation).await?);
        self.store.preflight_txn(&plan.compares, &plan.ops, &[])?;
        Ok(MutationPlan {
            compares: plan.compares,
            ops: plan.ops,
            result: (),
        })
    }

    pub(super) async fn require_live_project(&self, project: &str) -> Result<(), ApiError> {
        self.iam.project_revision_precondition(project).await?;
        Ok(())
    }

    pub async fn guest_snapshot(&self, vm: &str) -> Result<GuestSnapshot, ApiError> {
        let vm = resource(vm, ResourceKind::Vm)?;
        let entry = self
            .store
            .get(&vm_key(vm)?)
            .await?
            .ok_or_else(|| ApiError::NotFound("VM network intent not found".into()))?;
        Ok(decode_vm(&entry, vm)?.guest)
    }

    pub async fn project_topology(
        &self,
        project: &str,
        target: &NodeSession,
    ) -> Result<ProjectSnapshot, ApiError> {
        let project_fence = self.iam.project_revision_precondition(project).await?;
        let mut gate = self.recovery.fences(&RecoveryScope::Forwarding).await?;
        let mut state = self.load(project).await?;
        // Keep address reservations until proof is committed, but stop advertising
        // the assignment as soon as its withdrawal revision commits.
        let mut withdrawing = Vec::new();
        for (key, (attachment, _)) in &state.attachments {
            let intent = attachment_record_key(project, "withdrawal-intents", attachment.key);
            if self.store.get(&intent).await?.is_some() {
                withdrawing.push(key.clone());
            }
        }
        for key in withdrawing {
            state.attachments.remove(&key);
        }
        self.check_metadata_subnets(&state)?;
        self.check_platform_reservations(&state)?;
        let mut sessions = BTreeMap::new();
        for node in state.members() {
            let admitted = self.admitted_session(node, None).await?;
            let gateway = state.gateway_macs.get(node).ok_or_else(corrupt)?;
            if gateway.assignment != admitted.assignment {
                return Err(withdrawal_required());
            }
            if gateway.generation != admitted.session.generation {
                return Err(ApiError::FailedPrecondition(format!(
                    "Node {node} registration changed since topology admission"
                )));
            }
            gate.extend(admitted.fences);
            sessions.insert(node.to_owned(), admitted.session);
        }
        if sessions.get(&target.node) != Some(target) {
            return Err(ApiError::FailedPrecondition(
                "Target is not a current project member session".into(),
            ));
        }
        let snapshot = self.snapshot(project, &state, target, &sessions)?;
        preflight_snapshot(&snapshot)?;
        gate.extend([project_fence, state.overlay_fence]);
        if !self.store.txn(gate, vec![], vec![]).await?.succeeded {
            return Err(changed());
        }
        Ok(snapshot)
    }

    pub(super) async fn admitted_session(
        &self,
        node: &str,
        zone: Option<&str>,
    ) -> Result<AdmittedNode, ApiError> {
        let unavailable = || {
            ApiError::FailedPrecondition(format!(
                "Node {node} has no compatible leased underlay path"
            ))
        };
        let endpoint = self.settings.endpoints.get(node).ok_or_else(unavailable)?;
        let (status, fences) = self
            .registry
            .get_fenced(node)
            .await
            .map_err(|error| match error {
                RegistryError::Store(error) => ApiError::from(error),
                _ => corrupt(),
            })?
            .ok_or_else(unavailable)?;
        let agent = status.record.agent.as_ref().ok_or_else(unavailable)?;
        // Existing attachments need a path to reconcile even while the project
        // dataplane is quarantined. New placements require full readiness.
        let required_mtu = status
            .record
            .operator
            .underlay
            .as_ref()
            .map_or(self.settings.minimum_underlay_mtu, |config| config.path_mtu);
        let profile_matches = match &status.record.operator.underlay {
            Some(admitted) => {
                admitted.interface == endpoint.interface
                    && admitted.endpoint == endpoint.address
                    && admitted.path_mtu == endpoint.path_mtu
                    && endpoint
                        .ingress_paths
                        .values()
                        .all(|path| path == &admitted.ingress_path)
            }
            None => status
                .inventory
                .as_ref()
                .is_some_and(|inventory| inventory.network.is_none()),
        };
        if !profile_matches
            || endpoint.path_mtu < self.settings.minimum_underlay_mtu
            || !status.alive
            || !status.record.operator.roles.contains(&Role::Compute)
            || zone.is_some_and(|zone| {
                !status.placement_eligible(Role::Compute) || status.record.operator.zone != zone
            })
            || !status.inventory.as_ref().is_some_and(|inventory| {
                inventory.network_interfaces.iter().any(|interface| {
                    interface.name == endpoint.interface
                        && interface.mtu >= required_mtu
                        && interface
                            .addresses
                            .iter()
                            .any(|address| address.address == endpoint.address)
                })
            })
        {
            return Err(unavailable());
        }
        Ok(AdmittedNode {
            session: NodeSession {
                node: node.into(),
                generation: agent.generation,
            },
            assignment: status.record.assignment.assignment_id(),
            fences,
        })
    }

    async fn reserve_vni(
        &self,
        project: &str,
        overlay: &mut ProjectAllocation,
        compares: &mut Vec<Compare>,
        ops: &mut Vec<Op>,
    ) -> Result<(), ApiError> {
        let key = format!("/compute/regions/{}/next-vni", overlay.region).into_bytes();
        let value = self.store.get(&key).await?;
        let vni = value.as_ref().map(decode::<u32>).transpose()?.unwrap_or(1);
        if !(1..=MAX_VNI).contains(&vni) {
            return Err(exhausted("Regional VNI space exhausted"));
        }
        let reservation = vni_key(&overlay.region, vni);
        if self.store.get(&reservation).await?.is_some() {
            if self.store.get(&key).await? != value {
                return Err(changed());
            }
            return Err(corrupt());
        }
        compares.extend([
            value.as_ref().map_or(Compare::Missing(key.clone()), fence),
            Compare::Missing(reservation.clone()),
        ]);
        ops.extend([
            put(key, &(vni + 1))?,
            put(
                reservation,
                &VniReservation {
                    project: project.into(),
                    retired: false,
                },
            )?,
        ]);
        overlay.vni = Some(vni);
        Ok(())
    }

    pub(super) async fn load(&self, project: &str) -> Result<ProjectState, ApiError> {
        let key = project_allocation_key(project);
        let entry = self.store.get(&key).await?;
        let overlay: ProjectAllocation =
            entry
                .as_ref()
                .map(decode)
                .transpose()?
                .unwrap_or_else(|| ProjectAllocation {
                    region: self.settings.region.clone(),
                    vni: None,
                    revision: 0,
                    next_mac: 1,
                    live_attachments: 0,
                    retired: false,
                });
        if overlay.retired {
            return Err(ApiError::NotFound("Project networking is retired".into()));
        }
        if overlay.region != self.settings.region {
            return Err(ApiError::FailedPrecondition(
                "Project networking is owned by another region".into(),
            ));
        }
        let mut state = ProjectState {
            overlay,
            overlay_fence: entry.as_ref().map_or(Compare::Missing(key), fence),
            networks: BTreeMap::new(),
            attachments: BTreeMap::new(),
            gateway_macs: BTreeMap::new(),
        };
        let (networks, attachments, gateways) = tokio::try_join!(
            self.scan(network_prefix(project)),
            self.scan(attachment_prefix(project)),
            self.scan(project_key(project, "gateway-macs", "")),
        )?;
        for entry in networks {
            let network = decode_network(&entry, project)?;
            state
                .networks
                .insert(network.name.clone(), (network, fence(&entry)));
        }
        for entry in attachments {
            let attachment = decode_attachment(&entry, project)?;
            state.attachments.insert(
                (attachment.vm.clone(), attachment.nic.clone()),
                (attachment, fence(&entry)),
            );
        }
        for entry in gateways {
            let gateway: GatewayMac = decode(&entry)?;
            if entry.key != project_key(project, "gateway-macs", &gateway.node) {
                return Err(corrupt());
            }
            state.gateway_macs.insert(gateway.node.clone(), gateway);
        }
        self.check_overlay(&state.overlay_fence, project).await?;
        if state.overlay.live_attachments != state.attachments.len() as u64 {
            return Err(corrupt());
        }
        Ok(state)
    }

    fn check_metadata_subnets(&self, state: &ProjectState) -> Result<(), ApiError> {
        for (network, _) in state.networks.values() {
            self.check_metadata_subnet(network)?;
        }
        Ok(())
    }

    fn check_metadata_subnet(&self, network: &Network) -> Result<(), ApiError> {
        let (first, last) = bounds(network.cidr)?;
        if (first..=last).contains(&u32::from(self.settings.metadata_ip)) {
            return Err(ApiError::FailedPrecondition(format!(
                "Configured metadata address overlaps committed subnet {}",
                network.name
            )));
        }
        Ok(())
    }

    fn check_platform_reservations(&self, state: &ProjectState) -> Result<(), ApiError> {
        let conflicts = state
            .attachments
            .values()
            .filter_map(|(attachment, _)| self.platform_conflict(attachment))
            .collect();
        reject_platform_conflicts(conflicts)
    }

    fn platform_conflict(&self, attachment: &Attachment) -> Option<String> {
        self.is_excluded(attachment.ip).then(|| {
            format!(
                "{} NIC {} ({})",
                attachment.vm, attachment.nic, attachment.ip
            )
        })
    }

    fn is_excluded(&self, ip: Ipv4Addr) -> bool {
        let address = u32::from(ip);
        self.exclusions
            .iter()
            .any(|&(start, end)| (start..=end).contains(&address))
    }

    pub(super) async fn scan(&self, prefix: Vec<u8>) -> Result<Vec<KeyValue>, ApiError> {
        const PAGE: usize = 32;
        let mut entries: Vec<KeyValue> = Vec::new();
        loop {
            let (page, _) = self
                .store
                .range_after(
                    &prefix,
                    entries.last().map(|entry| entry.key.as_slice()),
                    PAGE,
                )
                .await?;
            let count = page.len();
            entries.extend(page);
            if count < PAGE {
                return Ok(entries);
            }
        }
    }

    async fn check_overlay(&self, compare: &Compare, project: &str) -> Result<(), ApiError> {
        let key = project_allocation_key(project);
        let entry = self.store.get(&key).await?;
        if entry.as_ref().map_or(Compare::Missing(key), fence) == *compare {
            Ok(())
        } else {
            Err(changed())
        }
    }

    fn finish<T>(
        &self,
        project: &str,
        mut state: ProjectState,
        mut compares: Vec<Compare>,
        mut ops: Vec<Op>,
        result: T,
    ) -> Result<MutationPlan<T>, ApiError> {
        state.overlay.live_attachments = state.attachments.len() as u64;
        compares.push(state.overlay_fence.clone());
        ops.push(put(project_allocation_key(project), &state.overlay)?);
        self.store.preflight_txn(&compares, &ops, &[])?;
        preflight_topology(self, project, &state)?;
        Ok(MutationPlan {
            compares,
            ops,
            result,
        })
    }

    fn vm_result(
        &self,
        vm: ResourceName<'_>,
        instance_id: Uuid,
        workload_subject: String,
        metadata_ip: Ipv4Addr,
        state: &ProjectState,
    ) -> Result<VmNetworkPlan, ApiError> {
        let attachments: Vec<_> = state
            .attachments
            .values()
            .filter(|(attachment, _)| attachment.vm == vm.as_str())
            .map(|(attachment, _)| attachment.clone())
            .collect();
        let nics = attachments
            .iter()
            .map(|attachment| {
                let (network, _) = state
                    .networks
                    .get(&attachment.network)
                    .ok_or_else(changed)?;
                Ok(GuestNic {
                    attachment: attachment.key,
                    mac: attachment.mac,
                    ip: attachment.ip,
                    prefix_len: network.cidr.prefix_len,
                    gateway: network.gateway,
                    mtu: self.settings.minimum_underlay_mtu - 50,
                    primary: attachment.primary,
                })
            })
            .collect::<Result<_, ApiError>>()?;
        let guest = GuestSnapshot {
            vm: vm.as_str().into(),
            instance_id,
            zone: vm_zone(vm)?.into(),
            nics,
            metadata_ip,
        };
        Ok(VmNetworkPlan {
            attachments,
            guest,
            workload_subject,
        })
    }

    fn select_ip(
        &self,
        network: &Network,
        requested: Option<Ipv4Addr>,
        occupied: &BTreeSet<u32>,
    ) -> Result<Ipv4Addr, ApiError> {
        let (base, broadcast) = bounds(network.cidr)?;
        let first = base + 2;
        let last = broadcast - 1;
        if let Some(ip) = requested {
            let address = u32::from(ip);
            if !(first..=last).contains(&address) || self.is_excluded(ip) {
                return Err(invalid(
                    "IP address is outside the allocatable subnet range",
                ));
            }
            if occupied.contains(&address) {
                return Err(exists("IP address is already reserved"));
            }
            return Ok(ip);
        }
        let mut candidate = first;
        let mut excluded = self.exclusions.iter().peekable();
        while candidate <= last {
            while excluded.peek().is_some_and(|(_, end)| *end < candidate) {
                excluded.next();
            }
            if let Some(&&(start, end)) = excluded.peek() {
                if start <= candidate {
                    if end >= last {
                        break;
                    }
                    candidate = end + 1;
                    continue;
                }
            }
            if !occupied.contains(&candidate) {
                return Ok(candidate.into());
            }
            candidate += 1;
        }
        Err(exhausted("Subnet has no free guest addresses"))
    }

    /// Controllers call this after verifying the evidence and committing the
    /// receipt under `withdrawal_key`. Reading again pins the actual write.
    pub async fn committed_withdrawal(
        &self,
        project: &str,
        attachment: AttachmentKey,
    ) -> Result<VerifiedWithdrawal, ApiError> {
        let entry = self
            .store
            .get(&withdrawal_key(project, attachment))
            .await?
            .ok_or_else(withdrawal_required)?;
        VerifiedWithdrawal::committed_proof(entry)
    }
}

impl ProjectState {
    pub(super) fn members(&self) -> BTreeSet<&str> {
        self.attachments
            .values()
            .map(|(attachment, _)| attachment.node.as_str())
            .collect()
    }

    fn advance(&mut self) -> Result<(), ApiError> {
        self.overlay.revision = next(self.overlay.revision)?;
        Ok(())
    }

    fn allocate_mac(&mut self) -> Result<[u8; 6], ApiError> {
        let number = self.overlay.next_mac;
        if number >= (1 << 40) || number == 0 {
            return Err(exhausted("Project MAC space exhausted"));
        }
        self.overlay.next_mac += 1;
        let bytes = number.to_be_bytes();
        Ok([2, bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]])
    }
}

fn audit(
    project: &str,
    target: &str,
    caller: &str,
    action: &str,
    revision: u64,
) -> Result<Op, ApiError> {
    put(
        project_key(project, "network-audit", &Uuid::new_v4().to_string()),
        &serde_json::json!({
            "project": format!("projects/{project}"), "target": target, "caller": caller,
            "action": action, "topology_revision": revision,
        }),
    )
}

fn bounds(cidr: Ipv4Cidr) -> Result<(u32, u32), ApiError> {
    cidr.validate()
        .map_err(|_| invalid("Invalid canonical IPv4 CIDR"))?;
    let first = u32::from(cidr.network);
    Ok((
        first,
        first
            | (u32::MAX
                .checked_shr(u32::from(cidr.prefix_len))
                .unwrap_or(0)),
    ))
}

fn service_address(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast() && !ip.is_loopback()
}

fn interface_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 15
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

pub(super) fn resource(name: &str, kind: ResourceKind) -> Result<ResourceName<'_>, ApiError> {
    ResourceName::parse(name)
        .ok()
        .filter(|resource| resource.kind() == kind)
        .ok_or_else(|| invalid("Invalid resource name"))
}

fn vm_zone(vm: ResourceName<'_>) -> Result<&str, ApiError> {
    vm.as_str().split('/').nth(3).ok_or_else(corrupt)
}

pub(super) fn network_prefix(project: &str) -> Vec<u8> {
    project_key(project, "networks", "")
}

fn attachment_prefix(project: &str) -> Vec<u8> {
    project_key(project, "attachments", "")
}

pub(super) fn project_key(project: &str, collection: &str, id: &str) -> Vec<u8> {
    format!("/compute/projects/{project}/{collection}/{id}").into_bytes()
}

fn vm_suffix(vm: ResourceName<'_>) -> Result<&str, ApiError> {
    vm.as_str()
        .split_once("/zones/")
        .map(|(_, suffix)| suffix)
        .ok_or_else(corrupt)
}

fn vm_key(vm: ResourceName<'_>) -> Result<Vec<u8>, ApiError> {
    Ok(project_key(
        vm.project().ok_or_else(corrupt)?,
        "vm-network-intents",
        vm_suffix(vm)?,
    ))
}

fn attachment_key(vm: ResourceName<'_>, nic: &str) -> Result<Vec<u8>, ApiError> {
    Ok(project_key(
        vm.project().ok_or_else(corrupt)?,
        "attachments",
        &format!("{}/{nic}", vm_suffix(vm)?),
    ))
}

fn decode_attachment(entry: &KeyValue, project: &str) -> Result<Attachment, ApiError> {
    let attachment: Attachment = decode(entry)?;
    let vm = resource(&attachment.vm, ResourceKind::Vm).map_err(|_| corrupt())?;
    if vm.project() != Some(project) || entry.key != attachment_key(vm, &attachment.nic)? {
        return Err(corrupt());
    }
    Ok(attachment)
}

fn reject_platform_conflicts(conflicts: Vec<String>) -> Result<(), ApiError> {
    if conflicts.is_empty() {
        return Ok(());
    }
    Err(ApiError::FailedPrecondition(format!(
        "Configured platform exclusions overlap committed IP reservations for {}",
        conflicts.join(", ")
    )))
}

pub(super) fn decode_network(entry: &KeyValue, project: &str) -> Result<Network, ApiError> {
    let network: Network = decode(entry)?;
    let name = resource(&network.name, ResourceKind::Network).map_err(|_| corrupt())?;
    let (first, last) = bounds(network.cidr).map_err(|_| corrupt())?;
    if name.project() != Some(project)
        || network_key(name).map_err(|_| corrupt())? != entry.key
        || last - first < 3
        || u32::from(network.gateway) != first + 1
    {
        return Err(corrupt());
    }
    Ok(network)
}

fn decode_vm(entry: &KeyValue, vm: ResourceName<'_>) -> Result<VmNetworkPlan, ApiError> {
    let stored: VmNetworkPlan = decode(entry)?;
    if stored.guest.vm != vm.as_str()
        || stored.workload_subject != format!("vm-{}", stored.guest.instance_id)
    {
        return Err(corrupt());
    }
    Ok(stored)
}

pub(super) fn project_id(project: &str) -> Result<(), ApiError> {
    if valid_project_id(project) {
        Ok(())
    } else {
        Err(invalid("Invalid project ID"))
    }
}

pub(super) fn next(revision: u64) -> Result<u64, ApiError> {
    revision
        .checked_add(1)
        .ok_or_else(|| exhausted("Project topology revision exhausted"))
}

pub(super) fn fence(entry: &KeyValue) -> Compare {
    Compare::ModRevision(entry.key.clone(), entry.mod_revision)
}

pub(super) fn put(key: Vec<u8>, value: &impl Serialize) -> Result<Op, ApiError> {
    let value = serde_json::to_vec(value).map_err(|_| corrupt())?;
    Ok(Op::Put {
        key,
        value,
        lease: None,
    })
}

pub(super) fn decode<T: DeserializeOwned>(entry: &KeyValue) -> Result<T, ApiError> {
    serde_json::from_slice(&entry.value).map_err(|_| corrupt())
}

pub(super) fn missing_network() -> ApiError {
    ApiError::NotFound("Network not found".into())
}

pub(super) fn changed() -> ApiError {
    ApiError::Aborted("Network intent changed during planning".into())
}

pub(super) fn withdrawal_required() -> ApiError {
    ApiError::FailedPrecondition(
        "Complete withdrawal proof for the old attachment is required".into(),
    )
}

pub(super) fn invalid(message: &str) -> ApiError {
    ApiError::InvalidArgument(message.into())
}

pub(super) fn exists(message: &str) -> ApiError {
    ApiError::AlreadyExists(message.into())
}

pub(super) fn exhausted(message: &str) -> ApiError {
    ApiError::ResourceExhausted(message.into())
}

pub(super) fn corrupt() -> ApiError {
    ApiError::Internal("Invalid committed networking state".into())
}

pub(super) fn status(error: tonic::Status) -> ApiError {
    match error.code() {
        tonic::Code::ResourceExhausted => MetaError::TooLarge.into(),
        _ => corrupt(),
    }
}
