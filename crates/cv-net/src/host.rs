//! Host ownership, admission, reconciliation and withdrawal.

use std::{collections::BTreeSet, path::Path, time::Duration};

use crate::{
    firewall_owner::ActivationDeadline,
    journal::{digest, AttachmentRecord, Floor, Journal, PendingEffect},
    kernel::NetError,
    model::{
        AttachVmNetworkRequest, Attachment, AttachmentKey, DetachVmNetworkRequest,
        FirewallSnapshot, ForwardingAdmission, NatRetirementProof, NodeSession, PolicyAck,
        ProjectObservation, ProjectSnapshot, RemoveProjectNetworkRequest, SnapshotDigest,
        WithdrawalProof,
    },
    overlay::validate_snapshot,
};

use crate::journal::ProjectRecord;

/// The VMM must prove that this exact TAP belongs to the live VM incarnation.
pub trait TapOwnership: Send + Sync {
    fn owns(&self, vm: &str, attachment: AttachmentKey, ifindex: u32) -> Result<bool, NetError>;
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct KernelState {
    pub path_ready: bool,
    pub local_ready: bool,
    pub services_ready: bool,
    pub gateway_ready: bool,
    pub staged: BTreeSet<AttachmentKey>,
    pub active: BTreeSet<AttachmentKey>,
    pub policy: Option<(u64, [u8; 32])>,
    pub gateway_withdrawals: Vec<NatRetirementProof>,
}

/// A precise target for the host writer. Withdrawals include incomplete
/// withdrawals from earlier attempts, so transitions can resume after a crash.
#[derive(Clone)]
pub struct ProjectIntent<'a> {
    pub project: &'a str,
    pub vni: u32,
    pub zone: u16,
    pub topology: Option<&'a ProjectSnapshot>,
    pub policy: Option<&'a FirewallSnapshot>,
    pub attachments: Vec<&'a AttachVmNetworkRequest>,
    pub withdrawals: Vec<&'a Attachment>,
    pub tombstones: Vec<&'a Attachment>,
    /// Checked immediately before the kernel can forward a newly admitted TAP.
    pub activating: Option<AttachmentKey>,
    pub activation_guard: Option<&'a dyn Fn() -> Result<(), NetError>>,
    pub activation_deadline: Option<ActivationDeadline>,
    pub commit_guard: Option<&'a dyn Fn() -> Result<(), NetError>>,
    pub policy_guard: Option<&'a dyn Fn() -> Result<(), NetError>>,
}

/// Sole owner of the host's managed links, policy and connection state.
pub trait HostKernel: Send {
    fn path_health(&self) -> Option<crate::overlay::PathHealth> {
        None
    }
    fn boot_id(&self) -> Result<String, NetError>;
    fn lock_host(&mut self) -> Result<(), NetError> {
        Ok(())
    }
    fn mark_unready(&mut self) {}
    /// Fence discoverable paths and return whether the host has residual ownership.
    fn fence_unjournaled(&mut self) -> Result<bool, NetError>;
    fn install_base(&mut self, owned: &[(String, u32)]) -> Result<(), NetError>;
    fn finish_startup(&mut self) -> Result<(), NetError> {
        Ok(())
    }
    /// Reserve an unused zone after verifying that no stale state remains.
    fn prepare_zone(&mut self, reserved: &BTreeSet<u16>) -> Result<u16, NetError> {
        (1..=u16::MAX)
            .find(|zone| !reserved.contains(zone))
            .ok_or_else(|| NetError::Kernel("no free conntrack zones".into()))
    }
    /// Reset a journaled zone only after its network paths have been closed.
    fn reset_zone(&mut self, _project: &str, _vni: u32, _zone: u16) -> Result<(), NetError> {
        Ok(())
    }
    /// Close unverifiable paths without re-enabling any forwarding.
    fn quarantine(&mut self, project: &str, vni: u32) -> Result<(), NetError>;
    fn withdraw(&mut self, intent: &ProjectIntent<'_>) -> Result<(), NetError> {
        self.reconcile(intent)
    }
    fn reconcile(&mut self, intent: &ProjectIntent<'_>) -> Result<(), NetError>;
    fn inspect(&self, intent: &ProjectIntent<'_>) -> Result<KernelState, NetError>;
    fn withdrawn(
        &self,
        project: &str,
        vni: u32,
        attachment: AttachmentKey,
    ) -> Result<bool, NetError>;
}

pub struct HostNetwork {
    node: String,
    journal: Journal,
    kernel: Box<dyn HostKernel>,
    awaiting_intent: BTreeSet<String>,
}

impl HostNetwork {
    pub fn open(
        node: &str,
        directory: &Path,
        mut kernel: Box<dyn HostKernel>,
    ) -> Result<Self, NetError> {
        kernel.lock_host()?;
        let boot = kernel.boot_id()?;
        let mut journal = match Journal::open(directory, node, &boot, || kernel.fence_unjournaled())
        {
            Ok(journal) => journal,
            Err(error) => {
                kernel.mark_unready();
                return Err(error);
            }
        };
        let owned = journal
            .state
            .projects
            .iter()
            .map(|(project, record)| (project.clone(), record.vni))
            .collect::<Vec<_>>();
        let mut zones = BTreeSet::new();
        let mut vnis = BTreeSet::new();
        if journal.state.projects.iter().any(|(project, record)| {
            !cv_iam::resource::valid_project_id(project)
                || !(1..=0xff_ffff).contains(&record.vni)
                || !vnis.insert(record.vni)
                || record.zone == 0
                || !zones.insert(record.zone)
        }) {
            kernel.mark_unready();
            kernel.fence_unjournaled()?;
            return Err(NetError::Journal(
                "invalid project or conntrack zone ownership".into(),
            ));
        }
        kernel.install_base(&owned)?;
        let reboot = journal.state.boot != boot;
        let mut adopted = Vec::new();
        let mut topology_receipts = Vec::new();
        let mut quarantined = Vec::new();
        let mut quarantine_error = None;
        let mut policy_receipts = Vec::new();
        for (project, record) in &journal.state.projects {
            let desired = intent(project, record);
            let verified = !reboot
                && kernel.inspect(&desired).is_ok_and(|state| {
                    if matches_intent(&desired, &state).unwrap_or(false) {
                        if record.pending_activation.is_some() {
                            adopted.push(project.clone());
                        }
                        return true;
                    }
                    false
                });
            let verified_policy = !reboot
                && !verified
                && record.pending
                && record.pending_effect.is_none()
                && record.pending_activation.is_none()
                && record.policy != record.installed_policy
                && record.policy.as_ref().is_some_and(|policy| {
                    let mut desired = desired.clone();
                    desired.policy = Some(policy);
                    kernel.inspect(&desired).is_ok_and(|state| {
                        if matches_intent(&desired, &state).unwrap_or(false) {
                            policy_receipts.push((project.clone(), policy.clone()));
                            return true;
                        }
                        false
                    })
                });
            let verified_previous = !reboot
                && !verified
                && before_activation(record).is_some_and(|staged| {
                    kernel
                        .inspect(&intent(project, &staged))
                        .is_ok_and(|state| {
                            matches_intent(&intent(project, &staged), &state).unwrap_or(false)
                        })
                });
            if !verified && !verified_policy && !verified_previous {
                if let Err(error) = kernel.quarantine(project, record.vni) {
                    quarantine_error.get_or_insert(error);
                }
                quarantined.push(project.clone());
            } else if verified && !record.pending && record.installed_topology.is_none() {
                if let Some(topology) = &record.topology {
                    topology_receipts.push((project.clone(), digest(topology)?));
                }
            }
        }
        if let Some(error) = quarantine_error {
            return Err(error);
        }
        for project in &quarantined {
            let record = &journal.state.projects[project];
            kernel.reset_zone(project, record.vni, record.zone)?;
        }
        let awaiting_intent = journal
            .state
            .projects
            .iter()
            .filter(|(_, record)| record.topology.is_some())
            .map(|(project, _)| project.clone())
            .collect();
        if reboot
            || !adopted.is_empty()
            || !quarantined.is_empty()
            || !topology_receipts.is_empty()
            || !policy_receipts.is_empty()
        {
            let mut state = journal.state.clone();
            state.boot = boot;
            for project in adopted {
                let record = state.projects.get_mut(&project).expect("adopted project");
                record.pending_activation = None;
                record.pending_effect = None;
                record.pending = false;
            }
            for project in quarantined {
                clear_admission(
                    state
                        .projects
                        .get_mut(&project)
                        .expect("quarantined project"),
                );
            }
            for (project, policy) in policy_receipts {
                let record = state.projects.get_mut(&project).expect("verified policy");
                record.installed_policy = Some(policy);
                record.pending = false;
            }
            for (project, receipt) in topology_receipts {
                state
                    .projects
                    .get_mut(&project)
                    .expect("verified project")
                    .installed_topology = Some(receipt);
            }
            journal.persist(state)?;
        }
        kernel.finish_startup()?;
        Ok(Self {
            node: node.into(),
            journal,
            kernel,
            awaiting_intent,
        })
    }

    pub fn path_health(&self) -> Option<crate::overlay::PathHealth> {
        self.kernel.path_health()
    }

    pub fn ensure(&mut self, snapshot: &ProjectSnapshot) -> Result<ProjectObservation, NetError> {
        self.ensure_authorized(snapshot, &|| Ok(()))
    }

    pub fn ensure_authorized(
        &mut self,
        snapshot: &ProjectSnapshot,
        guard: &dyn Fn() -> Result<(), NetError>,
    ) -> Result<ProjectObservation, NetError> {
        validate_snapshot(snapshot, &self.node)?;
        let next = topology_floor(snapshot)?;
        self.check_ensure(snapshot)?;
        let mut state = self.journal.state.clone();
        let zone = match state.projects.get(&snapshot.project) {
            Some(record) => record.zone,
            None => {
                let zones: BTreeSet<_> =
                    state.projects.values().map(|record| record.zone).collect();
                let zone = self.kernel.prepare_zone(&zones)?;
                if zone == 0 || zones.contains(&zone) {
                    return Err(NetError::Kernel(
                        "kernel returned an ineligible conntrack zone".into(),
                    ));
                }
                zone
            }
        };
        let record = state
            .projects
            .entry(snapshot.project.clone())
            .or_insert_with(|| ProjectRecord {
                vni: snapshot.vni,
                zone,
                topology_floor: next,
                topology: None,
                installed_topology: None,
                policy: None,
                installed_policy: None,
                endpoint_generations: Default::default(),
                attachments: Vec::new(),
                pending: true,
                pending_effect: None,
                pending_activation: None,
            });
        for endpoint in &snapshot.endpoints {
            record
                .endpoint_generations
                .insert(endpoint.session.node.clone(), endpoint.session.generation);
        }
        if let Some(key) = record.pending_activation.take() {
            // A newer registry session can recover the topology, while the
            // unacknowledged attachment remains staged at its durable floor.
            if let Some(attachment) = record
                .attachments
                .iter_mut()
                .find(|attachment| attachment.key == key)
            {
                if let Some(intent) = &mut attachment.intent {
                    intent.admission = None;
                }
            }
        }
        record.topology_floor = next;
        record.topology = Some(snapshot.clone());
        record.pending = true;
        record.pending_effect = Some(PendingEffect::Topology);
        self.journal.persist(state)?;
        self.finish(&snapshot.project, guard, None)?;
        self.describe(&snapshot.project)
    }

    pub fn check_ensure(&self, snapshot: &ProjectSnapshot) -> Result<(), NetError> {
        self.journal.check()?;
        if self
            .journal
            .state
            .projects
            .iter()
            .any(|(project, record)| project != &snapshot.project && record.vni == snapshot.vni)
        {
            return Err(NetError::Conflict("VNI is owned by another project".into()));
        }
        if let Some(record) = self.journal.state.projects.get(&snapshot.project) {
            record.topology_floor.check(topology_floor(snapshot)?)?;
            let old = record
                .topology
                .as_ref()
                .ok_or_else(|| stale("project was removed"))?;
            if !(old.target != snapshot.target && record.pending_activation.is_some()) {
                require_effect(record, PendingEffect::Topology)?;
            }
            if record.pending_activation.is_some() && old.target == snapshot.target {
                return Err(stale(
                    "pending activation requires an attach retry or withdrawal",
                ));
            }
            if record.vni != snapshot.vni
                || snapshot.target.generation < old.target.generation
                || snapshot.endpoints.iter().any(|endpoint| {
                    record
                        .endpoint_generations
                        .get(&endpoint.session.node)
                        .is_some_and(|generation| *generation > endpoint.session.generation)
                })
            {
                return Err(stale("project VNI or endpoint session was replaced"));
            }
            for current in &record.attachments {
                if let Some(intent) = &current.intent {
                    if !snapshot
                        .attachments
                        .iter()
                        .any(|attachment| same_binding(attachment, &intent.attachment))
                    {
                        return Err(stale("topology omits a local TAP without a withdrawal"));
                    }
                }
            }
            if snapshot.attachments.iter().any(|attachment| {
                attachment.node == self.node
                    && record.attachments.iter().any(|entry| {
                        entry.key.id == attachment.key.id
                            && (entry.intent.is_none() || entry.key != attachment.key)
                    })
            }) {
                return Err(stale("topology includes a retired local assignment"));
            }
        }
        Ok(())
    }

    pub fn attach(
        &mut self,
        request: &AttachVmNetworkRequest,
    ) -> Result<ProjectObservation, NetError> {
        self.attach_authorized(request, &|| Ok(()))
    }

    pub fn attach_authorized(
        &mut self,
        request: &AttachVmNetworkRequest,
        activation_guard: &dyn Fn() -> Result<(), NetError>,
    ) -> Result<ProjectObservation, NetError> {
        let deadline = request
            .admission
            .as_ref()
            .map(|_| ActivationDeadline::after(Duration::from_secs(15)))
            .transpose()?;
        self.attach_until(request, activation_guard, deadline)
    }

    pub fn attach_until(
        &mut self,
        request: &AttachVmNetworkRequest,
        activation_guard: &dyn Fn() -> Result<(), NetError>,
        deadline: Option<ActivationDeadline>,
    ) -> Result<ProjectObservation, NetError> {
        if request.admission.is_some() {
            deadline
                .ok_or_else(|| stale("TAP activation requires an absolute deadline"))?
                .check()?;
        }
        self.check_attach(request)?;
        let project = &request.project;
        let key = request.attachment.key;
        let floor = attachment_floor(request)?;
        let record = self.project(project)?;
        if record.pending
            && entry(record, key).is_some_and(|old| old.intent.as_ref() == Some(request))
        {
            if request.admission.is_some() {
                let desired = intent(project, record);
                let active = self.kernel.inspect(&desired);
                let still_active = active.as_ref().is_ok_and(|state| {
                    matches_intent(&desired, state).unwrap_or(false) && state.path_ready
                });
                let still_staged = !matches!(active, Err(NetError::Quarantined(_)))
                    && before_activation(record).is_some_and(|staged| {
                        let desired = intent(project, &staged);
                        self.kernel.inspect(&desired).is_ok_and(|state| {
                            matches_intent(&desired, &state).unwrap_or(false)
                                && state.path_ready
                                && state.services_ready
                        })
                    });
                if !still_active && !still_staged {
                    self.kernel.quarantine(project, record.vni)?;
                    self.invalidate_admission(project)?;
                    return Err(stale(
                        "quarantined TAP requires a fresh stage and admission",
                    ));
                }
            }
            self.finish(project, activation_guard, deadline)?;
            return self.describe(project);
        }
        let session = record
            .topology
            .as_ref()
            .expect("checked topology")
            .target
            .clone();
        let inspected = self.kernel.inspect(&intent(project, record))?;
        if request.admission.is_some()
            && (!inspected.path_ready
                || !inspected.services_ready
                || !inspected.staged.contains(&key)
                || inspected.policy != Some((request.policy_generation, request.policy_digest)))
        {
            return Err(stale(
                "staged TAP, service, topology or policy cannot be verified",
            ));
        }
        let mut state = self.journal.state.clone();
        let record = state.projects.get_mut(project).expect("checked project");
        record.attachments.retain(|entry| entry.key != key);
        record.attachments.push(AttachmentRecord {
            key,
            floor,
            binding: request.attachment.clone(),
            staged_session: Some(session),
            intent: Some(request.clone()),
            proof: None,
        });
        record.pending = true;
        record.pending_effect = Some(PendingEffect::Attach(key));
        record.pending_activation = request.admission.as_ref().map(|_| key);
        self.journal.persist(state)?;
        self.finish(project, activation_guard, deadline)?;
        self.describe(project)
    }

    pub fn check_attach(&self, request: &AttachVmNetworkRequest) -> Result<(), NetError> {
        let record = self.project(&request.project)?;
        require_effect(record, PendingEffect::Attach(request.attachment.key))?;
        if record
            .pending_activation
            .is_some_and(|key| key != request.attachment.key)
        {
            return Err(stale(
                "another attachment activation requires reconciliation",
            ));
        }
        let snapshot = record
            .topology
            .as_ref()
            .ok_or_else(|| stale("project was removed"))?;
        let nic = &request.attachment;
        if nic.node != self.node
            || snapshot.revision != request.topology_revision
            || !snapshot.attachments.iter().any(|assigned| {
                same_binding(nic, assigned) && nic.intent_revision >= assigned.intent_revision
            })
        {
            return Err(stale("attachment is not assigned to the current topology"));
        }
        let policy = record
            .policy
            .as_ref()
            .ok_or_else(|| stale("project policy is not installed"))?;
        if (policy.generation, policy.digest()?)
            != (request.policy_generation, request.policy_digest)
        {
            return Err(stale("attachment policy is no longer current"));
        }
        let floor = attachment_floor(request)?;
        if record
            .attachments
            .iter()
            .any(|entry| entry.key.id == nic.key.id && entry.key != nic.key)
        {
            return Err(stale(
                "attachment ID belongs to another assignment generation",
            ));
        }
        let previous = entry(record, nic.key);
        if let Some(previous) = previous {
            if previous.intent.is_none() {
                return Err(stale("attachment has been withdrawn"));
            }
            previous.floor.check(floor)?;
            if previous.floor.revision == floor.revision
                && previous.intent.as_ref() != Some(request)
            {
                return Err(stale("reboot requires a new attachment intent revision"));
            }
        }
        if let Some(admission) = &request.admission {
            let expected = ForwardingAdmission {
                project: request.project.clone(),
                attachment: nic.key,
                session: snapshot.target.clone(),
                intent_revision: nic.intent_revision,
                topology_revision: request.topology_revision,
                policy_generation: request.policy_generation,
                policy_digest: request.policy_digest,
            };
            let previous = previous.ok_or_else(|| stale("attachment was not staged"))?;
            let stage = previous.intent.as_ref().expect("live attachment");
            let identical = previous.floor.revision == floor.revision && stage == request;
            if admission != &expected
                || previous.staged_session.as_ref() != Some(&snapshot.target)
                || (!identical
                    && (stage.admission.is_some()
                        || previous.floor.revision >= floor.revision
                        || stage.topology_revision != request.topology_revision
                        || stage.policy_generation != request.policy_generation
                        || stage.policy_digest != request.policy_digest))
            {
                return Err(stale(
                    "admission does not match an earlier stage in this session",
                ));
            }
        }
        Ok(())
    }

    pub fn check_attach_receipt(&self, request: &AttachVmNetworkRequest) -> Result<(), NetError> {
        self.check_attach(request)?;
        let record = self.project(&request.project)?;
        let floor = attachment_floor(request)?;
        if !entry(record, request.attachment.key).is_some_and(|entry| {
            entry.floor.revision == floor.revision
                && entry.floor.digest == floor.digest
                && entry.intent.as_ref() == Some(request)
        }) {
            return Err(stale("exact attachment intent has not been realized"));
        }
        Ok(())
    }

    pub fn detach(
        &mut self,
        request: &DetachVmNetworkRequest,
    ) -> Result<WithdrawalProof, NetError> {
        self.detach_authorized(request, &|| Ok(()))
    }

    pub fn detach_authorized(
        &mut self,
        request: &DetachVmNetworkRequest,
        guard: &dyn Fn() -> Result<(), NetError>,
    ) -> Result<WithdrawalProof, NetError> {
        self.check_detach(request)?;
        if let Some(proof) = self.withdrawal(request)? {
            return Ok(proof);
        }
        let record = self.project(&request.project)?;
        let binding = entry(record, request.attachment)
            .map(|entry| &entry.binding)
            .or_else(|| {
                record
                    .topology
                    .as_ref()?
                    .attachments
                    .iter()
                    .find(|nic| nic.key == request.attachment)
            })
            .expect("checked local assignment")
            .clone();
        let mut state = self.journal.state.clone();
        let record = state
            .projects
            .get_mut(&request.project)
            .expect("checked project");
        record
            .attachments
            .retain(|entry| entry.key != request.attachment);
        record.attachments.push(AttachmentRecord {
            key: request.attachment,
            binding,
            staged_session: None,
            floor: Floor {
                revision: request.intent_revision,
                digest: digest(request)?,
            },
            intent: None,
            proof: None,
        });
        record.pending_activation = None;
        record.pending = true;
        record.pending_effect = Some(PendingEffect::Withdraw(request.attachment));
        self.journal.persist(state)?;
        guard()?;
        self.finish_withdrawal(request, guard)?;
        // Recovery of the remaining overlay is independent of the old NIC's proof.
        let _ = self.finish(&request.project, guard, None);
        self.withdrawal(request)?
            .ok_or_else(|| NetError::Kernel("withdrawal was not verified".into()))
    }

    pub fn check_detach(&self, request: &DetachVmNetworkRequest) -> Result<(), NetError> {
        let record = self.project(&request.project)?;
        if record.pending_effect != Some(PendingEffect::Attach(request.attachment)) {
            require_effect(record, PendingEffect::Withdraw(request.attachment))?;
        }
        if record
            .pending_activation
            .is_some_and(|key| key != request.attachment)
        {
            return Err(stale(
                "another attachment activation requires reconciliation",
            ));
        }
        let assigned = record.topology.as_ref().and_then(|snapshot| {
            snapshot
                .attachments
                .iter()
                .find(|nic| nic.key == request.attachment && nic.node == self.node)
        });
        if assigned.is_some_and(|nic| request.intent_revision <= nic.intent_revision) {
            return Err(stale(
                "withdrawal is not newer than the installed assignment",
            ));
        }
        if let Some(previous) = entry(record, request.attachment) {
            previous.floor.check(Floor {
                revision: request.intent_revision,
                digest: digest(request)?,
            })?;
        } else if assigned.is_none() {
            return Err(stale(
                "withdrawal does not identify a newer local assignment intent",
            ));
        }
        Ok(())
    }

    /// Validate the durable tombstone before returning proof, including replay.
    pub fn withdrawal(
        &self,
        request: &DetachVmNetworkRequest,
    ) -> Result<Option<WithdrawalProof>, NetError> {
        self.check_detach(request)?;
        let record = self.project(&request.project)?;
        let proof = entry(record, request.attachment).and_then(|entry| entry.proof.as_ref());
        if let Some(proof) = proof.filter(|proof| proof.intent_revision == request.intent_revision)
        {
            if !self
                .kernel
                .withdrawn(&request.project, record.vni, request.attachment)?
            {
                return Err(NetError::Kernel(
                    "withdrawn attachment paths are present".into(),
                ));
            }
            return Ok(Some(proof.clone()));
        }
        Ok(None)
    }

    pub fn apply_policy(&mut self, policy: &FirewallSnapshot) -> Result<PolicyAck, NetError> {
        self.apply_policy_authorized(policy, &|| Ok(()))
    }

    pub fn apply_policy_authorized(
        &mut self,
        policy: &FirewallSnapshot,
        guard: &dyn Fn() -> Result<(), NetError>,
    ) -> Result<PolicyAck, NetError> {
        self.check_policy(policy)?;
        let mut state = self.journal.state.clone();
        let record = state
            .projects
            .get_mut(&policy.project)
            .expect("checked project");
        record.policy = Some(policy.clone());
        record.pending = true;
        self.journal.persist(state)?;
        let installed = self.finish_policy(policy, guard)?;
        let session = self
            .project(&policy.project)?
            .topology
            .as_ref()
            .expect("checked topology")
            .target
            .clone();
        Ok(PolicyAck {
            project: policy.project.clone(),
            generation: installed.0,
            digest: installed.1,
            session,
        })
    }

    /// Confirm an adopted project's complete state against a current authoritative
    /// snapshot before reporting it to the control plane.
    pub fn confirm_committed(
        &mut self,
        project: &str,
        committed: &CommittedProject,
    ) -> Result<(), NetError> {
        let record = self.project(project)?;
        let desired = intent(project, record);
        let installed = self.kernel.inspect(&desired);
        let verified = match installed {
            Ok(installed) => matches_intent(&desired, &installed)?,
            Err(NetError::Quarantined(_)) => false,
            Err(error) => return Err(error),
        };
        if !verified || !committed.matches(record)? {
            self.kernel.quarantine(project, record.vni)?;
            self.invalidate_admission(project)?;
            return Err(stale("adopted state differs from current committed intent"));
        }
        self.awaiting_intent.remove(project);
        Ok(())
    }

    pub fn needs_confirmation(&self, project: &str) -> bool {
        self.awaiting_intent.contains(project)
    }

    pub fn check_session(&self, project: &str, session: &NodeSession) -> Result<(), NetError> {
        let record = self.project(project)?;
        if record
            .topology
            .as_ref()
            .is_none_or(|topology| &topology.target != session)
        {
            return Err(stale("topology is not installed for this compute session"));
        }
        Ok(())
    }

    pub fn check_policy(&self, policy: &FirewallSnapshot) -> Result<(), NetError> {
        let next = Floor {
            revision: policy.generation,
            digest: policy.digest()?,
        };
        let record = self.project(&policy.project)?;
        if record.pending_effect.is_some()
            || record.pending_activation.is_some()
            || record
                .attachments
                .iter()
                .any(|entry| entry.intent.is_none() && entry.proof.is_none())
        {
            return Err(NetError::Pending(
                "another network effect requires its own authorized command".into(),
            ));
        }
        let topology = record
            .topology
            .as_ref()
            .ok_or_else(|| stale("policy has no current project"))?;
        if record.installed_topology != Some(digest(topology)?) {
            return Err(NetError::Pending(
                "topology requires its own verified receipt before firewall changes".into(),
            ));
        }
        if policy.generation == 0 && !policy.rules.is_empty() {
            return Err(stale("policy has no current project or generation"));
        }
        if let Some(old) = &record.policy {
            Floor {
                revision: old.generation,
                digest: old.digest()?,
            }
            .check(next)?;
        }
        Ok(())
    }

    pub fn remove(
        &mut self,
        request: &RemoveProjectNetworkRequest,
    ) -> Result<ProjectObservation, NetError> {
        self.remove_authorized(request, &|| Ok(()))
    }

    pub fn remove_authorized(
        &mut self,
        request: &RemoveProjectNetworkRequest,
        guard: &dyn Fn() -> Result<(), NetError>,
    ) -> Result<ProjectObservation, NetError> {
        self.check_remove(request)?;
        let mut state = self.journal.state.clone();
        let record = state
            .projects
            .get_mut(&request.project)
            .expect("checked project");
        let session = record
            .topology
            .as_ref()
            .map(|topology| topology.target.clone());
        record.topology_floor = Floor {
            revision: request.topology_revision,
            digest: digest(request)?,
        };
        record.topology = None;
        record.policy = None;
        record.pending = true;
        record.pending_effect = Some(PendingEffect::Remove);
        self.journal.persist(state)?;
        self.finish(&request.project, guard, None)?;
        self.removal(
            request,
            session.unwrap_or(NodeSession {
                node: self.node.clone(),
                generation: 0,
            }),
        )
    }

    pub fn check_remove(&self, request: &RemoveProjectNetworkRequest) -> Result<(), NetError> {
        let record = self.project(&request.project)?;
        require_effect(record, PendingEffect::Remove)?;
        record.topology_floor.check(Floor {
            revision: request.topology_revision,
            digest: digest(request)?,
        })?;
        if record
            .attachments
            .iter()
            .any(|attachment| attachment.proof.is_none())
            || record.topology.as_ref().is_some_and(|topology| {
                topology
                    .attachments
                    .iter()
                    .filter(|nic| nic.node == self.node)
                    .any(|nic| {
                        entry(record, nic.key).is_none_or(|attachment| attachment.proof.is_none())
                    })
            })
        {
            return Err(stale(
                "project has local assignments without withdrawal proof",
            ));
        }
        Ok(())
    }

    pub fn removal(
        &self,
        request: &RemoveProjectNetworkRequest,
        session: NodeSession,
    ) -> Result<ProjectObservation, NetError> {
        self.check_remove(request)?;
        let record = self.project(&request.project)?;
        if record.topology.is_some()
            || record.pending
            || record.topology_floor.revision != request.topology_revision
        {
            return Err(stale("project removal is pending"));
        }
        let state = self.kernel.inspect(&intent(&request.project, record))?;
        Ok(observation(&request.project, session, record, state))
    }

    pub fn describe(&self, project: &str) -> Result<ProjectObservation, NetError> {
        let record = self.project(project)?;
        let snapshot = record
            .topology
            .as_ref()
            .ok_or_else(|| stale("project was removed"))?;
        let mut state = self.kernel.inspect(&intent(project, record))?;
        if !state.path_ready {
            if let Some(staged) = before_activation(record) {
                state = self.kernel.inspect(&intent(project, &staged))?;
            }
        }
        if state.policy != policy_identity(record.installed_policy.as_ref())? {
            return Err(stale("installed policy does not match its durable receipt"));
        }
        if record.pending && !state.path_ready {
            return Err(stale("project reconciliation is pending"));
        }
        Ok(observation(project, snapshot.target.clone(), record, state))
    }

    fn project(&self, project: &str) -> Result<&ProjectRecord, NetError> {
        self.journal.check()?;
        self.journal
            .state
            .projects
            .get(project)
            .ok_or_else(|| stale("project is not installed"))
    }

    fn finish(
        &mut self,
        project: &str,
        guard: &dyn Fn() -> Result<(), NetError>,
        deadline: Option<ActivationDeadline>,
    ) -> Result<(), NetError> {
        guard()?;
        let record = self
            .journal
            .state
            .projects
            .get(project)
            .expect("persisted intent");
        let mut desired = intent(project, record);
        desired.commit_guard = Some(guard);
        if record.pending_activation.is_some() {
            desired.activation_guard = Some(guard);
            desired.activation_deadline = deadline;
        }
        let realized = self
            .kernel
            .reconcile(&desired)
            .and_then(|()| self.kernel.inspect(&desired));
        if matches!(realized, Err(NetError::Quarantined(_))) {
            self.invalidate_admission(project)?;
            return realized.map(drop);
        }
        let inspected = realized?;
        let policy_lost = record.pending_effect == Some(PendingEffect::Topology)
            && inspected.policy.is_none()
            && desired
                .attachments
                .iter()
                .all(|request| request.admission.is_none());
        if policy_lost {
            desired.policy = None;
        }
        if !matches_intent(&desired, &inspected)? {
            return Err(NetError::Kernel(
                "kernel did not realize committed network intent".into(),
            ));
        }
        let mut state = self.journal.state.clone();
        let record = state.projects.get_mut(project).expect("persisted intent");
        record.pending = false;
        if record.pending_effect == Some(PendingEffect::Topology) || record.topology.is_none() {
            record.installed_topology = record.topology.as_ref().map(digest).transpose()?;
        }
        record.pending_effect = None;
        record.pending_activation = None;
        if record.topology.is_none() || policy_lost {
            record.installed_policy = None;
        }
        self.journal.persist(state)
    }

    fn finish_policy(
        &mut self,
        policy: &FirewallSnapshot,
        guard: &dyn Fn() -> Result<(), NetError>,
    ) -> Result<(u64, SnapshotDigest), NetError> {
        guard()?;
        let project = &policy.project;
        self.journal.check()?;
        let record = self
            .journal
            .state
            .projects
            .get(project)
            .expect("persisted policy");
        let mut desired = intent(project, record);
        desired.policy = Some(policy);
        desired.policy_guard = Some(guard);
        let actual = match self
            .kernel
            .reconcile(&desired)
            .and_then(|()| self.kernel.inspect(&desired))
        {
            Err(error @ NetError::Quarantined(_)) => {
                self.invalidate_admission(project)?;
                return Err(error);
            }
            result => result?,
        };
        let expected = (policy.generation, policy.digest()?);
        if actual.policy != Some(expected) {
            return Err(NetError::Kernel("policy did not commit".into()));
        }
        let reconciled = matches_intent(&desired, &actual)?;
        let mut state = self.journal.state.clone();
        let record = state.projects.get_mut(project).expect("persisted intent");
        record.installed_policy = Some(policy.clone());
        record.pending = !reconciled;
        self.journal.persist(state)?;
        Ok(expected)
    }

    fn invalidate_admission(&mut self, project: &str) -> Result<(), NetError> {
        let mut state = self.journal.state.clone();
        clear_admission(
            state
                .projects
                .get_mut(project)
                .expect("quarantined project"),
        );
        self.journal.persist(state)
    }

    fn finish_withdrawal(
        &mut self,
        request: &DetachVmNetworkRequest,
        guard: &dyn Fn() -> Result<(), NetError>,
    ) -> Result<(), NetError> {
        let project = &request.project;
        self.journal.check()?;
        let record = self
            .journal
            .state
            .projects
            .get(project)
            .expect("persisted withdrawal");
        let mut desired = intent(project, record);
        desired
            .withdrawals
            .retain(|attachment| attachment.key == request.attachment);
        desired.tombstones.retain(|attachment| {
            attachment.key == request.attachment
                || entry(record, attachment.key).is_some_and(|entry| entry.proof.is_some())
        });
        desired.commit_guard = Some(guard);
        self.kernel.withdraw(&desired)?;
        let mut state = self.journal.state.clone();
        let record = state.projects.get_mut(project).expect("persisted intent");
        for attachment in &mut record.attachments {
            if attachment.key == request.attachment
                && attachment.intent.is_none()
                && attachment.proof.is_none()
            {
                if !self.kernel.withdrawn(project, record.vni, attachment.key)? {
                    return Err(NetError::Kernel("withdrawal paths remain installed".into()));
                }
                attachment.proof = Some(WithdrawalProof {
                    project: project.into(),
                    attachment: attachment.key,
                    node: self.node.clone(),
                    intent_revision: attachment.floor.revision,
                });
            }
        }
        record.pending_effect = None;
        self.journal.persist(state)
    }
}

/// Current committed controller state used to validate kernel adoption.
pub struct CommittedProject {
    pub topology: ProjectSnapshot,
    pub policy: Option<FirewallSnapshot>,
    pub admissions: Vec<ForwardingAdmission>,
}

impl CommittedProject {
    pub fn permits_activation(&self, request: &AttachVmNetworkRequest) -> Result<bool, NetError> {
        let Some(admission) = &request.admission else {
            return Ok(false);
        };
        Ok(self.admissions.contains(admission)
            && admission.project == request.project
            && admission.session == self.topology.target
            && admission.attachment == request.attachment.key
            && admission.intent_revision == request.attachment.intent_revision
            && admission.topology_revision == request.topology_revision
            && admission.policy_generation == request.policy_generation
            && admission.policy_digest == request.policy_digest
            && self.topology.project == request.project
            && self.topology.revision == request.topology_revision
            && self.topology.attachments.iter().any(|assigned| {
                same_binding(assigned, &request.attachment)
                    && assigned.intent_revision <= request.attachment.intent_revision
            })
            && policy_identity(self.policy.as_ref())?
                == Some((request.policy_generation, request.policy_digest)))
    }

    fn matches(&self, record: &ProjectRecord) -> Result<bool, NetError> {
        let Some(topology) = &record.topology else {
            return Ok(false);
        };
        let policy =
            |value: Option<&FirewallSnapshot>| value.map(FirewallSnapshot::digest).transpose();
        Ok(self.topology == *topology
            && policy(self.policy.as_ref())? == policy(record.installed_policy.as_ref())?
            && record
                .attachments
                .iter()
                .filter_map(|entry| entry.intent.as_ref()?.admission.as_ref())
                .all(|admission| self.admissions.contains(admission)))
    }
}

fn clear_admission(record: &mut ProjectRecord) {
    for attachment in &mut record.attachments {
        if let Some(intent) = &mut attachment.intent {
            if intent.admission.take().is_some() {
                attachment.staged_session = None;
            }
        }
    }
    record.pending = true;
    record.pending_activation = None;
    if matches!(record.pending_effect, Some(PendingEffect::Attach(_))) {
        record.pending_effect = None;
    }
}

fn require_effect(record: &ProjectRecord, effect: PendingEffect) -> Result<(), NetError> {
    let unknown_withdrawal = record.attachments.iter().any(|entry| {
        entry.intent.is_none()
            && entry.proof.is_none()
            && effect != PendingEffect::Withdraw(entry.key)
    });
    if record
        .pending_effect
        .is_some_and(|pending| pending != effect)
        || unknown_withdrawal
    {
        return Err(NetError::Pending(
            "another network effect requires its own authorized command".into(),
        ));
    }
    Ok(())
}

fn observation(
    project: &str,
    session: NodeSession,
    record: &ProjectRecord,
    state: KernelState,
) -> ProjectObservation {
    ProjectObservation {
        project: project.into(),
        topology_revision: record.topology_floor.revision,
        policy: state.policy.map(|(generation, digest)| PolicyAck {
            project: project.into(),
            generation,
            digest,
            session: session.clone(),
        }),
        staged_attachments: state
            .staged
            .into_iter()
            .filter(|key| !state.active.contains(key))
            .collect(),
        active_attachments: state.active.into_iter().collect(),
        path_ready: state.path_ready,
        services_ready: state.services_ready,
        gateway_ready: state.gateway_ready,
        gateway_withdrawals: state.gateway_withdrawals,
        session,
    }
}

fn before_activation(record: &ProjectRecord) -> Option<ProjectRecord> {
    let key = record.pending_activation?;
    let mut staged = record.clone();
    let attachment = staged
        .attachments
        .iter_mut()
        .find(|entry| entry.key == key)?;
    attachment.intent.as_mut()?.admission = None;
    Some(staged)
}

fn intent<'a>(project: &'a str, record: &'a ProjectRecord) -> ProjectIntent<'a> {
    ProjectIntent {
        project,
        vni: record.vni,
        zone: record.zone,
        topology: record.topology.as_ref(),
        policy: record
            .topology
            .as_ref()
            .and(record.installed_policy.as_ref()),
        attachments: record
            .attachments
            .iter()
            .filter_map(|entry| entry.intent.as_ref())
            .collect(),
        activating: record.pending_activation,
        activation_guard: None,
        activation_deadline: None,
        commit_guard: None,
        policy_guard: None,
        tombstones: record
            .attachments
            .iter()
            .filter(|entry| {
                entry.intent.is_none()
                    && (entry.proof.is_none()
                        || record.topology.as_ref().is_some_and(|topology| {
                            topology
                                .attachments
                                .iter()
                                .any(|attachment| attachment.key == entry.key)
                        }))
            })
            .map(|entry| &entry.binding)
            .collect(),
        withdrawals: record
            .attachments
            .iter()
            .filter(|entry| entry.intent.is_none() && entry.proof.is_none())
            .map(|entry| &entry.binding)
            .collect(),
    }
}

fn policy_identity(
    policy: Option<&FirewallSnapshot>,
) -> Result<Option<(u64, SnapshotDigest)>, NetError> {
    policy
        .map(|policy| Ok((policy.generation, policy.digest()?)))
        .transpose()
}

fn matches_intent(intent: &ProjectIntent<'_>, actual: &KernelState) -> Result<bool, NetError> {
    let staged: BTreeSet<_> = intent
        .attachments
        .iter()
        .map(|request| request.attachment.key)
        .collect();
    let active: BTreeSet<_> = intent
        .attachments
        .iter()
        .filter(|request| request.admission.is_some())
        .map(|request| request.attachment.key)
        .collect();
    Ok((intent.topology.is_none() || actual.local_ready)
        && actual.policy == policy_identity(intent.policy)?
        && actual.staged == staged
        && actual.active == active)
}

fn entry(record: &ProjectRecord, key: AttachmentKey) -> Option<&AttachmentRecord> {
    record.attachments.iter().find(|entry| entry.key == key)
}

fn attachment_floor(request: &AttachVmNetworkRequest) -> Result<Floor, NetError> {
    Ok(Floor {
        revision: request.attachment.intent_revision,
        digest: digest(request)?,
    })
}

fn topology_floor(snapshot: &ProjectSnapshot) -> Result<Floor, NetError> {
    let mut content = snapshot.clone();
    content.target.generation = 0;
    for endpoint in &mut content.endpoints {
        endpoint.session.generation = 0;
    }
    Ok(Floor {
        revision: snapshot.revision,
        digest: digest(&content)?,
    })
}

fn same_binding(first: &Attachment, second: &Attachment) -> bool {
    let mut first = first.clone();
    first.intent_revision = second.intent_revision;
    first == *second
}

fn stale(message: &str) -> NetError {
    NetError::Stale(message.into())
}
