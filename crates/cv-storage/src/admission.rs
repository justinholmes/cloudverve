//! Plan authenticated storage mutations before dispatching any host work.

use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use cv_api::{
    idempotency::RequestDefaults,
    values::{AttachMethod, DiskType, PerformanceClass, ReplicaLayout},
    ApiError, CanonicalRequest, IdemScope, MutationPlan, Operation,
};
use cv_iam::{Principal, ResourceKind, ResourceName};
use cv_kms::KeyRef;
use cv_meta::Compare;
use cv_registry::{PlacementNode, RegistryError, RegistryRepo};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    model::{
        resolve_layout, Attachment, DeploymentProfile, DiskLifecycle, DiskRecord, DiskSettings,
        NodeBoot, Redundancy, ReplicaRole, ReplicaState, RequestedLimits, SnapshotLifecycle,
        SnapshotRecord,
    },
    operation::{
        stage_admission, CommittedStep, DiskIdentity, DiskIntent, Journal, MutationKind,
        SnapshotIntent, StepPhase, StepTransition, ADMITTED_STEP,
    },
    placement::{self, ComputePlacement, DiskDemand, Metric, Placement, Reservation},
    repo::{
        conflict, disk_key, disk_state_key, exists, hide_resource_denial, internal, invalid,
        not_found, parse, precondition, project, project_scope, same_scope, snapshot_key,
        snapshot_parent, snapshot_state_key, unix_ms, vm_key, vm_uid_key, zone, DiskState, Draft,
        SnapshotState, StorageRepo, VmRecord, RETRIES,
    },
};

/// Control-plane dependencies. Both checks are read-only and safe to repeat
/// after a lost compare. The validator checks rendered DRBD configuration on all
/// participating storage and diskless compute roles. CMEK checks use
/// `cv_kms::Envelope::check_cmek` and return its key and IAM comparisons.
#[async_trait]
pub trait AdmissionChecks: Send + Sync {
    fn region(&self) -> &str;

    fn deployment_profile(&self) -> DeploymentProfile;

    /// Gate fresh operations before planning. An existing receipt is still
    /// subject to tenant replay authorization while commissioning is closed.
    fn check_commissioning(&self) -> Result<(), ApiError> {
        Ok(())
    }

    async fn validate_placement(&self, placement: &Placement) -> Result<(), ApiError>;

    /// Read current kernel state on each assigned storage peer. The caller
    /// fences the observations against the leased registration and inventory.
    async fn diskless_quorum(
        &self,
        placement: &Placement,
        membership_revision: u64,
    ) -> Result<Vec<QuorumObservation>, ApiError>;

    async fn key_preconditions(
        &self,
        disk_name: &str,
        key: &KeyRef,
    ) -> Result<Vec<Compare>, ApiError>;
}

#[derive(Clone, Debug)]
pub struct QuorumObservation {
    pub disk_uid: Uuid,
    pub node: NodeBoot,
    pub observed_at_unix_ms: u64,
    /// Connected storage-role peers in the observed kernel membership.
    /// A transient compute consumer is excluded.
    pub storage_peers: BTreeSet<String>,
    pub replica: crate::model::ReplicaObservation,
}

const QUORUM_MAX_AGE_MS: u64 = 5_000;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MutationRequest {
    pub request_id: Uuid,
    pub target: String,
    pub mutation: StorageMutation,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum StorageMutation {
    Create {
        disk: CreateDisk,
    },
    Attach {
        vm: String,
    },
    Detach,
    Transfer {
        destination_vm: String,
    },
    Grow {
        size_gib: u64,
    },
    Performance {
        class: PerformanceClass,
        limits: RequestedLimits,
    },
    Delete,
    CreateSnapshot,
    DeleteSnapshot,
    Clone {
        source: String,
        disk: CreateDisk,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreateDisk {
    pub size_gib: u64,
    #[serde(default)]
    pub disk_type: DiskType,
    pub layout: Option<ReplicaLayout>,
    #[serde(default)]
    pub class: PerformanceClass,
    #[serde(default)]
    pub limits: RequestedLimits,
    /// Canonical key name. Absence selects the platform-managed key.
    pub cmek: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VmAllocation {
    pub name: String,
    pub uid: Uuid,
    pub compute: NodeBoot,
    pub ram_bytes: u64,
    pub vcpus: u64,
    pub disks: Vec<VmDiskRequest>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum VmDiskRequest {
    Existing { name: String },
    Create { name: String, disk: CreateDisk },
}

impl StorageMutation {
    pub(crate) fn kind(&self) -> MutationKind {
        match self {
            Self::Create { .. } => MutationKind::Create,
            Self::Attach { .. } => MutationKind::Attach,
            Self::Detach => MutationKind::Detach,
            Self::Transfer { .. } => MutationKind::Transfer,
            Self::Grow { .. } => MutationKind::Grow,
            Self::Performance { .. } => MutationKind::Performance,
            Self::Delete => MutationKind::Delete,
            Self::CreateSnapshot => MutationKind::CreateSnapshot,
            Self::DeleteSnapshot => MutationKind::DeleteSnapshot,
            Self::Clone { .. } => MutationKind::Clone,
        }
    }

    fn canonical(&self, admitted_size: Option<u64>) -> Result<Value, ApiError> {
        let value = match self {
            Self::Create { disk } => json!({ "kind": self.kind(), "disk": disk.canonical()? }),
            Self::Clone { source, disk } => {
                parse(source, ResourceKind::DiskSnapshot)?;
                json!({ "kind": self.kind(), "source": source, "disk": disk.canonical()? })
            }
            Self::Attach { vm } | Self::Transfer { destination_vm: vm } => {
                parse(vm, ResourceKind::Vm)?;
                json!({ "kind": self.kind(), "vm": vm })
            }
            Self::Performance { class, limits } => {
                let resolved = limits.normalize(*class, admitted_size.unwrap_or(u64::MAX));
                let iops = if admitted_size.is_none() && *class == PerformanceClass::Standard {
                    limits.iops
                } else {
                    Some(resolved.iops)
                };
                json!({ "kind": self.kind(), "class": class, "iops": iops, "mbps": resolved.mbps })
            }
            Self::Grow { size_gib } => json!({ "kind": self.kind(), "size_gib": size_gib }),
            _ => json!({ "kind": self.kind() }),
        };
        Ok(value)
    }
}

impl CreateDisk {
    fn settings(&self) -> DiskSettings {
        DiskSettings {
            size_gib: self.size_gib,
            class: self.class,
            limits: self.limits.normalize(self.class, self.size_gib),
        }
    }

    fn canonical(&self) -> Result<Value, ApiError> {
        // The deployment profile is checked on fresh admission. Its current
        // configuration must not alter the hash of a previously admitted request.
        let layout = resolve_layout(self.disk_type, self.layout, DeploymentProfile::Evaluation)?;
        if let Some(key) = &self.cmek {
            parse(key, ResourceKind::Key)?;
        }
        Ok(
            json!({ "disk_type": self.disk_type, "layout": layout, "settings": self.settings(), "cmek": self.cmek }),
        )
    }

    fn key_ref(&self, disk: ResourceName<'_>) -> KeyRef {
        match &self.cmek {
            Some(key) => KeyRef::Cmek { key: key.clone() },
            None => KeyRef::PlatformManaged {
                project: project(disk).into(),
            },
        }
    }
}

impl StorageRepo {
    pub async fn admit(
        &self,
        caller: &Principal,
        request: &MutationRequest,
        checks: &dyn AdmissionChecks,
    ) -> Result<Operation, ApiError> {
        if request.request_id.is_nil() {
            return Err(invalid("A nonzero request ID is required"));
        }
        let kind = match request.mutation {
            StorageMutation::CreateSnapshot | StorageMutation::DeleteSnapshot => {
                ResourceKind::DiskSnapshot
            }
            _ => ResourceKind::Disk,
        };
        let target = parse(&request.target, kind)?;
        let canonical = CanonicalRequest::new(
            request.request_id,
            target.as_str(),
            request.mutation.canonical(None)?,
        )?;
        let scope = IdemScope {
            principal: caller.stable_identity(),
            method: "storage.mutate",
        };
        let retry = conflict();
        let online = matches!(
            request.mutation,
            StorageMutation::Grow { .. } | StorageMutation::Performance { .. }
        );
        for attempt in 0..RETRIES {
            self.iam.resolve_live_principal(caller).await?;
            // Idempotent replay can return an existing operation without
            // invoking admission planning. Fence its authorization too.
            let mut replay_authority = Draft::new(&*self.store);
            if let StorageMutation::Clone { source, .. } = &request.mutation {
                let source = parse(source, ResourceKind::DiskSnapshot)?;
                same_scope(target, source).map_err(hide_resource_denial)?;
                match self
                    .authorize_clone(&mut replay_authority, caller, target, source)
                    .await
                {
                    Err(ApiError::Aborted(_)) => continue,
                    result => result?,
                }
                if !replay_authority.validate().await? {
                    continue;
                }
            }

            let result = self
                .idempotency
                .execute_with_context(
                    &scope,
                    &canonical,
                    retry.clone(),
                    RequestDefaults {
                        canonicalize: |context: &Value| {
                            let size = context
                                .as_u64()
                                .filter(|size| *size > 0)
                                .ok_or_else(internal)?;
                            CanonicalRequest::new(
                                request.request_id,
                                target.as_str(),
                                request.mutation.canonical(Some(size))?,
                            )
                        },
                        legacy_alternative: |operation| {
                            self.legacy_performance_request(request, operation)
                        },
                    },
                    || async {
                        self.plan_mutation(caller, target, &request.mutation, checks)
                            .await
                            .map_err(|error| {
                                if matches!(error, ApiError::Aborted(_)) {
                                    retry.clone()
                                } else {
                                    error
                                }
                            })
                    },
                )
                .await;
            if matches!(request.mutation, StorageMutation::Clone { .. })
                && !replay_authority.validate().await?
            {
                continue;
            }
            match result {
                Ok((operation, _)) => return Ok(operation),
                Err(error) if error == retry => continue,
                Err(ApiError::NotFound(_) | ApiError::PermissionDenied(_)) if online => {
                    // A request that lost a compare has already attempted admission.
                    // Give absent and forbidden disks the same result on either path.
                    return Err(if attempt == 0 {
                        not_found()
                    } else {
                        ApiError::PermissionDenied("Storage disk authorization changed".into())
                    });
                }
                Err(error) => return Err(error),
            }
        }
        Err(retry)
    }

    async fn legacy_performance_request(
        &self,
        request: &MutationRequest,
        operation: Operation,
    ) -> Result<Option<CanonicalRequest>, ApiError> {
        let StorageMutation::Performance {
            class: PerformanceClass::Standard,
            limits,
        } = request.mutation
        else {
            return Ok(None);
        };
        let step = match self.read_intent(&operation.name, ADMITTED_STEP).await {
            Ok(step) => step,
            Err(ApiError::NotFound(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        let Some(disk) = step.observed_disks.first() else {
            return Ok(None);
        };
        if step.kind != MutationKind::Performance || disk.name != request.target {
            return Ok(None);
        }
        let default = RequestedLimits::default()
            .normalize(PerformanceClass::Standard, disk.desired.size_gib)
            .iops;
        let iops = match limits.iops {
            None => Some(default),
            Some(iops) if iops == default => None,
            Some(_) => return Ok(None),
        };
        let mutation = StorageMutation::Performance {
            class: PerformanceClass::Standard,
            limits: RequestedLimits { iops, ..limits },
        };
        CanonicalRequest::new(
            request.request_id,
            &request.target,
            mutation.canonical(None)?,
        )
        .map(Some)
    }

    async fn authorize_clone(
        &self,
        draft: &mut Draft<'_>,
        caller: &Principal,
        destination: ResourceName<'_>,
        source: ResourceName<'_>,
    ) -> Result<(), ApiError> {
        self.authorize(
            draft,
            caller,
            project_scope(destination),
            "compute:disks.create",
        )
        .await
        .map_err(hide_resource_denial)?;
        self.authorize(
            draft,
            caller,
            snapshot_parent(source),
            "compute:disks.use-snapshot",
        )
        .await
        .map_err(hide_resource_denial)
    }

    async fn plan_mutation(
        &self,
        caller: &Principal,
        target: ResourceName<'_>,
        mutation: &StorageMutation,
        checks: &dyn AdmissionChecks,
    ) -> Result<(MutationPlan<Operation>, Option<Value>), ApiError> {
        checks.check_commissioning()?;
        let plan = self
            .operations
            .plan_create(target.as_str(), Some(json!({ "target": target.as_str() })))?;
        let disk = if target.kind() == ResourceKind::DiskSnapshot {
            snapshot_parent(target)
        } else {
            target
        };
        let mut admission = Admission::new(
            self,
            caller,
            checks,
            &plan.result,
            mutation.kind(),
            target.as_str(),
        );
        match mutation {
            StorageMutation::Create { disk: input } => {
                admission.create(disk, input, None, None).await?
            }
            StorageMutation::Clone {
                source,
                disk: input,
            } => {
                let source = parse(source, ResourceKind::DiskSnapshot)?;
                same_scope(disk, source).map_err(hide_resource_denial)?;
                self.authorize_clone(&mut admission.draft, caller, disk, source)
                    .await?;
                let snapshot = admission.pin_source(source).await?;
                admission
                    .create_authorized(disk, input, None, Some(snapshot.size_gib))
                    .await?;
            }
            StorageMutation::CreateSnapshot | StorageMutation::DeleteSnapshot => {
                admission.snapshot(disk, target).await?;
            }
            _ => admission.change(disk, mutation).await?,
        }
        let context = if matches!(mutation, StorageMutation::Performance { .. }) {
            Some(Value::from(
                admission
                    .disks
                    .first()
                    .ok_or_else(internal)?
                    .desired
                    .size_gib,
            ))
        } else {
            None
        };
        Ok((admission.finish(plan)?, context))
    }

    /// The VM service supplies the trusted new UID and compute assignment and
    /// executes this plan inside its outer idempotency transaction. Reinvoke
    /// planning after a failed comparison.
    pub async fn plan_vm_admission(
        &self,
        caller: &Principal,
        allocation: &VmAllocation,
        checks: &dyn AdmissionChecks,
    ) -> Result<MutationPlan<Operation>, ApiError> {
        checks.check_commissioning()?;
        let vm = parse(&allocation.name, ResourceKind::Vm)?;
        if allocation.uid.is_nil() || allocation.ram_bytes == 0 || allocation.vcpus == 0 {
            return Err(invalid("A VM UID, RAM and vCPUs are required"));
        }
        let plan = self
            .operations
            .plan_create(vm.as_str(), Some(json!({ "target": vm.as_str() })))?;
        let mut admission = Admission::new(
            self,
            caller,
            checks,
            &plan.result,
            MutationKind::CreateVm,
            vm.as_str(),
        );
        let mut names = BTreeSet::new();
        let mut existing = Vec::new();
        for request in &allocation.disks {
            let name = match request {
                VmDiskRequest::Existing { name } | VmDiskRequest::Create { name, .. } => {
                    parse(name, ResourceKind::Disk)?
                }
            };
            same_scope(vm, name).map_err(hide_disk_denial)?;
            if !names.insert(name.as_str()) {
                return Err(invalid("A disk can be requested once per VM"));
            }
            if matches!(request, VmDiskRequest::Existing { .. }) {
                existing.push(name);
            }
        }
        admission.draft.compares.extend(
            self.iam
                .authorize_vm_attachments(caller, vm, true, &existing, &[])
                .await
                .map_err(ApiError::from)
                .map_err(hide_disk_denial)?,
        );
        let project = project(vm);
        admission
            .draft
            .compares
            .push(self.iam.project_existence_precondition(project).await?);
        let key = vm_key(vm.as_str());
        let uid_key = vm_uid_key(allocation.uid);
        if admission.draft.entry(&key).await?.is_some()
            || admission.draft.entry(&uid_key).await?.is_some()
        {
            return Err(exists());
        }

        let nodes = admission.nodes(vm).await?;
        let (compute, host) = placement::compute(
            &mut admission.draft,
            &nodes,
            &allocation.compute,
            !allocation.disks.is_empty(),
            allocation.ram_bytes,
            allocation.vcpus,
        )
        .await?;
        let quota = self
            .quota(
                &mut admission.draft,
                project,
                [(Metric::VmCount, 1)].into(),
                &Reservation::default(),
            )
            .await?;
        let mut reservation = host;
        reservation.extend(quota);
        let held = reservation
            .hold(&Reservation::default(), &mut admission.draft)
            .await?;

        let mut record = VmRecord {
            name: allocation.name.clone(),
            uid: allocation.uid,
            region: compute.region.clone(),
            compute: allocation.compute.clone(),
            ram_bytes: allocation.ram_bytes,
            vcpus: allocation.vcpus,
            disks: Vec::new(),
        };
        for request in &allocation.disks {
            match request {
                VmDiskRequest::Existing { name } => {
                    let name = parse(name, ResourceKind::Disk)?;
                    let (disk, state) =
                        admission.load_idle(name).await.map_err(hide_disk_denial)?;
                    admission
                        .attach(disk, state, &record, compute.clone(), &nodes, false)
                        .await
                        .map_err(hide_disk_denial)?;
                }
                VmDiskRequest::Create { name, disk } => {
                    admission
                        .create(
                            parse(name, ResourceKind::Disk)?,
                            disk,
                            Some((&record, &compute)),
                            None,
                        )
                        .await?;
                }
            }
            record.disks.push(
                admission
                    .intents
                    .last()
                    .expect("disk admission")
                    .intended
                    .uid,
            );
        }
        admission.draft.put(&key, &record)?;
        admission.draft.put(&uid_key, &allocation.name)?;
        let reservation_key = crate::repo::vm_reservation_key(allocation.uid);
        if admission.draft.entry(&reservation_key).await?.is_some() {
            return Err(exists());
        }
        admission.draft.put(&reservation_key, &held)?;
        admission.vm = Some(record);
        admission.finish(plan)
    }
}

struct Admission<'a> {
    repo: &'a StorageRepo,
    caller: &'a Principal,
    checks: &'a dyn AdmissionChecks,
    draft: Draft<'a>,
    operation: String,
    kind: MutationKind,
    target: String,
    intents: Vec<DiskIntent>,
    disks: Vec<DiskRecord>,
    snapshot: Option<SnapshotRecord>,
    vm: Option<VmRecord>,
    limit_targets: BTreeMap<Uuid, Reservation>,
}

impl<'a> Admission<'a> {
    fn new(
        repo: &'a StorageRepo,
        caller: &'a Principal,
        checks: &'a dyn AdmissionChecks,
        operation: &Operation,
        kind: MutationKind,
        target: &str,
    ) -> Self {
        Self {
            repo,
            caller,
            checks,
            draft: Draft::new(&*repo.store),
            operation: operation.name.clone(),
            kind,
            target: target.into(),
            intents: vec![],
            disks: vec![],
            snapshot: None,
            vm: None,
            limit_targets: BTreeMap::new(),
        }
    }

    fn finish(
        mut self,
        plan: MutationPlan<Operation>,
    ) -> Result<MutationPlan<Operation>, ApiError> {
        let snapshot = self.snapshot.as_ref().map(SnapshotIntent::from);
        let journal = Journal {
            kind: self.kind,
            target: self.target,
            submitter: self.caller.stable_identity(),
            initiator: None,
            submitter_identity: Some(crate::operation::SubmitterIdentity::from(self.caller)),
            disks: self
                .disks
                .iter()
                .map(|disk| (disk.name.clone(), disk.uid))
                .collect(),
            snapshot: snapshot.clone(),
            vm: self.vm.clone(),
            limit_targets: self.limit_targets,
            step: ADMITTED_STEP.into(),
            done: false,
        };
        let step = CommittedStep {
            operation_id: self.operation,
            step_id: ADMITTED_STEP.into(),
            reissue: None,
            primary_recovery: None,
            kind: self.kind,
            transition: StepTransition {
                phase: StepPhase::Admitted,
                disks: self.intents,
                required_evidence: vec![],
            },
            snapshot,
            vm: self.vm,
            observed_disks: self.disks,
            observed_snapshot: self.snapshot,
            receipts: vec![],
        };
        stage_admission(&mut self.draft, &step, &journal)?;
        Ok(self.draft.finish(plan))
    }

    async fn nodes(&self, resource: ResourceName<'_>) -> Result<Vec<PlacementNode>, ApiError> {
        let registry = RegistryRepo::new(self.repo.store.clone(), self.checks.region())
            .map_err(registry_error)?;
        registry
            .placement_snapshot(zone(resource))
            .await
            .map_err(registry_error)
    }

    async fn authorize(
        &mut self,
        target: ResourceName<'_>,
        permission: &str,
    ) -> Result<(), ApiError> {
        self.repo
            .authorize(&mut self.draft, self.caller, target, permission)
            .await
    }

    async fn create(
        &mut self,
        name: ResourceName<'_>,
        input: &CreateDisk,
        vm: Option<(&VmRecord, &ComputePlacement)>,
        minimum_size: Option<u64>,
    ) -> Result<(), ApiError> {
        self.authorize(project_scope(name), "compute:disks.create")
            .await?;
        self.create_authorized(name, input, vm, minimum_size).await
    }

    async fn create_authorized(
        &mut self,
        name: ResourceName<'_>,
        input: &CreateDisk,
        vm: Option<(&VmRecord, &ComputePlacement)>,
        minimum_size: Option<u64>,
    ) -> Result<(), ApiError> {
        let layout = resolve_layout(
            input.disk_type,
            input.layout,
            self.checks.deployment_profile(),
        )?;
        let settings = input.settings();
        placement::check_settings(settings, layout)?;
        if minimum_size.is_some_and(|minimum| settings.size_gib < minimum) {
            return Err(invalid("A clone must cover the captured size"));
        }
        let uid = Uuid::new_v4();
        let policy = self.repo.iam.plan_create_disk_policy(name, uid).await?;
        self.draft.compares.extend(policy.compares);
        self.draft.ops.extend(policy.ops);
        let key = input.key_ref(name);
        if let KeyRef::Cmek { key: cmek } = &key {
            parse(cmek, ResourceKind::Key)?;
            self.draft.compares.extend(
                self.checks
                    .key_preconditions(name.as_str(), &key)
                    .await
                    .map_err(|error| safe_check_error(error, "Storage key validation failed"))?,
            );
        }

        let nodes = self.nodes(name).await?;
        let demand = DiskDemand {
            disk_type: input.disk_type,
            layout,
            settings,
            uid,
        };
        let consumer = vm.map(|(_, compute)| compute.clone());
        let (placement, mut reservation) = placement::select(
            &mut self.draft,
            name.as_str(),
            demand,
            &nodes,
            consumer,
            unix_ms()?,
        )
        .await?;
        let membership = placement.membership();
        membership.validate(name, layout)?;
        let disk = DiskRecord {
            name: name.as_str().into(),
            uid,
            disk_type: input.disk_type,
            layout,
            desired: settings,
            applied: None,
            lifecycle: DiskLifecycle::Creating,
            redundancy: Redundancy::Degraded,
            envelope: None,
            luks_uuid: Uuid::new_v4(),
            membership,
            observed_replicas: BTreeMap::new(),
            attachment: None,
            primary: None,
        };
        let quota = self
            .disk_quota(project(name), settings.size_gib, &Reservation::default())
            .await?;
        reservation.extend(quota);
        let held = reservation
            .hold(&Reservation::default(), &mut self.draft)
            .await?;
        let mut intended = DiskIdentity::current(&disk, 0, 0);
        if let Some((vm, compute)) = vm {
            intended.attachment = Some(attachment(&disk, vm, compute, 1)?);
            intended.attachment_generation = 1;
        }
        self.checks
            .validate_placement(&placement)
            .await
            .map_err(|error| safe_check_error(error, "Storage placement validation failed"))?;
        let state = DiskState {
            active_operation: None,
            attachment_generation: intended.attachment_generation,
            primary_epoch: 0,
            placement: placement.clone(),
            held,
            snapshots: BTreeSet::new(),
            repair_operation: None,
        };
        self.stage_disk(
            disk,
            state,
            DiskIntent {
                name: name.as_str().into(),
                old: None,
                intended,
                placement,
                cmek: input.cmek.clone(),
            },
        )
    }

    async fn disk_quota(
        &mut self,
        project: &str,
        size: u64,
        previous: &Reservation,
    ) -> Result<Reservation, ApiError> {
        self.repo
            .quota(
                &mut self.draft,
                project,
                [(Metric::DiskCount, 1), (Metric::DiskGib, size)].into(),
                previous,
            )
            .await
    }

    async fn pin_source(&mut self, source: ResourceName<'_>) -> Result<SnapshotRecord, ApiError> {
        let name = snapshot_parent(source);
        let parent: DiskRecord = self.draft.require(&disk_key(name)?).await?;
        let snapshot: SnapshotRecord = self.draft.require(&snapshot_key(source.as_str())).await?;
        let parent_state: DiskState = self.draft.require(&disk_state_key(parent.uid)).await?;
        if parent_state.repair_operation.is_some()
            || snapshot.disk_uid != parent.uid
            || snapshot.lifecycle != SnapshotLifecycle::Ready
            || snapshot.copies.is_empty()
            || parent.lifecycle == DiskLifecycle::Deleting
        {
            return Err(precondition("Clone source is unavailable"));
        }
        let key = snapshot_state_key(snapshot.uid);
        let mut state: SnapshotState = self.draft.require(&key).await?;
        state.pins.insert(self.operation.clone());
        self.draft.put(&key, &state)?;
        self.snapshot = Some(snapshot.clone());
        Ok(snapshot)
    }

    async fn load_idle(
        &mut self,
        name: ResourceName<'_>,
    ) -> Result<(DiskRecord, DiskState), ApiError> {
        let disk: DiskRecord = self.draft.require(&disk_key(name)?).await?;
        self.idle_state(disk).await
    }

    async fn idle_state(&mut self, disk: DiskRecord) -> Result<(DiskRecord, DiskState), ApiError> {
        let state: DiskState = self.draft.require(&disk_state_key(disk.uid)).await?;
        if state.active_operation.is_some()
            || state.repair_operation.is_some()
            || !matches!(
                disk.lifecycle,
                DiskLifecycle::Detached | DiskLifecycle::Attached
            )
        {
            return Err(precondition("Disk already has work in progress"));
        }
        Ok((disk, state))
    }

    async fn change(
        &mut self,
        name: ResourceName<'_>,
        mutation: &StorageMutation,
    ) -> Result<(), ApiError> {
        match mutation {
            StorageMutation::Attach { vm } | StorageMutation::Transfer { destination_vm: vm } => {
                let dest = parse(vm, ResourceKind::Vm)?;
                same_scope(name, dest).map_err(hide_disk_denial)?;
                self.draft.compares.extend(
                    self.repo
                        .iam
                        .authorize_vm_attachments(self.caller, dest, false, &[name], &[])
                        .await
                        .map_err(ApiError::from)
                        .map_err(hide_disk_denial)?,
                );
            }
            StorageMutation::Grow { .. } | StorageMutation::Performance { .. } => {
                self.authorize(name, "compute:disks.update").await?;
            }
            StorageMutation::Delete => self.authorize(name, "compute:disks.delete").await?,
            StorageMutation::Detach => {}
            _ => return Err(internal()),
        }
        let disk: DiskRecord = self.draft.require(&disk_key(name)?).await?;
        if matches!(
            mutation,
            StorageMutation::Detach | StorageMutation::Transfer { .. }
        ) {
            self.source_vm(name, &disk).await?;
        }
        let destination = match mutation {
            StorageMutation::Attach { vm } | StorageMutation::Transfer { destination_vm: vm } => {
                let record: VmRecord = self.draft.require(&vm_key(vm)).await?;
                if record.name != *vm || record.region != self.checks.region() {
                    return Err(not_found());
                }
                Some(record)
            }
            _ => None,
        };
        let (mut disk, mut state) = self.idle_state(disk).await?;
        let old = DiskIdentity::current(&disk, state.attachment_generation, state.primary_epoch);
        let mut intended = old.clone();
        match mutation {
            StorageMutation::Attach { .. } | StorageMutation::Transfer { .. } => {
                let transfer = matches!(mutation, StorageMutation::Transfer { .. });
                let vm = destination.ok_or_else(internal)?;
                let nodes = self.nodes(name).await?;
                let (compute, _) =
                    placement::compute(&mut self.draft, &nodes, &vm.compute, true, 0, 0).await?;
                return self
                    .attach(disk, state, &vm, compute, &nodes, transfer)
                    .await;
            }
            StorageMutation::Detach => {
                state.attachment_generation = next_generation(state.attachment_generation)?;
                intended.attachment_generation = state.attachment_generation;
                intended.attachment = None;
                if old.diskless_primary().is_some() {
                    intended.primary = None;
                }
                disk.lifecycle = DiskLifecycle::Detaching;
                state.placement.consumer = None;
            }
            StorageMutation::Grow { size_gib } => {
                if *size_gib <= disk.desired.size_gib {
                    return Err(invalid("Grow requires a larger disk size"));
                }
                let desired = DiskSettings {
                    size_gib: *size_gib,
                    ..disk.desired
                };
                self.resize(name, &mut disk, &mut state, desired, true)
                    .await?;
            }
            StorageMutation::Performance { class, limits } => {
                let size_gib = disk.desired.size_gib;
                let desired = DiskSettings {
                    size_gib,
                    class: *class,
                    limits: limits.normalize(*class, size_gib),
                };
                self.resize(name, &mut disk, &mut state, desired, false)
                    .await?;
            }
            StorageMutation::Delete => {
                if disk.lifecycle != DiskLifecycle::Detached
                    || disk.attachment.is_some()
                    || !state.snapshots.is_empty()
                {
                    return Err(precondition(
                        "Delete requires a detached disk without snapshots",
                    ));
                }
                disk.lifecycle = DiskLifecycle::Deleting;
            }
            _ => return Err(internal()),
        }
        let placement = state.placement.clone();
        self.stage_disk(
            disk,
            state,
            DiskIntent {
                name: name.as_str().into(),
                old: Some(old),
                intended,
                placement,
                cmek: None,
            },
        )
    }

    async fn attach(
        &mut self,
        mut disk: DiskRecord,
        mut state: DiskState,
        vm: &VmRecord,
        compute: ComputePlacement,
        nodes: &[PlacementNode],
        transfer: bool,
    ) -> Result<(), ApiError> {
        let old = DiskIdentity::current(&disk, state.attachment_generation, state.primary_epoch);
        let mut intended = old.clone();
        if let Some(current) = &disk.attachment {
            if !transfer && current.vm_uid != vm.uid {
                return Err(precondition("Disk is attached to another VM"));
            }
        }
        let mut next = attachment(&disk, vm, &compute, state.attachment_generation)?;
        if transfer || disk.attachment.as_ref() != Some(&next) {
            next.generation = next_generation(state.attachment_generation)?;
            state.attachment_generation = next.generation;
        }
        intended.attachment_generation = next.generation;
        intended.attachment = Some(next);
        disk.lifecycle = DiskLifecycle::Attaching;
        let mut placement = state.placement.clone();
        placement::refresh_members(&mut self.draft, &mut placement, nodes, unix_ms()?)?;
        placement.consumer = Some(compute);
        self.checks
            .validate_placement(&placement)
            .await
            .map_err(|error| safe_check_error(error, "Storage placement validation failed"))?;
        if placement
            .consumer
            .as_ref()
            .is_some_and(|consumer| consumer.method == AttachMethod::DrbdDiskless)
        {
            self.check_diskless_quorum(&placement, disk.membership.revision)
                .await?;
        }
        state.placement = placement.clone();
        let name = disk.name.clone();
        self.stage_disk(
            disk,
            state,
            DiskIntent {
                name,
                old: Some(old),
                intended,
                placement,
                cmek: None,
            },
        )
    }

    async fn source_vm(
        &mut self,
        disk_name: ResourceName<'_>,
        disk: &DiskRecord,
    ) -> Result<(), ApiError> {
        let attached = disk.attachment.as_ref().ok_or_else(not_found)?;
        let name: String = self.draft.require(&vm_uid_key(attached.vm_uid)).await?;
        let vm_name = parse(&name, ResourceKind::Vm)?;
        same_scope(disk_name, vm_name).map_err(hide_disk_denial)?;
        self.authorize(vm_name, "compute:vms.update")
            .await
            .map_err(hide_disk_denial)?;
        let vm: VmRecord = self.draft.require(&vm_key(vm_name.as_str())).await?;
        if vm.uid != attached.vm_uid || vm.name != name {
            return Err(not_found());
        }
        Ok(())
    }

    async fn check_diskless_quorum(
        &mut self,
        placement: &Placement,
        membership_revision: u64,
    ) -> Result<(), ApiError> {
        let failed = || precondition("Current storage quorum could not be verified");
        let observations = self
            .checks
            .diskless_quorum(placement, membership_revision)
            .await
            .map_err(|error| {
                safe_check_error(error, "Current storage quorum could not be verified")
            })?;
        let now = unix_ms()?;
        if observations.len() != placement.members.len() {
            return Err(failed());
        }
        let members: BTreeSet<_> = placement
            .members
            .iter()
            .map(|member| &member.boot.node_id)
            .collect();
        for member in &placement.members {
            let observation = observations
                .iter()
                .find(|entry| entry.node == member.boot)
                .ok_or_else(failed)?;
            let expected_state = match member.record.role {
                ReplicaRole::Diskful => ReplicaState::Current,
                ReplicaRole::Tiebreaker => ReplicaState::Diskless,
            };
            let deadline = observation
                .observed_at_unix_ms
                .checked_add(QUORUM_MAX_AGE_MS)
                .ok_or_else(failed)?;
            if observation.disk_uid != placement.disk_uid
                || observation.replica.boot_id != member.boot.boot_id
                || observation.replica.membership_revision != membership_revision
                || observation.replica.state != expected_state
                || !observation.replica.quorum
                || observation.storage_peers.len() != members.len().saturating_sub(1)
                || members.iter().any(|id| {
                    **id != member.boot.node_id && !observation.storage_peers.contains(*id)
                })
                || !observation.replica.connected
                || observation.observed_at_unix_ms > now
                || now >= deadline
            {
                return Err(failed());
            }
            self.draft.compares.push(Compare::BeforeDeadline(deadline));
        }
        Ok(())
    }

    async fn resize(
        &mut self,
        name: ResourceName<'_>,
        disk: &mut DiskRecord,
        state: &mut DiskState,
        desired: DiskSettings,
        grow: bool,
    ) -> Result<(), ApiError> {
        placement::check_settings(desired, disk.layout)?;
        let nodes = self.nodes(name).await?;
        let (mut placement, mut reservation) = placement::resize(
            &mut self.draft,
            disk,
            &state.placement,
            &nodes,
            desired,
            &state.held,
            unix_ms()?,
        )
        .await?;
        if grow {
            healthy(disk, &placement)?;
        }
        if let Some(attached) = &disk.attachment {
            let (compute, _) =
                placement::compute(&mut self.draft, &nodes, &attached.compute, true, 0, 0).await?;
            if compute.method != attached.method {
                return Err(precondition("Attachment method changed"));
            }
            placement.consumer = Some(compute);
        }
        let quota = self
            .disk_quota(project(name), desired.size_gib, &state.held)
            .await?;
        reservation.extend(quota);
        state.held = reservation.hold(&state.held, &mut self.draft).await?;
        self.checks
            .validate_placement(&placement)
            .await
            .map_err(|error| safe_check_error(error, "Storage placement validation failed"))?;
        state.placement = placement;
        disk.desired = desired;
        if !grow {
            self.limit_targets.insert(disk.uid, reservation);
        }
        Ok(())
    }

    async fn snapshot(
        &mut self,
        parent: ResourceName<'_>,
        target: ResourceName<'_>,
    ) -> Result<(), ApiError> {
        let create = self.kind == MutationKind::CreateSnapshot;
        self.authorize(
            parent,
            if create {
                "compute:disks.create-snapshot"
            } else {
                "compute:disks.delete-snapshot"
            },
        )
        .await?;
        let (disk, mut state) = self.load_idle(parent).await?;
        let key = snapshot_key(target.as_str());
        let identity =
            DiskIdentity::current(&disk, state.attachment_generation, state.primary_epoch);
        let snapshot = if create {
            if self.draft.entry(&key).await?.is_some() {
                return Err(exists());
            }
            let envelope = disk
                .envelope
                .clone()
                .ok_or_else(|| precondition("Disk has no initialized envelope"))?;
            let settings = disk
                .applied
                .ok_or_else(|| precondition("Disk geometry is unobserved"))?;
            let nodes = self.nodes(parent).await?;
            let mut placement = state.placement.clone();
            placement.settings = settings;
            placement::refresh_members(&mut self.draft, &mut placement, &nodes, unix_ms()?)?;
            healthy(&disk, &placement)?;
            let mut reservation =
                placement::capture(&mut self.draft, &placement, &nodes, unix_ms()?).await?;
            let quota = self
                .repo
                .quota(
                    &mut self.draft,
                    project(parent),
                    [
                        (Metric::SnapshotCount, 1),
                        (Metric::SnapshotGib, settings.size_gib),
                    ]
                    .into(),
                    &Reservation::default(),
                )
                .await?;
            reservation.extend(quota);
            let held = reservation
                .hold(&Reservation::default(), &mut self.draft)
                .await?;
            let uid = Uuid::new_v4();
            self.draft.put(
                &snapshot_state_key(uid),
                &SnapshotState {
                    pins: BTreeSet::new(),
                    held,
                },
            )?;
            state.snapshots.insert(target.as_str().into());
            placement.settings = disk.desired;
            state.placement = placement;
            SnapshotRecord {
                name: target.as_str().into(),
                uid,
                disk_uid: disk.uid,
                size_gib: settings.size_gib,
                envelope,
                luks_uuid: disk.luks_uuid,
                redundancy: Redundancy::Degraded,
                lifecycle: SnapshotLifecycle::Creating,
                barrier_id: Uuid::new_v4(),
                copies: Vec::new(),
            }
        } else {
            let mut snapshot: SnapshotRecord = self.draft.require(&key).await?;
            let snapshot_state: SnapshotState = self
                .draft
                .require(&snapshot_state_key(snapshot.uid))
                .await?;
            if snapshot.disk_uid != disk.uid
                || snapshot.lifecycle != SnapshotLifecycle::Ready
                || !snapshot_state.pins.is_empty()
            {
                return Err(precondition("Snapshot is busy or pinned"));
            }
            snapshot.lifecycle = SnapshotLifecycle::Deleting;
            snapshot
        };
        self.draft.put(&key, &snapshot)?;
        self.snapshot = Some(snapshot);
        let placement = state.placement.clone();
        self.stage_disk(
            disk,
            state,
            DiskIntent {
                name: parent.as_str().into(),
                old: Some(identity.clone()),
                intended: identity,
                placement,
                cmek: None,
            },
        )
    }

    fn stage_disk(
        &mut self,
        disk: DiskRecord,
        mut state: DiskState,
        intent: DiskIntent,
    ) -> Result<(), ApiError> {
        let name = parse(&disk.name, ResourceKind::Disk)?;
        state.active_operation = Some(self.operation.clone());
        self.draft.put(&disk_state_key(disk.uid), &state)?;
        self.draft.put(&disk_key(name)?, &disk)?;
        self.disks.push(disk);
        self.intents.push(intent);
        Ok(())
    }
}

fn attachment(
    disk: &DiskRecord,
    vm: &VmRecord,
    compute: &ComputePlacement,
    generation: u64,
) -> Result<Attachment, ApiError> {
    let attachment = Attachment {
        disk_uid: disk.uid,
        vm_uid: vm.uid,
        compute: vm.compute.clone(),
        method: compute.method,
        generation,
    };
    attachment.validate_for(disk)?;
    Ok(attachment)
}

fn next_generation(current: u64) -> Result<u64, ApiError> {
    current
        .checked_add(1)
        .ok_or_else(|| precondition("Attachment generation exhausted"))
}

fn healthy(disk: &DiskRecord, placement: &Placement) -> Result<(), ApiError> {
    if disk.redundancy != Redundancy::Full
        || placement.members.iter().any(|member| {
            disk.observed_replicas
                .get(&member.record.node_id)
                .is_none_or(|observation| {
                    observation.boot_id != member.boot.boot_id
                        || observation.membership_revision != disk.membership.revision
                        || (member.record.role == ReplicaRole::Diskful
                            && observation.state != ReplicaState::Current)
                        || (disk.disk_type == DiskType::Zonal
                            && (!observation.connected || !observation.quorum))
                })
        })
    {
        return Err(precondition("All assigned replicas must be healthy"));
    }
    Ok(())
}

fn registry_error(error: RegistryError) -> ApiError {
    match error {
        RegistryError::Store(error) => error.into(),
        RegistryError::InvalidZone => invalid("Invalid zone"),
        _ => internal(),
    }
}

// Validation adapters may include host or key-service details in their errors.
fn safe_check_error(error: ApiError, message: &str) -> ApiError {
    match error {
        ApiError::Aborted(_) => conflict(),
        ApiError::InvalidArgument(_) => invalid(message),
        ApiError::FailedPrecondition(_) => precondition(message),
        ApiError::PermissionDenied(_) => ApiError::PermissionDenied(message.into()),
        ApiError::InsufficientCapacity(_) => ApiError::InsufficientCapacity(message.into()),
        ApiError::Unavailable(_) => ApiError::Unavailable(message.into()),
        _ => ApiError::Internal(message.into()),
    }
}

fn hide_disk_denial(error: ApiError) -> ApiError {
    match error {
        ApiError::NotFound(_) | ApiError::PermissionDenied(_) => not_found(),
        error => error,
    }
}
