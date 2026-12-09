use std::{
    collections::BTreeMap,
    error::Error,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use cv_iam::resource::valid_id;
use cv_meta::{Compare, KeyValue, LeaseId, MetaError, MetaStore, Op, Revision, WatchStream};
use cv_node_inventory::Inventory;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::model::{
    validate_node_id, AgentRegistration, DrainState, NodeAssignment, NodeRecord, NodeStatus,
    OperatorFields, PlacementConfig, PlacementNode, RegistrationRequest, Role,
};

const NODES: &str = "nodes/";
// Covers transaction tags, lengths, vector counts, revision and lease IDs.
const REGISTRATION_COMMAND_MARGIN: usize = 256;
pub const DEFAULT_LEASE_TTL_S: u32 = 15;

#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error("invalid node ID")]
    InvalidNodeId,
    #[error("invalid region ID")]
    InvalidRegion,
    #[error("invalid operator underlay configuration")]
    InvalidUnderlay,
    #[error("invalid zone ID")]
    InvalidZone,
    #[error("invalid placement configuration")]
    InvalidPlacement,
    #[error("lease TTL must be between 1 and 3600 seconds")]
    InvalidLeaseTtl,
    #[error("the node assignment belongs to a different region")]
    WrongRegion,
    #[error("node is already admitted")]
    AlreadyAdmitted,
    #[error("node bootstrap assignments differ from committed configuration")]
    BootstrapConflict,
    #[error("node is not admitted")]
    NotAdmitted,
    #[error("node assignment is retired")]
    Retired,
    #[error("assignment UUID does not match the node")]
    AssignmentMismatch,
    #[error("authorization or node record changed")]
    AuthorizationChanged,
    #[error("node has no registration")]
    NotRegistered,
    #[error("registration generation differs from current generation {current}")]
    StaleGeneration { current: u64 },
    #[error("registration generation exhausted")]
    GenerationExhausted,
    #[error("registration request ID was reused with different arguments")]
    RegistrationConflict,
    #[error(
        "registration requires a budget of {bytes} bytes, exceeding the {limit}-byte command limit"
    )]
    RegistrationTooLarge { bytes: usize, limit: usize },
    #[error("registration lease expired")]
    LeaseExpired,
    #[error("system clock is before the Unix epoch")]
    Clock(#[from] std::time::SystemTimeError),
    #[error("invalid inventory: {0}")]
    Inventory(#[from] cv_node_inventory::Error),
    #[error("registry record encoding failed: {0}")]
    Encoding(#[from] serde_json::Error),
    #[error("could not prepare node credential revocation")]
    PkiRevocation(#[source] Box<dyn Error + Send + Sync>),
    #[error("the issuer has not fenced this node assignment")]
    IssuerNotFenced,
    #[error("the issuer retirement fence could not be verified")]
    IssuerUnavailable(#[source] Box<dyn Error + Send + Sync>),
    #[error(transparent)]
    Store(#[from] MetaError),
}

/// Plans additional PKI deny-list writes for the credentials issued to an assignment.
pub trait PkiRevocation: Send + Sync {
    /// Return writes to additional PKI-owned keys in the same MetaStore. Planning must be
    /// side-effect free and safe to repeat. Credential checks must consult the
    /// committed fence on every use, including on existing fabric connections.
    fn revocation_ops(
        &self,
        assignment: &NodeAssignment,
    ) -> Result<Vec<Op>, Box<dyn Error + Send + Sync>>;
}

/// Verifies an irreversible signing fence before MetaStore retires an assignment.
#[async_trait::async_trait]
pub trait IssuerRetirement: Send + Sync {
    async fn fenced(
        &self,
        assignment: &NodeAssignment,
    ) -> Result<bool, Box<dyn Error + Send + Sync>>;
}

/// Durable PKI revocation fence shared by the credentials for an assignment.
pub struct AssignmentRevocations;

impl AssignmentRevocations {
    pub async fn is_revoked<S: MetaStore + ?Sized>(
        store: &S,
        assignment: &NodeAssignment,
    ) -> Result<bool, MetaError> {
        Ok(store.get(&revocation_key(assignment)).await?.is_some())
    }
}

fn revocation_key(assignment: &NodeAssignment) -> Vec<u8> {
    if assignment.is_legacy() {
        return format!(
            "pki/node-revocations/{}/{}",
            assignment.region(),
            assignment.node_id()
        )
        .into_bytes();
    }
    format!(
        "pki/node-revocations/{}/{}",
        assignment.region(),
        assignment.assignment_id(),
    )
    .into_bytes()
}

/// Internal repository for one region. The calling service authorizes operator
/// operations and supplies authenticated assignments for agent operations.
pub struct RegistryRepo<S: MetaStore + ?Sized> {
    store: Arc<S>,
    region: String,
    lease_ttl_s: u32,
    pki: Option<Arc<dyn PkiRevocation>>,
    issuer_retirement: Option<Arc<dyn IssuerRetirement>>,
}

impl<S: MetaStore + ?Sized> RegistryRepo<S> {
    pub fn new(store: Arc<S>, region: impl Into<String>) -> Result<Self, RegistryError> {
        let region = region.into();
        if !valid_id(&region) {
            return Err(RegistryError::InvalidRegion);
        }
        Ok(Self {
            store,
            region,
            lease_ttl_s: DEFAULT_LEASE_TTL_S,
            pki: None,
            issuer_retirement: None,
        })
    }

    pub fn with_lease_ttl(mut self, ttl_s: u32) -> Result<Self, RegistryError> {
        if !(1..=3600).contains(&ttl_s) {
            return Err(RegistryError::InvalidLeaseTtl);
        }
        self.lease_ttl_s = ttl_s;
        Ok(self)
    }

    /// Add backend-specific revocation writes to the mandatory assignment fence.
    pub fn with_pki_revocation(mut self, pki: Arc<dyn PkiRevocation>) -> Self {
        self.pki = Some(pki);
        self
    }

    pub fn with_issuer_retirement(mut self, issuer: Option<Arc<dyn IssuerRetirement>>) -> Self {
        self.issuer_retirement = issuer;
        self
    }

    pub async fn admit(
        &self,
        assignment: &NodeAssignment,
        operator: OperatorFields,
    ) -> Result<(), RegistryError> {
        let (compares, ops) = self.plan_admission(assignment, operator)?;
        if self.store.txn(compares, ops, vec![]).await?.succeeded {
            return Ok(());
        }
        if self.is_retired(assignment).await? {
            return Err(RegistryError::Retired);
        }
        Err(RegistryError::AlreadyAdmitted)
    }

    fn plan_admission(
        &self,
        assignment: &NodeAssignment,
        operator: OperatorFields,
    ) -> Result<(Vec<Compare>, Vec<Op>), RegistryError> {
        let keys = self.assignment_keys(assignment)?;
        if !valid_id(&operator.zone) {
            return Err(RegistryError::InvalidZone);
        }
        if operator
            .underlay
            .as_ref()
            .is_some_and(|config| !config.valid())
        {
            return Err(RegistryError::InvalidUnderlay);
        }
        let node = StoredNode {
            assignment: assignment.clone(),
            operator,
            registration: None,
            placement: None,
        };
        let id = assignment.assignment_id();
        let retired = self.retirement_key(id);
        let key = format!("node-assignments/{}/{id}", self.region).into_bytes();
        let mut compares = vec![
            Compare::Missing(keys.node.clone()),
            Compare::Missing(retired.clone()),
            Compare::Missing(key.clone()),
        ];
        if assignment.is_legacy() {
            compares.push(Compare::Missing(keys.legacy_retired.clone()));
        }
        let ops = vec![
            keys.put_node(&node)?,
            Op::Put {
                key,
                value: serde_json::to_vec(assignment)?,
                lease: None,
            },
        ];
        Ok((compares, ops))
    }

    /// Plan the original operator assignments and their readiness marker for the system seed transaction.
    /// Restart uses the marker and preserves subsequent operator mutations and retirements.
    pub async fn plan_bootstrap_assignments(
        &self,
        nodes: &BTreeMap<String, (NodeAssignment, OperatorFields)>,
    ) -> Result<Option<cv_iam::IamMutation<()>>, RegistryError> {
        let marker = Self::bootstrap_marker(&self.region);
        if Self::bootstrap_applied(nodes, self.store.get(&marker).await?.as_ref())? {
            return Ok(None);
        }
        let mut compares = vec![Compare::Missing(marker.clone())];
        let mut ops = Vec::new();
        for (assignment, operator) in nodes.values() {
            let (node_compares, node_ops) = self.plan_admission(assignment, operator.clone())?;
            compares.extend(node_compares);
            ops.extend(node_ops);
        }
        ops.push(Op::Put {
            key: marker.clone(),
            value: serde_json::to_vec(nodes)?,
            lease: None,
        });
        Ok(Some(cv_iam::IamMutation {
            compares,
            ops,
            result: (),
        }))
    }

    pub fn bootstrap_marker(region: &str) -> Vec<u8> {
        format!("node-bootstrap/{region}").into_bytes()
    }

    pub fn bootstrap_applied(
        nodes: &BTreeMap<String, (NodeAssignment, OperatorFields)>,
        entry: Option<&KeyValue>,
    ) -> Result<bool, RegistryError> {
        let Some(entry) = entry else {
            return Ok(false);
        };
        if entry.value != serde_json::to_vec(nodes)? {
            return Err(RegistryError::BootstrapConflict);
        }
        Ok(true)
    }

    /// Registers a session or takes over the observed generation with a fresh lease.
    /// A retry returns its original generation after expiry or later takeovers.
    /// Recovery after expiry uses a new ID and the current generation.
    pub async fn register(
        &self,
        assignment: &NodeAssignment,
        request: &RegistrationRequest,
    ) -> Result<u64, RegistryError> {
        self.register_fenced(assignment, request, &[]).await
    }

    pub(crate) async fn register_fenced(
        &self,
        assignment: &NodeAssignment,
        request: &RegistrationRequest,
        authorization: &[Compare],
    ) -> Result<u64, RegistryError> {
        let keys = self.assignment_keys(assignment)?;
        let inventory = request.inventory.to_json()?;
        let result_key = keys.registration_result(assignment, request.request_id);
        let mut fingerprint = Sha256::new();
        fingerprint.update(serde_json::to_vec(&(
            request.expected_generation,
            &request.agent,
        ))?);
        fingerprint.update(Sha256::digest(&inventory));
        let fingerprint = fingerprint.finalize().into();
        loop {
            let (mut node, compare) = self.load_assignment(assignment, &keys).await?;
            if let Some(entry) = self.store.get(&result_key).await? {
                let result: RegistrationResult = serde_json::from_slice(&entry.value)?;
                if result.fingerprint == fingerprint {
                    if !authorization.is_empty()
                        && !self
                            .store
                            .txn(with_authorization(compare, authorization), vec![], vec![])
                            .await?
                            .succeeded
                    {
                        return Err(RegistryError::AuthorizationChanged);
                    }
                    return Ok(result.generation);
                }
                return Err(RegistryError::RegistrationConflict);
            }
            let current = node.registration.as_ref().map_or(0, |r| r.agent.generation);
            if request.expected_generation != current {
                // Retirement can remove the results after the node read above.
                if self.is_retired(assignment).await? {
                    return Err(RegistryError::Retired);
                }
                return Err(RegistryError::StaleGeneration { current });
            }
            let generation = current
                .checked_add(1)
                .ok_or(RegistryError::GenerationExhausted)?;
            let registered_at_unix_s = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            node.registration = Some(StoredRegistration {
                agent: AgentRegistration {
                    fields: request.agent.clone(),
                    generation,
                    registered_at_unix_s,
                },
                // Reserve the longest JSON representation before granting a lease.
                lease: LeaseId::MAX,
            });
            let result_value = serde_json::to_vec(&RegistrationResult {
                fingerprint,
                generation,
            })?;
            let bytes = keys.registration_command_bytes(
                serde_json::to_vec(&node)?.len(),
                inventory.len(),
                result_key.len(),
                result_value.len(),
            );
            let limit = self.store.max_command_bytes();
            if bytes > limit {
                return Err(RegistryError::RegistrationTooLarge { bytes, limit });
            }

            let lease = self.store.lease_grant(self.lease_ttl_s).await?;
            node.registration
                .as_mut()
                .expect("registration prepared")
                .lease = lease;
            let result = self
                .store
                .txn(
                    {
                        let mut compares = with_authorization(compare, authorization);
                        compares.push(Compare::Missing(result_key.clone()));
                        compares
                    },
                    vec![
                        keys.put_node(&node)?,
                        Op::Put {
                            key: keys.alive.clone(),
                            value: generation.to_be_bytes().to_vec(),
                            lease: Some(lease),
                        },
                        keys.put_inventory(inventory.clone(), lease),
                        Op::Put {
                            key: result_key.clone(),
                            value: result_value,
                            lease: None,
                        },
                    ],
                    vec![],
                )
                .await
                .map_err(lease_error)?;
            if result.succeeded {
                return Ok(generation);
            }
            // The failed comparison proves no keys attached to this lease. With an
            // ambiguous commit outcome, the lease is left to expire on its own.
            let _ = self.store.lease_revoke(lease).await;
            if !authorization.is_empty() {
                return Err(RegistryError::AuthorizationChanged);
            }
        }
    }

    pub async fn renew(
        &self,
        assignment: &NodeAssignment,
        generation: u64,
    ) -> Result<u32, RegistryError> {
        self.renew_fenced(assignment, generation, &[]).await
    }

    pub(crate) async fn renew_fenced(
        &self,
        assignment: &NodeAssignment,
        generation: u64,
        authorization: &[Compare],
    ) -> Result<u32, RegistryError> {
        let keys = self.assignment_keys(assignment)?;
        loop {
            let (lease, compare) = self.load_session(assignment, &keys, generation).await?;
            let compare = if authorization.is_empty() {
                compare
            } else {
                Compare::All(with_authorization(compare, authorization))
            };
            if let Some(ttl_s) = self
                .store
                .lease_keepalive_if(lease, compare)
                .await
                .map_err(lease_error)?
            {
                return Ok(ttl_s);
            }
            if !authorization.is_empty() {
                return Err(RegistryError::AuthorizationChanged);
            }
        }
    }

    pub async fn publish_inventory(
        &self,
        assignment: &NodeAssignment,
        generation: u64,
        inventory: &Inventory,
    ) -> Result<(), RegistryError> {
        self.publish_inventory_fenced(assignment, generation, inventory, &[])
            .await
    }

    pub(crate) async fn publish_inventory_fenced(
        &self,
        assignment: &NodeAssignment,
        generation: u64,
        inventory: &Inventory,
        authorization: &[Compare],
    ) -> Result<(), RegistryError> {
        let keys = self.assignment_keys(assignment)?;
        let bytes = inventory.to_json()?;
        loop {
            let (lease, compare) = self.load_session(assignment, &keys, generation).await?;
            let result = self
                .store
                .txn(
                    with_authorization(compare, authorization),
                    vec![keys.put_inventory(bytes.clone(), lease)],
                    vec![],
                )
                .await
                .map_err(lease_error)?;
            if result.succeeded {
                return Ok(());
            }
            if !authorization.is_empty() {
                return Err(RegistryError::AuthorizationChanged);
            }
        }
    }

    pub fn lease_ttl_s(&self) -> u32 {
        self.lease_ttl_s
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    pub async fn record(&self, node_id: &str) -> Result<NodeRecord, RegistryError> {
        let (node, _) = self.load_node(&NodeKeys::new(node_id)?).await?;
        Ok(node.into_record())
    }

    pub(crate) async fn assignment_fences(
        &self,
        assignment: &NodeAssignment,
    ) -> Result<Vec<Compare>, RegistryError> {
        let keys = self.assignment_keys(assignment)?;
        let (_, record) = self.load_assignment(assignment, &keys).await?;
        if self.credential_revoked(assignment).await? {
            return Err(RegistryError::Retired);
        }
        Ok(vec![
            record,
            Compare::Missing(revocation_key(assignment)),
            Compare::Missing(self.retirement_key(assignment.assignment_id())),
        ])
    }

    pub(crate) async fn command_fences(
        &self,
        caller: &NodeAssignment,
        target: &NodeAssignment,
        target_generation: u64,
        compute: bool,
    ) -> Result<(Vec<Role>, Vec<Compare>), RegistryError> {
        let caller_keys = self.assignment_keys(caller)?;
        let (caller, caller_record) = self.load_assignment(caller, &caller_keys).await?;
        if !caller.operator.roles.contains(&Role::Control) {
            return Err(RegistryError::AuthorizationChanged);
        }
        let target_keys = self.assignment_keys(target)?;
        let (target, target_record) = self.load_assignment(target, &target_keys).await?;
        if target
            .registration
            .as_ref()
            .map(|registration| registration.agent.generation)
            != Some(target_generation)
        {
            return Err(RegistryError::AuthorizationChanged);
        }
        if compute && !target.operator.roles.contains(&Role::Compute) {
            return Err(RegistryError::AuthorizationChanged);
        }
        Ok((
            target.operator.roles,
            vec![
                caller_record,
                target_record,
                Compare::Missing(revocation_key(&caller.assignment)),
                Compare::Missing(revocation_key(&target.assignment)),
                Compare::Missing(self.retirement_key(caller.assignment.assignment_id())),
                Compare::Missing(self.retirement_key(target.assignment.assignment_id())),
                Compare::Value(target_keys.alive, target_generation.to_be_bytes().to_vec()),
            ],
        ))
    }

    pub(crate) async fn check_command_fences(
        &self,
        compares: Vec<Compare>,
    ) -> Result<Option<cv_meta::Revision>, RegistryError> {
        let result = self.store.txn(compares, vec![], vec![]).await?;
        Ok(result.succeeded.then_some(result.revision))
    }

    /// Obtain comparisons for a current leased, role-qualified session.
    pub async fn session_compares(
        &self,
        node_id: &str,
        generation: u64,
        role: Role,
    ) -> Result<Vec<Compare>, RegistryError> {
        let (status, fences) = self
            .get_fenced(node_id)
            .await?
            .ok_or(RegistryError::NotAdmitted)?;
        let agent = status.record.agent.ok_or(RegistryError::NotRegistered)?;
        if agent.generation != generation || generation == 0 {
            return Err(RegistryError::StaleGeneration {
                current: agent.generation,
            });
        }
        if !status.alive {
            return Err(RegistryError::LeaseExpired);
        }
        if !status.record.operator.roles.contains(&role) {
            return Err(RegistryError::AuthorizationChanged);
        }
        let mut compares = vec![
            fences[0].clone(),
            fences[1].clone(),
            Compare::Missing(revocation_key(&status.record.assignment)),
        ];
        // Include the inventory fence when its contents affect placement in the caller.
        if role == Role::Compute {
            compares.push(fences[2].clone());
        }
        if !self
            .store
            .txn(compares.clone(), vec![], vec![])
            .await?
            .succeeded
        {
            return Err(RegistryError::AuthorizationChanged);
        }
        Ok(compares)
    }

    pub(crate) async fn is_live_session(
        &self,
        assignment: &NodeAssignment,
        generation: u64,
        authorization: &[Compare],
    ) -> Result<bool, RegistryError> {
        let keys = self.assignment_keys(assignment)?;
        let (_, compare) = self.load_session(assignment, &keys, generation).await?;
        let mut compares = with_authorization(compare, authorization);
        compares.push(Compare::Value(
            keys.alive,
            generation.to_be_bytes().to_vec(),
        ));
        Ok(self.store.txn(compares, vec![], vec![]).await?.succeeded)
    }

    /// Check the current compute role and leased session in the same committed
    /// view as the attachment and restore fences from this regional store.
    pub async fn check_workload_session(
        &self,
        assignment: &NodeAssignment,
        generation: u64,
        fences: &[Compare],
    ) -> Result<bool, RegistryError> {
        let keys = self.assignment_keys(assignment)?;
        let (node, compare) = self.load_assignment(assignment, &keys).await?;
        if !node.operator.roles.contains(&Role::Compute)
            || node.registration.as_ref().map(|r| r.agent.generation) != Some(generation)
        {
            return Ok(false);
        }
        let mut compares = fences.to_vec();
        compares.extend([
            compare,
            Compare::Missing(revocation_key(assignment)),
            Compare::Value(keys.alive, generation.to_be_bytes().to_vec()),
        ]);
        Ok(self.store.txn(compares, vec![], vec![]).await?.succeeded)
    }

    /// Apply an operator-owned underlay profile. Leased inventory still has to
    /// match the updated profile before the node can be selected for placement.
    pub async fn set_underlay(
        &self,
        node_id: &str,
        underlay: Option<crate::UnderlayConfig>,
    ) -> Result<(), RegistryError> {
        if underlay.as_ref().is_some_and(|config| !config.valid()) {
            return Err(RegistryError::InvalidUnderlay);
        }
        self.update_operator(node_id, &[], |operator| {
            operator.underlay.clone_from(&underlay)
        })
        .await
    }

    /// Updates roles from trusted operator configuration.
    pub async fn set_roles(&self, node_id: &str, roles: Vec<Role>) -> Result<(), RegistryError> {
        self.update_operator(node_id, &[], |operator| operator.roles.clone_from(&roles))
            .await
    }

    pub async fn cordon(&self, node_id: &str) -> Result<(), RegistryError> {
        self.cordon_fenced(node_id, &[]).await
    }

    pub async fn cordon_fenced(
        &self,
        node_id: &str,
        authorization: &[Compare],
    ) -> Result<(), RegistryError> {
        self.update_operator(node_id, authorization, |operator| {
            operator.schedulable = false
        })
        .await
    }

    pub async fn drain(&self, node_id: &str) -> Result<(), RegistryError> {
        self.drain_fenced(node_id, &[]).await
    }

    pub async fn drain_fenced(
        &self,
        node_id: &str,
        authorization: &[Compare],
    ) -> Result<(), RegistryError> {
        self.update_operator(node_id, authorization, |operator| {
            operator.drain = DrainState::Requested
        })
        .await
    }

    /// Retires the original node-name assignment used by fabric credentials
    /// issued before assignment UUIDs. A replacement always needs its own UUID.
    pub async fn delete_legacy_fenced(
        &self,
        node_id: &str,
        authorization: &[Compare],
    ) -> Result<(), RegistryError> {
        let assignment = NodeAssignment::legacy(&self.region, node_id)?;
        self.delete_fenced(node_id, assignment.assignment_id(), authorization)
            .await
    }

    /// Writes operator-approved placement settings through the registry.
    /// The calling control service supplies operator authorization.
    pub async fn configure_placement(
        &self,
        node_id: &str,
        placement: PlacementConfig,
    ) -> Result<(), RegistryError> {
        if !valid_id(&placement.failure_domain)
            || placement.vcpu_per_thread == Some(0)
            || placement
                .nvme_port
                .is_some_and(|port| port.id == 0 || !(1..=128).contains(&port.ana_groups))
            || placement.pools.keys().any(|pool| !valid_id(pool))
        {
            return Err(RegistryError::InvalidPlacement);
        }
        let keys = NodeKeys::new(node_id)?;
        let result = self
            .update_node(&keys, &[], |node| node.placement = Some(placement.clone()))
            .await;
        if matches!(result, Err(RegistryError::NotAdmitted))
            && self.store.get(&keys.legacy_retired).await?.is_some()
        {
            return Err(RegistryError::Retired);
        }
        result
    }

    /// Commits retirement, the PKI fence and node removal at the same revision.
    /// Replays for the same node and retired UUID return the original success.
    pub async fn delete(&self, node_id: &str, assignment_id: Uuid) -> Result<(), RegistryError> {
        self.delete_fenced(node_id, assignment_id, &[]).await
    }

    pub async fn delete_fenced(
        &self,
        node_id: &str,
        assignment_id: Uuid,
        authorization: &[Compare],
    ) -> Result<(), RegistryError> {
        let keys = NodeKeys::new(node_id)?;
        let retirement = self.retirement_key(assignment_id);
        if assignment_id == NodeAssignment::legacy(&self.region, node_id)?.assignment_id()
            && self
                .replay_retirement(&keys.legacy_retired, node_id, assignment_id)
                .await?
        {
            return Ok(());
        }
        loop {
            let current = self.read_node(&keys).await?;
            // Read the UUID fence after the node. A committed deletion can be
            // replayed even when the node name has already been reassigned.
            if self
                .replay_retirement(&retirement, node_id, assignment_id)
                .await?
            {
                return Ok(());
            }
            let (node, compare) = current.ok_or(RegistryError::NotAdmitted)?;
            if node.assignment.assignment_id() != assignment_id {
                return Err(RegistryError::AssignmentMismatch);
            }
            if let Some(issuer) = &self.issuer_retirement {
                if !issuer
                    .fenced(&node.assignment)
                    .await
                    .map_err(RegistryError::IssuerUnavailable)?
                {
                    return Err(RegistryError::IssuerNotFenced);
                }
            }
            let mut ops = match &self.pki {
                Some(pki) => pki
                    .revocation_ops(&node.assignment)
                    .map_err(RegistryError::PkiRevocation)?,
                None => Vec::new(),
            };
            if node.assignment.is_legacy() {
                ops.push(Op::Put {
                    key: keys.legacy_retired.clone(),
                    value: serde_json::to_vec(&node.assignment)?,
                    lease: None,
                });
            }
            ops.extend([
                Op::Put {
                    key: revocation_key(&node.assignment),
                    value: vec![],
                    lease: None,
                },
                Op::Put {
                    key: retirement.clone(),
                    value: serde_json::to_vec(&node.assignment)?,
                    lease: None,
                },
                Op::Delete {
                    key: keys.node.clone(),
                },
                Op::DeletePrefix {
                    prefix: keys.children.clone(),
                },
                Op::DeletePrefix {
                    prefix: keys.registration_results.clone(),
                },
            ]);
            let mut compares = vec![compare, Compare::Missing(retirement.clone())];
            compares.extend_from_slice(authorization);
            if self.store.txn(compares, ops, vec![]).await?.succeeded {
                return Ok(());
            }
            if !authorization.is_empty() {
                return if self
                    .replay_retirement(&retirement, node_id, assignment_id)
                    .await?
                {
                    Ok(())
                } else {
                    Err(RegistryError::AuthorizationChanged)
                };
            }
        }
    }

    pub(crate) async fn credential_revoked(
        &self,
        assignment: &NodeAssignment,
    ) -> Result<bool, RegistryError> {
        Ok(AssignmentRevocations::is_revoked(self.store.as_ref(), assignment).await?)
    }

    /// Checks the durable fence for the given assignment.
    pub async fn is_retired(&self, assignment: &NodeAssignment) -> Result<bool, RegistryError> {
        let keys = self.assignment_keys(assignment)?;
        if self
            .is_assignment_retired(assignment.assignment_id())
            .await?
        {
            return Ok(true);
        }
        if assignment.is_legacy() {
            return self
                .replay_retirement(
                    &keys.legacy_retired,
                    assignment.node_id(),
                    assignment.assignment_id(),
                )
                .await;
        }
        Ok(false)
    }

    async fn replay_retirement(
        &self,
        key: &[u8],
        node_id: &str,
        assignment_id: Uuid,
    ) -> Result<bool, RegistryError> {
        let Some(entry) = self.store.get(key).await? else {
            return Ok(false);
        };
        let retired: NodeAssignment = serde_json::from_slice(&entry.value)?;
        if retired.node_id() != node_id
            || retired.region() != self.region
            || retired.assignment_id() != assignment_id
        {
            return Err(RegistryError::AssignmentMismatch);
        }
        Ok(true)
    }

    /// Check the regional retirement fence for a certificate's signed assignment UUID.
    pub async fn is_assignment_retired(&self, assignment_id: Uuid) -> Result<bool, RegistryError> {
        Ok(self
            .store
            .get(&self.retirement_key(assignment_id))
            .await?
            .is_some())
    }

    fn retirement_key(&self, assignment_id: Uuid) -> Vec<u8> {
        format!("node-assignments-retired/{}/{assignment_id}", self.region).into_bytes()
    }

    pub async fn get(&self, node_id: &str) -> Result<Option<NodeStatus>, RegistryError> {
        Ok(self.get_fenced(node_id).await?.map(|(status, _)| status))
    }

    /// Read a node and pin the registry record, lease marker and inventory used
    /// by a service to admit new work.
    pub async fn get_fenced(
        &self,
        node_id: &str,
    ) -> Result<Option<(NodeStatus, [Compare; 3])>, RegistryError> {
        let keys = NodeKeys::new(node_id)?;
        loop {
            let (children, revision) = self.store.range(&keys.children, usize::MAX).await?;
            let Some(entry) = self.store.get(&keys.node).await? else {
                return Ok(None);
            };
            if entry.mod_revision > revision {
                // The record moved after the children snapshot. Read a new snapshot.
                continue;
            }
            let node = self.decode_node(&entry)?;
            let alive = children.iter().find(|entry| entry.key == keys.alive);
            let inventory = children.iter().find(|entry| entry.key == keys.inventory);
            let fences = [
                Compare::ModRevision(keys.node, entry.mod_revision),
                Compare::ModRevision(keys.alive, alive.map_or(0, |entry| entry.mod_revision)),
                Compare::ModRevision(
                    keys.inventory,
                    inventory.map_or(0, |entry| entry.mod_revision),
                ),
            ];
            return Ok(Some((node.into_status(alive, inventory)?, fences)));
        }
    }

    /// A live registration with leased inventory and its transaction fences.
    /// Existing work can reconcile on a cordoned or draining node.
    pub async fn registered_node(
        &self,
        node_id: &str,
    ) -> Result<Option<PlacementNode>, RegistryError> {
        Ok(self
            .get_fenced(node_id)
            .await?
            .filter(|(status, _)| status.alive && status.inventory.is_some())
            .map(|(status, compares)| PlacementNode {
                status,
                compares: compares.into(),
            }))
    }

    /// Follow registry records and their leased registration state.
    pub async fn watch_nodes(store: &S, from: Revision) -> Result<WatchStream, MetaError> {
        store.watch(NODES.as_bytes(), from).await
    }

    pub async fn list(&self) -> Result<Vec<NodeStatus>, RegistryError> {
        let (records, children) = self.node_entries().await?;
        records
            .iter()
            .map(|entry| {
                let node = self.decode_node(entry)?;
                let keys = NodeKeys::new(node.assignment.node_id())?;
                node.into_status(children.get(&keys.alive), children.get(&keys.inventory))
            })
            .collect()
    }

    /// Selects live, eligible nodes from one registry snapshot. The caller
    /// commits the fences for every node it uses before dispatching any work.
    pub async fn placement_snapshot(
        &self,
        zone: &str,
    ) -> Result<Vec<PlacementNode>, RegistryError> {
        if !valid_id(zone) {
            return Err(RegistryError::InvalidZone);
        }
        let (records, children) = self.node_entries().await?;
        let mut candidates = Vec::new();
        for entry in records {
            let node: StoredNode = serde_json::from_slice(&entry.value)?;
            if node.assignment.region() != self.region || node.operator.zone != zone {
                continue;
            }
            let keys = NodeKeys::new(node.assignment.node_id())?;
            let (Some(alive), Some(inventory)) =
                (children.get(&keys.alive), children.get(&keys.inventory))
            else {
                continue;
            };
            let status = node.into_status(Some(alive), Some(inventory))?;
            if status
                .record
                .operator
                .roles
                .iter()
                .any(|role| status.placement_eligible(*role))
            {
                let compares = [&entry, alive, inventory]
                    .map(|entry| Compare::ModRevision(entry.key.clone(), entry.mod_revision))
                    .into();
                candidates.push(PlacementNode { status, compares });
            }
        }
        Ok(candidates)
    }

    async fn node_entries(
        &self,
    ) -> Result<(Vec<KeyValue>, BTreeMap<Vec<u8>, KeyValue>), RegistryError> {
        let (entries, _) = self.store.range(NODES.as_bytes(), usize::MAX).await?;
        let mut records = Vec::new();
        let mut children = BTreeMap::new();
        for entry in entries {
            if entry.key[NODES.len()..].contains(&b'/') {
                children.insert(entry.key.clone(), entry);
            } else {
                records.push(entry);
            }
        }
        Ok((records, children))
    }

    fn assignment_keys(&self, assignment: &NodeAssignment) -> Result<NodeKeys, RegistryError> {
        if assignment.region() != self.region {
            return Err(RegistryError::WrongRegion);
        }
        NodeKeys::new(assignment.node_id())
    }

    fn decode_node(&self, entry: &KeyValue) -> Result<StoredNode, RegistryError> {
        let node: StoredNode = serde_json::from_slice(&entry.value)?;
        if node.assignment.region() != self.region {
            return Err(RegistryError::WrongRegion);
        }
        Ok(node)
    }

    async fn read_node(
        &self,
        keys: &NodeKeys,
    ) -> Result<Option<(StoredNode, Compare)>, RegistryError> {
        let Some(entry) = self.store.get(&keys.node).await? else {
            return Ok(None);
        };
        let node = self.decode_node(&entry)?;
        Ok(Some((
            node,
            Compare::ModRevision(entry.key, entry.mod_revision),
        )))
    }

    async fn load_node(&self, keys: &NodeKeys) -> Result<(StoredNode, Compare), RegistryError> {
        if let Some(loaded) = self.read_node(keys).await? {
            return Ok(loaded);
        }
        if self.store.get(&keys.legacy_retired).await?.is_some() {
            return Err(RegistryError::Retired);
        }
        Err(RegistryError::NotAdmitted)
    }

    async fn load_assignment(
        &self,
        assignment: &NodeAssignment,
        keys: &NodeKeys,
    ) -> Result<(StoredNode, Compare), RegistryError> {
        if let Some(loaded) = self.read_node(keys).await? {
            if loaded.0.assignment == *assignment {
                return Ok(loaded);
            }
        }
        if self.is_retired(assignment).await? {
            return Err(RegistryError::Retired);
        }
        Err(RegistryError::NotAdmitted)
    }

    async fn load_session(
        &self,
        assignment: &NodeAssignment,
        keys: &NodeKeys,
        generation: u64,
    ) -> Result<(LeaseId, Compare), RegistryError> {
        let (node, compare) = self.load_assignment(assignment, keys).await?;
        let registration = node.registration.ok_or(RegistryError::NotRegistered)?;
        let current = registration.agent.generation;
        if generation != current {
            return Err(RegistryError::StaleGeneration { current });
        }
        Ok((registration.lease, compare))
    }

    async fn update_operator(
        &self,
        node_id: &str,
        authorization: &[Compare],
        update: impl Fn(&mut OperatorFields),
    ) -> Result<(), RegistryError> {
        let keys = NodeKeys::new(node_id)?;
        self.update_node(&keys, authorization, |node| update(&mut node.operator))
            .await
    }

    async fn update_node(
        &self,
        keys: &NodeKeys,
        authorization: &[Compare],
        update: impl Fn(&mut StoredNode),
    ) -> Result<(), RegistryError> {
        loop {
            let (mut node, compare) = self
                .read_node(keys)
                .await?
                .ok_or(RegistryError::NotAdmitted)?;
            update(&mut node);
            let result = self
                .store
                .txn(
                    with_authorization(compare, authorization),
                    vec![keys.put_node(&node)?],
                    vec![],
                )
                .await?;
            if result.succeeded {
                return Ok(());
            }
            if !authorization.is_empty() {
                return Err(RegistryError::AuthorizationChanged);
            }
        }
    }
}

fn with_authorization(compare: Compare, authorization: &[Compare]) -> Vec<Compare> {
    let mut compares = authorization.to_vec();
    compares.push(compare);
    compares
}

#[derive(Deserialize, Serialize)]
struct StoredNode {
    assignment: NodeAssignment,
    operator: OperatorFields,
    registration: Option<StoredRegistration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    placement: Option<PlacementConfig>,
}

impl StoredNode {
    fn into_record(self) -> NodeRecord {
        NodeRecord {
            assignment: self.assignment,
            operator: self.operator,
            agent: self.registration.map(|registration| registration.agent),
        }
    }

    fn into_status(
        self,
        alive: Option<&KeyValue>,
        inventory: Option<&KeyValue>,
    ) -> Result<NodeStatus, RegistryError> {
        let lease = self.registration.as_ref().and_then(|session| {
            alive
                .filter(|entry| {
                    entry.lease == Some(session.lease)
                        && entry.value == session.agent.generation.to_be_bytes()
                })
                .map(|_| session.lease)
        });
        let inventory = inventory
            .filter(|entry| lease.is_some() && entry.lease == lease)
            .map(|entry| serde_json::from_slice(&entry.value))
            .transpose()?;
        Ok(NodeStatus {
            record: NodeRecord {
                assignment: self.assignment,
                operator: self.operator,
                agent: self.registration.map(|session| session.agent),
            },
            alive: lease.is_some(),
            inventory,
            placement: self.placement,
        })
    }
}

#[derive(Deserialize, Serialize)]
struct StoredRegistration {
    agent: AgentRegistration,
    lease: LeaseId,
}

#[derive(Deserialize, Serialize)]
struct RegistrationResult {
    fingerprint: [u8; 32],
    generation: u64,
}

struct NodeKeys {
    node: Vec<u8>,
    children: Vec<u8>,
    alive: Vec<u8>,
    inventory: Vec<u8>,
    registration_results: Vec<u8>,
    legacy_retired: Vec<u8>,
}

impl NodeKeys {
    fn new(node_id: &str) -> Result<Self, RegistryError> {
        validate_node_id(node_id)?;
        let node = format!("{NODES}{node_id}");
        Ok(Self {
            children: format!("{node}/").into_bytes(),
            alive: format!("{node}/alive").into_bytes(),
            inventory: format!("{node}/inventory").into_bytes(),
            registration_results: format!("node-registrations/{node_id}/").into_bytes(),
            legacy_retired: format!("nodes-retired/{node_id}").into_bytes(),
            node: node.into_bytes(),
        })
    }

    fn registration_result(&self, assignment: &NodeAssignment, request_id: Uuid) -> Vec<u8> {
        let mut key = self.registration_results.clone();
        if !assignment.is_legacy() {
            key.extend_from_slice(
                assignment
                    .assignment_id()
                    .hyphenated()
                    .encode_lower(&mut Uuid::encode_buffer())
                    .as_bytes(),
            );
            key.push(b'/');
        }
        key.extend_from_slice(
            request_id
                .hyphenated()
                .encode_lower(&mut Uuid::encode_buffer())
                .as_bytes(),
        );
        key
    }

    fn registration_command_bytes(
        &self,
        node_value: usize,
        inventory_value: usize,
        result_key: usize,
        result_value: usize,
    ) -> usize {
        // The transaction compares both the node and result keys before writing them.
        2 * (self.node.len() + result_key)
            + self.alive.len()
            + self.inventory.len()
            + node_value
            + size_of::<u64>()
            + inventory_value
            + result_value
            + REGISTRATION_COMMAND_MARGIN
    }

    fn put_node(&self, node: &StoredNode) -> Result<Op, RegistryError> {
        Ok(Op::Put {
            key: self.node.clone(),
            value: serde_json::to_vec(node)?,
            lease: None,
        })
    }

    fn put_inventory(&self, value: Vec<u8>, lease: LeaseId) -> Op {
        Op::Put {
            key: self.inventory.clone(),
            value,
            lease: Some(lease),
        }
    }
}

fn lease_error(error: MetaError) -> RegistryError {
    match error {
        MetaError::LeaseNotFound(_) => RegistryError::LeaseExpired,
        other => other.into(),
    }
}
