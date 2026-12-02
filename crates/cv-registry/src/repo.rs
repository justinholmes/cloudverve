use std::{
    collections::BTreeMap,
    error::Error,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use cv_iam::resource::valid_id;
use cv_meta::{Compare, KeyValue, LeaseId, MetaError, MetaStore, Op};
use cv_node_inventory::Inventory;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::model::{
    validate_node_id, AgentRegistration, DrainState, NodeAssignment, NodeRecord, NodeStatus,
    OperatorFields, RegistrationRequest, Role,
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
    #[error("invalid zone ID")]
    InvalidZone,
    #[error("lease TTL must be between 1 and 3600 seconds")]
    InvalidLeaseTtl,
    #[error("the node assignment belongs to a different region")]
    WrongRegion,
    #[error("node is already admitted")]
    AlreadyAdmitted,
    #[error("node is not admitted")]
    NotAdmitted,
    #[error("node assignment is retired")]
    Retired,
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
    #[error("registry authorization or node record changed")]
    AuthorizationChanged,
    #[error("system clock is before the Unix epoch")]
    Clock(#[from] std::time::SystemTimeError),
    #[error("invalid inventory: {0}")]
    Inventory(#[from] cv_node_inventory::Error),
    #[error("registry record encoding failed: {0}")]
    Encoding(#[from] serde_json::Error),
    #[error("could not prepare node credential revocation")]
    PkiRevocation(#[source] Box<dyn Error + Send + Sync>),
    #[error(transparent)]
    Store(#[from] MetaError),
}

/// Plans durable deny-list writes for all credentials issued to an assignment.
pub trait PkiRevocation: Send + Sync {
    /// Return writes to the PKI-owned keys in the same MetaStore. Planning must be
    /// side-effect free and safe to repeat. Credential checks must consult the
    /// committed fence on every use, including on existing fabric connections.
    fn revocation_ops(
        &self,
        assignment: &NodeAssignment,
    ) -> Result<Vec<Op>, Box<dyn Error + Send + Sync>>;
}

/// Durable deny-list for the regional assignment, shared by its credentials.
pub struct AssignmentRevocations;

impl PkiRevocation for AssignmentRevocations {
    fn revocation_ops(
        &self,
        assignment: &NodeAssignment,
    ) -> Result<Vec<Op>, Box<dyn Error + Send + Sync>> {
        Ok(vec![Op::Put {
            key: revocation_key(assignment),
            value: vec![],
            lease: None,
        }])
    }
}

fn revocation_key(assignment: &NodeAssignment) -> Vec<u8> {
    format!(
        "pki/node-revocations/{}/{}",
        assignment.region(),
        assignment.node_id()
    )
    .into_bytes()
}

impl AssignmentRevocations {
    pub async fn is_revoked<S: MetaStore + ?Sized>(
        store: &S,
        assignment: &NodeAssignment,
    ) -> Result<bool, MetaError> {
        Ok(store.get(&revocation_key(assignment)).await?.is_some())
    }
}

/// Internal repository for one region. The calling service authorizes operator
/// operations and supplies authenticated assignments for agent operations.
pub struct RegistryRepo<S: MetaStore + ?Sized> {
    store: Arc<S>,
    region: String,
    lease_ttl_s: u32,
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
        })
    }

    pub fn with_lease_ttl(mut self, ttl_s: u32) -> Result<Self, RegistryError> {
        if !(1..=3600).contains(&ttl_s) {
            return Err(RegistryError::InvalidLeaseTtl);
        }
        self.lease_ttl_s = ttl_s;
        Ok(self)
    }

    pub async fn admit(
        &self,
        assignment: &NodeAssignment,
        operator: OperatorFields,
    ) -> Result<(), RegistryError> {
        let keys = self.assignment_keys(assignment)?;
        if !valid_id(&operator.zone) {
            return Err(RegistryError::InvalidZone);
        }
        let node = StoredNode {
            assignment: assignment.clone(),
            operator,
            registration: None,
        };
        let write = keys.put_node(&node)?;
        let result = self
            .store
            .txn(
                vec![
                    Compare::Missing(keys.node),
                    Compare::Missing(keys.retired.clone()),
                ],
                vec![write],
                vec![],
            )
            .await?;
        if result.succeeded {
            return Ok(());
        }
        if self.store.get(&keys.retired).await?.is_some() {
            return Err(RegistryError::Retired);
        }
        Err(RegistryError::AlreadyAdmitted)
    }

    /// Registers a session or takes over the observed generation with a fresh lease.
    /// A retry returns its original generation after expiry or later takeovers.
    /// Recovery after expiry uses a new ID and the current generation.
    pub async fn register(
        &self,
        assignment: &NodeAssignment,
        request: &RegistrationRequest,
    ) -> Result<u64, RegistryError> {
        let keys = self.assignment_keys(assignment)?;
        let inventory = request.inventory.to_json()?;
        let result_key = keys.registration_result(request.request_id);
        let mut fingerprint = Sha256::new();
        fingerprint.update(serde_json::to_vec(&(
            request.expected_generation,
            &request.agent,
        ))?);
        fingerprint.update(Sha256::digest(&inventory));
        let fingerprint = fingerprint.finalize().into();
        loop {
            let (mut node, compare) = self.load_node(&keys).await?;
            if let Some(entry) = self.store.get(&result_key).await? {
                let result: RegistrationResult = serde_json::from_slice(&entry.value)?;
                if result.fingerprint == fingerprint {
                    return Ok(result.generation);
                }
                return Err(RegistryError::RegistrationConflict);
            }
            let current = node.registration.as_ref().map_or(0, |r| r.agent.generation);
            if request.expected_generation != current {
                // Retirement can remove the results after the node read above.
                if self.store.get(&keys.retired).await?.is_some() {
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
                    vec![compare, Compare::Missing(result_key.clone())],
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
        }
    }

    pub async fn renew(
        &self,
        assignment: &NodeAssignment,
        generation: u64,
    ) -> Result<u32, RegistryError> {
        let keys = self.assignment_keys(assignment)?;
        loop {
            let (lease, compare) = self.load_session(&keys, generation).await?;
            if let Some(ttl_s) = self
                .store
                .lease_keepalive_if(lease, compare)
                .await
                .map_err(lease_error)?
            {
                return Ok(ttl_s);
            }
        }
    }

    pub async fn publish_inventory(
        &self,
        assignment: &NodeAssignment,
        generation: u64,
        inventory: &Inventory,
    ) -> Result<(), RegistryError> {
        let keys = self.assignment_keys(assignment)?;
        let bytes = inventory.to_json()?;
        loop {
            let (lease, compare) = self.load_session(&keys, generation).await?;
            let result = self
                .store
                .txn(
                    vec![compare],
                    vec![keys.put_inventory(bytes.clone(), lease)],
                    vec![],
                )
                .await
                .map_err(lease_error)?;
            if result.succeeded {
                return Ok(());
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

    /// A diagnostic command requires the current control assignment and the
    /// target's live registration. Check both in one committed view.
    pub(crate) async fn command_roles(
        &self,
        caller: &str,
        target: &NodeAssignment,
        target_generation: u64,
    ) -> Result<Option<Vec<Role>>, RegistryError> {
        let (caller, caller_compare) = self.load_node(&NodeKeys::new(caller)?).await?;
        if !caller.operator.roles.contains(&Role::Control) {
            return Ok(None);
        }
        let keys = self.assignment_keys(target)?;
        let (target, target_compare) = self.load_node(&keys).await?;
        if target
            .registration
            .as_ref()
            .map(|registration| registration.agent.generation)
            != Some(target_generation)
        {
            return Ok(None);
        }
        let result = self
            .store
            .txn(
                vec![
                    Compare::Missing(revocation_key(&caller.assignment)),
                    Compare::Missing(revocation_key(&target.assignment)),
                    caller_compare,
                    target_compare,
                    Compare::Value(keys.alive, target_generation.to_be_bytes().to_vec()),
                ],
                vec![],
                vec![],
            )
            .await?;
        Ok(result.succeeded.then_some(target.operator.roles))
    }

    pub(crate) async fn is_live_session(
        &self,
        assignment: &NodeAssignment,
        generation: u64,
    ) -> Result<bool, RegistryError> {
        let keys = self.assignment_keys(assignment)?;
        let (_, compare) = self.load_session(&keys, generation).await?;
        Ok(self
            .store
            .txn(
                vec![
                    compare,
                    Compare::Value(keys.alive, generation.to_be_bytes().to_vec()),
                ],
                vec![],
                vec![],
            )
            .await?
            .succeeded)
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

    /// Commits retirement, the PKI deny-list writes and removal of node keys and
    /// registration results at the same revision. Repeating deletion succeeds.
    pub async fn delete(
        &self,
        node_id: &str,
        pki: &dyn PkiRevocation,
    ) -> Result<(), RegistryError> {
        self.delete_fenced(node_id, pki, &[]).await
    }

    pub async fn delete_fenced(
        &self,
        node_id: &str,
        pki: &dyn PkiRevocation,
        authorization: &[Compare],
    ) -> Result<(), RegistryError> {
        let keys = NodeKeys::new(node_id)?;
        loop {
            let (node, compare) = match self.load_node(&keys).await {
                Ok(loaded) => loaded,
                Err(RegistryError::Retired) => return Ok(()),
                Err(error) => return Err(error),
            };
            let mut ops = pki
                .revocation_ops(&node.assignment)
                .map_err(RegistryError::PkiRevocation)?;
            ops.extend([
                Op::Put {
                    key: keys.retired.clone(),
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
            if self
                .store
                .txn(with_authorization(compare, authorization), ops, vec![])
                .await?
                .succeeded
            {
                return Ok(());
            }
            if !authorization.is_empty() {
                return Err(RegistryError::AuthorizationChanged);
            }
        }
    }

    pub(crate) async fn credential_revoked(
        &self,
        assignment: &NodeAssignment,
    ) -> Result<bool, RegistryError> {
        Ok(AssignmentRevocations::is_revoked(self.store.as_ref(), assignment).await?)
    }

    /// Checks the durable assignment fence for credential verification.
    pub async fn is_retired(&self, assignment: &NodeAssignment) -> Result<bool, RegistryError> {
        let keys = self.assignment_keys(assignment)?;
        Ok(self.store.get(&keys.retired).await?.is_some())
    }

    pub async fn get(&self, node_id: &str) -> Result<Option<NodeStatus>, RegistryError> {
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
            return node.into_status(alive, inventory).map(Some);
        }
    }

    pub async fn list(&self) -> Result<Vec<NodeStatus>, RegistryError> {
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
        records
            .iter()
            .map(|entry| {
                let node = self.decode_node(entry)?;
                let keys = NodeKeys::new(node.assignment.node_id())?;
                node.into_status(children.get(&keys.alive), children.get(&keys.inventory))
            })
            .collect()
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

    async fn load_node(&self, keys: &NodeKeys) -> Result<(StoredNode, Compare), RegistryError> {
        if let Some(entry) = self.store.get(&keys.node).await? {
            let node = self.decode_node(&entry)?;
            return Ok((node, Compare::ModRevision(entry.key, entry.mod_revision)));
        }
        if self.store.get(&keys.retired).await?.is_some() {
            return Err(RegistryError::Retired);
        }
        Err(RegistryError::NotAdmitted)
    }

    async fn load_session(
        &self,
        keys: &NodeKeys,
        generation: u64,
    ) -> Result<(LeaseId, Compare), RegistryError> {
        let (node, compare) = self.load_node(keys).await?;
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
        loop {
            let (mut node, compare) = self.load_node(&keys).await?;
            update(&mut node.operator);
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
    retired: Vec<u8>,
    registration_results: Vec<u8>,
}

impl NodeKeys {
    fn new(node_id: &str) -> Result<Self, RegistryError> {
        validate_node_id(node_id)?;
        let node = format!("{NODES}{node_id}");
        Ok(Self {
            children: format!("{node}/").into_bytes(),
            alive: format!("{node}/alive").into_bytes(),
            inventory: format!("{node}/inventory").into_bytes(),
            retired: format!("nodes-retired/{node_id}").into_bytes(),
            registration_results: format!("node-registrations/{node_id}/").into_bytes(),
            node: node.into_bytes(),
        })
    }

    fn registration_result(&self, request_id: Uuid) -> Vec<u8> {
        let mut key = self.registration_results.clone();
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
