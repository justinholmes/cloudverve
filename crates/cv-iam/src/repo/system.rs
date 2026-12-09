use std::collections::{BTreeMap, BTreeSet};

use crate::{
    resource::{valid_id, valid_uuid},
    Provenance,
};

use super::*;

const RESERVATION: &[u8] = b"/iam/system/reserved";
const BOOTSTRAP: &[u8] = b"/iam/system/bootstrap";
const CONTROL_ROLE: &str = "system.control";
const STORAGE_WORKER_ROLE: &str = "system.storage-worker";

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ComponentKind {
    NodeAgent,
    Control,
    StorageWorker,
    Registry,
    MetaClient,
    Compute,
    Kms,
    Secrets,
}

/// A regional trust domain and its component-specific issuing CA.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TrustIdentity {
    pub region: String,
    pub component: ComponentKind,
    pub issuer_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstanceIdentity {
    pub trust: TrustIdentity,
    pub node_id: String,
    pub instance_id: String,
    pub assignment_id: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub enum ServiceResource {
    #[serde(rename = "urn:cloudverve:registry")]
    Registry,
    #[serde(rename = "urn:cloudverve:node-agent")]
    NodeAgent,
    #[serde(rename = "urn:cloudverve:meta")]
    Meta,
    #[serde(rename = "urn:cloudverve:control")]
    Control,
}

impl ServiceResource {
    pub const ALL: [Self; 4] = [Self::Registry, Self::NodeAgent, Self::Meta, Self::Control];

    pub fn from_uri(uri: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|resource| resource.uri() == uri)
    }

    pub fn uri(self) -> &'static str {
        match self {
            Self::Registry => "urn:cloudverve:registry",
            Self::NodeAgent => "urn:cloudverve:node-agent",
            Self::Meta => "urn:cloudverve:meta",
            Self::Control => "urn:cloudverve:control",
        }
    }

    pub fn audience(self) -> &'static str {
        match self {
            Self::Registry => "cv:registry",
            Self::NodeAgent => "cv:node-agent",
            Self::Meta => "cv:meta",
            Self::Control => "cv:control",
        }
    }

    pub fn is_internal_audience(audience: &str) -> bool {
        Self::ALL
            .iter()
            .any(|resource| resource.audience() == audience)
    }
}

/// One decoded MetaStore action authorized for this registration.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum MetaAction {
    Forward,
    ReadIndex,
    Status,
    AddLearner,
    Promote,
    Remove,
    UpdateAddress,
}

/// Authority for a particular cluster, sender and decoded action.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MetaGrant {
    pub cluster: [u8; 32],
    pub sender: u64,
    pub action: MetaAction,
    #[serde(default)]
    pub members: BTreeSet<u64>,
    #[serde(default)]
    pub key_prefixes: BTreeSet<String>,
    #[serde(default)]
    pub manage_leases: bool,
    /// Require issuer-signed proof of distinct originating authority.
    #[serde(default)]
    pub relay: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstanceSpec {
    pub client_id: String,
    pub tls_client_auth_san_dns: String,
    pub identity: InstanceIdentity,
    pub resources: BTreeSet<ServiceResource>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub meta_grants: Vec<MetaGrant>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct InstanceRegistration {
    pub instance: InstanceSpec,
    pub account: String,
    pub account_uid: String,
    pub credential_epoch: u64,
    pub retired: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SystemControlSeed {
    pub account: String,
    pub instance: InstanceSpec,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SystemBootstrap {
    pub issuer: String,
    pub trust: BTreeSet<TrustIdentity>,
}

#[derive(Deserialize, Serialize)]
struct BootstrapRecord {
    #[serde(flatten)]
    settings: SystemBootstrap,
    control_seed: Option<ControlSeedDigest>,
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
struct ControlSeedDigest {
    registrations: [u8; 32],
    accounts: [u8; 32],
    grants: [u8; 32],
    full: [u8; 32],
}

fn seed_roles(instance: &InstanceSpec) -> Vec<&'static str> {
    let mut roles = Vec::new();
    let component = instance.identity.trust.component;
    if component == ComponentKind::Control
        && (instance.resources.contains(&ServiceResource::NodeAgent)
            || instance.resources.contains(&ServiceResource::Control))
    {
        roles.push(CONTROL_ROLE);
    }
    if component == ComponentKind::StorageWorker {
        roles.push(STORAGE_WORKER_ROLE);
    }
    if matches!(
        component,
        ComponentKind::Control | ComponentKind::Kms | ComponentKind::Secrets
    ) && instance.resources.contains(&ServiceResource::Control)
    {
        roles.push("system.iam-client");
        if component == ComponentKind::Secrets {
            roles.push("system.secrets-envelope");
        }
    }
    if component == ComponentKind::Registry && instance.resources.contains(&ServiceResource::Meta) {
        roles.push("system.registry");
    }
    roles
}

impl ControlSeedDigest {
    fn new(settings: &SystemBootstrap, controls: &[SystemControlSeed]) -> Result<Self> {
        Self::with_control_storage_grants(settings, controls, false)
    }

    fn with_control_storage_grants(
        settings: &SystemBootstrap,
        controls: &[SystemControlSeed],
        legacy: bool,
    ) -> Result<Self> {
        let mut controls: Vec<_> = controls.iter().collect();
        controls.sort_by_key(|seed| &seed.instance.client_id);
        let registrations = digest(
            &controls
                .iter()
                .map(|seed| &seed.instance)
                .collect::<Vec<_>>(),
        )?;
        let accounts = digest(
            &controls
                .iter()
                .map(|seed| &seed.account)
                .collect::<Vec<_>>(),
        )?;
        let roles: BTreeSet<_> = controls
            .iter()
            .flat_map(|seed| {
                seed_roles(&seed.instance)
                    .into_iter()
                    .map(|role| (role, &seed.account))
            })
            .collect();
        let grants = digest(&(
            SYSTEM_PROJECT_RESOURCE,
            roles
                .iter()
                .map(|(name, account)| {
                    let role = crate::role(name).expect("predefined system role");
                    let mut grants = role.grants.clone();
                    if legacy && *name == CONTROL_ROLE {
                        let worker = crate::role(STORAGE_WORKER_ROLE).expect("storage worker role");
                        grants.extend_from_slice(&worker.grants);
                        grants.sort_unstable();
                    }
                    (role.name, grants, account)
                })
                .collect::<Vec<_>>(),
        ))?;
        let full = digest(&(settings, registrations, accounts, grants))?;
        Ok(Self {
            registrations,
            accounts,
            grants,
            full,
        })
    }
}

fn digest(value: &impl Serialize) -> Result<[u8; 32]> {
    Ok(
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &serde_json::to_vec(value)?)
            .as_ref()
            .try_into()
            .expect("SHA-256 has a 32-byte digest"),
    )
}

fn check_bootstrap_record(
    entry: &KeyValue,
    settings: &SystemBootstrap,
    expected: &ControlSeedDigest,
    controls: &[SystemControlSeed],
) -> Result<()> {
    let stored: BootstrapRecord = serde_json::from_slice(&entry.value)?;
    let Some(original) = stored.control_seed else {
        return Err(seed_conflict("the original control seed digest is missing"));
    };
    // Accept the exact prior seed fingerprint after removing the storage
    // permissions from the built-in control role. Runtime checks use the
    // current grants, regardless of the historical fingerprint.
    if stored.settings == *settings
        && (original == *expected
            || original
                == ControlSeedDigest::with_control_storage_grants(settings, controls, true)?)
    {
        return Ok(());
    }
    let changed = [
        (stored.settings.issuer != settings.issuer, "issuer"),
        (stored.settings.trust != settings.trust, "issuing CA trust"),
        (
            original.registrations != expected.registrations,
            "control client IDs, registrations or resource grants",
        ),
        (original.accounts != expected.accounts, "control accounts"),
        (original.grants != expected.grants, "control IAM grants"),
    ];
    let fields = changed
        .into_iter()
        .filter_map(|(changed, field)| changed.then_some(field))
        .collect::<Vec<_>>();
    if fields.is_empty() {
        return Err(seed_conflict("the original control seed digest differs"));
    }
    Err(seed_conflict(format!(
        "{} differ from the original seed",
        fields.join(", ")
    )))
}

/// Check the committed registration and its live account and policy bindings.
pub fn system_seed_applied(
    bootstrap: &SystemBootstrap,
    seeds: &[SystemControlSeed],
    get: impl Fn(&[u8]) -> std::result::Result<Option<KeyValue>, MetaError>,
) -> Result<()> {
    let policy = get(&policy_key(SYSTEM_PROJECT_RESOURCE))?
        .map(|entry| serde_json::from_slice::<Policy>(&entry.value))
        .transpose()?;
    for seed in seeds {
        let resource = format!("{SYSTEM_PROJECT}/{}", seed.account);
        let account = get(&account_key(&resource))?
            .ok_or_else(|| seed_conflict(format!("required account {resource} is absent")))?;
        let account: AccountRecord = serde_json::from_slice(&account.value)?;
        let expected = registration(seed.instance.clone(), &account);
        if account.account.disabled
            || !account.key_ids.is_empty()
            || expected.account != resource
            || get(format!(
                "node-assignments-retired/{}/{}",
                seed.instance.identity.trust.region, seed.instance.identity.assignment_id
            )
            .as_bytes())?
            .is_some()
        {
            return Err(seed_conflict(format!(
                "required account or assignment for {resource} is inactive"
            )));
        }
        validate_instance(bootstrap, &seed.instance)?;
        let (_, expected) = plan_registration(&expected)?;
        for write in expected {
            let Op::Put { key, value, .. } = write else {
                unreachable!("registration only writes records")
            };
            if get(&key)?.is_none_or(|entry| entry.value != value) {
                return Err(seed_conflict(format!(
                    "required registration {} differs from its seed",
                    seed.instance.client_id
                )));
            }
        }
        let member = Member::ServiceAccount {
            account: resource,
            uid: Some(account.account.uid),
        };
        for role in seed_roles(&seed.instance) {
            if policy.as_ref().is_none_or(|policy| {
                !policy.bindings.iter().any(|binding| {
                    binding.role == role
                        && binding.import_pair.is_none()
                        && binding.members.contains(&member)
                })
            }) {
                return Err(seed_conflict(format!(
                    "required {role} binding for {member} is absent"
                )));
            }
        }
    }
    Ok(())
}

/// Startup readiness on a Raft replica. Only committed, locally applied metadata
/// may be supplied here. Issuance separately requires a leader quorum barrier.
pub fn system_bootstrap_applied(
    bootstrap: Option<(&SystemBootstrap, &[SystemControlSeed])>,
    get: impl Fn(&[u8]) -> std::result::Result<Option<KeyValue>, MetaError>,
) -> Result<bool> {
    let Some(marker) = get(RESERVATION)? else {
        return Ok(false);
    };
    if get(&project_key(SYSTEM_PROJECT))?
        .is_none_or(|project| project.mod_revision != marker.mod_revision)
        || get(&tombstone_key(SYSTEM_PROJECT))?.is_some()
    {
        return Err(system_collision());
    }
    match (bootstrap, get(BOOTSTRAP)?) {
        (Some((bootstrap, controls)), Some(entry)) => {
            check_bootstrap_record(
                &entry,
                bootstrap,
                &ControlSeedDigest::new(bootstrap, controls)?,
                controls,
            )?;
            Ok(true)
        }
        (Some(_), None) => Ok(false),
        (None, _) => Ok(true),
    }
}

impl<S: MetaStore + ?Sized> IamRepo<S> {
    /// The marker and project are committed together. Existing tenant data blocks upgrade.
    pub async fn reserve_system_project(&self) -> Result<()> {
        loop {
            let snapshot = self.iam_epoch().await?;
            let (compares, ops) = match self.system_reservation().await {
                Ok(Some(plan)) => plan,
                Ok(None) => return Ok(()),
                Err(IamError::Aborted(_)) => continue,
                Err(error) => return Err(error),
            };
            let plan = snapshot.fence_mutation(IamMutation {
                compares,
                ops,
                result: (),
            })?;
            match self.commit(plan, iam_changed()).await {
                Ok(_) => return Ok(()),
                Err(IamError::Aborted(_)) => continue,
                Err(error) => return Err(error),
            }
        }
    }

    async fn system_reservation(&self) -> Result<Option<(Vec<Compare>, Vec<Op>)>> {
        let project = project_key(SYSTEM_PROJECT);
        let tombstone = tombstone_key(SYSTEM_PROJECT);
        let marker = self.store.get(RESERVATION).await?;
        if self.store.get(&tombstone).await?.is_some() {
            return Err(system_collision());
        }
        let current = self.store.get(&project).await?;
        match (marker, current) {
            (Some(marker), Some(project)) if marker.mod_revision == project.mod_revision => {
                Ok(None)
            }
            (None, None) => Ok(Some((
                vec![
                    Compare::Missing(project.clone()),
                    Compare::Missing(tombstone),
                    Compare::Missing(RESERVATION.to_vec()),
                ],
                vec![
                    put(
                        project,
                        &Project {
                            id: SYSTEM_PROJECT.into(),
                            name: SYSTEM_PROJECT_RESOURCE.into(),
                        },
                    )?,
                    put(RESERVATION.to_vec(), &SYSTEM_PROJECT)?,
                ],
            ))),
            (None, Some(_)) if self.store.get(RESERVATION).await?.is_some() => {
                // A concurrent bootstrap committed between the marker and project reads.
                Err(iam_changed())
            }
            _ => Err(system_collision()),
        }
    }

    /// Seed the cluster's issuer trust, control accounts, assignments and grants once.
    /// A later restart never recreates an account or reactivates a retired registration.
    pub async fn bootstrap_system_identity(
        &self,
        bootstrap: &SystemBootstrap,
        controls: &[SystemControlSeed],
    ) -> Result<()> {
        self.bootstrap_system_identity_with(bootstrap, controls, None)
            .await
    }

    /// Commit the service identity seed and an accompanying bootstrap mutation atomically.
    pub async fn bootstrap_system_identity_with(
        &self,
        bootstrap: &SystemBootstrap,
        controls: &[SystemControlSeed],
        extra: Option<IamMutation<()>>,
    ) -> Result<()> {
        let epoch = self.iam_epoch().await?;
        let control_seed = ControlSeedDigest::new(bootstrap, controls)?;
        let (mut compares, mut ops) = if let Some(entry) = self.store.get(BOOTSTRAP).await? {
            check_bootstrap_record(&entry, bootstrap, &control_seed, controls)?;
            if self.system_reservation().await?.is_some() {
                return Err(system_collision());
            }
            (
                vec![Compare::ModRevision(entry.key, entry.mod_revision)],
                vec![],
            )
        } else {
            let record = BootstrapRecord {
                settings: bootstrap.clone(),
                control_seed: Some(control_seed),
            };
            let seed = self.plan_system_seed(&record, controls).await;
            if matches!(seed, Err(IamError::FailedPrecondition(_))) {
                // A concurrent seed can appear between reads. Retry from the new epoch.
                self.check_iam_epoch(epoch).await?;
            }
            seed?
        };
        if let Some(extra) = extra {
            compares.extend(extra.compares);
            ops.extend(extra.ops);
        }
        if ops.is_empty() {
            return self.check_iam_epoch(epoch).await;
        }
        let plan = epoch.fence_mutation(IamMutation {
            compares,
            ops,
            result: (),
        })?;
        match self.commit(plan, iam_changed()).await {
            Ok(_) => Ok(()),
            Err(IamError::Aborted(_)) => {
                self.check_iam_epoch(epoch).await?;
                Err(seed_conflict(
                    "node assignments or bootstrap metadata conflict with the seed",
                ))
            }
            Err(error) => Err(error),
        }
    }

    async fn plan_system_seed(
        &self,
        bootstrap: &BootstrapRecord,
        controls: &[SystemControlSeed],
    ) -> Result<(Vec<Compare>, Vec<Op>)> {
        let (mut compares, mut ops) = self.system_reservation().await?.unwrap_or_default();
        compares.push(Compare::Missing(BOOTSTRAP.to_vec()));
        ops.push(put(BOOTSTRAP.to_vec(), bootstrap)?);
        let mut accounts = BTreeMap::new();
        let mut unique = HashSet::new();
        let mut roles = BTreeMap::<_, BTreeSet<_>>::new();
        for seed in controls {
            if !matches!(
                seed.instance.identity.trust.component,
                ComponentKind::Control
                    | ComponentKind::StorageWorker
                    | ComponentKind::Kms
                    | ComponentKind::Secrets
                    | ComponentKind::Registry
                    | ComponentKind::MetaClient
            ) {
                return Err(invalid_argument("unsupported bootstrap system component"));
            }
            if seed.instance.identity.trust.component == ComponentKind::StorageWorker
                && controls.iter().any(|other| {
                    other.account == seed.account
                        && other.instance.identity.trust.component != ComponentKind::StorageWorker
                })
            {
                return Err(invalid_argument(
                    "storage worker requires a dedicated system account",
                ));
            }
            validate_instance(&bootstrap.settings, &seed.instance)?;
            let record = match accounts.entry(&seed.account) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let account = self
                        .seed_control_account(&seed.account, &mut compares, &mut ops)
                        .await?;
                    entry.insert(account)
                }
            };
            let registration = registration(seed.instance.clone(), record);
            for key in registration_keys(&registration.instance) {
                if !unique.insert(key) {
                    return Err(invalid_argument("ambiguous system instance registration"));
                }
            }
            self.seed_registration(&registration, &mut compares, &mut ops)
                .await?;
            for role in seed_roles(&seed.instance) {
                roles
                    .entry(role)
                    .or_default()
                    .insert((&seed.account, record.account.uid.clone()));
            }
        }
        if !roles.is_empty() {
            self.seed_component_policy(roles, &mut compares, &mut ops)
                .await?;
        }
        Ok((compares, ops))
    }

    async fn seed_control_account(
        &self,
        name: &str,
        compares: &mut Vec<Compare>,
        ops: &mut Vec<Op>,
    ) -> Result<AccountRecord> {
        if !valid_id(name) {
            return Err(invalid_argument("invalid bootstrap control account ID"));
        }
        let key = account_key(&format!("{SYSTEM_PROJECT}/{name}"));
        let Some(entry) = self.store.get(&key).await? else {
            let account = new_account(SYSTEM_PROJECT, name)?;
            compares.push(Compare::Missing(key.clone()));
            ops.push(put(key, &account)?);
            return Ok(account);
        };
        let resource = format!("{SYSTEM_PROJECT_RESOURCE}/service-accounts/{name}");
        let account: AccountRecord = serde_json::from_slice(&entry.value)
            .map_err(|_| seed_conflict(format!("invalid account record for {resource}")))?;
        if account.account.name != resource
            || account.account.disabled
            || !valid_uuid(&account.account.uid)
            || !account.key_ids.is_empty()
        {
            return Err(seed_conflict(format!(
                "{resource} must be a live, keyless system account"
            )));
        }
        compares.push(Compare::ModRevision(key, entry.mod_revision));
        Ok(account)
    }

    async fn seed_registration(
        &self,
        registration: &InstanceRegistration,
        compares: &mut Vec<Compare>,
        ops: &mut Vec<Op>,
    ) -> Result<()> {
        let (missing, writes) = plan_registration(registration)?;
        for (compare, write) in missing.into_iter().zip(writes) {
            let Op::Put { key, value, .. } = &write else {
                unreachable!("a registration seed only writes records");
            };
            if let Some(entry) = self.store.get(key).await? {
                let expected: serde_json::Value = serde_json::from_slice(value)?;
                let existing = serde_json::from_slice::<serde_json::Value>(&entry.value).ok();
                if existing.as_ref() != Some(&expected) {
                    return Err(seed_conflict(format!(
                        "registration or identifier for client {} differs from its seed",
                        registration.instance.client_id
                    )));
                }
                compares.push(Compare::ModRevision(entry.key, entry.mod_revision));
            } else {
                compares.push(compare);
                ops.push(write);
            }
        }
        Ok(())
    }

    async fn seed_component_policy(
        &self,
        roles: BTreeMap<&str, BTreeSet<(&String, String)>>,
        compares: &mut Vec<Compare>,
        ops: &mut Vec<Op>,
    ) -> Result<()> {
        let key = policy_key(SYSTEM_PROJECT_RESOURCE);
        let mut policy = if let Some(entry) = self.store.get(&key).await? {
            compares.push(Compare::ModRevision(key.clone(), entry.mod_revision));
            serde_json::from_slice::<Policy>(&entry.value)
                .map_err(|_| seed_conflict("invalid cv-system project policy"))?
        } else {
            compares.push(Compare::Missing(key.clone()));
            Policy {
                version: Policy::VERSION,
                bindings: vec![],
                etag: String::new(),
            }
        };
        let target = ResourceName::parse(SYSTEM_PROJECT_RESOURCE).expect("valid system project");
        policy.validate_at(target).map_err(|error| {
            seed_conflict(format!("invalid cv-system project policy ({error})"))
        })?;
        let mut changed = false;
        for (role, accounts) in roles {
            let current = policy
                .bindings
                .iter()
                .filter(|binding| binding.role == role)
                .flat_map(|binding| &binding.members)
                .collect::<Vec<_>>();
            let mut missing = Vec::new();
            for (name, uid) in accounts {
                let account = format!("{SYSTEM_PROJECT}/{name}");
                let member = Member::ServiceAccount {
                    account: account.clone(),
                    uid: Some(uid),
                };
                if current.iter().any(|existing| {
                    matches!(existing, Member::ServiceAccount { account: name, .. } if name == &account)
                        && **existing != member
                }) {
                    return Err(seed_conflict(format!("{role} binding for {account} has a different UID")));
                }
                if !current.contains(&&member) {
                    missing.push(member);
                }
            }
            if !missing.is_empty() {
                policy.bindings.push(Binding {
                    role: role.into(),
                    members: missing,
                    import_pair: None,
                });
                changed = true;
            }
        }
        if changed {
            policy.etag.clear();
            ops.push(put(key, &policy)?);
        }
        Ok(())
    }

    pub async fn register_system_instance(
        &self,
        caller: &Principal,
        instance: InstanceSpec,
        account: &str,
        account_uid: &str,
    ) -> Result<InstanceRegistration> {
        let epoch = self.iam_epoch().await?;
        self.require_org_admin(caller).await?;
        let entry = self
            .store
            .get(BOOTSTRAP)
            .await?
            .ok_or(IamError::Unavailable)?;
        validate_instance(&serde_json::from_slice(&entry.value)?, &instance)?;
        if service_account_project(account)? != SYSTEM_PROJECT {
            return Err(invalid_argument("expected a system service account"));
        }
        let (record, _) = self.require_account(account).await?;
        if !record.account.is_enabled_identity(account_uid) {
            return Err(invalid_argument(
                "expected the UID of a live system service account",
            ));
        }
        let result = registration(instance, &record);
        let (compares, ops) = plan_registration(&result)?;
        for key in registration_keys(&result.instance) {
            if self.store.get(&key).await?.is_some() {
                return Err(IamError::AlreadyExists(
                    "system instance identifiers already registered".into(),
                ));
            }
        }
        let plan = epoch.fence_mutation(IamMutation {
            compares,
            ops,
            result,
        })?;
        self.commit(plan, iam_changed())
            .await
            .map(|(result, _)| result)
    }

    /// Permanently withdraw an assignment. Client, instance and assignment IDs remain reserved.
    pub async fn retire_system_assignment(
        &self,
        caller: &Principal,
        assignment_id: &str,
    ) -> Result<()> {
        let epoch = self.iam_epoch().await?;
        self.require_org_admin(caller).await?;
        if !valid_uuid(assignment_id) {
            return Err(invalid_argument("invalid assignment ID"));
        }
        let entry = self
            .store
            .get(&assignment_key(assignment_id))
            .await?
            .ok_or_else(|| IamError::NotFound("system assignment not found".into()))?;
        let client_id: String = serde_json::from_slice(&entry.value)?;
        let (mut registration, _) = self.read_system_instance(&client_id).await?;
        if registration.retired {
            return self.check_iam_epoch(epoch).await;
        }
        registration.retired = true;
        let plan = epoch.fence_mutation(IamMutation {
            compares: vec![],
            ops: vec![put(client_key(&client_id), &registration)?],
            result: (),
        })?;
        self.commit(plan, iam_changed()).await.map(|((), _)| ())
    }

    /// Check the authenticated leaf identity and registration against current IAM state.
    pub async fn authenticate_system_instance(
        &self,
        client_id: &str,
        identity: &InstanceIdentity,
        resource: ServiceResource,
        issuer: &str,
    ) -> Result<Principal> {
        if !valid_id(client_id) {
            return Err(IamError::Unauthenticated);
        }
        let epoch = self.iam_epoch().await?;
        let (principal, _) = self
            .check_system_instance(client_id, identity, resource, issuer)
            .await?;
        self.check_iam_epoch(epoch).await?;
        Ok(principal)
    }

    /// Resolve an RPC caller by its CA-signed assignment, with commit fences for
    /// the registration and live account (including its credential epoch).
    pub async fn authenticate_system_assignment(
        &self,
        identity: &InstanceIdentity,
        resource: ServiceResource,
        issuer: &str,
    ) -> Result<(Principal, Vec<Compare>)> {
        if !valid_uuid(&identity.assignment_id) {
            return Err(IamError::Unauthenticated);
        }
        let epoch = self.iam_epoch().await?;
        let entry = self
            .store
            .get(&assignment_key(&identity.assignment_id))
            .await?
            .ok_or(IamError::Unauthenticated)?;
        let client_id: String = serde_json::from_slice(&entry.value)?;
        let (principal, mut fences) = self
            .check_system_instance(&client_id, identity, resource, issuer)
            .await?;
        self.check_iam_epoch(epoch).await?;
        fences.push(Compare::ModRevision(entry.key, entry.mod_revision));
        fences.push(epoch.compare());
        Ok((principal, fences))
    }

    /// Resolve the current registration identified by a signed assignment ID.
    pub async fn system_assignment(&self, assignment_id: &str) -> Result<InstanceRegistration> {
        if !valid_uuid(assignment_id) {
            return Err(IamError::Unauthenticated);
        }
        let entry = self
            .store
            .get(&assignment_key(assignment_id))
            .await?
            .ok_or(IamError::Unauthenticated)?;
        let client_id: String = serde_json::from_slice(&entry.value)?;
        let (registration, _) = self.read_system_instance(&client_id).await?;
        if registration.retired || registration.instance.identity.assignment_id != assignment_id {
            return Err(IamError::Unauthenticated);
        }
        Ok(registration)
    }

    async fn check_system_instance(
        &self,
        client_id: &str,
        identity: &InstanceIdentity,
        resource: ServiceResource,
        issuer: &str,
    ) -> Result<(Principal, Vec<Compare>)> {
        let bootstrap = self
            .store
            .get(BOOTSTRAP)
            .await?
            .ok_or(IamError::Unavailable)?;
        if serde_json::from_slice::<SystemBootstrap>(&bootstrap.value)?.issuer != issuer {
            return Err(IamError::Unavailable);
        }
        let (registration, fence) = self.read_system_instance(client_id).await?;
        if registration.retired
            || registration.instance.client_id != client_id
            || registration.instance.identity != *identity
            || registration.instance.tls_client_auth_san_dns != identity.node_id
        {
            return Err(IamError::Unauthenticated);
        }
        let principal = Principal::new(
            Member::ServiceAccount {
                account: registration.account,
                uid: Some(registration.account_uid),
            },
            vec![],
            Provenance::Native,
        )
        .map_err(|_| IamError::Internal)?
        .with_credential_epoch(registration.credential_epoch);
        let mut fences = self.live_principal_preconditions(&principal).await?;
        if !registration.instance.resources.contains(&resource) {
            return Err(invalid_argument(
                "resource is outside the client registration",
            ));
        }
        fences.push(fence);
        Ok((principal, fences))
    }

    /// Resolve the client registration by the CA-signed instance identifier.
    pub async fn system_instance_client_id(&self, identity: &InstanceIdentity) -> Result<String> {
        let key = instance_key(&identity.instance_id);
        let entry = self
            .store
            .get(&key)
            .await?
            .ok_or(IamError::Unauthenticated)?;
        Ok(serde_json::from_slice(&entry.value)?)
    }

    async fn read_system_instance(
        &self,
        client_id: &str,
    ) -> Result<(InstanceRegistration, Compare)> {
        let entry = self
            .store
            .get(&client_key(client_id))
            .await?
            .ok_or(IamError::Unauthenticated)?;
        Ok((
            serde_json::from_slice(&entry.value)?,
            Compare::ModRevision(entry.key, entry.mod_revision),
        ))
    }

    pub(super) async fn require_org_admin(&self, caller: &Principal) -> Result<()> {
        let root = ResourceName::parse(ORGANIZATION_ROOT).expect("valid organization root");
        if !self
            .authorize_direct_role(caller, root, ORGANIZATION_ADMIN)
            .await?
            .0
        {
            return Err(IamError::PermissionDenied(
                "Organization administrator required".into(),
            ));
        }
        Ok(())
    }
}

fn seed_conflict(reason: impl std::fmt::Display) -> IamError {
    IamError::FailedPrecondition(format!(
        "conflicting system identity bootstrap state: {reason}"
    ))
}

fn system_collision() -> IamError {
    IamError::FailedPrecondition("cv-system is already reserved by tenant state".into())
}

fn validate_instance(bootstrap: &SystemBootstrap, spec: &InstanceSpec) -> Result<()> {
    let identity = &spec.identity;
    if !valid_id(&spec.client_id)
        || credentials::valid_key_id(&spec.client_id)
        || spec.tls_client_auth_san_dns != identity.node_id
        || !valid_id(&identity.node_id)
        || identity.node_id == "cloudverve-fabric"
        || identity.node_id.bytes().all(|byte| byte.is_ascii_digit())
        || !valid_uuid(&identity.instance_id)
        || !valid_uuid(&identity.assignment_id)
        || spec.resources.is_empty()
        || (identity.trust.component == ComponentKind::StorageWorker
            && !spec.resources.iter().all(|resource| {
                matches!(
                    resource,
                    ServiceResource::NodeAgent | ServiceResource::Control
                )
            }))
        || !bootstrap.trust.contains(&identity.trust)
        || spec.meta_grants.iter().any(|grant| {
            !spec.resources.contains(&ServiceResource::Meta)
                || !matches!(
                    identity.trust.component,
                    ComponentKind::MetaClient | ComponentKind::Registry
                )
                || (grant.relay && grant.action != MetaAction::Forward)
                || (identity.trust.component == ComponentKind::Registry
                    && match grant.action {
                        MetaAction::ReadIndex => {
                            grant.relay || grant.manage_leases || !grant.key_prefixes.is_empty()
                        }
                        MetaAction::Forward => {
                            grant.key_prefixes.is_empty()
                                || grant.key_prefixes.iter().any(|prefix| {
                                    !["nodes/", "node-registrations/", "node-assignments-retired/"]
                                        .iter()
                                        .any(|allowed| prefix.starts_with(allowed))
                                })
                        }
                        _ => true,
                    })
        })
    {
        return Err(invalid_argument("invalid system instance registration"));
    }
    Ok(())
}

fn registration(instance: InstanceSpec, record: &AccountRecord) -> InstanceRegistration {
    InstanceRegistration {
        instance,
        account: record.account.id(),
        account_uid: record.account.uid.clone(),
        credential_epoch: record.credential_epoch,
        retired: false,
    }
}

fn plan_registration(registration: &InstanceRegistration) -> Result<(Vec<Compare>, Vec<Op>)> {
    let [client, instance, assignment] = registration_keys(&registration.instance);
    let client_id = &registration.instance.client_id;
    let ops = vec![
        put(client.clone(), registration)?,
        put(instance.clone(), client_id)?,
        put(assignment.clone(), client_id)?,
    ];
    Ok((
        [client, instance, assignment]
            .into_iter()
            .map(Compare::Missing)
            .collect(),
        ops,
    ))
}

fn registration_keys(spec: &InstanceSpec) -> [Vec<u8>; 3] {
    [
        client_key(&spec.client_id),
        instance_key(&spec.identity.instance_id),
        assignment_key(&spec.identity.assignment_id),
    ]
}

fn instance_key(instance: &str) -> Vec<u8> {
    format!("/iam/system/instances/{instance}").into_bytes()
}

fn client_key(client: &str) -> Vec<u8> {
    format!("/iam/system/clients/{client}").into_bytes()
}

fn assignment_key(assignment: &str) -> Vec<u8> {
    format!("/iam/system/assignments/{assignment}").into_bytes()
}
