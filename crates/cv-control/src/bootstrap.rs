use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::Path,
    sync::Arc,
    time::Duration,
};

use cv_control::service_tokens::{ServiceIdentitySettings, ServiceTokens};
use cv_iam::{system_bootstrap_applied, IamEpochRetries, IamError, IamMutation, IamRepo};
use cv_meta::{Compare, LeaseId, MetaConfig, MetaError, MetaStore, Op, RaftStore, Revision};
use cv_registry::{DrainState, NodeAssignment, OperatorFields, RegistryError, RegistryRepo, Role};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{ADMIN_ACCOUNT, ADMIN_PROJECT};

mod pki;

const LOCK: &[u8] = b"/control/locks/bootstrap";
const LOCK_TTL_SECS: u32 = 120;
const STARTUP_TIMEOUT: Duration = Duration::from_secs(20);
const RETRY_INITIAL: Duration = Duration::from_millis(100);
const RETRY_MAX: Duration = Duration::from_millis(500);

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    region: String,
    nodes: Vec<NodeSeed>,
    pub pki_retirement: Option<pki::RetirementSettings>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct NodeSeed {
    node_id: String,
    assignment_id: String,
    zone: String,
    roles: Vec<Role>,
    underlay: Option<cv_registry::UnderlayConfig>,
    #[serde(default)]
    labels: BTreeMap<String, String>,
    schedulable: bool,
}

pub struct NodeBootstrap {
    region: String,
    nodes: BTreeMap<String, (NodeAssignment, OperatorFields)>,
    pub issuer_retirement: Option<Arc<dyn cv_registry::IssuerRetirement>>,
}

impl Settings {
    pub fn validate(
        self,
        meta: Option<&MetaConfig>,
        registry: Option<(&str, &str)>,
        service: Option<&ServiceIdentitySettings>,
    ) -> Result<NodeBootstrap, Box<dyn Error>> {
        let mut nodes = BTreeMap::new();
        let mut assignments = BTreeSet::new();
        for seed in self.nodes {
            let id = seed
                .assignment_id
                .parse::<Uuid>()
                .ok()
                .filter(|id| !id.is_nil() && id.to_string() == seed.assignment_id)
                .ok_or("bootstrap assignments require canonical, non-nil UUIDs")?;
            let assignment = NodeAssignment::new(&self.region, &seed.node_id, id)?;
            if !assignments.insert(id)
                || nodes.contains_key(&seed.node_id)
                || !cv_iam::resource::valid_id(&seed.zone)
                || seed.roles.is_empty()
            {
                return Err(
                    "bootstrap nodes require unique identities, a valid zone and roles".into(),
                );
            }
            nodes.insert(
                seed.node_id,
                (
                    assignment,
                    OperatorFields {
                        zone: seed.zone,
                        roles: seed.roles,
                        labels: seed.labels,
                        schedulable: seed.schedulable,
                        drain: DrainState::None,
                        underlay: seed.underlay,
                    },
                ),
            );
        }
        let control = |node: &str| {
            nodes
                .get(node)
                .filter(|(_, fields)| fields.roles.contains(&Role::Control))
                .map(|(assignment, _)| assignment)
        };
        if !nodes
            .values()
            .any(|(_, fields)| fields.roles.contains(&Role::Control))
            || meta.is_some_and(|meta| {
                meta.initial_members
                    .values()
                    .any(|node| control(node).is_none())
            })
            || registry
                .is_some_and(|(region, node)| region != self.region || control(node).is_none())
            || service.is_some_and(|settings| {
                settings.registry_region != self.region
                    || settings.controls.iter().any(|seed| {
                        let identity = &seed.instance.identity;
                        identity.trust.region != self.region
                            || control(&identity.node_id).is_none_or(|assignment| {
                                assignment.assignment_id().to_string() != identity.assignment_id
                            })
                    })
            })
        {
            return Err("bootstrap control assignments must match the initial voters and service identities in this region".into());
        }
        Ok(NodeBootstrap {
            region: self.region,
            nodes,
            issuer_retirement: self
                .pki_retirement
                .map(pki::RetirementSettings::connect)
                .transpose()?,
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SystemBootstrapError {
    #[error("node bootstrap requires configured service_identity")]
    MissingServiceIdentity,
    #[error("timed out waiting for MetaStore leadership and committed bootstrap state")]
    StartupTimeout,
    #[error(transparent)]
    Iam(#[from] IamError),
    #[error(transparent)]
    Registry(#[from] RegistryError),
}

pub enum Destination<'a> {
    File(&'a Path),
    Writer(&'a mut dyn Write),
}

pub async fn init_system(
    store: Arc<dyn MetaStore>,
    raft: Option<&RaftStore>,
    service: Option<&ServiceTokens>,
    nodes: Option<&NodeBootstrap>,
) -> Result<(), SystemBootstrapError> {
    if nodes.is_some() && service.is_none() {
        return Err(SystemBootstrapError::MissingServiceIdentity);
    }
    let repo = IamRepo::from_shared(store.clone());
    let bootstrap = service.map(ServiceTokens::bootstrap_settings);
    let marker = nodes.map(|nodes| RegistryRepo::<dyn MetaStore>::bootstrap_marker(&nodes.region));
    let registry = nodes
        .map(|nodes| RegistryRepo::new(store.clone(), &nodes.region))
        .transpose()?;
    let attempt = || async {
        if let Some(raft) = raft.filter(|raft| !raft.is_local_leader()) {
            if !raft.has_known_remote_leader() {
                return Ok(false);
            }
            let nodes_applied = match (nodes, &marker) {
                (Some(nodes), Some(marker)) => RegistryRepo::<dyn MetaStore>::bootstrap_applied(
                    &nodes.nodes,
                    raft.applied_entry(marker).map_err(IamError::from)?.as_ref(),
                )?,
                _ => true,
            };
            if !system_bootstrap_applied(bootstrap, |key| raft.applied_entry(key))?
                || !nodes_applied
            {
                return Ok(false);
            }
            if let Some((settings, seeds)) = bootstrap {
                cv_iam::system_seed_applied(settings, seeds, |key| raft.applied_entry(key))?;
            }
            return Ok(true);
        }
        match service {
            Some(service) => {
                let plan = match (&registry, nodes) {
                    (Some(registry), Some(nodes)) => {
                        registry.plan_bootstrap_assignments(&nodes.nodes).await?
                    }
                    _ => None,
                };
                service.bootstrap_with(plan).await?;
            }
            None => repo.reserve_system_project().await?,
        }
        if raft.is_some() {
            // The leader must observe the committed seed behind a current-term barrier.
            repo.authorization_precondition().await?;
            if let (Some(raft), Some((settings, seeds))) = (raft, bootstrap) {
                cv_iam::system_seed_applied(settings, seeds, |key| raft.applied_entry(key))?;
            }
        }
        Ok(true)
    };
    if raft.is_none() {
        return attempt().await.map(|_| ());
    }
    retry_system_bootstrap(attempt).await
}

async fn retry_system_bootstrap(
    attempt: impl AsyncFn() -> Result<bool, SystemBootstrapError>,
) -> Result<(), SystemBootstrapError> {
    tokio::time::timeout(STARTUP_TIMEOUT, async {
        let mut delay = RETRY_INITIAL;
        loop {
            match attempt().await {
                Ok(true) => return Ok(()),
                Ok(false)
                | Err(
                    SystemBootstrapError::Iam(IamError::Aborted(_) | IamError::Unavailable)
                    | SystemBootstrapError::Registry(RegistryError::Store(
                        MetaError::NotLeader { .. } | MetaError::Unavailable(_),
                    )),
                ) => {}
                Err(error) => return Err(error),
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(RETRY_MAX);
        }
    })
    .await
    .map_err(|_| SystemBootstrapError::StartupTimeout)?
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn system_bootstrap_times_out_without_readiness() {
    let started = tokio::time::Instant::now();
    let result = retry_system_bootstrap(|| async { Ok(false) }).await;
    assert!(matches!(result, Err(SystemBootstrapError::StartupTimeout)));
    assert_eq!(started.elapsed(), Duration::from_secs(20));
}

pub async fn init_admin(
    store: &dyn MetaStore,
    repo: &IamRepo<dyn MetaStore>,
    force_new_key: bool,
    keep_existing_keys: bool,
    destination: Destination<'_>,
) -> Result<(), Box<dyn Error>> {
    let lease = store.lease_grant(LOCK_TTL_SECS).await?;
    let acquired = store
        .txn(
            vec![Compare::Missing(LOCK.to_vec())],
            vec![Op::Put {
                key: LOCK.to_vec(),
                value: vec![],
                lease: Some(lease),
            }],
            vec![],
        )
        .await;
    let result = match acquired {
        Ok(acquired) if acquired.succeeded => {
            run_bootstrap(
                store,
                repo,
                lease,
                acquired.revision,
                force_new_key,
                keep_existing_keys,
                destination,
            )
            .await
        }
        Ok(_) => Err(IamError::AlreadyExists(
            "administrator initialization already in progress".into(),
        )
        .into()),
        Err(error) => Err(error.into()),
    };
    if let Err(error) = release_lock(store, lease).await {
        tracing::warn!(%error, "Could not release bootstrap lock");
    }
    result
}

async fn run_bootstrap(
    store: &dyn MetaStore,
    repo: &IamRepo<dyn MetaStore>,
    lease: LeaseId,
    lock_revision: Revision,
    force_new_key: bool,
    keep_existing_keys: bool,
    destination: Destination<'_>,
) -> Result<(), Box<dyn Error>> {
    let key = repo.prepare_bootstrap_key(force_new_key).await?;
    // Persist the same candidate once, before any IAM epoch is held.
    let output = write_credentials(destination, key.credentials())?;
    let mut retries = IamEpochRetries::default();
    let lock = Compare::ModRevision(LOCK.to_vec(), lock_revision);
    let result = async {
        loop {
            let epoch = repo.authorization_precondition().await?;
            let mut plan = repo
                .plan_prepared_bootstrap_owner(
                    ADMIN_PROJECT,
                    ADMIN_ACCOUNT,
                    force_new_key,
                    keep_existing_keys,
                    &key,
                )
                .await?;
            match plan.fence_authorization(std::slice::from_ref(&epoch)) {
                Ok(()) => {
                    plan.compares.push(lock.clone());
                    match store
                        .txn(plan.compares.clone(), plan.ops.clone(), vec![])
                        .await
                    {
                        Ok(commit) if commit.succeeded => return Ok(None),
                        Err(error) => return Ok(Some((plan, error))),
                        Ok(_) => {}
                    }
                }
                Err(IamError::Aborted(_)) => {}
                Err(error) => return Err(error),
            }
            if store
                .get(LOCK)
                .await?
                .is_none_or(|entry| entry.mod_revision != lock_revision)
                || !repo.retry_epoch_conflict(&epoch, &mut retries).await?
            {
                return Err(IamError::Aborted(
                    "administrator or bootstrap lock changed".into(),
                ));
            }
        }
    }
    .await;
    match result {
        Ok(None) => Ok(()),
        Ok(Some((plan, error))) => resolve_commit(store, repo, lease, &plan, output, error).await,
        Err(error) => {
            remove_output(output)?;
            Err(error.into())
        }
    }
}

async fn resolve_commit(
    store: &dyn MetaStore,
    repo: &IamRepo<dyn MetaStore>,
    lease: LeaseId,
    plan: &IamMutation<(String, String)>,
    output: Option<SecretFile<'_>>,
    error: MetaError,
) -> Result<(), Box<dyn Error>> {
    // Revocation fences any late commit before we decide whether to remove the file.
    let released = release_lock(store, lease).await.is_ok();
    match repo.bootstrap_key_committed(plan).await {
        Ok(true) => Ok(()),
        Ok(false) if released => {
            remove_output(output)?;
            Err(error.into())
        }
        _ => Err("Bootstrap commit outcome is unknown. Retain the credential output until metadata is available.".into()),
    }
}

async fn release_lock(store: &dyn MetaStore, lease: LeaseId) -> Result<(), MetaError> {
    match store.lease_revoke(lease).await {
        Ok(()) | Err(MetaError::LeaseNotFound(_)) => Ok(()),
        Err(error) => Err(error),
    }
}

fn write_credentials<'a>(
    destination: Destination<'a>,
    (id, secret): &(String, String),
) -> io::Result<Option<SecretFile<'a>>> {
    match destination {
        Destination::Writer(writer) => {
            writeln!(writer, "{id} {secret}")?;
            writer.flush()?;
            Ok(None)
        }
        Destination::File(path) => SecretFile::write(path, id, secret).map(Some),
    }
}

fn remove_output(output: Option<SecretFile<'_>>) -> io::Result<()> {
    if let Some(output) = output {
        output.remove()?;
    }
    Ok(())
}

pub fn write_wrapping_token(path: &Path, token: &str) -> io::Result<()> {
    SecretFile::write_with(path, |file| writeln!(file, "{token}")).map(drop)
}

struct SecretFile<'a> {
    path: &'a Path,
    file: File,
}

impl<'a> SecretFile<'a> {
    fn write(path: &'a Path, id: &str, secret: &str) -> io::Result<Self> {
        Self::write_with(path, |file| writeln!(file, "{id} {secret}"))
    }

    #[cfg(unix)]
    fn write_with(
        path: &'a Path,
        write: impl FnOnce(&mut File) -> io::Result<()>,
    ) -> io::Result<Self> {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        let mut output = Self { path, file };
        let result = (|| {
            output
                .file
                .set_permissions(fs::Permissions::from_mode(0o600))?;
            write(&mut output.file)?;
            output.file.sync_all()?;
            sync_parent(path)
        })();
        if let Err(error) = result {
            output.remove()?;
            return Err(error);
        }
        Ok(output)
    }

    #[cfg(unix)]
    fn remove(self) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;

        let original = self.file.metadata()?;
        let current = fs::symlink_metadata(self.path)?;
        if (original.dev(), original.ino()) != (current.dev(), current.ino()) {
            return Err(io::Error::other("Bootstrap output path changed"));
        }
        fs::remove_file(self.path)?;
        sync_parent(self.path)
    }

    #[cfg(not(unix))]
    fn write_with(
        _path: &'a Path,
        _write: impl FnOnce(&mut File) -> io::Result<()>,
    ) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Credential files require Unix file permissions",
        ))
    }

    #[cfg(not(unix))]
    fn remove(self) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Credential files require Unix file permissions",
        ))
    }
}

#[cfg(unix)]
fn sync_parent(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(parent)?.sync_all()
}
