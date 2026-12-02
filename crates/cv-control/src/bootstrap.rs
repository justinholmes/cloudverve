use std::{
    error::Error,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::Path,
    sync::Arc,
    time::Duration,
};

use cv_control::service_tokens::ServiceTokens;
use cv_iam::{system_bootstrap_applied, IamEpochRetries, IamError, IamMutation, IamRepo};
use cv_meta::{Compare, LeaseId, MetaError, MetaStore, Op, RaftStore, Revision};

use crate::{ADMIN_ACCOUNT, ADMIN_PROJECT};

const LOCK: &[u8] = b"/control/locks/bootstrap";
const LOCK_TTL_SECS: u32 = 120;

pub enum Destination<'a> {
    File(&'a Path),
    Writer(&'a mut dyn Write),
}

pub async fn init_system(
    store: Arc<dyn MetaStore>,
    raft: Option<&RaftStore>,
    service: Option<&ServiceTokens>,
) -> Result<(), IamError> {
    let repo = IamRepo::from_shared(store);
    let bootstrap = service.map(ServiceTokens::bootstrap_settings);
    loop {
        if let Some(raft) = raft {
            if system_bootstrap_applied(bootstrap, |key| raft.applied_entry(key))? {
                return Ok(());
            }
            if !raft.is_local_leader() {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        }
        let result = match service {
            Some(service) => service.bootstrap().await,
            None => repo.reserve_system_project().await,
        };
        match result {
            Err(IamError::Aborted(_) | IamError::Unavailable) if raft.is_some() => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            result => return result,
        }
    }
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

struct SecretFile<'a> {
    path: &'a Path,
    file: File,
}

impl<'a> SecretFile<'a> {
    #[cfg(unix)]
    fn write(path: &'a Path, id: &str, secret: &str) -> io::Result<Self> {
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
            writeln!(output.file, "{id} {secret}")?;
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
    fn write(_path: &'a Path, _id: &str, _secret: &str) -> io::Result<Self> {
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
