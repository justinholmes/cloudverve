mod auth;
mod bootstrap;
mod config;
mod listener;
mod tokens;

#[cfg(test)]
mod tests;

use std::{
    error::Error,
    io,
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime},
};

use axum::Router;
use clap::Parser;
use cv_api::{
    iam_routes::{self, ProjectCreates},
    ApiError, ApiState, Sweeper,
};
use cv_iam::IamRepo;
use cv_meta::{MemStore, MetaStore, RaftStore};
use cv_secrets::Secrets;
use cv_token::FileKeyProvider;
use tokio::time::{interval, timeout, MissedTickBehavior};

use auth::IamAuth;
use bootstrap::{init_admin, Destination};
use config::{Config, KmsBackend, SecretsSettings};
use listener::BoundListener;
use tokens::Tokens;

const ADMIN_PROJECT: &str = "first-project";
const ADMIN_ACCOUNT: &str = "admin";

#[derive(Parser)]
#[command(about = "Cloudverve control plane")]
struct Args {
    /// Read settings from this TOML file before applying CV_CONTROL__ overrides.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Initialize the configured Raft voters for a new cluster.
    #[arg(long)]
    init_raft: bool,
    /// Create the bootstrap project, owner account and first access key.
    #[arg(long, requires = "bootstrap_output")]
    init_admin: bool,
    /// Write the generated credential to a new owner-only file before committing.
    #[arg(long, requires = "init_admin", group = "bootstrap_output")]
    secret_file: Option<PathBuf>,
    /// Explicitly write the generated credential to stdout.
    #[arg(long, requires = "init_admin", group = "bootstrap_output")]
    stdout: bool,
    /// Issue another key for the original bootstrap owner.
    #[arg(long, requires = "init_admin")]
    force_new_key: bool,
    /// Retain earlier access keys when rotating the bootstrap credential.
    #[arg(long, requires = "force_new_key")]
    keep_existing_keys: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt().with_writer(io::stderr).init();
    let args = Args::parse();
    let config = Config::load(args.config.as_deref())?;
    if args.init_raft && config.meta.is_none() {
        return Err("--init-raft requires meta.mode = raft".into());
    }
    let tokens = Arc::new(Tokens::new(
        config.issuer,
        config.audience,
        config.token_ttl_secs,
        Arc::new(FileKeyProvider::open(&config.signing_key_dir)?),
    )?);
    let kms = config.kms.map(|kms| kms.connect()).transpose()?;
    let listener = BoundListener::bind(config.listen, config.tls).await?;
    if let Some(raft) = config.meta {
        let raft = Arc::new(RaftStore::start(raft).await?);
        let result = async {
            if args.init_raft {
                raft.initialize().await?;
            }
            serve(listener, raft.clone(), tokens, kms, config.secrets, &args).await
        }
        .await;
        if let Some(raft) = Arc::into_inner(raft) {
            let shutdown = raft.shutdown().await;
            result?;
            shutdown?;
        } else {
            result?;
        }
    } else {
        serve(
            listener,
            Arc::new(MemStore::new()),
            tokens,
            kms,
            config.secrets,
            &args,
        )
        .await?;
    }
    Ok(())
}

async fn serve(
    listener: BoundListener,
    store: Arc<dyn MetaStore>,
    tokens: Arc<Tokens>,
    kms: Option<KmsBackend>,
    secrets: Option<SecretsSettings>,
    args: &Args,
) -> Result<(), Box<dyn Error>> {
    let repo = Arc::new(IamRepo::from_shared(store.clone()));
    let kms = kms.map(|backend| {
        cv_kms::Kms::new(store.clone(), repo.clone(), backend.transit)
            .with_clock_skew_allowance(backend.clock_skew_allowance)
    });
    let secrets = secrets
        .map(|settings| {
            let kms = kms.clone().ok_or(config::ConfigError::Invalid(
                "Secrets requires KMS Transit configuration",
            ))?;
            settings.connect(store.clone(), cv_kms::Envelope::new(kms))
        })
        .transpose()?;
    if args.init_admin {
        let mut stdout = io::stdout();
        let destination = match &args.secret_file {
            Some(path) => Destination::File(path),
            None if args.stdout => Destination::Writer(&mut stdout),
            None => {
                return Err("Administrator initialization requires an output destination".into())
            }
        };
        init_admin(
            store.as_ref(),
            &repo,
            args.force_new_key,
            args.keep_existing_keys,
            destination,
        )
        .await?;
    }
    let kms_worker = kms
        .clone()
        .map(|worker| tokio::spawn(async move { worker.run_worker().await }));
    let app = app(store.clone(), repo.clone(), tokens, kms, secrets.clone());
    let maintenance = tokio::spawn(run_maintenance(store, repo, secrets));
    let result = listener
        .serve(app, async {
            if let Err(error) = tokio::signal::ctrl_c().await {
                tracing::error!(%error, "Could not listen for shutdown");
            }
        })
        .await;
    if let Some(worker) = kms_worker {
        worker.abort();
        let _ = worker.await;
    }
    maintenance.abort();
    let _ = maintenance.await;
    result?;
    Ok(())
}

fn app(
    store: Arc<dyn MetaStore>,
    repo: Arc<IamRepo<dyn MetaStore>>,
    tokens: Arc<Tokens>,
    kms: Option<cv_kms::Kms>,
    secrets: Option<Secrets>,
) -> Router {
    let auth = Arc::new(IamAuth {
        repo: repo.clone(),
        tokens,
    });
    let mut routes = cv_api::router(ApiState::new(store.clone(), auth.clone(), auth.clone()))
        .merge(iam_routes::router(store, repo, auth.clone(), auth.clone()))
        .merge(tokens::router(auth.clone()));
    if let Some(kms) = kms {
        routes = routes.merge(cv_kms::routes::router(kms, auth.clone()));
    }
    if let Some(secrets) = secrets {
        routes = routes.merge(cv_secrets::router(secrets, auth));
    }
    routes
}

async fn run_maintenance(
    store: Arc<dyn MetaStore>,
    repo: Arc<IamRepo<dyn MetaStore>>,
    secrets: Option<Secrets>,
) {
    let sweeper = Sweeper::new(store.clone());
    let projects = ProjectCreates::new(store, repo);
    let mut ticks = interval(Duration::from_secs(1));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        ticks.tick().await;
        if let Err(error) = maintenance_pass(&sweeper, &projects, secrets.as_ref()).await {
            tracing::warn!(%error, "Control maintenance will retry");
        }
    }
}

async fn maintenance_pass(
    sweeper: &Sweeper<dyn MetaStore>,
    projects: &ProjectCreates,
    secrets: Option<&Secrets>,
) -> Result<(), ApiError> {
    let Some(lease) = sweeper.try_acquire().await? else {
        return Ok(());
    };
    let pass_budget = Duration::from_secs(10);
    let work = timeout(pass_budget, async {
        let (completed, swept, secrets_work) = tokio::join!(
            projects.finish_pending(&lease, 16),
            lease.sweep_once(SystemTime::now(), 128),
            async {
                if let Some(secrets) = secrets {
                    secrets.maintain(lease.fence(), pass_budget).await?;
                }
                Ok(())
            }
        );
        completed.and(swept.map(|_| ())).and(secrets_work)
    })
    .await;
    let released = lease.release().await;
    work.map_err(|_| ApiError::Unavailable("Control maintenance timed out".into()))?
        .and(released)
}
