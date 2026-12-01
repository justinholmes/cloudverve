mod auth;
mod config;
mod tokens;

#[cfg(test)]
mod tests;

use std::{
    error::Error,
    io::{self, Write},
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
use cv_token::FileKeyProvider;
use tokio::{
    net::TcpListener,
    time::{interval, timeout, MissedTickBehavior},
};

use auth::IamAuth;
use config::Config;
use tokens::Tokens;

const ADMIN_PROJECT: &str = "control-admin";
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
    #[arg(long)]
    init_admin: bool,
    /// Issue another key for the original bootstrap owner.
    #[arg(long, requires = "init_admin")]
    force_new_key: bool,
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
    let listener = TcpListener::bind(config.listen).await?;
    if let Some(raft) = config.meta {
        let raft = Arc::new(RaftStore::start(raft).await?);
        let result = async {
            if args.init_raft {
                raft.initialize().await?;
            }
            serve(listener, raft.clone(), tokens, &args).await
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
        serve(listener, Arc::new(MemStore::new()), tokens, &args).await?;
    }
    Ok(())
}

async fn serve(
    listener: TcpListener,
    store: Arc<dyn MetaStore>,
    tokens: Arc<Tokens>,
    args: &Args,
) -> Result<(), Box<dyn Error>> {
    let repo = Arc::new(IamRepo::from_shared(store.clone()));
    if args.init_admin {
        init_admin(&repo, args.force_new_key, io::stdout()).await?;
    }
    let app = app(store.clone(), repo.clone(), tokens);
    let address = listener.local_addr()?;
    let maintenance = tokio::spawn(run_maintenance(store, repo));
    tracing::info!(%address, "Control API listening");
    let result = axum::serve(listener, app)
        .with_graceful_shutdown(async {
            if let Err(error) = tokio::signal::ctrl_c().await {
                tracing::error!(%error, "Could not listen for shutdown");
            }
        })
        .await;
    maintenance.abort();
    let _ = maintenance.await;
    result?;
    Ok(())
}

fn app(
    store: Arc<dyn MetaStore>,
    repo: Arc<IamRepo<dyn MetaStore>>,
    tokens: Arc<Tokens>,
) -> Router {
    let auth = Arc::new(IamAuth {
        repo: repo.clone(),
        tokens,
    });
    cv_api::router(ApiState::new(store.clone(), auth.clone(), auth.clone()))
        .merge(iam_routes::router(
            store,
            repo,
            auth.clone(),
            auth.clone(),
            format!("projects/{ADMIN_PROJECT}"),
        ))
        .merge(tokens::router(auth))
}

async fn init_admin(
    repo: &IamRepo<dyn MetaStore>,
    force_new_key: bool,
    mut output: impl Write,
) -> Result<(), Box<dyn Error>> {
    let (key_id, secret) = repo
        .bootstrap_owner(ADMIN_PROJECT, ADMIN_ACCOUNT, force_new_key)
        .await?;
    writeln!(output, "{key_id} {secret}")?;
    output.flush()?;
    Ok(())
}

async fn run_maintenance(store: Arc<dyn MetaStore>, repo: Arc<IamRepo<dyn MetaStore>>) {
    let sweeper = Sweeper::new(store.clone());
    let projects = ProjectCreates::new(store, repo);
    let mut ticks = interval(Duration::from_secs(1));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        ticks.tick().await;
        if let Err(error) = maintenance_pass(&sweeper, &projects).await {
            tracing::warn!(%error, "Control maintenance will retry");
        }
    }
}

async fn maintenance_pass(
    sweeper: &Sweeper<dyn MetaStore>,
    projects: &ProjectCreates,
) -> Result<(), ApiError> {
    let Some(lease) = sweeper.try_acquire().await? else {
        return Ok(());
    };
    let work = timeout(Duration::from_secs(10), async {
        let completed = projects.finish_pending(&lease, 16).await;
        let swept = lease.sweep_once(SystemTime::now(), 128).await;
        completed.and(swept.map(|_| ()))
    })
    .await;
    let released = lease.release().await;
    work.map_err(|_| ApiError::Unavailable("Control maintenance timed out".into()))?
        .and(released)
}
