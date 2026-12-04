mod auth;
mod bootstrap;
mod config;
mod node_pki_cli;
mod nodes;
mod system_management;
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
use cv_control::{
    listener::BoundListener,
    network::{network_routes, NetworkRepo, NetworkSettings},
    service_tokens::{ServiceIdentitySettings, ServiceTokens},
};
use cv_iam::IamRepo;
use cv_meta::{MemStore, MetaStore, RaftStore};
use cv_registry::RegistryRepo;
use cv_secrets::Secrets;
use cv_token::FileKeyProvider;
use tokio::time::{interval, timeout, MissedTickBehavior};

use auth::IamAuth;
use bootstrap::{init_admin, init_system, Destination, NodeBootstrap};
use config::{Config, KmsBackend, SecretsSettings};
use nodes::{FabricRegistry, RegionalRegistry};
use tokens::Tokens;

const ADMIN_PROJECT: &str = "first-project";
const ADMIN_ACCOUNT: &str = "admin";

#[derive(Parser)]
#[command(about = "Cloudverve control plane")]
struct Args {
    #[command(subcommand)]
    command: Option<node_pki_cli::Command>,
    /// Read settings from this TOML file before applying CV_CONTROL__ overrides.
    #[arg(long)]
    config: Option<PathBuf>,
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
    if let Some(command) = args.command {
        return command.run().await;
    }
    let config = Config::load(args.config.as_deref())?;
    let bootstrap = config
        .bootstrap
        .map(|settings| {
            settings.validate(
                config.meta.as_ref(),
                config
                    .registry
                    .as_ref()
                    .map(|registry| (registry.region.as_str(), registry.node_id.as_str())),
                config.service_identity.as_ref(),
            )
        })
        .transpose()?;
    if let (Some(_), Some(registry), Some(meta)) = (&bootstrap, &config.registry, &config.meta) {
        registry.check_meta_isolation(&meta.tls)?;
    }
    let service_region = config
        .service_identity
        .as_ref()
        .map(|settings| settings.registry_region.clone());
    if let (Some(registry), Some(region)) = (&config.registry, &service_region) {
        if registry.region != *region {
            return Err("registry.region and service_identity.registry_region must match".into());
        }
    }
    let mut tokens = Tokens::new(
        config.issuer,
        config.audience,
        config.token_ttl_secs,
        Arc::new(FileKeyProvider::open(&config.signing_key_dir)?),
    )?;
    let kms = config.kms.map(|kms| kms.connect()).transpose()?;
    let raft = match config.meta {
        Some(config) => Some(Arc::new(RaftStore::start(config).await?)),
        None => None,
    };
    let (store, local): (Arc<dyn MetaStore>, Arc<dyn MetaStore>) = match &raft {
        Some(raft) => (raft.clone(), Arc::new(raft.leader_local())),
        None => {
            let memory = Arc::new(MemStore::new());
            (memory.clone(), memory)
        }
    };
    let result = async {
        let service = prepare_service(
            config.service_identity,
            &mut tokens,
            local,
            raft.as_deref(),
            bootstrap.as_ref(),
        )
        .await?;
        let http = BoundListener::bind(config.listen, config.tls).await?;
        let issuer_retirement = bootstrap.and_then(|bootstrap| bootstrap.issuer_retirement);
        let fabric = match config.registry {
            Some(settings) => Some(
                FabricRegistry::bind(
                    settings,
                    store.clone(),
                    issuer_retirement.clone(),
                    service.as_ref().map(|endpoint| endpoint.tokens.as_ref()),
                )
                .await?,
            ),
            None => None,
        };
        let registry = match (&fabric, service_region) {
            (Some(fabric), _) => Some(fabric.repo.clone()),
            (None, Some(region)) => Some(Arc::new(
                RegistryRepo::new(store.clone(), region)?.with_issuer_retirement(issuer_retirement),
            )),
            (None, None) => None,
        };
        serve(
            Endpoints {
                http,
                fabric,
                service,
                network: config.network,
            },
            store,
            Arc::new(tokens),
            kms,
            config.secrets,
            registry,
            &args,
        )
        .await
    }
    .await;
    if let Some(raft) = raft.and_then(Arc::into_inner) {
        let shutdown = raft.shutdown().await;
        result?;
        shutdown?;
    } else {
        result?;
    }
    Ok(())
}

struct Endpoints {
    http: BoundListener,
    fabric: Option<FabricRegistry>,
    service: Option<ServiceEndpoint>,
    network: Option<NetworkSettings>,
}

struct ServiceEndpoint {
    tokens: Arc<ServiceTokens>,
    listener: BoundListener,
}

async fn prepare_service(
    settings: Option<ServiceIdentitySettings>,
    tokens: &mut Tokens,
    local: Arc<dyn MetaStore>,
    raft: Option<&RaftStore>,
    bootstrap: Option<&NodeBootstrap>,
) -> Result<Option<ServiceEndpoint>, Box<dyn Error>> {
    let service = settings
        .map(|settings| {
            let regional_stores = [(settings.registry_region.clone(), local.clone())].into();
            tokens.service_issuer(settings, local.clone(), regional_stores)
        })
        .transpose()?;
    init_system(local, raft, service.as_ref(), bootstrap).await?;
    if let Some(service) = service {
        tokens.advertise_mtls(service.endpoint())?;
        let listener = service.bind().await?;
        return Ok(Some(ServiceEndpoint {
            tokens: Arc::new(service),
            listener,
        }));
    }
    Ok(None)
}

async fn shutdown() {
    if let Err(error) = tokio::signal::ctrl_c().await {
        tracing::error!(%error, "Could not listen for shutdown");
    }
}

async fn serve(
    endpoints: Endpoints,
    store: Arc<dyn MetaStore>,
    tokens: Arc<Tokens>,
    kms: Option<KmsBackend>,
    secrets: Option<SecretsSettings>,
    registry: Option<RegionalRegistry>,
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
    let Endpoints {
        http,
        fabric,
        service,
        network,
    } = endpoints;
    let network = if let Some(settings) = network {
        if registry
            .as_ref()
            .is_some_and(|registry| registry.region() != settings.region)
        {
            return Err(ApiError::InvalidArgument(
                "Network and registry regions must match".into(),
            )
            .into());
        }
        let network = Arc::new(NetworkRepo::new(store.clone(), settings).await?);
        let auth = Arc::new(IamAuth {
            repo: repo.clone(),
            tokens: tokens.clone(),
        });
        Some(network_routes(network, auth.clone(), auth))
    } else {
        None
    };
    let mut app = app(
        store.clone(),
        repo.clone(),
        tokens,
        kms.clone(),
        secrets.clone(),
        registry,
        service.is_some(),
    );
    if let Some(network) = network {
        app = app.merge(network);
    }
    let kms_worker = kms.map(|worker| tokio::spawn(async move { worker.run_worker().await }));
    let maintenance = tokio::spawn(run_maintenance(store, repo, secrets));
    let http = async {
        match service {
            Some(service) => tokio::try_join!(
                http.serve(app, shutdown()),
                service.listener.serve(service.tokens.router(), shutdown()),
            )
            .map(|_| ()),
            None => http.serve(app, shutdown()).await,
        }
    };
    let result: Result<(), Box<dyn Error>> = if let Some(fabric) = fabric {
        tokio::select! {
            result = http => result.map_err(Into::into),
            result = fabric.serve() => result.map_err(Into::into),
        }
    } else {
        http.await.map_err(Into::into)
    };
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
    registry: Option<RegionalRegistry>,
    system_management: bool,
) -> Router {
    let auth = Arc::new(IamAuth {
        repo: repo.clone(),
        tokens,
    });
    let mut routes = cv_api::router(ApiState::new(store.clone(), auth.clone(), auth.clone()))
        .merge(iam_routes::router(
            store.clone(),
            repo,
            auth.clone(),
            auth.clone(),
        ))
        .merge(tokens::router(auth.clone()));
    if system_management {
        routes = routes.merge(system_management::router(auth.clone()));
    }
    if let Some(kms) = kms {
        routes = routes.merge(cv_kms::routes::router(kms, auth.clone()));
    }
    if let Some(registry) = registry {
        routes = routes.merge(nodes::router(registry, auth.clone(), auth.clone()));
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
