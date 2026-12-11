use std::{
    error::Error,
    ffi::OsStr,
    io::{self, Read},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use clap::Parser;
use cv_fabric::{
    service::{HttpJwks, HttpTokenExchange, IssuerKeys, ServiceCa, ServiceTrust, ServiceVerifier},
    transport,
};
use cv_iam::ComponentKind;
use cv_node_pki::NodeIdentity;
use tokio::{net::TcpListener, sync::watch};
use tonic::transport::Server;

use cv_node::{
    agent::{sample_inventory, Agent},
    clients::{RegistryClients, RegistryIdentity},
    command::{CommandAuthorizer, Commands},
    config::{Settings, DEFAULT_RENEW_INTERVAL_MS},
};

#[derive(Parser)]
#[command(about = "Cloudverve node agent")]
struct Args {
    /// Read settings from this TOML file before applying CV_NODE__ overrides.
    #[arg(long)]
    config: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    use cv_node::storage::benchmark::{qualification_worker, WORKER_FLAG};
    let mut args = std::env::args_os().skip(1);
    let flag = args.next();
    if flag.as_deref() == Some(OsStr::new(WORKER_FLAG)) {
        let payload = args
            .next()
            .ok_or_else(|| io::Error::other("missing qualification request"))?;
        let payload = payload.to_str().filter(|_| args.next().is_none());
        let Some(payload) = payload else {
            return Err(io::Error::other("invalid qualification request").into());
        };
        return Ok(qualification_worker(payload)?);
    }
    if flag.as_deref() == Some(OsStr::new("--storage-watchdog")) {
        let path = args
            .next()
            .filter(|_| args.next().is_none())
            .ok_or_else(|| io::Error::other("missing storage watchdog state"))?;
        // Node-configured paths travel on stdin across the cleared environment.
        let mut paths = Vec::new();
        io::stdin().take(64 * 1024 + 1).read_to_end(&mut paths)?;
        if paths.len() > 64 * 1024 {
            return Err(io::Error::other("oversized watchdog host tool configuration").into());
        }
        let paths: cv_hostcmd::ToolPaths = if paths.is_empty() {
            cv_hostcmd::ToolPaths::default()
        } else {
            serde_json::from_slice(&paths)?
        };
        paths.init()?;
        return Ok(cv_node::storage::watchdog::run(path.into())?);
    }
    tracing_subscriber::fmt().with_writer(io::stderr).init();
    let started = async {
        let settings = Settings::load(Args::parse().config.as_deref())?;
        run(settings).await
    };
    tokio::select! {
        result = started => result,
        signal = tokio::signal::ctrl_c() => Ok(signal?),
    }
}

async fn run(settings: Settings) -> Result<(), Box<dyn Error>> {
    settings.init_host_tools()?;
    let roots = cv_tls::load_roots(&settings.trust_roots)?;
    let mut command_methods = std::collections::BTreeMap::new();
    let command_cas = settings
        .service_identity
        .command_cas
        .into_iter()
        .map(|ca| {
            let mut certificates = cv_tls::load_cert_chain(&ca.ca_pem)?;
            if certificates.len() != 1 {
                return Err(std::io::Error::other(
                    "command CA file must contain exactly one certificate",
                ));
            }
            let certificate = certificates.remove(0);
            command_methods.insert(
                cv_fabric::service::certificate_thumbprint(certificate.as_ref()),
                ca.methods,
            );
            Ok(ServiceCa {
                region: ca.region,
                component: ComponentKind::Control,
                certificate,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let trust = Arc::new(ServiceTrust::new(command_cas)?);
    if trust.roots().roots.iter().any(|ca| {
        roots
            .roots
            .iter()
            .any(|root| ca.subject_public_key_info == root.subject_public_key_info)
    }) {
        return Err("command and registry credentials require distinct CA keys".into());
    }
    let assignment = settings.pki.assignment_id.clone();
    let identity = Arc::new(
        NodeIdentity::load_or_bootstrap(
            settings
                .pki
                .into_config(settings.node_id.clone(), settings.trust_roots)?,
        )
        .await?,
    );
    let issuer_ca = cv_tls::load_roots(&settings.service_identity.issuer_ca)?;
    let issuer = Arc::new(IssuerKeys::new(
        settings.service_identity.issuer.clone(),
        Arc::new(HttpJwks::new(
            &settings.service_identity.issuer,
            issuer_ca.clone(),
        )?),
        Duration::from_secs(30),
    )?);
    let exchange = Arc::new(HttpTokenExchange::new(
        settings.service_identity.token_endpoint.parse()?,
        issuer_ca,
        settings
            .service_identity
            .token_server
            .ok_or("token issuer binding is required")?,
    )?);
    let server_tls = transport::server_tls(identity.server_resolver(), trust.roots().clone())?;
    let listener = TcpListener::bind(settings.listen.expect("validated listener")).await?;
    let clients = RegistryClients::new(
        &settings.node_id,
        settings.control_endpoints,
        roots,
        RegistryIdentity {
            identity,
            issuer: issuer.clone(),
            exchange,
            client_id: settings.service_identity.client_id,
        },
    );
    let (generation, active) = watch::channel(None);
    let (roles, assigned) = watch::channel(settings.roles_hint);
    let (observed_inventory, inventory) = watch::channel(None);
    let verifier = ServiceVerifier::new(
        trust,
        issuer,
        Arc::new(CommandAuthorizer {
            registry: clients.clone(),
            generation: active,
            methods: command_methods,
        }),
    );
    let commands = Commands::new(
        &settings.node_id,
        &settings.region,
        &assignment,
        verifier,
        assigned.clone(),
    );
    let agent = Agent {
        clients,
        address: settings.fabric_address,
        region: settings.region,
        zone: settings.zone,
        renew_every: Duration::from_millis(
            settings
                .renew_interval_millis
                .unwrap_or(DEFAULT_RENEW_INTERVAL_MS)
                .into(),
        ),
    };
    let underlay = settings
        .network
        .map(|network| network.underlay)
        .zip(commands.network_path_health());
    let poll_interval = Duration::from_secs(settings.inventory.poll_interval_seconds);
    let server = Server::builder()
        .timeout(transport::RPC_TIMEOUT)
        .max_connection_age(Duration::from_secs(30 * 60))
        .max_connection_age_grace(transport::RPC_TIMEOUT)
        .add_service(commands.into_rpc())
        .serve_with_incoming(transport::incoming(listener, server_tls));
    tokio::select! {
        result = server => Ok(result?),
        result = agent.run(roles, inventory, generation) => Ok(result?),
        result = sample_inventory(settings.inventory.into(), poll_interval, assigned, observed_inventory, underlay) => Ok(result?),
    }
}
