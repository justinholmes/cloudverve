mod agent;

use cv_node::{clients, command, config};

use std::{error::Error, ffi::OsStr, io, path::PathBuf, time::Duration};

use clap::Parser;
use cv_fabric::{transport, ClientTls};
use cv_node_pki::NodeIdentity;
use tokio::{net::TcpListener, sync::watch};
use tonic::transport::Server;

use crate::{
    agent::{sample_inventory, Agent},
    clients::RegistryClients,
    command::{CommandAuthority, Commands},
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
    let roots = cv_tls::load_roots(&settings.trust_roots)?;
    let (authority, server_roots) = CommandAuthority::load(settings.command_grants, &roots)?;
    let identity = NodeIdentity::load_or_bootstrap(
        settings
            .pki
            .into_config(settings.node_id.clone(), settings.trust_roots)?,
    )
    .await?;
    let client_tls = ClientTls::new(roots, identity.client_resolver(), vec![b"h2".to_vec()]);
    let server_tls = transport::server_tls(identity.server_resolver(), server_roots)?;
    let listener = TcpListener::bind(settings.listen.expect("validated listener")).await?;
    let clients =
        RegistryClients::new(&settings.node_id, &settings.control_endpoints, &client_tls)?;
    let (generation, active) = watch::channel(None);
    let (roles, assigned) = watch::channel(settings.roles_hint);
    let (observed_inventory, inventory) = watch::channel(None);
    let commands = Commands::new(&settings.node_id, authority, clients.clone(), active);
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

#[cfg(test)]
mod tests;
