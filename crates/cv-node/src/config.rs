use std::{
    collections::BTreeSet,
    error::Error,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use cv_fabric::{
    transport::{parse_address, FabricEndpoint},
    valid_node_id,
};
use cv_iam::resource::{valid_id, valid_uuid};
use cv_node_inventory::{InventoryConfig, ProbeCommands, Role};
use cv_node_pki::{AppRoleConfig, NodePkiConfig, OpenBaoConfig, FABRIC_NODE_ROLE};
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

pub const DEFAULT_RENEW_INTERVAL_MS: u32 = 5_000;

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CommandMethod {
    Ping,
    Describe,
    PingStream,
    EnsureProjectNetwork,
    AttachVmNetwork,
    DetachVmNetwork,
    ApplyProjectFirewall,
    RemoveProjectNetwork,
    DescribeProjectNetwork,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CommandGrant {
    pub node_id: String,
    pub ca_pem: PathBuf,
    pub methods: Vec<CommandMethod>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub node_id: String,
    pub region: String,
    pub zone: String,
    pub listen: Option<SocketAddr>,
    pub fabric_address: String,
    pub control_endpoints: Vec<FabricEndpoint>,
    pub trust_roots: PathBuf,
    pub roles_hint: Vec<Role>,
    pub command_grants: Vec<CommandGrant>,
    pub inventory: InventorySettings,
    pub network: Option<NetworkSettings>,
    pub pki: Pki,
    #[serde(default)]
    pub renew_interval_millis: Option<u32>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkSettings {
    pub underlay: cv_net::overlay::Underlay,
    pub journal_directory: PathBuf,
    pub journal_capacity: usize,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InventorySettings {
    root: PathBuf,
    memory_reserve_bytes: u64,
    reserved_block_devices: BTreeSet<PathBuf>,
    pub poll_interval_seconds: u64,
    ip: PathBuf,
    bpftool: PathBuf,
    cloud_hypervisor: PathBuf,
    drbdadm: PathBuf,
    nft: PathBuf,
    command_timeout_seconds: u64,
}

impl Default for InventorySettings {
    fn default() -> Self {
        let settings = InventoryConfig::default();
        Self {
            root: settings.root,
            memory_reserve_bytes: settings.memory_reserve_bytes,
            reserved_block_devices: settings.reserved_block_devices,
            poll_interval_seconds: 1,
            ip: settings.commands.ip,
            bpftool: settings.commands.bpftool,
            cloud_hypervisor: settings.commands.cloud_hypervisor,
            drbdadm: settings.commands.drbdadm,
            nft: settings.commands.nft,
            command_timeout_seconds: settings.commands.timeout.as_secs(),
        }
    }
}

impl From<InventorySettings> for InventoryConfig {
    fn from(settings: InventorySettings) -> Self {
        Self {
            root: settings.root,
            memory_reserve_bytes: settings.memory_reserve_bytes,
            reserved_block_devices: settings.reserved_block_devices,
            commands: ProbeCommands {
                ip: settings.ip,
                bpftool: settings.bpftool,
                cloud_hypervisor: settings.cloud_hypervisor,
                drbdadm: settings.drbdadm,
                nft: settings.nft,
                timeout: Duration::from_secs(settings.command_timeout_seconds),
            },
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Pki {
    cache_path: PathBuf,
    addr: String,
    ca_pem: PathBuf,
    timeout_seconds: u64,
    pki_mount: String,
    pki_role: String,
    assignment_id: String,
    instance_id: String,
    cert_auth_mount: String,
    approle: Option<AppRole>,
}

impl Default for Pki {
    fn default() -> Self {
        Self {
            cache_path: PathBuf::new(),
            addr: String::new(),
            ca_pem: PathBuf::new(),
            timeout_seconds: 5,
            pki_mount: "pki".into(),
            pki_role: FABRIC_NODE_ROLE.into(),
            assignment_id: String::new(),
            instance_id: String::new(),
            cert_auth_mount: "cert".into(),
            approle: None,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AppRole {
    auth_mount: String,
    role_name: String,
    role_id: String,
    secret_id_file: PathBuf,
    secret_id_lookup_token: Option<String>,
}

impl Settings {
    pub fn load(path: Option<&Path>) -> Result<Self, Box<dyn Error>> {
        let settings = cv_config::load::<Self>(path, "CV_NODE__")?;
        settings.validate()?;
        Ok(settings)
    }

    fn validate(&self) -> Result<(), Box<dyn Error>> {
        if !valid_node_id(&self.node_id) || !valid_id(&self.region) || !valid_id(&self.zone) {
            return Err("valid node_id, region and zone are required".into());
        }
        if self.listen.is_none_or(|address| address.port() == 0) {
            return Err("listen must be a socket address with a nonzero port".into());
        }
        parse_address(&self.fabric_address)?;
        if self.control_endpoints.is_empty() {
            return Err("at least one control endpoint is required".into());
        }
        for endpoint in &self.control_endpoints {
            parse_address(&endpoint.address)?;
            if !valid_node_id(&endpoint.node_id) {
                return Err("invalid control endpoint node ID".into());
            }
        }
        if self
            .command_grants
            .iter()
            .any(|grant| !valid_node_id(&grant.node_id) || grant.methods.is_empty())
        {
            return Err(
                "each command grant requires a valid node ID and at least one method".into(),
            );
        }
        if let Some(network) = &self.network {
            network.underlay.validate()?;
            if !network.journal_directory.is_absolute() || network.journal_capacity == 0 {
                return Err(
                    "network journal requires an absolute directory and positive capacity".into(),
                );
            }
        }
        if !(1..=30).contains(&self.inventory.poll_interval_seconds)
            || !(1..=30).contains(&self.inventory.command_timeout_seconds)
        {
            return Err("inventory intervals must be between 1 and 30 seconds".into());
        }
        if !(1..3_600_000).contains(
            &self
                .renew_interval_millis
                .unwrap_or(DEFAULT_RENEW_INTERVAL_MS),
        ) {
            return Err(
                "renew_interval_millis must be positive and shorter than 3600 seconds".into(),
            );
        }
        if [&self.trust_roots, &self.pki.cache_path, &self.pki.ca_pem]
            .iter()
            .any(|path| path.as_os_str().is_empty())
            || self.pki.timeout_seconds == 0
        {
            return Err(
                "trust_roots, PKI cache, PKI CA and a positive PKI timeout are required".into(),
            );
        }
        self.pki.identifiers()?;
        Ok(())
    }
}

impl Pki {
    fn identifiers(&self) -> Result<(Uuid, Uuid), Box<dyn Error>> {
        let parse = |id: &str| {
            Uuid::parse_str(id)
                .ok()
                .filter(|uuid| valid_uuid(id) && !uuid.is_nil())
                .ok_or("PKI requires canonical non-nil assignment_id and instance_id")
        };
        Ok((parse(&self.assignment_id)?, parse(&self.instance_id)?))
    }

    pub fn into_config(
        self,
        node_id: String,
        node_ca_pem: PathBuf,
    ) -> Result<NodePkiConfig, Box<dyn Error>> {
        let addr = Url::parse(&self.addr).map_err(|_| "invalid PKI HTTPS address")?;
        if addr.scheme() != "https" {
            return Err("PKI requires an HTTPS address".into());
        }
        let (assignment_id, instance_id) = self.identifiers()?;
        Ok(NodePkiConfig {
            node_id,
            assignment_id,
            instance_id,
            cache_path: self.cache_path,
            node_ca_pem,
            openbao: OpenBaoConfig {
                addr,
                ca_pem: self.ca_pem,
                timeout: Duration::from_secs(self.timeout_seconds),
            },
            pki_mount: self.pki_mount,
            pki_role: self.pki_role,
            cert_auth_mount: self.cert_auth_mount,
            approle: self.approle.map(|role| AppRoleConfig {
                auth_mount: role.auth_mount,
                role_name: role.role_name,
                role_id: role.role_id.into(),
                secret_id_file: role.secret_id_file,
                secret_id_lookup_token: role.secret_id_lookup_token.map(Into::into),
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    #[test]
    fn loads_ordered_endpoints_and_nested_settings() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        write!(
            file,
            r#"
            node_id = "node-a"
            region = "region-a"
            zone = "zone-a"
            listen = "127.0.0.1:8443"
            fabric_address = "node-a.example.internal:8443"
            trust_roots = "region-ca.pem"
            roles_hint = ["compute"]
            renew_interval_millis = 500
            control_endpoints = [
                {{ address = "192.0.2.10:8444", node_id = "control-a" }},
                {{ address = "[2001:db8::1]:8444", node_id = "control-b" }},
            ]

            [pki]
            addr = "https://pki.example.internal"
            ca_pem = "pki-ca.pem"
            cache_path = "identity.pem"
            assignment_id = "d2db141e-95c2-42ba-9bc2-aca90970166b"
            instance_id = "9d289dc1-589f-4497-9d9c-1b1042b76795"

            [inventory]
            reserved_block_devices = ["/dev/vdb"]

            [[command_grants]]
            node_id = "control-a"
            ca_pem = "command-ca.pem"
            methods = ["ping", "describe"]
        "#
        )
        .unwrap();
        let settings = Settings::load(Some(file.path())).unwrap();
        assert_eq!(settings.control_endpoints[0].node_id, "control-a");
        assert_eq!(settings.control_endpoints[1].address, "[2001:db8::1]:8444");
        assert_eq!(settings.roles_hint, [Role::Compute]);
        assert_eq!(settings.renew_interval_millis, Some(500));
        assert!(settings
            .inventory
            .reserved_block_devices
            .contains(Path::new("/dev/vdb")));
        assert_eq!(settings.command_grants.len(), 1);
    }
}
