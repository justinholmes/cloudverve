//! Linux gateway writer for an owned project namespace and its transit veth.

mod allocator;
mod capacity;
mod rules;
mod transit;

use std::{
    collections::BTreeSet,
    fs::{self, File},
    future::Future,
    io::{self, Write},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use transit::{TransitIdentity, VerifiedTransit};
use uuid::Uuid;

use super::{
    complete_withdrawal, retirement_proof, GatewayKernel, GatewayPlan, GatewayRecoveryRequest,
    GatewayRecoveryState, NatStage,
};
use crate::{
    kernel::NetError,
    model::{GatewaySnapshot, Ipv4Cidr, NatRetirementProof, NatSpace, NodeSession, SnapshotDigest},
    nat::{canonical_blocks, unicast, validate_snapshot},
};

/// Identity of one provisioned transit path. Keep it across writer sessions
/// and use a new generation when provisioning a replacement.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TransitPathKey {
    pub id: Uuid,
    pub generation: u64,
}

impl TransitPathKey {
    fn is_valid(self) -> bool {
        !self.id.is_nil() && self.generation != 0
    }
}

/// Supply preverified project-owned links from the host writer. Provision the
/// dedicated transit veth with [Self::create_transit_veth]. The tenant link
/// leads to the project bridge.
/// Configure host IPv4 forwarding and the uplink route before installing.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct LinuxGatewayConfig {
    pub project: String,
    pub session: NodeSession,
    pub uplink: Ipv4Addr,
    pub namespace: String,
    pub tenant_link: String,
    pub project_transit_link: String,
    pub host_transit_link: String,
    /// Identifies the ownership alias paired with the Cloudverve device group.
    #[serde(default)]
    pub transit_path: Option<TransitPathKey>,
    pub uplink_link: String,
    pub transit_peer: Ipv4Addr,
    /// Deployment-owned prefixes, including infrastructure, services and all
    /// transit pools. Same-project routing is evaluated inside the namespace.
    pub protected_ranges: Vec<Ipv4Cidr>,
    /// Path inside an existing host-writer-owned directory.
    pub journal: PathBuf,
}

#[derive(Deserialize, Serialize)]
struct Record {
    config: LinuxGatewayConfig,
    active: Option<GatewayPlan>,
    retired: Option<(GatewaySnapshot, u16)>,
    withdrawn: bool,
    installed_rules: Option<Vec<SnapshotDigest>>,
    tenant_addresses: BTreeSet<(Ipv4Addr, u8)>,
    #[serde(default)]
    path_identity: Option<PathIdentity>,
    #[serde(default)]
    fenced: bool,
    #[serde(default)]
    transit_missing: bool,
    #[serde(default)]
    retirement_session: Option<NodeSession>,
    #[serde(default)]
    gateway_revision_floor: u64,
}

impl Record {
    fn bind_session(&mut self, session: &NodeSession) {
        if self.retired.is_some() {
            // Preserve the controller's original retirement obligation
            // independently of the session authenticating the observation.
            self.retirement_session
                .get_or_insert_with(|| self.config.session.clone());
        } else if let Some(active) = &mut self.active {
            active.target = session.clone();
        }
        self.config.session = session.clone();
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct PathIdentity {
    namespace: (u64, u64),
    interfaces: [u64; 4],
}

/// Synchronous operations for the host's single networking writer.
pub struct LinuxGateway {
    config: LinuxGatewayConfig,
    table: String,
    ingress_table: String,
    local_table: String,
    gate_table: String,
    gated_transit: Option<TransitIdentity>,
    record: Option<Record>,
    allocator: Option<allocator::Allocator>,
    closed_rules: Option<(Vec<u8>, Vec<u8>, Vec<u8>)>,
}

impl LinuxGateway {
    /// Reconcile a journal with fresh committed state from the authenticated
    /// controller before verifying or adopting live forwarding. An initial
    /// open without a journal still requires committed intent to install.
    pub async fn open<F, R>(config: LinuxGatewayConfig, recover: F) -> Result<Self, NetError>
    where
        F: FnOnce(GatewayRecoveryRequest) -> R,
        R: Future<Output = Result<GatewayRecoveryState, NetError>>,
    {
        config.validate()?;
        let journal_error = |reason: &dyn std::fmt::Display| {
            kernel_error(format!(
                "gateway journal {}: {reason}",
                config.journal.display()
            ))
        };
        let loaded = match fs::read(&config.journal) {
            Ok(data) => {
                let record: Record =
                    serde_json::from_slice(&data).map_err(|err| journal_error(&err))?;
                if !record
                    .config
                    .transit_path
                    .is_some_and(TransitPathKey::is_valid)
                {
                    return Err(journal_error(
                        &"missing or invalid transit ownership markers",
                    ));
                }
                check_session_change(&record.config, &config)?;
                Some(record)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => return Err(journal_error(&err)),
        };
        let path_name = format!(
            "{:08x}_{}",
            u32::from(config.uplink),
            config.project.replace('-', "_"),
        );
        let table = format!("cv_nat_{path_name}");
        let link = config
            .uplink_link
            .bytes()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let ingress_table = format!("cv_nat_ingress_{:08x}_{link}", u32::from(config.uplink));
        let local_table = format!("cv_nat_routes_{}", config.project.replace('-', "_"));
        let gate_table = format!("cv_nat_gate_{path_name}");
        let mut writer = Self {
            config,
            table,
            ingress_table,
            local_table,
            gate_table,
            gated_transit: None,
            record: None,
            allocator: None,
            closed_rules: None,
        };
        let decision = match loaded {
            Some(record) => {
                writer.record = Some(record);
                writer.recover_journal(recover).await
            }
            None => writer.verify_uninstalled(),
        };
        if let Err(error) = decision {
            return match writer.fence_failed_recovery() {
                Ok(()) => Err(error),
                Err(fence) => Err(kernel_error(format!("{error}; {fence}"))),
            };
        }
        Ok(writer)
    }

    async fn recover_journal<F, R>(&mut self, recover: F) -> Result<(), NetError>
    where
        F: FnOnce(GatewayRecoveryRequest) -> R,
        R: Future<Output = Result<GatewayRecoveryState, NetError>>,
    {
        let request = self
            .recovery_request()
            .ok_or_else(|| kernel_error("gateway journal has no committed path"))?;
        if !self.withdrawn() {
            // The kernel gate outlives this future and the writer process.
            self.hold_recovery_transit(request.gateway.transit)?;
        }
        let state = recover(request.clone()).await?;
        if !self.withdrawn() {
            // The remaining path operations use the configured names.
            self.verified_transit()?.require_configured_names()?;
        }
        self.recover_path(&request, state)?;
        if !self.withdrawn() {
            self.restore_allocator()?;
            self.release_transit()?;
        }
        Ok(())
    }

    fn restore_allocator(&mut self) -> Result<(), NetError> {
        let plan = self
            .record
            .as_ref()
            .filter(|record| record.retired.is_none() && record.installed_rules.is_some())
            .and_then(|record| record.active.as_ref())
            .filter(|plan| allocator::needed(&plan.gateway));
        if let Some(plan) = plan {
            self.allocator = Some(allocator::Allocator::start(
                plan.gateway.clone(),
                plan.zone,
            )?);
        }
        Ok(())
    }

    fn verify_uninstalled(&self) -> Result<(), NetError> {
        let host_rules = self.table_exists(false)?;
        if !host_rules {
            if let Some(host) = self.host_transit()? {
                host.fence(|| Ok(()))?;
            }
        }
        if host_rules || self.table_exists(true)? {
            return Err(kernel_error(
                "live gateway rules are missing their durable journal",
            ));
        }
        Ok(())
    }

    fn recovery_request(&self) -> Option<GatewayRecoveryRequest> {
        let record = self.record.as_ref()?;
        let gateway = record
            .retired
            .as_ref()
            .map(|(gateway, _)| gateway)
            .or_else(|| record.active.as_ref().map(|plan| &plan.gateway))?;
        Some(GatewayRecoveryRequest {
            gateway: gateway.clone(),
            revision_floor: record.gateway_revision_floor.max(gateway.revision),
            previous: record
                .retirement_session
                .as_ref()
                .unwrap_or(&record.config.session)
                .clone(),
            target: self.config.session.clone(),
            retiring: record.retired.is_some(),
        })
    }

    fn recover_path(
        &mut self,
        request: &GatewayRecoveryRequest,
        state: GatewayRecoveryState,
    ) -> Result<(), NetError> {
        let gateway = match &state {
            GatewayRecoveryState::Active(gateway)
            | GatewayRecoveryState::Withdraw { gateway, .. } => gateway,
        };
        validate_snapshot(gateway)?;
        self.check_path(gateway)?;
        let record = self.record.as_ref().expect("recovery has a journal");
        let installed = canonical_blocks(request.gateway.uplink, &request.gateway.blocks)
            .ok_or_else(|| kernel_error("invalid journal gateway blocks"))?;
        let committed = canonical_blocks(gateway.uplink, &gateway.blocks)
            .ok_or_else(|| kernel_error("invalid committed gateway blocks"))?;
        if gateway.transit != request.gateway.transit
            || gateway.revision < request.gateway.revision.max(record.gateway_revision_floor)
            || !installed.is_subset(&committed)
        {
            return Err(kernel_error(
                "committed gateway recovery scope does not cover the journal",
            ));
        }

        match state {
            GatewayRecoveryState::Active(gateway) => {
                if request.retiring {
                    return Err(kernel_error(
                        "committed active state conflicts with local retirement",
                    ));
                }
                self.adopt_installed(gateway.revision)
            }
            GatewayRecoveryState::Withdraw {
                gateway,
                original,
                finalized,
            } => {
                if original.node != request.previous.node
                    || original.generation < request.previous.generation
                    || original.generation > request.target.generation
                {
                    return Err(kernel_error(
                        "committed retirement session does not cover the journal",
                    ));
                }
                let zone = record
                    .retired
                    .as_ref()
                    .map(|(_, zone)| *zone)
                    .or_else(|| record.active.as_ref().map(|plan| plan.zone))
                    .ok_or_else(|| kernel_error("local gateway zone is unavailable"))?;
                self.begin_retirement_for(&gateway, zone, &original)?;
                if finalized && !self.withdrawn() {
                    // The controller may already have reused the transit or
                    // zone. Fence the uncertain path without flushing either.
                    return Err(kernel_error(
                        "finalized gateway has no durable local withdrawal proof",
                    ));
                }
                if !self.withdrawn() {
                    self.fence_transit()?;
                    complete_withdrawal(self)?;
                }
                let mut record = self
                    .record
                    .take()
                    .expect("verified retirement has a journal");
                record.bind_session(&self.config.session);
                self.save(record)
            }
        }
    }

    fn adopt_installed(&mut self, revision: u64) -> Result<(), NetError> {
        let record = self.record.as_ref().expect("recovery has a journal");
        let active = record
            .active
            .as_ref()
            .ok_or_else(|| kernel_error("gateway recovery requires active intent"))?;
        let identity = self.path_identity()?;
        if record
            .path_identity
            .as_ref()
            .is_some_and(|path| *path != identity)
        {
            return Err(kernel_error(
                "gateway path identity changed during recovery",
            ));
        }
        if let Some(rules) = record.installed_rules.as_deref() {
            if record.fenced
                || record.path_identity.is_none()
                || !self.rules_match(Some(rules))?
                || !self.path_ready(&active.gateway)?
            {
                return Err(kernel_error(
                    "gateway path could not be verified for adoption",
                ));
            }
        } else {
            // The install may already be forwarding, but without a verified
            // rules digest it can only be adopted with transit fenced.
            self.fence_transit()?;
        }
        let mut record = self.record.take().expect("recovery has a journal");
        record.bind_session(&self.config.session);
        record.gateway_revision_floor = revision;
        record.fenced = record.installed_rules.is_none();
        self.save(record)
    }

    fn fence_failed_recovery(&mut self) -> Result<(), NetError> {
        if self.withdrawn() {
            return Ok(());
        }
        let fenced = self.fence_transit_links();
        self.allocator = None;
        let missing = match fenced {
            Ok(present) => !present,
            Err(_) if matches!(self.host_transit(), Ok(None)) => true,
            Err(error) => return Err(error),
        };
        if let Some(mut record) = self.record.take() {
            // Leave ownership at its last durable scope. A later authoritative
            // retry must reconcile the fenced path instead of assuming it is live.
            record.fenced = true;
            record.transit_missing = missing;
            record.installed_rules = None;
            self.save(record)?;
        }
        Ok(())
    }

    /// Return the durable receipt from a completed withdrawal, including one
    /// finished during recovery. Authenticate reports as the current session.
    pub fn withdrawal_proof(&self) -> Option<NatRetirementProof> {
        let record = self.record.as_ref().filter(|record| record.withdrawn)?;
        let (gateway, _) = record.retired.as_ref()?;
        Some(retirement_proof(gateway, self.retirement_session()))
    }

    /// Health for the observation producer. Local routing can remain usable
    /// even when one or more transport spaces have no committed capacity.
    pub fn egress_ready(&self) -> Result<bool, NetError> {
        if self.gated_transit.is_some() {
            return Ok(false);
        }
        let Some(record) = &self.record else {
            return Ok(false);
        };
        let Some(plan) = record
            .active
            .as_ref()
            .filter(|_| record.retired.is_none() && !record.transit_missing)
        else {
            return Ok(false);
        };
        for space in [NatSpace::Tcp, NatSpace::Udp, NatSpace::IcmpEcho] {
            if !plan.gateway.blocks.iter().any(|block| block.space == space) {
                return Ok(false);
            }
        }
        Ok((!allocator::needed(&plan.gateway)
            || self
                .allocator
                .as_ref()
                .is_some_and(allocator::Allocator::running))
            && self.path_ready(&plan.gateway)?
            && self.rules_match(record.installed_rules.as_deref())?
            && self.capacity_pressure()?.is_empty())
    }

    /// Protocol spaces that need another committed block. The controller can
    /// feed this observation to its allocation planner. Linux conntrack drops
    /// flows it cannot translate, including while an expansion is pending.
    pub fn capacity_pressure(&self) -> Result<BTreeSet<NatSpace>, NetError> {
        let Some(plan) = self
            .record
            .as_ref()
            .filter(|record| record.retired.is_none())
            .and_then(|record| record.active.as_ref())
        else {
            return Ok(BTreeSet::new());
        };
        let dump = self.run(
            false,
            "conntrack",
            &[
                "-L",
                "-f",
                "ipv4",
                "-w",
                &plan.zone.to_string(),
                "--orig-src",
                &plan.gateway.transit.to_string(),
            ],
            None,
        )?;
        capacity::pressure(&plan.gateway, &dump)
    }

    fn path_ready(&self, gateway: &GatewaySnapshot) -> Result<bool, NetError> {
        if self
            .host_transit()?
            .is_none_or(|host| host.name != self.config.host_transit_link)
        {
            return Ok(false);
        }
        Ok(
            self.link_flag(false, &self.config.host_transit_link, "LOWER_UP")?
                && self.link_flag(false, &self.config.uplink_link, "LOWER_UP")?
                && self.link_flag(true, &self.config.project_transit_link, "LOWER_UP")?
                && self.run(false, "sysctl", &["-n", "net.ipv4.ip_forward"], None)? == b"1\n"
                && self
                    .addresses(false, &self.config.uplink_link)?
                    .iter()
                    .any(|(ip, _)| *ip == gateway.uplink)
                && self
                    .addresses(false, &self.config.host_transit_link)?
                    .contains(&(self.config.transit_peer, 32))
                && self
                    .addresses(true, &self.config.project_transit_link)?
                    .contains(&(gateway.transit, 32))
                && self
                    .routes(false, &self.config.host_transit_link)?
                    .iter()
                    .any(|route| route["dst"].as_str() == Some(&gateway.transit.to_string()))
                && self
                    .routes(true, &self.config.project_transit_link)?
                    .iter()
                    .any(|route| {
                        route["dst"] == "default"
                            && route["gateway"].as_str()
                                == Some(&self.config.transit_peer.to_string())
                    }),
        )
    }

    fn rules_match(&self, expected: Option<&[SnapshotDigest]>) -> Result<bool, NetError> {
        let Some(expected) = expected else {
            return Ok(false);
        };
        for (namespace, table) in self.active_tables() {
            if !self.table_exists_named(namespace, table)? {
                return Ok(false);
            }
        }
        Ok(self.rule_digests()? == expected)
    }

    fn active_tables(&self) -> [(bool, &str); 4] {
        [
            (false, &self.table),
            (true, &self.table),
            (false, &self.ingress_table),
            (true, &self.local_table),
        ]
    }

    fn rule_digests(&self) -> Result<Vec<SnapshotDigest>, NetError> {
        self.active_tables()
            .into_iter()
            .map(|(ns, table)| Ok(Sha256::digest(self.read_nft(ns, table)?).into()))
            .collect()
    }

    fn path_identity(&self) -> Result<PathIdentity, NetError> {
        let transit = self.verified_transit()?;
        transit.require_configured_names()?;
        let interface = |ns, name: &str| {
            self.ip_json(ns, &["link", "show", "dev", name])?
                .first()
                .and_then(|link| link["ifindex"].as_u64())
                .ok_or_else(|| kernel_error("gateway interface identity is unavailable"))
        };
        Ok(PathIdentity {
            namespace: transit.identity.namespace,
            interfaces: [
                u64::from(transit.identity.host),
                interface(false, &self.config.uplink_link)?,
                u64::from(transit.identity.project),
                interface(true, &self.config.tenant_link)?,
            ],
        })
    }

    fn save(&mut self, record: Record) -> Result<(), NetError> {
        self.write_record(&record)?;
        // Retain restrictive intent even if directory sync fails. Publish a
        // withdrawal receipt only after the directory entry is durable.
        let synced = sync_parent(&self.config.journal);
        if !record.withdrawn || synced.is_ok() {
            self.record = Some(record);
        }
        synced
    }

    fn write_record(&self, record: &Record) -> Result<(), NetError> {
        let path = &self.config.journal;
        let mut temporary = path.as_os_str().to_owned();
        temporary.push(".pending");
        let temporary = PathBuf::from(temporary);
        let data = serde_json::to_vec(record).map_err(kernel_error)?;
        let mut file = File::create(&temporary).map_err(kernel_error)?;
        file.write_all(&data).map_err(kernel_error)?;
        file.sync_all().map_err(kernel_error)?;
        fs::rename(&temporary, path).map_err(kernel_error)
    }

    fn retirement(&self) -> Result<(&GatewaySnapshot, u16), NetError> {
        self.record
            .as_ref()
            .and_then(|record| record.retired.as_ref())
            .map(|(gateway, zone)| (gateway, *zone))
            .ok_or_else(|| kernel_error("gateway retirement has not been journaled"))
    }

    fn withdrawn(&self) -> bool {
        self.record.as_ref().is_some_and(|record| record.withdrawn)
    }

    fn tables(
        &self,
        plan: Option<&GatewayPlan>,
        gateway: &GatewaySnapshot,
        zone: u16,
        closed: bool,
    ) -> Result<(), NetError> {
        let namespace = rules::namespace(&self.config, &self.table, plan, gateway, zone, closed);
        let state = if closed {
            rules::PathState::Closed
        } else {
            rules::PathState::Active
        };
        let host = rules::host(&self.config, &self.table, plan, gateway, zone, state);
        let ingress = rules::ingress(&self.config, &self.ingress_table);
        let mut host_cmd = replace_table(&self.table, &host);
        host_cmd.push_str(&replace_table(&self.ingress_table, &ingress));
        let mut ns_cmd = replace_table(&self.table, &namespace);
        if let Some(plan) = plan {
            let local = rules::local_routes(&self.config, &self.local_table, plan);
            ns_cmd.push_str(&replace_table(&self.local_table, &local));
        }
        if closed {
            self.nft(false, &host_cmd)?;
            self.nft(true, &ns_cmd)?;
        } else {
            self.nft(true, &ns_cmd)?;
            self.nft(false, &host_cmd)?;
        }
        Ok(())
    }

    fn nft(&self, namespace: bool, commands: &str) -> Result<(), NetError> {
        self.run(namespace, "nft", &["-f", "-"], Some(commands.as_bytes()))?;
        Ok(())
    }

    fn hold_transit(&mut self) -> Result<(), NetError> {
        let transit = self.verified_transit()?;
        self.hold_verified_transit(&transit)
    }

    fn hold_recovery_transit(&mut self, address: Ipv4Addr) -> Result<(), NetError> {
        let host = self
            .host_transit()?
            .ok_or_else(transit::missing_host_transit)?;
        // Linux can flush the host route when the link goes down. Save only
        // the existing route for this transit, and restore it under the gate.
        let route = host.up.then(|| {
            self.run(
                false,
                "ip",
                &[
                    "-4",
                    "route",
                    "save",
                    "table",
                    "main",
                    "exact",
                    &format!("{address}/32"),
                    "dev",
                    &host.name,
                ],
                None,
            )
        });
        let transit = host
            .fence(|| {
                let transit = self.verified_transit()?;
                host.verify_pair(&transit)?;
                Ok(transit)
            })?
            .ok_or_else(transit::missing_host_transit)?;
        self.hold_verified_transit(&transit)?;
        if let Some(route) = route {
            let route = route?;
            host.bring_up()?;
            self.run(false, "ip", &["-4", "route", "restore"], Some(&route))?;
        }
        Ok(())
    }

    fn hold_verified_transit(&mut self, transit: &VerifiedTransit) -> Result<(), NetError> {
        if self.gated_transit.is_some() {
            return transit.require_configured_names();
        }
        let table = &self.gate_table;
        let index = transit.identity.host;
        // Keep verified routes, NAT rules and existing conntrack intact while
        // blocking IPv4 in both directions at the dedicated host transit link.
        let body = format!(
            "table ip {table} {{\n\
             chain from_project {{ type filter hook prerouting priority -450; policy accept;\n\
             iif {index} counter drop\n}}\n\
             chain to_project {{ type filter hook postrouting priority 120; policy accept;\n\
             oif {index} counter drop\n}}\n}}\n"
        );
        if let Err(error) = self.nft(false, &replace_table(table, &body)) {
            return match self.fence_transit() {
                Ok(()) => Err(error),
                Err(fence) => Err(kernel_error(format!("{error}; {fence}"))),
            };
        }
        self.gated_transit = Some(transit.identity);
        transit.require_configured_names()
    }

    fn release_transit(&mut self) -> Result<(), NetError> {
        if self.gated_transit.is_some() {
            self.verified_transit()?.require_configured_names()?;
            self.nft(false, &format!("delete table ip {}\n", self.gate_table))?;
            self.gated_transit = None;
        }
        Ok(())
    }

    fn read_table(&self, namespace: bool) -> Result<Vec<u8>, NetError> {
        self.read_nft(namespace, &self.table)
    }

    fn read_nft(&self, namespace: bool, table: &str) -> Result<Vec<u8>, NetError> {
        let dump = self.run(
            namespace,
            "nft",
            &["-s", "-j", "list", "table", "ip", table],
            None,
        )?;
        canonical_rules(&dump)
    }

    fn table_exists(&self, namespace: bool) -> Result<bool, NetError> {
        self.table_exists_named(namespace, &self.table)
    }

    fn table_exists_named(&self, namespace: bool, table: &str) -> Result<bool, NetError> {
        let data = self.run(namespace, "nft", &["-j", "list", "tables"], None)?;
        let output: serde_json::Value = serde_json::from_slice(&data).map_err(kernel_error)?;
        let tables = output["nftables"]
            .as_array()
            .ok_or_else(|| kernel_error("invalid nftables list"))?;
        Ok(tables
            .iter()
            .any(|entry| entry["table"]["family"] == "ip" && entry["table"]["name"] == table))
    }

    fn configure_path(&self, plan: &GatewayPlan) -> Result<(), NetError> {
        let config = &self.config;
        let transit = format!("{}/32", plan.gateway.transit);
        let peer = format!("{}/32", config.transit_peer);
        let tenant = &config.tenant_link;
        let from_ns = &config.project_transit_link;
        let from_host = &config.host_transit_link;

        self.run(true, "sysctl", &["-w", "net.ipv4.ip_forward=1"], None)?;
        for interface in ["all", tenant, from_ns] {
            let setting = format!("net/ipv4/conf/{interface}/send_redirects=0");
            self.run(true, "sysctl", &["-w", &setting], None)?;
        }
        let mac = plan.mac.map(|byte| format!("{byte:02x}")).join(":");
        self.ip(true, &["link", "set", "dev", tenant, "address", &mac, "up"])?;

        let wanted = tenant_addresses(plan);
        let record = self.record.as_ref().expect("install intent is journaled");
        let current = self.addresses(true, tenant)?;
        for &(address, prefix) in record.tenant_addresses.difference(&wanted) {
            if current.contains(&(address, prefix)) {
                self.ip(
                    true,
                    &["addr", "del", &format!("{address}/{prefix}"), "dev", tenant],
                )?;
            }
        }
        for (address, prefix) in wanted {
            self.ip(
                true,
                &[
                    "addr",
                    "replace",
                    &format!("{address}/{prefix}"),
                    "dev",
                    tenant,
                ],
            )?;
        }

        self.ip(false, &["link", "set", "dev", from_host, "up"])?;
        self.ip(true, &["link", "set", "dev", from_ns, "up"])?;
        self.ip(false, &["addr", "replace", &peer, "dev", from_host])?;
        self.ip(true, &["addr", "replace", &transit, "dev", from_ns])?;
        self.ip(
            false,
            &[
                "route", "replace", &transit, "dev", from_host, "scope", "link",
            ],
        )?;
        self.ip(
            true,
            &[
                "route",
                "replace",
                "default",
                "via",
                &config.transit_peer.to_string(),
                "dev",
                from_ns,
                "onlink",
            ],
        )?;
        Ok(())
    }

    fn remove_path(&self, namespace: bool, link: &str, address: Ipv4Addr) -> Result<(), NetError> {
        self.fence_link(namespace, link)?;
        let route = if namespace {
            "default".into()
        } else {
            format!("{address}/32")
        };
        let routes = self.routes(namespace, link)?;
        if routes.iter().any(|entry| {
            entry["dst"] == route || (!namespace && entry["dst"] == address.to_string())
        }) {
            self.ip(namespace, &["route", "del", &route, "dev", link])?;
        }
        let address = if namespace {
            address
        } else {
            self.config.transit_peer
        };
        if self.addresses(namespace, link)?.contains(&(address, 32)) {
            self.ip(
                namespace,
                &["addr", "del", &format!("{address}/32"), "dev", link],
            )?;
        }
        Ok(())
    }

    fn fence_link(&self, namespace: bool, link: &str) -> Result<(), NetError> {
        if self.link_up(namespace, link)? {
            self.ip(namespace, &["link", "set", "dev", link, "down"])?;
        }
        if self.link_up(namespace, link)? {
            return Err(kernel_error("gateway transit link remains up"));
        }
        Ok(())
    }

    fn fence_transit(&mut self) -> Result<(), NetError> {
        let fenced = self.fence_transit_links();
        self.allocator = None;
        fenced?
            .then_some(())
            .ok_or_else(transit::missing_host_transit)
    }

    fn empty_path(&self, namespace: bool, link: &str) -> Result<bool, NetError> {
        Ok(!self.link_up(namespace, link)?
            && self.routes(namespace, link)?.is_empty()
            && self.addresses(namespace, link)?.is_empty())
    }

    fn link_up(&self, namespace: bool, link: &str) -> Result<bool, NetError> {
        self.link_flag(namespace, link, "UP")
    }

    fn link_flag(&self, namespace: bool, link: &str, flag: &str) -> Result<bool, NetError> {
        let links = self.ip_json(namespace, &["link", "show"])?;
        Ok(links.iter().any(|entry| {
            entry["ifname"] == link
                && entry["flags"]
                    .as_array()
                    .is_some_and(|flags| flags.iter().any(|value| value == flag))
        }))
    }

    fn routes(&self, namespace: bool, link: &str) -> Result<Vec<serde_json::Value>, NetError> {
        Ok(self
            .ip_json(namespace, &["-4", "route", "show", "table", "all"])?
            .into_iter()
            .filter(|entry| entry["dev"] == link)
            .collect())
    }

    fn addresses(&self, namespace: bool, link: &str) -> Result<BTreeSet<(Ipv4Addr, u8)>, NetError> {
        let mut addresses = BTreeSet::new();
        for entry in self.ip_json(namespace, &["-4", "addr", "show"])? {
            if entry["ifname"] != link {
                continue;
            }
            for address in entry["addr_info"]
                .as_array()
                .ok_or_else(|| kernel_error("invalid IP address list"))?
            {
                let ip = address["local"]
                    .as_str()
                    .and_then(|value| value.parse().ok());
                let prefix = address["prefixlen"]
                    .as_u64()
                    .and_then(|value| u8::try_from(value).ok());
                addresses.insert(
                    ip.zip(prefix)
                        .ok_or_else(|| kernel_error("invalid IPv4 interface address"))?,
                );
            }
        }
        Ok(addresses)
    }

    fn conntrack(&self, stage: NatStage, delete: bool) -> Result<Vec<u8>, NetError> {
        let (gateway, zone) = self.retirement()?;
        let (namespace, selector) = match stage {
            NatStage::Project => (true, "--reply-dst"),
            NatStage::Uplink => (false, "--orig-src"),
        };
        let args = [
            if delete { "-D" } else { "-L" },
            "-f",
            "ipv4",
            "-w",
            &zone.to_string(),
            selector,
            &gateway.transit.to_string(),
        ];
        let output = self.output(namespace, "conntrack", &args, None)?;
        // Deleting zero entries is commonly reported as exit 1. A separate
        // successful dump, required for both stages, determines emptiness.
        if delete {
            Ok(output.stdout)
        } else {
            checked("conntrack", output)
        }
    }

    fn ip_json(&self, namespace: bool, args: &[&str]) -> Result<Vec<serde_json::Value>, NetError> {
        let mut command = vec!["-j"];
        command.extend(args);
        serde_json::from_slice(&self.run(namespace, "ip", &command, None)?).map_err(kernel_error)
    }

    fn ip(&self, namespace: bool, args: &[&str]) -> Result<(), NetError> {
        self.run(namespace, "ip", args, None).map(drop)
    }

    fn run(
        &self,
        namespace: bool,
        program: &str,
        args: &[&str],
        input: Option<&[u8]>,
    ) -> Result<Vec<u8>, NetError> {
        checked(program, self.output(namespace, program, args, input)?)
    }

    fn output(
        &self,
        namespace: bool,
        program: &str,
        args: &[&str],
        input: Option<&[u8]>,
    ) -> Result<Output, NetError> {
        let mut command = if namespace {
            let mut ip = Command::new("ip");
            ip.args(["netns", "exec", &self.config.namespace, program]);
            ip
        } else {
            Command::new(program)
        };
        command
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(input) = input {
            command.stdin(Stdio::piped());
            let mut child = command.spawn().map_err(kernel_error)?;
            // Write concurrently with output collection. nft can report an error
            // before consuming the rest of a large transaction.
            let mut stdin = child.stdin.take().expect("piped stdin");
            let writer = std::thread::scope(|scope| {
                let writer = scope.spawn(move || stdin.write_all(input));
                let output = child.wait_with_output();
                (writer.join().expect("nft input writer"), output)
            });
            let output = writer.1.map_err(kernel_error)?;
            if output.status.success() {
                writer.0.map_err(kernel_error)?;
            }
            Ok(output)
        } else {
            command.output().map_err(kernel_error)
        }
    }
}

impl GatewayKernel for LinuxGateway {
    fn session(&self) -> &NodeSession {
        &self.config.session
    }

    fn retirement_session(&self) -> &NodeSession {
        self.record
            .as_ref()
            .map(|record| {
                record
                    .retirement_session
                    .as_ref()
                    .unwrap_or(&record.config.session)
            })
            .unwrap_or(&self.config.session)
    }

    fn install(&mut self, plan: &GatewayPlan) -> Result<(), NetError> {
        self.check_path(&plan.gateway)?;
        if plan.target != self.config.session
            || plan.protected.contains(&self.config.transit_peer)
            || plan
                .subnets
                .iter()
                .any(|subnet| super::contains(subnet.cidr, self.config.transit_peer))
        {
            return Err(kernel_error(
                "gateway transit peer or session conflicts with topology",
            ));
        }
        let mut addresses = tenant_addresses(plan);
        if let Some(record) = &self.record {
            if record.retired.is_some() {
                return Err(kernel_error("retired gateway path cannot reopen"));
            }
            let old = record
                .active
                .as_ref()
                .ok_or_else(|| kernel_error("invalid gateway journal"))?;
            let old_blocks = canonical_blocks(old.gateway.uplink, &old.gateway.blocks)
                .ok_or_else(|| kernel_error("invalid gateway journal blocks"))?;
            let blocks = canonical_blocks(plan.gateway.uplink, &plan.gateway.blocks)
                .ok_or_else(|| kernel_error("invalid gateway blocks"))?;
            if plan.gateway.revision < record.gateway_revision_floor
                || old.zone != plan.zone
                || old.gateway.transit != plan.gateway.transit
                || old.gateway.revision > plan.gateway.revision
                || old.topology_revision > plan.topology_revision
                || !old_blocks.is_subset(&blocks)
                || (old.gateway.revision == plan.gateway.revision && old_blocks != blocks)
                || (old.gateway.revision == plan.gateway.revision
                    && old.topology_revision == plan.topology_revision
                    && old != plan)
            {
                return Err(kernel_error("stale or conflicting gateway intent"));
            }
            if old == plan
                && self.gated_transit.is_none()
                && self.rules_match(record.installed_rules.as_deref())?
                && self.path_ready(&plan.gateway)?
            {
                if allocator::needed(&plan.gateway)
                    && !self
                        .allocator
                        .as_ref()
                        .is_some_and(allocator::Allocator::running)
                {
                    self.allocator = None;
                    self.allocator = Some(allocator::Allocator::start(
                        plan.gateway.clone(),
                        plan.zone,
                    )?);
                }
                return Ok(());
            }
            addresses.extend(record.tenant_addresses.iter().copied());
        } else {
            self.verify_uninstalled()?;
        }
        let path_identity = self.path_identity()?;
        self.hold_transit()?;
        self.save(Record {
            config: self.config.clone(),
            active: Some(plan.clone()),
            retired: None,
            withdrawn: false,
            installed_rules: None,
            tenant_addresses: addresses,
            path_identity: Some(path_identity),
            fenced: false,
            transit_missing: false,
            retirement_session: None,
            gateway_revision_floor: plan.gateway.revision,
        })?;
        self.tables(Some(plan), &plan.gateway, plan.zone, true)?;
        self.allocator = None;
        self.configure_path(plan)?;
        if allocator::needed(&plan.gateway) {
            self.allocator = Some(allocator::Allocator::start(
                plan.gateway.clone(),
                plan.zone,
            )?);
        }
        self.tables(Some(plan), &plan.gateway, plan.zone, false)?;
        self.save(Record {
            config: self.config.clone(),
            active: Some(plan.clone()),
            retired: None,
            withdrawn: false,
            installed_rules: Some(self.rule_digests()?),
            tenant_addresses: tenant_addresses(plan),
            path_identity: Some(self.path_identity()?),
            fenced: false,
            transit_missing: false,
            retirement_session: None,
            gateway_revision_floor: plan.gateway.revision,
        })?;
        self.release_transit()
    }

    fn begin_retirement(&mut self, gateway: &GatewaySnapshot, zone: u16) -> Result<(), NetError> {
        let original = self.retirement_session().clone();
        self.begin_retirement_for(gateway, zone, &original)
    }

    fn close_packet_gate(&mut self) -> Result<(), NetError> {
        if self.withdrawn() {
            return Ok(());
        }
        let (gateway, zone) = self.retirement()?;
        if let Err(error) = self.tables(None, gateway, zone, true) {
            return match self.fence_transit() {
                Ok(()) => Err(error),
                Err(fence) => Err(kernel_error(format!("{error}; {fence}"))),
            };
        }
        self.allocator = None;
        self.closed_rules = Some((
            self.read_table(false)?,
            self.read_table(true)?,
            self.read_nft(false, &self.ingress_table)?,
        ));
        Ok(())
    }

    fn withdraw_routes_and_mappings(&mut self) -> Result<(), NetError> {
        if self.withdrawn() {
            return Ok(());
        }
        let (gateway, _) = self.retirement()?;
        self.verified_transit()?.require_configured_names()?;
        self.remove_path(false, &self.config.host_transit_link, gateway.transit)?;
        self.remove_path(true, &self.config.project_transit_link, gateway.transit)
    }

    fn flush_nat(&mut self, stage: NatStage) -> Result<(), NetError> {
        if self.withdrawn() {
            return Ok(());
        }
        self.conntrack(stage, true)?;
        if !self.conntrack(stage, false)?.is_empty() {
            return Err(kernel_error("NAT conntrack entries remain after flush"));
        }
        Ok(())
    }

    fn verify_withdrawn(&mut self) -> Result<(), NetError> {
        if self.withdrawn() {
            return sync_parent(&self.config.journal);
        }
        let (host, namespace, ingress) = self
            .closed_rules
            .as_ref()
            .ok_or_else(|| kernel_error("gateway gate not closed"))?;
        if self.read_table(false)? != *host
            || self.read_table(true)? != *namespace
            || self.read_nft(false, &self.ingress_table)? != *ingress
            || !self.empty_path(false, &self.config.host_transit_link)?
            || !self.empty_path(true, &self.config.project_transit_link)?
            || !self.conntrack(NatStage::Project, false)?.is_empty()
            || !self.conntrack(NatStage::Uplink, false)?.is_empty()
        {
            return Err(kernel_error(
                "gateway routes, mappings or packet gates could not be verified",
            ));
        }
        let (gateway, zone) = self.retirement()?;
        let tombstones = rules::host(
            &self.config,
            &self.table,
            None,
            gateway,
            zone,
            rules::PathState::Withdrawn,
        );
        self.nft(false, &replace_table(&self.table, &tombstones))?;
        self.read_table(false)?;
        self.read_nft(false, &self.ingress_table)?;
        self.nft(true, &format!("delete table ip {}\n", self.table))?;
        if self.table_exists(true)? {
            return Err(kernel_error("old namespace forwarding rules remain"));
        }
        // Transit is gone. Remove the temporary gate before publishing a
        // receipt that can authorize reuse of the interface by another path.
        self.release_transit()?;
        // A replay after durable finalization must never flush a reused
        // transit address or conntrack zone belonging to a later path.
        let record = self
            .record
            .as_ref()
            .expect("withdrawal intent is journaled");
        self.save(Record {
            config: self.config.clone(),
            active: record.active.clone(),
            retired: record.retired.clone(),
            withdrawn: true,
            installed_rules: None,
            tenant_addresses: record.tenant_addresses.clone(),
            path_identity: None,
            fenced: true,
            transit_missing: false,
            retirement_session: Some(self.retirement_session().clone()),
            gateway_revision_floor: record.gateway_revision_floor,
        })
    }
}

impl LinuxGateway {
    fn begin_retirement_for(
        &mut self,
        gateway: &GatewaySnapshot,
        zone: u16,
        original: &NodeSession,
    ) -> Result<(), NetError> {
        self.check_path(gateway)?;
        let mut record = Record {
            config: self.config.clone(),
            active: None,
            retired: None,
            withdrawn: false,
            installed_rules: None,
            tenant_addresses: BTreeSet::new(),
            path_identity: None,
            fenced: false,
            transit_missing: false,
            retirement_session: Some(original.clone()),
            gateway_revision_floor: gateway.revision,
        };
        if let Some(old) = &self.record {
            if let Some((previous, old_zone)) = &old.retired {
                if previous != gateway || *old_zone != zone || self.retirement_session() != original
                {
                    return Err(kernel_error("conflicting gateway retirement"));
                }
                if old.withdrawn {
                    return sync_parent(&self.config.journal);
                }
                return self.persist_retirement();
            }
            let installed = old
                .active
                .as_ref()
                .ok_or_else(|| kernel_error("invalid gateway journal"))?;
            let installed_blocks =
                canonical_blocks(installed.gateway.uplink, &installed.gateway.blocks)
                    .ok_or_else(|| kernel_error("invalid gateway journal blocks"))?;
            let retirement_blocks = canonical_blocks(gateway.uplink, &gateway.blocks)
                .ok_or_else(|| kernel_error("invalid retirement blocks"))?;
            if gateway.revision < old.gateway_revision_floor
                || gateway.revision <= installed.gateway.revision
                || gateway.transit != installed.gateway.transit
                || zone != installed.zone
                || !installed_blocks.is_subset(&retirement_blocks)
            {
                return Err(kernel_error(
                    "gateway retirement does not cover the installed path",
                ));
            }
            record.active.clone_from(&old.active);
            record.tenant_addresses.clone_from(&old.tenant_addresses);
            record.path_identity.clone_from(&old.path_identity);
            record.transit_missing = old.transit_missing;
        }
        record.retired = Some((gateway.clone(), zone));
        // Hold accepted retirement in memory even if the fence or journal
        // write fails. This writer must reject replays of active intent.
        self.record = Some(record);
        self.persist_retirement()
    }

    fn persist_retirement(&mut self) -> Result<(), NetError> {
        self.hold_transit()?;
        self.write_record(self.record.as_ref().expect("retirement intent is staged"))?;
        sync_parent(&self.config.journal)
    }

    fn check_path(&self, gateway: &GatewaySnapshot) -> Result<(), NetError> {
        if gateway.project != self.config.project
            || gateway.uplink != self.config.uplink
            || gateway.transit == self.config.transit_peer
        {
            return Err(kernel_error("gateway intent does not name this path"));
        }
        Ok(())
    }
}

impl LinuxGatewayConfig {
    fn validate(&self) -> Result<(), NetError> {
        let valid_name = |name: &str, max: usize| {
            !name.is_empty()
                && name.len() <= max
                && name.as_bytes()[0].is_ascii_alphanumeric()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        };
        if !cv_iam::resource::valid_project_id(&self.project)
            || !cv_iam::resource::valid_id(&self.session.node)
            || self.session.generation == 0
            || !unicast(self.uplink)
            || !unicast(self.transit_peer)
            || self.uplink == self.transit_peer
            || !valid_name(&self.namespace, 63)
            || ![
                &self.tenant_link,
                &self.project_transit_link,
                &self.host_transit_link,
                &self.uplink_link,
            ]
            .into_iter()
            .all(|name| valid_name(name, 15))
            || self.tenant_link == self.project_transit_link
            || self.host_transit_link == self.uplink_link
            || self.transit_path.is_some_and(|key| !key.is_valid())
        {
            return Err(NetError::InvalidArgument(
                "Invalid Linux NAT gateway configuration".into(),
            ));
        }
        for range in &self.protected_ranges {
            range.validate()?;
        }
        Ok(())
    }
}

fn check_session_change(
    old: &LinuxGatewayConfig,
    new: &LinuxGatewayConfig,
) -> Result<(), NetError> {
    if old == new {
        return Ok(());
    }
    let mut recorded_path = old.clone();
    recorded_path.session = new.session.clone();
    if recorded_path != *new
        || old.session.node != new.session.node
        || old.session.generation >= new.session.generation
    {
        return Err(kernel_error(
            "gateway journal belongs to a different path or stale session",
        ));
    }
    Ok(())
}

// nft handles may change when a peer replaces an identical shared guard.
fn canonical_rules(data: &[u8]) -> Result<Vec<u8>, NetError> {
    let mut dump: serde_json::Value = serde_json::from_slice(data).map_err(kernel_error)?;
    let statements = dump["nftables"]
        .as_array_mut()
        .ok_or_else(|| kernel_error("invalid nftables dump"))?;
    statements.retain(|entry| entry.get("metainfo").is_none());
    for statement in statements {
        let objects = statement
            .as_object_mut()
            .ok_or_else(|| kernel_error("invalid nftables statement"))?;
        for object in objects
            .values_mut()
            .filter_map(serde_json::Value::as_object_mut)
        {
            object.remove("handle");
            if let Some(expressions) = object
                .get_mut("expr")
                .and_then(serde_json::Value::as_array_mut)
            {
                for expression in expressions {
                    if let Some(counter) = expression
                        .get_mut("counter")
                        .and_then(serde_json::Value::as_object_mut)
                    {
                        counter.remove("packets");
                        counter.remove("bytes");
                    }
                }
            }
        }
    }
    serde_json::to_vec(&dump).map_err(kernel_error)
}

fn replace_table(table: &str, body: &str) -> String {
    format!("add table ip {table}\ndelete table ip {table}\n{body}")
}

fn tenant_addresses(plan: &GatewayPlan) -> BTreeSet<(Ipv4Addr, u8)> {
    plan.subnets
        .iter()
        .map(|subnet| (subnet.gateway, subnet.cidr.prefix_len))
        .collect()
}

fn sync_parent(path: &Path) -> Result<(), NetError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(kernel_error)
}

fn checked(program: &str, output: Output) -> Result<Vec<u8>, NetError> {
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(kernel_error(format!(
            "{program}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

fn kernel_error(error: impl std::fmt::Display) -> NetError {
    NetError::Kernel(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovered_retirement_keeps_original_obligation_across_restarts() {
        let mut pending: Record = serde_json::from_value(serde_json::json!({
            "config": {
                "project": "project-one",
                "session": {"node": "node-one", "generation": 1},
                "uplink": "198.51.100.1",
                "namespace": "project-one",
                "tenant_link": "tenant0",
                "host_transit_link": "transit1",
                "project_transit_link": "transit0",
                "uplink_link": "uplink",
                "transit_peer": "100.64.1.1",
                "protected_ranges": [],
                "transit_path": {"id": "00000000-0000-0000-0000-000000000001", "generation": 1},
                "journal": "gateway.json"
            },
            "active": null,
            "retired": [{
                "project": "project-one",
                "transit": "100.64.0.10",
                "uplink": "198.51.100.1",
                "blocks": [],
                "revision": 9
            }, 11],
            "withdrawn": false,
            "installed_rules": null,
            "tenant_addresses": []
        }))
        .unwrap();

        let original = pending.config.clone();
        let successor = NodeSession {
            generation: 2,
            ..original.session.clone()
        };
        pending.bind_session(&successor);
        let data = serde_json::to_vec(&pending).unwrap();
        let mut restarted: Record = serde_json::from_slice(&data).unwrap();
        assert!(check_session_change(&restarted.config, &original).is_err());
        assert_eq!(restarted.config.session, successor);
        restarted.bind_session(&NodeSession {
            generation: 3,
            ..successor
        });
        assert_eq!(restarted.retirement_session, Some(original.session));
        assert_eq!(restarted.retired.unwrap().0.revision, 9);
        assert!(!restarted.withdrawn);
    }

    #[test]
    fn nft_rule_proof_ignores_handles_and_counts_but_detects_policy_changes() {
        let snapshot = |handle, packets, verdict: &str| {
            format!(
                r#"{{"nftables":[{{"metainfo":{{"release_name":"fixture"}}}},{{"rule":{{"handle":{handle},"expr":[{{"counter":{{"packets":{packets},"bytes":64}}}},{{"{verdict}":null}}]}}}}]}}"#
            )
        };
        let before = canonical_rules(snapshot(3, 4, "drop").as_bytes()).unwrap();
        let same = canonical_rules(snapshot(17, 9, "drop").as_bytes()).unwrap();
        let changed = canonical_rules(snapshot(17, 9, "accept").as_bytes()).unwrap();
        assert_eq!(before, same);
        assert_ne!(before, changed);
    }
}
