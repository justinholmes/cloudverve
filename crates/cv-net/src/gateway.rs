//! Project-local routing and verified two-stage NAT withdrawal.

use std::{collections::BTreeSet, net::Ipv4Addr};

use serde::{Deserialize, Serialize};

use crate::{
    kernel::{NetError, ProjectKernel},
    model::{GatewaySnapshot, Ipv4Cidr, NatRetirementProof, NodeSession, ProjectSnapshot},
    nat::{unicast, validate_snapshot},
};

#[cfg(target_os = "linux")]
pub mod linux;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GatewaySubnet {
    pub cidr: Ipv4Cidr,
    pub gateway: Ipv4Addr,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GatewayPlan {
    pub gateway: GatewaySnapshot,
    pub target: NodeSession,
    pub topology_revision: u64,
    pub zone: u16,
    pub mac: [u8; 6],
    pub subnets: Vec<GatewaySubnet>,
    pub local_sources: BTreeSet<Ipv4Addr>,
    pub destinations: BTreeSet<Ipv4Addr>,
    pub protected: BTreeSet<Ipv4Addr>,
}

/// Local evidence submitted to the authenticated controller before reopening
/// a gateway journal. The controller verifies both sessions name the same
/// physical assignment before consulting the ledger.
#[derive(Clone, Debug)]
pub struct GatewayRecoveryRequest {
    pub gateway: GatewaySnapshot,
    pub revision_floor: u64,
    pub previous: NodeSession,
    pub target: NodeSession,
    pub retiring: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GatewayRecoveryState {
    Active(GatewaySnapshot),
    Withdraw {
        gateway: GatewaySnapshot,
        original: NodeSession,
        finalized: bool,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NatStage {
    Project,
    Uplink,
}

/// Project-scoped gateway operations. Every withdrawal operation after the
/// journal write is replayable, including verification and returning the proof.
pub trait GatewayKernel {
    fn session(&self) -> &NodeSession;
    /// Session whose committed path the withdrawal proves. A recovered
    /// withdrawal can be reported by an authenticated successor session.
    fn retirement_session(&self) -> &NodeSession {
        self.session()
    }
    fn install(&mut self, plan: &GatewayPlan) -> Result<(), NetError>;
    fn begin_retirement(&mut self, gateway: &GatewaySnapshot, zone: u16) -> Result<(), NetError>;
    fn close_packet_gate(&mut self) -> Result<(), NetError>;
    fn withdraw_routes_and_mappings(&mut self) -> Result<(), NetError>;
    fn flush_nat(&mut self, stage: NatStage) -> Result<(), NetError>;
    fn verify_withdrawn(&mut self) -> Result<(), NetError>;
}

/// Realize the gateway from the authenticated target's committed topology.
pub fn apply_gateway(
    kernel: &mut dyn ProjectKernel,
    topology: &ProjectSnapshot,
    gateway: &GatewaySnapshot,
    zone: u16,
) -> Result<(), NetError> {
    validate_snapshot(gateway)?;
    if zone == 0
        || kernel.conntrack_zone()? != zone
        || topology.project != gateway.project
        || topology.gateway.as_ref() != Some(gateway)
        || topology.revision == 0
    {
        return Err(NetError::InvalidArgument(
            "Gateway is outside the committed project topology or zone".into(),
        ));
    }
    let writer = kernel.gateway()?;
    if writer.session() != &topology.target || topology.target.generation == 0 {
        return Err(NetError::InvalidArgument(
            "Gateway target session differs from the local assignment".into(),
        ));
    }
    writer.install(&compile(topology, gateway, zone)?)
}

/// Apply an already committed, irreversible retirement intent. Authenticate
/// the observation with the reporting session and check that it covers the
/// original path session named in the proof.
pub fn withdraw_gateway(
    kernel: &mut dyn ProjectKernel,
    gateway: &GatewaySnapshot,
) -> Result<NatRetirementProof, NetError> {
    validate_snapshot(gateway)?;
    let zone = kernel.conntrack_zone()?;
    if zone == 0 {
        return Err(NetError::InvalidArgument(
            "Invalid gateway conntrack zone".into(),
        ));
    }
    let writer = kernel.gateway()?;
    writer.begin_retirement(gateway, zone)?;
    complete_withdrawal(writer)?;
    Ok(retirement_proof(gateway, writer.retirement_session()))
}

fn retirement_proof(gateway: &GatewaySnapshot, session: &NodeSession) -> NatRetirementProof {
    NatRetirementProof {
        project: gateway.project.clone(),
        session: session.clone(),
        gateway: gateway.uplink,
        revision: gateway.revision,
        blocks: gateway.blocks.clone(),
    }
}

fn complete_withdrawal(writer: &mut dyn GatewayKernel) -> Result<(), NetError> {
    writer.close_packet_gate()?;
    writer.withdraw_routes_and_mappings()?;
    writer.flush_nat(NatStage::Project)?;
    writer.flush_nat(NatStage::Uplink)?;
    writer.verify_withdrawn()
}

fn compile(
    topology: &ProjectSnapshot,
    gateway: &GatewaySnapshot,
    zone: u16,
) -> Result<GatewayPlan, NetError> {
    let invalid = || NetError::InvalidArgument("Invalid project gateway topology".into());
    let mut endpoints = topology
        .endpoints
        .iter()
        .filter(|endpoint| endpoint.session == topology.target);
    let local = endpoints.next().ok_or_else(invalid)?;
    if endpoints.next().is_some() || local.gateway_mac[0] & 3 != 2 || !unicast(topology.metadata_ip)
    {
        return Err(invalid());
    }
    let mut protected: BTreeSet<_> = topology
        .endpoints
        .iter()
        .map(|endpoint| endpoint.ip)
        .collect();
    protected.extend(topology.dns_upstreams.iter().copied());
    protected.extend([topology.metadata_ip, gateway.transit, gateway.uplink]);
    let mut subnets = Vec::new();
    for network in &topology.networks {
        network.cidr.validate()?;
        if network.cidr.prefix_len > 30
            || u32::from(network.gateway) != u32::from(network.cidr.network) + 1
            || subnets.iter().any(|subnet: &GatewaySubnet| {
                contains(subnet.cidr, network.cidr.network)
                    || contains(network.cidr, subnet.cidr.network)
            })
            || [topology.metadata_ip, gateway.transit, gateway.uplink]
                .into_iter()
                .any(|address| contains(network.cidr, address))
        {
            return Err(invalid());
        }
        subnets.push(GatewaySubnet {
            cidr: network.cidr,
            gateway: network.gateway,
        });
    }
    let mut local_sources = BTreeSet::new();
    let mut destinations = BTreeSet::new();
    for attachment in &topology.attachments {
        let network = topology
            .networks
            .iter()
            .find(|network| network.name == attachment.network)
            .ok_or_else(invalid)?;
        let host_bits = u32::MAX >> network.cidr.prefix_len;
        let host = u32::from(attachment.ip) & host_bits;
        if !contains(network.cidr, attachment.ip)
            || !(2..host_bits).contains(&host)
            || protected.contains(&attachment.ip)
            || !destinations.insert(attachment.ip)
        {
            return Err(invalid());
        }
        if attachment.node == topology.target.node {
            local_sources.insert(attachment.ip);
        }
    }
    Ok(GatewayPlan {
        gateway: gateway.clone(),
        target: topology.target.clone(),
        topology_revision: topology.revision,
        zone,
        mac: local.gateway_mac,
        subnets,
        local_sources,
        destinations,
        protected,
    })
}

pub(crate) fn contains(cidr: Ipv4Cidr, address: Ipv4Addr) -> bool {
    let host_bits = 32 - u32::from(cidr.prefix_len);
    u32::from(address).checked_shr(host_bits) == u32::from(cidr.network).checked_shr(host_bits)
}
