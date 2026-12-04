//! Compile an owned bridge ruleset and switch it in one nftables transaction.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
};

use cv_iam::{ResourceKind, ResourceName};
use serde_json::{json, Value};

use crate::{
    conntrack::{
        ct, masked_flag, matches, meta, payload, set_zone, valid_interface, validate_zone,
        Admission,
    },
    kernel::{KernelBatch, NetError, ProjectKernel},
    model::{
        Action, Attachment, AttachmentKey, Direction, Endpoint, FirewallRule, FirewallSnapshot,
        Ipv4Cidr, NatSpace, NodeSession, PolicyAck, ProjectSnapshot, Protocol, SnapshotDigest,
    },
    overlay::{bridge_name, service_name, tap_name, vxlan_name},
};

const BROADCAST: &str = "ff:ff:ff:ff:ff:ff";
pub(crate) const BRIDGE_PVID: u16 = 4094;
pub(crate) const VERIFIED_PORTS: &str = "verified-ports";
pub(crate) const PORT_GROUP_MIN: u32 = 0x4000_0000;
pub(crate) const PORT_GROUP_MAX: u32 = PORT_GROUP_MIN | 0x00ff_ffff;

pub(crate) fn port_group(vni: u32) -> u32 {
    // Fresh devices start in group zero even when they reuse an old ifindex.
    PORT_GROUP_MIN | vni
}

/// Interfaces bound to this project by the host writer. Only verified TAPs
/// should appear here. The host's forwarding gate must also cover staging,
/// withdrawal, and interface ownership changes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FirewallPorts {
    pub bridge: String,
    pub vxlan: String,
    pub service: String,
    pub taps: BTreeMap<AttachmentKey, String>,
    /// Interface indices observed by the host after checking link ownership.
    pub ifindices: BTreeMap<String, u32>,
    /// Infrastructure and deployment-reserved ranges barred from gateway egress.
    pub blocked_egress: Vec<Ipv4Cidr>,
}

impl FirewallPorts {
    /// Names for offline compilation. Live application requires host read-back.
    pub fn for_topology(topology: &ProjectSnapshot) -> Self {
        Self {
            bridge: bridge_name(topology.vni),
            vxlan: vxlan_name(topology.vni),
            service: service_name(topology.vni),
            taps: topology
                .attachments
                .iter()
                .filter(|attachment| attachment.node == topology.target.node)
                .map(|attachment| (attachment.key, tap_name(topology.vni, attachment.key)))
                .collect(),
            ifindices: BTreeMap::new(),
            blocked_egress: Vec::new(),
        }
    }

    fn verify(&self, topology: &ProjectSnapshot) -> Result<(), NetError> {
        let expected = Self::for_topology(topology);
        let mut indices = BTreeSet::new();
        if self.bridge != expected.bridge
            || self.vxlan != expected.vxlan
            || self.service != expected.service
            || self
                .taps
                .iter()
                .any(|(key, name)| expected.taps.get(key) != Some(name))
            || self.ifindices.len() != self.taps.len() + 3
            || [&self.bridge, &self.vxlan, &self.service]
                .into_iter()
                .chain(self.taps.values())
                .any(|name| {
                    !self
                        .ifindices
                        .get(name)
                        .is_some_and(|&index| index != 0 && indices.insert(index))
                })
        {
            return Err(NetError::Kernel(
                "Firewall port bindings do not match verified project links".into(),
            ));
        }
        Ok(())
    }
}

/// The audit and trusted socket identity an authorized tunnel would require.
/// The compiler emits no relay allow rule while M5 has no authorized relay.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TunnelRelay {
    pub audit_id: uuid::Uuid,
    pub socket_cookie: u64,
    pub vm: String,
    pub destination_port: u16,
}

impl TunnelRelay {
    pub fn matches(&self, observed: &Self) -> bool {
        self.socket_cookie != 0 && self == observed
    }
}

pub fn compile_firewall(
    topology: &ProjectSnapshot,
    policy: &FirewallSnapshot,
    zone: u16,
) -> Result<KernelBatch, NetError> {
    compile_firewall_with_ports(
        topology,
        policy,
        zone,
        &FirewallPorts::for_topology(topology),
    )
}

pub fn compile_firewall_with_ports(
    topology: &ProjectSnapshot,
    policy: &FirewallSnapshot,
    zone: u16,
    ports: &FirewallPorts,
) -> Result<KernelBatch, NetError> {
    let digest = policy.digest()?;
    if policy.project != topology.project {
        return Err(NetError::InvalidArgument(
            "Firewall policy and topology projects differ".into(),
        ));
    }
    validate_zone(zone)?;
    let topology = Topology::new(topology, ports)?;
    let mut bridge = Table::replace("bridge", firewall_table(&policy.project));
    compile_bridge(&mut bridge, &topology, zone, policy, digest)?;
    Ok(bridge.batch)
}

pub fn apply_firewall(
    kernel: &mut dyn ProjectKernel,
    topology: &ProjectSnapshot,
    policy: &FirewallSnapshot,
    session: &NodeSession,
) -> Result<PolicyAck, NetError> {
    if session != &topology.target || session.generation == 0 {
        return Err(NetError::InvalidArgument(
            "Firewall target session mismatch".into(),
        ));
    }
    let zone = kernel.conntrack_zone()?;
    let digest = policy.digest()?;
    let ports = kernel.firewall_ports(topology)?;
    ports.verify(topology)?;
    let batch = compile_firewall_with_ports(topology, policy, zone, &ports)?;
    if kernel
        .active_policy()?
        .is_some_and(|(generation, active_digest)| {
            generation > policy.generation
                || (generation == policy.generation && active_digest != digest)
        })
    {
        return Err(NetError::InvalidArgument(
            "Stale or conflicting firewall generation".into(),
        ));
    }
    kernel.commit(batch)?;
    if kernel.active_policy()? != Some((policy.generation, digest))
        || kernel.firewall_ports(topology)? != ports
    {
        return Err(NetError::Kernel(
            "Committed firewall policy or port bindings could not be verified".into(),
        ));
    }
    Ok(PolicyAck {
        project: policy.project.clone(),
        generation: policy.generation,
        digest,
        session: session.clone(),
    })
}

pub fn firewall_table(project: &str) -> String {
    format!("cv-fw-{project}")
}

/// Decode policy identity from a list of the exact owned bridge table. A
/// missing table is handled by the host writer before calling this function.
pub fn observed_firewall(project: &str, listed: &Value) -> Result<(u64, SnapshotDigest), NetError> {
    let name = firewall_table(project);
    let invalid = || NetError::Kernel("Missing or invalid owned firewall policy identity".into());
    let entries = listed["nftables"].as_array().ok_or_else(invalid)?;
    let mut records = entries.iter().map(|entry| &entry["rule"]).filter(|rule| {
        rule["family"] == "bridge" && rule["table"] == name && rule["chain"] == "policy-identity"
    });
    let record = records.next().ok_or_else(invalid)?;
    if records.next().is_some() {
        return Err(invalid());
    }
    let comment = record["comment"].as_str().ok_or_else(invalid)?;
    let (generation, digest) = comment
        .strip_prefix("cv-policy:")
        .and_then(|value| value.split_once(':'))
        .ok_or_else(invalid)?;
    let generation = generation.parse().map_err(|_| invalid())?;
    let bytes = digest.as_bytes();
    let mut decoded = [0; 32];
    if bytes.len() != decoded.len() * 2 || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return Err(invalid());
    }
    for (byte, pair) in decoded.iter_mut().zip(bytes.chunks_exact(2)) {
        let pair = std::str::from_utf8(pair).map_err(|_| invalid())?;
        *byte = u8::from_str_radix(pair, 16).map_err(|_| invalid())?;
    }
    Ok((generation, decoded))
}

struct Topology<'a> {
    snapshot: &'a ProjectSnapshot,
    ports: &'a FirewallPorts,
    endpoints: BTreeMap<&'a str, &'a Endpoint>,
    gateways: BTreeMap<&'a str, Ipv4Addr>,
    local: Vec<(&'a Attachment, &'a str)>,
    remote: Vec<(&'a Attachment, &'a Endpoint)>,
    arp_sets: BTreeMap<&'a str, String>,
}

impl<'a> Topology<'a> {
    fn new(snapshot: &'a ProjectSnapshot, ports: &'a FirewallPorts) -> Result<Self, NetError> {
        let invalid =
            || NetError::InvalidArgument("Invalid firewall topology or port binding".into());
        if snapshot.vni == 0
            || snapshot.vni > 0x00ff_ffff
            || snapshot.target.generation == 0
            || snapshot.metadata_ip.is_unspecified()
            || snapshot
                .gateway
                .as_ref()
                .is_some_and(|gateway| gateway.project != snapshot.project)
        {
            return Err(invalid());
        }

        let mut names = BTreeSet::new();
        for name in [&ports.bridge, &ports.vxlan, &ports.service]
            .into_iter()
            .chain(ports.taps.values())
        {
            if !valid_interface(name) || !names.insert(name) {
                return Err(invalid());
            }
        }
        let mut endpoints = BTreeMap::new();
        let mut endpoint_ips = BTreeSet::new();
        let mut macs = BTreeSet::new();
        for endpoint in &snapshot.endpoints {
            if endpoint.session.generation == 0
                || endpoint.ip.is_unspecified()
                || !endpoint_ips.insert(endpoint.ip)
                || !insert_mac(&mut macs, endpoint.gateway_mac)
                || endpoints
                    .insert(endpoint.session.node.as_str(), endpoint)
                    .is_some()
            {
                return Err(invalid());
            }
            if endpoint.session.node == snapshot.target.node {
                if endpoint.session != snapshot.target {
                    return Err(invalid());
                }
            } else if !snapshot
                .endpoint_ingress_paths
                .get(&endpoint.ip)
                .is_some_and(|path| valid_interface(path))
            {
                return Err(invalid());
            }
        }
        if !endpoints.contains_key(snapshot.target.node.as_str()) {
            return Err(invalid());
        }
        let mut networks = BTreeMap::new();
        let mut gateways = BTreeMap::new();
        let mut gateway_ips = BTreeSet::new();
        for network in &snapshot.networks {
            network.cidr.validate()?;
            if network.cidr.prefix_len > 30
                || !contains(network.cidr, network.gateway)
                || network.gateway == network.cidr.network
                || contains(network.cidr, snapshot.metadata_ip)
                || !ResourceName::parse(&network.name).is_ok_and(|name| {
                    name.kind() == ResourceKind::Network
                        && name.project() == Some(snapshot.project.as_str())
                })
                || networks
                    .insert(network.name.as_str(), network.cidr)
                    .is_some()
                || !gateway_ips.insert(network.gateway)
            {
                return Err(invalid());
            }
            gateways.insert(network.name.as_str(), network.gateway);
        }
        for cidr in &ports.blocked_egress {
            cidr.validate()?;
        }
        let mut local = Vec::new();
        let mut remote = Vec::new();
        let mut keys = BTreeSet::new();
        let mut ips = BTreeSet::new();
        for attachment in &snapshot.attachments {
            let subnet = *networks
                .get(attachment.network.as_str())
                .ok_or_else(invalid)?;
            let broadcast = u32::from(subnet.network) | (u32::MAX >> subnet.prefix_len);
            if attachment.key.generation == 0
                || !keys.insert(attachment.key)
                || !ips.insert(attachment.ip)
                || !insert_mac(&mut macs, attachment.mac)
                || !contains(subnet, attachment.ip)
                || attachment.ip == subnet.network
                || u32::from(attachment.ip) == broadcast
                || gateway_ips.contains(&attachment.ip)
                || attachment.ip == snapshot.metadata_ip
            {
                return Err(invalid());
            }
            if attachment.node == snapshot.target.node {
                if let Some(tap) = ports.taps.get(&attachment.key) {
                    local.push((attachment, tap.as_str()));
                }
            } else {
                let endpoint = endpoints
                    .get(attachment.node.as_str())
                    .ok_or_else(invalid)?;
                remote.push((attachment, *endpoint));
            }
        }
        if local.len() != ports.taps.len() {
            return Err(invalid());
        }
        let arp_sets = networks
            .keys()
            .enumerate()
            .map(|(index, name)| (*name, format!("arp-peers-{index}")))
            .collect();
        Ok(Self {
            snapshot,
            ports,
            endpoints,
            gateways,
            local,
            remote,
            arp_sets,
        })
    }

    fn gateway_mac(&self) -> String {
        mac(self.endpoints[self.snapshot.target.node.as_str()].gateway_mac)
    }

    fn attachments(&self) -> impl Iterator<Item = &Attachment> {
        self.local
            .iter()
            .map(|(attachment, _)| *attachment)
            .chain(self.remote.iter().map(|(attachment, _)| *attachment))
    }
}

fn insert_mac(macs: &mut BTreeSet<[u8; 6]>, mac: [u8; 6]) -> bool {
    mac[0] & 1 == 0 && mac != [0; 6] && macs.insert(mac)
}

fn contains(cidr: Ipv4Cidr, addr: Ipv4Addr) -> bool {
    cidr.prefix_len == 0
        || (u32::from(cidr.network) ^ u32::from(addr)).leading_zeros() >= u32::from(cidr.prefix_len)
}

fn compile_bridge(
    table: &mut Table,
    topology: &Topology<'_>,
    zone: u16,
    policy: &FirewallSnapshot,
    digest: SnapshotDigest,
) -> Result<(), NetError> {
    for (name, hook, priority) in [
        ("prerouting", "prerouting", -300),
        ("forward", "forward", 0),
        ("input", "input", 0),
        ("output", "output", 0),
    ] {
        let policy = if hook == "prerouting" {
            "accept"
        } else {
            "drop"
        };
        table.chain(name, Some((hook, priority, policy)));
    }
    for chain in [
        "policy-identity",
        "policy-forward",
        "source",
        "arp-source",
        "ipv4-source",
        "destination",
        "arp-destination",
        "ip-destination",
        "to-tap",
        "to-vxlan",
        "to-service",
        "from-service",
        "guest-services",
        "gateway-egress",
        "checked-state",
        "classify",
        "ingress",
        "egress",
        "admit",
    ] {
        table.chain(chain, None);
    }
    table.rule_with_comment(
        "policy-identity",
        vec![drop_packet()],
        Some(format!("cv-policy:{}:{}", policy.generation, hex(&digest))),
    );
    table.rule(
        "prerouting",
        vec![eq(meta("ibrname"), &topology.ports.bridge), jump("source")],
    );
    // Recheck both edges in the forwarding hook. Offline compilation keeps
    // the policy chains available for inspection and publishes no allowlist.
    if !topology.ports.ifindices.is_empty() {
        topology.ports.verify(topology.snapshot)?;
        let group = port_group(topology.snapshot.vni);
        let members: Vec<_> = topology
            .ports
            .ifindices
            .iter()
            .filter(|(name, _)| *name != &topology.ports.bridge)
            .map(|(name, index)| json!({"concat": [index, name, group]}))
            .collect();
        table.batch.commands.push(json!({"add": {"set": {
            "family": table.family, "table": table.name, "name": VERIFIED_PORTS,
            "type": ["iface_index", "ifname", "devgroup"], "elem": members,
        }}}));
        let member = |direction| {
            let key = |suffix| meta(&format!("{direction}{suffix}"));
            eq(
                json!({"concat": [key(""), key("name"), key("group")]}),
                format!("@{VERIFIED_PORTS}"),
            )
        };
        table.rule(
            "forward",
            vec![
                eq(meta("ibrname"), &topology.ports.bridge),
                eq(meta("obrname"), &topology.ports.bridge),
                eq(meta("ibrpvid"), BRIDGE_PVID),
                member("iif"),
                member("oif"),
                go_to("policy-forward"),
            ],
        );
    }
    table.rule("policy-forward", vec![jump("source")]);
    table.rule("policy-forward", vec![go_to("destination")]);
    table.rule(
        "prerouting",
        vec![
            eq(meta("ibrname"), &topology.ports.bridge),
            ether_type("ip"),
            set_zone(zone),
        ],
    );

    table.rule(
        "source",
        vec![
            ether_type("ip"),
            eq(payload("ip", "version"), 4),
            eq(payload("ip", "hdrlength"), 5),
            eq(json!({"&": [raw_payload("nh", 48, 16), 0x3fff]}), 0),
            go_to("ipv4-source"),
        ],
    );
    table.rule(
        "source",
        vec![
            ether_type("arp"),
            eq(payload("arp", "htype"), 1),
            eq(payload("arp", "ptype"), 0x0800),
            eq(payload("arp", "hlen"), 6),
            eq(payload("arp", "plen"), 4),
            one_of(payload("arp", "operation"), ["request", "reply"]),
            go_to("arp-source"),
        ],
    );
    table.rule("source", vec![drop_packet()]);
    compile_sources(table, topology);
    compile_destinations(table, topology);
    compile_admission(table, zone, policy)
}

fn compile_sources(table: &mut Table, topology: &Topology<'_>) {
    let mut peers = BTreeMap::<&str, Vec<Ipv4Addr>>::new();
    for attachment in topology.attachments() {
        peers
            .entry(&attachment.network)
            .or_default()
            .push(attachment.ip);
    }
    for (network, addresses) in peers {
        table.ipv4_set(&topology.arp_sets[network], addresses);
    }
    for (attachment, tap) in &topology.local {
        let address = mac(attachment.mac);
        table.rule(
            "ipv4-source",
            [
                vec![
                    iif(tap),
                    eq(payload("ether", "saddr"), &address),
                    eq(payload("ip", "saddr"), attachment.ip),
                ],
                vec![ret()],
            ]
            .concat(),
        );
        arp_guest_source(table, topology, attachment, vec![iif(tap)], true);
    }
    for (attachment, endpoint) in &topology.remote {
        // The host's pre-decap gate clears untrusted marks and sets the
        // verified outer IPv4 source after checking VNI and ingress path.
        // Consume it only on this project's owned VXLAN interface.
        let path = vec![
            iif(&topology.ports.vxlan),
            eq(meta("mark"), u32::from(endpoint.ip)),
        ];
        for mac in [mac(attachment.mac), mac(endpoint.gateway_mac)] {
            table.rule(
                "ipv4-source",
                [
                    path.clone(),
                    vec![
                        eq(payload("ether", "saddr"), mac),
                        eq(payload("ip", "saddr"), attachment.ip),
                    ],
                    vec![ret()],
                ]
                .concat(),
            );
        }
        arp_guest_source(table, topology, attachment, path, false);
    }
    table.rule(
        "ipv4-source",
        [
            vec![
                iif(&topology.ports.service),
                eq(payload("ether", "saddr"), topology.gateway_mac()),
            ],
            vec![ret()],
        ]
        .concat(),
    );
    let services: Vec<_> = topology
        .gateways
        .values()
        .copied()
        .chain([topology.snapshot.metadata_ip])
        .collect();
    let address = topology.gateway_mac();
    table.rule(
        "arp-source",
        vec![
            iif(&topology.ports.service),
            eq(payload("ether", "saddr"), &address),
            eq(payload("arp", "saddr ether"), &address),
            one_of(payload("arp", "saddr ip"), services),
            ret(),
        ],
    );
    table.rule("arp-source", vec![drop_packet()]);
    table.rule("ipv4-source", vec![drop_packet()]);
}

fn arp_guest_source(
    table: &mut Table,
    topology: &Topology<'_>,
    attachment: &Attachment,
    mut path: Vec<Value>,
    local: bool,
) {
    let address = mac(attachment.mac);
    path.extend([
        eq(payload("ether", "saddr"), &address),
        eq(payload("arp", "saddr ether"), &address),
    ]);
    if local {
        table.rule(
            "arp-source",
            [
                path.clone(),
                vec![
                    eq(payload("arp", "saddr ip"), attachment.ip),
                    one_of(
                        payload("arp", "daddr ip"),
                        [
                            topology.gateways[attachment.network.as_str()],
                            topology.snapshot.metadata_ip,
                        ],
                    ),
                    ret(),
                ],
            ]
            .concat(),
        );
    }
    table.rule(
        "arp-source",
        [
            path.clone(),
            vec![
                eq(payload("arp", "saddr ip"), attachment.ip),
                matches(payload("arp", "daddr ip"), "!=", attachment.ip),
                arp_peer(topology, attachment),
                ret(),
            ],
        ]
        .concat(),
    );
    table.rule(
        "arp-source",
        [
            path,
            vec![
                eq(payload("arp", "saddr ip"), Ipv4Addr::UNSPECIFIED),
                eq(payload("arp", "operation"), "request"),
                eq(payload("arp", "daddr ip"), attachment.ip),
                eq(payload("ether", "daddr"), BROADCAST),
                ret(),
            ],
        ]
        .concat(),
    );
}

fn compile_destinations(table: &mut Table, topology: &Topology<'_>) {
    table.rule(
        "destination",
        vec![ether_type("arp"), jump("arp-destination")],
    );
    table.rule(
        "destination",
        vec![ether_type("ip"), jump("ip-destination")],
    );
    table.rule("destination", vec![drop_packet()]);
    compile_arp_destinations(table, topology);

    for (attachment, tap) in &topology.local {
        table.rule(
            "ip-destination",
            vec![
                oif(tap),
                eq(payload("ether", "daddr"), mac(attachment.mac)),
                eq(payload("ip", "daddr"), attachment.ip),
                jump("to-tap"),
            ],
        );
    }
    for (attachment, endpoint) in &topology.remote {
        for address in [mac(attachment.mac), mac(endpoint.gateway_mac)] {
            table.rule(
                "ip-destination",
                vec![
                    oif(&topology.ports.vxlan),
                    eq(payload("ether", "daddr"), address),
                    eq(payload("ip", "daddr"), attachment.ip),
                    jump("to-vxlan"),
                ],
            );
        }
    }
    table.rule(
        "ip-destination",
        vec![
            oif(&topology.ports.service),
            eq(payload("ether", "daddr"), topology.gateway_mac()),
            jump("to-service"),
        ],
    );

    let locals: Vec<_> = topology.local.iter().map(|(_, tap)| *tap).collect();
    let local_addresses: Vec<_> = topology
        .local
        .iter()
        .map(|(attachment, _)| attachment.ip)
        .collect();
    let known: Vec<_> = topology
        .attachments()
        .map(|attachment| attachment.ip)
        .collect();

    for chain in ["to-tap", "to-vxlan"] {
        if chain == "to-vxlan" {
            table.rule(chain, vec![iif(&topology.ports.vxlan), drop_packet()]);
        }
        table.rule(chain, vec![jump("checked-state")]);
        if !locals.is_empty() {
            table.rule(
                chain,
                vec![one_of(meta("iifname"), &locals), jump("egress")],
            );
        }
        table.rule(
            chain,
            vec![iif(&topology.ports.service), jump("from-service")],
        );
        if chain == "to-tap" {
            table.rule(chain, vec![jump("ingress")]);
        }
        table.rule(chain, vec![jump("admit")]);
    }

    // A routed original packet re-enters the bridge with its original
    // addresses. The first leg must have passed through this bridge already.
    table.rule(
        "from-service",
        vec![masked_flag("status", "confirmed", false), drop_packet()],
    );
    if !local_addresses.is_empty() {
        table.rule(
            "from-service",
            vec![
                one_of(payload("ip", "saddr"), local_addresses),
                jump("egress"),
            ],
        );
    }
    if !known.is_empty() {
        table.rule(
            "from-service",
            vec![one_of(payload("ip", "saddr"), &known), ret()],
        );
    }
    table.rule("from-service", vec![drop_packet()]);

    // The port is shared by the local service and router. Only the exact
    // metadata and DNS tuples can bypass user policy, from a verified TAP.
    table.rule(
        "to-service",
        vec![iif(&topology.ports.service), drop_packet()],
    );
    if !locals.is_empty() {
        for (protocol, ports) in [("tcp", vec![53, 80]), ("udp", vec![53])] {
            table.rule(
                "to-service",
                vec![
                    one_of(meta("iifname"), &locals),
                    eq(payload("ip", "daddr"), topology.snapshot.metadata_ip),
                    eq(meta("l4proto"), protocol),
                    one_of(payload(protocol, "dport"), ports),
                    jump("guest-services"),
                ],
            );
        }
    }
    table.rule("guest-services", vec![jump("checked-state")]);
    table.rule("guest-services", vec![jump("admit")]);
    table.rule(
        "to-service",
        vec![
            eq(payload("ip", "daddr"), topology.snapshot.metadata_ip),
            drop_packet(),
        ],
    );
    if !known.is_empty() {
        let routed = one_of(payload("ip", "daddr"), known);
        table.rule("to-service", vec![routed.clone(), jump("checked-state")]);
        if !locals.is_empty() {
            table.rule(
                "to-service",
                vec![
                    routed.clone(),
                    one_of(meta("iifname"), &locals),
                    jump("egress"),
                ],
            );
        }
        table.rule("to-service", vec![routed, accept()]);
    }

    // Only a local TAP can originate off-project gateway traffic. M5.5 also
    // gates the route and the active reverse mapping at the gateway itself.
    table.rule(
        "to-service",
        vec![iif(&topology.ports.vxlan), drop_packet()],
    );
    for cidr in topology.ports.blocked_egress.iter().copied().chain(
        topology
            .snapshot
            .networks
            .iter()
            .map(|network| network.cidr),
    ) {
        table.rule("to-service", vec![cidr_match("daddr", cidr), drop_packet()]);
    }
    let infrastructure: BTreeSet<_> = topology
        .endpoints
        .values()
        .map(|endpoint| endpoint.ip)
        .chain(topology.snapshot.dns_upstreams.iter().copied())
        .chain(
            topology
                .snapshot
                .gateway
                .iter()
                .flat_map(|gateway| [gateway.transit, gateway.uplink]),
        )
        .collect();
    table.rule(
        "to-service",
        vec![
            one_of(payload("ip", "daddr"), infrastructure),
            drop_packet(),
        ],
    );
    if let Some(gateway) = &topology.snapshot.gateway {
        for (network, prefix_len) in [
            ([0, 0, 0, 0], 8),
            ([127, 0, 0, 0], 8),
            ([169, 254, 0, 0], 16),
            ([224, 0, 0, 0], 3),
        ] {
            let cidr = Ipv4Cidr {
                network: network.into(),
                prefix_len,
            };
            table.rule("to-service", vec![cidr_match("daddr", cidr), drop_packet()]);
        }
        let spaces: BTreeSet<_> = gateway
            .blocks
            .iter()
            .filter(|block| block.gateway == gateway.uplink)
            .map(|block| block.space)
            .collect();
        for (space, protocol) in [(NatSpace::Tcp, "tcp"), (NatSpace::Udp, "udp")] {
            if spaces.contains(&space) {
                table.rule(
                    "to-service",
                    vec![eq(meta("l4proto"), protocol), jump("gateway-egress")],
                );
            }
        }
        if spaces.contains(&NatSpace::IcmpEcho) {
            table.rule(
                "to-service",
                vec![
                    eq(meta("l4proto"), "icmp"),
                    eq(payload("icmp", "type"), 8),
                    jump("gateway-egress"),
                ],
            );
        }
        for chain in ["checked-state", "egress", "admit"] {
            table.rule("gateway-egress", vec![jump(chain)]);
        }
    }
    table.rule("to-service", vec![drop_packet()]);
}

fn compile_arp_destinations(table: &mut Table, topology: &Topology<'_>) {
    for (attachment, tap) in &topology.local {
        table.rule(
            "arp-destination",
            vec![
                oif(tap),
                eq(payload("arp", "saddr ip"), Ipv4Addr::UNSPECIFIED),
                arp_peer(topology, attachment),
                accept(),
            ],
        );
        let target = vec![oif(tap), eq(payload("arp", "daddr ip"), attachment.ip)];
        accept_arp_target(table, target, attachment.mac);
    }
    if !topology.remote.is_empty() {
        let subnets: BTreeSet<_> = topology
            .remote
            .iter()
            .map(|(attachment, _)| attachment.network.as_str())
            .collect();
        for network in subnets {
            table.rule(
                "arp-destination",
                vec![
                    matches(meta("iifname"), "!=", &topology.ports.vxlan),
                    oif(&topology.ports.vxlan),
                    eq(payload("arp", "saddr ip"), Ipv4Addr::UNSPECIFIED),
                    eq(
                        payload("arp", "daddr ip"),
                        format!("@{}", topology.arp_sets[network]),
                    ),
                    accept(),
                ],
            );
        }
        for (attachment, _) in &topology.remote {
            let target = vec![
                matches(meta("iifname"), "!=", &topology.ports.vxlan),
                matches(meta("iifname"), "!=", &topology.ports.service),
                oif(&topology.ports.vxlan),
                eq(payload("arp", "daddr ip"), attachment.ip),
            ];
            accept_arp_target(table, target, attachment.mac);
        }
    }
    let services: Vec<_> = topology
        .gateways
        .values()
        .copied()
        .chain([topology.snapshot.metadata_ip])
        .collect();
    table.rule(
        "arp-destination",
        vec![
            matches(meta("iifname"), "!=", &topology.ports.vxlan),
            oif(&topology.ports.service),
            one_of(payload("arp", "daddr ip"), services),
            one_of(
                payload("ether", "daddr"),
                [BROADCAST.to_owned(), topology.gateway_mac()],
            ),
            accept(),
        ],
    );
    table.rule("arp-destination", vec![drop_packet()]);
}

fn arp_peer(topology: &Topology<'_>, attachment: &Attachment) -> Value {
    eq(
        payload("arp", "daddr ip"),
        format!("@{}", topology.arp_sets[attachment.network.as_str()]),
    )
}

fn accept_arp_target(table: &mut Table, target: Vec<Value>, address: [u8; 6]) {
    table.rule(
        "arp-destination",
        [
            target.clone(),
            vec![
                eq(payload("arp", "operation"), "request"),
                one_of(
                    payload("ether", "daddr"),
                    [BROADCAST.to_owned(), mac(address)],
                ),
                accept(),
            ],
        ]
        .concat(),
    );
    table.rule(
        "arp-destination",
        [
            target,
            vec![
                eq(payload("arp", "operation"), "reply"),
                eq(payload("ether", "daddr"), mac(address)),
                eq(payload("arp", "daddr ether"), mac(address)),
                accept(),
            ],
        ]
        .concat(),
    );
}

fn compile_admission(
    table: &mut Table,
    zone: u16,
    policy: &FirewallSnapshot,
) -> Result<(), NetError> {
    let token = Admission::new(policy.generation)?;
    table.rule(
        "checked-state",
        vec![matches(ct("zone"), "!=", zone), drop_packet()],
    );
    table.rule(
        "checked-state",
        vec![one_of(ct("state"), ["invalid", "untracked"]), drop_packet()],
    );
    table.rule(
        "checked-state",
        vec![masked_flag("status", "expected", true), drop_packet()],
    );
    table.rule("checked-state", vec![jump("classify")]);
    table.rule(
        "checked-state",
        [
            vec![
                eq(ct("state"), "related"),
                one_of(payload("icmp", "type"), [3, 11, 12]),
            ],
            token.current().to_vec(),
            vec![accept()],
        ]
        .concat(),
    );
    table.rule(
        "checked-state",
        vec![eq(ct("state"), "related"), drop_packet()],
    );
    table.rule(
        "checked-state",
        [
            vec![eq(ct("state"), "established"), eq(ct("direction"), "reply")],
            token.current().to_vec(),
            vec![accept()],
        ]
        .concat(),
    );
    table.rule(
        "checked-state",
        vec![eq(ct("direction"), "reply"), drop_packet()],
    );

    // A transport selector that fails to read its bytes must never fall
    // through to a lower-priority rule or the egress default.
    for (protocol, check) in [
        ("tcp", matches(payload("tcp", "doff"), ">=", 5)),
        ("udp", matches(payload("udp", "length"), ">=", 8)),
        ("icmp", matches(raw_payload("th", 0, 64), ">=", 0)),
    ] {
        table.rule(
            "classify",
            vec![eq(meta("l4proto"), protocol), check, ret()],
        );
        table.rule(
            "classify",
            vec![eq(meta("l4proto"), protocol), drop_packet()],
        );
    }

    let mut rules: Vec<_> = policy.rules.iter().collect();
    rules.sort_unstable_by_key(|rule| (rule.priority, rule.name.as_str()));
    for rule in rules {
        let chain = match rule.direction {
            Direction::Ingress => "ingress",
            Direction::Egress => "egress",
        };
        table.rule_with_comment(chain, user_rule(rule), Some(rule.name.clone()));
    }
    table.rule("ingress", vec![drop_packet()]);
    table.rule("egress", vec![ret()]);
    for stamp in token.stamp() {
        table.rule("admit", with(stamp, accept()));
    }
    table.rule("admit", vec![drop_packet()]);
    Ok(())
}

fn user_rule(rule: &FirewallRule) -> Vec<Value> {
    let mut result = Vec::new();
    let protocol = match rule.protocol {
        Protocol::Any => None,
        Protocol::Tcp => Some("tcp"),
        Protocol::Udp => Some("udp"),
        Protocol::Icmp => Some("icmp"),
    };
    if let Some(protocol) = protocol {
        result.push(eq(meta("l4proto"), protocol));
        if let Some((first, last)) = rule.destination_ports {
            result.push(if first == last {
                eq(payload(protocol, "dport"), first)
            } else {
                eq(payload(protocol, "dport"), json!({"range": [first, last]}))
            });
        }
    }
    if let Some(source) = rule.source {
        result.push(cidr_match("saddr", source));
    }
    if let Some(destination) = rule.destination {
        result.push(cidr_match("daddr", destination));
    }
    with(
        result,
        match rule.action {
            Action::Allow => ret(),
            Action::Deny => drop_packet(),
        },
    )
}

struct Table {
    family: &'static str,
    name: String,
    batch: KernelBatch,
}

impl Table {
    fn replace(family: &'static str, name: String) -> Self {
        // Netlink create without exclusive mode succeeds for an existing
        // table. Deleting it before re-creation also removes stale chains.
        let table = json!({"family": family, "name": name});
        Self {
            family,
            name,
            batch: KernelBatch {
                commands: vec![
                    json!({"add": {"table": table}}),
                    json!({"delete": {"table": table}}),
                    json!({"add": {"table": table}}),
                ],
            },
        }
    }

    fn chain(&mut self, name: &str, base: Option<(&str, i32, &str)>) {
        let mut chain = json!({"family": self.family, "table": self.name, "name": name});
        if let Some((hook, priority, policy)) = base {
            chain["type"] = json!("filter");
            chain["hook"] = json!(hook);
            chain["prio"] = json!(priority);
            chain["policy"] = json!(policy);
        }
        self.batch.commands.push(json!({"add": {"chain": chain}}));
    }

    fn ipv4_set(&mut self, name: &str, addresses: Vec<Ipv4Addr>) {
        self.batch.commands.push(json!({"add": {"set": {
            "family": self.family, "table": self.name, "name": name,
            "type": "ipv4_addr", "flags": ["constant"], "elem": addresses,
        }}}));
    }

    fn rule(&mut self, chain: &str, expr: Vec<Value>) {
        self.rule_with_comment(chain, expr, None);
    }

    fn rule_with_comment(&mut self, chain: &str, expr: Vec<Value>, comment: Option<String>) {
        let mut rule =
            json!({"family": self.family, "table": self.name, "chain": chain, "expr": expr});
        if let Some(comment) = comment {
            rule["comment"] = json!(comment);
        }
        self.batch.commands.push(json!({"add": {"rule": rule}}));
    }
}

fn eq(left: Value, right: impl serde::Serialize) -> Value {
    matches(left, "==", right)
}

fn one_of(left: Value, values: impl serde::Serialize) -> Value {
    eq(left, json!({"set": values}))
}

fn raw_payload(base: &str, offset: u32, len: u32) -> Value {
    json!({"payload": {"base": base, "offset": offset, "len": len}})
}

fn cidr_match(field: &str, cidr: Ipv4Cidr) -> Value {
    eq(
        payload("ip", field),
        json!({"prefix": {"addr": cidr.network, "len": cidr.prefix_len}}),
    )
}

fn ether_type(kind: &str) -> Value {
    eq(payload("ether", "type"), kind)
}

fn iif(interface: &str) -> Value {
    eq(meta("iifname"), interface)
}

fn oif(interface: &str) -> Value {
    eq(meta("oifname"), interface)
}

fn jump(chain: &str) -> Value {
    json!({"jump": {"target": chain}})
}

fn go_to(chain: &str) -> Value {
    json!({"goto": {"target": chain}})
}

fn accept() -> Value {
    json!({"accept": null})
}

fn ret() -> Value {
    json!({"return": null})
}

fn drop_packet() -> Value {
    json!({"drop": null})
}

fn with(mut predicates: Vec<Value>, verdict: Value) -> Vec<Value> {
    predicates.push(verdict);
    predicates
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn mac(bytes: [u8; 6]) -> String {
    let [a, b, c, d, e, f] = bytes;
    format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
}
