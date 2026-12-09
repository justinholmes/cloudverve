use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    path::PathBuf,
};

use cv_net::{
    conntrack::{routing_zone_rule, ConntrackZones, ZonePath},
    firewall::{
        apply_firewall, compile_firewall, compile_firewall_with_ports, observed_firewall,
        FirewallPorts, TunnelRelay,
    },
    host::{HostKernel, HostNetwork, KernelState, ProjectIntent},
    kernel::{KernelBatch, NetError, ProjectKernel},
    model::{
        Action, Attachment, AttachmentKey, Direction, Endpoint, FirewallRule, FirewallSnapshot,
        Ipv4Cidr, Network, NodeSession, ProjectSnapshot, Protocol, SnapshotDigest,
    },
};
use serde_json::{json, Value};
use uuid::Uuid;

#[cfg(target_os = "linux")]
#[path = "firewall/linux.rs"]
mod linux;

fn ip(address: &str) -> Ipv4Addr {
    address.parse().unwrap()
}

fn network(project: &str, name: &str, cidr: &str, gateway: &str) -> Network {
    Network {
        name: format!("projects/{project}/networks/{name}"),
        cidr: Ipv4Cidr {
            network: ip(cidr),
            prefix_len: 24,
        },
        gateway: ip(gateway),
        labels: BTreeMap::new(),
    }
}

fn guest(project: &str, network: &Network, name: &str, id: u8, address: &str) -> Attachment {
    Attachment {
        key: AttachmentKey {
            id: Uuid::from_u128(u128::from(id)),
            generation: 1,
        },
        vm: format!("projects/{project}/zones/east/vms/{name}"),
        nic: "primary".into(),
        network: network.name.clone(),
        ip: ip(address),
        mac: [2, 0, 0, 0, 0, id],
        node: "compute-a".into(),
        primary: true,
        intent_revision: 1,
    }
}

fn topology(project: &str, vni: u32) -> ProjectSnapshot {
    let first = network(project, "first", "10.30.1.0", "10.30.1.1");
    let second = network(project, "second", "10.30.2.0", "10.30.2.1");
    let target = NodeSession {
        node: "compute-a".into(),
        generation: 7,
    };
    ProjectSnapshot {
        project: project.into(),
        target: target.clone(),
        vni,
        revision: 1,
        mtu: 1450,
        metadata_ip: ip("169.254.169.254"),
        dns_upstreams: Vec::new(),
        attachments: vec![
            guest(project, &first, "client", 2, "10.30.1.2"),
            guest(project, &first, "local", 3, "10.30.1.3"),
            guest(project, &second, "routed", 4, "10.30.2.4"),
        ],
        networks: vec![first, second],
        endpoints: vec![Endpoint {
            session: target,
            ip: ip("192.0.2.1"),
            gateway_mac: [2, 0, 0, 0, 0, 1],
        }],
        endpoint_ingress_paths: BTreeMap::new(),
        gateway: None,
    }
}

fn rule(project: &str, name: &str, direction: Direction, action: Action) -> FirewallRule {
    FirewallRule {
        name: format!("projects/{project}/firewalls/{name}"),
        priority: 100,
        direction,
        action,
        protocol: Protocol::Any,
        source: None,
        destination: None,
        destination_ports: None,
    }
}

fn policy(project: &str, generation: u64, rules: Vec<FirewallRule>) -> FirewallSnapshot {
    FirewallSnapshot {
        project: project.into(),
        generation,
        rules,
    }
}

#[test]
fn host_refuses_to_assign_a_zone_after_a_failed_flush_on_a_missing_journal() {
    struct ZoneKernel {
        journal: PathBuf,
        flush_fails: bool,
        verified: bool,
    }

    impl HostKernel for ZoneKernel {
        fn boot_id(&self) -> Result<String, NetError> {
            Ok("boot".into())
        }

        fn install_base(&mut self, owned: &[(String, u32)]) -> Result<(), NetError> {
            assert!(owned.is_empty());
            Ok(())
        }

        fn fence_unjournaled(&mut self) -> Result<bool, NetError> {
            Ok(false)
        }

        fn prepare_zone(&mut self, reserved: &BTreeSet<u16>) -> Result<u16, NetError> {
            let state: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&self.journal).unwrap()).unwrap();
            assert_eq!(state["projects"], serde_json::json!({}));
            assert!(reserved.is_empty());
            if self.flush_fails {
                Err(NetError::Kernel("zone still contains a stale flow".into()))
            } else {
                self.verified = true;
                Ok(1)
            }
        }

        fn reset_zone(&mut self, _: &str, _: u32, _: u16) -> Result<(), NetError> {
            panic!("the journal has no zone to recover")
        }

        fn quarantine(&mut self, _: &str, _: u32) -> Result<(), NetError> {
            panic!("the journal has no path to adopt")
        }

        fn reconcile(&mut self, intent: &ProjectIntent<'_>) -> Result<(), NetError> {
            assert!(self.verified);
            assert_eq!(intent.zone, 1);
            assert!(self.journal.exists());
            Ok(())
        }

        fn inspect(&self, _: &ProjectIntent<'_>) -> Result<KernelState, NetError> {
            assert!(self.verified);
            Ok(KernelState {
                path_ready: true,
                local_ready: true,
                ..KernelState::default()
            })
        }

        fn withdrawn(&self, _: &str, _: u32, _: AttachmentKey) -> Result<bool, NetError> {
            panic!("the test has no withdrawals")
        }
    }

    let directory = tempfile::tempdir().unwrap();
    let journal = directory.path().join("network.json");
    let snapshot = topology("example-project", 17);
    let open = |flush_fails| {
        HostNetwork::open(
            &snapshot.target.node,
            directory.path(),
            Box::new(ZoneKernel {
                journal: journal.clone(),
                flush_fails,
                verified: false,
            }),
        )
        .unwrap()
    };
    let error = open(true).ensure(&snapshot).unwrap_err();
    assert!(error.to_string().contains("stale flow"));
    assert!(open(false).ensure(&snapshot).unwrap().path_ready);
}

#[test]
fn firewall_order_selectors_defaults_and_exceptions_match_spec() {
    let mut topology = topology("example-project", 17);
    let mut remote = guest(
        &topology.project,
        &topology.networks[0],
        "remote",
        5,
        "10.30.1.5",
    );
    remote.node = "compute-b".into();
    topology.attachments.push(remote);
    topology.endpoints.push(Endpoint {
        session: NodeSession {
            node: "compute-b".into(),
            generation: 1,
        },
        ip: ip("192.0.2.2"),
        gateway_mac: [2, 0, 0, 0, 1, 1],
    });
    topology
        .endpoint_ingress_paths
        .insert(ip("192.0.2.2"), "underlay0".into());
    let ports = FirewallPorts::for_topology(&topology);
    let a = &ports.taps[&topology.attachments[0].key];
    let b = &ports.taps[&topology.attachments[1].key];
    let project = &topology.project;

    let mut allow = rule(project, "a-allow", Direction::Ingress, Action::Allow);
    allow.priority = 200;
    allow.protocol = Protocol::Tcp;
    allow.destination_ports = Some((1000, 1002));
    allow.source = Some(topology.networks[0].cidr);
    allow.destination = Some(Ipv4Cidr {
        network: ip("10.30.1.3"),
        prefix_len: 32,
    });
    let mut priority_deny = allow.clone();
    priority_deny.priority = 199;
    priority_deny.name = format!("projects/{project}/firewalls/z-priority-deny");
    priority_deny.destination_ports = Some((1001, 1001));
    priority_deny.action = Action::Deny;
    let mut tied_deny = rule(project, "b-tied-deny", Direction::Ingress, Action::Deny);
    tied_deny.priority = 200;
    let snapshot = policy(project, 25, vec![tied_deny, priority_deny, allow.clone()]);
    let batch = compile_firewall(&topology, &snapshot, 17).unwrap();
    let rules = Program::new(&batch, "bridge");
    let forward = |changes: &[(&str, Value)]| {
        let mut packet = packet(&ports.bridge, a, b);
        for (key, value) in changes {
            packet.insert(key, value.clone());
        }
        rules.forward(&mut packet)
    };

    for port in [1000, 1002] {
        assert!(
            forward(&[("tcp.dport", json!(port))]),
            "inclusive port {port}"
        );
    }
    for port in [999, 1001, 1003] {
        assert!(
            !forward(&[("tcp.dport", json!(port))]),
            "excluded port {port}"
        );
    }
    for (key, value) in [
        ("meta.iifname", json!("unbound")),
        ("ether.saddr", json!("02:00:00:00:00:09")),
        ("ip.saddr", json!("10.30.1.1")),
        ("ip.daddr", json!("10.30.1.4")),
        ("ether.daddr", json!("02:00:00:00:00:04")),
        ("ether.type", json!("vlan")),
        ("ether.type", json!("ip6")),
        ("ct.state", json!("invalid")),
        ("raw.nh.48.16", json!(0x2000)),
        ("tcp.doff", Value::Null),
        ("meta.l4proto", json!("udp")),
    ] {
        assert!(
            !forward(&[(key, value)]),
            "mandatory or selector check {key}"
        );
    }

    let via_vxlan = |source_mac: &str, source_mark: u32| {
        forward(&[
            ("meta.iifname", json!(ports.vxlan)),
            ("meta.mark", json!(source_mark)),
            ("ether.saddr", json!(source_mac)),
            ("ip.saddr", json!("10.30.1.5")),
        ])
    };
    let correct_vtep = u32::from(ip("192.0.2.2"));
    assert!(via_vxlan("02:00:00:00:00:05", correct_vtep));
    assert!(via_vxlan("02:00:00:00:01:01", correct_vtep));
    assert!(!via_vxlan("02:00:00:00:01:01", u32::from(ip("192.0.2.3"))));
    assert!(!via_vxlan("02:00:00:00:00:01", correct_vtep));

    let mut remote_packet = packet(&ports.bridge, a, &ports.vxlan);
    remote_packet.insert("ether.daddr", json!("02:00:00:00:00:05"));
    remote_packet.insert("ip.daddr", json!("10.30.1.5"));
    assert!(rules.forward(&mut remote_packet), "default egress");
    let mut local_packet = packet(&ports.bridge, a, b);
    let default = compile_firewall(&topology, &policy(project, 25, vec![]), 17).unwrap();
    assert!(
        !Program::new(&default, "bridge").forward(&mut local_packet),
        "default ingress"
    );

    let deny = rule(project, "deny-egress", Direction::Egress, Action::Deny);
    let batch = compile_firewall(&topology, &policy(project, 26, vec![deny]), 17).unwrap();
    let rules = Program::new(&batch, "bridge");
    assert!(!rules.forward(&mut remote_packet), "explicit egress deny");
    for (protocol, port, allowed) in [
        ("tcp", 80, true),
        ("tcp", 53, true),
        ("udp", 53, true),
        ("udp", 80, false),
        ("tcp", 81, false),
    ] {
        let mut service = packet(&ports.bridge, a, &ports.service);
        service.extend([
            ("ether.daddr", json!("02:00:00:00:00:01")),
            ("ip.daddr", json!(topology.metadata_ip)),
            ("meta.l4proto", json!(protocol)),
            ("tcp.dport", json!(port)),
            ("udp.dport", json!(port)),
        ]);
        assert_eq!(rules.forward(&mut service), allowed, "{protocol}/{port}");
    }
    let mut fake_relay = packet(&ports.bridge, &ports.service, b);
    fake_relay.insert("ether.saddr", json!("02:00:00:00:00:01"));
    fake_relay.insert("ip.saddr", json!(topology.metadata_ip));
    assert!(
        !rules.forward(&mut fake_relay),
        "M5 has no tunnel authorization"
    );
    let relay = TunnelRelay {
        audit_id: Uuid::from_u128(42),
        socket_cookie: 123,
        vm: topology.attachments[1].vm.clone(),
        destination_port: 1000,
    };
    assert!(relay.matches(&relay));
    assert!(!relay.matches(&TunnelRelay {
        socket_cookie: 124,
        ..relay.clone()
    }));
    assert!(!relay.matches(&TunnelRelay {
        destination_port: 1001,
        ..relay.clone()
    }));
    assert!(!relay.matches(&TunnelRelay {
        vm: topology.attachments[0].vm.clone(),
        ..relay
    }));

    let mut arp = packet(&ports.bridge, a, b);
    arp.extend([
        ("ether.type", json!("arp")),
        ("arp.htype", json!(1)),
        ("arp.ptype", json!(0x0800)),
        ("arp.hlen", json!(6)),
        ("arp.plen", json!(4)),
        ("arp.operation", json!("request")),
        ("arp.saddr ether", json!("02:00:00:00:00:02")),
        ("arp.saddr ip", json!("10.30.1.2")),
        ("arp.daddr ip", json!("10.30.1.3")),
        ("ether.daddr", json!("ff:ff:ff:ff:ff:ff")),
    ]);
    assert!(rules.forward(&mut arp));
    arp.insert("arp.saddr ip", json!("0.0.0.0"));
    assert!(!rules.forward(&mut arp), "ARP probe for another attachment");
    arp.insert("arp.daddr ip", json!("10.30.1.2"));
    assert!(rules.forward(&mut arp), "assigned-IP probe");
    arp.insert("arp.saddr ether", json!("02:00:00:00:00:09"));
    assert!(
        !rules.pass("prerouting", &mut arp),
        "ARP sender MAC mismatch"
    );

    allow.destination_ports = Some((1002, 1000));
    assert!(compile_firewall(&topology, &policy(project, 27, vec![allow]), 17).is_err());
    assert!(compile_firewall(&topology, &snapshot, 0).is_err());
}

#[test]
fn firewall_ack_requires_the_committed_identity_and_current_session() {
    let topology = topology("example-project", 17);
    let desired = policy(&topology.project, u64::from(u32::MAX) + 2, vec![]);
    let mut kernel = TestKernel::new(&topology);
    let mut wrong = topology.target.clone();
    wrong.generation += 1;
    assert!(apply_firewall(&mut kernel, &topology, &desired, &wrong).is_err());
    assert_eq!(kernel.commits, 0);

    let ack = apply_firewall(&mut kernel, &topology, &desired, &topology.target).unwrap();
    assert_eq!(ack.generation, desired.generation);
    assert_eq!(ack.digest, desired.digest().unwrap());
    assert_eq!(ack.session, topology.target);
    let next = policy(&topology.project, desired.generation + 1, vec![]);
    kernel.reject = true;
    assert!(apply_firewall(&mut kernel, &topology, &next, &topology.target).is_err());
    assert_eq!(kernel.active, Some((ack.generation, ack.digest)));
    kernel.reject = false;
    kernel.readback = false;
    assert!(apply_firewall(&mut kernel, &topology, &next, &topology.target).is_err());
    assert_eq!(kernel.active, Some((ack.generation, ack.digest)));
    let stale = policy(&topology.project, desired.generation - 1, vec![]);
    assert!(apply_firewall(&mut kernel, &topology, &stale, &topology.target).is_err());
    assert_eq!(kernel.commits, 3);
}

#[test]
fn firewall_refuses_unverified_or_replaced_overlay_links() {
    let topology = topology("example-project", 17);
    let desired = policy(
        &topology.project,
        1,
        vec![rule(
            &topology.project,
            "ingress",
            Direction::Ingress,
            Action::Allow,
        )],
    );
    let mut kernel = TestKernel::new(&topology);
    let verified = kernel.ports.clone();
    assert_eq!(verified.bridge, "cvb-000011");
    assert_eq!(
        verified.taps[&topology.attachments[0].key],
        cv_net::overlay::tap_name(topology.vni, topology.attachments[0].key)
    );
    kernel.ports.ifindices.clear();
    assert!(apply_firewall(&mut kernel, &topology, &desired, &topology.target).is_err());
    kernel.ports = verified.clone();
    let index = kernel.ports.ifindices.remove(&verified.bridge).unwrap();
    kernel.ports.bridge = "cvb000011".into();
    kernel
        .ports
        .ifindices
        .insert(kernel.ports.bridge.clone(), index);
    assert!(apply_firewall(&mut kernel, &topology, &desired, &topology.target).is_err());
    assert_eq!(kernel.commits, 0);
    kernel.ports = verified.clone();
    kernel.change_port_on_commit = true;
    assert!(apply_firewall(&mut kernel, &topology, &desired, &topology.target).is_err());
    assert_eq!(kernel.commits, 1);

    let offline = compile_firewall(&topology, &desired, 17).unwrap();
    let offline = Program::new(&offline, "bridge");
    assert!(!offline.pass(
        "forward",
        &mut packet(&verified.bridge, "unbound", "unbound")
    ));
    assert!(!offline.pass("input", &mut packet(&verified.bridge, "unbound", "unbound")));

    let batch = compile_firewall_with_ports(&topology, &desired, 17, &verified).unwrap();
    let program = Program::new(&batch, "bridge");
    let source = &verified.taps[&topology.attachments[0].key];
    let destination = &verified.taps[&topology.attachments[1].key];
    let mut frame = packet(&verified.bridge, source, destination);
    frame.insert("meta.iif", json!(verified.ifindices[source]));
    frame.insert("meta.oif", json!(verified.ifindices[destination]));
    frame.insert("meta.ibrpvid", json!(4094));
    frame.insert("meta.iifgroup", json!(0x4000_0000 | topology.vni));
    frame.insert("meta.oifgroup", json!(0x4000_0000 | topology.vni));
    assert!(program.forward(&mut frame));
    frame.insert("meta.iifname", json!("renamed"));
    assert!(!program.forward(&mut frame));
    frame.insert("meta.iifname", json!(source));
    frame.insert("meta.iifgroup", json!(0));
    assert!(!program.forward(&mut frame));
    frame.insert("meta.iifgroup", json!(0x4000_0000 | topology.vni));
    frame.insert("meta.iif", json!(100));
    assert!(!program.forward(&mut frame));
    frame.insert("meta.iif", json!(verified.ifindices[source]));
    frame.insert("meta.oif", json!(100));
    assert!(!program.forward(&mut frame));
}

#[test]
fn firewall_compiler_requires_canonical_project_network_names() {
    let topology = topology("example-project", 17);
    let desired = policy(&topology.project, 1, vec![]);
    assert!(compile_firewall(&topology, &desired, 17).is_ok());
    for name in [
        "projects/example-project/networks/",
        "projects/example-project/networks/bad/extra",
        "projects/example-project/networks/UPPER",
        "projects/other-project/networks/first",
        "projects/example-project/firewalls/first",
    ] {
        let mut altered = topology.clone();
        altered.networks[0].name = name.into();
        for attachment in &mut altered.attachments[..2] {
            attachment.network = name.into();
        }
        assert!(compile_firewall(&altered, &desired, 17).is_err(), "{name}");
    }
}

#[test]
fn firewall_stamps_routed_admission_only_after_both_edges_allow() {
    let topology = topology("example-project", 17);
    let ports = FirewallPorts::for_topology(&topology);
    let client = &ports.taps[&topology.attachments[0].key];
    let destination = &ports.taps[&topology.attachments[2].key];
    let generation = (1_u64 << 32) + 12;
    let allow = rule(
        &topology.project,
        "routed",
        Direction::Ingress,
        Action::Allow,
    );
    let first = policy(&topology.project, generation, vec![allow]);
    let batch = compile_firewall(&topology, &first, 17).unwrap();
    let program = Program::new(&batch, "bridge");

    let mut outbound = packet(&ports.bridge, client, &ports.service);
    outbound.extend([
        ("ether.daddr", json!("02:00:00:00:00:01")),
        ("ip.daddr", json!("10.30.2.4")),
    ]);
    assert!(program.forward(&mut outbound));
    assert_eq!(outbound["ct.label"], 0);
    assert_eq!(outbound["ct.mark"], 0);

    let mut delivery = outbound;
    delivery.extend([
        ("meta.iifname", json!(ports.service)),
        ("meta.oifname", json!(destination)),
        ("ether.saddr", json!("02:00:00:00:00:01")),
        ("ether.daddr", json!("02:00:00:00:00:04")),
        ("ct.status", json!("confirmed")),
    ]);
    assert!(program.forward(&mut delivery));
    assert_ne!(delivery["ct.label"], 0);

    let mut established_original = delivery.clone();
    established_original.insert("ct.state", json!("established"));
    established_original.insert("ct.status", json!(8 | 2 | 4));
    assert!(program.forward(&mut established_original));
    established_original.insert("ct.status", json!(2 | 4));
    assert!(!program.forward(&mut established_original));
    established_original.insert("ct.status", json!(8 | 2 | 4 | 1));
    assert!(
        !program.forward(&mut established_original),
        "expected flag on an otherwise allowed flow"
    );

    let mut reverse = packet(&ports.bridge, destination, &ports.service);
    reverse.extend([
        ("ether.saddr", json!("02:00:00:00:00:04")),
        ("ether.daddr", json!("02:00:00:00:00:01")),
        ("ip.saddr", json!("10.30.2.4")),
        ("ip.daddr", json!("10.30.1.2")),
        ("ct.mark", delivery["ct.mark"].clone()),
        ("ct.label", delivery["ct.label"].clone()),
        ("ct.direction", json!("reply")),
        ("ct.state", json!("established")),
    ]);
    assert!(program.forward(&mut reverse));
    // The same low word in a later policy generation cannot refresh a reply.
    let next = policy(&topology.project, generation + (1_u64 << 32), vec![]);
    let batch = compile_firewall(&topology, &next, 17).unwrap();
    let program = Program::new(&batch, "bridge");
    assert!(!program.forward(&mut reverse));
    assert!(!program.forward(&mut delivery));

    reverse.extend([
        ("ct.state", json!("related")),
        ("meta.l4proto", json!("icmp")),
        ("raw.th.0.64", json!(0)),
        ("icmp.type", json!(3)),
    ]);
    assert!(!program.forward(&mut reverse));
}

struct TestKernel {
    active: Option<(u64, SnapshotDigest)>,
    commits: u32,
    reject: bool,
    readback: bool,
    ports: FirewallPorts,
    change_port_on_commit: bool,
}

impl TestKernel {
    fn new(topology: &ProjectSnapshot) -> Self {
        let mut ports = FirewallPorts::for_topology(topology);
        ports.ifindices = [&ports.bridge, &ports.vxlan, &ports.service]
            .into_iter()
            .chain(ports.taps.values())
            .cloned()
            .zip(1..)
            .collect();
        Self {
            active: None,
            commits: 0,
            reject: false,
            readback: true,
            ports,
            change_port_on_commit: false,
        }
    }
}

impl ProjectKernel for TestKernel {
    fn commit(&mut self, batch: KernelBatch) -> Result<(), NetError> {
        self.commits += 1;
        if self.reject {
            return Err(NetError::Kernel("transaction rejected".into()));
        }
        if self.readback {
            let rules: Vec<_> = batch
                .commands
                .iter()
                .filter_map(|command| command.get("add")?.get("rule"))
                .map(|rule| json!({"rule": rule}))
                .collect();
            self.active = Some(observed_firewall(
                "example-project",
                &json!({"nftables": rules}),
            )?);
        }
        if self.change_port_on_commit {
            self.ports.ifindices.insert(self.ports.service.clone(), 100);
        }
        Ok(())
    }

    fn active_policy(&self) -> Result<Option<(u64, SnapshotDigest)>, NetError> {
        Ok(self.active)
    }

    fn conntrack_zone(&self) -> Result<u16, NetError> {
        Ok(17)
    }

    fn firewall_ports(&self, _: &ProjectSnapshot) -> Result<FirewallPorts, NetError> {
        Ok(self.ports.clone())
    }
}

#[test]
fn conntrack_zone_ownership_survives_restart_and_failed_withdrawal() {
    let directory = Scratch::new();
    let file = directory.0.join("zones.json");
    let mut zones = ConntrackZones::open(&file).unwrap();
    let mut flushed = Vec::new();
    let first = zones
        .acquire("project-a", |zone| {
            flushed.push(zone);
            Ok(())
        })
        .unwrap();
    let second = zones.acquire("project-b", |_| Ok(())).unwrap();
    assert_ne!(first, second);
    drop(zones);
    let mut zones = ConntrackZones::open(&file).unwrap();
    assert_eq!(
        zones
            .acquire("project-a", |_| panic!("an active zone was flushed"))
            .unwrap(),
        first
    );
    assert!(zones
        .release("project-a", |_| Err(NetError::Kernel(
            "flush failed".into()
        )))
        .is_err());
    assert_eq!(
        ConntrackZones::open(&file).unwrap().get("project-a"),
        Some(first)
    );
    zones
        .release("project-a", |zone| {
            flushed.push(zone);
            Ok(())
        })
        .unwrap();
    assert!(ConntrackZones::open(&file)
        .unwrap()
        .get("project-a")
        .is_none());
    assert_eq!(
        zones
            .acquire("project-c", |zone| {
                flushed.push(zone);
                Ok(())
            })
            .unwrap(),
        first
    );
    assert_eq!(flushed, vec![first, first, first]);

    let return_path = routing_zone_rule(
        ZonePath {
            interface: "transit0",
            destination: Some(ip("192.0.2.5")),
        },
        first,
    )
    .unwrap();
    assert_eq!(return_path[0]["match"]["right"], "transit0");
    assert_eq!(return_path[1]["match"]["right"], "192.0.2.5");
    assert_eq!(return_path[2]["mangle"]["value"], first);
    std::fs::write(&file, r#"{"project-a":1,"project-b":1}"#).unwrap();
    assert!(ConntrackZones::open(file).is_err());
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "cv-firewall-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("{error}"),
            }
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

type Packet<'a> = BTreeMap<&'a str, Value>;

fn packet<'a>(bridge: &str, input: &str, output: &str) -> Packet<'a> {
    BTreeMap::from([
        ("meta.ibrname", json!(bridge)),
        ("meta.obrname", json!(bridge)),
        ("meta.iifname", json!(input)),
        ("meta.oifname", json!(output)),
        ("meta.l4proto", json!("tcp")),
        ("ether.type", json!("ip")),
        ("ether.saddr", json!("02:00:00:00:00:02")),
        ("ether.daddr", json!("02:00:00:00:00:03")),
        ("ip.saddr", json!("10.30.1.2")),
        ("ip.daddr", json!("10.30.1.3")),
        ("ip.version", json!(4)),
        ("ip.hdrlength", json!(5)),
        ("raw.nh.48.16", json!(0)),
        ("tcp.dport", json!(1000)),
        ("tcp.doff", json!(5)),
        ("udp.length", json!(8)),
        ("ct.state", json!("new")),
        ("ct.status", json!("none")),
        ("ct.direction", json!("original")),
        ("ct.mark", json!(0)),
        ("ct.label", json!(0)),
    ])
}

/// Interpret only the nftables statements emitted by the compiler. Privileged
/// tests use nftables itself and cover the hook and conntrack semantics.
struct Program<'a> {
    chains: BTreeMap<&'a str, Vec<&'a Vec<Value>>>,
    sets: BTreeMap<&'a str, &'a Vec<Value>>,
    policies: BTreeMap<&'a str, bool>,
}

impl<'a> Program<'a> {
    fn new(batch: &'a KernelBatch, family: &str) -> Self {
        let mut chains = BTreeMap::<_, Vec<_>>::new();
        let mut sets = BTreeMap::new();
        let mut policies = BTreeMap::new();
        let verdicts = BTreeSet::from(["accept", "drop", "return", "jump", "goto"]);
        for command in &batch.commands {
            let chain = &command["add"]["chain"];
            if chain["family"] == family && chain["hook"].is_string() {
                policies.insert(chain["name"].as_str().unwrap(), chain["policy"] == "accept");
            }
            let set = &command["add"]["set"];
            if set["family"] == family {
                sets.insert(
                    set["name"].as_str().unwrap(),
                    set["elem"].as_array().unwrap(),
                );
            }
            let rule = &command["add"]["rule"];
            if rule["family"] == family {
                let expr = rule["expr"].as_array().unwrap();
                assert!(expr.iter().take(expr.len() - 1).all(|stmt| !verdicts
                    .contains(stmt.as_object().unwrap().keys().next().unwrap().as_str())));
                chains
                    .entry(rule["chain"].as_str().unwrap())
                    .or_default()
                    .push(expr);
            }
        }
        Self {
            chains,
            sets,
            policies,
        }
    }

    fn pass(&self, chain: &str, packet: &mut Packet<'_>) -> bool {
        self.evaluate(chain, packet)
            .unwrap_or_else(|| self.policies.get(chain).copied().unwrap_or(true))
    }

    fn forward(&self, packet: &mut Packet<'_>) -> bool {
        // The unbound compiler renders policy logic for inspection. Exercise
        // its regular chain directly in tests with no live interface bindings.
        let forward = if self.sets.contains_key("verified-ports") {
            "forward"
        } else {
            "policy-forward"
        };
        self.pass("prerouting", packet) && self.pass(forward, packet)
    }

    fn evaluate(&self, chain: &str, packet: &mut Packet<'_>) -> Option<bool> {
        'rules: for rule in self.chains.get(chain).into_iter().flatten() {
            for statement in *rule {
                let (key, value) = statement.as_object().unwrap().iter().next().unwrap();
                match key.as_str() {
                    "match" if !matches_packet(value, packet, &self.sets) => continue 'rules,
                    "match" => {}
                    "jump" => {
                        if let Some(result) =
                            self.evaluate(value["target"].as_str().unwrap(), packet)
                        {
                            return Some(result);
                        }
                    }
                    "goto" => return self.evaluate(value["target"].as_str().unwrap(), packet),
                    "accept" => return Some(true),
                    "drop" => return Some(false),
                    "return" => return None,
                    "mangle" => {
                        let key = match field(&value["key"]).as_str() {
                            "ct.zone" => "ct.zone",
                            "ct.mark" => "ct.mark",
                            "ct.label" => "ct.label",
                            "meta.mark" => "meta.mark",
                            other => panic!("Unexpected assignment {other}"),
                        };
                        let assigned = if key == "ct.label" {
                            json!(packet[key].as_u64().unwrap() | label_mask(&value["value"]))
                        } else {
                            value["value"].clone()
                        };
                        packet.insert(key, assigned);
                    }
                    other => panic!("Unexpected statement {other}"),
                }
            }
        }
        None
    }
}

fn field(expr: &Value) -> String {
    if let Some(value) = expr.get("ct") {
        return format!("ct.{}", value["key"].as_str().unwrap());
    }
    if let Some(value) = expr.get("meta") {
        return format!("meta.{}", value["key"].as_str().unwrap());
    }
    let value = &expr["payload"];
    if let Some(base) = value["base"].as_str() {
        return format!("raw.{base}.{}.{}", value["offset"], value["len"]);
    }
    format!(
        "{}.{}",
        value["protocol"].as_str().unwrap(),
        value["field"].as_str().unwrap()
    )
}

fn matches_packet(
    predicate: &Value,
    packet: &Packet<'_>,
    sets: &BTreeMap<&str, &Vec<Value>>,
) -> bool {
    let left = &predicate["left"];
    let right = &predicate["right"];
    let left = if let Some(operands) = left["concat"].as_array() {
        let Some(values) = operands
            .iter()
            .map(|operand| packet.get(field(operand).as_str()).cloned())
            .collect::<Option<Vec<_>>>()
        else {
            return false;
        };
        json!({"concat": values})
    } else if let Some(operands) = left["&"].as_array() {
        let field = field(&operands[0]);
        let Some(value) = packet.get(field.as_str()) else {
            return false;
        };
        let compare = |equal: bool| match predicate["op"].as_str() {
            Some("==") => equal,
            Some("!=") => !equal,
            _ => panic!("unexpected masked comparison"),
        };
        if field == "ct.label" {
            return compare(
                value.as_u64().unwrap() & label_mask(&operands[1]) == label_mask(right),
            );
        }
        if field == "ct.status" {
            return compare(status_mask(value) & status_mask(&operands[1]) == status_mask(right));
        }
        let value = value.as_u64().unwrap();
        json!(value & operands[1].as_u64().unwrap())
    } else {
        let Some(value) = packet
            .get(field(left).as_str())
            .filter(|value| !value.is_null())
        else {
            return false;
        };
        value.clone()
    };
    let equal = if let Some(values) = right["set"].as_array() {
        values.contains(&left)
    } else if let Some(name) = right.as_str().and_then(|value| value.strip_prefix('@')) {
        sets[name].contains(&left)
    } else if let Some(bounds) = right["range"].as_array() {
        (bounds[0].as_u64().unwrap()..=bounds[1].as_u64().unwrap())
            .contains(&left.as_u64().unwrap())
    } else if let Some(prefix) = right.get("prefix") {
        let actual = u32::from(ip(left.as_str().unwrap()));
        let network = u32::from(ip(prefix["addr"].as_str().unwrap()));
        u64::from((actual ^ network).leading_zeros()) >= prefix["len"].as_u64().unwrap()
    } else {
        &left == right
    };
    match predicate["op"].as_str().unwrap() {
        "==" => equal,
        "!=" => !equal,
        ">=" => left.as_u64().unwrap() >= right.as_u64().unwrap(),
        other => panic!("Unexpected comparison {other}"),
    }
}

fn label_mask(value: &Value) -> u64 {
    if let Some(bits) = value.as_array() {
        bits.iter().fold(0, |mask, bit| mask | label_mask(bit))
    } else {
        1 << value.as_u64().unwrap()
    }
}

fn status_mask(value: &Value) -> u64 {
    match value.as_str() {
        Some("none") => 0,
        Some("expected") => 1,
        Some("confirmed") => 8,
        _ => value.as_u64().unwrap(),
    }
}
