use std::{
    cell::Cell,
    fs,
    future::{pending, poll_fn, Future},
    io::{BufRead, BufReader},
    net::Ipv4Addr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Command, Stdio},
    sync::Arc,
    task::Poll,
    time::{Duration, Instant},
};

use cv_api::MutationPlan;
use cv_control::network::nat::NatRepo;
use cv_iam::IamRepo;
use cv_meta::{MemStore, MetaStore};
use cv_net::{
    gateway::{
        apply_gateway,
        linux::{LinuxGateway, LinuxGatewayConfig, TransitPathKey},
        withdraw_gateway, GatewayKernel, GatewayRecoveryState, NatStage,
    },
    host::{HostKernel, ProjectIntent, TapOwnership},
    kernel::{KernelBatch, NetError, ProjectKernel},
    model::{
        Attachment, AttachmentKey, Endpoint, GatewaySnapshot, Ipv4Cidr, NatBlock, NatSpace,
        Network, NodeSession, ProjectSnapshot, SnapshotDigest,
    },
    nat::{identifiers, NatBlockState},
    overlay::{FeatureReadiness, LinuxOverlay, ProjectFeatures, Underlay},
};
use uuid::Uuid;

const OUTSIDE: &str = "198.51.100.2";
const UPLINK: &str = "198.51.100.1";
const INFRA: &str = "198.51.100.10";
const GUEST: &str = "10.77.0.2";
const PORT: u16 = 39000;

#[test]
#[ignore = "Controller: Linux network namespaces, veth, nftables, conntrack and Python 3"]
fn linux_two_stage_nat_replies_are_project_scoped() {
    test_in_network(
        "linux::linux_two_stage_nat_replies_are_project_scoped",
        || {
            let mut lab = Lab::new();
            let mut alpha = lab.project(1, "100.64.0.10");
            let bravo = lab.project(2, "100.64.0.20");
            let mut server = lab.server();
            let (_, early) = probe(&alpha, &mut server, "udp");
            probe(&bravo, &mut server, "udp");
            run(&mut py(&alpha.guest, UDP_TIMEOUT, &[INFRA, "4444"]));

            // Route between two subnets on a project bridge, keeping the guest IP.
            let guest = lab.guest(&alpha.bridge, 4, "10.77.1.2/24", "10.77.1.1");
            alpha
                .topology
                .networks
                .push(network(&alpha.topology.project, 1));
            alpha
                .topology
                .attachments
                .push(attachment(&alpha.topology.project, 1));
            alpha.topology.revision += 1;
            alpha.apply();
            let mut local = Process::start(py(&guest, LOCAL_ECHO, &[]));
            run(&mut py(
                &alpha.guest,
                UDP_CLIENT,
                &["10.77.1.2", "4445", GUEST],
            ));
            assert_eq!(local.line(), GUEST);

            let proof = alpha.retire();
            assert_eq!(proof.blocks.len(), 3);
            let charlie = lab.project(3, "100.64.0.10");
            probe(&charlie, &mut server, "udp");
            let mut receiver = Process::start(py(&charlie.guest, NO_LATE_PACKET, &[]));
            inject(&lab, "udp", early);
            inject(&lab, "udp", 3 * 1024 + 10);
            assert_eq!(receiver.line(), "blocked");
        },
    );
}

#[test]
#[ignore = "Controller: Linux network namespaces, veth, nftables, conntrack and Python 3"]
fn linux_retired_uplink_identifiers_never_cross_projects() {
    test_in_network(
        "linux::linux_retired_uplink_identifiers_never_cross_projects",
        || {
            let mut lab = Lab::new();
            let ledger = Ledger::new();
            let old = session(1);
            let current = session(2);
            let mut alpha =
                lab.project_from(1, &old, ledger.allocate(1, UPLINK, "100.64.0.10", &old));
            let stale = ledger.allocate(2, UPLINK, "100.64.0.20", &old);
            let initial = ledger.commit(
                ledger
                    .rt
                    .block_on(ledger.repo.plan_gateway(
                        "project-2",
                        addr(UPLINK),
                        stale.transit,
                        &old,
                    ))
                    .unwrap(),
            );
            let mut bravo = lab.project_from(2, &old, initial.clone());
            let mut server = lab.server();
            let mut delayed = Vec::new();
            for transport in ["tcp", "udp", "echo"] {
                let (_, a) = probe(&alpha, &mut server, transport);
                let (_, b) = probe(&bravo, &mut server, transport);
                assert_ne!(a, b);
                delayed.push((transport, a));
            }
            let proof = ledger.retire(&mut alpha);
            let late = |lab: &Lab, guest: &str| {
                let dropped = retired_drops();
                let mut receiver = Process::start(py(guest, NO_LATE_PACKET, &[]));
                for &(transport, identifier) in &delayed {
                    inject(lab, transport, identifier);
                }
                assert_eq!(receiver.line(), "blocked");
                assert_eq!(retired_drops(), dropped + 3);
            };
            late(&lab, &bravo.guest);

            alpha.reopen_writer(&ledger);
            assert_eq!(
                alpha
                    .withdraw_with(GatewaySnapshot {
                        project: proof.project.clone(),
                        transit: addr("100.64.0.10"),
                        uplink: proof.gateway,
                        blocks: proof.blocks.clone(),
                        revision: proof.revision,
                    })
                    .unwrap(),
                proof
            );
            bravo.change_session(&current, &ledger);
            let mut stale_topology = bravo.topology.clone();
            stale_topology.gateway = Some(stale);
            let zone = bravo.writer.zone;
            assert!(apply_gateway(
                &mut bravo.writer,
                &stale_topology,
                stale_topology.gateway.as_ref().unwrap(),
                zone
            )
            .is_err());
            let ledger = ledger.restart();
            let adopted = ledger.commit(
                ledger
                    .rt
                    .block_on(ledger.repo.plan_gateway(
                        "project-2",
                        addr(UPLINK),
                        addr("100.64.0.20"),
                        &current,
                    ))
                    .unwrap(),
            );
            assert!(adopted.revision > initial.revision);
            bravo.topology.gateway = Some(adopted);
            bravo.apply();
            probe(&bravo, &mut server, "udp");
            late(&lab, &bravo.guest);

            let old_proof = ledger.retire(&mut bravo);
            run(Command::new("sysctl").args(["-w", "net.ipv4.conf.uplink.promote_secondaries=1"]));
            ip(&["addr", "add", "198.51.100.3/24", "dev", "uplink"]);
            ip(&["addr", "del", "198.51.100.1/24", "dev", "uplink"]);
            let replacement = ledger.allocate(2, "198.51.100.3", "100.64.0.20", &current);
            bravo.replace_gateway(replacement);
            for transport in ["tcp", "udp", "echo"] {
                probe(&bravo, &mut server, transport);
            }
            late(&lab, &bravo.guest);

            ip(&["addr", "add", "198.51.100.1/24", "dev", "uplink"]);
            let restarted = ledger.restart();
            let charlie = lab.project_from(
                3,
                &current,
                restarted.allocate(3, UPLINK, "100.64.0.10", &current),
            );
            let ownership = restarted
                .rt
                .block_on(restarted.repo.ownership(addr(UPLINK)))
                .unwrap();
            for block in proof.blocks.iter().chain(&old_proof.blocks) {
                assert_eq!(ownership[block], NatBlockState::Retired);
            }
            late(&lab, &charlie.guest);
            for transport in ["tcp", "udp", "echo"] {
                probe(&charlie, &mut server, transport);
            }
        },
    );
}

fn test_in_network(name: &str, run_test: impl FnOnce()) {
    const CHILD: &str = "CV_NAT_LINUX_TEST_NAMESPACE";
    if std::env::var_os(CHILD).is_some() {
        run_test();
        return;
    }
    let mut child = Command::new("unshare");
    child
        .args(["--mount", "--propagation", "private", "--net", "--"])
        .arg(std::env::current_exe().unwrap())
        .args([name, "--exact", "--ignored", "--nocapture"])
        .env(CHILD, "1");
    let wrapper = tempfile::tempdir().unwrap();
    if name.ends_with("linux_retirement_fences_on_host_rule_failure")
        || name.ends_with("linux_install_stays_fenced_when_rule_proof_read_fails")
        || name.ends_with("linux_recovery_fences_links_when_packet_gate_cannot_close")
    {
        let real = Command::new("sh")
            .args(["-c", "command -v nft"])
            .output()
            .unwrap();
        assert!(real.status.success());
        let real = String::from_utf8(real.stdout).unwrap();
        let shim = wrapper.path().join("nft");
        fs::write(
            &shim,
            r#"#!/bin/sh
if [ "$1" = "-f" ] && { [ -f "$CV_NAT_FAIL_NFT" ] || [ -f "$CV_NAT_FAIL_NFT_GATE" ]; }; then
    commands=$(cat)
    case "$commands" in
        'add table ip cv_nat_gate_'*) [ ! -f "$CV_NAT_FAIL_NFT_GATE" ] || exit 1 ;;
        *) [ ! -f "$CV_NAT_FAIL_NFT" ] || exit 1 ;;
    esac
    printf '%s\n' "$commands" | "$CV_NAT_REAL_NFT" "$@"
    exit $?
fi
if [ -f "$CV_NAT_FAIL_NFT_READ" ] && [ "$1" = "-s" ]; then
    exit 1
fi
exec "$CV_NAT_REAL_NFT" "$@"
"#,
        )
        .unwrap();
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o700)).unwrap();
        let path = std::env::var_os("PATH").unwrap();
        let paths = std::iter::once(wrapper.path().to_owned()).chain(std::env::split_paths(&path));
        child
            .env("PATH", std::env::join_paths(paths).unwrap())
            .env("CV_NAT_REAL_NFT", real.trim())
            .env("CV_NAT_FAIL_NFT", wrapper.path().join("fail"))
            .env("CV_NAT_FAIL_NFT_GATE", wrapper.path().join("fail-gate"))
            .env("CV_NAT_FAIL_NFT_READ", wrapper.path().join("fail-read"));
    }
    if name.ends_with("linux_late_recovery_keeps_disjoint_nat_allocating") {
        let real = Command::new("sh")
            .args(["-c", "command -v timeout"])
            .output()
            .unwrap();
        assert!(real.status.success());
        let real = String::from_utf8(real.stdout).unwrap();
        let shim = wrapper.path().join("timeout");
        fs::write(
            &shim,
            r#"#!/bin/sh
if [ "$3:$4:$5" = 'nft:-f:-' ] && [ -f "$CV_NAT_HOLD_GATE" ]; then
    commands=$(cat)
    case "$commands" in
        'delete table ip cv_nat_gate_'*)
            touch "$CV_NAT_GATE_WAITING"
            "$CV_NAT_REAL_TIMEOUT" 40s sh -c 'while [ -f "$CV_NAT_HOLD_GATE" ]; do sleep 0.02; done' || exit $?
            ;;
    esac
    printf '%s\n' "$commands" | "$CV_NAT_REAL_TIMEOUT" "$@"
    exit $?
fi
exec "$CV_NAT_REAL_TIMEOUT" "$@"
"#,
        )
        .unwrap();
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o700)).unwrap();
        let path = std::env::var_os("PATH").unwrap();
        let paths = std::iter::once(wrapper.path().to_owned()).chain(std::env::split_paths(&path));
        child
            .env("PATH", std::env::join_paths(paths).unwrap())
            .env("CV_NAT_REAL_TIMEOUT", real.trim())
            .env("CV_NAT_HOLD_GATE", wrapper.path().join("hold-gate"))
            .env("CV_NAT_GATE_WAITING", wrapper.path().join("gate-waiting"));
    }
    let status = child.status().unwrap();
    assert!(status.success());
}

struct Lab {
    path: PathBuf,
    outside: String,
    namespaces: Vec<String>,
}

impl Lab {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("cv-nat-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        let mut lab = Self {
            path,
            outside: String::new(),
            namespaces: vec![],
        };
        lab.outside = lab.namespace("outside");
        let outside = &lab.outside;
        run(Command::new("sysctl").args(["-w", "net.ipv4.ip_forward=1"]));
        lab.veth("uplink", outside, "eth0");
        ip(&[
            "link",
            "set",
            "dev",
            "uplink",
            "address",
            "02:00:00:ff:00:01",
        ]);
        ip(&["addr", "add", "198.51.100.1/24", "dev", "uplink"]);
        ip(&["link", "set", "dev", "uplink", "up"]);
        ns_ip(outside, &["addr", "add", "198.51.100.2/24", "dev", "eth0"]);
        ns_ip(outside, &["addr", "add", "198.51.100.10/32", "dev", "eth0"]);
        ns_ip(outside, &["link", "set", "dev", "eth0", "up"]);
        ns_ip(outside, &["route", "add", "default", "via", UPLINK]);
        lab
    }

    fn namespace(&mut self, label: &str) -> String {
        let name = format!("cv-nat-{}-{label}", std::process::id());
        ip(&["netns", "add", &name]);
        self.namespaces.push(name.clone());
        name
    }

    fn veth(&self, host: &str, namespace: &str, peer: &str) {
        ip(&[
            "link", "add", host, "type", "veth", "peer", "name", peer, "netns", namespace,
        ]);
    }

    fn guest(&mut self, bridge: &str, number: u8, address: &str, gateway: &str) -> String {
        let guest = self.namespace(&format!("guest-{number}"));
        let port = format!("guest{number}");
        self.veth(&port, &guest, "eth0");
        ip(&["link", "set", "dev", &port, "master", bridge, "up"]);
        ns_ip(&guest, &["addr", "add", address, "dev", "eth0"]);
        ns_ip(&guest, &["link", "set", "dev", "eth0", "up"]);
        ns_ip(&guest, &["route", "add", "default", "via", gateway]);
        guest
    }

    fn project(&mut self, index: u8, transit: &str) -> Project {
        let uplink = addr(UPLINK);
        let snapshot = GatewaySnapshot {
            project: format!("project-{index}"),
            transit: addr(transit),
            uplink,
            revision: 1,
            blocks: [NatSpace::Tcp, NatSpace::Udp, NatSpace::IcmpEcho]
                .map(|space| NatBlock {
                    gateway: uplink,
                    space,
                    index: index.into(),
                })
                .to_vec(),
        };
        self.project_from(index, &session(1), snapshot)
    }

    fn project_from(
        &mut self,
        index: u8,
        target: &NodeSession,
        snapshot: GatewaySnapshot,
    ) -> Project {
        let project = snapshot.project.clone();
        let namespace = self.namespace(&project);
        let bridge = format!("bridge{index}");
        let tenant_port = format!("tenant{index}");
        let host_transit_link = format!("transit{index}");
        ip(&["link", "add", &bridge, "type", "bridge"]);
        ip(&["link", "set", "dev", &bridge, "up"]);
        self.veth(&tenant_port, &namespace, "tenant0");
        ip(&["link", "set", "dev", &tenant_port, "master", &bridge, "up"]);
        let guest = self.guest(&bridge, index, "10.77.0.2/24", "10.77.0.1");
        let config = LinuxGatewayConfig {
            project: project.clone(),
            session: target.clone(),
            uplink: snapshot.uplink,
            namespace,
            tenant_link: "tenant0".into(),
            project_transit_link: "transit0".into(),
            host_transit_link,
            transit_path: Some(TransitPathKey {
                id: Uuid::from_u128(u128::from(index)),
                generation: 1,
            }),
            uplink_link: "uplink".into(),
            transit_peer: Ipv4Addr::new(100, 64, 1, index),
            protected_ranges: vec![
                Ipv4Cidr {
                    network: addr(INFRA),
                    prefix_len: 32,
                },
                Ipv4Cidr {
                    network: addr("100.64.0.0"),
                    prefix_len: 10,
                },
            ],
            journal: self.path.join(&project),
        };
        config.create_transit_veth().unwrap();
        let topology = ProjectSnapshot {
            target: target.clone(),
            vni: index.into(),
            revision: 1,
            mtu: 1450,
            metadata_ip: addr("169.254.169.254"),
            dns_upstreams: vec![],
            networks: vec![network(&project, 0)],
            endpoints: vec![Endpoint {
                session: target.clone(),
                ip: addr("192.0.2.1"),
                gateway_mac: [2, 0, 0, 0, 0, index],
            }],
            endpoint_ingress_paths: Default::default(),
            attachments: vec![attachment(&project, 0)],
            gateway: Some(snapshot),
            project,
        };
        let zone = 10 + u16::from(index);
        let writer = Writer {
            gateway: Some(fresh_gateway(config.clone())),
            zone,
        };
        let mut project = Project {
            guest,
            bridge,
            config,
            writer,
            topology,
        };
        project.apply();
        assert!(project.writer.live().egress_ready().unwrap());
        project
    }

    fn server(&self) -> Process {
        Process::start(py(&self.outside, SERVER, &[]))
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        for namespace in self.namespaces.iter().rev() {
            let _ = Command::new("ip")
                .args(["netns", "del", namespace])
                .output();
        }
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct Project {
    guest: String,
    bridge: String,
    config: LinuxGatewayConfig,
    writer: Writer,
    topology: ProjectSnapshot,
}

impl Project {
    fn apply(&mut self) {
        let zone = self.writer.zone;
        apply_gateway(
            &mut self.writer,
            &self.topology,
            self.topology.gateway.as_ref().unwrap(),
            zone,
        )
        .unwrap();
    }

    fn reopen_writer(&mut self, ledger: &Ledger) {
        self.writer.close();
        self.writer.gateway = Some(ledger.open_writer(self.config.clone()).unwrap());
    }

    fn retire(&mut self) -> cv_net::model::NatRetirementProof {
        let mut retired = self.topology.gateway.clone().unwrap();
        retired.revision += 1;
        self.withdraw_with(retired).unwrap()
    }

    fn withdraw_with(
        &mut self,
        retired: GatewaySnapshot,
    ) -> Result<cv_net::model::NatRetirementProof, NetError> {
        withdraw_gateway(&mut self.writer, &retired)
    }

    fn change_session(&mut self, target: &NodeSession, ledger: &Ledger) {
        self.config.session = target.clone();
        self.reopen_writer(ledger);
        self.topology.target = target.clone();
        self.topology.endpoints[0].session = target.clone();
    }

    fn replace_gateway(&mut self, gateway: GatewaySnapshot) {
        self.config.uplink = gateway.uplink;
        self.config
            .journal
            .set_extension(gateway.uplink.to_string());
        self.writer.close();
        self.writer.gateway = Some(fresh_gateway(self.config.clone()));
        self.topology.gateway = Some(gateway);
        self.topology.revision += 1;
        self.apply();
    }
}

struct Writer {
    gateway: Option<LinuxGateway>,
    zone: u16,
}

impl Writer {
    fn live(&self) -> &LinuxGateway {
        self.gateway.as_ref().expect("open gateway writer")
    }

    fn close(&mut self) {
        drop(self.gateway.take());
    }
}

impl ProjectKernel for Writer {
    fn commit(&mut self, _: KernelBatch) -> Result<(), NetError> {
        unreachable!("lab gateway writes to its owned nftables tables")
    }

    fn active_policy(&self) -> Result<Option<(u64, SnapshotDigest)>, NetError> {
        Ok(None)
    }

    fn conntrack_zone(&self) -> Result<u16, NetError> {
        Ok(self.zone)
    }

    fn gateway(&mut self) -> Result<&mut dyn GatewayKernel, NetError> {
        Ok(self.gateway.as_mut().expect("open gateway writer"))
    }
}

fn network(project: &str, subnet: u8) -> Network {
    Network {
        name: format!("projects/{project}/networks/subnet-{subnet}"),
        cidr: Ipv4Cidr {
            network: Ipv4Addr::new(10, 77, subnet, 0),
            prefix_len: 24,
        },
        gateway: Ipv4Addr::new(10, 77, subnet, 1),
        labels: Default::default(),
    }
}

fn attachment(project: &str, subnet: u8) -> Attachment {
    Attachment {
        key: AttachmentKey {
            id: Uuid::from_u128(u128::from(subnet) + 1),
            generation: 1,
        },
        vm: format!("projects/{project}/zones/zone-a/vms/guest-{subnet}"),
        nic: "nic-0".into(),
        network: network(project, subnet).name,
        ip: Ipv4Addr::new(10, 77, subnet, 2),
        mac: [2, 0, 0, 0, 1, subnet],
        node: "node-one".into(),
        primary: true,
        intent_revision: 1,
    }
}

struct Process {
    child: Child,
    output: BufReader<ChildStdout>,
}

impl Process {
    fn start(mut command: Command) -> Self {
        let mut child = command.stdout(Stdio::piped()).spawn().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        let mut process = Self { child, output };
        assert_eq!(process.line(), "ready");
        process
    }

    fn line(&mut self) -> String {
        let mut line = String::new();
        assert_ne!(self.output.read_line(&mut line).unwrap(), 0);
        line.trim().into()
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn probe(project: &Project, server: &mut Process, transport: &str) -> (Ipv4Addr, u16) {
    match transport {
        "tcp" => run(&mut py(&project.guest, TCP_CLIENT, &[OUTSIDE])),
        "udp" => run(&mut py(
            &project.guest,
            UDP_CLIENT,
            &[OUTSIDE, "4444", "udp"],
        )),
        "echo" => run(&mut py(&project.guest, ECHO_CLIENT, &[OUTSIDE])),
        _ => unreachable!(),
    }
    observed(project, server, transport)
}

fn observed(project: &Project, server: &mut Process, transport: &str) -> (Ipv4Addr, u16) {
    let line = server.line();
    let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
    assert_eq!(fields[0], transport);
    let ip = addr(fields[1]);
    let identifier = fields[2].parse::<u16>().unwrap();
    let gateway = project.topology.gateway.as_ref().unwrap();
    assert_eq!(ip, gateway.uplink);
    assert_ne!(identifier, PORT);
    let space = match transport {
        "tcp" => NatSpace::Tcp,
        "udp" => NatSpace::Udp,
        "echo" => NatSpace::IcmpEcho,
        _ => unreachable!(),
    };
    assert!(gateway.blocks.iter().any(|block| block.space == space
        && identifiers(space, block.index)
            .unwrap()
            .contains(&identifier)));
    (ip, identifier)
}

fn inject(lab: &Lab, transport: &str, identifier: u16) {
    run(&mut py(
        &lab.outside,
        DELAYED,
        &[transport, UPLINK, &identifier.to_string()],
    ));
}

fn retired_drops() -> u64 {
    counters(None, "raw_in").into_iter().sum()
}

fn counters(table: Option<&str>, chain: &str) -> Vec<u64> {
    let output = Command::new("nft")
        .args(["-j", "list", "ruleset"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let rules: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    rules["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| &entry["rule"])
        .filter(|rule| rule["chain"] == chain && table.is_none_or(|table| rule["table"] == table))
        .flat_map(|rule| rule["expr"].as_array().unwrap())
        .filter_map(|expr| expr["counter"]["packets"].as_u64())
        .collect()
}

fn addr(input: &str) -> Ipv4Addr {
    input.parse().unwrap()
}

fn run(command: &mut Command) {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn ip(args: &[&str]) {
    run(Command::new("ip").args(args));
}

fn ns_ip(namespace: &str, args: &[&str]) {
    run(Command::new("ip").args(["-n", namespace]).args(args));
}

fn py(namespace: &str, script: &str, args: &[&str]) -> Command {
    let mut command = Command::new("ip");
    command
        .args(["netns", "exec", namespace, "python3", "-u", "-c", script])
        .args(args);
    command
}

const SERVER: &str = r#"
import select, socket, struct
tcp = socket.socket()
tcp.bind(('0.0.0.0', 4444))
tcp.listen()
udp = socket.socket(type=socket.SOCK_DGRAM)
udp.bind(('0.0.0.0', 4444))
icmp = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
print('ready')
while True:
    ready, _, _ = select.select([tcp, udp, icmp], [], [], 15)
    if not ready:
        raise TimeoutError('no uplink traffic')
    for src in ready:
        if src is tcp:
            conn, peer = tcp.accept()
            with conn:
                conn.settimeout(2)
                assert conn.recv(16) == b'tcp'
                conn.sendall(b'tcp')
            print('tcp', peer[0], peer[1])
        elif src is udp:
            data, peer = udp.recvfrom(64)
            udp.sendto(data, peer)
            print('udp', peer[0], peer[1])
        else:
            packet, peer = icmp.recvfrom(2048)
            offset = (packet[0] & 15) * 4
            if packet[offset] == 8 and packet[offset + 8:] == b'echo':
                print('echo', peer[0], struct.unpack_from('!H', packet, offset + 4)[0])
"#;

const TCP_CLIENT: &str = r#"
import socket, struct, sys
with socket.socket() as s:
    s.settimeout(4)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
    s.bind(('10.77.0.2', 39000))
    s.connect((sys.argv[1], 4444))
    s.sendall(b'tcp')
    assert s.recv(16) == b'tcp'
"#;

const UDP_CLIENT: &str = r#"
import socket, sys
with socket.socket(type=socket.SOCK_DGRAM) as s:
    s.settimeout(4)
    s.bind(('10.77.0.2', int(sys.argv[4]) if len(sys.argv) > 4 else 39000))
    s.sendto(b'udp', (sys.argv[1], int(sys.argv[2])))
    assert s.recvfrom(32)[0].decode() == sys.argv[3]
"#;

const UDP_TIMEOUT: &str = r#"
import socket, sys
with socket.socket(type=socket.SOCK_DGRAM) as s:
    s.settimeout(0.5)
    s.bind(('10.77.0.2', 39001))
    s.sendto(b'blocked', (sys.argv[1], int(sys.argv[2])))
    try:
        s.recvfrom(32)
    except TimeoutError:
        pass
    else:
        raise AssertionError('infrastructure received tenant traffic')
"#;

const LOCAL_ECHO: &str = r#"
import socket
with socket.socket(type=socket.SOCK_DGRAM) as s:
    s.settimeout(4)
    s.bind(('10.77.1.2', 4445))
    print('ready')
    _, peer = s.recvfrom(32)
    s.sendto(peer[0].encode(), peer)
    print(peer[0])
"#;

const ECHO_CLIENT: &str = r#"
import socket, struct, sys, time
body = struct.pack('!BBHHH', 8, 0, 0, 39000, 1) + b'echo'
total = sum(struct.unpack('!6H', body))
checksum = ~((total & 65535) + (total >> 16)) & 65535
body = body[:2] + struct.pack('!H', checksum) + body[4:]
with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as s:
    s.bind(('10.77.0.2', 0))
    s.sendto(body, (sys.argv[1], 0))
    deadline = time.monotonic() + 4
    while True:
        s.settimeout(max(0.001, deadline - time.monotonic()))
        packet, peer = s.recvfrom(2048)
        offset = (packet[0] & 15) * 4
        if peer[0] == sys.argv[1] and packet[offset] == 0:
            assert struct.unpack_from('!HH', packet, offset + 4) == (39000, 1)
            assert packet[offset + 8:] == b'echo'
            break
"#;

const NO_LATE_PACKET: &str = r#"
import socket, time
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as s:
    s.bind(('eth0', 3))
    print('ready')
    deadline = time.monotonic() + 0.8
    while time.monotonic() < deadline:
        s.settimeout(max(0.001, deadline - time.monotonic()))
        try:
            packet = s.recv(2048)
        except TimeoutError:
            break
        assert b'late-cv' not in packet, 'late reply crossed project boundary'
    print('blocked')
"#;

const DELAYED: &str = r#"
import socket, struct, sys
def checksum(body):
    if len(body) % 2:
        body += b'\x00'
    total = sum(struct.unpack('!%dH' % (len(body)//2), body))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535

kind, target, identifier = sys.argv[1], sys.argv[2], int(sys.argv[3])
related = len(sys.argv) == 5
src, dst = socket.inet_aton('198.51.100.2'), socket.inet_aton(target)
tag = b'late-cv'
if kind == 'udp':
    protocol = socket.IPPROTO_UDP
    transport = struct.pack('!HHHH', 4444, identifier, 8+len(tag), 0) + tag
elif kind == 'tcp':
    protocol = socket.IPPROTO_TCP
    transport = struct.pack('!HHIIBBHHH', 4444, identifier, 100, 200, 80, 24, 8192, 0, 0) + tag
    csum = checksum(src+dst+struct.pack('!BBH', 0, protocol, len(transport))+transport)
    transport = transport[:16] + struct.pack('!H', csum) + transport[18:]
else:
    protocol = socket.IPPROTO_ICMP
    transport = struct.pack('!BBHHH', 0, 0, 0, identifier, 1) + tag
    transport = transport[:2] + struct.pack('!H', checksum(transport)) + transport[4:]
if related:
    if kind == 'echo':
        original = struct.pack('!BBHHH', 8, 0, 0, identifier, 1) + b'echo'
        original = original[:2] + struct.pack('!H', checksum(original)) + original[4:]
    elif kind == 'udp':
        original = struct.pack('!HHHH', identifier, 4444, 11, 0) + b'udp'
    else:
        original = struct.pack('!HHIIBBHHH', identifier, 4444, 100, 200, 80, 24, 8192, 0, 0) + b'tcp'
    quoted_transport = original[:8]
    quote = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20+len(original), 0, 0, 32, protocol, 0, dst, src)
    quote = quote[:10] + struct.pack('!H', checksum(quote)) + quote[12:]
    transport = struct.pack('!BBHI', 11, 0, 0, 0) + quote + quoted_transport
    transport = transport[:2] + struct.pack('!H', checksum(transport)) + transport[4:]
    protocol = socket.IPPROTO_ICMP
header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20+len(transport), 0, 0, 32, protocol, 0, src, dst)
header = header[:10] + struct.pack('!H', checksum(header)) + header[12:]
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as s:
    s.bind(('eth0', 0))
    source_mac = s.getsockname()[4]
    ethernet = bytes.fromhex('020000ff0001') + source_mac + b'\x08\x00'
    s.send(ethernet + header + transport)
"#;

fn session(generation: u64) -> NodeSession {
    NodeSession {
        node: "node-one".into(),
        generation,
    }
}

fn fresh_gateway(config: LinuxGatewayConfig) -> LinuxGateway {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(LinuxGateway::open(config, |_| {
            std::future::ready(Err(NetError::Kernel(
                "initial fixture unexpectedly found a gateway journal".into(),
            )))
        }))
        .unwrap()
}

struct Ledger {
    rt: tokio::runtime::Runtime,
    store: Arc<MemStore>,
    repo: NatRepo<MemStore>,
}

impl Ledger {
    fn new() -> Self {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let store = Arc::new(MemStore::new());
        let iam = IamRepo::from_shared(store.clone());
        for project in ["project-1", "project-2", "project-3"] {
            rt.block_on(iam.create_project(project)).unwrap();
        }
        Self {
            rt,
            repo: NatRepo::new(store.clone()),
            store,
        }
    }

    fn open_writer(&self, config: LinuxGatewayConfig) -> Result<LinuxGateway, NetError> {
        self.rt
            .block_on(LinuxGateway::open(config, |request| async move {
                self.repo
                    .recover_gateway(request, &[])
                    .await
                    .map_err(|error| NetError::Kernel(error.to_string()))
            }))
    }

    fn restart(self) -> Self {
        Self {
            repo: NatRepo::new(self.store.clone()),
            ..self
        }
    }

    fn commit<T>(&self, plan: MutationPlan<T>) -> T {
        assert!(
            self.rt
                .block_on(self.store.txn(plan.compares, plan.ops, vec![]))
                .unwrap()
                .succeeded
        );
        plan.result
    }

    fn allocate(
        &self,
        index: u8,
        address: &str,
        transit: &str,
        target: &NodeSession,
    ) -> GatewaySnapshot {
        let project = format!("project-{index}");
        let gateway = addr(address);
        for space in [NatSpace::Tcp, NatSpace::Udp, NatSpace::IcmpEcho] {
            self.commit(
                self.rt
                    .block_on(self.repo.plan_block(&project, gateway, space))
                    .unwrap(),
            );
        }
        self.commit(
            self.rt
                .block_on(
                    self.repo
                        .plan_gateway(&project, gateway, addr(transit), target),
                )
                .unwrap(),
        )
    }

    fn retire(&self, project: &mut Project) -> cv_net::model::NatRetirementProof {
        let intent = self.retirement_intent(project);
        let proof = project.withdraw_with(intent).unwrap();
        self.rt
            .block_on(self.repo.finish_retirement(std::slice::from_ref(&proof)))
            .unwrap();
        proof
    }

    fn retirement_intent(&self, project: &Project) -> GatewaySnapshot {
        let gateway = project.topology.gateway.as_ref().unwrap();
        self.commit(
            self.rt
                .block_on(self.repo.plan_retire(&gateway.project, gateway.uplink))
                .unwrap(),
        );
        let paths = self
            .rt
            .block_on(self.repo.retirement_paths(&gateway.project, gateway.uplink))
            .unwrap();
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].0, project.config.session);
        paths.into_iter().next().unwrap().1
    }
}

#[test]
#[ignore = "Controller: requires Linux network namespaces, veth, nftables and conntrack"]
fn linux_crash_before_proof_persist_recovers_under_new_generation() {
    test_in_network(
        "linux::linux_crash_before_proof_persist_recovers_under_new_generation",
        || {
            let mut lab = Lab::new();
            let ledger = Ledger::new();
            let old = session(1);
            let current = session(2);
            let mut alpha =
                lab.project_from(1, &old, ledger.allocate(1, UPLINK, "100.64.0.10", &old));
            alpha.topology.revision += 1;
            alpha.apply();
            let mut server = lab.server();
            probe(&alpha, &mut server, "udp");

            // The live rules have committed, but the durable write of the
            // installed rules digest has yet to happen.
            let old_config = alpha.config.clone();
            let mut pending: serde_json::Value =
                serde_json::from_slice(&fs::read(&old_config.journal).unwrap()).unwrap();
            pending["installed_rules"] = serde_json::Value::Null;
            fs::write(&old_config.journal, serde_json::to_vec(&pending).unwrap()).unwrap();
            alpha.change_session(&current, &ledger);
            assert!(ledger.open_writer(old_config).is_err());
            assert_transit_down(&alpha);
            run(&mut py(&alpha.guest, UDP_TIMEOUT, &[OUTSIDE, "4444"]));
            let fenced: serde_json::Value =
                serde_json::from_slice(&fs::read(&alpha.config.journal).unwrap()).unwrap();
            assert_eq!(fenced["fenced"], true);
            assert_eq!(
                fenced["config"]["session"]["generation"],
                current.generation
            );

            let mut stale = alpha.topology.clone();
            stale.revision -= 1;
            let zone = alpha.writer.zone;
            assert!(apply_gateway(
                &mut alpha.writer,
                &stale,
                stale.gateway.as_ref().unwrap(),
                zone,
            )
            .is_err());
            alpha.topology.gateway = Some(
                ledger.commit(
                    ledger
                        .rt
                        .block_on(ledger.repo.plan_gateway(
                            "project-1",
                            addr(UPLINK),
                            addr("100.64.0.10"),
                            &current,
                        ))
                        .unwrap(),
                ),
            );
            alpha.apply();
            probe(&alpha, &mut server, "udp");

            for (index, crash_after_teardown) in [(2, false), (3, true)] {
                let transit = format!("100.64.0.{}", index * 10);
                let mut project =
                    lab.project_from(index, &old, ledger.allocate(index, UPLINK, &transit, &old));
                probe(&project, &mut server, "udp");
                let intent = ledger.retirement_intent(&project);
                let zone = project.writer.zone;
                project
                    .writer
                    .gateway()
                    .unwrap()
                    .begin_retirement(&intent, zone)
                    .unwrap();

                if crash_after_teardown {
                    // Roll back only the final journal write, leaving the
                    // kernel tombstones and removed namespace path in place.
                    let pending = fs::read(&project.config.journal).unwrap();
                    project.withdraw_with(intent.clone()).unwrap();
                    fs::write(&project.config.journal, pending).unwrap();
                }

                let old_config = project.config.clone();
                project.change_session(&current, &ledger);
                assert!(ledger.open_writer(old_config).is_err());
                assert_transit_down(&project);
                let proof = project.withdraw_with(intent.clone()).unwrap();
                assert_eq!(proof.session, old);
                assert_eq!(proof.revision, intent.revision);
                let mut wrong_session = proof.clone();
                wrong_session.session = current.clone();
                assert!(ledger
                    .rt
                    .block_on(ledger.repo.finish_retirement(&[wrong_session]))
                    .is_err());
                ledger
                    .rt
                    .block_on(ledger.repo.finish_retirement(std::slice::from_ref(&proof)))
                    .unwrap();

                project.change_session(&session(3), &ledger);
                assert_eq!(project.withdraw_with(intent).unwrap(), proof);
            }
        },
    );
}

#[test]
#[ignore = "Controller: requires Linux network namespaces, veth, nftables and conntrack"]
fn linux_crash_between_retirement_commit_and_journal_withdraws_on_adoption() {
    test_in_network(
        "linux::linux_crash_between_retirement_commit_and_journal_withdraws_on_adoption",
        || {
            let mut lab = Lab::new();
            let ledger = Ledger::new();
            let old = session(1);
            let successor = session(2);
            let mut project =
                lab.project_from(1, &old, ledger.allocate(1, UPLINK, "100.64.0.10", &old));
            let mut server = lab.server();
            probe(&project, &mut server, "udp");
            let journal = fs::read(&project.config.journal).unwrap();
            let retirement = ledger.retirement_intent(&project);
            assert_eq!(fs::read(&project.config.journal).unwrap(), journal);
            let ledger = ledger.restart();

            project.change_session(&successor, &ledger);
            assert_transit_down(&project);
            run(&mut py(&project.guest, UDP_TIMEOUT, &[OUTSIDE, "4444"]));
            let proof = project.writer.live().withdrawal_proof().unwrap();
            assert_eq!(proof.session, old);
            assert_eq!(proof.revision, retirement.revision);
            assert_eq!(proof.blocks, retirement.blocks);
            let mut wrong_session = proof.clone();
            wrong_session.session = successor;
            assert!(ledger
                .rt
                .block_on(ledger.repo.finish_retirement(&[wrong_session]))
                .is_err());
            ledger
                .rt
                .block_on(ledger.repo.finish_retirement(std::slice::from_ref(&proof)))
                .unwrap();
            let zone = project.writer.zone;
            assert!(apply_gateway(
                &mut project.writer,
                &project.topology,
                project.topology.gateway.as_ref().unwrap(),
                zone,
            )
            .is_err());
        },
    );
}

#[test]
#[ignore = "Controller: requires Linux network namespaces, veth, nftables and conntrack"]
fn linux_stalled_retirement_recovery_stays_fenced_after_cancellation() {
    test_in_network(
        "linux::linux_stalled_retirement_recovery_stays_fenced_after_cancellation",
        || {
            let mut lab = Lab::new();
            let ledger = Ledger::new();
            let old = session(1);
            let successor = session(2);
            let mut project =
                lab.project_from(1, &old, ledger.allocate(1, UPLINK, "100.64.0.10", &old));
            let mut server = lab.server();
            let (_, identifier) = probe(&project, &mut server, "udp");
            let retirement = ledger.retirement_intent(&project);
            let journal = fs::read(&project.config.journal).unwrap();
            project.writer.close();
            let mut requested = project.config.clone();
            requested.session = successor.clone();
            let contacted = Cell::new(false);
            let mut opening = Box::pin(LinuxGateway::open(requested, |_| async {
                contacted.set(true);
                pending().await
            }));
            ledger.rt.block_on(poll_fn(|cx| {
                assert!(opening.as_mut().poll(cx).is_pending());
                if contacted.get() {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }));
            assert_recovery_gate_blocks(&lab, &project, identifier);

            drop(opening);
            assert_eq!(fs::read(&project.config.journal).unwrap(), journal);
            assert_recovery_gate_blocks(&lab, &project, identifier);

            project.change_session(&successor, &ledger);
            assert_transit_down(&project);
            assert!(counters(None, "from_project").is_empty());
            let proof = project.writer.live().withdrawal_proof().unwrap();
            assert_eq!(proof.session, old);
            assert_eq!(proof.revision, retirement.revision);
            ledger
                .rt
                .block_on(ledger.repo.finish_retirement(&[proof]))
                .unwrap();
        },
    );
}

#[test]
#[ignore = "Controller: requires Linux network namespaces, veth, nftables and conntrack"]
fn linux_stalled_recovery_fences_renamed_transit_by_ifindex() {
    test_in_network(
        "linux::linux_stalled_recovery_fences_renamed_transit_by_ifindex",
        || {
            let mut lab = Lab::new();
            let ledger = Ledger::new();
            let old = session(1);
            let mut project =
                lab.project_from(1, &old, ledger.allocate(1, UPLINK, "100.64.0.10", &old));
            let mut server = lab.server();
            let (_, identifier) = probe(&project, &mut server, "udp");
            let retirement = ledger.retirement_intent(&project);
            project.writer.close();
            let mut requested = project.config.clone();
            requested.session = session(2);
            let contacted = Cell::new(false);
            let mut opening = Box::pin(LinuxGateway::open(requested.clone(), |_| async {
                contacted.set(true);
                pending().await
            }));
            ledger.rt.block_on(poll_fn(|cx| {
                assert!(opening.as_mut().poll(cx).is_pending());
                if contacted.get() {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }));

            let configured = &project.config.host_transit_link;
            let renamed = "moved-transit";
            ip(&["link", "set", "dev", configured, "down"]);
            ip(&["link", "set", "dev", configured, "name", renamed]);
            ip(&["link", "set", "dev", renamed, "up"]);
            ip(&[
                "route",
                "replace",
                &format!("{}/32", retirement.transit),
                "dev",
                renamed,
                "scope",
                "link",
            ]);
            lab.veth(configured, &lab.outside, "spare");
            ip(&["link", "set", "dev", configured, "up"]);
            assert_recovery_gate_blocks(&lab, &project, identifier);

            drop(opening);
            assert_recovery_gate_blocks(&lab, &project, identifier);

            contacted.set(false);
            assert!(ledger
                .rt
                .block_on(LinuxGateway::open(requested, |_| async {
                    contacted.set(true);
                    Err(NetError::Kernel("unexpected recovery request".into()))
                }))
                .is_err());
            assert!(!contacted.get());
            assert_link_down(None, renamed);
            assert_link_down(
                Some(&project.config.namespace),
                &project.config.project_transit_link,
            );
            let output = Command::new("ip")
                .args(["-j", "link", "show", "up", "dev", configured])
                .output()
                .unwrap();
            assert!(output.status.success());
            let links: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(links.len(), 1, "the replacement link must stay up");
        },
    );
}

#[test]
#[ignore = "Controller: requires Linux network namespaces, veth, nftables and conntrack"]
fn linux_recovery_fences_only_the_marked_renamed_transit() {
    test_in_network(
        "linux::linux_recovery_fences_only_the_marked_renamed_transit",
        || {
            let mut lab = Lab::new();
            let ledger = Ledger::new();
            let old = session(1);
            let mut project =
                lab.project_from(1, &old, ledger.allocate(1, UPLINK, "100.64.0.10", &old));
            let mut server = lab.server();
            let (_, identifier) = probe(&project, &mut server, "udp");
            let journal = &project.config.journal;
            let mut record: serde_json::Value =
                serde_json::from_slice(&fs::read(journal).unwrap()).unwrap();
            record["path_identity"] = serde_json::Value::Null;
            fs::write(journal, serde_json::to_vec(&record).unwrap()).unwrap();

            let configured = &project.config.host_transit_link;
            let renamed = "moved-transit";
            ip(&["link", "set", "dev", configured, "down"]);
            ip(&["link", "set", "dev", configured, "name", renamed]);
            ip(&["link", "set", "dev", renamed, "up"]);
            lab.veth(configured, &lab.outside, "spare");
            ip(&["link", "set", "dev", configured, "up"]);
            let assert_replacement_up = || {
                let output = Command::new("ip")
                    .args(["-j", "link", "show", "up", "dev", configured])
                    .output()
                    .unwrap();
                assert!(output.status.success());
                let links: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(links.len(), 1, "the replacement veth must stay up");
            };

            project.writer.close();
            let mut requested = project.config.clone();
            requested.session = session(2);
            let recover =
                || {
                    ledger.rt.block_on(LinuxGateway::open(requested.clone(), |_| async {
                    panic!("recovery contacted the controller without its configured transit veth")
                }))
                };
            assert!(recover().is_err());
            assert_link_down(None, renamed);
            assert_link_down(
                Some(&project.config.namespace),
                &project.config.project_transit_link,
            );
            assert_replacement_up();
            run(&mut py(&project.guest, UDP_TIMEOUT, &[OUTSIDE, "4444"]));
            let mut receiver = Process::start(py(&project.guest, NO_LATE_PACKET, &[]));
            inject(&lab, "udp", identifier);
            assert_eq!(receiver.line(), "blocked");

            ip(&["link", "delete", "dev", renamed]);
            assert!(recover().is_err());
            let record: serde_json::Value =
                serde_json::from_slice(&fs::read(journal).unwrap()).unwrap();
            assert_eq!(record["transit_missing"], true);
            assert_eq!(record["fenced"], true);
            assert!(record["installed_rules"].is_null());
            assert_replacement_up();
        },
    );
}

#[test]
fn linux_startup_rejects_journal_without_ownership_markers() {
    const TEST_DIR: &str = "CV_NAT_MARKERLESS_TEST_DIR";
    let Some(path) = std::env::var_os(TEST_DIR).map(PathBuf::from) else {
        let fixture = tempfile::tempdir().unwrap();
        for command in ["ip", "nft"] {
            let shim = fixture.path().join(command);
            fs::write(
                &shim,
                "#!/bin/sh\necho \"$0 $*\" >> \"$CV_NAT_MARKERLESS_TEST_DIR/network-commands\"\nexit 1\n",
            )
            .unwrap();
            fs::set_permissions(shim, fs::Permissions::from_mode(0o700)).unwrap();
        }
        run(Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "linux::linux_startup_rejects_journal_without_ownership_markers",
                "--nocapture",
            ])
            .env(TEST_DIR, fixture.path())
            .env("PATH", fixture.path()));
        assert!(fixture.path().join("gateway.json").is_file());
        return;
    };

    let config = LinuxGatewayConfig {
        project: "project-one".into(),
        session: session(1),
        uplink: addr(UPLINK),
        namespace: "project-one".into(),
        tenant_link: "tenant0".into(),
        project_transit_link: "transit0".into(),
        host_transit_link: "transit1".into(),
        transit_path: Some(TransitPathKey {
            id: Uuid::from_u128(1),
            generation: 1,
        }),
        uplink_link: "uplink".into(),
        transit_peer: addr("100.64.1.1"),
        protected_ranges: Vec::new(),
        journal: path.join("gateway.json"),
    };
    let mut record = serde_json::json!({
        "config": config,
        "active": null,
        "retired": [{
            "project": "project-one",
            "transit": "100.64.0.10",
            "uplink": UPLINK,
            "blocks": [],
            "revision": 9
        }, 11],
        "withdrawn": false,
        "installed_rules": null,
        "tenant_addresses": [],
        "path_identity": {"namespace": [1, 2], "interfaces": [3, 4, 5, 6]}
    });
    record["config"]
        .as_object_mut()
        .unwrap()
        .remove("transit_path");
    let journal = serde_json::to_vec(&record).unwrap();
    fs::write(&config.journal, &journal).unwrap();

    let result = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(LinuxGateway::open(config.clone(), |_| async {
            panic!("corrupt journal must not reach the controller");
        }));
    assert!(
        !path.join("network-commands").exists(),
        "startup invoked ip or nft"
    );
    let Err(NetError::Kernel(error)) = result else {
        panic!("startup should report a corrupt journal");
    };
    assert!(error.contains("missing or invalid transit ownership markers"));
    assert!(error.contains(config.journal.to_str().unwrap()));
    assert_eq!(fs::read(&config.journal).unwrap(), journal);
}

#[test]
#[ignore = "Controller: requires Linux network namespaces, veth, nftables and conntrack"]
fn linux_live_retirement_and_withdrawal_exclude_a_same_path_reopen() {
    test_in_network(
        "linux::linux_live_retirement_and_withdrawal_exclude_a_same_path_reopen",
        || {
            use tokio::sync::oneshot;

            let mut lab = Lab::new();
            let ledger = Ledger::new();
            let old = session(1);
            let mut project =
                lab.project_from(1, &old, ledger.allocate(1, UPLINK, "100.64.0.10", &old));
            let mut other =
                lab.project_from(2, &old, ledger.allocate(2, UPLINK, "100.64.0.20", &old));
            let mut server = lab.server();
            probe(&project, &mut server, "udp");
            let intent = ledger.retirement_intent(&project);
            let mut config = project.config.clone();
            config.session = session(2);
            let mut writer = project.writer.gateway.take().unwrap();
            let zone = project.writer.zone;
            other.writer.close();
            let repo = &ledger.repo;

            ledger.rt.block_on(async {
                let (retiring, retirement_started) = oneshot::channel();
                let (withdraw, start_withdrawal) = std::sync::mpsc::channel();
                let (withdrawing, routes_removed) = oneshot::channel();
                let (finish, finish_withdrawal) = std::sync::mpsc::channel();
                let retirement = tokio::task::spawn_blocking(move || {
                    writer.begin_retirement(&intent, zone).unwrap();
                    retiring.send(()).unwrap();
                    start_withdrawal
                        .recv_timeout(Duration::from_secs(10))
                        .unwrap();
                    writer.close_packet_gate().unwrap();
                    writer.withdraw_routes_and_mappings().unwrap();
                    withdrawing.send(()).unwrap();
                    finish_withdrawal
                        .recv_timeout(Duration::from_secs(10))
                        .unwrap();
                    writer.flush_nat(NatStage::Project).unwrap();
                    writer.flush_nat(NatStage::Uplink).unwrap();
                    writer.verify_withdrawn().unwrap();
                    writer.withdrawal_proof().unwrap()
                });
                retirement_started.await.unwrap();
                let journal = &project.config.journal;
                let reopen = || {
                    LinuxGateway::open(config.clone(), |request| async move {
                        let record: serde_json::Value =
                            serde_json::from_slice(&fs::read(journal).unwrap()).unwrap();
                        assert_eq!(record["withdrawn"], true);
                        Ok(repo.recover_gateway(request, &[]).await.unwrap())
                    })
                };
                assert!(matches!(reopen().await, Err(NetError::PathBusy)));
                let other_writer = LinuxGateway::open(other.config, |request| async move {
                    Ok(repo.recover_gateway(request, &[]).await.unwrap())
                })
                .await
                .unwrap();
                drop(other_writer);
                withdraw.send(()).unwrap();
                routes_removed.await.unwrap();
                assert!(matches!(reopen().await, Err(NetError::PathBusy)));
                finish.send(()).unwrap();
                let proof = retirement.await.unwrap();
                let reopened = reopen().await.unwrap();
                assert_eq!(reopened.withdrawal_proof().unwrap(), proof);
            });
        },
    );
}

#[test]
#[ignore = "Controller: requires Linux network namespaces, veth, nftables and conntrack"]
fn linux_first_reopen_restores_a_live_nat_path_lowered_by_startup_fence() {
    test_in_network(
        "linux::linux_first_reopen_restores_a_live_nat_path_lowered_by_startup_fence",
        || {
            let mut lab = Lab::new();
            let ledger = Ledger::new();
            let old = session(1);
            let mut project =
                lab.project_from(1, &old, ledger.allocate(1, UPLINK, "100.64.0.10", &old));
            let mut server = lab.server();
            probe(&project, &mut server, "udp");
            project.writer.close();
            let journal = &project.config.journal;
            let backup = journal.with_extension("backup");
            fs::rename(journal, &backup).unwrap();

            struct NoOverlayProject;
            impl TapOwnership for NoOverlayProject {
                fn owns(&self, _: &str, _: AttachmentKey, _: u32) -> Result<bool, NetError> {
                    unreachable!()
                }
            }
            impl ProjectFeatures for NoOverlayProject {
                fn reconcile(&mut self, _: &ProjectIntent<'_>, _: &str) -> Result<(), NetError> {
                    unreachable!()
                }
                fn inspect(
                    &self,
                    _: &ProjectIntent<'_>,
                    _: &str,
                ) -> Result<FeatureReadiness, NetError> {
                    unreachable!()
                }
                fn withdraw(&mut self, _: &str, _: &Attachment) -> Result<(), NetError> {
                    unreachable!()
                }
                fn withdrawn(&self, _: &str, _: AttachmentKey) -> Result<bool, NetError> {
                    unreachable!()
                }
            }
            let mut overlay = LinuxOverlay::new(
                Underlay {
                    interface: "uplink".into(),
                    endpoint: addr(UPLINK),
                    path_mtu: 1500,
                },
                Box::new(NoOverlayProject),
                Box::new(NoOverlayProject),
            )
            .unwrap();
            assert!(overlay.fence_unjournaled().unwrap());
            assert_link_down(None, &project.config.host_transit_link);
            run(&mut py(&project.guest, UDP_TIMEOUT, &[OUTSIDE, "4444"]));

            fs::rename(backup, journal).unwrap();
            project.change_session(&session(2), &ledger);
            assert!(project.writer.live().egress_ready().unwrap());
            probe(&project, &mut server, "udp");
        },
    );
}

#[test]
#[ignore = "Controller: requires Linux network namespaces, veth, nftables and conntrack"]
fn linux_stalled_recovery_stays_fenced_after_namespace_handle_removal() {
    test_in_network(
        "linux::linux_stalled_recovery_stays_fenced_after_namespace_handle_removal",
        || {
            let mut lab = Lab::new();
            let ledger = Ledger::new();
            let old = session(1);
            let mut project =
                lab.project_from(1, &old, ledger.allocate(1, UPLINK, "100.64.0.10", &old));
            let mut server = lab.server();
            let (_, identifier) = probe(&project, &mut server, "udp");
            let journal = fs::read(&project.config.journal).unwrap();
            project.writer.close();
            let mut requested = project.config.clone();
            requested.session = session(2);
            let contacted = Cell::new(false);
            let resume = Cell::new(false);
            let mut opening = Box::pin(LinuxGateway::open(requested.clone(), |request| async {
                contacted.set(true);
                poll_fn(|_| {
                    if resume.get() {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
                Ok(ledger.repo.recover_gateway(request, &[]).await.unwrap())
            }));
            ledger.rt.block_on(poll_fn(|cx| {
                assert!(opening.as_mut().poll(cx).is_pending());
                if contacted.get() {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }));

            let namespace_path = Path::new("/run/netns").join(&project.config.namespace);
            let namespace = fs::File::open(&namespace_path).unwrap();
            ip(&["netns", "delete", &project.config.namespace]);
            assert!(!namespace_path.exists());
            assert_recovery_gate_blocks(&lab, &project, identifier);

            resume.set(true);
            assert!(ledger.rt.block_on(opening).is_err());
            assert_link_down(None, &project.config.host_transit_link);
            assert_eq!(fs::read(&project.config.journal).unwrap(), journal);
            assert!(ledger
                .rt
                .block_on(LinuxGateway::open(requested, |_| async {
                    panic!("recovery contacted the controller without a project namespace handle")
                }))
                .is_err());

            let mut outside = Process::start(py(&lab.outside, NO_LATE_PACKET, &[]));
            run(&mut py(
                &project.guest,
                r#"
import socket, sys
with socket.socket(type=socket.SOCK_DGRAM) as s:
    s.bind(('10.77.0.2', 39000))
    s.sendto(b'late-cv', (sys.argv[1], 4444))
"#,
                &[OUTSIDE],
            ));
            assert_eq!(outside.line(), "blocked");
            let mut guest = Process::start(py(&project.guest, NO_LATE_PACKET, &[]));
            inject(&lab, "udp", identifier);
            assert_eq!(guest.line(), "blocked");
            drop(namespace);
        },
    );
}

#[test]
#[ignore = "Controller: requires Linux network namespaces, veth, nftables and conntrack"]
fn linux_cancelled_active_recovery_resumes_only_after_authorization() {
    test_in_network(
        "linux::linux_cancelled_active_recovery_resumes_only_after_authorization",
        || {
            let mut lab = Lab::new();
            let ledger = Ledger::new();
            let old = session(1);
            let successor = session(2);
            let mut project =
                lab.project_from(1, &old, ledger.allocate(1, UPLINK, "100.64.0.10", &old));
            let mut server = lab.server();
            let (_, identifier) = probe(&project, &mut server, "udp");
            project.writer.close();
            let mut requested = project.config.clone();
            requested.session = successor.clone();
            let committed = Cell::new(false);
            let mut opening = Box::pin(LinuxGateway::open(requested, |request| async {
                assert!(matches!(
                    ledger.repo.recover_gateway(request, &[]).await.unwrap(),
                    GatewayRecoveryState::Active(_)
                ));
                committed.set(true);
                pending().await
            }));
            ledger.rt.block_on(poll_fn(|cx| {
                assert!(opening.as_mut().poll(cx).is_pending());
                if committed.get() {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }));
            drop(opening);
            assert_recovery_gate_blocks(&lab, &project, identifier);

            project.change_session(&successor, &ledger);
            assert!(project.writer.live().egress_ready().unwrap());
            assert!(counters(None, "from_project").is_empty());
            assert_eq!(probe(&project, &mut server, "udp").1, identifier);
        },
    );
}

fn assert_recovery_gate_blocks(lab: &Lab, project: &Project, identifier: u16) {
    let dropped = |chain| counters(None, chain).into_iter().sum::<u64>();
    let outbound = dropped("from_project");
    run(&mut py(&project.guest, UDP_TIMEOUT, &[OUTSIDE, "4444"]));
    assert!(dropped("from_project") > outbound);

    let inbound = dropped("to_project");
    let mut receiver = Process::start(py(&project.guest, NO_LATE_PACKET, &[]));
    inject(lab, "udp", identifier);
    assert_eq!(receiver.line(), "blocked");
    assert!(dropped("to_project") > inbound);
}

#[test]
#[ignore = "Controller: requires Linux network namespaces, veth, nftables and conntrack"]
fn linux_recovery_fences_links_when_packet_gate_cannot_close() {
    test_in_network(
        "linux::linux_recovery_fences_links_when_packet_gate_cannot_close",
        || {
            let mut lab = Lab::new();
            let ledger = Ledger::new();
            let old = session(1);
            let mut project =
                lab.project_from(1, &old, ledger.allocate(1, UPLINK, "100.64.0.10", &old));
            let mut server = lab.server();
            probe(&project, &mut server, "udp");
            let marker = PathBuf::from(std::env::var_os("CV_NAT_FAIL_NFT_GATE").unwrap());
            fs::write(marker, "").unwrap();
            project.writer.close();
            let mut requested = project.config.clone();
            requested.session = session(2);
            let contacted = Cell::new(false);
            assert!(ledger
                .rt
                .block_on(LinuxGateway::open(requested, |_| {
                    contacted.set(true);
                    std::future::ready(Err(NetError::Kernel(
                        "recovery called after packet gate failure".into(),
                    )))
                }))
                .is_err());
            assert!(!contacted.get());
            assert_transit_down(&project);
            run(&mut py(&project.guest, UDP_TIMEOUT, &[OUTSIDE, "4444"]));
        },
    );
}

#[test]
#[ignore = "Controller: requires Linux network namespaces, veth, nftables and conntrack"]
fn linux_lost_recovery_reply_fences_and_preserves_the_retirement_obligation() {
    test_in_network(
        "linux::linux_lost_recovery_reply_fences_and_preserves_the_retirement_obligation",
        || {
            let mut lab = Lab::new();
            let ledger = Ledger::new();
            let old = session(1);
            let transferred = session(2);
            let mut project =
                lab.project_from(1, &old, ledger.allocate(1, UPLINK, "100.64.0.10", &old));
            let mut server = lab.server();
            probe(&project, &mut server, "udp");
            let mut requested = project.config.clone();
            requested.session = transferred.clone();
            project.writer.close();
            let lost = ledger
                .rt
                .block_on(LinuxGateway::open(requested, |request| async {
                    assert!(matches!(
                        ledger.repo.recover_gateway(request, &[]).await.unwrap(),
                        GatewayRecoveryState::Active(_)
                    ));
                    Err(NetError::Kernel(
                        "committed authorization reply lost".into(),
                    ))
                }));
            assert!(lost.is_err());
            assert_link_down(None, &project.config.host_transit_link);
            assert_link_down(
                Some(&project.config.namespace),
                &project.config.project_transit_link,
            );
            run(&mut py(&project.guest, UDP_TIMEOUT, &[OUTSIDE, "4444"]));
            assert!(ledger.open_writer(project.config.clone()).is_err());

            // The old journal still names generation 1 while the committed
            // path now belongs to generation 2. Retire against that generation.
            let snapshot = project.topology.gateway.as_ref().unwrap();
            ledger.commit(
                ledger
                    .rt
                    .block_on(ledger.repo.plan_retire(&snapshot.project, snapshot.uplink))
                    .unwrap(),
            );
            project.change_session(&session(3), &ledger);
            assert_transit_down(&project);
            let proof = project.writer.live().withdrawal_proof().unwrap();
            assert_eq!(proof.session, transferred);
            ledger
                .rt
                .block_on(ledger.repo.finish_retirement(&[proof]))
                .unwrap();
        },
    );
}

#[test]
#[ignore = "Controller: requires Linux network namespaces, veth, nftables and conntrack"]
fn linux_gateway_recovery_fences_orphaned_rules() {
    test_in_network(
        "linux::linux_gateway_recovery_fences_orphaned_rules",
        || {
            let mut lab = Lab::new();
            let ledger = Ledger::new();
            let old = session(1);
            let mut project =
                lab.project_from(1, &old, ledger.allocate(1, UPLINK, "100.64.0.10", &old));
            let mut server = lab.server();
            probe(&project, &mut server, "udp");
            project.writer.close();
            fs::remove_file(&project.config.journal).unwrap();
            assert!(ledger.open_writer(project.config.clone()).is_err());
            assert_link_down(None, &project.config.host_transit_link);
            assert_link_down(
                Some(&project.config.namespace),
                &project.config.project_transit_link,
            );
            run(&mut py(&project.guest, UDP_TIMEOUT, &[OUTSIDE, "4444"]));
        },
    );
}

#[test]
#[ignore = "Controller: requires Linux network namespaces, nftables, conntrack and NFQUEUE"]
fn linux_gateway_recovery_fences_when_allocator_cannot_resume() {
    test_in_network(
        "linux::linux_gateway_recovery_fences_when_allocator_cannot_resume",
        || {
            let mut lab = Lab::new();
            let ledger = Ledger::new();
            let old = session(1);
            let allocated = ledger.allocate(1, UPLINK, "100.64.0.10", &old);
            for project in ["project-2", "project-1"] {
                ledger.commit(
                    ledger
                        .rt
                        .block_on(ledger.repo.plan_block(project, addr(UPLINK), NatSpace::Udp))
                        .unwrap(),
                );
            }
            let expanded = ledger.commit(
                ledger
                    .rt
                    .block_on(ledger.repo.plan_gateway(
                        &allocated.project,
                        allocated.uplink,
                        allocated.transit,
                        &old,
                    ))
                    .unwrap(),
            );
            let project = lab.project_from(1, &old, expanded);
            let mut server = lab.server();
            probe(&project, &mut server, "udp");

            // The original worker holds the queue open, so the successor cannot
            // start its allocator even though the ledger authorizes the path.
            let mut successor = project.config.clone();
            successor.session = session(2);
            assert!(ledger.open_writer(successor).is_err());
            assert_link_down(None, &project.config.host_transit_link);
            assert_link_down(
                Some(&project.config.namespace),
                &project.config.project_transit_link,
            );
            run(&mut py(&project.guest, UDP_TIMEOUT, &[OUTSIDE, "4444"]));
        },
    );
}

#[test]
#[ignore = "Controller: requires Linux network namespaces, veth, nftables and conntrack"]
fn linux_install_stays_fenced_when_rule_proof_read_fails() {
    test_in_network(
        "linux::linux_install_stays_fenced_when_rule_proof_read_fails",
        || {
            let mut lab = Lab::new();
            let ledger = Ledger::new();
            let current = session(1);
            let mut project = lab.project_from(
                1,
                &current,
                ledger.allocate(1, UPLINK, "100.64.0.10", &current),
            );
            let mut server = lab.server();
            let (_, identifier) = probe(&project, &mut server, "udp");
            let marker = PathBuf::from(std::env::var_os("CV_NAT_FAIL_NFT_READ").unwrap());
            fs::write(&marker, "").unwrap();
            project.topology.revision += 1;
            let zone = project.writer.zone;
            assert!(apply_gateway(
                &mut project.writer,
                &project.topology,
                project.topology.gateway.as_ref().unwrap(),
                zone,
            )
            .is_err());
            assert!(!project.writer.live().egress_ready().unwrap());
            assert_recovery_gate_blocks(&lab, &project, identifier);

            fs::remove_file(marker).unwrap();
            project.apply();
            assert!(project.writer.live().egress_ready().unwrap());
            assert!(counters(None, "from_project").is_empty());
            probe(&project, &mut server, "udp");
        },
    );
}

#[test]
#[ignore = "Controller: requires Linux network namespaces, veth, nftables and conntrack"]
fn linux_retirement_stays_fenced_when_journal_write_fails() {
    test_in_network(
        "linux::linux_retirement_stays_fenced_when_journal_write_fails",
        || {
            let mut lab = Lab::new();
            let ledger = Ledger::new();
            let current = session(1);
            let mut project = lab.project_from(
                1,
                &current,
                ledger.allocate(1, UPLINK, "100.64.0.10", &current),
            );
            let mut server = lab.server();
            let (_, identifier) = probe(&project, &mut server, "udp");
            let retired = ledger.retirement_intent(&project);
            let journal = fs::read(&project.config.journal).unwrap();
            let pending = format!("{}.pending", project.config.journal.display());
            fs::create_dir(&pending).unwrap();
            assert!(project.withdraw_with(retired.clone()).is_err());
            assert!(project.writer.live().withdrawal_proof().is_none());
            assert_eq!(fs::read(&project.config.journal).unwrap(), journal);
            assert_recovery_gate_blocks(&lab, &project, identifier);

            fs::remove_dir(pending).unwrap();
            let zone = project.writer.zone;
            assert!(apply_gateway(
                &mut project.writer,
                &project.topology,
                project.topology.gateway.as_ref().unwrap(),
                zone,
            )
            .is_err());
            let proof = project.withdraw_with(retired).unwrap();
            assert_transit_down(&project);
            assert!(counters(None, "from_project").is_empty());
            ledger
                .rt
                .block_on(ledger.repo.finish_retirement(&[proof]))
                .unwrap();
        },
    );
}

fn assert_transit_down(project: &Project) {
    assert!(!project.writer.live().egress_ready().unwrap());
    assert_link_down(None, &project.config.host_transit_link);
    assert_link_down(
        Some(&project.config.namespace),
        &project.config.project_transit_link,
    );
}

#[test]
#[ignore = "Controller: requires Linux network namespaces, nftables and conntrack"]
fn linux_retirement_fences_on_host_rule_failure() {
    test_in_network(
        "linux::linux_retirement_fences_on_host_rule_failure",
        || {
            let mut lab = Lab::new();
            let ledger = Ledger::new();
            let current = session(1);
            let mut project = lab.project_from(
                1,
                &current,
                ledger.allocate(1, UPLINK, "100.64.0.10", &current),
            );
            let mut server = lab.server();
            probe(&project, &mut server, "udp");
            let marker = PathBuf::from(std::env::var_os("CV_NAT_FAIL_NFT").unwrap());
            fs::write(&marker, "").unwrap();
            let retired = ledger.retirement_intent(&project);
            assert!(project.withdraw_with(retired.clone()).is_err());
            assert_link_down(None, &project.config.host_transit_link);
            assert_link_down(
                Some(&project.config.namespace),
                &project.config.project_transit_link,
            );
            run(&mut py(&project.guest, UDP_TIMEOUT, &[OUTSIDE, "4444"]));
            fs::remove_file(marker).unwrap();
            project.reopen_writer(&ledger);
            assert_eq!(
                project.withdraw_with(retired.clone()).unwrap().revision,
                retired.revision
            );
        },
    );
}

fn assert_link_down(namespace: Option<&str>, link: &str) {
    let mut cmd = Command::new("ip");
    if let Some(namespace) = namespace {
        cmd.args(["-n", namespace]);
    }
    let out = cmd
        .args(["-j", "link", "show", "dev", link])
        .output()
        .unwrap();
    assert!(out.status.success());
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(!value[0]["flags"]
        .as_array()
        .unwrap()
        .iter()
        .any(|flag| flag == "UP"));
}

#[test]
#[ignore = "Controller: requires Linux network namespaces, nftables and conntrack"]
fn linux_uplink_rejects_unclassified_and_unsolicited_before_dnat() {
    test_in_network(
        "linux::linux_uplink_rejects_unclassified_and_unsolicited_before_dnat",
        || {
            let mut lab = Lab::new();
            let project = lab.project(1, "100.64.0.10");
            let mut server = lab.server();
            let (_, mapping) = probe(&project, &mut server, "udp");
            let unknown = 9 * 1024 + 3;
            let owned = if mapping == 1024 { 1025 } else { 1024 };
            nft_test(&lab, &format!(
            "table ip witness {{\n\
            chain ct_lookup {{ type filter hook prerouting priority -199; policy accept;\n\
            iifname \"uplink\" ip daddr {UPLINK} udp dport {unknown} counter\n\
            iifname \"uplink\" ip daddr {UPLINK} udp dport {owned} counter\n}}\n\
            chain before_dnat {{ type filter hook prerouting priority -185; policy accept;\n\
            iifname \"uplink\" ip daddr {UPLINK} udp dport {{ {unknown}, {owned} }} counter\n}}\n\
            chain dnat {{ type nat hook prerouting priority -100; policy accept;\n\
            iifname \"uplink\" ip daddr {UPLINK} udp dport {{ {unknown}, {owned} }} dnat to 100.64.0.10\n}}\n}}"
        ));
            let mut receiver = Process::start(py(&project.guest, NO_LATE_PACKET, &[]));
            inject(&lab, "udp", unknown);
            inject(&lab, "udp", owned);
            assert_eq!(receiver.line(), "blocked");
            assert_eq!(counters(Some("witness"), "ct_lookup"), [0, 1]);
            assert_eq!(counters(Some("witness"), "before_dnat"), [0]);
            probe(&project, &mut server, "udp");
        },
    );
}

#[test]
#[ignore = "Controller: requires Linux network namespaces, nftables, conntrack and raw ICMP"]
fn linux_related_icmp_selects_uplink_zone() {
    test_in_network("linux::linux_related_icmp_selects_uplink_zone", || {
        let mut lab = Lab::new();
        let project = lab.project(1, "100.64.0.10");
        let mut server = lab.server();
        let _tcp = Process::start(py(&project.guest, TCP_HOLD, &[OUTSIDE]));
        let (_, tcp) = observed(&project, &mut server, "tcp");
        let (_, udp) = probe(&project, &mut server, "udp");
        let (_, echo) = probe(&project, &mut server, "echo");
        for (kind, id) in [("tcp", tcp), ("udp", udp), ("echo", echo)] {
            let mut receiver = Process::start(py(&project.guest, RELATED_RECEIVER, &[kind]));
            run(&mut py(
                &lab.outside,
                DELAYED,
                &[kind, UPLINK, &id.to_string(), "related"],
            ));
            assert_eq!(receiver.line(), "translated");
        }
    });
}

#[test]
#[ignore = "Controller: requires Linux network namespaces, nftables and conntrack"]
fn linux_tenant_cannot_access_namespace_transit() {
    test_in_network(
        "linux::linux_tenant_cannot_access_namespace_transit",
        || {
            let mut lab = Lab::new();
            let project = lab.project(1, "100.64.0.10");
            let metadata = "169.254.169.254";
            ns_ip(
                &project.config.namespace,
                &["addr", "add", "169.254.169.254/32", "dev", "tenant0"],
            );
            let mut services = Process::start(py(
                &project.config.namespace,
                SERVICE_LISTENERS,
                &["100.64.0.10", metadata],
            ));
            run(&mut py(
                &project.guest,
                UDP_TIMEOUT,
                &["100.64.0.10", "4444"],
            ));
            run(&mut py(
                &project.guest,
                UDP_CLIENT,
                &[metadata, "4444", "udp"],
            ));
            assert_eq!(services.line(), "service only");
        },
    );
}

#[test]
#[ignore = "Controller: requires Linux network namespaces, nftables, conntrack and NFQUEUE"]
fn linux_disjoint_nat_falls_back_when_first_range_is_full() {
    test_in_network(
        "linux::linux_disjoint_nat_falls_back_when_first_range_is_full",
        || {
            let mut lab = Lab::new();
            let mut project = lab.project(1, "100.64.0.10");
            let snapshot = project.topology.gateway.as_mut().unwrap();
            snapshot.blocks.push(NatBlock {
                gateway: snapshot.uplink,
                space: NatSpace::Udp,
                index: 3,
            });
            snapshot.revision += 1;
            project.apply();
            for identifier in 1024..2048u16 {
                let original = (identifier + 20000).to_string();
                run(Command::new("conntrack").args([
                    "-I",
                    "-f",
                    "ipv4",
                    "-w",
                    &project.writer.zone.to_string(),
                    "-p",
                    "udp",
                    "--orig-src",
                    "100.64.0.10",
                    "--orig-dst",
                    OUTSIDE,
                    "--sport",
                    &original,
                    "--dport",
                    "4444",
                    "--reply-src",
                    OUTSIDE,
                    "--reply-dst",
                    UPLINK,
                    "--reply-port-src",
                    "4444",
                    "--reply-port-dst",
                    &identifier.to_string(),
                    "--timeout",
                    "120",
                ]));
            }
            assert!(project.writer.live().egress_ready().unwrap());
            let mut server = lab.server();
            let (_, mapped) = probe(&project, &mut server, "udp");
            assert!((3072..4096).contains(&mapped));
        },
    );
}

#[test]
#[ignore = "Controller: requires Linux network namespaces, nftables, conntrack and NFQUEUE"]
fn linux_late_recovery_keeps_disjoint_nat_allocating() {
    test_in_network(
        "linux::linux_late_recovery_keeps_disjoint_nat_allocating",
        || {
            let mut lab = Lab::new();
            let ledger = Ledger::new();
            let target = session(1);
            ledger.allocate(1, UPLINK, "100.64.0.10", &target);
            let allocate_udp = |project| {
                ledger.commit(
                    ledger
                        .rt
                        .block_on(ledger.repo.plan_block(project, addr(UPLINK), NatSpace::Udp))
                        .unwrap(),
                )
            };
            allocate_udp("project-2");
            let second_block = allocate_udp("project-1");
            let second_range_start = *identifiers(NatSpace::Udp, second_block.index)
                .unwrap()
                .start();
            let snapshot = ledger.commit(
                ledger
                    .rt
                    .block_on(ledger.repo.plan_gateway(
                        "project-1",
                        addr(UPLINK),
                        addr("100.64.0.10"),
                        &target,
                    ))
                    .unwrap(),
            );
            let mut project = lab.project_from(1, &target, snapshot);
            project.writer.close();

            let open = |runtime: &tokio::runtime::Runtime| {
                let deadline = Instant::now() + Duration::from_secs(3);
                loop {
                    let result = runtime.block_on(LinuxGateway::open(
                        project.config.clone(),
                        |request| async {
                            Ok(ledger.repo.recover_gateway(request, &[]).await.unwrap())
                        },
                    ));
                    match result {
                        Err(NetError::PathBusy) if Instant::now() < deadline => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        result => break result,
                    }
                }
            };
            let hold_gate = PathBuf::from(std::env::var_os("CV_NAT_HOLD_GATE").unwrap());
            let gate_waiting = PathBuf::from(std::env::var_os("CV_NAT_GATE_WAITING").unwrap());
            let recovery_runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            fs::write(&hold_gate, []).unwrap();
            let result = open(&recovery_runtime);
            assert!(
                matches!(result, Err(NetError::Pending(message)) if message.contains("reconciling the NAT path"))
            );
            assert!(gate_waiting.is_file());
            assert!(!counters(None, "from_project").is_empty());
            assert!(matches!(
                ledger.open_writer(project.config.clone()),
                Err(NetError::PathBusy)
            ));
            fs::remove_file(hold_gate).unwrap();
            // Runtime shutdown joins the detached blocking worker before probing.
            drop(recovery_runtime);
            assert!(counters(None, "from_project").is_empty());

            let mut server = lab.server();
            let probe_new_flow = |server: &mut Process, port: u16| {
                run(&mut py(
                    &project.guest,
                    UDP_CLIENT,
                    &[OUTSIDE, "4444", "udp", &port.to_string()],
                ));
                assert_eq!(observed(&project, server, "udp").1, port);
            };
            // The preferred ports are in the second, disjoint UDP range.
            probe_new_flow(&mut server, second_range_start + 1);
            let claimed = ledger.open_writer(project.config.clone()).unwrap();
            assert!(claimed.egress_ready().unwrap());
            probe_new_flow(&mut server, second_range_start + 2);
            assert!(matches!(
                ledger.open_writer(project.config.clone()),
                Err(NetError::PathBusy)
            ));
            project.writer.gateway = Some(claimed);
            ledger.retire(&mut project);
        },
    );
}

fn nft_test(lab: &Lab, rules: &str) {
    let path = lab.path.join("test.nft");
    fs::write(&path, rules).unwrap();
    run(Command::new("nft").args(["-f", path.to_str().unwrap()]));
}

const TCP_HOLD: &str = r#"
import socket, sys, time
with socket.socket() as s:
    s.settimeout(4)
    s.bind(('10.77.0.2', 39000))
    s.connect((sys.argv[1], 4444))
    s.sendall(b'tcp')
    assert s.recv(3, socket.MSG_WAITALL) == b'tcp'
    print('ready')
    time.sleep(10)
"#;

const RELATED_RECEIVER: &str = r#"
import socket, struct, sys, time
kind = sys.argv[1]
protocol = {'tcp': 6, 'udp': 17, 'echo': 1}[kind]
with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as s:
    s.bind(('10.77.0.2', 0))
    print('ready')
    deadline = time.monotonic() + 3
    while True:
        s.settimeout(max(0.001, deadline-time.monotonic()))
        packet, _ = s.recvfrom(2048)
        offset = (packet[0] & 15) * 4
        if packet[offset] != 11:
            continue
        quote = packet[offset+8:]
        assert quote[9] == protocol
        assert socket.inet_ntoa(quote[12:16]) == '10.77.0.2'
        transport = (quote[0] & 15) * 4
        identifier = transport + (4 if kind == 'echo' else 0)
        assert struct.unpack_from('!H', quote, identifier)[0] == 39000
        print('translated')
        break
"#;

const SERVICE_LISTENERS: &str = r#"
import select, socket, sys
transit, metadata = [socket.socket(type=socket.SOCK_DGRAM) for _ in range(2)]
for sock, address in zip((transit, metadata), sys.argv[1:]):
    sock.bind((address, 4444))
print('ready')
ready, _, _ = select.select([transit, metadata], [], [], 4)
assert ready == [metadata], 'tenant reached transit socket'
data, source = metadata.recvfrom(32)
metadata.sendto(data, source)
print('service only')
"#;
