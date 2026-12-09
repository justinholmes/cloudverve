use super::*;

use std::{
    io::{BufRead, BufReader, Write},
    process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};

use cv_net::{
    conntrack::{flush_conntrack_zone, routing_output_zone_rule},
    firewall::firewall_table,
};

#[test]
#[ignore = "requires Linux network namespaces, bridge nftables, conntrack and Python 3"]
fn linux_policy_swap_revokes_established_admission() {
    let host = Namespace::new();
    let topology = topology("project-a", 17);
    let project = Project::new(&host, &topology);
    let zone = 17;
    let mut kernel = LinuxKernel::new(&host, &topology, zone);
    project.install_router_zoning(zone);

    let mut ingress = rule(
        &topology.project,
        "allow-probe",
        Direction::Ingress,
        Action::Allow,
    );
    ingress.protocol = Protocol::Udp;
    ingress.destination_ports = Some((7400, 7400));
    let mut always_allowed = rule(
        &topology.project,
        "allow-continuous",
        Direction::Ingress,
        Action::Allow,
    );
    always_allowed.protocol = Protocol::Udp;
    always_allowed.destination_ports = Some((7401, 7401));
    let first = policy(
        &topology.project,
        (1_u64 << 32) + 1,
        vec![ingress, always_allowed.clone()],
    );
    apply_firewall(&mut kernel, &topology, &first, &topology.target).unwrap();

    let mut client = project.probe(0, 7300);
    let mut same_host = project.probe(1, 7400);
    let mut routed = project.probe(2, 7400);
    exchange(&mut client, &mut same_host);
    exchange(&mut client, &mut routed);
    related_reply(&mut client, &mut same_host, true);
    related_reply(&mut client, &mut routed, true);
    let target = topology.attachments[1].ip;
    let mut receiver = Traffic::new(&project.guests[1], "receive", target);
    let mut sender = Traffic::new(&project.guests[0], "send", target);
    let before_rejection = sender.count();

    // Force an exclusive create for a table created earlier in this same
    // netlink transaction. The kernel must roll back the whole replacement.
    let next = policy(
        &topology.project,
        first.generation + 1,
        vec![always_allowed],
    );
    kernel.reject_batch = true;
    assert!(apply_firewall(&mut kernel, &topology, &next, &topology.target).is_err());
    assert!(sender.count() > before_rejection);
    assert_eq!(
        kernel.active_policy().unwrap(),
        Some((first.generation, first.digest().unwrap()))
    );
    exchange(&mut client, &mut same_host);
    exchange(&mut client, &mut routed);
    related_reply(&mut client, &mut same_host, true);
    related_reply(&mut client, &mut routed, true);

    let before_cutover = sender.count();
    kernel.reject_batch = false;
    let ack = apply_firewall(&mut kernel, &topology, &next, &topology.target).unwrap();
    assert_eq!(ack.generation, next.generation);
    assert_eq!(ack.digest, next.digest().unwrap());
    assert!(sender.count() > before_cutover);
    let sent: usize = sender.stop().parse().unwrap();
    let received = receiver.stop();
    assert_eq!(
        received,
        format!("{sent} 0"),
        "allowed datagrams received and denied datagrams leaked"
    );
    for server in [&mut same_host, &mut routed] {
        send(&mut client, server);
        assert_eq!(server.call("receive"), "timeout");
        send(server, &client);
        assert_eq!(client.call("receive"), "timeout");
        related_reply(&mut client, server, false);
    }
}

#[test]
#[ignore = "requires Linux network namespaces, bridge nftables, conntrack and Python 3"]
fn linux_conntrack_separates_identical_project_tuples() {
    let directory = Scratch::new();
    let host = Namespace::new();
    let first = topology("project-a", 17);
    let second = topology("project-b", 18);
    let path = directory.0.join("zones.json");
    let mut zones = ConntrackZones::open(&path).unwrap();
    let zone_a = zones
        .acquire(&first.project, |zone| {
            flush_conntrack_zone(Some(&host.0), zone)
        })
        .unwrap();
    let zone_b = zones
        .acquire(&second.project, |zone| {
            flush_conntrack_zone(Some(&host.0), zone)
        })
        .unwrap();
    assert_ne!(zone_a, zone_b);
    let project_a = Project::new(&host, &first);
    let project_b = Project::new(&host, &second);
    for (snapshot, zone, peer) in [(&first, zone_a, &second), (&second, zone_b, &first)] {
        let mut kernel = LinuxKernel::new(&host, snapshot, zone);
        kernel.peer = Some((peer.vni, kernel.firewall_ports(peer).unwrap()));
        let ingress = rule(
            &snapshot.project,
            "allow-probe",
            Direction::Ingress,
            Action::Allow,
        );
        apply_firewall(
            &mut kernel,
            snapshot,
            &policy(&snapshot.project, 1, vec![ingress]),
            &snapshot.target,
        )
        .unwrap();
    }
    let mut client_a = project_a.probe(0, 7300);
    let mut server_a = project_a.probe(1, 7400);
    let mut client_b = project_b.probe(0, 7300);
    let mut server_b = project_b.probe(1, 7400);
    exchange(&mut client_a, &mut server_a);
    assert_eq!(server_b.call("receive"), "timeout");
    exchange(&mut client_b, &mut server_b);
    for zone in [zone_a, zone_b] {
        let entries = tracked(&host, zone).unwrap();
        assert!(
            entries.contains("src=10.30.1.2 dst=10.30.1.3 sport=7300 dport=7400"),
            "{entries}"
        );
        assert!(
            entries.contains("src=10.30.1.3 dst=10.30.1.2 sport=7400 dport=7300"),
            "{entries}"
        );
        assert!(!entries.contains("[UNREPLIED]"), "{entries}");
    }
    assert!(tracked(&host, 0).unwrap().trim().is_empty());

    drop((client_a, server_a));
    zones
        .release(&first.project, |zone| {
            host.ip(&["link", "set", &project_a.ports.bridge, "down"]);
            host.run(
                "nft",
                &["delete", "table", "bridge", &firewall_table(&first.project)],
            );
            flush_conntrack_zone(Some(&host.0), zone)
        })
        .unwrap();
    assert!(tracked(&host, zone_a).unwrap().trim().is_empty());
    exchange(&mut client_b, &mut server_b);
    drop(zones);

    let replacement = topology("project-c", 19);
    let mut zones = ConntrackZones::open(&path).unwrap();
    let reassigned = zones
        .acquire(&replacement.project, |zone| {
            flush_conntrack_zone(Some(&host.0), zone)
        })
        .unwrap();
    assert_eq!(reassigned, zone_a);
    let project_c = Project::new(&host, &replacement);
    let mut kernel = LinuxKernel::new(&host, &replacement, reassigned);
    apply_firewall(
        &mut kernel,
        &replacement,
        &policy(&replacement.project, 1, vec![]),
        &replacement.target,
    )
    .unwrap();
    let mut client_c = project_c.probe(0, 7300);
    let mut server_c = project_c.probe(1, 7400);
    send(&mut client_c, &server_c);
    assert_eq!(server_c.call("receive"), "timeout");
    send(&mut server_c, &client_c);
    assert_eq!(client_c.call("receive"), "timeout");
    exchange(&mut client_b, &mut server_b);
}

struct Namespace(String);

impl Namespace {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            "cv-fw-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        run(Command::new("ip").args(["netns", "add", &name]));
        let namespace = Self(name);
        namespace.ip(&["link", "set", "lo", "up"]);
        namespace
    }

    fn command(&self, name: &str) -> Command {
        let mut command = Command::new("ip");
        command.args(["netns", "exec", &self.0, name]);
        command
    }

    fn run(&self, name: &str, args: &[&str]) -> String {
        run(self.command(name).args(args))
    }

    fn ip(&self, args: &[&str]) {
        run(Command::new("ip").args(["-n", &self.0]).args(args));
    }

    fn batch(&self, batch: KernelBatch) -> Result<(), NetError> {
        let mut child = self
            .command("nft")
            .args(["-j", "-f", "-"])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(error)?;
        let written = serde_json::to_writer(
            child.stdin.take().unwrap(),
            &json!({"nftables": batch.commands}),
        );
        let output = child.wait_with_output().map_err(error)?;
        checked(output)?;
        written.map_err(error)
    }
}

impl Drop for Namespace {
    fn drop(&mut self) {
        let _ = Command::new("ip").args(["netns", "del", &self.0]).output();
    }
}

struct Project<'a> {
    ports: FirewallPorts,
    router: Namespace,
    guests: Vec<Namespace>,
    snapshot: &'a ProjectSnapshot,
}

impl<'a> Project<'a> {
    fn new(host: &Namespace, snapshot: &'a ProjectSnapshot) -> Self {
        let ports = FirewallPorts::for_topology(snapshot);
        host.ip(&[
            "link",
            "add",
            &ports.bridge,
            "type",
            "bridge",
            "vlan_default_pvid",
            "4094",
            "vlan_filtering",
            "1",
        ]);
        host.ip(&["link", "set", &ports.bridge, "up"]);
        host.ip(&["link", "add", &ports.vxlan, "type", "dummy"]);
        host.ip(&["link", "set", &ports.vxlan, "master", &ports.bridge, "up"]);
        let router = Namespace::new();
        connect(
            host,
            &ports.bridge,
            &ports.service,
            &router,
            snapshot.endpoints[0].gateway_mac,
        );
        for network in &snapshot.networks {
            router.ip(&[
                "addr",
                "add",
                &format!("{}/{}", network.gateway, network.cidr.prefix_len),
                "dev",
                "eth0",
            ]);
        }
        router.run(
            "sysctl",
            &[
                "-qw",
                "net.ipv4.ip_forward=1",
                "net.ipv4.conf.all.send_redirects=0",
                "net.ipv4.conf.eth0.send_redirects=0",
            ],
        );
        let guests = snapshot
            .attachments
            .iter()
            .map(|attachment| {
                let guest = Namespace::new();
                connect(
                    host,
                    &ports.bridge,
                    &ports.taps[&attachment.key],
                    &guest,
                    attachment.mac,
                );
                let network = snapshot
                    .networks
                    .iter()
                    .find(|network| network.name == attachment.network)
                    .unwrap();
                guest.ip(&[
                    "addr",
                    "add",
                    &format!("{}/{}", attachment.ip, network.cidr.prefix_len),
                    "dev",
                    "eth0",
                ]);
                guest.ip(&[
                    "route",
                    "add",
                    "default",
                    "via",
                    &network.gateway.to_string(),
                ]);
                guest
            })
            .collect();
        let group = (0x4000_0000 | snapshot.vni).to_string();
        for port in [&ports.vxlan, &ports.service]
            .into_iter()
            .chain(ports.taps.values())
        {
            host.ip(&["link", "set", port, "group", &group]);
        }
        Self {
            ports,
            router,
            guests,
            snapshot,
        }
    }

    fn install_router_zoning(&self, zone: u16) {
        let path = ZonePath {
            interface: "eth0",
            destination: None,
        };
        let mut commands = vec![json!({"add": {"table": {"family": "inet", "name": "cv-router"}}})];
        for (hook, expressions) in [
            ("prerouting", routing_zone_rule(path, zone).unwrap()),
            ("output", routing_output_zone_rule(path, zone).unwrap()),
        ] {
            commands.push(json!({"add": {"chain": {
                "family": "inet", "table": "cv-router", "name": hook, "type": "filter", "hook": hook, "prio": -300
            }}}));
            commands.push(json!({"add": {"rule": {
                "family": "inet", "table": "cv-router", "chain": hook, "expr": expressions
            }}}));
        }
        self.router.batch(KernelBatch { commands }).unwrap();
    }

    fn probe(&self, index: usize, port: u16) -> Probe {
        Probe::new(
            &self.guests[index],
            self.snapshot.attachments[index].ip,
            port,
        )
    }
}

fn connect(host: &Namespace, bridge: &str, interface: &str, peer: &Namespace, mac: [u8; 6]) {
    let mac = mac
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    host.ip(&[
        "link", "add", interface, "type", "veth", "peer", "name", "eth0", "netns", &peer.0,
    ]);
    peer.ip(&["link", "set", "eth0", "address", &mac, "up"]);
    host.ip(&["link", "set", interface, "master", bridge, "up"]);
}

struct LinuxKernel<'a> {
    host: &'a Namespace,
    table: String,
    project: String,
    zone: u16,
    reject_batch: bool,
    peer: Option<(u32, FirewallPorts)>,
}

impl<'a> LinuxKernel<'a> {
    fn new(host: &'a Namespace, topology: &ProjectSnapshot, zone: u16) -> Self {
        Self {
            host,
            table: firewall_table(&topology.project),
            project: topology.project.clone(),
            zone,
            reject_batch: false,
            peer: None,
        }
    }
}

impl ProjectKernel for LinuxKernel<'_> {
    fn commit(&mut self, mut batch: KernelBatch) -> Result<(), NetError> {
        if let Some((vni, peer)) = &self.peer {
            // The fixture runs two stand-alone policy tables in one netns.
            // Each explicitly delegates the other verified bridge to its own table.
            let members: Vec<_> = peer
                .ifindices
                .iter()
                .filter(|(name, _)| *name != &peer.bridge)
                .map(|(name, index)| json!({"concat": [index, name, 0x4000_0000 | vni]}))
                .collect();
            let member = |port: &str| {
                let field = |suffix| json!({"meta": {"key": format!("{port}{suffix}")}});
                json!({"match": {"op": "==", "left": {"concat": [field(""), field("name"), field("group")]}, "right": "@peer-ports"}})
            };
            batch.commands.extend([
                json!({"add": {"set": {"family": "bridge", "table": self.table, "name": "peer-ports",
                    "type": ["iface_index", "ifname", "devgroup"], "elem": members}}}),
                json!({"add": {"rule": {"family": "bridge", "table": self.table, "chain": "forward", "expr": [
                    {"match": {"op": "==", "left": {"meta": {"key": "ibrname"}}, "right": peer.bridge}},
                    {"match": {"op": "==", "left": {"meta": {"key": "obrname"}}, "right": peer.bridge}},
                    {"match": {"op": "==", "left": {"meta": {"key": "ibrpvid"}}, "right": 4094}},
                    member("iif"), member("oif"), {"accept": null},
                ]}}}),
            ]);
        }
        if self.reject_batch {
            batch
                .commands
                .push(json!({"create": {"table": {"family": "bridge", "name": self.table}}}));
        }
        self.host.batch(batch)
    }

    fn active_policy(&self) -> Result<Option<(u64, SnapshotDigest)>, NetError> {
        let output = self
            .host
            .command("nft")
            .args(["-j", "list", "tables"])
            .output()
            .map_err(error)?;
        let listed: Value = serde_json::from_slice(&checked(output)?.stdout).map_err(error)?;
        let exists = listed["nftables"].as_array().unwrap().iter().any(|entry| {
            entry["table"]["family"] == "bridge" && entry["table"]["name"] == self.table
        });
        if !exists {
            return Ok(None);
        }
        let listed = self
            .host
            .run("nft", &["-j", "list", "table", "bridge", &self.table]);
        let listed = serde_json::from_str(&listed).map_err(error)?;
        observed_firewall(&self.project, &listed).map(Some)
    }

    fn conntrack_zone(&self) -> Result<u16, NetError> {
        Ok(self.zone)
    }

    fn firewall_ports(&self, topology: &ProjectSnapshot) -> Result<FirewallPorts, NetError> {
        let mut ports = FirewallPorts::for_topology(topology);
        for name in [&ports.bridge, &ports.vxlan, &ports.service]
            .into_iter()
            .chain(ports.taps.values())
        {
            let output = self
                .host
                .command("ip")
                .args(["-j", "link", "show", "dev", name])
                .output()
                .map_err(error)?;
            let links: Value = serde_json::from_slice(&checked(output)?.stdout).map_err(error)?;
            let link = &links[0];
            if link["ifname"] != *name || (name != &ports.bridge && link["master"] != ports.bridge)
            {
                return Err(error("fixture port does not belong to project bridge"));
            }
            let index = link["ifindex"]
                .as_u64()
                .and_then(|index| u32::try_from(index).ok())
                .ok_or_else(|| error("fixture port has no ifindex"))?;
            ports.ifindices.insert(name.clone(), index);
        }
        Ok(ports)
    }
}

struct Traffic {
    process: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Traffic {
    fn new(namespace: &Namespace, mode: &str, target: Ipv4Addr) -> Self {
        let mut process = namespace
            .command("python3")
            .args(["-u", "-c", CONTINUOUS_TRAFFIC, mode, &target.to_string()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let input = process.stdin.take().unwrap();
        let output = BufReader::new(process.stdout.take().unwrap());
        let mut worker = Self {
            process,
            input,
            output,
        };
        assert_eq!(worker.read(), "ready");
        worker
    }

    fn read(&mut self) -> String {
        let mut line = String::new();
        assert_ne!(self.output.read_line(&mut line).unwrap(), 0);
        line.trim().to_owned()
    }

    fn count(&mut self) -> usize {
        writeln!(self.input, "count").unwrap();
        self.read().parse().unwrap()
    }

    fn stop(&mut self) -> String {
        writeln!(self.input, "stop").unwrap();
        let result = self.read();
        assert!(self.process.wait().unwrap().success());
        result
    }
}

impl Drop for Traffic {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

const CONTINUOUS_TRAFFIC: &str = r#"
import select, socket, struct, sys, time

mode, target = sys.argv[1:]
allowed, denied = 7401, 7402
if mode == 'send':
    sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sent = 0
    print('ready')
    while True:
        if select.select([sys.stdin], [], [], 0)[0]:
            command = sys.stdin.readline().strip()
            print(sent)
            if command == 'stop':
                break
        sequence = struct.pack('!I', sent)
        sender.sendto(sequence, (target, allowed))
        sender.sendto(sequence, (target, denied))
        sent += 1
        time.sleep(0.001)
else:
    def listener(port):
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
        udp.bind((target, port))
        return udp

    allow_sock, deny_sock = listener(allowed), listener(denied)
    received, leaked = set(), set()
    inputs = [sys.stdin, allow_sock, deny_sock]
    deadline = None
    print('ready')
    while deadline is None or time.monotonic() < deadline:
        for ready in select.select(inputs, [], [], 0.01)[0]:
            if ready is sys.stdin:
                assert sys.stdin.readline().strip() == 'stop'
                inputs.remove(sys.stdin)
                deadline = time.monotonic() + 0.1
            else:
                sequence, = struct.unpack('!I', ready.recv(4))
                (received if ready is allow_sock else leaked).add(sequence)
    print(len(received), len(leaked))
"#;

fn tracked(host: &Namespace, zone: u16) -> Result<String, NetError> {
    let output = host
        .command("conntrack")
        .args(["-L", "--zone", &zone.to_string()])
        .output()
        .map_err(error)?;
    String::from_utf8(checked(output)?.stdout).map_err(error)
}

fn run(command: &mut Command) -> String {
    let output =
        checked(command.output().unwrap()).unwrap_or_else(|error| panic!("{command:?} {error}"));
    String::from_utf8(output.stdout).unwrap()
}

fn checked(output: Output) -> Result<Output, NetError> {
    if !output.status.success() {
        return Err(NetError::Kernel(
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ));
    }
    Ok(output)
}

fn error(error: impl std::fmt::Display) -> NetError {
    NetError::Kernel(error.to_string())
}

struct Probe {
    process: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    address: Ipv4Addr,
    port: u16,
}

impl Probe {
    fn new(namespace: &Namespace, address: Ipv4Addr, port: u16) -> Self {
        let mut process = namespace
            .command("python3")
            .args(["-u", "-c", PROBE, &address.to_string(), &port.to_string()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let input = process.stdin.take().unwrap();
        let output = BufReader::new(process.stdout.take().unwrap());
        let mut probe = Self {
            process,
            input,
            output,
            address,
            port,
        };
        assert_eq!(probe.read(), "ready");
        probe
    }

    fn call(&mut self, command: &str) -> String {
        writeln!(self.input, "{command}").unwrap();
        self.read()
    }

    fn read(&mut self) -> String {
        let mut line = String::new();
        assert_ne!(self.output.read_line(&mut line).unwrap(), 0);
        line.trim().to_owned()
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn send(source: &mut Probe, destination: &Probe) {
    assert_eq!(
        source.call(&format!(
            "send {} {}",
            destination.address, destination.port
        )),
        "sent"
    );
}

fn exchange(client: &mut Probe, server: &mut Probe) {
    send(client, server);
    assert_eq!(server.call("receive"), "probe");
    send(server, client);
    assert_eq!(client.call("receive"), "probe");
}

fn related_reply(client: &mut Probe, server: &mut Probe, allowed: bool) {
    assert_eq!(
        server.call(&format!("icmp {} {}", client.address, client.port)),
        "sent"
    );
    assert_eq!(
        client.call("receive-icmp"),
        if allowed { "related" } else { "timeout" }
    );
}

// The related error quotes the exact UDP tuple already exercised by exchange.
const PROBE: &str = r#"
import socket, struct, sys, time

def checksum(data):
    if len(data) % 2:
        data += b'\0'
    total = sum(struct.unpack('!' + 'H' * (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff

address, port = sys.argv[1], int(sys.argv[2])
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind((address, port))
udp.settimeout(0.7)
icmp = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
icmp.bind((address, 0))
print('ready')
for line in sys.stdin:
    words = line.split()
    command = words[0]
    try:
        if command == 'send':
            udp.sendto(b'probe', (words[1], int(words[2])))
            print('sent')
        elif command == 'receive':
            print(udp.recvfrom(64)[0].decode())
        elif command == 'icmp':
            target, peer_port = words[1], int(words[2])
            quoted = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 33, 0, 0, 64, 17, 0,
                                 socket.inet_aton(target), socket.inet_aton(address))
            quoted = quoted[:10] + struct.pack('!H', checksum(quoted)) + quoted[12:]
            quoted += struct.pack('!HHHH', peer_port, port, 13, 0)
            body = struct.pack('!BBHI', 3, 3, 0, 0) + quoted
            body = body[:2] + struct.pack('!H', checksum(body)) + body[4:]
            icmp.sendto(body, (target, 0))
            print('sent')
        elif command == 'receive-icmp':
            deadline = time.monotonic() + 0.7
            while True:
                icmp.settimeout(max(deadline - time.monotonic(), 0.001))
                response = icmp.recv(128)
                offset = (response[0] & 0xf) * 4
                if response[offset:offset+2] == b'\x03\x03':
                    print('related')
                    break
    except TimeoutError:
        print('timeout')
"#;
