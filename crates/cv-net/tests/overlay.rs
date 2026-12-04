mod support;

use std::{
    fs::Permissions,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Command,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use cv_net::{
    host::{HostNetwork, ProjectIntent, TapOwnership},
    kernel::{KernelBatch, NetError, ProjectKernel},
    model::{
        Attachment, AttachmentKey, DetachVmNetworkRequest, Endpoint, FirewallSnapshot,
        ForwardingAdmission, NodeSession, ProjectSnapshot,
    },
    overlay::{tap_name, FeatureReadiness, LinuxOverlay, ProjectFeatures, Underlay},
};
use serde_json::json;
use support::{policy, stage, topology};
use uuid::Uuid;

struct Vmm {
    enabled: Arc<AtomicBool>,
    keys: [AttachmentKey; 2],
}

impl TapOwnership for Vmm {
    fn owns(&self, vm: &str, attachment: AttachmentKey, ifindex: u32) -> Result<bool, NetError> {
        let expected = self.keys.iter().position(|key| *key == attachment);
        let suffix = match expected {
            Some(0) => "/vms/vm-one",
            Some(1) => "/vms/vm-two",
            _ => return Ok(false),
        };
        let name = tap_name(77, attachment);
        let link = ok("/usr/sbin/ip", &["-j", "link", "show", "dev", &name]);
        let link: serde_json::Value = serde_json::from_str(&link).unwrap();
        Ok(self.enabled.load(Ordering::SeqCst)
            && vm.ends_with(suffix)
            && link[0]["ifindex"] == ifindex)
    }
}

#[derive(Default)]
struct Services {
    published: std::collections::BTreeSet<AttachmentKey>,
    blocked_before_withdrawal: bool,
}

impl ProjectFeatures for Services {
    fn apply_policy(
        &mut self,
        kernel: &mut dyn ProjectKernel,
        topology: &ProjectSnapshot,
        policy: &FirewallSnapshot,
    ) -> Result<(), NetError> {
        // Use a full fixture generation so the host's independent TAP and
        // VXLAN checks are exercised even when the policy allows the packets.
        let name = format!("cv-fw-{}", topology.project);
        let digest: String = policy
            .digest()?
            .into_iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        kernel.commit(KernelBatch { commands: vec![
            json!({"add": {"table": {"family": "bridge", "name": name}}}),
            json!({"delete": {"table": {"family": "bridge", "name": name}}}),
            json!({"add": {"table": {"family": "bridge", "name": name}}}),
            json!({"add": {"chain": {"family": "bridge", "table": name, "name": "policy-identity"}}}),
            json!({"add": {"chain": {"family": "bridge", "table": name, "name": "forward", "type": "filter", "hook": "forward", "prio": 0, "policy": "accept"}}}),
            json!({"add": {"rule": {"family":"bridge","table":name,"chain":"forward","expr":[{"accept":null}]}}}),
            json!({"add": {"rule": {"family": "bridge", "table": name, "chain": "policy-identity", "expr": [{"drop": null}], "comment": format!("cv-policy:{}:{digest}", policy.generation)}}}),
        ] })
    }

    fn reconcile(&mut self, intent: &ProjectIntent<'_>, namespace: &str) -> Result<(), NetError> {
        self.published.extend(
            intent
                .attachments
                .iter()
                .map(|intent| intent.attachment.key),
        );
        if intent.topology.is_some() {
            ok(
                "/usr/sbin/ip",
                &[
                    "-n",
                    namespace,
                    "address",
                    "replace",
                    "169.254.169.254/32",
                    "dev",
                    "tenant",
                ],
            );
        }
        Ok(())
    }

    fn inspect(&self, intent: &ProjectIntent<'_>, _: &str) -> Result<FeatureReadiness, NetError> {
        Ok(FeatureReadiness {
            services: intent
                .attachments
                .iter()
                .all(|intent| self.published.contains(&intent.attachment.key)),
            gateway: false,
            ..FeatureReadiness::default()
        })
    }

    fn withdraw(&mut self, _: &str, attachment: &Attachment) -> Result<(), NetError> {
        self.blocked_before_withdrawal = !self.published.contains(&attachment.key) || {
            let output = ok(
                "/usr/sbin/nft",
                &["list", "table", "bridge", "cv-withdraw-00004d"],
            );
            output.contains("iifname") && output.contains("oifname") && output.contains("drop")
        };
        assert!(self.blocked_before_withdrawal);
        self.published.remove(&attachment.key);
        Ok(())
    }

    fn withdrawn(&self, _: &str, attachment: AttachmentKey) -> Result<bool, NetError> {
        Ok(self.blocked_before_withdrawal && !self.published.contains(&attachment))
    }
}

fn ok(program: &str, args: &[&str]) -> String {
    let output = Command::new(program).args(args).output().unwrap();
    assert!(
        output.status.success(),
        "{program} {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn activate(
    stage: &cv_net::model::AttachVmNetworkRequest,
    topology: &ProjectSnapshot,
) -> cv_net::model::AttachVmNetworkRequest {
    let mut active = stage.clone();
    active.attachment.intent_revision += 1;
    active.admission = Some(ForwardingAdmission {
        project: stage.project.clone(),
        attachment: stage.attachment.key,
        session: topology.target.clone(),
        intent_revision: active.attachment.intent_revision,
        topology_revision: stage.topology_revision,
        policy_generation: stage.policy_generation,
        policy_digest: stage.policy_digest,
    });
    active
}

struct OwnerProcess(std::process::Child);

impl OwnerProcess {
    fn start(socket: &Path) -> Self {
        let mut child = Self(
            Command::new(env!("CARGO_BIN_EXE_cv-firewall-owner"))
                .arg(socket)
                .spawn()
                .unwrap(),
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::os::unix::net::UnixStream::connect(socket).is_err() {
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "firewall owner exited before listening"
            );
            assert!(
                std::time::Instant::now() < deadline,
                "firewall owner did not listen"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        child
    }
}

impl Drop for OwnerProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
#[ignore = "requires Linux TAP, bridge, VXLAN, namespaces, nftables and conntrack"]
fn linux_attach_and_detach_preserve_tap_gate() {
    overlay_fixture("linux_attach_and_detach_preserve_tap_gate", false);
}

#[test]
#[ignore = "requires Linux TAP, bridge, VXLAN, namespaces, nftables and conntrack"]
fn linux_ruleset_flush_with_dead_owner_fences_tenant_ports() {
    overlay_fixture(
        "linux_ruleset_flush_with_dead_owner_fences_tenant_ports",
        true,
    );
}

#[test]
#[ignore = "requires Linux bridge, namespaces and nftables"]
fn linux_unrelated_bridge_forwards_with_dead_owner() {
    if !enter_test_namespace("linux_unrelated_bridge_forwards_with_dead_owner") {
        return;
    }
    let bridge = "uplink-br";
    ok("/usr/sbin/ip", &["link", "add", bridge, "type", "bridge"]);
    ok("/usr/sbin/ip", &["link", "set", bridge, "up"]);
    ok(
        "/usr/sbin/ip",
        &["address", "add", "192.0.2.10/24", "dev", bridge],
    );
    for (namespace, address) in [("left", "192.0.2.11/24"), ("right", "192.0.2.12/24")] {
        ok("/usr/sbin/ip", &["netns", "add", namespace]);
        ok(
            "/usr/sbin/ip",
            &[
                "link", "add", namespace, "type", "veth", "peer", "name", "eth0", "netns",
                namespace,
            ],
        );
        ok(
            "/usr/sbin/ip",
            &["link", "set", namespace, "master", bridge, "up"],
        );
        ok(
            "/usr/sbin/ip",
            &["-n", namespace, "address", "add", address, "dev", "eth0"],
        );
        ok(
            "/usr/sbin/ip",
            &["-n", namespace, "link", "set", "eth0", "up"],
        );
    }
    let ping = |destination| {
        ok(
            "/usr/sbin/ip",
            &[
                "netns",
                "exec",
                "left",
                "ping",
                "-4",
                "-n",
                "-c",
                "1",
                "-W",
                "1",
                destination,
            ],
        );
    };
    ping("192.0.2.12");
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
    let socket = dir.path().join("firewall.sock");
    let owner_process = OwnerProcess::start(&socket);
    let project = topology();
    let overlay = LinuxOverlay::new(
        Underlay {
            interface: bridge.into(),
            endpoint: "192.0.2.10".parse().unwrap(),
            path_mtu: 1500,
        },
        Box::new(Vmm {
            enabled: Arc::new(AtomicBool::new(false)),
            keys: [project.attachments[0].key; 2],
        }),
        Box::<Services>::default(),
    )
    .unwrap()
    .with_firewall_socket(socket);
    let _host = HostNetwork::open(&project.target.node, dir.path(), Box::new(overlay)).unwrap();
    drop(owner_process);
    ok(
        "/usr/sbin/nft",
        &["list", "table", "bridge", "cv_bridge_floor"],
    );
    ping("192.0.2.12");
    ping("192.0.2.10");
}

fn enter_test_namespace(test: &str) -> bool {
    const CHILD: &str = "CV_LINUX_OVERLAY_TEST_NAMESPACE";
    if std::env::var_os(CHILD).is_none() {
        let exe = std::env::current_exe().unwrap();
        let status = Command::new("/usr/bin/unshare")
            .args(["--net", "--mount", "--propagation", "private", "--"])
            .arg(exe)
            .args(["--ignored", "--exact", test, "--nocapture"])
            .env(CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success());
        return false;
    }

    ok("/usr/bin/mount", &["-t", "tmpfs", "tmpfs", "/run"]);
    std::fs::create_dir("/run/lock").unwrap();
    true
}

fn overlay_fixture(test: &str, flush_with_dead_owner: bool) {
    if !enter_test_namespace(test) {
        return;
    }
    ok("/usr/sbin/ip", &["netns", "add", "peer"]);
    ok(
        "/usr/sbin/ip",
        &[
            "link", "add", "fabric0", "type", "veth", "peer", "name", "uplink", "netns", "peer",
        ],
    );
    ok(
        "/usr/sbin/ip",
        &["address", "add", "192.0.2.10/24", "dev", "fabric0"],
    );
    ok("/usr/sbin/ip", &["link", "set", "fabric0", "up"]);
    for address in ["192.0.2.11/24", "192.0.2.12/24", "192.0.2.13/24"] {
        ok(
            "/usr/sbin/ip",
            &["-n", "peer", "address", "add", address, "dev", "uplink"],
        );
    }
    ok(
        "/usr/sbin/ip",
        &["-n", "peer", "link", "set", "uplink", "up"],
    );

    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
    let socket = dir.path().join("firewall.sock");
    let owner_process = OwnerProcess::start(&socket);
    let mut topology = topology();
    for (number, node) in [(11, "compute-b"), (13, "compute-c")] {
        let ip = std::net::Ipv4Addr::new(192, 0, 2, number);
        topology.endpoints.push(Endpoint {
            session: NodeSession {
                node: node.into(),
                generation: 1,
            },
            ip,
            gateway_mac: [2, 0, 0, 0, number, 1],
        });
        topology.endpoint_ingress_paths.insert(ip, "fabric0".into());
    }
    let mut second = topology.attachments[0].clone();
    second.key.id = Uuid::from_u128(43);
    second.vm = "projects/example-project/zones/east/vms/vm-two".into();
    second.ip = "10.0.0.3".parse().unwrap();
    second.mac[5] = 3;
    topology.attachments.push(second);
    let mut remote = topology.attachments[0].clone();
    remote.key.id = Uuid::from_u128(44);
    remote.vm = "projects/example-project/zones/east/vms/vm-peer".into();
    remote.ip = "10.0.0.4".parse().unwrap();
    remote.mac[5] = 4;
    remote.node = "compute-b".into();
    topology.attachments.push(remote);
    let keys = [topology.attachments[0].key, topology.attachments[1].key];
    let owned = Arc::new(AtomicBool::new(true));
    let new_overlay = || {
        LinuxOverlay::new(
            Underlay {
                interface: "fabric0".into(),
                endpoint: "192.0.2.10".parse().unwrap(),
                path_mtu: 1500,
            },
            Box::new(Vmm {
                enabled: owned.clone(),
                keys,
            }),
            Box::<Services>::default(),
        )
        .unwrap()
        .with_firewall_socket(socket.clone())
    };
    let overlay = new_overlay();
    let health = overlay.path_health();
    let mut host = HostNetwork::open(&topology.target.node, dir.path(), Box::new(overlay)).unwrap();
    let checks = std::cell::Cell::new(0);
    let revoked_after_probes = || {
        let count = checks.get() + 1;
        checks.set(count);
        if count >= 2 {
            Err(NetError::Stale("authorization changed during probe".into()))
        } else {
            Ok(())
        }
    };
    assert!(host
        .ensure_authorized(&topology, &revoked_after_probes)
        .is_err());
    assert_eq!(checks.get(), 2);
    assert!(!Command::new("/usr/sbin/ip")
        .args(["link", "show", "dev", "cvb-00004d"])
        .output()
        .unwrap()
        .status
        .success());
    assert!(host.ensure(&topology).unwrap().path_ready);
    let policy = policy(&topology);
    host.apply_policy(&policy).unwrap();
    let first = stage(&topology, &policy);
    let mut second = first.clone();
    second.attachment.clone_from(&topology.attachments[1]);
    host.attach(&first).unwrap();
    host.attach(&second).unwrap();
    let first_tap = tap_name(77, keys[0]);
    let second_tap = tap_name(77, keys[1]);
    let test_packet = |source: &str, mode: &str| {
        let path = script(dir.path());
        ok(
            "/usr/bin/python3",
            &[
                path.to_str().unwrap(),
                &first_tap,
                &second_tap,
                source,
                mode,
            ],
        );
    };
    test_packet("local", "drop");
    owned.store(false, Ordering::SeqCst);
    assert!(host.attach(&activate(&first, &topology)).is_err());
    owned.store(true, Ordering::SeqCst);
    host.attach(&activate(&first, &topology)).unwrap();
    host.attach(&activate(&second, &topology)).unwrap();
    test_packet("local", "pass");
    test_packet("spoof-local", "drop");
    test_packet("192.0.2.11", "pass");
    if flush_with_dead_owner {
        let devices = [
            &first_tap[..],
            &second_tap,
            "cvb-00004d",
            "cvx-00004d",
            "cvs-00004d",
        ];
        let read_link = |device| {
            let links: Vec<serde_json::Value> =
                serde_json::from_str(&ok("/usr/sbin/ip", &["-j", "link", "show", "dev", device]))
                    .unwrap();
            links.into_iter().next().unwrap()
        };
        let is_up = |link: &serde_json::Value| {
            link["flags"]
                .as_array()
                .unwrap()
                .iter()
                .any(|flag| flag == "UP")
        };
        let before = devices.map(read_link);
        assert!(before.iter().all(is_up));
        drop(owner_process);
        test_packet("local", "drop");
        ok("/usr/sbin/nft", &["flush", "ruleset"]);

        // No command or inspection drives recovery. Wait for the node agent
        // to fence the original ifindices and reinstall the forwarding floor.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !Command::new("/usr/sbin/nft")
            .args(["list", "table", "bridge", "cv_bridge_floor"])
            .output()
            .unwrap()
            .status
            .success()
        {
            assert!(
                std::time::Instant::now() < deadline,
                "floor was not restored"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(!health.ready());
        for (device, before) in devices.into_iter().zip(before) {
            let link = read_link(device);
            assert_eq!(link["ifindex"], before["ifindex"], "{device} was replaced");
            assert!(!is_up(&link), "{device} remained up after floor repair");
        }
        test_packet("192.0.2.11", "drop");
        drop(host);
        return;
    }
    test_packet("192.0.2.12", "drop");
    test_packet("192.0.2.13", "drop");
    test_packet("wrong-vni", "drop");
    let before = ok(
        "/usr/sbin/nft",
        &["list", "chain", "inet", "cv_underlay", "require_member"],
    );
    assert!(before.contains("counter packets 2 bytes"), "{before}");
    let proof = host
        .detach(&DetachVmNetworkRequest {
            project: topology.project.clone(),
            attachment: keys[0],
            intent_revision: 13,
        })
        .unwrap();
    assert_eq!(proof.attachment, keys[0]);
    assert!(host.attach(&activate(&first, &topology)).is_err());
    assert!(!Command::new("/usr/sbin/ip")
        .args(["link", "show", "dev", &first_tap])
        .output()
        .unwrap()
        .status
        .success());

    // A separate netlink writer cannot partially delete an owned firewall.
    // Losing the owner closes the independent forwarding guard before any
    // observation can perform readback or quarantine.
    let partial = Command::new("/usr/sbin/nft")
        .args([
            "flush",
            "chain",
            "bridge",
            "cv-fw-example-project",
            "forward",
        ])
        .output()
        .unwrap();
    assert!(!partial.status.success());
    test_packet("192.0.2.11", "pass");
    // Delete the old mutable guard independently of removing its firewall.
    ok(
        "/usr/sbin/nft",
        &["add", "table", "bridge", "cv_bridge_guard"],
    );
    ok(
        "/usr/sbin/nft",
        &["delete", "table", "bridge", "cv_bridge_guard"],
    );
    ok(
        "/usr/sbin/ip",
        &["address", "add", "10.0.0.254/24", "dev", "cvb-00004d"],
    );
    test_packet("host-ingress", "drop");
    let floor = || {
        ok(
            "/usr/sbin/nft",
            &["-j", "-s", "list", "table", "bridge", "cv_bridge_floor"],
        )
    };
    let before_owner_loss = floor();
    drop(owner_process);
    test_packet("192.0.2.11", "drop");
    test_packet("host-ingress", "drop");
    assert_eq!(
        floor(),
        before_owner_loss,
        "bridge floor must survive owner death intact"
    );
    assert!(matches!(
        host.describe(&topology.project),
        Err(NetError::Quarantined(_))
    ));
    let _restarted_owner = OwnerProcess::start(&socket);
    assert!(host.apply_policy(&policy).is_err());
    host.apply_policy(&policy).unwrap();
    let previous = activate(&second, &topology);
    assert!(host.attach(&previous).is_err());
    second.attachment.intent_revision = previous.attachment.intent_revision + 1;
    host.attach(&second).unwrap();
    let current = activate(&second, &topology);
    host.attach(&current).unwrap();
    test_packet("192.0.2.11", "pass");

    let mut replacement = policy.clone();
    replacement.generation += 1;
    assert_eq!(
        host.apply_policy(&replacement).unwrap().generation,
        replacement.generation
    );
    test_packet("192.0.2.11", "pass");

    // Withdrawing the surviving NIC must still produce proof if the underlay
    // disappears. Local withdrawal closes the TAP and its guest binding first.
    ok("/usr/sbin/ip", &["link", "set", "dev", "fabric0", "down"]);
    let observation = host.describe(&topology.project).unwrap();
    assert!(!observation.path_ready);
    assert!(!health.ready());
    replacement.generation += 1;
    host.apply_policy(&replacement).unwrap();
    assert!(!health.ready(), "firewall authority cannot bring VXLAN up");
    ok("/usr/sbin/ip", &["link", "set", "dev", "fabric0", "up"]);
    checks.set(0);
    let revoked_before_restore = || {
        let count = checks.get() + 1;
        checks.set(count);
        if count >= 3 {
            Err(NetError::Stale(
                "authorization changed before restore".into(),
            ))
        } else {
            Ok(())
        }
    };
    assert!(host
        .ensure_authorized(&topology, &revoked_before_restore)
        .is_err());
    assert!(
        !health.ready(),
        "successful probes alone cannot clear quarantine"
    );
    assert!(host.ensure(&topology).unwrap().path_ready);
    assert!(health.ready());
    ok("/usr/sbin/ip", &["link", "set", "dev", "fabric0", "down"]);
    let detach = DetachVmNetworkRequest {
        project: topology.project.clone(),
        attachment: keys[1],
        intent_revision: current.attachment.intent_revision + 1,
    };
    let proof = host.detach(&detach).unwrap();
    assert_eq!(host.withdrawal(&detach).unwrap(), Some(proof));

    // A fresh journal treats the surviving bridge as an orphan at startup.
    drop(host);
    let vxlan = "cvx-00004d";
    ok("/usr/sbin/ip", &["link", "set", "dev", vxlan, "up"]);
    let startup = tempfile::tempdir().unwrap();
    let overlay = new_overlay();
    let health = overlay.path_health();
    assert!(health.ready());
    let _restarted =
        HostNetwork::open(&topology.target.node, startup.path(), Box::new(overlay)).unwrap();
    assert!(
        !health.ready(),
        "startup quarantine must withdraw leased path readiness"
    );
    let link: serde_json::Value =
        serde_json::from_str(&ok("/usr/sbin/ip", &["-j", "link", "show", "dev", vxlan])).unwrap();
    assert!(!link[0]["flags"]
        .as_array()
        .unwrap()
        .iter()
        .any(|flag| flag == "UP"));
}

fn script(directory: &Path) -> std::path::PathBuf {
    let path = directory.join("packet.py");
    std::fs::write(&path, include_str!("support/overlay_packet.py")).unwrap();
    path
}
