//! Linux project overlays and mandatory packet gates.

mod admission;
mod fence;
mod floor;
mod gate;
mod policy;
mod zone;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::Write as _,
    net::Ipv4Addr,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::Output,
    sync::{Arc, Mutex},
    time::Duration,
};

use cv_hostcmd::{args, Argument, HostCommand, Tool};
use cv_iam::{
    resource::{valid_id, valid_node_id, valid_project_id},
    ResourceKind, ResourceName,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use self::{
    admission::{LinkWatch, ADMITTED},
    floor::{FloorGuard, FloorWatch, FloorWorker},
};
use crate::{
    firewall::{
        apply_firewall, compile_firewall_with_ports, firewall_table, FirewallPorts, BRIDGE_PVID,
        PORT_GROUP_MAX, PORT_GROUP_MIN,
    },
    firewall_owner::{
        ActivationDeadline, Candidate, FirewallOwner, GateActivation, GateCandidate, Transaction,
        DEFAULT_SOCKET,
    },
    host::{HostKernel, KernelState, ProjectIntent, TapOwnership},
    kernel::{KernelBatch, NetError, ProjectKernel},
    model::{
        AttachVmNetworkRequest, Attachment, AttachmentKey, FirewallSnapshot, Ipv4Cidr,
        NatRetirementProof, ProjectSnapshot, SnapshotDigest,
    },
};

const UNDERLAY_TABLE: &str = "cv_underlay";
// 255.255.255.255 cannot be a verified IPv4 underlay endpoint.
const POLICY_PASS: u32 = u32::MAX;
// Multicast is outside the admitted underlay endpoint space.
const LEGACY_OVERLAY_PASS: u32 = 0xe100_0000;
const POLICY_STAMP: &str = "cv-host-verified";
const BRIDGE_FLOOR: &str = "cv_bridge_floor";
const FLOOR_POLICY: &str = "verified_policy";
const TENANT_BRIDGE_PREFIX: &str = "cvb-";
// Reserve this rtnetlink device group for Cloudverve tenant links.
const TENANT_DEVICE_GROUP: u32 = 0x4356;
const ADMISSION_CHAIN_PREFIX: &str = "cv-admission-";
const ENCAPSULATION_BYTES: u32 = 50;
const VXLAN_PORT: &str = "4789";

fn bridge_floor_objects() -> Vec<Value> {
    let mut objects = vec![json!({"table": {"family": "bridge", "name": BRIDGE_FLOOR}})];
    for (name, hook, priority, policy) in [
        ("reset", "prerouting", -400, "accept"),
        ("forward", "forward", 100, "drop"),
        ("input", "input", 100, "drop"),
        ("output", "output", 100, "drop"),
    ] {
        objects.push(json!({"chain": {"family": "bridge", "table": BRIDGE_FLOOR,
            "name": name, "type": "filter", "hook": hook, "prio": priority, "policy": policy}}));
    }
    objects
        .push(json!({"chain": {"family": "bridge", "table": BRIDGE_FLOOR, "name": FLOOR_POLICY}}));
    for mark in [POLICY_PASS, LEGACY_OVERLAY_PASS] {
        objects.push(bridge_floor_rule(
            "reset",
            json!([
                {"match": {"op": "==", "left": {"meta": {"key": "mark"}}, "right": mark}},
                {"mangle": {"key": {"meta": {"key": "mark"}}, "value": 0}}
            ]),
        ));
    }
    objects.push(bridge_floor_rule(
        "reset",
        json!([
            {"match": {"op": "==", "left": {"meta": {"key": "iifgroup"}}, "right": TENANT_DEVICE_GROUP}},
            {"mangle": {"key": {"meta": {"key": "priority"}},
                "value": {"&": [{"meta": {"key": "priority"}}, !ADMITTED]}}}
        ]),
    ));
    // Bridge input and output each supply only one port. Evaluating a group
    // expression on the missing side would skip the exemption for every frame.
    let ingress = ("ibrname", "iifgroup");
    let egress = ("obrname", "oifgroup");
    let tenant_bridge = format!("{TENANT_BRIDGE_PREFIX}*");
    for (hook, ports) in [
        ("forward", &[ingress, egress][..]),
        ("input", &[ingress][..]),
        ("output", &[egress][..]),
    ] {
        for (bridge, _) in ports {
            objects.push(bridge_floor_rule(
                hook,
                json!([
                    {"match": {"op": "==", "left": {"meta": {"key": bridge}}, "right": tenant_bridge}},
                    {"match": {"op": "!=", "left": {"meta": {"key": "mark"}}, "right": POLICY_PASS}},
                    {"drop": null}
                ]),
            ));
        }
        let mut expr: Vec<_> = ports
            .iter()
            .flat_map(|(_, key)| {
                [
                    json!(TENANT_DEVICE_GROUP),
                    json!({"range": [PORT_GROUP_MIN, PORT_GROUP_MAX]}),
                ]
                .map(|group| {
                    json!({"match": {"op": "!=", "left": {"meta": {"key": key}},
                        "right": group}})
                })
            })
            .collect();
        expr.push(json!({"accept": null}));
        objects.push(bridge_floor_rule(hook, Value::Array(expr)));
    }
    objects.extend([
        bridge_floor_rule("forward", json!([{"jump": {"target": FLOOR_POLICY}}])),
        bridge_floor_rule(
            FLOOR_POLICY,
            json!([
                {"match": {"op": "==", "left": {"meta": {"key": "mark"}}, "right": POLICY_PASS}},
                {"mangle": {"key": {"meta": {"key": "mark"}}, "value": 0}},
                {"mangle": {"key": {"meta": {"key": "priority"}},
                    "value": {"&": [{"meta": {"key": "priority"}}, !ADMITTED]}}},
                {"accept": null}
            ]),
        ),
    ]);
    objects
}

fn bridge_floor_rule(chain: &str, expr: Value) -> Value {
    json!({"rule": {"family": "bridge", "table": BRIDGE_FLOOR, "chain": chain, "expr": expr}})
}

fn bridge_floor_digest(objects: &[Value]) -> Result<SnapshotDigest, NetError> {
    let mut groups = BTreeMap::<(String, String), Vec<Value>>::new();
    for object in objects {
        let (kind, value) = object
            .as_object()
            .filter(|object| object.len() == 1)
            .and_then(|object| object.iter().next())
            .ok_or_else(|| kernel("invalid bridge floor object"))?;
        if kind == "metainfo" {
            continue;
        }
        let name = value[if kind == "rule" { "chain" } else { "name" }]
            .as_str()
            .ok_or_else(|| kernel("unnamed bridge floor object"))?;
        let mut attrs = value
            .as_object()
            .ok_or_else(|| kernel("invalid bridge floor object attributes"))?
            .clone();
        attrs.remove("handle");
        if kind == "table" && attrs.get("flags").is_some_and(|flags| flags == &json!([])) {
            attrs.remove("flags");
        }
        groups
            .entry((kind.clone(), name.into()))
            .or_default()
            .push(Value::Object(attrs));
    }
    crate::journal::digest(&groups.into_iter().collect::<Vec<_>>())
}

fn bridge_floor_matches(snapshot: &Value) -> Result<bool, NetError> {
    let objects = snapshot["nftables"]
        .as_array()
        .ok_or_else(|| kernel("invalid bridge floor readback"))?;
    Ok(bridge_floor_digest(objects)? == bridge_floor_digest(&bridge_floor_objects())?)
}

fn unflagged_table(family: &str, name: &str) -> Result<bool, NetError> {
    // Older JSON printers omit table flags.
    let listing = run(Tool::Nft, &args!["-s", "list", "table", family, name])?;
    Ok(!String::from_utf8_lossy(&listing)
        .lines()
        .skip(1)
        .map(str::trim)
        .take_while(|line| !line.starts_with("chain ") && *line != "}")
        .any(|line| line.starts_with("flags ")))
}

fn bridge_floor() -> Result<(), NetError> {
    if let Some(snapshot) = table("bridge", BRIDGE_FLOOR)? {
        if bridge_floor_matches(&snapshot)? && unflagged_table("bridge", BRIDGE_FLOOR)? {
            return Ok(());
        }
    }
    Err(kernel(
        "persistent bridge floor does not match its complete ruleset",
    ))
}

fn replace_bridge_floor() -> Result<(), NetError> {
    let mut batch = Vec::new();
    if table("bridge", BRIDGE_FLOOR)?.is_some() {
        batch.push(json!({"delete": {"table": {"family": "bridge", "name": BRIDGE_FLOOR}}}));
    }
    batch.extend(
        bridge_floor_objects()
            .into_iter()
            .map(|object| json!({"add": object})),
    );
    nft("-j", &json!({"nftables": batch}).to_string())
}

fn underlay_base_rules(destination: Ipv4Addr) -> String {
    format!(
        "chain clear_mark {{ type filter hook prerouting priority -460; policy accept;
            ip daddr {destination} ip protocol udp ip frag-off & 0x3fff != 0 drop
            ip daddr {destination} udp dport {VXLAN_PORT} meta mark set 0
        }}
        chain require_member {{ type filter hook prerouting priority -440; policy accept;
            ip daddr {destination} udp dport {VXLAN_PORT} meta mark 0 counter drop
        }}
        chain local {{ type filter hook output priority -440; policy accept;
            ip daddr {destination} udp dport {VXLAN_PORT} drop
        }}"
    )
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Underlay {
    pub interface: String,
    pub endpoint: Ipv4Addr,
    pub path_mtu: u32,
}

impl Underlay {
    pub fn validate(&self) -> Result<(), NetError> {
        if !valid_interface(&self.interface)
            || !unicast(self.endpoint)
            || !(626..=65535).contains(&self.path_mtu)
        {
            return Err(invalid("invalid Linux underlay profile"));
        }
        Ok(())
    }
}

/// M5's policy compiler and the project-local services run under the same host
/// writer. Verified service and gateway state is supplied by their owners.
pub trait ProjectFeatures: Send {
    fn apply_policy(
        &mut self,
        kernel: &mut dyn ProjectKernel,
        topology: &ProjectSnapshot,
        policy: &FirewallSnapshot,
    ) -> Result<(), NetError> {
        apply_firewall(kernel, topology, policy, &topology.target).map(drop)
    }

    fn reconcile(&mut self, intent: &ProjectIntent<'_>, namespace: &str) -> Result<(), NetError>;

    fn inspect(
        &self,
        intent: &ProjectIntent<'_>,
        namespace: &str,
    ) -> Result<FeatureReadiness, NetError>;

    fn withdraw(&mut self, project: &str, attachment: &Attachment) -> Result<(), NetError>;

    fn withdrawn(&self, project: &str, attachment: AttachmentKey) -> Result<bool, NetError>;
}

#[derive(Clone, Debug, Default)]
pub struct FeatureReadiness {
    pub services: bool,
    pub gateway: bool,
    pub gateway_withdrawals: Vec<NatRetirementProof>,
}

/// Project path health shared with inventory publication.
#[derive(Clone, Default)]
pub struct PathHealth(Arc<Mutex<PathHealthState>>);

#[derive(Default)]
struct PathHealthState {
    floor_unready: bool,
    inventory_unready: bool,
    unready_projects: BTreeSet<String>,
}

impl PathHealth {
    pub fn ready(&self) -> bool {
        self.0.lock().is_ok_and(|health| {
            !health.floor_unready && !health.inventory_unready && health.unready_projects.is_empty()
        })
    }

    fn project_ready(&self, project: &str) -> bool {
        self.0.lock().is_ok_and(|health| {
            !health.floor_unready
                && !health.inventory_unready
                && !health.unready_projects.contains(project)
        })
    }

    fn set_inventory_ready(&self, ready: bool) {
        self.0.lock().expect("path health lock").inventory_unready = !ready;
    }

    pub fn set(&self, project: &str, ready: bool) {
        let mut health = self.0.lock().expect("path health lock");
        if ready {
            health.unready_projects.remove(project);
        } else {
            health.unready_projects.insert(project.into());
        }
    }
}

pub struct LinuxOverlay {
    floor_worker: Option<FloorWorker>,
    link_watch: Option<LinkWatch>,
    floor: Arc<FloorWatch>,
    underlay: Underlay,
    ownership: Box<dyn TapOwnership>,
    features: Box<dyn ProjectFeatures>,
    host_lock: Option<File>,
    health: PathHealth,
    firewall: FirewallOwner,
}

impl LinuxOverlay {
    pub fn new(
        underlay: Underlay,
        ownership: Box<dyn TapOwnership>,
        features: Box<dyn ProjectFeatures>,
    ) -> Result<Self, NetError> {
        underlay.validate()?;
        let health = PathHealth::default();
        Ok(Self {
            floor_worker: None,
            link_watch: None,
            floor: Arc::new(FloorWatch::new(
                health.clone(),
                underlay_base_rules(underlay.endpoint),
            )),
            underlay,
            ownership,
            features,
            host_lock: None,
            health,
            firewall: FirewallOwner::new(PathBuf::from(DEFAULT_SOCKET)),
        })
    }

    pub fn with_firewall_socket(mut self, path: PathBuf) -> Self {
        self.firewall = FirewallOwner::new(path);
        self
    }

    pub fn path_health(&self) -> PathHealth {
        self.health.clone()
    }

    fn fail_closed(&self, project: &str, vni: u32, error: NetError) -> NetError {
        if let Err(close) = self.close_project(project, vni) {
            return NetError::Quarantined(format!("{error}; closing the gate failed: {close}"));
        }
        NetError::Quarantined(error.to_string())
    }

    fn link_watch(&self) -> Result<&LinkWatch, NetError> {
        self.link_watch
            .as_ref()
            .ok_or_else(|| kernel("bridge link monitor is absent"))
    }

    fn close_project(&self, project: &str, vni: u32) -> Result<(), NetError> {
        self.health.set(project, false);
        let unwatch = self
            .link_watch
            .as_ref()
            .map_or(Ok(()), |watch| watch.forget(vni, None));
        let bridge = bridge_name(vni);
        let rules = closed_gate(&bridge);
        let gate = match table("bridge", &bridge) {
            Ok(None) => Ok(()),
            Ok(Some(_)) => self.firewall.gate(
                GateCandidate {
                    project: project.into(),
                    vni,
                    rules: rules.clone(),
                    admissions: BTreeSet::new(),
                    activation: None,
                },
                None,
            ),
            Err(error) => Err(error),
        };
        // If the owner cannot close a surviving gate, disable the switch.
        // The extra quarantine table is only a drop fence during recovery.
        let link = gate
            .and_then(|()| fence::verify_bridge_name(project, vni))
            .or_else(|_| fence::project(project, vni));
        let path = down_link(&vxlan_name(vni), "vxlan", &owner(project));
        let filter = delete_table("inet", &bridge);
        let fence = install_table("bridge", &quarantine_table(vni), &rules);
        link.and(path).and(filter).and(fence).and(unwatch)
    }

    fn apply_policy_only(
        &mut self,
        intent: &ProjectIntent<'_>,
        topology: &ProjectSnapshot,
        overlay: &Overlay,
    ) -> Result<(), NetError> {
        let policy = intent.policy.expect("firewall command has a policy");
        let serving = intent
            .attachments
            .iter()
            .any(|request| request.admission.is_some());
        let installed = overlay
            .verify(topology, &self.underlay, false)
            .unwrap_or(false)
            && zone::namespace_matches(&overlay.bridge, intent.zone).unwrap_or(false);
        if !installed {
            if serving {
                return Err(self.fail_closed(
                    intent.project,
                    intent.vni,
                    kernel("previously active topology cannot be verified"),
                ));
            }
            return Err(NetError::Pending(
                "topology must be realized by its own command".into(),
            ));
        }
        let expected = policy_identity(policy)?;
        let ownership = self.ownership.as_ref();
        let underlay = &self.underlay;
        let verify_ports = |snapshot: &ProjectSnapshot| {
            if snapshot != topology
                || !overlay.verify(snapshot, underlay, false)?
                || !zone::namespace_matches(&overlay.bridge, intent.zone)?
            {
                return Err(kernel("firewall links are not verified for this snapshot"));
            }
            let taps = Self::verify_taps(ownership, &intent.attachments, overlay)?;
            let ports = overlay.firewall_ports(&taps)?;
            overlay.verify_members(&ports)?;
            Ok(ports)
        };
        let ports = verify_ports(topology)
            .map_err(|error| self.fail_closed(intent.project, intent.vni, error))?;
        if serving {
            let verified = (|| {
                let taps = intent
                    .attachments
                    .iter()
                    .map(|request| {
                        let key = request.attachment.key;
                        (key, ports.ifindices[&ports.taps[&key]])
                    })
                    .collect();
                let readiness = self.features.inspect(intent, &overlay.bridge)?;
                let gate = overlay.gate(intent, &taps, &ports, &readiness)?;
                Ok::<_, NetError>(
                    readiness.services
                        && table("bridge", &quarantine_table(intent.vni))?.is_none()
                        && verify_owned_gate(&overlay.bridge, &gate)?
                        && read_policy(intent.vni, intent.project)?.is_some(),
                )
            })();
            if !verified.unwrap_or(false) {
                return Err(self.fail_closed(
                    intent.project,
                    intent.vni,
                    kernel("previously active ports or firewall cannot be verified"),
                ));
            }
        }
        let topology_digest = policy_topology_digest(topology, &ports)?;
        let expected_batch = compile_firewall_with_ports(topology, policy, intent.zone, &ports)?;
        let owner_batch = policy::compile(topology, policy, intent.zone)?;
        let mut handle = LinuxProjectKernel {
            project: intent.project,
            vni: intent.vni,
            zone: intent.zone,
            pending: expected,
            topology_digest: &topology_digest,
            repair_closed: !serving,
            firewall: &self.firewall,
            policy_guard: intent.policy_guard,
            verify_ports: &verify_ports,
            expected_batch,
            owner_batch: Some(owner_batch),
        };
        if handle.active_policy()? != Some(expected)
            || !has_policy_topology(intent.vni, &topology_digest)?
        {
            check_guard(intent.policy_guard)?;
            if let Err(error) = self.features.apply_policy(&mut handle, topology, policy) {
                if matches!(error, NetError::Quarantined(_))
                    || (serving
                        && (!matches!(handle.active_policy(), Ok(Some(_)))
                            || !handle
                                .firewall_ports(topology)
                                .is_ok_and(|current| current == ports)))
                {
                    return Err(self.fail_closed(intent.project, intent.vni, error));
                }
                return Err(error);
            }
            if !handle
                .active_policy()
                .is_ok_and(|policy| policy == Some(expected))
                || !handle
                    .firewall_ports(topology)
                    .is_ok_and(|current| current == ports)
            {
                return Err(self.fail_closed(
                    intent.project,
                    intent.vni,
                    kernel("policy compiler did not commit the complete generation"),
                ));
            }
        }
        Ok(())
    }

    fn quarantine_path(
        &self,
        topology: &ProjectSnapshot,
        error: &NetError,
    ) -> Result<(), NetError> {
        self.health.set(&topology.project, false);
        tracing::warn!(project = %topology.project, node = %topology.target.node, %error, "Overlay path quarantined");
        let vni = topology.vni;
        let down = down_link(&vxlan_name(vni), "vxlan", &owner(&topology.project));
        let filter = delete_table("inet", &bridge_name(vni));
        down.and(filter)
    }

    fn restore_path(
        &self,
        intent: &ProjectIntent<'_>,
        topology: &ProjectSnapshot,
        overlay: &Overlay,
        filter: &str,
        floor: &FloorGuard<'_>,
    ) -> Result<(), NetError> {
        let result = (|| {
            if overlay.verify(topology, &self.underlay, true)?
                && verify_table("inet", &overlay.bridge, filter)?
            {
                return Ok(());
            }
            self.health.set(intent.project, false);
            // Publish the source filter before re-opening the VXLAN device.
            check_guard(intent.commit_guard)?;
            install_table("inet", &overlay.bridge, filter)?;
            check_guard(intent.commit_guard)?;
            floor.while_verified(|| {
                run(Tool::Ip, &args!["link", "set", "dev", &overlay.vxlan, "up"])
            })?;
            if !overlay.verify(topology, &self.underlay, true)?
                || !verify_table("inet", &overlay.bridge, filter)?
            {
                return Err(kernel(
                    "restored VXLAN or receive filter could not be verified",
                ));
            }
            Ok(())
        })();
        if let Err(error) = result {
            self.quarantine_path(topology, &error)?;
            return Err(error);
        }
        if table("bridge", &quarantine_table(intent.vni))?.is_none() {
            floor.while_verified(|| {
                self.health.set(intent.project, true);
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Readiness is bounded by the local link and the configured path MTU.
    /// Every remote path is probed independently when installing its project.
    pub fn local_mtu(underlay: &Underlay) -> Result<u32, NetError> {
        underlay.validate()?;
        let link = json_command(
            Tool::Ip,
            &args!["-j", "address", "show", "dev", &underlay.interface],
        )?;
        let address = underlay.endpoint.to_string();
        let link = link
            .as_array()
            .and_then(|links| links.first())
            .filter(|link| {
                has_flag(link, "UP")
                    && link["addr_info"].as_array().is_some_and(|addresses| {
                        addresses
                            .iter()
                            .any(|item| item["family"] == "inet" && item["local"] == address)
                    })
            })
            .ok_or_else(|| kernel("underlay is down or endpoint is absent"))?;
        Ok(number(&link["mtu"])?.min(underlay.path_mtu))
    }

    fn verify_paths(&self, topology: &ProjectSnapshot, probe: bool) -> Result<(), NetError> {
        let local = topology
            .endpoints
            .iter()
            .find(|endpoint| endpoint.session == topology.target);
        let mtu = topology.mtu + ENCAPSULATION_BYTES;
        if local.is_none_or(|endpoint| endpoint.ip != self.underlay.endpoint)
            || Self::local_mtu(&self.underlay)? < mtu
        {
            return Err(kernel("local endpoint or underlay MTU is incompatible"));
        }
        let source = self.underlay.endpoint.to_string();
        for remote in topology
            .endpoints
            .iter()
            .filter(|endpoint| endpoint.ip != self.underlay.endpoint)
        {
            let peer = remote.ip.to_string();
            if link(&topology.endpoint_ingress_paths[&remote.ip])?
                .is_none_or(|link| !has_flag(&link, "UP"))
            {
                return Err(kernel("configured remote ingress path is down"));
            }
            let routes = json_command(
                Tool::Ip,
                &args!["-j", "-4", "route", "get", &peer, "from", &source],
            )?;
            let route = routes
                .as_array()
                .and_then(|routes| routes.first())
                .filter(|route| route["dev"] == self.underlay.interface)
                .ok_or_else(|| kernel("remote endpoint does not use the dedicated underlay"))?;
            let route_mtu = route["mtu"]
                .as_u64()
                .or_else(|| route["metrics"]["mtu"].as_u64());
            if route_mtu.is_some_and(|path_mtu| path_mtu < u64::from(mtu)) {
                return Err(kernel("remote endpoint route MTU is incompatible"));
            }
            if probe {
                run(
                    Tool::Ping,
                    &args![
                        "-4",
                        "-n",
                        "-M",
                        "do",
                        "-I",
                        &source,
                        "-c",
                        "1",
                        "-W",
                        "1",
                        "-s",
                        &(mtu - 28).to_string(),
                        &peer,
                    ],
                )?;
            }
        }
        Ok(())
    }

    fn overlay(&self, intent: &ProjectIntent<'_>) -> Result<Overlay, NetError> {
        let topology = intent
            .topology
            .ok_or_else(|| kernel("missing overlay topology"))?;
        Overlay::new(topology, self.underlay.endpoint)
    }

    fn verify_taps(
        ownership: &dyn TapOwnership,
        attachments: &[&crate::model::AttachVmNetworkRequest],
        overlay: &Overlay,
    ) -> Result<BTreeMap<AttachmentKey, u32>, NetError> {
        let mut taps = BTreeMap::new();
        for request in attachments {
            let attachment = &request.attachment;
            let name = overlay.tap(attachment.key);
            let tap = require_link(&name, "tun", &tap_owner(&overlay.owner, attachment.key))?;
            let index = number(&tap["ifindex"])?;
            if tap["master"] != overlay.bridge
                || !has_flag(&tap, "UP")
                || tap["mtu"] != overlay.mtu
                || !has_tenant_group(&tap)
                || tap["linkinfo"]["info_data"]["type"] != "tap"
                || !static_fdb(&name, attachment.mac)?
                || (request.admission.is_some()
                    && !ownership.owns(&attachment.vm, attachment.key, index)?)
            {
                return Err(kernel(
                    "TAP is incompatible or its VMM ownership cannot be verified",
                ));
            }
            taps.insert(attachment.key, index);
        }
        Ok(taps)
    }

    fn withdraw_attachment(
        &mut self,
        intent: &ProjectIntent<'_>,
        attachment: &Attachment,
    ) -> Result<(), NetError> {
        let owner = tap_owner(&owner(intent.project), attachment.key);
        let name = tap_name(intent.vni, attachment.key);
        let mut drift = None;
        for stale in fence::links()?
            .iter()
            .filter(|link| link["ifalias"] == owner && link["ifname"] != name)
        {
            let error = fence::down(stale, "tun", &owner)
                .err()
                .unwrap_or_else(|| kernel("cannot withdraw a renamed TAP"));
            drift.get_or_insert(error);
        }
        if let Some(error) = drift {
            return Err(error);
        }
        down_link(&name, "tun", &owner)?;
        self.features.withdraw(intent.project, attachment)?;
        delete_link(&tap_name(intent.vni, attachment.key), "tun", &owner)?;
        // Conntrack logs zero deletions with exit status 1. Match that result
        // explicitly so a failed netlink request never yields a proof.
        let zone = intent.zone.to_string();
        let address = attachment.ip.to_string();
        let bridge = bridge_name(intent.vni);
        for selector in ["--orig-src", "--orig-dst", "--reply-src", "--reply-dst"] {
            let mut args = args!["-D", "-f", "ipv4", "--zone", &zone].to_vec();
            args.extend([Argument::flag(selector), Argument::value(&address)]);
            let deleted = output(Tool::Conntrack, &args)?;
            verify_conntrack_deletion(&deleted)?;
            if namespace_exists(&bridge) {
                verify_conntrack_deletion(&output_in_namespace(&bridge, Tool::Conntrack, &args)?)?;
            }
        }
        Ok(())
    }
}

impl HostKernel for LinuxOverlay {
    fn path_health(&self) -> Option<PathHealth> {
        Some(self.path_health())
    }

    fn boot_id(&self) -> Result<String, NetError> {
        fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(kernel)
    }

    fn lock_host(&mut self) -> Result<(), NetError> {
        let host_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open("/run/lock/cloudverve-network.lock")
            .map_err(kernel)?;
        host_lock.try_lock().map_err(kernel)?;
        self.host_lock = Some(host_lock);
        Ok(())
    }

    fn mark_unready(&mut self) {
        self.health
            .0
            .lock()
            .expect("path health lock")
            .floor_unready = true;
    }

    fn fence_unjournaled(&mut self) -> Result<bool, NetError> {
        fence::unjournaled(&self.health)
    }

    fn install_base(&mut self, owned: &[(String, u32)]) -> Result<(), NetError> {
        let links = fence::startup_links(&self.health)?;
        self.floor.refresh_startup()?;
        delete_table("bridge", "cv_bridge_guard")?;
        for legacy in ["cv-bridge-admission", "cv-bridge-firewall"] {
            if table("bridge", legacy)?.is_some() {
                fence::fence_projects(&links)?;
                delete_table("bridge", legacy)?;
            }
        }
        install_table(
            "inet",
            UNDERLAY_TABLE,
            &underlay_base_rules(self.underlay.endpoint),
        )?;
        self.floor_worker = Some(FloorWorker::start(self.floor.clone())?);
        self.link_watch = Some(LinkWatch::start(self.health.clone()).or_else(|error| {
            fence::fence_projects(&links)?;
            Err(error)
        })?);
        fence::verify_startup_inventory(
            &self.health,
            || fence::fence_orphans(owned, &links),
            || fence::fence_projects(&links),
        )
    }

    fn finish_startup(&mut self) -> Result<(), NetError> {
        fence::remove_startup_gate().inspect_err(|_| self.health.set_inventory_ready(false))
    }

    fn prepare_zone(&mut self, reserved: &BTreeSet<u16>) -> Result<u16, NetError> {
        zone::prepare(reserved)
    }

    fn reset_zone(&mut self, project: &str, vni: u32, zone: u16) -> Result<(), NetError> {
        fence::project(project, vni)?;
        zone::flush(zone)
    }

    fn quarantine(&mut self, project: &str, vni: u32) -> Result<(), NetError> {
        self.close_project(project, vni)
    }

    fn withdraw(&mut self, intent: &ProjectIntent<'_>) -> Result<(), NetError> {
        if intent.withdrawals.is_empty() {
            return Ok(());
        }
        let bridge = bridge_name(intent.vni);
        let mut rules = String::from(
            "chain ingress { type filter hook prerouting priority -360; policy accept;\n",
        );
        for attachment in &intent.tombstones {
            let tap = tap_name(intent.vni, attachment.key);
            writeln!(
                rules,
                "iifname \"{tap}\" drop\nmeta ibrname \"{bridge}\" ip daddr {} drop",
                attachment.ip
            )
            .expect("string write");
        }
        rules.push_str(
            "}\nchain forward { type filter hook forward priority -360; policy accept;\n",
        );
        for attachment in &intent.tombstones {
            let tap = tap_name(intent.vni, attachment.key);
            writeln!(rules, "iifname \"{tap}\" drop\noifname \"{tap}\" drop")
                .expect("string write");
        }
        rules.push_str("}\n");
        check_guard(intent.commit_guard)?;
        install_table("bridge", &withdrawal_table(intent.vni), &rules)?;
        for attachment in &intent.withdrawals {
            check_guard(intent.commit_guard)?;
            self.link_watch()?
                .forget(intent.vni, Some(&tap_name(intent.vni, attachment.key)))?;
            self.withdraw_attachment(intent, attachment)?;
        }
        Ok(())
    }

    fn reconcile(&mut self, intent: &ProjectIntent<'_>) -> Result<(), NetError> {
        self.link_watch()?.sync()?;
        let Some(topology) = intent.topology else {
            check_guard(intent.commit_guard)?;
            self.quarantine(intent.project, intent.vni)?;
            fence::verify_bridge_name(intent.project, intent.vni)?;
            let bridge = bridge_name(intent.vni);
            self.features.reconcile(intent, &bridge)?;
            let owner = owner(intent.project);
            check_guard(intent.commit_guard)?;
            delete_link(&vxlan_name(intent.vni), "vxlan", &owner)?;
            delete_namespace(&bridge, &owner)?;
            delete_link(&service_name(intent.vni), "veth", &owner)?;
            delete_link(&bridge, "bridge", &owner)?;
            self.firewall.retire(intent.project, intent.vni)?;
            zone::flush(intent.zone)?;
            delete_table("bridge", &quarantine_table(intent.vni))?;
            delete_table("bridge", &withdrawal_table(intent.vni))?;
            self.health.set(intent.project, true);
            return Ok(());
        };
        let floor = self.floor.require()?;
        fence::verify_bridge_name(intent.project, intent.vni)
            .map_err(|error| self.fail_closed(intent.project, intent.vni, error))?;
        let overlay = self.overlay(intent)?;
        if intent.policy_guard.is_some() {
            return self.apply_policy_only(intent, topology, &overlay);
        }
        let path = self
            .verify_paths(topology, true)
            .and_then(|()| overlay.underlay_rules(topology));
        // The probe can block while the RPC's authoritative comparisons change.
        check_guard(intent.commit_guard)?;
        let previously_active: Vec<_> = intent
            .attachments
            .iter()
            .copied()
            .filter(|request| {
                request.admission.is_some() && Some(request.attachment.key) != intent.activating
            })
            .collect();
        let installed = overlay
            .verify(topology, &self.underlay, false)
            .unwrap_or(false)
            && zone::namespace_matches(&overlay.bridge, intent.zone).unwrap_or(false);
        if let Some(key) = intent.activating {
            let admission = intent
                .attachments
                .iter()
                .find(|request| request.attachment.key == key)
                .expect("pending activation has an attachment");
            let expected = intent.policy.map(policy_identity).transpose()?;
            let was_active = self.inspect(intent).is_ok_and(|state| {
                state.path_ready
                    && state.services_ready
                    && state.policy == expected
                    && state.active.contains(&key)
            });
            if !was_active {
                let mut staged_request = (*admission).clone();
                staged_request.admission = None;
                let mut staged_intent = intent.clone();
                *staged_intent
                    .attachments
                    .iter_mut()
                    .find(|request| request.attachment.key == key)
                    .expect("pending activation has an attachment") = &staged_request;
                let was_staged = self.inspect(&staged_intent).is_ok_and(|state| {
                    state.path_ready
                        && state.services_ready
                        && state.policy == expected
                        && state.staged.contains(&key)
                });
                if !was_staged || path.is_err() {
                    return Err(self.fail_closed(
                        intent.project,
                        intent.vni,
                        kernel("the staged TAP or its path was quarantined before activation"),
                    ));
                }
            }
        }
        if !previously_active.is_empty() {
            let result = (|| {
                if !installed
                    || !has_open_gate(&overlay.bridge, intent.vni, &previously_active)?
                    || read_policy(intent.vni, intent.project)?.is_none()
                {
                    return Err(kernel(
                        "previously active ports or firewall cannot be verified",
                    ));
                }
                Self::verify_taps(self.ownership.as_ref(), &previously_active, &overlay)?;
                Ok(())
            })();
            if let Err(error) = result {
                return Err(self.fail_closed(intent.project, intent.vni, error));
            }
        }
        if !installed {
            self.health.set(intent.project, false);
            check_guard(intent.commit_guard)?;
            self.close_project(intent.project, intent.vni)?;
            overlay.configure(
                topology,
                &self.underlay,
                intent.zone,
                intent.commit_guard,
                &floor,
            )?;
        }
        let restored = path.is_ok();
        match path {
            Ok(underlay) => self.restore_path(intent, topology, &overlay, &underlay, &floor)?,
            Err(error) => {
                check_guard(intent.commit_guard)?;
                self.quarantine_path(topology, &error)?;
            }
        }
        if let Some(policy) = intent.policy.filter(|_| {
            intent
                .attachments
                .iter()
                .any(|request| request.admission.is_some())
        }) {
            let expected = (policy.generation, policy.digest()?);
            if read_policy(intent.vni, intent.project).ok().flatten() != Some(expected)
                || !has_policy_topology(
                    intent.vni,
                    &policy_topology_digest(topology, &overlay.firewall_ports(&BTreeMap::new())?)?,
                )?
            {
                return Err(self.fail_closed(
                    intent.project,
                    intent.vni,
                    kernel("verified policy for this topology requires a firewall command"),
                ));
            }
        }

        let current = self.inspect(intent).unwrap_or_default();
        let active: BTreeSet<_> = intent
            .attachments
            .iter()
            .filter(|intent| intent.admission.is_some())
            .map(|intent| intent.attachment.key)
            .collect();
        if intent.withdrawals.is_empty()
            && current.local_ready
            && current.active == active
            && current.staged.len() == intent.attachments.len()
            && (active.is_empty() || current.services_ready)
        {
            return delete_table("bridge", &withdrawal_table(intent.vni));
        }
        for request in &intent.attachments {
            overlay.stage_tap(&request.attachment, &floor)?;
        }
        self.features.reconcile(intent, &overlay.bridge)?;
        let taps = Self::verify_taps(self.ownership.as_ref(), &intent.attachments, &overlay)?;
        let readiness = self.features.inspect(intent, &overlay.bridge)?;
        if !active.is_empty() && !readiness.services {
            return Err(kernel("attachment service bindings are unavailable"));
        }
        if !active.is_empty() {
            let expected = intent.policy.map(policy_identity).transpose()?;
            match read_policy(intent.vni, intent.project) {
                Ok(policy) if policy.is_some() && policy == expected => (),
                _ => {
                    return Err(self.fail_closed(
                        intent.project,
                        intent.vni,
                        kernel("verified forwarding policy is unavailable"),
                    ))
                }
            }
        }
        let ports = overlay.firewall_ports(&taps)?;
        overlay
            .verify_members(&ports)
            .map_err(|error| self.fail_closed(intent.project, intent.vni, error))?;
        let gate = overlay.gate(intent, &taps, &ports, &readiness)?;
        if let Some(check) = intent.activation_guard.or(intent.commit_guard) {
            check()?;
        }
        let activation = intent
            .activating
            .map(|key| {
                let request = intent
                    .attachments
                    .iter()
                    .find(|request| request.attachment.key == key)
                    .ok_or_else(|| kernel("missing pending TAP activation"))?;
                Ok::<_, NetError>(GateActivation {
                    request: (*request).clone(),
                    ifindex: taps[&key],
                    deadline: intent
                        .activation_deadline
                        .ok_or_else(|| kernel("missing TAP activation deadline"))?,
                })
            })
            .transpose()?;
        let admissions = gate_admissions(&intent.attachments, &taps)?;
        let written = self.firewall.gate(
            GateCandidate {
                project: intent.project.into(),
                vni: intent.vni,
                rules: gate.clone(),
                admissions,
                activation: activation.map(Box::new),
            },
            intent.activation_guard,
        );
        if let Err(error @ NetError::Quarantined(_)) = written {
            return Err(self.fail_closed(intent.project, intent.vni, error));
        }
        written?;
        if !verify_owned_gate(&overlay.bridge, &gate).unwrap_or(false) {
            return Err(self.fail_closed(
                intent.project,
                intent.vni,
                kernel("bridge gate could not be verified"),
            ));
        }
        self.link_watch()?
            .observe(intent.project, intent.vni, &ports)
            .map_err(|error| self.fail_closed(intent.project, intent.vni, error))?;
        let fence = quarantine_table(intent.vni);
        let fenced = table("bridge", &fence)?.is_some();
        if fenced {
            check_guard(intent.activation_guard.or(intent.commit_guard))?;
        }
        self.link_watch()?
            .while_observed(intent.vni, || {
                floor.while_verified(|| {
                    if fenced {
                        delete_table("bridge", &fence)?;
                    }
                    delete_table("bridge", &withdrawal_table(intent.vni))?;
                    if restored {
                        self.health.set(intent.project, true);
                    }
                    Ok(())
                })
            })
            .map_err(|error| self.fail_closed(intent.project, intent.vni, error))
    }

    fn inspect(&self, intent: &ProjectIntent<'_>) -> Result<KernelState, NetError> {
        self.link_watch()?.sync()?;
        fence::verify_bridge_name(intent.project, intent.vni)
            .map_err(|error| self.fail_closed(intent.project, intent.vni, error))?;
        let Some(topology) = intent.topology else {
            if link(&bridge_name(intent.vni))?.is_some()
                || link(&vxlan_name(intent.vni))?.is_some()
                || link(&service_name(intent.vni))?.is_some()
                || namespace_exists(&bridge_name(intent.vni))
                || table("inet", &bridge_name(intent.vni))?.is_some()
                || table("bridge", &bridge_name(intent.vni))?.is_some()
                || table("bridge", &policy_name(intent.vni))?.is_some()
                || table("bridge", &firewall_table(intent.project))?.is_some()
                || table("bridge", &withdrawal_table(intent.vni))?.is_some()
                || table("bridge", &quarantine_table(intent.vni))?.is_some()
                || table("inet", &format!("cv-vtep-{}", intent.project))?.is_some()
            {
                return Err(kernel("removed project paths remain"));
            }
            let readiness = self.features.inspect(intent, &bridge_name(intent.vni))?;
            return Ok(KernelState {
                gateway_withdrawals: readiness.gateway_withdrawals,
                ..KernelState::default()
            });
        };
        self.floor.require()?;
        let overlay = self.overlay(intent)?;
        let serving = intent
            .attachments
            .iter()
            .any(|request| request.admission.is_some());
        let policy = match read_policy(intent.vni, intent.project) {
            Ok(None) if serving => {
                return Err(self.fail_closed(
                    intent.project,
                    intent.vni,
                    kernel("forwarding policy missing"),
                ));
            }
            Ok(policy) => policy,
            Err(_) if !serving => None,
            Err(error) => return Err(self.fail_closed(intent.project, intent.vni, error)),
        };
        if !overlay
            .verify(topology, &self.underlay, false)
            .unwrap_or(false)
            || !zone::namespace_matches(&overlay.bridge, intent.zone).unwrap_or(false)
        {
            if serving {
                return Err(self.fail_closed(
                    intent.project,
                    intent.vni,
                    kernel("active overlay or conntrack zone differs"),
                ));
            }
            return Ok(KernelState::default());
        }
        let underlay = match self
            .verify_paths(topology, false)
            .and_then(|()| overlay.underlay_rules(topology))
        {
            Ok(underlay) => Some(underlay),
            Err(error) => {
                self.quarantine_path(topology, &error)?;
                None
            }
        };
        let taps = match Self::verify_taps(self.ownership.as_ref(), &intent.attachments, &overlay) {
            Err(error) if serving && intent.activating.is_none() => {
                return Err(self.fail_closed(intent.project, intent.vni, error));
            }
            result => result?,
        };
        let readiness = self.features.inspect(intent, &overlay.bridge)?;
        let ports = overlay.firewall_ports(&taps)?;
        // A staged TAP or a just-withdrawn TAP can make the desired inventory
        // temporarily differ. The protected gate still binds its live ports.
        let members_verified = overlay.verify_members(&ports).is_ok();
        let policy = if policy.is_some()
            && !has_policy_topology(intent.vni, &policy_topology_digest(topology, &ports)?)?
        {
            if serving {
                return Err(self.fail_closed(
                    intent.project,
                    intent.vni,
                    kernel("forwarding policy topology differs"),
                ));
            }
            None
        } else {
            policy
        };
        let gate = overlay.gate(intent, &taps, &ports, &readiness)?;
        let local_ready = members_verified
            && table("bridge", &quarantine_table(intent.vni))?.is_none()
            && verify_owned_gate(&overlay.bridge, &gate)?;
        let path_ready = if let Some(underlay) = underlay {
            local_ready
                && self.health.project_ready(intent.project)
                && overlay.verify(topology, &self.underlay, true)?
                && verify_table("inet", &overlay.bridge, &underlay)?
        } else {
            false
        };
        if local_ready {
            self.link_watch()?
                .observe(intent.project, intent.vni, &ports)
                .map_err(|error| self.fail_closed(intent.project, intent.vni, error))?;
        }
        if !path_ready && local_ready {
            self.health.set(intent.project, false);
        }
        let staged = if local_ready {
            taps.keys().copied().collect()
        } else {
            BTreeSet::new()
        };
        let active = if local_ready && readiness.services && policy.is_some() {
            intent
                .attachments
                .iter()
                .filter(|request| request.admission.is_some())
                .map(|request| request.attachment.key)
                .collect()
        } else {
            BTreeSet::new()
        };
        Ok(KernelState {
            path_ready,
            local_ready,
            services_ready: readiness.services,
            gateway_ready: readiness.gateway,
            gateway_withdrawals: readiness.gateway_withdrawals,
            staged,
            active,
            policy,
        })
    }

    fn withdrawn(
        &self,
        project: &str,
        vni: u32,
        attachment: AttachmentKey,
    ) -> Result<bool, NetError> {
        let alias = tap_owner(&owner(project), attachment);
        Ok(link(&tap_name(vni, attachment))?.is_none()
            && !fence::links()?.iter().any(|link| link["ifalias"] == alias)
            && self.features.withdrawn(project, attachment)?)
    }
}

fn verify_conntrack_deletion(deleted: &Output) -> Result<(), NetError> {
    let empty = deleted.status.code() == Some(1)
        && String::from_utf8_lossy(&deleted.stderr).contains("0 flow entries have been deleted");
    if deleted.status.success() || empty {
        Ok(())
    } else {
        Err(command_error(Tool::Conntrack, deleted))
    }
}

fn check_guard(guard: Option<&dyn Fn() -> Result<(), NetError>>) -> Result<(), NetError> {
    guard.map_or(Ok(()), |check| check())
}

fn withdrawal_table(vni: u32) -> String {
    format!("cv-withdraw-{vni:06x}")
}

fn quarantine_table(vni: u32) -> String {
    format!("cv-quarantine-{vni:06x}")
}

fn closed_gate(bridge: &str) -> String {
    format!(
        "chain ingress {{ type filter hook prerouting priority -350; policy accept;
                meta ibrname \"{bridge}\" drop
            }}
            chain forward {{ type filter hook forward priority -350; policy accept;
                meta ibrname \"{bridge}\" drop
                meta obrname \"{bridge}\" drop
            }}
            chain local_output {{ type filter hook output priority -350; policy accept;
                meta obrname \"{bridge}\" drop
            }}",
    )
}

fn policy_identity(policy: &FirewallSnapshot) -> Result<(u64, SnapshotDigest), NetError> {
    Ok((policy.generation, policy.digest()?))
}

fn has_open_gate(
    bridge: &str,
    vni: u32,
    active: &[&crate::model::AttachVmNetworkRequest],
) -> Result<bool, NetError> {
    let Some(gate) = policy_table("bridge", bridge)?.filter(owned) else {
        return Ok(false);
    };
    if table("bridge", &quarantine_table(vni))?.is_some() {
        return Ok(false);
    }
    let entries = &gate["nftables"];
    for request in active {
        let tap = tap_name(vni, request.attachment.key);
        let Some(link) = link(&tap)? else {
            return Ok(false);
        };
        if !has_flag(&link, "UP") {
            return Ok(false);
        }
        let index = number(&link["ifindex"])?;
        let present = entries.as_array().into_iter().flatten().any(|entry| {
            let rule = &entry["rule"];
            rule["chain"] == "forward_sources"
                && rule["expr"].as_array().is_some_and(|expr| {
                    expr.iter().any(|stmt| {
                        stmt["match"]["left"]["meta"]["key"] == "iifname"
                            && stmt["match"]["right"] == tap
                    }) && expr.iter().any(|stmt| {
                        stmt["match"]["left"]["meta"]["key"] == "iif"
                            && stmt["match"]["right"] == index
                    })
                })
        });
        if !present {
            return Ok(false);
        }
    }
    Ok(true)
}

struct LinuxProjectKernel<'a> {
    project: &'a str,
    topology_digest: &'a str,
    vni: u32,
    zone: u16,
    pending: (u64, SnapshotDigest),
    repair_closed: bool,
    firewall: &'a FirewallOwner,
    policy_guard: Option<&'a dyn Fn() -> Result<(), NetError>>,
    verify_ports: &'a dyn Fn(&ProjectSnapshot) -> Result<FirewallPorts, NetError>,
    expected_batch: KernelBatch,
    owner_batch: Option<KernelBatch>,
}

fn has_policy_topology(vni: u32, digest: &str) -> Result<bool, NetError> {
    Ok(table("bridge", &policy_name(vni))?
        .is_some_and(|value| policy_comment(&value, "topology") == Some(digest)))
}

impl ProjectKernel for LinuxProjectKernel<'_> {
    fn commit(&mut self, batch: KernelBatch) -> Result<(), NetError> {
        self.policy_guard
            .ok_or_else(|| NetError::Stale("firewall authorization is required".into()))?(
        )?;
        if batch != self.expected_batch {
            return Err(kernel(
                "submitted firewall differs from the trusted compiler output",
            ));
        }
        let batch = self
            .owner_batch
            .take()
            .ok_or_else(|| kernel("firewall already committed"))?;
        self.firewall.replace(Candidate {
            project: self.project.into(),
            vni: self.vni,
            topology_digest: self.topology_digest.into(),
            identity: self.pending,
            commands: batch.commands,
        })
    }

    fn active_policy(&self) -> Result<Option<(u64, SnapshotDigest)>, NetError> {
        match read_policy(self.vni, self.project) {
            Err(_) if self.repair_closed => Ok(None),
            result => result,
        }
    }

    fn conntrack_zone(&self) -> Result<u16, NetError> {
        Ok(self.zone)
    }

    fn firewall_ports(&self, topology: &ProjectSnapshot) -> Result<FirewallPorts, NetError> {
        (self.verify_ports)(topology)
    }
}

/// The only write path into the protected firewall tables. The owner accepts
/// full replacements and complete retirement, so no partial policy update can
/// leave a stamp in a surviving table.
pub(crate) fn commit_owned_firewall(
    candidate: Candidate,
    transact: impl Fn(Transaction) -> Result<(), NetError>,
) -> Result<(), NetError> {
    let Candidate {
        project,
        vni,
        topology_digest,
        identity,
        commands,
    } = candidate;
    validate_policy_names(&project, vni)?;
    bridge_floor()?;
    if topology_digest.len() != 64 || !topology_digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid("invalid firewall topology digest"));
    }
    let marker = policy_name(vni);
    let firewall = firewall_table(&project);
    let underlay = format!("cv-vtep-{project}");
    let (rules, mut objects) = policy_objects(commands, &firewall, &underlay)?;
    let has_vtep = objects.iter().any(|object| {
        object["add"]
            .as_object()
            .into_iter()
            .flatten()
            .any(|(_, object)| object["family"] == "inet")
    });

    let bridge = bridge_name(vni);
    objects.extend([
            json!({"add": {"chain": {
                "family": "bridge", "table": firewall, "name": POLICY_STAMP,
                "type": "filter", "hook": "forward", "prio": 50, "policy": "accept"
            }}}),
            json!({"add": {"rule": {
                "family": "bridge", "table": firewall, "chain": POLICY_STAMP,
                "expr": [
                    {"match": {"op": "==", "left": {"meta": {"key": "ibrname"}}, "right": bridge}},
                    {"match": {"op": "==", "left": {"meta": {"key": "obrname"}}, "right": bridge}},
                    {"match": {"op": "==", "left": {"&": [{"meta": {"key": "priority"}}, ADMITTED]}, "right": ADMITTED}},
                    {"mangle": {"key": {"meta": {"key": "mark"}}, "value": POLICY_PASS}}
                ]
            }}}),
    ]);
    let fingerprint =
        gate::reference_policy(vni, &firewall, &underlay, has_vtep, &objects, &transact)?;
    let mut batch = Vec::new();
    // Keep existing owner tables throughout the atomic replacement. New
    // protected tables are empty and carry no packet stamp until verified.
    for (family, name, wanted) in [
        ("bridge", &firewall, true),
        ("inet", &underlay, has_vtep),
        ("bridge", &marker, true),
    ] {
        let mut current = policy_table(family, name)?;
        if !wanted {
            if current.is_some() {
                batch.push(json!({"delete": {"table": {"family": family, "name": name}}}));
            }
            continue;
        }
        if current.as_ref().is_none_or(|current| !owned(current)) {
            let mut script = String::new();
            if current.is_some() {
                writeln!(script, "delete table {family} {name}").expect("string write");
            }
            writeln!(script, "add table {family} \"{name}\" {{ flags owner; }}")
                .expect("string write");
            transact(Transaction::Text(script))?;
            current = policy_table(family, name)?;
        }
        let current = current
            .filter(owned)
            .ok_or_else(|| kernel("the kernel did not lock the firewall table"))?;
        replace_owned_objects(&mut batch, &current, family, name)?;
    }
    batch.extend(objects);
    batch.extend([
        json!({"add": {"chain": {"family": "bridge", "table": marker, "name": "generation"}}}),
        json!({"add": {"chain": {"family": "bridge", "table": marker, "name": "topology"}}}),
        json!({"add": {"chain": {"family": "bridge", "table": marker, "name": "manifest"}}}),
        json!({"add": {"rule": {
            "family": "bridge", "table": marker, "chain": "topology",
            "expr": [{"return": null}], "comment": topology_digest,
        }}}),
        json!({"add": {"rule": {
            "family": "bridge", "table": marker, "chain": "generation",
            "expr": [{"return": null}],
            "comment": format!("{}:{}", identity.0, hex(&identity.1))
        }}}),
        json!({"add": {"rule": {
            "family": "bridge", "table": marker, "chain": "manifest",
            "expr": [{"return": null}], "comment": fingerprint,
        }}}),
    ]);
    bridge_floor()?;
    transact(Transaction::Json(batch))?;

    let verify = || {
        let policy = list_firewall(&project)?
            .ok_or_else(|| kernel("firewall table missing after commit"))?;
        let vtep = policy_table("inet", &underlay)?;
        let receipt = policy_table("bridge", &marker)?
            .ok_or_else(|| kernel("firewall receipt missing after commit"))?;
        verify_policy_objects(&policy, vtep.as_ref(), &rules, identity)?;
        check_policy_receipt(
            &receipt,
            &policy,
            vtep.as_ref(),
            &format!("{}:{}", identity.0, hex(&identity.1)),
        )
    };
    verify().map_err(|error| NetError::Quarantined(error.to_string()))
}

pub(crate) fn remove_owned_firewall(
    project: &str,
    vni: u32,
    transact: impl Fn(Transaction) -> Result<(), NetError>,
) -> Result<(), NetError> {
    let batch = policy_retirement(project, vni)?;
    if batch.is_empty() {
        return Ok(());
    }
    transact(Transaction::Json(batch))
}

pub(crate) fn commit_owned_gate(
    request: &GateCandidate,
    mut transact: impl FnMut(Transaction, Option<ActivationDeadline>) -> Result<(), NetError>,
) -> Result<(), NetError> {
    validate_policy_names(&request.project, request.vni)?;
    let bridge = bridge_name(request.vni);
    let previous = policy_table("bridge", &bridge)?.filter(owned);
    let expected_receipts = gate_receipts_from_rules(&request.rules);
    if expected_receipts != request.admissions {
        return Err(invalid("TAP rules and admission receipts differ"));
    }
    let retained = previous.as_ref().map_or_else(BTreeSet::new, gate_receipts);
    let deadline = new_gate_admission(request, &retained)?;
    let reference = gate::reference_gate(gate::Verifier::Owner, &request.rules)?;
    if previous.as_ref().map_or(Ok(false), |table| {
        owned_gate_matches(table, &request.rules, &reference)
    })? {
        return Ok(());
    }
    if let Some(activation) = &request.activation {
        let expected = (
            activation.request.policy_generation,
            activation.request.policy_digest,
        );
        if read_policy(request.vni, &request.project)? != Some(expected) {
            return Err(NetError::Pending(
                "queued TAP policy is no longer installed".into(),
            ));
        }
    }
    let script = table_script("bridge", &bridge, &request.rules, true)?;
    // Verify the persistent hooks before allowing this transaction to open a TAP.
    if !request.admissions.is_empty() {
        bridge_floor()?;
    }
    transact(Transaction::Text(script), deadline)?;
    let verified = policy_table("bridge", &bridge).and_then(|snapshot| {
        snapshot.map_or(Ok(false), |table| {
            owned_gate_matches(&table, &request.rules, &reference)
        })
    });
    if !verified.unwrap_or(false) {
        let close = transact(
            Transaction::Json(vec![json!({"delete": {
                "table": {"family": "bridge", "name": bridge}
            }})]),
            None,
        );
        let error = close.map_or_else(
            |error| {
                format!("owned bridge gate could not be verified and closing it failed: {error}")
            },
            |()| "owned bridge gate could not be verified".into(),
        );
        return Err(NetError::Quarantined(error));
    }
    Ok(())
}

fn new_gate_admission(
    request: &GateCandidate,
    retained: &BTreeSet<String>,
) -> Result<Option<ActivationDeadline>, NetError> {
    let mut added = request.admissions.difference(retained);
    let Some(new) = added.next() else {
        return Ok(None);
    };
    let activation = request
        .activation
        .as_ref()
        .ok_or_else(|| invalid("new TAP forwarding requires live admission"))?;
    let attach = &activation.request;
    let admission = attach
        .admission
        .as_ref()
        .ok_or_else(|| invalid("queued TAP admission is missing"))?;
    if added.next().is_some()
        || attach.project != request.project
        || admission.project != request.project
        || admission.attachment != attach.attachment.key
        || admission.session.node != attach.attachment.node
        || admission.intent_revision != attach.attachment.intent_revision
        || admission.topology_revision != attach.topology_revision
        || admission.policy_generation != attach.policy_generation
        || admission.policy_digest != attach.policy_digest
        || new != &tap_admission_receipt(attach, activation.ifindex)?
    {
        return Err(invalid(
            "queued TAP admission differs from the forwarding gate",
        ));
    }
    Ok(Some(activation.deadline))
}

fn tap_admission_receipt(
    request: &AttachVmNetworkRequest,
    ifindex: u32,
) -> Result<String, NetError> {
    Ok(hex(&crate::journal::digest(&(request, ifindex))?))
}

fn gate_admissions(
    attachments: &[&AttachVmNetworkRequest],
    taps: &BTreeMap<AttachmentKey, u32>,
) -> Result<BTreeSet<String>, NetError> {
    attachments
        .iter()
        .filter(|request| request.admission.is_some())
        .map(|request| tap_admission_receipt(request, taps[&request.attachment.key]))
        .collect()
}

fn gate_receipts(table: &Value) -> BTreeSet<String> {
    policy_entries(table)
        .filter_map(|entry| {
            entry["chain"]["name"]
                .as_str()?
                .strip_prefix(ADMISSION_CHAIN_PREFIX)
                .map(str::to_owned)
        })
        .collect()
}

fn gate_receipts_from_rules(rules: &str) -> BTreeSet<String> {
    rules
        .lines()
        .filter_map(|line| {
            line.trim()
                .strip_prefix("chain ")?
                .strip_prefix(ADMISSION_CHAIN_PREFIX)?
                .strip_suffix(" {")
                .map(str::to_owned)
        })
        .collect()
}

fn policy_retirement(project: &str, vni: u32) -> Result<Vec<Value>, NetError> {
    validate_policy_names(project, vni)?;
    let mut batch = Vec::new();
    // The bridge stamp and every policy table retire in one kernel batch.
    for (family, name) in [
        ("bridge", format!("cv-fw-{project}")),
        ("inet", format!("cv-vtep-{project}")),
        ("bridge", policy_name(vni)),
        ("bridge", bridge_name(vni)),
    ] {
        if table(family, &name)?.is_some() {
            batch.push(json!({"delete": {"table": {"family": family, "name": name}}}));
        }
    }
    Ok(batch)
}

fn validate_policy_names(project: &str, vni: u32) -> Result<(), NetError> {
    if !valid_project_id(project) || !(1..=0xff_ffff).contains(&vni) {
        return Err(invalid("invalid firewall project or VNI"));
    }
    Ok(())
}

fn replace_owned_objects(
    batch: &mut Vec<Value>,
    current: &Value,
    family: &str,
    name: &str,
) -> Result<(), NetError> {
    batch.push(json!({"flush":{"table":{"family":family,"name":name}}}));
    // Remove sets and maps before their referenced chains. The complete
    // replacement and the loss of the old stamp are one transaction.
    for kind in ["set", "map", "chain"] {
        for object in policy_entries(current).filter_map(|entry| entry.get(kind)) {
            let object = object["name"]
                .as_str()
                .ok_or_else(|| kernel("unnamed owned firewall object"))?;
            batch.push(json!({"delete":{(kind):{"family":family,"table":name,"name":object}}}));
        }
    }
    Ok(())
}

fn policy_table(family: &str, name: &str) -> Result<Option<Value>, NetError> {
    let Some(mut snapshot) = table(family, name)? else {
        return Ok(None);
    };
    // Older libnftables JSON printers omit flags. The textual listing still
    // reports the kernel's owner flag and can distinguish persistent tables.
    if policy_entries(&snapshot).any(|entry| {
        entry
            .get("table")
            .is_some_and(|table| table.get("flags").is_none())
    }) {
        let text = run(Tool::Nft, &args!["-s", "list", "table", family, name])?;
        if String::from_utf8_lossy(&text)
            .lines()
            .nth(1)
            .is_some_and(|line| line.trim().trim_end_matches(';') == "flags owner")
        {
            let entries = snapshot["nftables"]
                .as_array_mut()
                .ok_or_else(|| kernel("invalid firewall table listing"))?;
            let table = entries
                .iter_mut()
                .find_map(|entry| entry.get_mut("table"))
                .ok_or_else(|| kernel("missing firewall table object"))?;
            table["flags"] = json!(["owner"]);
        }
    }
    Ok(Some(snapshot))
}

fn owned(table: &Value) -> bool {
    // Persist would leave a live, externally mutable table when the owner dies.
    policy_entries(table).any(|entry| entry["table"]["flags"] == json!(["owner"]))
}

type PolicyRules = BTreeMap<(String, String), usize>;

fn policy_objects(
    commands: Vec<Value>,
    firewall: &str,
    underlay: &str,
) -> Result<(PolicyRules, Vec<Value>), NetError> {
    let mut rules = BTreeMap::new();
    let mut objects = Vec::new();
    for command in commands {
        let (verb, body) = command
            .as_object()
            .filter(|object| object.len() == 1)
            .and_then(|object| object.iter().next())
            .ok_or_else(|| invalid("invalid firewall batch command"))?;
        let (kind, object) = body
            .as_object()
            .filter(|object| object.len() == 1)
            .and_then(|object| object.iter().next())
            .ok_or_else(|| invalid("invalid firewall batch object"))?;
        let name = if kind == "table" {
            &object["name"]
        } else {
            &object["table"]
        };
        let table = name
            .as_str()
            .ok_or_else(|| invalid("missing firewall table name"))?;
        if !matches!((object["family"].as_str(), table),
            (Some("bridge"), name) if name == firewall)
            && !matches!((object["family"].as_str(), table),
            (Some("inet"), name) if name == underlay)
        {
            return Err(invalid("firewall batch refers to a foreign table"));
        }
        if kind == "table" && matches!(verb.as_str(), "add" | "delete") {
            continue;
        }
        if verb != "add"
            || !matches!(kind.as_str(), "chain" | "rule" | "set" | "map" | "element")
            || object["name"] == POLICY_STAMP
            || object["chain"] == POLICY_STAMP
            || mutable_policy_object(object)
        {
            return Err(invalid(
                "firewall batch must describe a complete immutable policy",
            ));
        }
        if kind == "rule" {
            let chain = object["chain"]
                .as_str()
                .ok_or_else(|| invalid("missing firewall rule chain"))?;
            *rules.entry((table.into(), chain.into())).or_default() += 1;
        }
        objects.push(command);
    }
    if !rules.contains_key(&(firewall.into(), "forward".into())) {
        return Err(invalid("firewall batch has no forwarding rules"));
    }
    Ok((rules, objects))
}

fn mutable_policy_object(value: &Value) -> bool {
    match value {
        Value::Object(fields) => fields.iter().any(|(key, value)| {
            matches!(
                key.as_str(),
                "timeout" | "expires" | "update" | "delete" | "add"
            ) || (key == "flags"
                && value.as_array().is_some_and(|flags| {
                    flags
                        .iter()
                        .any(|flag| matches!(flag.as_str(), Some("dynamic" | "timeout")))
                }))
                || mutable_policy_object(value)
        }),
        Value::Array(values) => values.iter().any(mutable_policy_object),
        _ => false,
    }
}

fn verify_policy_objects(
    policy: &Value,
    vtep: Option<&Value>,
    expected: &PolicyRules,
    identity: (u64, SnapshotDigest),
) -> Result<(), NetError> {
    let mut rules = BTreeMap::new();
    for rule in [Some(policy), vtep]
        .into_iter()
        .flatten()
        .flat_map(policy_entries)
        .filter_map(|entry| entry.get("rule"))
    {
        if let (Some(table), Some(chain)) = (rule["table"].as_str(), rule["chain"].as_str()) {
            if chain == POLICY_STAMP {
                continue;
            }
            *rules.entry((table.into(), chain.into())).or_default() += 1;
        }
    }
    let identity = format!("cv-policy:{}:{}", identity.0, hex(&identity.1));
    let has_forward = policy_entries(policy).any(|entry| {
        entry["chain"]["name"] == "forward"
            && entry["chain"]["hook"] == "forward"
            && entry["chain"]["prio"]
                .as_i64()
                .is_some_and(|priority| (-349..40).contains(&priority))
    });
    if &rules != expected
        || !has_forward
        || policy_comment(policy, "policy-identity") != Some(&identity)
    {
        return Err(kernel(
            "firewall readback does not match the complete submitted generation",
        ));
    }
    Ok(())
}

fn policy_entries(table: &Value) -> impl Iterator<Item = &Value> {
    table["nftables"].as_array().into_iter().flatten()
}

fn policy_comment<'a>(table: &'a Value, chain: &str) -> Option<&'a str> {
    let mut matches = policy_entries(table).filter(|item| item["rule"]["chain"] == chain);
    let comment = matches.next()?["rule"]["comment"].as_str()?;
    matches.next().is_none().then_some(comment)
}

fn read_policy(vni: u32, project: &str) -> Result<Option<(u64, SnapshotDigest)>, NetError> {
    let Some(marker) = policy_table("bridge", &policy_name(vni))? else {
        return Ok(None);
    };
    let comment = policy_comment(&marker, "generation")
        .ok_or_else(|| kernel("policy generation marker is missing"))?;
    let (generation, digest) = comment
        .split_once(':')
        .ok_or_else(|| kernel("invalid policy marker"))?;
    let generation = generation.parse().map_err(kernel)?;
    let mut decoded = [0; 32];
    if digest.len() != 64 || !digest.is_ascii() {
        return Err(kernel("invalid policy marker digest"));
    }
    for (byte, digits) in decoded.iter_mut().zip(digest.as_bytes().chunks_exact(2)) {
        *byte =
            u8::from_str_radix(std::str::from_utf8(digits).map_err(kernel)?, 16).map_err(kernel)?;
    }
    let policy =
        list_firewall(project)?.ok_or_else(|| kernel("installed firewall table is missing"))?;
    let vtep = policy_table("inet", &format!("cv-vtep-{project}"))?;
    check_policy_receipt(&marker, &policy, vtep.as_ref(), comment)?;
    Ok(Some((generation, decoded)))
}

fn check_policy_receipt(
    marker: &Value,
    policy: &Value,
    vtep: Option<&Value>,
    generation: &str,
) -> Result<(), NetError> {
    if !owned(marker) || !owned(policy) || vtep.is_some_and(|vtep| !owned(vtep)) {
        return Err(kernel(
            "installed firewall tables are mutable outside their owner",
        ));
    }
    let mut hooks = policy_entries(policy).filter(|entry| entry["chain"]["name"] == POLICY_STAMP);
    let mut stamps = policy_entries(policy).filter(|entry| entry["rule"]["chain"] == POLICY_STAMP);
    let hook = hooks
        .next()
        .ok_or_else(|| kernel("verified forwarding hook is missing"))?;
    if hooks.next().is_some()
        || stamps.next().is_none()
        || stamps.next().is_some()
        || hook["chain"]["hook"] != "forward"
        || hook["chain"]["prio"] != 50
        || hook["chain"]["type"] != "filter"
        || hook["chain"]["policy"] != "accept"
        || policy_comment(marker, "generation") != Some(generation)
        || policy_comment(policy, "policy-identity")
            != Some(format!("cv-policy:{generation}").as_str())
        || policy_comment(marker, "manifest")
            != Some(gate::policy_fingerprint(policy, vtep)?.as_str())
    {
        return Err(kernel(
            "installed firewall differs from its verified generation",
        ));
    }
    Ok(())
}

fn list_firewall(project: &str) -> Result<Option<Value>, NetError> {
    policy_table("bridge", &firewall_table(project))
}

fn policy_topology_digest(
    topology: &ProjectSnapshot,
    ports: &FirewallPorts,
) -> Result<String, NetError> {
    let mut topology = topology.clone();
    topology.target.generation = 0;
    for endpoint in &mut topology.endpoints {
        endpoint.session.generation = 0;
    }
    let indices = [&ports.bridge, &ports.vxlan, &ports.service].map(|name| ports.ifindices[name]);
    Ok(hex(&crate::journal::digest(&(
        topology,
        indices,
        "conntrack-admission",
    ))?))
}

struct Overlay {
    vni: u32,
    mtu: u32,
    bridge: String,
    vxlan: String,
    service: String,
    local_mac: [u8; 6],
    local_ip: Ipv4Addr,
    owner: String,
}

impl Overlay {
    fn new(topology: &ProjectSnapshot, local_ip: Ipv4Addr) -> Result<Self, NetError> {
        let endpoint = topology
            .endpoints
            .iter()
            .find(|endpoint| endpoint.session == topology.target && endpoint.ip == local_ip)
            .ok_or_else(|| invalid("missing local endpoint"))?;
        let vni = topology.vni;
        Ok(Self {
            vni,
            mtu: topology.mtu,
            bridge: bridge_name(vni),
            vxlan: vxlan_name(vni),
            service: service_name(vni),
            local_mac: endpoint.gateway_mac,
            local_ip,
            owner: owner(&topology.project),
        })
    }

    fn tap(&self, key: AttachmentKey) -> String {
        tap_name(self.vni, key)
    }

    fn firewall_ports(
        &self,
        taps: &BTreeMap<AttachmentKey, u32>,
    ) -> Result<FirewallPorts, NetError> {
        let mut ifindices = BTreeMap::new();
        for (name, kind) in [
            (&self.bridge, "bridge"),
            (&self.vxlan, "vxlan"),
            (&self.service, "veth"),
        ] {
            let link = require_link(name, kind, &self.owner)?;
            verify_tenant_link(&link, kind, &self.owner)?;
            ifindices.insert(name.clone(), number(&link["ifindex"])?);
        }
        let taps = taps
            .iter()
            .map(|(&key, &index)| {
                let name = self.tap(key);
                ifindices.insert(name.clone(), index);
                (key, name)
            })
            .collect();
        Ok(FirewallPorts {
            bridge: self.bridge.clone(),
            vxlan: self.vxlan.clone(),
            service: self.service.clone(),
            taps,
            ifindices,
            blocked_egress: Vec::new(),
        })
    }

    fn verify_members(&self, ports: &FirewallPorts) -> Result<(), NetError> {
        self.verify_members_in(ports, &fence::links()?)
    }

    fn verify_members_in(&self, ports: &FirewallPorts, links: &[Value]) -> Result<(), NetError> {
        let mut expected = ports.ifindices.clone();
        let bridge_index = expected.remove(&self.bridge);
        let tap_owners: BTreeMap<_, _> = ports
            .taps
            .iter()
            .map(|(&key, name)| (name.as_str(), tap_owner(&self.owner, key)))
            .collect();
        let mut found = false;
        for link in links {
            if link["ifname"] == self.bridge {
                verify_link(link, "bridge", &self.owner)?;
                found = has_tenant_group(link) && Some(number(&link["ifindex"])?) == bridge_index;
            }
            if link["master"] == self.bridge {
                let name = link["ifname"]
                    .as_str()
                    .ok_or_else(|| kernel("unnamed bridge port"))?;
                if !has_tenant_group(link)
                    || expected.remove(name) != Some(number(&link["ifindex"])?)
                {
                    return Err(kernel("unexpected bridge port identity"));
                }
                if name == self.vxlan {
                    verify_link(link, "vxlan", &self.owner)?;
                } else if name == self.service {
                    verify_link(link, "veth", &self.owner)?;
                } else if let Some(alias) = tap_owners.get(name) {
                    verify_link(link, "tun", alias)?;
                    if link["linkinfo"]["info_data"]["type"] != "tap" {
                        return Err(kernel("unexpected bridge port type"));
                    }
                } else {
                    return Err(kernel("unexpected bridge port name"));
                }
            }
        }
        if !found || !expected.is_empty() {
            return Err(kernel("bridge membership could not be verified"));
        }
        Ok(())
    }

    fn configure(
        &self,
        topology: &ProjectSnapshot,
        underlay: &Underlay,
        zone: u16,
        guard: Option<&dyn Fn() -> Result<(), NetError>>,
        floor: &FloorGuard<'_>,
    ) -> Result<(), NetError> {
        check_guard(guard)?;
        self.link(
            &self.bridge,
            "bridge",
            &args!["type", "bridge", "stp_state", "0", "mcast_snooping", "0"],
        )?;
        check_guard(guard)?;
        run(
            Tool::Ip,
            &args![
                "link",
                "set",
                "dev",
                &self.bridge,
                "type",
                "bridge",
                "vlan_default_pvid",
                "0",
                "vlan_filtering",
                "1",
            ],
        )?;
        set_bridge_pvid(&self.bridge, "self")?;
        check_guard(guard)?;
        self.link(
            &self.vxlan,
            "vxlan",
            &args![
                "type",
                "vxlan",
                "id",
                &self.vni.to_string(),
                "local",
                &self.local_ip.to_string(),
                "dev",
                &underlay.interface,
                "dstport",
                VXLAN_PORT,
                "nolearning",
                "df",
                "set",
            ],
        )?;
        if !namespace_exists(&self.bridge) {
            run(Tool::Ip, &args!["netns", "add", &self.bridge])?;
        }
        if link(&self.service)?.is_none() {
            let group = TENANT_DEVICE_GROUP.to_string();
            run(
                Tool::Ip,
                &args![
                    "link",
                    "add",
                    "name",
                    &self.service,
                    "alias",
                    &self.owner,
                    "group",
                    &group,
                    "type",
                    "veth",
                    "peer",
                    "name",
                    "tenant",
                    "netns",
                    &self.bridge,
                ],
            )?;
            run(
                Tool::Ip,
                &args![
                    "-n",
                    &self.bridge,
                    "link",
                    "set",
                    "dev",
                    "tenant",
                    "alias",
                    &self.owner,
                    "group",
                    &group,
                ],
            )?;
        }
        require_link(&self.service, "veth", &self.owner)?;
        let peer = namespace_link(&self.bridge)?;
        verify_link(&peer, "veth", &self.owner)?;
        check_guard(guard)?;
        zone::install_namespace(&self.bridge, zone)?;
        run(
            Tool::Ip,
            &args![
                "-n",
                &self.bridge,
                "link",
                "set",
                "dev",
                "tenant",
                "address",
                &mac(self.local_mac),
                "mtu",
                &self.mtu.to_string(),
                "up",
            ],
        )?;
        self.port(&self.service, Some(floor))?;
        replace_static_fdb(&self.service, &mac(self.local_mac))?;
        // Keep the pre-decap source mark attached to one inner packet.
        // Aggregating inner flows could combine different sending endpoints.
        check_guard(guard)?;
        run(Tool::Ethtool, &args!["-K", &self.vxlan, "gro", "off"])?;
        self.port(&self.vxlan, None)?;
        self.configure_membership(topology, guard, &|args| run(Tool::Bridge, args).map(drop))?;
        floor.while_verified(|| {
            run(
                Tool::Ip,
                &args![
                    "link",
                    "set",
                    "dev",
                    &self.bridge,
                    "mtu",
                    &self.mtu.to_string(),
                    "up",
                ],
            )
        })?;
        Ok(())
    }

    fn configure_membership(
        &self,
        topology: &ProjectSnapshot,
        guard: Option<&dyn Fn() -> Result<(), NetError>>,
        write: &dyn Fn(&[Argument]) -> Result<(), NetError>,
    ) -> Result<(), NetError> {
        let write_fdb = |args: &[Argument]| {
            check_guard(guard)?;
            write(args)
        };
        write_fdb(&args![
            "fdb",
            "flush",
            "dev",
            &self.vxlan,
            "self",
            "permanent"
        ])?;
        write_fdb(&args![
            "fdb",
            "flush",
            "dev",
            &self.vxlan,
            "master",
            "static"
        ])?;
        let remote = self.remote_fdb(topology);
        for (address, endpoint) in remote {
            let address = mac(address);
            let verb = if address == "00:00:00:00:00:00" {
                "append"
            } else {
                "replace"
            };
            write_fdb(&args![
                "fdb",
                verb,
                &address,
                "dev",
                &self.vxlan,
                "dst",
                &endpoint.to_string(),
                "self",
                "permanent",
            ])?;
            if verb == "replace" {
                write_fdb(&args![
                    "fdb",
                    "replace",
                    &address,
                    "dev",
                    &self.vxlan,
                    "vlan",
                    &BRIDGE_PVID.to_string(),
                    "master",
                    "static",
                ])?;
            }
        }
        Ok(())
    }

    fn link(&self, name: &str, kind: &str, options: &[Argument]) -> Result<(), NetError> {
        if let Some(current) = link(name)? {
            return verify_tenant_link(&current, kind, &self.owner);
        }
        let group = TENANT_DEVICE_GROUP.to_string();
        let mut arguments = args![
            "link",
            "add",
            "name",
            name,
            "alias",
            &self.owner,
            "group",
            &group,
        ]
        .to_vec();
        arguments.extend_from_slice(options);
        run(Tool::Ip, &arguments)?;
        require_link(name, kind, &self.owner).map(drop)
    }

    fn port(&self, name: &str, floor: Option<&FloorGuard<'_>>) -> Result<(), NetError> {
        run(
            Tool::Ip,
            &args![
                "link",
                "set",
                "dev",
                name,
                "master",
                &self.bridge,
                "mtu",
                &self.mtu.to_string(),
            ],
        )?;
        set_bridge_pvid(name, "master")?;
        run(
            Tool::Bridge,
            &args![
                "link",
                "set",
                "dev",
                name,
                "learning",
                "off",
                "flood",
                "off",
                "mcast_flood",
                "off",
                "bcast_flood",
                "on",
                "hairpin",
                "off",
            ],
        )?;
        if let Some(floor) = floor {
            floor.while_verified(|| run(Tool::Ip, &args!["link", "set", "dev", name, "up"]))?;
        } else {
            run(Tool::Ip, &args!["link", "set", "dev", name, "down"])?;
        }
        Ok(())
    }

    fn stage_tap(&self, attachment: &Attachment, floor: &FloorGuard<'_>) -> Result<(), NetError> {
        let name = self.tap(attachment.key);
        let owner = tap_owner(&self.owner, attachment.key);
        if link(&name)?.is_none() {
            run(
                Tool::Ip,
                &args!["tuntap", "add", "dev", &name, "mode", "tap"],
            )?;
            run(
                Tool::Ip,
                &args![
                    "link",
                    "set",
                    "dev",
                    &name,
                    "alias",
                    &owner,
                    "group",
                    &TENANT_DEVICE_GROUP.to_string(),
                ],
            )?;
        }
        require_link(&name, "tun", &owner)?;
        self.port(&name, Some(floor))?;
        replace_static_fdb(&name, &mac(attachment.mac))
    }

    fn verify(
        &self,
        topology: &ProjectSnapshot,
        underlay: &Underlay,
        require_remote: bool,
    ) -> Result<bool, NetError> {
        let Some(bridge) = link(&self.bridge)? else {
            return Ok(false);
        };
        verify_tenant_link(&bridge, "bridge", &self.owner)?;
        let vxlan = require_link(&self.vxlan, "vxlan", &self.owner)?;
        let service = require_link(&self.service, "veth", &self.owner)?;
        for link in [&bridge, &service] {
            if link["mtu"] != self.mtu || !has_flag(link, "UP") {
                return Ok(false);
            }
        }
        let data = &vxlan["linkinfo"]["info_data"];
        let bridge_data = &bridge["linkinfo"]["info_data"];
        if bridge_data["vlan_filtering"] != 1
            || bridge_data["vlan_default_pvid"] != 0
            || !has_tenant_group(&vxlan)
            || !has_tenant_group(&service)
            || vxlan["mtu"] != self.mtu
            || (require_remote && !has_flag(&vxlan, "UP"))
            || vxlan["master"] != self.bridge
            || service["master"] != self.bridge
            || data["id"] != self.vni
            || data["local"] != self.local_ip.to_string()
            || data["port"] != 4789
            || data["learning"] != false
            || data["df"] != "set"
            || data["link"] != underlay.interface
            || data["external"] == true
            || !data["remote"].is_null()
            || !data["group"].is_null()
        {
            return Ok(false);
        }
        let peer = namespace_link(&self.bridge)?;
        verify_link(&peer, "veth", &self.owner)?;
        if peer["mtu"] != self.mtu
            || peer["address"] != mac(self.local_mac)
            || peer["link_index"] != service["ifindex"]
            || !has_flag(&peer, "UP")
        {
            return Ok(false);
        }
        let features = run(Tool::Ethtool, &args!["-k", &self.vxlan])?;
        let gro_disabled = String::from_utf8_lossy(&features).lines().any(|line| {
            let mut words = line.split_whitespace();
            words.next() == Some("generic-receive-offload:") && words.next() == Some("off")
        });
        if !gro_disabled || !static_fdb(&self.service, self.local_mac)? {
            return Ok(false);
        }
        let fdb = json_command(
            Tool::Bridge,
            &args!["-j", "fdb", "show", "dev", &self.vxlan],
        )?;
        let installed: BTreeSet<_> = fdb
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|entry| {
                Some((
                    entry["mac"].as_str()?.to_owned(),
                    entry["dst"].as_str()?.parse::<Ipv4Addr>().ok()?,
                ))
            })
            .collect();
        let expected = self
            .remote_fdb(topology)
            .into_iter()
            .map(|(address, endpoint)| (mac(address), endpoint))
            .collect();
        Ok(installed == expected)
    }

    fn remote_fdb(&self, topology: &ProjectSnapshot) -> BTreeSet<([u8; 6], Ipv4Addr)> {
        let mut entries = BTreeSet::new();
        for endpoint in &topology.endpoints {
            if endpoint.ip == self.local_ip {
                continue;
            }
            entries.insert(([0; 6], endpoint.ip));
            for attachment in &topology.attachments {
                if attachment.node == endpoint.session.node {
                    entries.insert((attachment.mac, endpoint.ip));
                }
            }
        }
        entries
    }

    fn underlay_rules(&self, topology: &ProjectSnapshot) -> Result<String, NetError> {
        let mut rules = String::from(
            "chain members { type filter hook prerouting priority -450; policy accept;\n",
        );
        for (source, path) in &topology.endpoint_ingress_paths {
            let ingress = link(path)?
                .filter(|link| link["ifname"] == path.as_str() && has_flag(link, "UP"))
                .ok_or_else(|| kernel("configured remote ingress path is unverified"))?;
            let index = number(&ingress["ifindex"])?;
            writeln!(rules, "iifname \"{path}\" meta iif {index} ip saddr {source} ip daddr {} udp dport {VXLAN_PORT} @th,64,8 0x08 @th,72,24 0 @th,96,32 {} meta mark set {} accept",
                self.local_ip, self.vni << 8, u32::from(*source)).expect("string write");
        }
        rules.push_str("}\n");
        Ok(rules)
    }

    fn gate(
        &self,
        intent: &ProjectIntent<'_>,
        taps: &BTreeMap<AttachmentKey, u32>,
        ports: &FirewallPorts,
        readiness: &FeatureReadiness,
    ) -> Result<String, NetError> {
        let topology = intent.topology.expect("overlay has topology");
        let bridge = &self.bridge;
        let active: Vec<_> = intent
            .attachments
            .iter()
            .filter(|request| request.admission.is_some())
            .map(|request| &request.attachment)
            .collect();
        let remote: Vec<_> = topology
            .attachments
            .iter()
            .filter(|nic| nic.node != topology.target.node)
            .collect();
        let port_rule = |direction: &str, name: &str| {
            format!("{direction}name \"{name}\" meta {direction} {} meta {direction}group {TENANT_DEVICE_GROUP}", ports.ifindices[name])
        };
        let ingress = |name: &str| port_rule("iif", name);
        let egress = |name: &str| port_rule("oif", name);
        let active_ports: Vec<_> = active
            .iter()
            .map(|nic| self.tap(nic.key))
            .chain([self.vxlan.clone(), self.service.clone()])
            .collect();
        let input = format!("meta ibrname \"{bridge}\" meta ibrpvid {BRIDGE_PVID}");
        let output = format!("meta obrname \"{bridge}\"");
        let mut ingress_rules = String::new();
        let mut inputs = String::new();
        let mut outputs = String::new();
        for name in &active_ports {
            let from = ingress(name);
            let to = egress(name);
            writeln!(ingress_rules, "{input} {from} jump sources").expect("string write");
            writeln!(inputs, "{from} return").expect("string write");
            writeln!(outputs, "{to} return").expect("string write");
        }
        let mut rules = format!(
            "chain ingress {{ type filter hook prerouting priority -350; policy accept;
                {ingress_rules}
                meta ibrname \"{bridge}\" drop
            }}
            chain zone {{ type filter hook prerouting priority -300; policy accept;
                {input} ether type ip ct zone set {}
            }}
            chain forward {{ type filter hook forward priority -350; policy accept;
                {input} {output} jump admitted_ports
                meta ibrname \"{bridge}\" drop
                {output} drop
            }}
            chain local_input {{ type filter hook input priority -350; policy accept;
                meta ibrname \"{bridge}\" drop
            }}
            chain local_output {{ type filter hook output priority -350; policy accept;
                meta obrname \"{bridge}\" drop
            }}
            chain admitted_ports {{
                jump ingress_ports
                jump egress_ports
                jump forward_sources
                jump destinations
                meta priority set meta priority | {ADMITTED:#x} accept
            }}
            chain ingress_ports {{
                {inputs}
                drop
            }}
            chain egress_ports {{
                {outputs}
                drop
            }}
            chain sources {{\n",
            intent.zone
        );
        let active_keys: BTreeSet<_> = active.iter().map(|nic| nic.key).collect();
        for nic in topology
            .attachments
            .iter()
            .filter(|nic| nic.node == topology.target.node && !active_keys.contains(&nic.key))
        {
            writeln!(rules, "ip daddr {} drop", nic.ip).expect("string write");
        }
        for nic in &active {
            let port = self.tap(nic.key);
            let source = format!("{} ether saddr {}", ingress(&port), mac(nic.mac));
            writeln!(rules, "{source} ip saddr {} accept", nic.ip).expect("string write");
            for target in active
                .iter()
                .chain(&remote)
                .filter(|peer| peer.network == nic.network)
                .map(|peer| peer.ip)
                .chain(
                    topology
                        .networks
                        .iter()
                        .filter(|network| network.name == nic.network)
                        .map(|network| network.gateway),
                )
                .chain(std::iter::once(topology.metadata_ip))
            {
                arp_source(&mut rules, &source, nic, target);
            }
            writeln!(rules, "{source} arp operation request arp saddr ether {} arp saddr ip 0.0.0.0 arp daddr ip {} ether daddr ff:ff:ff:ff:ff:ff accept",
                mac(nic.mac), nic.ip).expect("string write");
        }
        for nic in &remote {
            let endpoint = topology
                .endpoints
                .iter()
                .find(|endpoint| endpoint.session.node == nic.node)
                .expect("validated membership");
            let source = format!(
                "iifname \"{}\" meta mark {} ether saddr {}",
                self.vxlan,
                u32::from(endpoint.ip),
                mac(nic.mac)
            );
            writeln!(
                rules,
                "{source} ip saddr {} ip daddr != {} accept",
                nic.ip, topology.metadata_ip
            )
            .expect("string write");
            for peer in active.iter().filter(|peer| peer.network == nic.network) {
                arp_source(&mut rules, &source, nic, peer.ip);
            }
            writeln!(
                rules,
                "iifname \"{}\" meta mark {} ether saddr {} ip saddr {} ip daddr != {} accept",
                self.vxlan,
                u32::from(endpoint.ip),
                mac(endpoint.gateway_mac),
                nic.ip,
                topology.metadata_ip
            )
            .expect("string write");
        }
        let service_source = format!(
            "iifname \"{}\" ether saddr {}",
            self.service,
            mac(self.local_mac)
        );
        for nic in &active {
            if readiness.services {
                writeln!(
                    rules,
                    "{service_source} ip saddr {} ip daddr {} tcp sport {{ 53, 80 }} accept",
                    topology.metadata_ip, nic.ip
                )
                .expect("string write");
                writeln!(
                    rules,
                    "{service_source} ip saddr {} ip daddr {} udp sport 53 accept",
                    topology.metadata_ip, nic.ip
                )
                .expect("string write");
                service_arp(
                    &mut rules,
                    &service_source,
                    self.local_mac,
                    topology.metadata_ip,
                    nic.ip,
                );
            }
            if readiness.gateway {
                writeln!(rules, "{service_source} ip daddr {} accept", nic.ip)
                    .expect("string write");
                let gateway = topology
                    .networks
                    .iter()
                    .find(|network| network.name == nic.network)
                    .expect("validated network")
                    .gateway;
                service_arp(&mut rules, &service_source, self.local_mac, gateway, nic.ip);
            }
        }
        if readiness.gateway {
            for nic in &remote {
                // Remote guests only receive explicitly addressed routed traffic
                // with a source owned by this project's local live attachments.
                for local in &active {
                    writeln!(
                        rules,
                        "{service_source} ip saddr {} ip daddr {} accept",
                        local.ip, nic.ip
                    )
                    .expect("string write");
                }
            }
        }
        rules.push_str("drop\n}\n");
        let (_, sources) = rules
            .rsplit_once("chain sources {\n")
            .expect("sources chain");
        let mut forward_sources = String::from("chain forward_sources {\n");
        forward_sources.push_str(&sources.replace(" accept", " return"));
        rules.push_str(&forward_sources);
        let destination_start = rules.len();
        rules.push_str("chain destinations {\n");
        for nic in &active {
            let port = self.tap(nic.key);
            let destination = format!(
                "oifname \"{port}\" meta oif {} ether daddr {}",
                taps[&nic.key],
                mac(nic.mac)
            );
            writeln!(rules, "{destination} ip daddr {} accept", nic.ip).expect("string write");
            writeln!(
                rules,
                "{destination} arp daddr ip {} arp daddr ether {} accept",
                nic.ip,
                mac(nic.mac)
            )
            .expect("string write");
            writeln!(rules, "oifname \"{port}\" meta oif {} ether daddr ff:ff:ff:ff:ff:ff arp operation request arp daddr ip {} accept",
                taps[&nic.key], nic.ip).expect("string write");
        }
        // No infrastructure-facing port is connected to the bridge. Its only
        // local L3 path is the separately verified project namespace port.
        for nic in &active {
            let ingress = format!(
                "iifname \"{}\" oifname \"{}\"",
                self.tap(nic.key),
                self.service
            );
            if readiness.services {
                writeln!(
                    rules,
                    "{ingress} ether daddr {} ip daddr {} tcp dport {{ 53, 80 }} accept",
                    mac(self.local_mac),
                    topology.metadata_ip
                )
                .expect("string write");
                writeln!(
                    rules,
                    "{ingress} ether daddr {} ip daddr {} udp dport 53 accept",
                    mac(self.local_mac),
                    topology.metadata_ip
                )
                .expect("string write");
                writeln!(
                    rules,
                    "{ingress} arp operation request arp daddr ip {} accept",
                    topology.metadata_ip
                )
                .expect("string write");
            }
            if readiness.gateway {
                let gateway = topology
                    .networks
                    .iter()
                    .find(|network| network.name == nic.network)
                    .expect("validated network")
                    .gateway;
                writeln!(
                    rules,
                    "{ingress} ether daddr {} ip daddr != {} accept",
                    mac(self.local_mac),
                    topology.metadata_ip
                )
                .expect("string write");
                writeln!(
                    rules,
                    "{ingress} arp operation request arp daddr ip {gateway} accept"
                )
                .expect("string write");
            }
        }
        for nic in &remote {
            writeln!(
                rules,
                "oifname \"{}\" ether daddr {} ip daddr {} accept",
                self.vxlan,
                mac(nic.mac),
                nic.ip
            )
            .expect("string write");
            writeln!(
                rules,
                "oifname \"{}\" ether daddr {} arp daddr ip {} arp daddr ether {} accept",
                self.vxlan,
                mac(nic.mac),
                nic.ip,
                mac(nic.mac)
            )
            .expect("string write");
            writeln!(rules, "oifname \"{}\" ether daddr ff:ff:ff:ff:ff:ff arp operation request arp daddr ip {} accept",
                self.vxlan, nic.ip).expect("string write");
        }
        rules.push_str("drop\n}\n");
        let destinations = rules[destination_start..].replace(" accept", " return");
        rules.truncate(destination_start);
        rules.push_str(&destinations);
        for receipt in gate_admissions(&intent.attachments, taps)? {
            writeln!(rules, "chain {ADMISSION_CHAIN_PREFIX}{receipt} {{\n}}")
                .expect("string write");
        }
        Ok(rules)
    }
}

fn arp_source(rules: &mut String, source: &str, nic: &Attachment, target: Ipv4Addr) {
    writeln!(rules, "{source} arp operation {{ request, reply }} arp saddr ether {} arp saddr ip {} arp daddr ip {target} accept",
        mac(nic.mac), nic.ip).expect("string write");
}

fn service_arp(
    rules: &mut String,
    source: &str,
    address: [u8; 6],
    ip: Ipv4Addr,
    destination: Ipv4Addr,
) {
    writeln!(rules, "{source} arp operation {{ request, reply }} arp saddr ether {} arp saddr ip {ip} arp daddr ip {destination} accept",
        mac(address)).expect("string write");
}

/// Names are stable across restarts and independent of the VMM's process ID.
pub fn tap_name(vni: u32, key: AttachmentKey) -> String {
    let mut digest = Sha256::new();
    digest.update(vni.to_be_bytes());
    digest.update(key.id.as_bytes());
    digest.update(key.generation.to_be_bytes());
    format!("cvt-{}", &hex(&digest.finalize()[..6])[..11])
}

pub(crate) fn bridge_name(vni: u32) -> String {
    format!("{TENANT_BRIDGE_PREFIX}{vni:06x}")
}

pub(crate) fn vxlan_name(vni: u32) -> String {
    format!("cvx-{vni:06x}")
}

pub(crate) fn service_name(vni: u32) -> String {
    format!("cvs-{vni:06x}")
}

fn policy_name(vni: u32) -> String {
    format!("cvp{vni:06x}")
}

fn owner(project: &str) -> String {
    format!("cloudverve:projects/{project}")
}

fn tap_owner(project_owner: &str, key: AttachmentKey) -> String {
    format!("{project_owner}/attachments/{}/{}", key.id, key.generation)
}

fn mac(address: [u8; 6]) -> String {
    address.map(|byte| format!("{byte:02x}")).join(":")
}

fn hex(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(result, "{byte:02x}").expect("string write");
    }
    result
}

fn valid_interface(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 16
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

fn unicast(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() && !ip.is_broadcast()
}

pub(crate) fn validate_snapshot(
    topology: &ProjectSnapshot,
    local_node: &str,
) -> Result<(), NetError> {
    if !valid_project_id(&topology.project)
        || topology.target.node != local_node
        || topology.target.generation == 0
        || topology.revision == 0
        || !(1..=16_777_215).contains(&topology.vni)
        || !(576..=65_485).contains(&topology.mtu)
        || !unicast(topology.metadata_ip)
    {
        return Err(invalid(
            "invalid project topology identity, revision or MTU",
        ));
    }
    if topology.gateway.as_ref().is_some_and(|gateway| {
        gateway.project != topology.project
            || gateway.revision == 0
            || !unicast(gateway.transit)
            || !unicast(gateway.uplink)
            || gateway.transit == gateway.uplink
            || gateway
                .blocks
                .iter()
                .any(|block| block.gateway != gateway.uplink || block.index >= 64)
            || gateway.blocks.iter().collect::<BTreeSet<_>>().len() != gateway.blocks.len()
    }) {
        return Err(invalid("foreign or invalid gateway assignment"));
    }
    let mut networks = BTreeMap::new();
    let mut ranges = BTreeMap::new();
    for network in &topology.networks {
        let (start, end) = cidr_range(network.cidr)?;
        if !resource(&network.name, ResourceKind::Network, &topology.project)
            || start.checked_add(1) != Some(network.gateway.into())
            || end - start < 3
            || (start..=end).contains(&u32::from(topology.metadata_ip))
            || ranges
                .range(..=end)
                .next_back()
                .is_some_and(|(_, last)| *last >= start)
            || networks.insert(&network.name, (start, end)).is_some()
        {
            return Err(invalid("foreign, overlapping or invalid project network"));
        }
        ranges.insert(start, end);
    }
    let mut endpoints = BTreeMap::new();
    let mut addresses = BTreeSet::new();
    let mut macs = BTreeSet::new();
    let mut paths = BTreeSet::new();
    for endpoint in &topology.endpoints {
        if !valid_node_id(&endpoint.session.node)
            || endpoint.session.generation == 0
            || !unicast(endpoint.ip)
            || endpoint.ip == topology.metadata_ip
            || ranges
                .range(..=u32::from(endpoint.ip))
                .next_back()
                .is_some_and(|(_, end)| *end >= u32::from(endpoint.ip))
            || !addresses.insert(endpoint.ip)
            || !local_mac(endpoint.gateway_mac)
            || !macs.insert(endpoint.gateway_mac)
            || endpoints
                .insert(&endpoint.session.node, &endpoint.session)
                .is_some()
        {
            return Err(invalid("duplicate or invalid underlay endpoint"));
        }
        if endpoint.session != topology.target {
            paths.insert(endpoint.ip);
        }
    }
    if endpoints.get(&topology.target.node) != Some(&&topology.target)
        || !paths
            .into_iter()
            .eq(topology.endpoint_ingress_paths.keys().copied())
        || topology
            .endpoint_ingress_paths
            .values()
            .any(|path| !valid_interface(path))
    {
        return Err(invalid("missing local endpoint or unapproved ingress path"));
    }
    let mut keys = BTreeSet::new();
    let mut ips = BTreeSet::new();
    let mut nics = BTreeSet::new();
    let mut names = BTreeSet::new();
    for attachment in &topology.attachments {
        let &(start, end) = networks
            .get(&attachment.network)
            .ok_or_else(|| invalid("unknown attachment network"))?;
        if !resource(&attachment.vm, ResourceKind::Vm, &topology.project)
            || !valid_id(&attachment.nic)
            || !endpoints.contains_key(&attachment.node)
            || attachment.key.id.is_nil()
            || attachment.key.generation == 0
            || attachment.intent_revision == 0
            || !((start + 2)..end).contains(&u32::from(attachment.ip))
            || !local_mac(attachment.mac)
            || !macs.insert(attachment.mac)
            || !ips.insert(attachment.ip)
            || !keys.insert(attachment.key.id)
            || !nics.insert((&attachment.vm, &attachment.nic))
            || !names.insert(tap_name(topology.vni, attachment.key))
        {
            return Err(invalid("duplicate, foreign or invalid attachment"));
        }
    }
    Ok(())
}

fn local_mac(address: [u8; 6]) -> bool {
    address[0] & 3 == 2
}

fn cidr_range(cidr: Ipv4Cidr) -> Result<(u32, u32), NetError> {
    cidr.validate()?;
    let start = u32::from(cidr.network);
    let host_mask = u32::MAX
        .checked_shr(u32::from(cidr.prefix_len))
        .unwrap_or(0);
    Ok((start, start | host_mask))
}

fn resource(name: &str, kind: ResourceKind, project: &str) -> bool {
    ResourceName::parse(name)
        .is_ok_and(|name| name.kind() == kind && name.project() == Some(project))
}

fn set_bridge_pvid(device: &str, scope: &str) -> Result<(), NetError> {
    run(
        Tool::Bridge,
        &args![
            "vlan",
            "add",
            "dev",
            device,
            "vid",
            &BRIDGE_PVID.to_string(),
            "pvid",
            "untagged",
            scope,
        ],
    )
    .map(drop)
}

fn replace_static_fdb(port: &str, address: &str) -> Result<(), NetError> {
    run(
        Tool::Bridge,
        &args![
            "fdb",
            "replace",
            address,
            "dev",
            port,
            "vlan",
            &BRIDGE_PVID.to_string(),
            "master",
            "static",
        ],
    )
    .map(drop)
}

fn static_fdb(port: &str, address: [u8; 6]) -> Result<bool, NetError> {
    let address = mac(address);
    let entries = json_command(Tool::Bridge, &args!["-j", "fdb", "show", "dev", port])?;
    Ok(entries.as_array().into_iter().flatten().any(|entry| {
        entry["mac"] == address
            && entry["master"].is_string()
            && entry["state"] == "static"
            && entry["vlan"] == BRIDGE_PVID
    }))
}

fn number(value: &Value) -> Result<u32, NetError> {
    value
        .as_u64()
        .and_then(|value| u32::try_from(value).ok())
        .ok_or_else(|| kernel("missing Linux link property"))
}

fn has_flag(link: &Value, flag: &str) -> bool {
    link["flags"]
        .as_array()
        .is_some_and(|flags| flags.iter().any(|value| value == flag))
}

fn link(name: &str) -> Result<Option<Value>, NetError> {
    let output = output(
        Tool::Ip,
        &args!["-j", "-d", "-N", "link", "show", "dev", name],
    )?;
    if !output.status.success() {
        if String::from_utf8_lossy(&output.stderr).contains("does not exist") {
            return Ok(None);
        }
        return Err(command_error(Tool::Ip, &output));
    }
    let mut links: Vec<Value> = serde_json::from_slice(&output.stdout).map_err(kernel)?;
    Ok(links.pop())
}

fn require_link(name: &str, kind: &str, owner: &str) -> Result<Value, NetError> {
    let link = link(name)?.ok_or_else(|| kernel(format!("missing Linux link {name}")))?;
    verify_tenant_link(&link, kind, owner)?;
    Ok(link)
}

fn has_tenant_group(link: &Value) -> bool {
    let group = &link["group"];
    group == TENANT_DEVICE_GROUP
        || group.as_str().and_then(|group| group.parse().ok()) == Some(TENANT_DEVICE_GROUP)
}

fn verify_tenant_link(link: &Value, kind: &str, owner: &str) -> Result<(), NetError> {
    verify_link(link, kind, owner)?;
    if !has_tenant_group(link) {
        return Err(kernel(
            "owned Linux link is missing its tenant device group",
        ));
    }
    Ok(())
}

fn verify_link(link: &Value, kind: &str, owner: &str) -> Result<(), NetError> {
    if link["linkinfo"]["info_kind"] != kind || link["ifalias"] != owner {
        return Err(kernel(
            "refusing to adopt an unowned or incompatible Linux link",
        ));
    }
    Ok(())
}

fn down_link(name: &str, kind: &str, owner: &str) -> Result<(), NetError> {
    if let Some(link) = link(name)? {
        verify_link(&link, kind, owner)?;
        run(Tool::Ip, &args!["link", "set", "dev", name, "down"])?;
    }
    Ok(())
}

fn delete_link(name: &str, kind: &str, owner: &str) -> Result<(), NetError> {
    if let Some(link) = link(name)? {
        verify_link(&link, kind, owner)?;
        run(Tool::Ip, &args!["link", "delete", "dev", name])?;
    }
    Ok(())
}

fn namespace_exists(name: &str) -> bool {
    Path::new("/run/netns").join(name).exists()
}

fn namespace_link(name: &str) -> Result<Value, NetError> {
    let mut links: Vec<Value> = serde_json::from_slice(&run(
        Tool::Ip,
        &args!["-n", name, "-j", "-d", "link", "show", "dev", "tenant"],
    )?)
    .map_err(kernel)?;
    links
        .pop()
        .ok_or_else(|| kernel("project namespace port is absent"))
}

fn delete_namespace(name: &str, owner: &str) -> Result<(), NetError> {
    if namespace_exists(name) {
        // Remove the namespace handle while the independently verified peer is
        // still present. A surviving process may hold the old namespace open.
        verify_link(&namespace_link(name)?, "veth", owner)?;
        run(Tool::Ip, &args!["netns", "delete", name])?;
    }
    Ok(())
}

fn install_table(family: &str, name: &str, body: &str) -> Result<(), NetError> {
    if verify_table(family, name, body)? {
        return Ok(());
    }
    nft("", &table_script(family, name, body, false)?)
}

fn table_script(family: &str, name: &str, body: &str, owned: bool) -> Result<String, NetError> {
    let mut script = String::new();
    if table(family, name)?.is_some() {
        writeln!(script, "delete table {family} {name}").expect("string write");
    }
    let flags = if owned { "owner" } else { "" };
    script.push_str(&table_definition(family, name, body, flags));
    Ok(script)
}

fn table_definition(family: &str, name: &str, body: &str, flags: &str) -> String {
    let digest = hex(&Sha256::digest(body));
    let flags = if flags.is_empty() {
        String::new()
    } else {
        format!("flags {flags}; ")
    };
    let mut script = String::new();
    writeln!(
        script,
        "table {family} {name} {{ {flags}comment \"cloudverve:{digest}\";"
    )
    .expect("string write");
    // Stamp each actual rule so missing rules are detectable on adoption.
    let mut index = 0usize;
    for line in body.lines().map(str::trim) {
        if line.starts_with("chain ") || matches!(line, "}" | "") {
            writeln!(script, "{line}").expect("string write");
        } else {
            writeln!(script, "{line} comment \"{digest}:{index}\"").expect("string write");
            index += 1;
        }
    }
    script.push_str("}\n");
    script
}

fn verify_table(family: &str, name: &str, body: &str) -> Result<bool, NetError> {
    let Some(table) = table(family, name)? else {
        return Ok(false);
    };
    Ok(snapshot_matches(&table, body) && unflagged_table(family, name)?)
}

fn verify_owned_gate(name: &str, body: &str) -> Result<bool, NetError> {
    let Some(snapshot) = policy_table("bridge", name)?.filter(owned) else {
        return Ok(false);
    };
    owned_gate_matches(
        &snapshot,
        body,
        &gate::reference_gate(gate::Verifier::Host, body)?,
    )
}

fn owned_gate_matches(table: &Value, body: &str, reference: &str) -> Result<bool, NetError> {
    let stamp = format!("cloudverve:{}", hex(&Sha256::digest(body)));
    Ok(owned(table)
        && policy_entries(table).any(|entry| entry["table"]["comment"] == stamp)
        && gate::policy_fingerprint(table, None)? == reference)
}

fn snapshot_matches(table: &Value, body: &str) -> bool {
    let digest = hex(&Sha256::digest(body));
    let expected_chains: BTreeMap<_, _> = body.lines().filter_map(|line| {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        match fields.as_slice() {
            ["chain", name, "{", "type", kind, "hook", hook, "priority", prio, "policy", policy, ..] =>
                Some((*name, (Some(*kind), Some(*hook), prio.trim_end_matches(';').parse::<i64>().ok(), Some(policy.trim_end_matches(';'))))),
            ["chain", name, "{", ..] => Some((*name, (None, None, None, None))),
            _ => None,
        }
    }).collect();
    let chains: BTreeMap<_, _> = policy_entries(table)
        .filter_map(|entry| {
            let chain = entry.get("chain")?;
            Some((
                chain["name"].as_str()?,
                (
                    chain["type"].as_str(),
                    chain["hook"].as_str(),
                    chain["prio"].as_i64(),
                    chain["policy"].as_str(),
                ),
            ))
        })
        .collect();
    if chains != expected_chains {
        return false;
    }
    let comments: Vec<_> = table["nftables"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| item.get("rule").map(|rule| rule["comment"].as_str()))
        .collect();
    let count = body
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("chain ") && !matches!(*line, "}" | ""))
        .count();
    comments.len() == count
        && comments
            .iter()
            .enumerate()
            .all(|(index, comment)| *comment == Some(format!("{digest}:{index}").as_str()))
        && table["nftables"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|item| item["table"]["comment"] == format!("cloudverve:{digest}"))
}

fn table(family: &str, name: &str) -> Result<Option<Value>, NetError> {
    // Read the floor group IDs numerically even when iproute2 names the group.
    let format = if name == BRIDGE_FLOOR { "-jsn" } else { "-js" };
    let output = HostCommand::new(Tool::Nft)
        .flag(format)
        .args(args!["list", "table", family, name])
        .output(COMMAND_TIMEOUT)
        .map_err(kernel)?;
    if output.status.success() {
        return serde_json::from_slice(&output.stdout)
            .map(Some)
            .map_err(kernel);
    }
    if String::from_utf8_lossy(&output.stderr).contains("No such file or directory") {
        return Ok(None);
    }
    Err(command_error(Tool::Nft, &output))
}

fn delete_table(family: &str, name: &str) -> Result<(), NetError> {
    if table(family, name)?.is_some() {
        run(Tool::Nft, &args!["delete", "table", family, name])?;
    }
    Ok(())
}

fn nft(mode: &'static str, script: &str) -> Result<(), NetError> {
    let mut file = tempfile::NamedTempFile::new().map_err(kernel)?;
    file.write_all(script.as_bytes()).map_err(kernel)?;
    let path = file
        .path()
        .to_str()
        .ok_or_else(|| kernel("invalid nftables script path"))?;
    let mut command = HostCommand::new(Tool::Nft);
    if !mode.is_empty() {
        command.flag(mode);
    }
    checked(
        Tool::Nft,
        command
            .args(args!["-f", path])
            .output(COMMAND_TIMEOUT)
            .map_err(kernel)?,
    )
    .map(drop)
}

const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

fn json_command(tool: Tool, args: &[Argument]) -> Result<Value, NetError> {
    serde_json::from_slice(&run(tool, args)?).map_err(kernel)
}

fn run(tool: Tool, args: &[Argument]) -> Result<Vec<u8>, NetError> {
    checked(tool, output(tool, args)?)
}

fn output(tool: Tool, args: &[Argument]) -> Result<Output, NetError> {
    HostCommand::new(tool)
        .args(args.iter().cloned())
        .output(COMMAND_TIMEOUT)
        .map_err(kernel)
}

fn output_in_namespace(namespace: &str, tool: Tool, args: &[Argument]) -> Result<Output, NetError> {
    HostCommand::netns_exec(namespace, tool)
        .args(args.iter().cloned())
        .output(COMMAND_TIMEOUT)
        .map_err(kernel)
}

fn checked(tool: Tool, output: Output) -> Result<Vec<u8>, NetError> {
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(command_error(tool, &output))
    }
}

fn command_error(tool: Tool, output: &Output) -> NetError {
    kernel(format!(
        "{tool} failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}

fn kernel(error: impl std::fmt::Display) -> NetError {
    NetError::Kernel(error.to_string())
}

fn invalid(message: &str) -> NetError {
    NetError::InvalidArgument(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    #[test]
    fn project_gate_rejects_changed_hook_priority_or_expression_with_matching_comments() {
        let body = "chain ingress { type filter hook prerouting priority -350; policy accept;\n\
                    meta ibrname \"cvb-00004d\" drop\n}\n";
        let digest = hex(&Sha256::digest(body));
        let expected = json!({"nftables": [
            {"table": {"family": "bridge", "name": "check", "flags": ["dormant"]}},
            {"chain": {"family": "bridge", "table": "check", "name": "ingress",
                "type": "filter", "hook": "prerouting", "prio": -350, "policy": "accept"}},
            {"rule": {"family": "bridge", "table": "check", "chain": "ingress", "handle": 8,
                "comment": format!("{digest}:0"), "expr": [
                    {"match": {"op": "==", "left": {"meta": {"key": "ibrname"}}, "right": "cvb-00004d"}},
                    {"drop": null}
                ]}}
        ]});
        let reference = gate::policy_fingerprint(&expected, None).unwrap();
        let mut installed = expected;
        installed["nftables"][0]["table"] = json!({"family": "bridge", "name": "cvb-00004d",
            "flags": ["owner"], "comment": format!("cloudverve:{digest}")});
        installed["nftables"][1]["chain"]["table"] = json!("cvb-00004d");
        installed["nftables"][2]["rule"]["table"] = json!("cvb-00004d");
        installed["nftables"][2]["rule"]["handle"] = json!(29);
        assert!(owned_gate_matches(&installed, body, &reference).unwrap());

        let mut changed = installed.clone();
        changed["nftables"][2]["rule"]["expr"][1] = json!({"accept": null});
        assert!(snapshot_matches(&changed, body));
        assert!(!owned_gate_matches(&changed, body, &reference).unwrap());

        for (field, value) in [("hook", json!("forward")), ("prio", json!(-349))] {
            let mut changed = installed.clone();
            changed["nftables"][1]["chain"][field] = value;
            assert!(!owned_gate_matches(&changed, body, &reference).unwrap());
        }
    }

    #[test]
    fn persistent_bridge_floor_verifies_both_drop_hooks_and_every_rule() {
        let expected = json!({"nftables": bridge_floor_objects()});
        let mut readback = expected.clone();
        readback["nftables"][0]["table"]["handle"] = json!(23);
        readback["nftables"][0]["table"]["flags"] = json!([]);
        assert!(bridge_floor_matches(&readback).unwrap());

        for (index, key, attr, bad) in [
            (0, "table", "flags", json!(["owner"])),
            (0, "table", "flags", json!(["owner", "persist"])),
            (2, "chain", "policy", json!("accept")),
            (3, "chain", "policy", json!("accept")),
            (3, "chain", "hook", json!("prerouting")),
            (3, "chain", "prio", json!(99)),
        ] {
            let mut changed = expected.clone();
            changed["nftables"][index][key][attr] = bad;
            assert!(!bridge_floor_matches(&changed).unwrap());
        }
        for (index, object) in expected["nftables"].as_array().unwrap().iter().enumerate() {
            if object.get("rule").is_some() {
                let mut changed = expected.clone();
                changed["nftables"][index]["rule"]["expr"] = json!([{"accept": null}]);
                assert!(!bridge_floor_matches(&changed).unwrap());
            }
        }

        let mut missing_ingress = expected.clone();
        missing_ingress["nftables"]
            .as_array_mut()
            .unwrap()
            .remove(3);
        assert!(!bridge_floor_matches(&missing_ingress).unwrap());
    }

    #[test]
    fn bridge_floor_checks_bridge_prefix_before_exempting_ungrouped_ports() {
        let objects = bridge_floor_objects();
        let uplink = Some(("uplink-br", 0));
        let renamed = Some(("renamed-bridge", TENANT_DEVICE_GROUP));
        let foreign = Some(("cvb-00004d", 0));
        let tenant = Some(("cvb-00004d", TENANT_DEVICE_GROUP));
        for (case, hook, ingress, egress, mark, expected_accept) in [
            ("unrelated bridge", "forward", uplink, uplink, 0, true),
            ("unrelated host input", "input", uplink, None, 0, true),
            ("unrelated host output", "output", None, uplink, 0, true),
            ("foreign to tenant", "forward", foreign, tenant, 0, false),
            ("tenant to foreign", "forward", tenant, foreign, 0, false),
            ("renamed tenant port", "forward", renamed, uplink, 0, false),
            (
                "renamed tenant egress",
                "forward",
                uplink,
                renamed,
                0,
                false,
            ),
            ("tenant host input", "input", renamed, None, 0, false),
            ("tenant host output", "output", None, renamed, 0, false),
            ("foreign host input", "input", foreign, None, 0, false),
            ("foreign host output", "output", None, foreign, 0, false),
            ("two foreign ports", "forward", foreign, foreign, 0, false),
            (
                "tenant prefix on ingress",
                "forward",
                foreign,
                uplink,
                0,
                false,
            ),
            (
                "tenant prefix on egress",
                "forward",
                uplink,
                foreign,
                0,
                false,
            ),
            (
                "renamed project group",
                "forward",
                Some(("renamed-bridge", PORT_GROUP_MIN + 77)),
                uplink,
                0,
                false,
            ),
            (
                "verified policy mark",
                "forward",
                foreign,
                foreign,
                POLICY_PASS,
                true,
            ),
        ] {
            let chain = objects
                .iter()
                .find(|object| object["chain"]["hook"] == hook)
                .unwrap();
            assert_eq!(chain["chain"]["policy"], "drop");
            let accepted = objects
                .iter()
                .filter(|object| object["rule"]["chain"] == hook)
                .map(|object| {
                    object["rule"]["expr"]
                        .as_array()
                        .unwrap()
                        .split_last()
                        .unwrap()
                })
                .take_while(|(verdict, _)| verdict.get("jump").is_none())
                .find_map(|(verdict, matches)| {
                    let matched = matches.iter().all(|expr| {
                        let condition = &expr["match"];
                        let right = &condition["right"];
                        let different_group = |group: u32| {
                            if let Some(range) = right["range"].as_array() {
                                let first = number(&range[0]).unwrap();
                                let last = number(&range[1]).unwrap();
                                !(first..=last).contains(&group)
                            } else {
                                right != group
                            }
                        };
                        match (
                            condition["left"]["meta"]["key"].as_str(),
                            condition["op"].as_str(),
                        ) {
                            (Some("ibrname"), Some("==")) => ingress.is_some_and(|(name, _)| {
                                assert_eq!(right, "cvb-*");
                                name.starts_with("cvb-")
                            }),
                            (Some("obrname"), Some("==")) => egress.is_some_and(|(name, _)| {
                                assert_eq!(right, "cvb-*");
                                name.starts_with("cvb-")
                            }),
                            (Some("iifgroup"), Some("!=")) => {
                                ingress.is_some_and(|(_, group)| different_group(group))
                            }
                            (Some("oifgroup"), Some("!=")) => {
                                egress.is_some_and(|(_, group)| different_group(group))
                            }
                            (Some("mark"), Some("!=")) => right != mark,
                            comparison => panic!("unexpected match {comparison:?}"),
                        }
                    });
                    matched.then(|| {
                        assert!(verdict.get("accept").is_some() || verdict.get("drop").is_some());
                        verdict.get("accept").is_some()
                    })
                })
                .unwrap_or(false);
            assert_eq!(accepted, expected_accept, "{case}");
        }
    }

    #[test]
    fn owner_does_not_treat_new_gate_receipts_as_retained_admissions() {
        let policy_digest = [4u8; 32];
        let attach: AttachVmNetworkRequest = serde_json::from_value(json!({
            "project":"example-project", "topology_revision":2, "policy_generation":3,
            "policy_digest":policy_digest,
            "attachment": {"key":{"id":"00000000-0000-0000-0000-000000000001","generation":1},
                "node":"compute-a","vm":"projects/example-project/zones/zone-a/vms/vm-a","nic":"primary",
                "network":"projects/example-project/networks/net-a","ip":"10.0.0.2","mac":[2,0,0,0,1,2],
                "primary":true,"intent_revision":5},
            "admission": {"project":"example-project","attachment":{"id":"00000000-0000-0000-0000-000000000001","generation":1},
                "session":{"node":"compute-a","generation":1}, "intent_revision":5,
                "topology_revision":2,"policy_generation":3,"policy_digest":policy_digest}
        })).unwrap();
        let receipts = BTreeSet::from([tap_admission_receipt(&attach, 7).unwrap()]);
        let mut gate = GateCandidate {
            project: attach.project.clone(),
            vni: 77,
            rules: String::new(),
            admissions: receipts.clone(),
            activation: None,
        };
        assert_eq!(new_gate_admission(&gate, &receipts).unwrap(), None);
        assert!(new_gate_admission(&gate, &BTreeSet::new()).is_err());
        let deadline = ActivationDeadline::after(std::time::Duration::from_secs(5)).unwrap();
        gate.activation = Some(Box::new(GateActivation {
            request: attach,
            ifindex: 7,
            deadline,
        }));
        assert_eq!(
            new_gate_admission(&gate, &BTreeSet::new()).unwrap(),
            Some(deadline)
        );
        gate.activation
            .as_mut()
            .unwrap()
            .request
            .admission
            .as_mut()
            .unwrap()
            .policy_digest[0] ^= 1;
        assert!(new_gate_admission(&gate, &BTreeSet::new()).is_err());
    }

    #[test]
    fn every_vxlan_membership_write_rechecks_authority() {
        let topology: ProjectSnapshot = serde_json::from_value(json!({
            "project": "example-project", "target": {"node":"compute-a","generation":1},
            "vni": 77, "revision": 1, "mtu": 1450, "metadata_ip":"169.254.169.254",
            "dns_upstreams": [], "networks": [], "gateway": null,
            "endpoint_ingress_paths": {"192.0.2.11":"fabric0"},
            "endpoints": [
                {"session":{"node":"compute-a","generation":1},"ip":"192.0.2.10","gateway_mac":[2,0,0,0,0,1]},
                {"session":{"node":"compute-b","generation":1},"ip":"192.0.2.11","gateway_mac":[2,0,0,0,0,2]}
            ],
            "attachments": [{"node":"compute-b","key":{"id":"00000000-0000-0000-0000-000000000001","generation":1},
                "vm":"projects/example-project/zones/zone-a/vms/vm-a","nic":"primary","network":"projects/example-project/networks/net-a",
                "ip":"10.0.0.2","mac":[2,0,0,0,1,2],"primary":true,"intent_revision":1}]
        })).unwrap();
        let overlay = Overlay::new(&topology, "192.0.2.10".parse().unwrap()).unwrap();
        for revoked_at in 0..=5 {
            let checks = Cell::new(0);
            let writes = RefCell::new(Vec::new());
            let guard = || {
                let step = checks.get();
                checks.set(step + 1);
                if step == revoked_at {
                    Err(NetError::Stale("membership grant revoked".into()))
                } else {
                    Ok(())
                }
            };
            let write = |args: &[Argument]| {
                assert_eq!(checks.get(), writes.borrow().len() + 1);
                writes
                    .borrow_mut()
                    .push(args[1].as_os_str().to_str().unwrap().to_owned());
                Ok(())
            };
            let result = overlay.configure_membership(&topology, Some(&guard), &write);
            assert_eq!(result.is_ok(), revoked_at == 5);
            assert_eq!(
                writes.into_inner(),
                ["flush", "flush", "append", "replace", "replace"][..revoked_at]
            );
        }
    }

    #[test]
    fn firewall_receipt_covers_rules_and_forwarding_stamp() {
        let bridge = "cvb-00004d";
        let generation = "1:0123";
        let mut table = json!({"nftables": [
            {"table":{"flags":["owner"]}},
            {"rule":{"chain":"policy-identity","comment":"cv-policy:1:0123"}},
            {"chain":{"name":"forward","hook":"forward","prio":0}},
            {"rule":{"chain":"forward","expr":[{"drop":null}]}},
            {"chain":{"name":POLICY_STAMP,"hook":"forward","prio":50,"type":"filter","policy":"accept"}},
            {"rule":{"chain":POLICY_STAMP,"expr":[
                {"match":{"op":"==","left":{"meta":{"key":"ibrname"}},"right":bridge}},
                {"match":{"op":"==","left":{"meta":{"key":"obrname"}},"right":bridge}},
                {"match":{"op":"==","left":{"&":[{"meta":{"key":"priority"}},ADMITTED]},"right":ADMITTED}},
                {"mangle":{"key":{"meta":{"key":"mark"}},"value":POLICY_PASS}}
            ]}}
        ]});
        let marker = json!({"nftables":[{"table":{"flags":["owner"]}},
            {"rule":{"chain":"generation","comment":generation}},{"rule":{"chain":"manifest",
            "comment":gate::policy_fingerprint(&table, None).unwrap()}}]});
        check_policy_receipt(&marker, &table, None, generation).unwrap();
        let mut incomplete = table.clone();
        incomplete["nftables"].as_array_mut().unwrap().remove(3);
        assert!(check_policy_receipt(&marker, &incomplete, None, generation).is_err());
        let mut persistent = table.clone();
        persistent["nftables"][0]["table"]["flags"] = json!(["owner", "persist"]);
        assert!(check_policy_receipt(&marker, &persistent, None, generation).is_err());
        let mut no_overlay_proof = table.clone();
        no_overlay_proof["nftables"][5]["rule"]["expr"]
            .as_array_mut()
            .unwrap()
            .remove(2);
        assert!(check_policy_receipt(&marker, &no_overlay_proof, None, generation).is_err());
        table["nftables"][5]["rule"]["expr"][0]["match"]["right"] = json!("another-bridge");
        assert!(check_policy_receipt(&marker, &table, None, generation).is_err());
    }

    #[test]
    fn firewall_owner_accepts_only_complete_immutable_policy_objects() {
        let firewall = "cv-fw-example-project";
        let underlay = "cv-vtep-example-project";
        let forward = json!({"add":{"rule":{
            "family":"bridge", "table":firewall, "chain":"forward", "expr":[{"drop":null}]
        }}});
        let partial = json!({"flush":{"chain":{
            "family":"bridge", "table":firewall, "name":"forward"
        }}});
        let foreign = json!({"add":{"chain":{
            "family":"bridge", "table":"cv_bridge_guard", "name":"foreign"
        }}});
        let stamp = json!({"add":{"chain":{
            "family":"bridge", "table":firewall, "name":POLICY_STAMP
        }}});
        let expiring = json!({"add":{"set":{
            "family":"inet", "table":underlay, "name":"peers", "flags":["timeout"]
        }}});
        assert!(policy_objects(vec![forward.clone()], firewall, underlay).is_ok());
        for rejected in [partial, foreign, stamp, expiring] {
            assert!(policy_objects(vec![forward.clone(), rejected], firewall, underlay).is_err());
        }
    }

    #[test]
    fn bridge_readiness_rejects_reused_port_index() {
        let overlay = Overlay {
            vni: 17,
            mtu: 1450,
            bridge: bridge_name(17),
            vxlan: vxlan_name(17),
            service: service_name(17),
            local_mac: [2, 0, 0, 0, 0, 1],
            local_ip: Ipv4Addr::new(192, 0, 2, 1),
            owner: owner("project-a"),
        };
        let ports = FirewallPorts {
            bridge: overlay.bridge.clone(),
            vxlan: overlay.vxlan.clone(),
            service: overlay.service.clone(),
            taps: BTreeMap::new(),
            ifindices: BTreeMap::from([
                (overlay.bridge.clone(), 10),
                (overlay.vxlan.clone(), 11),
                (overlay.service.clone(), 12),
            ]),
            blocked_egress: Vec::new(),
        };
        let mut links = vec![
            json!({"ifindex": 10, "group": TENANT_DEVICE_GROUP, "ifname": overlay.bridge, "ifalias": overlay.owner,
                "linkinfo": {"info_kind": "bridge"}}),
            json!({"ifindex": 11, "group": TENANT_DEVICE_GROUP, "ifname": overlay.vxlan, "ifalias": overlay.owner,
                "master": overlay.bridge, "linkinfo": {"info_kind": "vxlan"}}),
            json!({"ifindex": 12, "group": TENANT_DEVICE_GROUP, "ifname": overlay.service, "ifalias": overlay.owner,
                "master": overlay.bridge, "linkinfo": {"info_kind": "veth"}}),
        ];
        assert!(overlay.verify_members_in(&ports, &links).is_ok());
        assert!(overlay.verify_members_in(&ports, &links[..2]).is_err());
        links[1]["group"] = json!(0);
        assert!(overlay.verify_members_in(&ports, &links).is_err());

        links[1] = json!({"ifindex": 11, "group": TENANT_DEVICE_GROUP, "ifname": vxlan_name(18), "ifalias": owner("project-b"),
            "master": bridge_name(18), "linkinfo": {"info_kind": "vxlan"}});
        assert!(overlay.verify_members_in(&ports, &links).is_err());
        links[1]["ifname"] = json!(overlay.vxlan);
        links[1]["master"] = json!(overlay.bridge);
        assert!(overlay.verify_members_in(&ports, &links).is_err());
    }
}
