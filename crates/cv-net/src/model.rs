use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
};

use cv_iam::{resource::valid_project_id, ResourceKind, ResourceName};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::kernel::NetError;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Ipv4Cidr {
    pub network: Ipv4Addr,
    pub prefix_len: u8,
}

impl Ipv4Cidr {
    pub fn validate(self) -> Result<(), NetError> {
        if self.prefix_len > 32
            || u32::from(self.network).trailing_zeros() < u32::from(32 - self.prefix_len)
        {
            return Err(NetError::InvalidArgument(
                "Invalid canonical IPv4 CIDR".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Network {
    pub name: String,
    pub cidr: Ipv4Cidr,
    pub gateway: Ipv4Addr,
    pub labels: BTreeMap<String, String>,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct AttachmentKey {
    pub id: Uuid,
    pub generation: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Attachment {
    pub key: AttachmentKey,
    pub vm: String,
    pub nic: String,
    pub network: String,
    pub ip: Ipv4Addr,
    pub mac: [u8; 6],
    pub node: String,
    pub primary: bool,
    pub intent_revision: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeSession {
    pub node: String,
    pub generation: u64,
}

pub type SnapshotDigest = [u8; 32];

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Endpoint {
    pub session: NodeSession,
    pub ip: Ipv4Addr,
    pub gateway_mac: [u8; 6],
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProjectSnapshot {
    pub project: String,
    pub target: NodeSession,
    pub vni: u32,
    pub revision: u64,
    pub mtu: u32,
    pub metadata_ip: Ipv4Addr,
    pub dns_upstreams: Vec<Ipv4Addr>,
    pub networks: Vec<Network>,
    pub endpoints: Vec<Endpoint>,
    pub endpoint_ingress_paths: BTreeMap<Ipv4Addr, String>,
    pub attachments: Vec<Attachment>,
    pub gateway: Option<GatewaySnapshot>,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NatSpace {
    Tcp,
    Udp,
    IcmpEcho,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct NatBlock {
    pub gateway: Ipv4Addr,
    pub space: NatSpace,
    pub index: u16,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GatewaySnapshot {
    pub project: String,
    pub transit: Ipv4Addr,
    pub uplink: Ipv4Addr,
    pub blocks: Vec<NatBlock>,
    pub revision: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NatRetirementProof {
    pub project: String,
    pub session: NodeSession,
    pub gateway: Ipv4Addr,
    pub revision: u64,
    pub blocks: Vec<NatBlock>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FirewallSnapshot {
    pub project: String,
    pub generation: u64,
    pub rules: Vec<FirewallRule>,
}

impl FirewallSnapshot {
    /// SHA-256 over the compact JSON model with rules in canonical evaluation order.
    /// Every target uses the same desired snapshot and digest.
    pub fn digest(&self) -> Result<SnapshotDigest, NetError> {
        #[derive(Serialize)]
        struct CanonicalSnapshot<'a> {
            project: &'a str,
            generation: u64,
            rules: Vec<&'a FirewallRule>,
        }
        if !valid_project_id(&self.project) {
            return Err(NetError::InvalidArgument(
                "Invalid firewall project ID".into(),
            ));
        }
        let mut names = BTreeSet::new();
        let mut rules = Vec::with_capacity(self.rules.len());
        for rule in &self.rules {
            let name = checked_firewall_name(&rule.name)?;
            validate_selectors(rule)?;
            if name.project() != Some(self.project.as_str()) || !names.insert(name.as_str()) {
                return Err(NetError::InvalidArgument(
                    "Foreign or duplicate firewall rule".into(),
                ));
            }
            rules.push(rule);
        }
        rules.sort_unstable_by_key(|rule| (rule.priority, rule.name.as_str()));
        let bytes = serde_json::to_vec(&CanonicalSnapshot {
            project: &self.project,
            generation: self.generation,
            rules,
        })
        .map_err(|error| NetError::InvalidArgument(error.to_string()))?;
        Ok(Sha256::digest(bytes).into())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FirewallRule {
    pub name: String,
    pub priority: u16,
    pub direction: Direction,
    pub action: Action,
    pub protocol: Protocol,
    pub source: Option<Ipv4Cidr>,
    pub destination: Option<Ipv4Cidr>,
    pub destination_ports: Option<(u16, u16)>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Direction {
    Ingress,
    Egress,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    Allow,
    Deny,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protocol {
    Any,
    Tcp,
    Udp,
    Icmp,
}

pub fn validate_firewall_rule(rule: &FirewallRule) -> Result<(), NetError> {
    checked_firewall_name(&rule.name)?;
    validate_selectors(rule)
}

fn checked_firewall_name(name: &str) -> Result<ResourceName<'_>, NetError> {
    ResourceName::parse(name)
        .ok()
        .filter(|resource| resource.kind() == ResourceKind::Firewall)
        .ok_or_else(|| NetError::InvalidArgument("Invalid firewall rule name".into()))
}

fn validate_selectors(rule: &FirewallRule) -> Result<(), NetError> {
    for cidr in [rule.source, rule.destination].into_iter().flatten() {
        cidr.validate()?;
    }
    if let Some((first, last)) = rule.destination_ports {
        if first > last || !matches!(rule.protocol, Protocol::Tcp | Protocol::Udp) {
            return Err(NetError::InvalidArgument(
                "Invalid firewall destination port range".into(),
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PolicyAck {
    pub project: String,
    pub generation: u64,
    pub digest: SnapshotDigest,
    pub session: NodeSession,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WithdrawalProof {
    pub project: String,
    pub attachment: AttachmentKey,
    pub node: String,
    pub intent_revision: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProjectObservation {
    pub project: String,
    pub session: NodeSession,
    pub topology_revision: u64,
    pub policy: Option<PolicyAck>,
    pub staged_attachments: Vec<AttachmentKey>,
    pub active_attachments: Vec<AttachmentKey>,
    pub path_ready: bool,
    pub services_ready: bool,
    pub gateway_ready: bool,
    pub gateway_withdrawals: Vec<NatRetirementProof>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ForwardingAdmission {
    pub project: String,
    pub attachment: AttachmentKey,
    pub session: NodeSession,
    pub intent_revision: u64,
    pub topology_revision: u64,
    pub policy_generation: u64,
    pub policy_digest: SnapshotDigest,
}

/// Committed guest input, including attachment authority. Use `instance_metadata` for HTTP.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestSnapshot {
    pub vm: String,
    pub instance_id: Uuid,
    pub zone: String,
    pub nics: Vec<GuestNic>,
    pub metadata_ip: Ipv4Addr,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestNic {
    pub attachment: AttachmentKey,
    pub mac: [u8; 6],
    pub ip: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway: Ipv4Addr,
    pub mtu: u32,
    pub primary: bool,
}

/// Guest-visible response to `GET /v1/instance`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct InstanceMetadata<'a> {
    pub vm: &'a str,
    pub instance_id: Uuid,
    pub zone: &'a str,
    pub nics: Vec<InstanceNic>,
}

/// Committed interface configuration exposed to the guest.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct InstanceNic {
    pub mac: [u8; 6],
    pub ip: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway: Ipv4Addr,
    pub mtu: u32,
    pub primary: bool,
}

impl GuestSnapshot {
    pub fn instance_metadata(&self) -> InstanceMetadata<'_> {
        InstanceMetadata {
            vm: &self.vm,
            instance_id: self.instance_id,
            zone: &self.zone,
            nics: self
                .nics
                .iter()
                .map(|nic| InstanceNic {
                    mac: nic.mac,
                    ip: nic.ip,
                    prefix_len: nic.prefix_len,
                    gateway: nic.gateway,
                    mtu: nic.mtu,
                    primary: nic.primary,
                })
                .collect(),
        }
    }
}

/// The target is an intended registry session. Transport authority comes from
/// the verified fabric certificates and command metadata.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NetworkCommand<T> {
    pub idempotency_key: String,
    pub intent_digest: SnapshotDigest,
    pub target: NodeSession,
    pub intent: T,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AttachVmNetworkRequest {
    pub project: String,
    pub attachment: Attachment,
    pub topology_revision: u64,
    pub policy_generation: u64,
    pub policy_digest: SnapshotDigest,
    pub admission: Option<ForwardingAdmission>,
}

impl ForwardingAdmission {
    /// Bind a committed admission to the command that staged the attachment.
    pub fn activation_request(
        &self,
        staged: &AttachVmNetworkRequest,
    ) -> Result<AttachVmNetworkRequest, NetError> {
        if staged.admission.is_some()
            || self.project != staged.project
            || self.attachment != staged.attachment.key
            || self.session.node != staged.attachment.node
            || self.intent_revision <= staged.attachment.intent_revision
            || self.topology_revision != staged.topology_revision
            || self.policy_generation != staged.policy_generation
            || self.policy_digest != staged.policy_digest
        {
            return Err(NetError::InvalidArgument(
                "Forwarding admission does not match the staged attachment".into(),
            ));
        }
        let mut activation = staged.clone();
        activation.attachment.intent_revision = self.intent_revision;
        activation.admission = Some(self.clone());
        Ok(activation)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DetachVmNetworkRequest {
    pub project: String,
    pub attachment: AttachmentKey,
    pub intent_revision: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RemoveProjectNetworkRequest {
    pub project: String,
    pub topology_revision: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DescribeProjectNetworkRequest {
    pub project: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MintWorkloadIdentityRequest {
    pub attachment_id: Uuid,
    pub assignment_generation: u64,
    pub registry_generation: u64,
    pub audience: String,
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct MintWorkloadIdentityReply {
    pub token: String,
}

impl std::fmt::Debug for MintWorkloadIdentityReply {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MintWorkloadIdentityReply")
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(name: &str) -> FirewallRule {
        FirewallRule {
            name: format!("projects/example-project/firewalls/{name}"),
            priority: 100,
            direction: Direction::Ingress,
            action: Action::Allow,
            protocol: Protocol::Tcp,
            source: Some(Ipv4Cidr {
                network: Ipv4Addr::UNSPECIFIED,
                prefix_len: 0,
            }),
            destination: Some(Ipv4Cidr {
                network: Ipv4Addr::new(10, 0, 0, 100),
                prefix_len: 32,
            }),
            destination_ports: Some((80, 443)),
        }
    }

    #[test]
    fn instance_metadata_serializes_only_allowlisted_fields() {
        let snapshot = GuestSnapshot {
            vm: "projects/example-project/zones/east/vms/worker".into(),
            instance_id: Uuid::from_u128(1),
            zone: "east".into(),
            metadata_ip: Ipv4Addr::new(169, 254, 169, 254),
            nics: vec![GuestNic {
                attachment: AttachmentKey {
                    id: Uuid::from_u128(2),
                    generation: 23,
                },
                mac: [2, 0, 0, 0, 0, 3],
                ip: Ipv4Addr::new(10, 0, 0, 3),
                prefix_len: 24,
                gateway: Ipv4Addr::new(10, 0, 0, 1),
                mtu: 1450,
                primary: true,
            }],
        };
        assert_eq!(
            serde_json::to_value(snapshot.instance_metadata()).unwrap(),
            serde_json::json!({
                "vm": "projects/example-project/zones/east/vms/worker",
                "instance_id": "00000000-0000-0000-0000-000000000001",
                "zone": "east",
                "nics": [{
                    "mac": [2, 0, 0, 0, 0, 3],
                    "ip": "10.0.0.3",
                    "prefix_len": 24,
                    "gateway": "10.0.0.1",
                    "mtu": 1450,
                    "primary": true
                }]
            }),
        );
    }

    #[test]
    fn firewall_rule_rejects_invalid_selectors() {
        let mut rule = rule("ingress");
        assert!(validate_firewall_rule(&rule).is_ok());
        rule.source.as_mut().unwrap().network = Ipv4Addr::LOCALHOST;
        assert!(validate_firewall_rule(&rule).is_err());
        rule.source.as_mut().unwrap().prefix_len = 33;
        assert!(validate_firewall_rule(&rule).is_err());
        rule.source = None;
        rule.destination_ports = Some((443, 80));
        assert!(validate_firewall_rule(&rule).is_err());
        rule.destination_ports = Some((80, 80));
        for invalid_protocol in [Protocol::Any, Protocol::Icmp] {
            rule.protocol = invalid_protocol;
            assert!(validate_firewall_rule(&rule).is_err());
        }
        rule.protocol = Protocol::Udp;
        assert!(validate_firewall_rule(&rule).is_ok());
        rule.name = "projects/example-project/networks/ingress".into();
        assert!(validate_firewall_rule(&rule).is_err());
    }

    #[test]
    fn policy_digest_is_canonical_and_binds_generation_and_contents() {
        let mut snapshot = FirewallSnapshot {
            project: "example-project".into(),
            generation: 9,
            rules: vec![rule("z"), rule("a")],
        };
        let digest = snapshot.digest().unwrap();
        snapshot.rules.reverse();
        assert_eq!(snapshot.digest().unwrap(), digest);
        snapshot.generation += 1;
        assert_ne!(snapshot.digest().unwrap(), digest);
        snapshot.generation -= 1;
        snapshot.rules[0].action = Action::Deny;
        assert_ne!(snapshot.digest().unwrap(), digest);
        snapshot.rules[0].name = snapshot.rules[1].name.clone();
        assert!(snapshot.digest().is_err());
        snapshot.rules[0].name = "projects/other-project/firewalls/a".into();
        assert!(snapshot.digest().is_err());
    }
}
