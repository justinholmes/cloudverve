use cv_fabric::network as pb;
use cv_net::model as net;

use super::{invalid, Status};

type Decode<T> = Result<T, Status>;

#[allow(clippy::result_large_err)]
pub(super) fn required<T>(value: Option<T>) -> Decode<T> {
    value.ok_or_else(|| invalid("missing network command field"))
}

#[allow(clippy::result_large_err)]
pub(super) fn digest(bytes: Vec<u8>) -> Decode<net::SnapshotDigest> {
    bytes
        .try_into()
        .map_err(|_| invalid("invalid network digest length"))
}

pub(super) fn session(message: pb::NodeSession) -> net::NodeSession {
    net::NodeSession {
        node: message.node,
        generation: message.generation,
    }
}

#[allow(clippy::result_large_err)]
fn key(message: pb::AttachmentKey) -> Decode<net::AttachmentKey> {
    let id = uuid::Uuid::from_slice(&message.id).map_err(|_| invalid("invalid attachment ID"))?;
    if id.is_nil() || message.generation == 0 {
        return Err(invalid("invalid attachment key"));
    }
    Ok(net::AttachmentKey {
        id,
        generation: message.generation,
    })
}

#[allow(clippy::result_large_err)]
fn attachment(message: pb::Attachment) -> Decode<net::Attachment> {
    Ok(net::Attachment {
        key: key(required(message.key)?)?,
        vm: message.vm,
        nic: message.nic,
        network: message.network,
        ip: message.ip.into(),
        mac: message
            .mac
            .try_into()
            .map_err(|_| invalid("invalid attachment MAC"))?,
        node: message.node,
        primary: message.primary,
        intent_revision: message.intent_revision,
    })
}

#[allow(clippy::result_large_err)]
fn cidr(message: pb::Ipv4Cidr) -> Decode<net::Ipv4Cidr> {
    Ok(net::Ipv4Cidr {
        network: message.network.into(),
        prefix_len: message
            .prefix_len
            .try_into()
            .map_err(|_| invalid("invalid prefix length"))?,
    })
}

#[allow(clippy::result_large_err)]
fn endpoint(message: pb::Endpoint) -> Decode<net::Endpoint> {
    Ok(net::Endpoint {
        session: session(required(message.session)?),
        ip: message.ip.into(),
        gateway_mac: message
            .gateway_mac
            .try_into()
            .map_err(|_| invalid("invalid gateway MAC"))?,
    })
}

#[allow(clippy::result_large_err)]
fn block(message: pb::NatBlock) -> Decode<net::NatBlock> {
    let space = match pb::NatSpace::try_from(message.space) {
        Ok(pb::NatSpace::Tcp) => net::NatSpace::Tcp,
        Ok(pb::NatSpace::Udp) => net::NatSpace::Udp,
        Ok(pb::NatSpace::IcmpEcho) => net::NatSpace::IcmpEcho,
        _ => return Err(invalid("unknown NAT protocol space")),
    };
    if message.index >= 64 {
        return Err(invalid("invalid NAT block index"));
    }
    Ok(net::NatBlock {
        gateway: message.gateway.into(),
        space,
        index: message.index as u16,
    })
}

#[allow(clippy::result_large_err)]
fn gateway(message: pb::GatewaySnapshot) -> Decode<net::GatewaySnapshot> {
    Ok(net::GatewaySnapshot {
        project: message.project,
        uplink: message.uplink.into(),
        transit: message.transit.into(),
        blocks: message
            .blocks
            .into_iter()
            .map(block)
            .collect::<Decode<_>>()?,
        revision: message.revision,
    })
}

#[allow(clippy::result_large_err)]
fn network(message: pb::Network) -> Decode<net::Network> {
    Ok(net::Network {
        name: message.name,
        cidr: cidr(required(message.cidr)?)?,
        gateway: message.gateway.into(),
        labels: message.labels,
    })
}

#[allow(clippy::result_large_err)]
pub(super) fn topology(message: pb::ProjectSnapshot) -> Decode<net::ProjectSnapshot> {
    Ok(net::ProjectSnapshot {
        project: message.project,
        target: session(required(message.target)?),
        vni: message.vni,
        revision: message.revision,
        mtu: message.mtu,
        metadata_ip: message.metadata_ip.into(),
        dns_upstreams: message.dns_upstreams.into_iter().map(Into::into).collect(),
        networks: message
            .networks
            .into_iter()
            .map(network)
            .collect::<Decode<_>>()?,
        endpoints: message
            .endpoints
            .into_iter()
            .map(endpoint)
            .collect::<Decode<_>>()?,
        endpoint_ingress_paths: message
            .endpoint_ingress_paths
            .into_iter()
            .map(|(ip, path)| (ip.into(), path))
            .collect(),
        attachments: message
            .attachments
            .into_iter()
            .map(attachment)
            .collect::<Decode<_>>()?,
        gateway: message.gateway.map(gateway).transpose()?,
    })
}

#[allow(clippy::result_large_err)]
fn admission(message: pb::ForwardingAdmission) -> Decode<net::ForwardingAdmission> {
    Ok(net::ForwardingAdmission {
        project: message.project,
        attachment: key(required(message.attachment)?)?,
        session: session(required(message.session)?),
        intent_revision: message.intent_revision,
        topology_revision: message.topology_revision,
        policy_generation: message.policy_generation,
        policy_digest: digest(message.policy_digest)?,
    })
}

#[allow(clippy::result_large_err)]
pub(super) fn attach(message: pb::AttachVmNetworkRequest) -> Decode<net::AttachVmNetworkRequest> {
    Ok(net::AttachVmNetworkRequest {
        project: message.project,
        attachment: attachment(required(message.attachment)?)?,
        topology_revision: message.topology_revision,
        policy_generation: message.policy_generation,
        policy_digest: digest(message.policy_digest)?,
        admission: message.admission.map(admission).transpose()?,
    })
}

#[allow(clippy::result_large_err)]
pub(super) fn detach(message: pb::DetachVmNetworkRequest) -> Decode<net::DetachVmNetworkRequest> {
    Ok(net::DetachVmNetworkRequest {
        project: message.project,
        attachment: key(required(message.attachment)?)?,
        intent_revision: message.intent_revision,
    })
}

pub(super) fn remove(
    message: pb::RemoveProjectNetworkRequest,
) -> Decode<net::RemoveProjectNetworkRequest> {
    Ok(net::RemoveProjectNetworkRequest {
        project: message.project,
        topology_revision: message.topology_revision,
    })
}

#[allow(clippy::result_large_err)]
fn ports(message: pb::PortRange) -> Decode<(u16, u16)> {
    Ok((
        message
            .first
            .try_into()
            .map_err(|_| invalid("invalid first port"))?,
        message
            .last
            .try_into()
            .map_err(|_| invalid("invalid last port"))?,
    ))
}

#[allow(clippy::result_large_err)]
fn rule(message: pb::FirewallRule) -> Decode<net::FirewallRule> {
    let direction = match pb::Direction::try_from(message.direction) {
        Ok(pb::Direction::Ingress) => net::Direction::Ingress,
        Ok(pb::Direction::Egress) => net::Direction::Egress,
        _ => return Err(invalid("unknown firewall direction")),
    };
    let action = match pb::Action::try_from(message.action) {
        Ok(pb::Action::Allow) => net::Action::Allow,
        Ok(pb::Action::Deny) => net::Action::Deny,
        _ => return Err(invalid("unknown firewall action")),
    };
    let protocol = match pb::Protocol::try_from(message.protocol) {
        Ok(pb::Protocol::Any) => net::Protocol::Any,
        Ok(pb::Protocol::Tcp) => net::Protocol::Tcp,
        Ok(pb::Protocol::Udp) => net::Protocol::Udp,
        Ok(pb::Protocol::Icmp) => net::Protocol::Icmp,
        _ => return Err(invalid("unknown firewall protocol")),
    };
    Ok(net::FirewallRule {
        name: message.name,
        priority: message
            .priority
            .try_into()
            .map_err(|_| invalid("invalid rule priority"))?,
        direction,
        action,
        protocol,
        source: message.source.map(cidr).transpose()?,
        destination: message.destination.map(cidr).transpose()?,
        destination_ports: message.destination_ports.map(ports).transpose()?,
    })
}

#[allow(clippy::result_large_err)]
pub(super) fn policy(message: pb::FirewallSnapshot) -> Decode<net::FirewallSnapshot> {
    Ok(net::FirewallSnapshot {
        project: message.project,
        generation: message.generation,
        rules: message.rules.into_iter().map(rule).collect::<Decode<_>>()?,
    })
}

fn encode_session(session: net::NodeSession) -> pb::NodeSession {
    pb::NodeSession {
        node: session.node,
        generation: session.generation,
    }
}

fn encode_key(key: net::AttachmentKey) -> pb::AttachmentKey {
    pb::AttachmentKey {
        id: key.id.as_bytes().to_vec(),
        generation: key.generation,
    }
}

fn encode_nat_block(block: net::NatBlock) -> pb::NatBlock {
    pb::NatBlock {
        gateway: block.gateway.into(),
        space: match block.space {
            net::NatSpace::Tcp => pb::NatSpace::Tcp,
            net::NatSpace::Udp => pb::NatSpace::Udp,
            net::NatSpace::IcmpEcho => pb::NatSpace::IcmpEcho,
        }
        .into(),
        index: block.index.into(),
    }
}

pub(super) fn policy_ack(policy: net::PolicyAck) -> pb::PolicyAck {
    pb::PolicyAck {
        project: policy.project,
        generation: policy.generation,
        digest: policy.digest.to_vec(),
        session: Some(encode_session(policy.session)),
    }
}

pub(super) fn observation(state: net::ProjectObservation) -> pb::ProjectObservation {
    pb::ProjectObservation {
        project: state.project,
        session: Some(encode_session(state.session)),
        topology_revision: state.topology_revision,
        policy: state.policy.map(policy_ack),
        staged_attachments: state
            .staged_attachments
            .into_iter()
            .map(encode_key)
            .collect(),
        active_attachments: state
            .active_attachments
            .into_iter()
            .map(encode_key)
            .collect(),
        path_ready: state.path_ready,
        services_ready: state.services_ready,
        gateway_ready: state.gateway_ready,
        gateway_withdrawals: state
            .gateway_withdrawals
            .into_iter()
            .map(|proof| pb::NatRetirementProof {
                project: proof.project,
                session: Some(encode_session(proof.session)),
                gateway: proof.gateway.into(),
                revision: proof.revision,
                blocks: proof.blocks.into_iter().map(encode_nat_block).collect(),
            })
            .collect(),
    }
}

pub(super) fn withdrawal(proof: net::WithdrawalProof) -> pb::WithdrawalProof {
    pb::WithdrawalProof {
        project: proof.project,
        attachment: Some(encode_key(proof.attachment)),
        node: proof.node,
        intent_revision: proof.intent_revision,
    }
}
