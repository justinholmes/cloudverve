use std::collections::BTreeMap;

use cv_api::ApiError;
use cv_fabric::network as wire;
use cv_meta::MetaStore;
use cv_net::model::{Attachment, AttachmentKey, Endpoint, Network, NodeSession, ProjectSnapshot};

use super::ipam::{corrupt, status, NetworkRepo, ProjectState};

impl<S: MetaStore + ?Sized> NetworkRepo<S> {
    pub(super) fn snapshot(
        &self,
        project: &str,
        state: &ProjectState,
        target: &NodeSession,
        sessions: &BTreeMap<String, NodeSession>,
    ) -> Result<ProjectSnapshot, ApiError> {
        let mut endpoints = Vec::new();
        let mut endpoint_ingress_paths = BTreeMap::new();
        for (node, session) in sessions {
            let config = self.settings.endpoints.get(node).ok_or_else(corrupt)?;
            let gateway = state.gateway_macs.get(node).ok_or_else(corrupt)?;
            if gateway.address != config.address {
                return Err(ApiError::FailedPrecondition(format!(
                    "Node {node} underlay address changed while attachments remain"
                )));
            }
            if node != &target.node {
                let path = config.ingress_paths.get(&target.node).ok_or_else(|| {
                    ApiError::FailedPrecondition(format!(
                        "No authorized ingress path from {node} to {}",
                        target.node
                    ))
                })?;
                endpoint_ingress_paths.insert(config.address, path.clone());
            }
            endpoints.push(Endpoint {
                session: session.clone(),
                ip: config.address,
                gateway_mac: gateway.mac,
            });
        }
        Ok(ProjectSnapshot {
            project: project.into(),
            target: target.clone(),
            vni: state.overlay.vni.ok_or_else(corrupt)?,
            revision: state.overlay.revision,
            mtu: self.settings.minimum_underlay_mtu - 50,
            metadata_ip: self.settings.metadata_ip,
            dns_upstreams: self.settings.dns_upstreams.clone(),
            networks: state
                .networks
                .values()
                .map(|(network, _)| network.clone())
                .collect(),
            endpoints,
            endpoint_ingress_paths,
            attachments: state
                .attachments
                .values()
                .map(|(attachment, _)| attachment.clone())
                .collect(),
            gateway: None, // M5.8 supplies the gateway ledger when composing the topology.
        })
    }
}

pub(super) fn preflight_topology<S: MetaStore + ?Sized>(
    repo: &NetworkRepo<S>,
    project: &str,
    state: &ProjectState,
) -> Result<(), ApiError> {
    if state.overlay.vni.is_none() {
        return Ok(());
    }
    // Size the full envelopes for every projected target. A future lease
    // generation can use the largest varint even if a node is currently down.
    let sessions: BTreeMap<_, _> = state
        .members()
        .into_iter()
        .map(|node| {
            (
                node.to_owned(),
                NodeSession {
                    node: node.into(),
                    generation: u64::MAX,
                },
            )
        })
        .collect();
    let unplaced = NodeSession {
        node: "n".repeat(63),
        generation: u64::MAX,
    };
    let targets = sessions
        .is_empty()
        .then_some(&unplaced)
        .into_iter()
        .chain(sessions.values());
    for target in targets {
        let snapshot = repo.snapshot(project, state, target, &sessions)?;
        preflight_snapshot(&snapshot)?;
    }
    Ok(())
}

pub(super) fn preflight_snapshot(snapshot: &ProjectSnapshot) -> Result<(), ApiError> {
    let target = session(&snapshot.target);
    let revision = snapshot.revision;
    let project = &snapshot.project;
    let digest = vec![0; 32];
    // Network command IDs are UUIDs. Build full commands, including admission
    // and reply fields, so envelope overhead is included at the wire boundary.
    let command_id = uuid::Uuid::nil().to_string();
    let ensure = wire::EnsureProjectNetworkCommand {
        idempotency_key: command_id.clone(),
        intent_digest: digest.clone(),
        target: Some(target.clone()),
        intent: Some(wire::ProjectSnapshot {
            project: project.clone(),
            target: Some(target.clone()),
            vni: snapshot.vni,
            revision,
            mtu: snapshot.mtu,
            metadata_ip: snapshot.metadata_ip.into(),
            dns_upstreams: snapshot
                .dns_upstreams
                .iter()
                .copied()
                .map(u32::from)
                .collect(),
            networks: snapshot.networks.iter().map(network).collect(),
            endpoints: snapshot
                .endpoints
                .iter()
                .map(|endpoint| wire::Endpoint {
                    session: Some(session(&endpoint.session)),
                    ip: endpoint.ip.into(),
                    gateway_mac: endpoint.gateway_mac.to_vec(),
                })
                .collect(),
            endpoint_ingress_paths: snapshot
                .endpoint_ingress_paths
                .iter()
                .map(|(&ip, path)| (ip.into(), path.clone()))
                .collect(),
            attachments: snapshot.attachments.iter().map(attachment).collect(),
            gateway: None,
        }),
    };
    wire::preflight_message(&ensure).map_err(status)?;
    let mut local = Vec::new();
    for nic in snapshot
        .attachments
        .iter()
        .filter(|nic| nic.node == snapshot.target.node)
    {
        let key = attachment_key(nic.key);
        local.push(key.clone());
        let attach = wire::AttachVmNetworkCommand {
            idempotency_key: command_id.clone(),
            intent_digest: digest.clone(),
            target: Some(target.clone()),
            intent: Some(wire::AttachVmNetworkRequest {
                project: project.clone(),
                attachment: Some(attachment(nic)),
                topology_revision: revision,
                policy_generation: u64::MAX,
                policy_digest: digest.clone(),
                admission: Some(wire::ForwardingAdmission {
                    project: project.clone(),
                    attachment: Some(key),
                    session: Some(target.clone()),
                    intent_revision: u64::MAX,
                    topology_revision: revision,
                    policy_generation: u64::MAX,
                    policy_digest: digest.clone(),
                }),
            }),
        };
        wire::preflight_message(&attach).map_err(status)?;
    }
    // Each list can be populated by a target's reconciliation observation.
    wire::preflight_message(&wire::ProjectObservation {
        project: project.clone(),
        session: Some(target.clone()),
        topology_revision: revision,
        policy: Some(wire::PolicyAck {
            project: project.clone(),
            generation: u64::MAX,
            digest,
            session: Some(target),
        }),
        staged_attachments: local.clone(),
        active_attachments: local,
        path_ready: true,
        services_ready: true,
        gateway_ready: true,
        gateway_withdrawals: vec![],
    })
    .map_err(status)
}

fn session(session: &NodeSession) -> wire::NodeSession {
    wire::NodeSession {
        node: session.node.clone(),
        generation: session.generation,
    }
}

fn attachment_key(key: AttachmentKey) -> wire::AttachmentKey {
    wire::AttachmentKey {
        id: key.id.as_bytes().to_vec(),
        generation: key.generation,
    }
}

fn attachment(nic: &Attachment) -> wire::Attachment {
    wire::Attachment {
        key: Some(attachment_key(nic.key)),
        vm: nic.vm.clone(),
        nic: nic.nic.clone(),
        network: nic.network.clone(),
        ip: nic.ip.into(),
        mac: nic.mac.to_vec(),
        node: nic.node.clone(),
        primary: nic.primary,
        intent_revision: nic.intent_revision,
    }
}

fn network(network: &Network) -> wire::Network {
    wire::Network {
        name: network.name.clone(),
        cidr: Some(wire::Ipv4Cidr {
            network: network.cidr.network.into(),
            prefix_len: network.cidr.prefix_len.into(),
        }),
        gateway: network.gateway.into(),
        labels: network.labels.clone().into_iter().collect(),
    }
}
