use cv_net::model::{
    AttachVmNetworkRequest, Attachment, AttachmentKey, Endpoint, FirewallSnapshot, Ipv4Cidr,
    Network, NodeSession, ProjectSnapshot,
};
use uuid::Uuid;

pub fn topology() -> ProjectSnapshot {
    let target = NodeSession {
        node: "compute-a".into(),
        generation: 7,
    };
    let project = "example-project".to_owned();
    let network = Network {
        name: format!("projects/{project}/networks/backend"),
        cidr: Ipv4Cidr {
            network: "10.0.0.0".parse().unwrap(),
            prefix_len: 24,
        },
        gateway: "10.0.0.1".parse().unwrap(),
        labels: Default::default(),
    };
    ProjectSnapshot {
        project,
        target: target.clone(),
        vni: 77,
        revision: 10,
        mtu: 1450,
        metadata_ip: "169.254.169.254".parse().unwrap(),
        dns_upstreams: Vec::new(),
        networks: vec![network.clone()],
        endpoints: vec![Endpoint {
            session: target,
            ip: "192.0.2.10".parse().unwrap(),
            gateway_mac: [2, 0, 0, 0, 0, 1],
        }],
        endpoint_ingress_paths: Default::default(),
        attachments: vec![Attachment {
            key: AttachmentKey {
                id: Uuid::from_u128(42),
                generation: 4,
            },
            vm: "projects/example-project/zones/east/vms/vm-one".into(),
            nic: "primary".into(),
            network: network.name,
            ip: "10.0.0.2".parse().unwrap(),
            mac: [2, 0, 0, 0, 0, 2],
            node: "compute-a".into(),
            primary: true,
            intent_revision: 11,
        }],
        gateway: None,
    }
}

pub fn policy(topology: &ProjectSnapshot) -> FirewallSnapshot {
    FirewallSnapshot {
        project: topology.project.clone(),
        generation: 0,
        rules: Vec::new(),
    }
}

pub fn stage(topology: &ProjectSnapshot, policy: &FirewallSnapshot) -> AttachVmNetworkRequest {
    AttachVmNetworkRequest {
        project: topology.project.clone(),
        attachment: topology.attachments[0].clone(),
        topology_revision: topology.revision,
        policy_generation: policy.generation,
        policy_digest: policy.digest().unwrap(),
        admission: None,
    }
}
