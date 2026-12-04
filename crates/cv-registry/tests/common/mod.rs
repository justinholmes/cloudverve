use cv_node_inventory::{Component, ComponentStatus, Cpu, Inventory, Memory};
use cv_registry::{
    AgentFields, DrainState, NodeAssignment, OperatorFields, RegistrationRequest, Role,
};
use uuid::Uuid;

pub fn underlay() -> cv_registry::UnderlayConfig {
    cv_registry::UnderlayConfig {
        interface: "fabric0".into(),
        endpoint: "192.0.2.10".parse().unwrap(),
        ingress_path: "fabric0".into(),
        path_mtu: 1500,
    }
}

pub const REGION: &str = "region-a";
pub const NODE: &str = "node-a";
pub const NODE_KEY: &[u8] = b"nodes/node-a";
pub const ALIVE_KEY: &[u8] = b"nodes/node-a/alive";
pub const INVENTORY_KEY: &[u8] = b"nodes/node-a/inventory";

pub fn assignment() -> NodeAssignment {
    NodeAssignment::new(REGION, NODE, Uuid::from_u128(100)).unwrap()
}

pub fn operator() -> OperatorFields {
    OperatorFields {
        zone: "zone-a".into(),
        roles: vec![Role::Compute, Role::Storage],
        labels: [("pool".into(), "general".into())].into(),
        schedulable: true,
        underlay: Some(underlay()),
        drain: DrainState::None,
    }
}

pub fn request(expected_generation: u64, id: u128) -> RegistrationRequest {
    RegistrationRequest {
        expected_generation,
        request_id: Uuid::from_u128(id),
        agent: AgentFields {
            fabric_address: "192.0.2.10:443".into(),
            version: "1.2.3".into(),
        },
        inventory: Inventory {
            boot_id: None,
            cpu: Cpu {
                model: None,
                sockets: 1,
                cores: 2,
                threads: 2,
                numa_nodes: 1,
                flags: Default::default(),
            },
            memory: Memory {
                total_bytes: 8192,
                allocatable_bytes: 4096,
            },
            block_devices: vec![],
            network_interfaces: vec![cv_node_inventory::NetworkInterface {
                name: underlay().interface,
                mac: "02:00:00:00:00:01".into(),
                mtu: 1500,
                speed_mbps: None,
                addresses: vec![cv_node_inventory::InterfaceAddress {
                    address: underlay().endpoint.into(),
                    prefix_len: 24,
                }],
            }],
            kernel_version: "first".into(),
            components: [Component::CloudHypervisor, Component::Nftables]
                .map(|component| (component, ComponentStatus::Present { version: None }))
                .into(),
            network: Some(cv_node_inventory::NetworkReadiness {
                ready: true,
                interface: underlay().interface,
                endpoint: underlay().endpoint,
                min_usable_underlay_mtu: 1500,
            }),
            storage: None,
        },
    }
}
