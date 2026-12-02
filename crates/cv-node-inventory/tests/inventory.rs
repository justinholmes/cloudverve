use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    io,
    path::Path,
};

#[cfg(target_os = "linux")]
use cv_node_inventory::collect;
use cv_node_inventory::{
    collect_with_probes, CommandRunner, Component, ComponentProbe, ComponentStatus, Error,
    InterfaceAddress, Inventory, InventoryConfig, IpNetlinkProbe, NetlinkProbe, Role,
    SystemComponentProbe, MAX_INVENTORY_BYTES,
};

const ROLES: [Role; 4] = [Role::Control, Role::Compute, Role::Storage, Role::Lb];
const COMPONENTS: [Component; 6] = [
    Component::CloudHypervisor,
    Component::Drbd,
    Component::Drbdadm,
    Component::Nvmet,
    Component::Xdp,
    Component::Nftables,
];

fn fixture_config() -> InventoryConfig {
    InventoryConfig {
        root: Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/host"),
        memory_reserve_bytes: 512 * 1024 * 1024,
        ..InventoryConfig::default()
    }
}

fn addr(address: &str, prefix_len: u8) -> InterfaceAddress {
    InterfaceAddress {
        address: address.parse().unwrap(),
        prefix_len,
    }
}

struct FixtureNetlink;

impl NetlinkProbe for FixtureNetlink {
    fn addresses(&self) -> Result<BTreeMap<String, Vec<InterfaceAddress>>, Error> {
        Ok([
            (
                "eth0".to_owned(),
                vec![addr("2001:db8::2", 64), addr("192.0.2.2", 24)],
            ),
            ("lo".to_owned(), vec![addr("127.0.0.1", 8)]),
        ]
        .into())
    }
}

#[derive(Default)]
struct FixtureComponents {
    missing: BTreeSet<Component>,
    calls: RefCell<Vec<Component>>,
}

impl ComponentProbe for FixtureComponents {
    fn probe(&self, component: Component, _: &Path, _: &str) -> Result<ComponentStatus, Error> {
        self.calls.borrow_mut().push(component);
        if self.missing.contains(&component) {
            return Ok(ComponentStatus::Missing);
        }
        Ok(ComponentStatus::Present {
            version: Some("1.0.0".to_owned()),
        })
    }
}

#[test]
fn parses_fixture_host() {
    let components = FixtureComponents::default();
    let inventory =
        collect_with_probes(&fixture_config(), &ROLES, &FixtureNetlink, &components).unwrap();
    assert_eq!(inventory.cpu.model.as_deref(), Some("Synthetic Processor"));
    assert_eq!(inventory.cpu.sockets, 2);
    assert_eq!(inventory.cpu.cores, 2);
    assert_eq!(inventory.cpu.threads, 4);
    assert_eq!(inventory.cpu.numa_nodes, 2);
    assert_eq!(
        inventory.cpu.flags,
        ["fpu".to_owned(), "sse2".to_owned()].into()
    );
    assert_eq!(inventory.memory.total_bytes, 4 * 1024 * 1024 * 1024);
    assert_eq!(inventory.memory.allocatable_bytes, 3584 * 1024 * 1024);

    let [first, second] = inventory.block_devices.as_slice() else {
        panic!("expected two block devices");
    };
    assert_eq!(first.path, Path::new("/dev/vda"));
    assert_eq!(first.size_bytes, 8192 * 512);
    assert!(!first.rotational);
    assert_eq!(first.model.as_deref(), Some("Synthetic Disk"));
    assert_eq!(second.path, Path::new("/dev/vdb"));
    assert_eq!(second.size_bytes, 4096 * 512);
    assert!(second.rotational);
    assert_eq!(second.model, None);
    assert!(!second.reserved);

    let [eth, lo] = inventory.network_interfaces.as_slice() else {
        panic!("expected two network interfaces");
    };
    assert_eq!(eth.name, "eth0");
    assert_eq!(eth.mac, "02:00:00:00:00:01");
    assert_eq!(eth.mtu, 1500);
    assert_eq!(eth.speed_mbps, Some(1000));
    assert_eq!(
        eth.addresses,
        [addr("192.0.2.2", 24), addr("2001:db8::2", 64)]
    );
    assert_eq!(lo.name, "lo");
    assert_eq!(lo.speed_mbps, None);
    assert_eq!(lo.addresses, [addr("127.0.0.1", 8)]);
    assert_eq!(inventory.kernel_version, "6.12.0-fixture");

    assert!(ROLES.into_iter().all(|role| inventory.role_ready(role)));
    assert_eq!(components.calls.into_inner(), COMPONENTS);
    let json = inventory.to_json().unwrap();
    assert_eq!(inventory.serialized_size().unwrap(), json.len());
    assert_eq!(
        serde_json::from_slice::<Inventory>(&json).unwrap(),
        inventory
    );
    assert_eq!(serde_json::to_string(&Role::Lb).unwrap(), "\"lb\"");
    assert_eq!(
        serde_json::to_string(&Component::CloudHypervisor).unwrap(),
        "\"cloud-hypervisor\""
    );
}

#[test]
fn reserve_cannot_underflow_allocatable_memory() {
    let config = InventoryConfig {
        memory_reserve_bytes: u64::MAX,
        ..fixture_config()
    };
    let inventory =
        collect_with_probes(&config, &[], &FixtureNetlink, &FixtureComponents::default()).unwrap();
    assert_eq!(inventory.memory.allocatable_bytes, 0);
    assert_eq!(
        inventory.components.keys().copied().collect::<Vec<_>>(),
        [Component::Nftables]
    );
}

#[test]
fn missing_component_marks_role_unready() {
    for (component, unavailable) in [
        (Component::CloudHypervisor, &[Role::Compute][..]),
        (Component::Drbd, &[Role::Storage][..]),
        (Component::Drbdadm, &[Role::Storage][..]),
        (Component::Nvmet, &[Role::Storage][..]),
        (Component::Xdp, &[Role::Lb][..]),
        (Component::Nftables, &ROLES[..]),
    ] {
        let probe = FixtureComponents {
            missing: [component].into(),
            ..FixtureComponents::default()
        };
        let inventory =
            collect_with_probes(&fixture_config(), &ROLES, &FixtureNetlink, &probe).unwrap();
        assert_eq!(inventory.components[&component], ComponentStatus::Missing);
        for role in ROLES {
            assert_eq!(inventory.role_ready(role), !unavailable.contains(&role));
        }
    }
}

#[test]
fn oversized_inventory_rejected() {
    let mut inventory = collect_with_probes(
        &fixture_config(),
        &[],
        &FixtureNetlink,
        &FixtureComponents::default(),
    )
    .unwrap();
    let initial_size = inventory.serialized_size().unwrap();
    inventory
        .kernel_version
        .push_str(&"a".repeat(MAX_INVENTORY_BYTES - initial_size));
    assert_eq!(inventory.to_json().unwrap().len(), MAX_INVENTORY_BYTES);
    inventory.kernel_version.push('é');
    assert!(matches!(
        inventory.to_json(),
        Err(Error::Oversized { size }) if size == MAX_INVENTORY_BYTES + 2
    ));

    struct OversizedComponent;
    impl ComponentProbe for OversizedComponent {
        fn probe(&self, _: Component, _: &Path, _: &str) -> Result<ComponentStatus, Error> {
            Ok(ComponentStatus::Present {
                version: Some("a".repeat(MAX_INVENTORY_BYTES)),
            })
        }
    }
    assert!(matches!(
        collect_with_probes(&fixture_config(), &[], &FixtureNetlink, &OversizedComponent),
        Err(Error::Oversized { .. })
    ));
}

struct FixtureCommands;

impl CommandRunner for FixtureCommands {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<Option<Vec<u8>>> {
        let output: &[u8] = match (program, args) {
            ("ip", ["-j", "addr"]) => include_bytes!("fixtures/ip-addr.json"),
            ("bpftool", ["-j", "feature", "probe", "kernel"]) => {
                include_bytes!("fixtures/bpftool-features.json")
            }
            ("cloud-hypervisor", ["--version"]) => b"cloud-hypervisor 1.0.0\n",
            ("drbdadm", ["--version"]) => b"DRBD_KERNEL_VERSION=9.0.0\nDRBDADM_VERSION=9.0.1\n",
            ("nft", ["--version"]) => b"nftables v1.0.0\n",
            _ => panic!("unexpected command {program} {args:?}"),
        };
        Ok(Some(output.to_vec()))
    }
}

#[test]
fn real_probes_parse_fixture_command_outputs() {
    let commands = FixtureCommands;
    let config = fixture_config();
    let inventory = collect_with_probes(
        &config,
        &ROLES,
        &IpNetlinkProbe::new(&commands),
        &SystemComponentProbe::new(&commands),
    )
    .unwrap();
    assert_eq!(inventory.network_interfaces.len(), 2);
    assert_eq!(
        inventory.network_interfaces[0].addresses,
        [addr("192.0.2.2", 24), addr("2001:db8::2", 64)]
    );
    assert_eq!(
        inventory.network_interfaces[1].addresses,
        [addr("127.0.0.1", 8)]
    );
    assert!(ROLES.into_iter().all(|role| inventory.role_ready(role)));
    for (component, version) in [
        (Component::CloudHypervisor, Some("cloud-hypervisor 1.0.0")),
        (Component::Drbd, Some("9.0.0")),
        (Component::Drbdadm, Some("9.0.1")),
        (Component::Nvmet, None),
        (Component::Xdp, Some("6.12.0-fixture")),
        (Component::Nftables, Some("nftables v1.0.0")),
    ] {
        assert_eq!(
            inventory.components[&component],
            ComponentStatus::Present {
                version: version.map(str::to_owned),
            }
        );
    }
}

#[test]
fn unavailable_capability_or_binary_is_reported_missing() {
    struct UnavailableCommands;
    impl CommandRunner for UnavailableCommands {
        fn run(&self, program: &str, _: &[&str]) -> io::Result<Option<Vec<u8>>> {
            match program {
                "bpftool" => Ok(Some(
                    br#"{"program_types":{"have_xdp_prog_type":false}}"#.to_vec(),
                )),
                "nft" => Err(io::ErrorKind::NotFound.into()),
                "drbdadm" => Ok(None),
                _ => panic!("unexpected command {program}"),
            }
        }
    }
    let config = fixture_config();
    let probe = SystemComponentProbe::new(&UnavailableCommands);
    for component in [Component::Xdp, Component::Nftables, Component::Drbdadm] {
        assert_eq!(
            probe
                .probe(component, &config.root, "6.12.0-fixture")
                .unwrap(),
            ComponentStatus::Missing
        );
    }
    assert_eq!(
        probe
            .probe(
                Component::Drbd,
                &config.root.canonicalize().unwrap().join("proc"),
                "6.12.0-fixture"
            )
            .unwrap(),
        ComponentStatus::Missing
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "Controller: requires a Linux host with ip and access to its netlink socket"]
fn real_host_smoke() {
    let inventory = collect(Path::new("/"), &[Role::Control]).unwrap();
    assert!(inventory.cpu.threads > 0);
    assert!(inventory.memory.total_bytes > 0);
    assert!(!inventory.kernel_version.is_empty());
    assert!(inventory.network_interfaces.iter().any(|interface| {
        interface.name == "lo"
            && interface
                .addresses
                .iter()
                .any(|address| address.address.is_loopback())
    }));
    assert!(inventory.validate_size().is_ok());
}
