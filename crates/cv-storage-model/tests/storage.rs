use std::{
    fs,
    io::Read,
    os::unix::fs::{symlink, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::mpsc,
    thread,
    time::Duration,
};

use crate::{
    apply::apply_fixture as apply, verify_fence, AdrFam, AnaState, AppliedFence, ApplyOperation,
    DrbdBacking, DrbdCredentialRef, DrbdNode, DrbdPeer, DrbdResource, DrbdRole, DrbdVolume,
    Geometry, HostNqn, Namespace, NamespaceBacking, NvmetConfig, OnNoQuorum, Port, Protocol,
    Quorum, SecretRef, StorageError, Subsystem, TrType,
};
use serde::{
    de::value::{Error as DeserializeError, StrDeserializer},
    Deserialize,
};
use tempfile::{tempdir, TempDir};

const SUBSYSTEM: &str = "nqn.2026-01.internal.example:cv:volume-a";
const STALE: &str = "nqn.2026-01.internal.example:cv:stale";
const FOREIGN: &str = "nqn.2026-01.internal.example:other-cv:cv:volume-a";
const HOST: &str = "nqn.2026-01.internal.example:compute-a";
const REVOKED: &str = "nqn.2026-01.internal.example:compute-b";
const KEY: &str = "DHHC-1:00:example-test-value:";

struct Target {
    _temp: TempDir,
    root: PathBuf,
    state: PathBuf,
}

impl Target {
    fn new() -> Self {
        let temp = tempdir().unwrap();
        let root = temp.path().join("nvmet");
        fs::create_dir(&root).unwrap();
        let state = temp.path().join("state");
        Self {
            _temp: temp,
            root,
            state,
        }
    }

    fn path(&self) -> &Path {
        &self.root
    }

    fn state(&self) -> &Path {
        &self.state
    }
}

fn resource() -> DrbdResource {
    DrbdResource {
        name: "volume-a".into(),
        port: 7789,
        protocol: Protocol::C,
        quorum: Quorum::Majority,
        on_no_quorum: OnNoQuorum::IoError,
        nodes: [
            ("storage-a.example.internal", "192.0.2.10:7789", false),
            ("storage-b.example.internal", "192.0.2.11:7789", false),
            ("storage-c.example.internal", "192.0.2.12:7789", true),
        ]
        .into_iter()
        .enumerate()
        .map(|(index, (host, address, diskless))| DrbdNode {
            host: host.into(),
            node_id: index as u8,
            address: address.parse().unwrap(),
            role: if diskless {
                DrbdRole::Tiebreaker
            } else {
                DrbdRole::Diskful
            },
            backing: if diskless {
                Default::default()
            } else {
                [(
                    0,
                    DrbdBacking {
                        data: format!("/dev/example/{index}-volume-a").into(),
                        metadata: (index == 1).then(|| "/dev/example/1-volume-a-meta".into()),
                    },
                )]
                .into()
            },
        })
        .collect(),
        volumes: vec![DrbdVolume {
            number: 0,
            minor: 10,
        }],
        peers: [[0, 1], [0, 2], [1, 2]].into_iter().map(peer).collect(),
    }
}

fn peer(node_ids: [u8; 2]) -> DrbdPeer {
    DrbdPeer {
        node_ids,
        credential: DrbdCredentialRef {
            id: uuid::Uuid::from_u128(
                0x10000000_0000_4000_8000_000000000000 + u128::from(u16::from_be_bytes(node_ids)),
            ),
            version: 7.try_into().unwrap(),
        },
    }
}

fn drbd_secret(peer: &DrbdPeer) -> Result<zeroize::Zeroizing<String>, StorageError> {
    if peer.credential.version.get() != 7 {
        return Err(StorageError::Secret);
    }
    let [left, right] = peer.node_ids;
    Ok(zeroize::Zeroizing::new(format!(
        "fixture-peer-{left}-{right}"
    )))
}

fn render(resource: &DrbdResource) -> zeroize::Zeroizing<String> {
    resource
        .resolve(None, drbd_secret)
        .map(|resolved| resolved.render())
        .unwrap_or_default()
}

#[test]
fn res_render_two_diskful_one_diskless() {
    let resource = resource();
    resource.validate().unwrap();
    assert_eq!(
        render(&resource).as_str(),
        include_str!("fixtures/replicated.res")
    );
}

#[test]
fn res_checks_peer_credential_length() {
    let resource = resource();
    let resolve = |len| {
        resource.resolve(None, |peer| {
            if peer.node_ids == [0, 1] {
                Ok(zeroize::Zeroizing::new("a".repeat(len)))
            } else {
                drbd_secret(peer)
            }
        })
    };
    assert!(resolve(63).is_ok());

    assert!(matches!(
        resolve(64),
        Err(StorageError::Invalid("invalid DRBD peer credential length"))
    ));
}

#[test]
fn res_rejects_injection() {
    for ch in [' ', '{', '}', '"', '\n', '\r', '\t', '#', '\\', '\'', ';'] {
        let mut resource = resource();
        resource.name.push(ch);
        assert!(resource.validate().is_err());
        assert!(render(&resource).is_empty());

        let mut resource = self::resource();
        resource.nodes[0].host.push(ch);
        assert!(resource.validate().is_err());
        assert!(render(&resource).is_empty());

        let mut resource = self::resource();
        resource.nodes[0].backing.get_mut(&0).unwrap().data = format!("/dev/example/a{ch}b").into();
        assert!(resource.validate().is_err());
        assert!(render(&resource).is_empty());
    }
}

#[test]
fn res_requires_quorum_majority_io_error() {
    assert!(Quorum::deserialize(StrDeserializer::<DeserializeError>::new("Off")).is_err());
    assert!(
        OnNoQuorum::deserialize(StrDeserializer::<DeserializeError>::new("SuspendIo")).is_err()
    );
    assert!(Protocol::deserialize(StrDeserializer::<DeserializeError>::new("A")).is_err());

    let mut resource = resource();
    resource.nodes[1].role = DrbdRole::Tiebreaker;
    assert!(resource.validate().is_err());
    assert!(render(&resource).is_empty());
}

#[test]
fn res_checks_node_endpoints_and_volumes() {
    let mut invalid = resource();
    invalid.nodes[1].node_id = invalid.nodes[0].node_id;
    assert!(invalid.validate().is_err());
    invalid.nodes[1].node_id = 32;
    assert!(invalid.validate().is_err());
    invalid.nodes[1].node_id = 31;
    invalid.peers = [[0, 31], [0, 2], [31, 2]].into_iter().map(peer).collect();
    invalid.validate().unwrap();
    invalid.nodes[1].address = invalid.nodes[0].address;
    assert!(invalid.validate().is_err());
    invalid.nodes[1].address = "192.0.2.11:1".parse().unwrap();
    assert!(invalid.validate().is_err());
    invalid.nodes[1].address = "192.0.2.11:7789".parse().unwrap();
    invalid.nodes[0].backing.get_mut(&0).unwrap().data = "dev/example/relative".into();
    assert!(invalid.validate().is_err());
}

fn desired() -> NvmetConfig {
    NvmetConfig {
        subsystems: vec![Subsystem {
            nqn: SUBSYSTEM.into(),
            fence_generation: 0,
            allow_any_host: false,
            hosts: vec![HostNqn {
                nqn: HOST.into(),
                dhchap_key: None,
                dhchap_ctrl_key: None,
            }],
            namespaces: vec![Namespace {
                nsid: 1,
                device_path: "/dev/drbd10".into(),
                ana_group: 2,
                enabled: true,
                disk_uid: uuid::Uuid::nil(),
                geometry: Geometry {
                    size_bytes: 0,
                    logical_block_size: 0,
                },
                backing: NamespaceBacking::Serving,
            }],
        }],
        ports: vec![Port {
            id: 1,
            trtype: TrType::Tcp,
            adrfam: AdrFam::Ipv4,
            traddr: "192.0.2.10".parse().unwrap(),
            trsvcid: 4420,
            ana_groups: [(1, AnaState::Optimized), (2, AnaState::Optimized)].into(),
            subsystems: vec![SUBSYSTEM.into()],
            tls_psks: None,
        }],
    }
}

fn no_secrets(_: &SecretRef) -> Option<String> {
    None
}

fn subsystem(nqn: &str) -> PathBuf {
    Path::new("subsystems").join(nqn)
}

fn assert_link(root: &Path, path: &Path, target: &Path) {
    let link = root.join(path);
    assert!(link.symlink_metadata().unwrap().is_symlink());
    assert_eq!(
        link.canonicalize().unwrap(),
        root.join(target).canonicalize().unwrap()
    );
}

fn assert_attr(root: &Path, path: impl AsRef<Path>, expected: &str) {
    assert_eq!(
        fs::read_to_string(root.join(path))
            .unwrap()
            .trim_end_matches('\n'),
        expected
    );
}

#[test]
fn applier_creates_full_tree() {
    let tmp = Target::new();
    let root = tmp.path();
    let report = apply(root, tmp.state(), &desired(), &no_secrets).unwrap();

    let subsys = subsystem(SUBSYSTEM);
    assert_attr(root, subsys.join("attr_allow_any_host"), "0");
    assert_attr(root, subsys.join("namespaces/1/device_path"), "/dev/drbd10");
    assert_attr(root, subsys.join("namespaces/1/ana_grpid"), "2");
    assert_attr(root, subsys.join("namespaces/1/enable"), "1");
    assert_attr(root, "ports/1/addr_trtype", "tcp");
    assert_attr(root, "ports/1/addr_adrfam", "ipv4");
    assert_attr(root, "ports/1/addr_traddr", "192.0.2.10");
    assert_attr(root, "ports/1/addr_trsvcid", "4420");
    assert_attr(root, "ports/1/ana_groups/2/ana_state", "optimized");
    assert_link(
        root,
        &subsys.join("allowed_hosts").join(HOST),
        &Path::new("hosts").join(HOST),
    );
    let port_link = Path::new("ports/1/subsystems").join(SUBSYSTEM);
    assert_link(root, &port_link, &subsys);
    assert_eq!(
        report.operations.last(),
        Some(&ApplyOperation::Link(port_link))
    );
}

#[test]
fn applier_idempotent_second_run_noop() {
    let tmp = Target::new();
    let mut desired = desired();
    desired.subsystems[0].hosts[0].dhchap_key = Some(SecretRef("compute-a-key".into()));
    let secrets = |_: &SecretRef| Some(KEY.into());
    assert!(!apply(tmp.path(), tmp.state(), &desired, &secrets)
        .unwrap()
        .is_empty());

    // Real configfs readback generally includes a trailing newline.
    fs::write(
        tmp.path().join("ports/1/ana_groups/2/ana_state"),
        "optimized\n",
    )
    .unwrap();
    assert!(apply(tmp.path(), tmp.state(), &desired, &secrets)
        .unwrap()
        .is_empty());
}

#[test]
fn applier_converges_after_partial_apply() {
    let tmp = Target::new();
    let root = tmp.path();
    let mut old = desired();
    let mut stale = old.subsystems[0].clone();
    stale.nqn = STALE.into();
    old.subsystems.push(stale);
    old.ports[0].subsystems.push(STALE.into());
    old.subsystems[0].namespaces[0].device_path = "/dev/drbd11".into();
    apply(root, tmp.state(), &old, &no_secrets).unwrap();

    let current = subsystem(SUBSYSTEM);
    let stale = subsystem(STALE);
    fs::remove_file(root.join(stale.join("allowed_hosts").join(HOST))).unwrap();
    fs::remove_file(root.join(Path::new("ports/1/subsystems").join(STALE))).unwrap();
    fs::write(root.join(current.join("namespaces/1/enable")), "0\n").unwrap();
    fs::write(
        root.join(current.join("namespaces/1/device_path")),
        "/dev/drbd10\n",
    )
    .unwrap();
    fs::create_dir(root.join(current.join("namespaces/2"))).unwrap();
    fs::write(root.join(current.join("namespaces/2/enable")), "").unwrap();

    let report = apply(root, tmp.state(), &desired(), &no_secrets).unwrap();
    assert!(!root.join(stale).exists());
    assert!(!root.join(current.join("namespaces/2")).exists());
    assert_attr(
        root,
        current.join("namespaces/1/device_path"),
        "/dev/drbd10",
    );
    assert_attr(root, current.join("namespaces/1/enable"), "1");
    assert!(report.operations.contains(&ApplyOperation::WriteAttr(
        current.join("namespaces/1/enable")
    )));
    assert!(apply(root, tmp.state(), &desired(), &no_secrets)
        .unwrap()
        .is_empty());
}

#[test]
fn revoke_host_first() {
    let tmp = Target::new();
    let root = tmp.path();
    let mut old = desired();
    old.subsystems[0].hosts.push(HostNqn {
        nqn: REVOKED.into(),
        dhchap_key: None,
        dhchap_ctrl_key: None,
    });
    apply(root, tmp.state(), &old, &no_secrets).unwrap();

    let mut desired = desired();
    desired.subsystems[0].fence_generation = 1;
    desired.subsystems[0].namespaces.clear();
    desired.ports[0]
        .ana_groups
        .insert(2, AnaState::Inaccessible);
    desired.ports[0].subsystems.clear();
    let dir = subsystem(SUBSYSTEM);
    let revoked = dir.join("allowed_hosts").join(REVOKED);
    let report = apply(root, tmp.state(), &desired, &no_secrets).unwrap();
    assert_eq!(
        report.operations,
        [
            ApplyOperation::Unlink(revoked.clone()),
            ApplyOperation::Unlink(Path::new("ports/1/subsystems").join(SUBSYSTEM)),
            ApplyOperation::WriteAttr(dir.join("namespaces/1/enable")),
            ApplyOperation::Rmdir(dir.join("namespaces/1")),
            ApplyOperation::WriteAttr("ports/1/ana_groups/2/ana_state".into()),
        ]
    );
    assert!(root.join(revoked).symlink_metadata().is_err());
}

#[test]
fn ana_flip_primary_to_inaccessible() {
    let tmp = Target::new();
    let mut old = desired();
    let mut standby = old.ports[0].clone();
    old.ports[0].id = 2;
    standby.traddr = "192.0.2.11".parse().unwrap();
    standby.ana_groups.insert(2, AnaState::Inaccessible);
    old.ports.push(standby);
    apply(tmp.path(), tmp.state(), &old, &no_secrets).unwrap();

    old.ports[0].ana_groups.insert(2, AnaState::Inaccessible);
    old.ports[1].ana_groups.insert(2, AnaState::Optimized);
    let report = apply(tmp.path(), tmp.state(), &old, &no_secrets).unwrap();
    assert_eq!(
        report.operations,
        [
            ApplyOperation::WriteAttr("ports/2/ana_groups/2/ana_state".into()),
            ApplyOperation::WriteAttr("ports/1/ana_groups/2/ana_state".into()),
        ]
    );
    assert_attr(tmp.path(), "ports/2/ana_groups/2/ana_state", "inaccessible");
    assert_attr(tmp.path(), "ports/1/ana_groups/2/ana_state", "optimized");
}

#[test]
fn foreign_subsystem_untouched() {
    let tmp = Target::new();
    let root = tmp.path();
    let mut foreign = desired();
    foreign.subsystems[0].nqn = FOREIGN.into();
    foreign.ports[0].subsystems = vec![FOREIGN.into()];
    apply(
        root,
        &tmp.state().with_file_name("foreign-state"),
        &foreign,
        &no_secrets,
    )
    .unwrap();

    // A kernel-style relative link may use a name that differs from its target.
    let links = root.join("ports/1/subsystems");
    fs::remove_file(links.join(FOREIGN)).unwrap();
    symlink(
        format!("../../../subsystems/{FOREIGN}"),
        links.join("foreign-alias"),
    )
    .unwrap();

    let mut desired = desired();
    apply(root, tmp.state(), &desired, &no_secrets).unwrap();
    desired.ports[0]
        .ana_groups
        .insert(2, AnaState::Inaccessible);
    assert!(matches!(
        apply(root, tmp.state(), &desired, &no_secrets),
        Err(StorageError::Shared(_))
    ));
    desired.ports[0].ana_groups.insert(2, AnaState::Optimized);
    desired.subsystems[0].hosts[0].dhchap_key = Some(SecretRef("compute-a-key".into()));
    assert!(matches!(
        apply(root, tmp.state(), &desired, &|_: &SecretRef| Some(
            KEY.into()
        )),
        Err(StorageError::Shared(_))
    ));

    apply(root, tmp.state(), &NvmetConfig::default(), &no_secrets).unwrap();
    let foreign = subsystem(FOREIGN);
    assert_link(
        root,
        Path::new("ports/1/subsystems/foreign-alias"),
        &foreign,
    );
    assert_link(
        root,
        &foreign.join("allowed_hosts").join(HOST),
        &Path::new("hosts").join(HOST),
    );
    assert_attr(root, foreign.join("namespaces/1/enable"), "1");
    assert_attr(root, "ports/1/ana_groups/2/ana_state", "optimized");
    assert!(!root
        .join(Path::new("hosts").join(HOST).join("dhchap_key"))
        .exists());
    assert!(!root.join(subsystem(SUBSYSTEM)).exists());
}

#[test]
fn dhchap_secret_never_in_report_or_debug() {
    let tmp = Target::new();
    let mut desired = desired();
    let reference = SecretRef("compute-a-key".into());
    desired.subsystems[0].hosts[0].dhchap_key = Some(reference.clone());
    let secrets = |requested: &SecretRef| (requested == &reference).then(|| KEY.into());
    let report = apply(tmp.path(), tmp.state(), &desired, &secrets).unwrap();
    assert_attr(
        tmp.path(),
        Path::new("hosts").join(HOST).join("dhchap_key"),
        KEY,
    );
    let debug = format!("{desired:?} {report:?}");
    assert!(!debug.contains(KEY));
    assert!(!debug.contains(&reference.0));
    let error = apply(tmp.path(), tmp.state(), &desired, &|_: &SecretRef| {
        Some(format!("{KEY}\n"))
    })
    .unwrap_err();
    assert!(matches!(error, StorageError::Secret));
    assert!(!format!("{error:?} {error}").contains(KEY));
}

#[test]
fn clears_a_host_key_before_restoring_its_grant() {
    let tmp = Target::new();
    let mut keyed = desired();
    keyed.subsystems[0].hosts[0].dhchap_key = Some(SecretRef("compute-a-key".into()));
    apply(tmp.path(), tmp.state(), &keyed, &|_: &SecretRef| {
        Some(KEY.into())
    })
    .unwrap();

    let report = apply(tmp.path(), tmp.state(), &desired(), &no_secrets).unwrap();
    let grant = subsystem(SUBSYSTEM).join("allowed_hosts").join(HOST);
    let host = Path::new("hosts").join(HOST);
    assert_eq!(
        report.operations,
        [
            ApplyOperation::Unlink(grant.clone()),
            ApplyOperation::Unlink(Path::new("ports/1/subsystems").join(SUBSYSTEM)),
            ApplyOperation::WriteAttr(subsystem(SUBSYSTEM).join("namespaces/1/enable")),
            ApplyOperation::Rmdir(host.clone()),
            ApplyOperation::Mkdir(host.clone()),
            ApplyOperation::Link(grant.clone()),
            ApplyOperation::WriteAttr(subsystem(SUBSYSTEM).join("namespaces/1/enable")),
            ApplyOperation::Link(Path::new("ports/1/subsystems").join(SUBSYSTEM)),
        ]
    );
    assert!(!tmp.path().join(host.join("dhchap_key")).exists());
    assert_link(tmp.path(), &grant, &host);
    assert!(apply(tmp.path(), tmp.state(), &desired(), &no_secrets)
        .unwrap()
        .is_empty());
}

#[test]
fn revocation_survives_an_apply_interrupted_by_an_unavailable_key() {
    let tmp = Target::new();
    let mut desired = desired();
    apply(tmp.path(), tmp.state(), &desired, &no_secrets).unwrap();
    desired.subsystems[0].fence_generation = 1;
    desired.subsystems[0].hosts = vec![HostNqn {
        nqn: REVOKED.into(),
        dhchap_key: Some(SecretRef("compute-b-key".into())),
        dhchap_ctrl_key: None,
    }];
    assert!(matches!(
        apply(tmp.path(), tmp.state(), &desired, &no_secrets),
        Err(StorageError::Secret)
    ));

    let allowed = subsystem(SUBSYSTEM).join("allowed_hosts");
    assert!(tmp
        .path()
        .join(allowed.join(HOST))
        .symlink_metadata()
        .is_err());
    assert!(tmp
        .path()
        .join(allowed.join(REVOKED))
        .symlink_metadata()
        .is_err());
    let secrets = |_: &SecretRef| Some(KEY.into());
    apply(tmp.path(), tmp.state(), &desired, &secrets).unwrap();
    assert_link(
        tmp.path(),
        &allowed.join(REVOKED),
        &Path::new("hosts").join(REVOKED),
    );
    assert!(apply(tmp.path(), tmp.state(), &desired, &secrets)
        .unwrap()
        .is_empty());
}

#[test]
fn rejects_invalid_nvmet_config_before_mutating_the_tree() {
    let tmp = Target::new();
    let mut invalid = desired();
    invalid.subsystems[0].hosts[0].nqn = format!("{HOST}/../example.internal");
    assert!(matches!(
        apply(tmp.path(), tmp.state(), &invalid, &no_secrets),
        Err(StorageError::Invalid(_))
    ));
    invalid.subsystems[0].hosts[0].nqn = HOST.into();
    invalid.subsystems[0].allow_any_host = true;
    assert!(matches!(
        apply(tmp.path(), tmp.state(), &invalid, &no_secrets),
        Err(StorageError::Invalid(_))
    ));
    assert!(fs::read_dir(tmp.path()).unwrap().next().is_none());
}

#[test]
fn changes_port_address_offline_and_relinks_after_namespace_enable() {
    let tmp = Target::new();
    let mut desired = desired();
    apply(tmp.path(), tmp.state(), &desired, &no_secrets).unwrap();
    desired.ports[0].trsvcid += 1;
    desired.subsystems[0].namespaces[0].device_path = "/dev/drbd11".into();

    let report = apply(tmp.path(), tmp.state(), &desired, &no_secrets).unwrap();
    let link = Path::new("ports/1/subsystems").join(SUBSYSTEM);
    let ns = subsystem(SUBSYSTEM).join("namespaces/1");
    assert_eq!(
        report.operations,
        [
            ApplyOperation::Unlink(link.clone()),
            ApplyOperation::WriteAttr(ns.join("enable")),
            ApplyOperation::WriteAttr("ports/1/addr_trsvcid".into()),
            ApplyOperation::WriteAttr(ns.join("device_path")),
            ApplyOperation::WriteAttr(ns.join("enable")),
            ApplyOperation::Link(link),
        ]
    );
    assert!(apply(tmp.path(), tmp.state(), &desired, &no_secrets)
        .unwrap()
        .is_empty());
}

#[test]
fn revoke_tears_down_port_links_before_relink() {
    let target = Target::new();
    let mut config = desired();
    let mut second = config.ports[0].clone();
    second.id = 2;
    second.traddr = "192.0.2.11".parse().unwrap();
    config.ports.push(second);
    apply(target.path(), target.state(), &config, &no_secrets).unwrap();

    config.subsystems[0].fence_generation = 1;
    config.subsystems[0].hosts[0].nqn = REVOKED.into();
    let report = apply(target.path(), target.state(), &config, &no_secrets).unwrap();
    let subsystem = subsystem(SUBSYSTEM);
    let hosts = subsystem.join("allowed_hosts");
    let enable = subsystem.join("namespaces/1/enable");
    let first = Path::new("ports/1/subsystems").join(SUBSYSTEM);
    let second = Path::new("ports/2/subsystems").join(SUBSYSTEM);
    assert_eq!(
        report.fences,
        [AppliedFence {
            nqn: SUBSYSTEM.into(),
            generation: 1
        }]
    );
    assert_eq!(
        report.operations,
        [
            ApplyOperation::Unlink(hosts.join(HOST)),
            ApplyOperation::Unlink(first.clone()),
            ApplyOperation::Unlink(second.clone()),
            ApplyOperation::WriteAttr(enable.clone()),
            ApplyOperation::Mkdir(Path::new("hosts").join(REVOKED)),
            ApplyOperation::Link(hosts.join(REVOKED)),
            ApplyOperation::WriteAttr(enable),
            ApplyOperation::Link(first),
            ApplyOperation::Link(second),
        ]
    );
}

#[test]
fn retry_after_crash_redoes_fence() {
    let target = Target::new();
    let mut config = desired();
    apply(target.path(), target.state(), &config, &no_secrets).unwrap();
    let old_grant = subsystem(SUBSYSTEM).join("allowed_hosts").join(HOST);
    let export = Path::new("ports/1/subsystems").join(SUBSYSTEM);
    fs::remove_file(target.path().join(old_grant)).unwrap();
    assert_link(target.path(), &export, &subsystem(SUBSYSTEM));
    config.subsystems[0].fence_generation = 5;
    config.subsystems[0].hosts[0].nqn = REVOKED.into();
    config.subsystems[0].hosts[0].dhchap_key = Some(SecretRef("compute-b-key".into()));

    let secret = |_: &SecretRef| {
        assert!(fs::read_to_string(target.state().join("nvmet-state"))
            .unwrap()
            .ends_with("\t5\t-\n"));
        Some(KEY.into())
    };
    let report = apply(target.path(), target.state(), &config, &secret).unwrap();
    assert_eq!(
        report.operations.first(),
        Some(&ApplyOperation::Unlink(export.clone()))
    );
    assert_eq!(
        report.operations.last(),
        Some(&ApplyOperation::Link(export))
    );
    assert_eq!(
        report.fences,
        [AppliedFence {
            nqn: SUBSYSTEM.into(),
            generation: 5
        }]
    );
    assert!(apply(target.path(), target.state(), &config, &secret)
        .unwrap()
        .is_empty());
}

#[test]
fn stale_generation_rejected() {
    let target = Target::new();
    let old = desired();
    apply(target.path(), target.state(), &old, &no_secrets).unwrap();
    let mut config = old.clone();
    config.subsystems[0].fence_generation = 7;
    config.subsystems[0].hosts.clear();
    let old_grant = target
        .path()
        .join(subsystem(SUBSYSTEM))
        .join("allowed_hosts")
        .join(HOST);
    let exports = target.path().join("ports/1/subsystems");
    let saved = exports.with_file_name("saved-subsystems");
    // Preserve the export on disk but make the detachment phase fail.
    fs::rename(&exports, &saved).unwrap();
    symlink(&saved, &exports).unwrap();
    assert!(matches!(
        apply(target.path(), target.state(), &config, &no_secrets),
        Err(StorageError::ConfigFs { .. })
    ));
    assert!(old_grant.symlink_metadata().is_err());
    assert!(fs::read_to_string(target.state().join("nvmet-state"))
        .unwrap()
        .ends_with("\t0\t7\n"));
    fs::remove_file(&exports).unwrap();
    fs::rename(&saved, &exports).unwrap();

    assert!(matches!(
        apply(target.path(), target.state(), &old, &no_secrets),
        Err(StorageError::StaleGeneration(_))
    ));
    assert!(old_grant.symlink_metadata().is_err());
    let report = apply(target.path(), target.state(), &config, &no_secrets).unwrap();
    assert_eq!(
        report.fences,
        [AppliedFence {
            nqn: SUBSYSTEM.into(),
            generation: 7
        }]
    );
    assert_eq!(
        report.operations.first(),
        Some(&ApplyOperation::Unlink(
            Path::new("ports/1/subsystems").join(SUBSYSTEM)
        ))
    );
}

#[test]
fn fence_generation_persisted_atomically() {
    let target = Target::new();
    let old = desired();
    apply(target.path(), target.state(), &old, &no_secrets).unwrap();
    let path = target.state().join("nvmet-state");
    let temp = path.with_extension("tmp");
    let mut old_handle = fs::File::open(&path).unwrap();
    let previous = fs::read_to_string(&path).unwrap();
    let export = Path::new("ports/1/subsystems").join(SUBSYSTEM);
    let old_acl = subsystem(SUBSYSTEM).join("allowed_hosts").join(HOST);
    let mut config = old.clone();
    config.subsystems[0].fence_generation = 8;
    config.subsystems[0].hosts.clear();

    fs::create_dir(&temp).unwrap();
    assert!(matches!(
        apply(target.path(), target.state(), &config, &no_secrets),
        Err(StorageError::State { .. })
    ));
    assert_eq!(fs::read_to_string(&path).unwrap(), previous);
    assert!(target.path().join(&old_acl).symlink_metadata().is_ok());
    assert_link(target.path(), &export, &subsystem(SUBSYSTEM));

    fs::remove_dir(&temp).unwrap();
    fs::write(&temp, "partial snapshot").unwrap();
    apply(target.path(), target.state(), &config, &no_secrets).unwrap();
    let mut old_snapshot = String::new();
    old_handle.read_to_string(&mut old_snapshot).unwrap();
    assert_eq!(old_snapshot, previous);
    assert_ne!(
        old_handle.metadata().unwrap().ino(),
        fs::metadata(&path).unwrap().ino()
    );
    assert!(fs::read_to_string(&path).unwrap().ends_with("\t8\t-\n"));
    assert!(!temp.exists());
    assert!(matches!(
        apply(target.path(), target.state(), &old, &no_secrets),
        Err(StorageError::StaleGeneration(_))
    ));
    assert!(target.path().join(&old_acl).symlink_metadata().is_err());
    assert!(apply(target.path(), target.state(), &config, &no_secrets)
        .unwrap()
        .is_empty());
}

#[test]
fn fence_generation_survives_an_empty_configfs_tree() {
    let target = Target::new();
    let mut config = desired();
    config.subsystems[0].fence_generation = 3;
    apply(target.path(), target.state(), &config, &no_secrets).unwrap();

    fs::remove_dir_all(target.path()).unwrap();
    fs::create_dir(target.path()).unwrap();
    assert!(matches!(
        apply(target.path(), target.state(), &desired(), &no_secrets),
        Err(StorageError::StaleGeneration(_))
    ));
    assert!(fs::read_dir(target.path()).unwrap().next().is_none());
    apply(target.path(), target.state(), &config, &no_secrets).unwrap();
    assert_link(
        target.path(),
        &Path::new("ports/1/subsystems").join(SUBSYSTEM),
        &subsystem(SUBSYSTEM),
    );
}

#[test]
fn lookalike_foreign_nqn_untouched() {
    let target = Target::new();
    let mut foreign = desired();
    let nqn = "nqn.2026-01.foreign.example.internal:cv:volume-a";
    foreign.subsystems[0].nqn = nqn.into();
    foreign.ports[0].subsystems = vec![nqn.into()];
    let foreign_state = target.state().with_file_name("foreign-state");
    apply(target.path(), &foreign_state, &foreign, &no_secrets).unwrap();

    assert!(apply(
        target.path(),
        target.state(),
        &NvmetConfig::default(),
        &no_secrets
    )
    .unwrap()
    .is_empty());
    assert!(
        matches!(apply(target.path(), target.state(), &foreign, &no_secrets), Err(StorageError::UnownedSubsystem(name)) if name == nqn)
    );
    let dir = subsystem(nqn);
    assert_link(
        target.path(),
        &dir.join("allowed_hosts").join(HOST),
        &Path::new("hosts").join(HOST),
    );
    assert_link(
        target.path(),
        &Path::new("ports/1/subsystems").join(nqn),
        &dir,
    );
    assert_attr(target.path(), dir.join("namespaces/1/enable"), "1");
}

#[test]
fn no_dual_path_after_crash_midway() {
    let target = Target::new();
    let mut config = desired();
    let mut second = config.ports[0].clone();
    second.id = 2;
    second.traddr = "192.0.2.11".parse().unwrap();
    second.ana_groups.insert(2, AnaState::Inaccessible);
    config.ports.push(second);
    apply(target.path(), target.state(), &config, &no_secrets).unwrap();

    config.ports.remove(0);
    config.ports[0].ana_groups.insert(2, AnaState::Optimized);
    config.subsystems[0].hosts[0].dhchap_key = Some(SecretRef("compute-a-key".into()));
    assert!(matches!(
        apply(target.path(), target.state(), &config, &no_secrets),
        Err(StorageError::Secret)
    ));
    let outgoing = target.path().join("ports/1/subsystems").join(SUBSYSTEM);
    assert!(outgoing.symlink_metadata().is_err());
    assert_attr(
        target.path(),
        "ports/2/ana_groups/2/ana_state",
        "inaccessible",
    );

    apply(target.path(), target.state(), &config, &|_: &SecretRef| {
        Some(KEY.into())
    })
    .unwrap();
    assert!(outgoing.symlink_metadata().is_err());
    assert_attr(target.path(), "ports/2/ana_groups/2/ana_state", "optimized");
    assert_link(
        target.path(),
        &Path::new("ports/2/subsystems").join(SUBSYSTEM),
        &subsystem(SUBSYSTEM),
    );
}

#[test]
fn reused_port_ana_group1_reset() {
    let target = Target::new();
    let mut config = desired();
    config.ports[0].ana_groups.insert(1, AnaState::Inaccessible);
    apply(target.path(), target.state(), &config, &no_secrets).unwrap();
    let group_1 = target.path().join("ports/1/ana_groups/1");
    let before = fs::metadata(&group_1).unwrap().ino();

    config.ports[0].ana_groups.remove(&1);
    assert!(matches!(
        apply(target.path(), target.state(), &config, &no_secrets),
        Err(StorageError::Invalid(_))
    ));
    assert_attr(&group_1, "ana_state", "inaccessible");

    let config = desired();
    let report = apply(target.path(), target.state(), &config, &no_secrets).unwrap();
    assert_eq!(
        report.operations,
        [ApplyOperation::WriteAttr(
            "ports/1/ana_groups/1/ana_state".into()
        )]
    );
    assert_eq!(before, fs::metadata(&group_1).unwrap().ino());
    assert_attr(&group_1, "ana_state", "optimized");
}

#[test]
fn restricts_existing_key_attribute_before_writing() {
    let target = Target::new();
    let mut config = desired();
    apply(target.path(), target.state(), &config, &no_secrets).unwrap();
    config.subsystems[0].hosts[0].dhchap_key = Some(SecretRef("compute-a-key".into()));
    let attr = Path::new("hosts").join(HOST).join("dhchap_key");
    let path = target.path().join(&attr);
    fs::write(&path, "").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

    let key = |_: &SecretRef| Some(KEY.into());
    let report = apply(target.path(), target.state(), &config, &key).unwrap();
    assert_eq!(
        report.operations,
        [
            ApplyOperation::ProtectAttr(attr.clone()),
            ApplyOperation::WriteAttr(attr)
        ]
    );
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o600);
    assert_attr(target.path(), &path, KEY);
    assert!(apply(target.path(), target.state(), &config, &key)
        .unwrap()
        .is_empty());
}

#[test]
fn refuses_to_write_key_to_a_symlink_attribute() {
    let target = Target::new();
    let mut config = desired();
    apply(target.path(), target.state(), &config, &no_secrets).unwrap();
    config.subsystems[0].hosts[0].dhchap_key = Some(SecretRef("compute-a-key".into()));
    let attr = target.path().join("hosts").join(HOST).join("dhchap_key");
    let outside = target.path().join("other-attribute");
    fs::write(&outside, "original").unwrap();
    symlink(&outside, &attr).unwrap();
    let error = apply(target.path(), target.state(), &config, &|_: &SecretRef| {
        Some(KEY.into())
    })
    .unwrap_err();
    assert!(matches!(
        error,
        StorageError::ConfigFs {
            action: "restrict secret attribute",
            ..
        }
    ));
    assert_attr(target.path(), &outside, "original");
    assert!(!format!("{error:?} {error}").contains(KEY));
}

#[test]
fn res_rejects_out_of_range_volume_and_minor() {
    let mut resource = resource();
    resource.volumes[0].number = 65_534;
    for node in &mut resource.nodes[..2] {
        let backing = node.backing.remove(&0).unwrap();
        node.backing.insert(65_534, backing);
    }
    resource.volumes[0].minor = 1_048_575;
    resource.validate().unwrap();
    resource.volumes[0].number += 1;
    assert!(render(&resource).is_empty());
    resource.volumes[0].number -= 1;
    resource.volumes[0].minor += 1;
    assert!(render(&resource).is_empty());
}

#[test]
fn crash_after_intent_before_mkdir_and_after_mkdir_both_converge() {
    for mkdir_completed in [false, true] {
        let target = Target::new();
        let mut config = desired();
        config.subsystems[0].hosts[0].dhchap_key = Some(SecretRef("compute-a-key".into()));
        let dir = target.path().join(subsystem(SUBSYSTEM));
        // Put an obstacle at the mkdir destination after the initial tree scan
        // so the real applier persists its intent and then fails at mkdir.
        let block_mkdir = |_: &SecretRef| {
            fs::create_dir_all(dir.parent().unwrap()).unwrap();
            fs::write(&dir, "").unwrap();
            Some(KEY.into())
        };
        assert!(matches!(
            apply(target.path(), target.state(), &config, &block_mkdir),
            Err(StorageError::ConfigFs {
                action: "create directory",
                ..
            })
        ));
        let state_path = target.state().join("nvmet-state");
        let intent = fs::read_to_string(&state_path).unwrap();
        assert!(intent.contains(&format!("{SUBSYSTEM}\tcreating\t-\t-\t")));
        assert!(intent.ends_with("\t0\t-\n"));
        fs::remove_file(&dir).unwrap();
        if mkdir_completed {
            fs::create_dir(&dir).unwrap();
        }

        let secrets = |_: &SecretRef| Some(KEY.into());
        let report = apply(target.path(), target.state(), &config, &secrets).unwrap();
        assert_eq!(
            report
                .operations
                .contains(&ApplyOperation::Mkdir(subsystem(SUBSYSTEM))),
            !mkdir_completed
        );
        assert_link(
            target.path(),
            &Path::new("ports/1/subsystems").join(SUBSYSTEM),
            &subsystem(SUBSYSTEM),
        );
        let state = fs::read_to_string(&state_path).unwrap();
        assert!(state.contains(&format!("{SUBSYSTEM}\towned\t")));
        assert!(apply(target.path(), target.state(), &config, &secrets)
            .unwrap()
            .is_empty());
    }
}

#[test]
fn interrupted_removal_converges_with_or_without_the_directory() {
    for rmdir_completed in [false, true] {
        let target = Target::new();
        let config = desired();
        apply(target.path(), target.state(), &config, &no_secrets).unwrap();
        let dir = target.path().join(subsystem(SUBSYSTEM));
        let obstacle = dir.join("block-rmdir");
        fs::create_dir(&obstacle).unwrap();
        let empty = NvmetConfig::default();
        assert!(matches!(
            apply(target.path(), target.state(), &empty, &no_secrets),
            Err(StorageError::ConfigFs {
                action: "remove directory",
                ..
            })
        ));
        let state_path = target.state().join("nvmet-state");
        assert!(fs::read_to_string(&state_path)
            .unwrap()
            .contains(&format!("{SUBSYSTEM}\tremoving\t")));
        assert!(target
            .path()
            .join("ports/1/subsystems")
            .join(SUBSYSTEM)
            .symlink_metadata()
            .is_err());
        fs::remove_dir(&obstacle).unwrap();
        if rmdir_completed {
            fs::remove_dir_all(&dir).unwrap();
        }

        assert!(matches!(
            apply(target.path(), target.state(), &config, &no_secrets),
            Err(StorageError::FencingGenerationReuse(_))
        ));
        apply(target.path(), target.state(), &empty, &no_secrets).unwrap();
        assert!(!dir.exists());
        let state = fs::read_to_string(&state_path).unwrap();
        assert!(!state.contains(&format!("{SUBSYSTEM}\towned\t")));
        assert!(!state.contains(&format!("{SUBSYSTEM}\tremoving\t")));
        assert!(state.contains(&format!("{SUBSYSTEM}\tretired\t")));
        assert!(apply(target.path(), target.state(), &empty, &no_secrets)
            .unwrap()
            .is_empty());
    }
}

#[test]
fn newer_acl_can_retry_after_an_interrupted_removal() {
    let target = Target::new();
    let mut config = desired();
    apply(target.path(), target.state(), &config, &no_secrets).unwrap();
    let obstacle = target.path().join(subsystem(SUBSYSTEM)).join("block-rmdir");
    fs::create_dir(&obstacle).unwrap();

    let empty = NvmetConfig::default();
    assert!(matches!(
        apply(target.path(), target.state(), &empty, &no_secrets),
        Err(StorageError::ConfigFs {
            action: "remove directory",
            ..
        })
    ));
    config.subsystems[0].fence_generation = 1;
    config.subsystems[0].hosts[0].nqn = REVOKED.into();
    assert!(matches!(
        apply(target.path(), target.state(), &config, &no_secrets),
        Err(StorageError::ConfigFs {
            action: "remove directory",
            ..
        })
    ));
    fs::remove_dir(obstacle).unwrap();
    apply(target.path(), target.state(), &config, &no_secrets).unwrap();
    assert_link(
        target.path(),
        &subsystem(SUBSYSTEM).join("allowed_hosts").join(REVOKED),
        &Path::new("hosts").join(REVOKED),
    );
}

#[test]
fn reads_round_one_ownership_records() {
    let target = Target::new();
    let mut config = desired();
    apply(target.path(), target.state(), &config, &no_secrets).unwrap();
    let meta = fs::metadata(target.path().join(subsystem(SUBSYSTEM))).unwrap();
    let state_path = target.state().join("nvmet-state");
    fs::write(
        &state_path,
        format!(
            "cv-nvmet-state-v1\n{SUBSYSTEM}\t{}\t{}\t0\t-\n",
            meta.dev(),
            meta.ino()
        ),
    )
    .unwrap();

    assert!(matches!(
        apply(target.path(), target.state(), &config, &no_secrets),
        Err(StorageError::FencingGenerationReuse(_))
    ));
    config.subsystems[0].fence_generation = 1;
    assert_eq!(
        apply(target.path(), target.state(), &config, &no_secrets)
            .unwrap()
            .fences[0]
            .generation,
        1
    );
    apply(
        target.path(),
        target.state(),
        &NvmetConfig::default(),
        &no_secrets,
    )
    .unwrap();
    let state = fs::read_to_string(&state_path).unwrap();
    assert!(state.starts_with("cv-nvmet-state-v4\n"));
    assert!(state.contains(&format!("{SUBSYSTEM}\tretired\t")));
    assert!(matches!(
        apply(target.path(), target.state(), &config, &no_secrets),
        Err(StorageError::FencingGenerationReuse(_))
    ));
}

#[test]
fn same_generation_different_acl_rejected_after_crash() {
    let target = Target::new();
    let mut old = desired();
    apply(target.path(), target.state(), &old, &no_secrets).unwrap();
    let mut next = old.clone();
    next.subsystems[0].fence_generation = 1;
    next.subsystems[0].hosts[0].nqn = REVOKED.into();
    let allowed = subsystem(SUBSYSTEM).join("allowed_hosts");
    let exports = target.path().join("ports/1/subsystems");
    let saved = exports.with_file_name("saved-subsystems");
    fs::rename(&exports, &saved).unwrap();
    symlink(&saved, &exports).unwrap();

    assert!(matches!(
        apply(target.path(), target.state(), &next, &no_secrets),
        Err(StorageError::ConfigFs { .. })
    ));
    assert!(target
        .path()
        .join(allowed.join(HOST))
        .symlink_metadata()
        .is_err());
    fs::remove_file(&exports).unwrap();
    fs::rename(&saved, &exports).unwrap();

    old.subsystems[0].fence_generation = 1;
    assert!(matches!(
        apply(target.path(), target.state(), &old, &no_secrets),
        Err(StorageError::FencingGenerationReuse(nqn)) if nqn == SUBSYSTEM
    ));
    assert!(target
        .path()
        .join(allowed.join(HOST))
        .symlink_metadata()
        .is_err());
    apply(target.path(), target.state(), &next, &no_secrets).unwrap();
    assert_link(
        target.path(),
        &allowed.join(REVOKED),
        &Path::new("hosts").join(REVOKED),
    );
    assert!(matches!(
        apply(target.path(), target.state(), &old, &no_secrets),
        Err(StorageError::FencingGenerationReuse(_))
    ));
}

#[test]
fn acl_binding_is_independent_of_host_order() {
    let target = Target::new();
    let mut config = desired();
    config.subsystems[0].hosts.push(HostNqn {
        nqn: REVOKED.into(),
        dhchap_key: None,
        dhchap_ctrl_key: None,
    });
    apply(target.path(), target.state(), &config, &no_secrets).unwrap();

    config.subsystems[0].hosts.reverse();
    assert!(apply(target.path(), target.state(), &config, &no_secrets)
        .unwrap()
        .is_empty());
    config.subsystems[0].hosts.pop();
    assert!(matches!(
        apply(target.path(), target.state(), &config, &no_secrets),
        Err(StorageError::FencingGenerationReuse(_))
    ));
}

#[test]
fn concurrent_apply_rejected() {
    let target = Target::new();
    let mut config = desired();
    config.subsystems[0].hosts[0].dhchap_key = Some(SecretRef("compute-a-key".into()));
    let (entered_tx, entered_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    let (result_tx, result_rx) = mpsc::channel();
    let timeout = Duration::from_secs(5);
    thread::scope(|scope| {
        let root = target.path();
        let state = target.state();
        let config = &config;
        let first = scope.spawn(move || {
            apply(root, state, config, &|_: &SecretRef| {
                entered_tx.send(()).unwrap();
                resume_rx.recv_timeout(timeout).unwrap();
                Some(KEY.into())
            })
        });
        entered_rx.recv_timeout(timeout).unwrap();
        assert!(matches!(
            verify_fence(root, state, SUBSYSTEM, 0),
            Err(StorageError::Busy)
        ));
        scope.spawn(move || {
            let report = apply(root, state, config, &no_secrets);
            result_tx.send(report).unwrap();
        });
        let second = result_rx.recv_timeout(timeout);
        resume_tx.send(()).unwrap();
        first.join().unwrap().unwrap();
        assert!(matches!(second.unwrap(), Err(StorageError::Busy)));
    });
    assert!(target.state().join(".lock").is_file());
    assert!(
        apply(target.path(), target.state(), &config, &|_: &SecretRef| {
            Some(KEY.into())
        })
        .unwrap()
        .is_empty()
    );
}

#[test]
fn hosts_dir_restricted_before_host_creation() {
    let target = Target::new();
    let hosts = target.path().join("hosts");
    fs::create_dir(&hosts).unwrap();
    fs::set_permissions(&hosts, fs::Permissions::from_mode(0o755)).unwrap();
    let mut config = desired();
    config.subsystems[0].hosts[0].dhchap_key = Some(SecretRef("compute-a-key".into()));
    let source = |_: &SecretRef| {
        assert_eq!(fs::metadata(&hosts).unwrap().mode() & 0o7777, 0o700);
        assert!(hosts.join(HOST).is_dir());
        Some(KEY.into())
    };
    let report = apply(target.path(), target.state(), &config, &source).unwrap();
    assert_eq!(
        report.operations[..2],
        [
            ApplyOperation::ProtectDir("hosts".into()),
            ApplyOperation::Mkdir(Path::new("hosts").join(HOST)),
        ]
    );
    assert_attr(target.path(), hosts.join(HOST).join("dhchap_key"), KEY);
}

#[test]
fn refuses_host_creation_if_traversal_cannot_be_restricted() {
    let target = Target::new();
    let mut config = desired();
    config.subsystems[0].hosts[0].dhchap_key = Some(SecretRef("compute-a-key".into()));
    let other = target.path().join("other");
    fs::create_dir(&other).unwrap();
    symlink(&other, target.path().join("hosts")).unwrap();
    let source = |_: &SecretRef| panic!("key resolution preceded traversal protection");
    assert!(matches!(
        apply(target.path(), target.state(), &config, &source),
        Err(StorageError::ConfigFs {
            action: "restrict hosts directory",
            ..
        })
    ));
    assert!(fs::read_dir(&other).unwrap().next().is_none());
}

#[test]
fn drbd_render_binds_each_reserved_device_and_peer() {
    let mut two = resource();
    assert_eq!(
        render(&two).as_str(),
        include_str!("fixtures/replicated.res")
    );
    let mut three = two.clone();
    three.nodes[2].role = DrbdRole::Diskful;
    three.nodes[2].backing.insert(
        0,
        DrbdBacking {
            data: "/dev/example/2-volume-a".into(),
            metadata: None,
        },
    );
    assert!(render(&three).contains("disk \"/dev/example/2-volume-a\";"));
    assert!(!render(&three).contains("disk none;"));

    for topology in [&mut two, &mut three] {
        topology.nodes.push(DrbdNode {
            host: "compute-a.example.internal".into(),
            node_id: 9,
            address: "[2001:db8::9]:7789".parse().unwrap(),
            role: DrbdRole::Consumer,
            backing: Default::default(),
        });
        let storage_connections = topology.peers.len();
        topology
            .peers
            .extend([[0, 9], [1, 9], [2, 9]].into_iter().map(peer));
        let rendered = render(topology);
        for required in [
            "protocol C;",
            "allow-two-primaries no;",
            "auto-promote no;",
            "quorum majority;",
            "on-no-quorum io-error;",
            "on-no-data-accessible io-error;",
            "disk-flushes yes;",
            "md-flushes yes;",
            "on \"compute-a.example.internal\"",
            "node-id 9;",
            "address ipv6 [2001:db8::9]:7789;",
            "host \"compute-a.example.internal\" port 7789;",
            "disk none;",
        ] {
            assert!(rendered.contains(required), "{required}");
        }
        assert_eq!(
            rendered.matches("cram-hmac-alg sha256;").count(),
            storage_connections + 3
        );
        assert!(!format!("{topology:?}").contains("fixture-peer-"));
        topology.nodes.reverse();
        topology.peers.reverse();
        assert_eq!(render(topology).as_str(), rendered.as_str());
        let missing = topology.peers.pop().unwrap();
        assert!(topology.validate().is_err());
        topology.peers.push(missing);
    }
}

#[test]
fn nvmet_fence_survives_partial_apply_and_target_recreation() {
    use crate::apply::failpoints;

    let dir = subsystem(SUBSYSTEM);
    for phase in ["revoke", "unlink", "drain", "persist"] {
        let target = Target::new();
        let original = desired();
        apply(target.path(), target.state(), &original, &no_secrets).unwrap();
        let mut fenced = original.clone();
        fenced.subsystems[0].fence_generation = 9;
        fenced.subsystems[0].hosts.clear();

        match phase {
            "revoke" => failpoints::fail("unlink", dir.join("allowed_hosts").join(HOST), 0),
            "unlink" => {
                failpoints::fail("unlink", Path::new("ports/1/subsystems").join(SUBSYSTEM), 0)
            }
            "drain" => failpoints::fail("write", dir.join("namespaces/1/enable"), 0),
            "persist" => failpoints::fail("persist", target.state().join("nvmet-state"), 1),
            _ => unreachable!(),
        }
        assert!(
            apply(target.path(), target.state(), &fenced, &no_secrets).is_err(),
            "{phase}"
        );
        assert!(
            verify_fence(target.path(), target.state(), SUBSYSTEM, 9).is_err(),
            "{phase}"
        );
        assert!(matches!(
            apply(target.path(), target.state(), &original, &no_secrets),
            Err(StorageError::StaleGeneration(_))
        ));
        let mut replacement = original;
        replacement.subsystems[0].fence_generation = 9;
        replacement.subsystems[0].hosts[0].nqn = REVOKED.into();
        assert!(matches!(
            apply(target.path(), target.state(), &replacement, &no_secrets),
            Err(StorageError::FencingGenerationReuse(_))
        ));

        apply(target.path(), target.state(), &fenced, &no_secrets).unwrap();
        assert_eq!(
            verify_fence(target.path(), target.state(), SUBSYSTEM, 9).unwrap(),
            AppliedFence {
                nqn: SUBSYSTEM.into(),
                generation: 9
            }
        );

        // Durable state alone cannot attest a live kernel fence.
        let enable = target.path().join(dir.join("namespaces/1/enable"));
        fs::write(&enable, "1").unwrap();
        assert!(matches!(
            verify_fence(target.path(), target.state(), SUBSYSTEM, 9),
            Err(StorageError::UnverifiedFence)
        ));
        apply(target.path(), target.state(), &fenced, &no_secrets).unwrap();
        fs::remove_dir_all(target.path()).unwrap();
        fs::create_dir(target.path()).unwrap();
        let empty = NvmetConfig::default();
        apply(target.path(), target.state(), &empty, &no_secrets).unwrap();
        verify_fence(target.path(), target.state(), SUBSYSTEM, 9).unwrap();
        assert!(matches!(
            apply(target.path(), target.state(), &replacement, &no_secrets),
            Err(StorageError::FencingGenerationReuse(_))
        ));
        replacement.subsystems[0].fence_generation = 10;
        apply(target.path(), target.state(), &replacement, &no_secrets).unwrap();
        assert!(verify_fence(target.path(), target.state(), SUBSYSTEM, 9).is_err());
        assert!(verify_fence(target.path(), target.state(), SUBSYSTEM, 10).is_err());
    }
}

fn secured() -> NvmetConfig {
    let mut config = desired();
    let export = &mut config.subsystems[0];
    export.hosts[0].dhchap_key = Some(SecretRef("initiator".into()));
    export.hosts[0].dhchap_ctrl_key = Some(SecretRef("controller".into()));
    export.namespaces[0].disk_uid = uuid::Uuid::from_u128(1);
    export.namespaces[0].geometry = Geometry {
        size_bytes: 4096,
        logical_block_size: 512,
    };
    config
}

fn test_key(reference: &SecretRef) -> Option<String> {
    let byte = match reference.0.as_str() {
        "initiator" => "A",
        "controller" => "B",
        "new-controller" => "C",
        "new-initiator" => "D",
        _ => return None,
    };
    Some(format!("DHHC-1:01:{}:", byte.repeat(48)))
}

#[test]
fn nvmet_port_groups_and_geometry_are_independent() {
    let serving = secured();
    let mut passive = serving.clone();
    let ns = &mut passive.subsystems[0].namespaces[0];
    ns.ana_group = 31;
    ns.backing = NamespaceBacking::Passive;
    passive.subsystems[0].hosts[0].dhchap_ctrl_key = Some(SecretRef("passive-controller".into()));
    passive.ports[0].ana_groups = [(1, AnaState::Optimized), (31, AnaState::Inaccessible)].into();
    NvmetConfig::validate_paths(&[serving.clone(), passive.clone()]).unwrap();

    let mut wrong_uuid = passive.clone();
    wrong_uuid.subsystems[0].namespaces[0].disk_uid = uuid::Uuid::from_u128(2);
    assert!(NvmetConfig::validate_paths(&[serving.clone(), wrong_uuid]).is_err());
    let mut mismatched_tls = passive.clone();
    mismatched_tls.ports[0].tls_psks = Some(SecretRef("passive-psks".into()));
    assert!(NvmetConfig::validate_paths(&[serving.clone(), mismatched_tls]).is_err());
    let mut wrong_size = passive;
    wrong_size.subsystems[0].namespaces[0].geometry.size_bytes *= 2;
    assert!(NvmetConfig::validate_paths(&[serving.clone(), wrong_size]).is_err());

    let mut no_group = serving.clone();
    no_group.ports[0].ana_groups.remove(&2);
    assert!(no_group.validate().is_err());
    let mut exhausted = serving.clone();
    for i in 2..=129 {
        let mut export = serving.subsystems[0].clone();
        export.nqn = format!("{SUBSYSTEM}:{i}");
        export.hosts[0] = HostNqn {
            nqn: format!("{HOST}:{i}"),
            dhchap_key: Some(SecretRef(format!("initiator-{i}"))),
            dhchap_ctrl_key: Some(SecretRef(format!("controller-{i}"))),
        };
        export.namespaces[0].disk_uid = uuid::Uuid::from_u128(i.into());
        export.namespaces[0].ana_group = ((i - 1) % 128) + 1;
        exhausted.ports[0]
            .ana_groups
            .insert(export.namespaces[0].ana_group, AnaState::Optimized);
        exhausted.ports[0].subsystems.push(export.nqn.clone());
        exhausted.subsystems.push(export);
    }
    assert!(matches!(
        exhausted.validate(),
        Err(StorageError::Invalid("port ANA group is already assigned"))
    ));

    let mut unidirectional = serving.clone();
    unidirectional.subsystems[0].hosts[0].dhchap_ctrl_key = None;
    assert!(unidirectional.validate().is_err());
    let mut tls = serving.clone();
    tls.ports[0].tls_psks = Some(SecretRef("controller".into()));
    assert!(tls.validate().is_err());

    let target = Target::new();
    let config = &mut serving.clone();
    let probe = |ns: &Namespace| {
        (ns.geometry.size_bytes == 4096 || ns.geometry.size_bytes == 8192)
            .then_some(())
            .ok_or(StorageError::Invalid("fixture geometry mismatch"))
    };
    let run = |config: &NvmetConfig, source: &dyn crate::SecretSource| {
        crate::apply::apply_fixture_authenticated(
            target.path(),
            target.state(),
            config,
            source,
            probe,
        )
    };
    let link = Path::new("ports/1/subsystems").join(SUBSYSTEM);
    let ns = subsystem(SUBSYSTEM).join("namespaces/1");
    let first = run(config, &test_key).unwrap();
    let grant = ApplyOperation::Link(subsystem(SUBSYSTEM).join("allowed_hosts").join(HOST));
    let controller =
        ApplyOperation::WriteAttr(Path::new("hosts").join(HOST).join("dhchap_ctrl_key"));
    assert!(
        first
            .operations
            .iter()
            .position(|op| op == &controller)
            .unwrap()
            < first.operations.iter().position(|op| op == &grant).unwrap()
    );
    assert_attr(
        target.path(),
        ns.join("device_uuid"),
        "00000000-0000-0000-0000-000000000001",
    );
    assert_link(target.path(), &link, &subsystem(SUBSYSTEM));
    assert!(run(config, &test_key).unwrap().is_empty());

    let mut substituted = config.clone();
    substituted.subsystems[0].namespaces[0].disk_uid = uuid::Uuid::from_u128(2);
    assert!(matches!(
        run(&substituted, &test_key),
        Err(StorageError::Invalid("disk namespace identity changed"))
    ));
    assert_link(target.path(), &link, &subsystem(SUBSYSTEM));
    config.subsystems[0].namespaces[0].geometry.size_bytes = 8192;
    let report = run(config, &test_key).unwrap();
    assert_eq!(
        report.operations,
        [ApplyOperation::WriteAttr(ns.join("revalidate_size"))]
    );
    assert!(run(config, &test_key).unwrap().is_empty());

    config.subsystems[0].namespaces[0].geometry.size_bytes = 16384;
    assert!(run(config, &test_key).is_err());
    assert!(target.path().join(&link).symlink_metadata().is_err());
    assert_attr(target.path(), ns.join("enable"), "0");
    config.subsystems[0].namespaces[0].geometry.size_bytes = 8192;
    assert!(run(config, &test_key).is_ok());

    config.ports[0].tls_psks = Some(SecretRef("assigned-psks".into()));
    assert!(matches!(run(config, &test_key), Err(StorageError::Secret)));
    assert!(target.path().join(&link).symlink_metadata().is_err());
    struct TlsSource;
    impl crate::SecretSource for TlsSource {
        fn resolve(&self, reference: &SecretRef) -> Option<String> {
            test_key(reference)
        }
        fn prepare_tls(&self, reference: &SecretRef, port: &Port, hosts: &[&HostNqn]) -> bool {
            reference.0 == "assigned-psks"
                && port.id == 1
                && hosts.len() == 1
                && hosts[0].nqn == HOST
        }
    }
    let report = run(config, &TlsSource).unwrap();
    assert_attr(target.path(), "ports/1/addr_tsas", "tls1.3");
    assert_attr(target.path(), "ports/1/addr_treq", "required");
    assert_eq!(report.operations.last(), Some(&ApplyOperation::Link(link)));
}

#[test]
fn authenticated_replacement_requires_completed_empty_acl_fence() {
    let target = Target::new();
    let granted = secured();
    let run = |config: &NvmetConfig| {
        crate::apply::apply_fixture_authenticated(
            target.path(),
            target.state(),
            config,
            &test_key,
            |_| Ok(()),
        )
    };
    run(&granted).unwrap();

    let mut replacement = granted.clone();
    replacement.subsystems[0].hosts[0].nqn = REVOKED.into();
    replacement.subsystems[0].hosts[0].dhchap_key = Some(SecretRef("new-initiator".into()));
    replacement.subsystems[0].hosts[0].dhchap_ctrl_key = Some(SecretRef("new-controller".into()));
    replacement.subsystems[0].fence_generation = 2;
    assert!(matches!(
        run(&replacement),
        Err(StorageError::FenceRequired(_))
    ));

    let mut empty = granted;
    empty.subsystems[0].hosts.clear();
    empty.subsystems[0].fence_generation = 1;
    let state_path = target.state().join("nvmet-state");
    crate::apply::failpoints::fail("persist", state_path, 1);
    assert!(run(&empty).is_err());
    assert!(matches!(
        run(&replacement),
        Err(StorageError::FenceRequired(_))
    ));
    run(&empty).unwrap();
    verify_fence(target.path(), target.state(), SUBSYSTEM, 1).unwrap();
    run(&replacement).unwrap();
    assert!(verify_fence(target.path(), target.state(), SUBSYSTEM, 1).is_err());
}

#[test]
fn retired_target_requires_a_durable_empty_acl_before_regrant() {
    use crate::apply::apply_fixture_authenticated;

    for reboot in [false, true] {
        let target = Target::new();
        let run = |config: &NvmetConfig| {
            apply_fixture_authenticated(
                target.path(),
                target.state(),
                config,
                &test_key,
                |_| Ok(()),
            )
        };
        let granted = secured();
        run(&granted).unwrap();
        run(&NvmetConfig::default()).unwrap();
        if reboot {
            fs::remove_dir_all(target.path()).unwrap();
            fs::create_dir(target.path()).unwrap();
        }
        assert!(verify_fence(target.path(), target.state(), SUBSYSTEM, 0).is_err());

        let mut replacement = granted.clone();
        replacement.subsystems[0].hosts[0] = HostNqn {
            nqn: REVOKED.into(),
            dhchap_key: Some(SecretRef("new-initiator".into())),
            dhchap_ctrl_key: Some(SecretRef("new-controller".into())),
        };
        replacement.subsystems[0].fence_generation = 2;
        assert!(matches!(
            run(&replacement),
            Err(StorageError::FenceRequired(_))
        ));
        let mut replay = granted.clone();
        replay.subsystems[0].fence_generation = 2;
        assert!(matches!(run(&replay), Err(StorageError::FenceRequired(_))));
        assert!(!target.path().join(subsystem(SUBSYSTEM)).exists());

        let mut empty = granted;
        empty.subsystems[0].hosts.clear();
        empty.subsystems[0].fence_generation = 1;
        run(&empty).unwrap();
        verify_fence(target.path(), target.state(), SUBSYSTEM, 1).unwrap();
        run(&NvmetConfig::default()).unwrap();
        verify_fence(target.path(), target.state(), SUBSYSTEM, 1).unwrap();

        let mut same_generation = replacement.clone();
        same_generation.subsystems[0].fence_generation = 1;
        assert!(matches!(
            run(&same_generation),
            Err(StorageError::FencingGenerationReuse(_))
        ));
        run(&replacement).unwrap();
        assert_link(
            target.path(),
            &subsystem(SUBSYSTEM).join("allowed_hosts").join(REVOKED),
            &Path::new("hosts").join(REVOKED),
        );
        assert!(verify_fence(target.path(), target.state(), SUBSYSTEM, 1).is_err());
    }
}

#[test]
fn nvmet_paths_require_the_same_attachment_and_distinct_controllers() {
    let serving = secured();
    let mut passive = serving.clone();
    passive.subsystems[0].namespaces[0].backing = NamespaceBacking::Passive;
    passive.ports[0]
        .ana_groups
        .insert(2, AnaState::Inaccessible);
    passive.subsystems[0].hosts[0].dhchap_ctrl_key = Some(SecretRef("other-controller".into()));
    NvmetConfig::validate_paths(&[serving.clone(), passive.clone()]).unwrap();

    let mut wrong_host = passive.clone();
    wrong_host.subsystems[0].hosts[0].nqn = REVOKED.into();
    let mut wrong_initiator = passive.clone();
    wrong_initiator.subsystems[0].hosts[0].dhchap_key = Some(SecretRef("other-initiator".into()));
    let mut wrong_generation = passive.clone();
    wrong_generation.subsystems[0].fence_generation = 1;
    let mut empty_acl = passive.clone();
    empty_acl.subsystems[0].hosts.clear();
    for inconsistent in [wrong_host, wrong_initiator, wrong_generation, empty_acl] {
        inconsistent.validate().unwrap();
        assert!(matches!(
            NvmetConfig::validate_paths(&[serving.clone(), inconsistent]),
            Err(StorageError::Invalid(
                "NVMe paths disagree on the attachment"
            ))
        ));
    }

    passive.subsystems[0].hosts[0].dhchap_ctrl_key =
        serving.subsystems[0].hosts[0].dhchap_ctrl_key.clone();
    assert!(matches!(
        NvmetConfig::validate_paths(&[serving, passive]),
        Err(StorageError::Invalid(
            "controller credentials must be target-specific"
        ))
    ));
}

#[test]
fn enabled_nvmet_namespace_accepts_only_growth_and_requires_offline_format_verification() {
    use crate::apply::{apply_fixture_authenticated, failpoints};

    let target = Target::new();
    let path = subsystem(SUBSYSTEM).join("namespaces/1");
    let state = target.state().join("nvmet-state");
    let run = |config: &NvmetConfig, probe| {
        apply_fixture_authenticated(target.path(), target.state(), config, &test_key, probe)
    };
    let mut config = secured();
    config.subsystems[0].namespaces[0].geometry.size_bytes = 8192;
    run(&config, |_| Ok(())).unwrap();
    let before = fs::read(&state).unwrap();

    let mut new_format = config.clone();
    new_format.subsystems[0].namespaces[0]
        .geometry
        .logical_block_size = 4096;
    assert!(run(&new_format, |_| Ok(())).is_err());
    assert_eq!(fs::read(&state).unwrap(), before);
    assert_attr(target.path(), path.join("enable"), "1");
    assert!(!target.path().join(path.join("revalidate_size")).exists());

    let mut smaller = config.clone();
    smaller.subsystems[0].namespaces[0].geometry.size_bytes = 4096;
    assert!(run(&smaller, |_| Ok(())).is_err());
    assert_eq!(fs::read(&state).unwrap(), before);

    config.subsystems[0].namespaces[0].enabled = false;
    run(&config, |_| {
        panic!("disabled namespace should stay offline")
    })
    .unwrap();
    assert_attr(target.path(), path.join("enable"), "0");
    assert!(run(&smaller, |_| Ok(())).is_err());

    let invalid_backing = |_: &Namespace| Err(StorageError::Invalid("fixture block size mismatch"));
    assert!(run(&new_format, invalid_backing).is_err());
    assert_attr(target.path(), path.join("enable"), "0");
    assert_eq!(fs::read(&state).unwrap(), before);

    failpoints::fail("persist", &state, 0);
    assert!(run(&new_format, |_| Ok(())).is_err());
    assert_attr(target.path(), path.join("enable"), "0");
    run(&new_format, |_| Ok(())).unwrap();
    assert_attr(target.path(), path.join("enable"), "1");
    assert!(!target.path().join(path.join("revalidate_size")).exists());

    new_format.subsystems[0].namespaces[0].geometry.size_bytes *= 2;
    let report = run(&new_format, |_| Ok(())).unwrap();
    assert_eq!(
        report.operations,
        [ApplyOperation::WriteAttr(path.join("revalidate_size"))]
    );
}

#[test]
fn drbd_rejects_metacharacters_in_peer_secrets() {
    for ch in [
        ' ', '{', '}', '"', '\n', '\r', '\t', '#', '\\', '\'', ';', '\0',
    ] {
        let resource = resource();
        let source = |peer: &DrbdPeer| {
            let mut secret = drbd_secret(peer)?;
            secret.push(ch);
            Ok::<_, StorageError>(secret)
        };
        assert!(resource.resolve(None, source).is_err(), "{ch:?}");
    }
}

#[test]
fn drbd_rejects_unavailable_or_reused_version_payloads() {
    let mut resource = resource();
    resource.peers[0].credential.version = 8.try_into().unwrap();
    assert!(matches!(
        resource.resolve(None, drbd_secret),
        Err(StorageError::Secret)
    ));
    assert!(matches!(
        resource.resolve(None, |_| Ok(zeroize::Zeroizing::new(
            "same-peer-secret".into()
        ))),
        Err(StorageError::Invalid(
            "invalid or reused DRBD peer credential"
        ))
    ));
}

#[test]
fn node_export_stages_credentials_only_after_the_fence_and_before_the_mapper() {
    use crate::apply::apply_node_fixture;

    let target = Target::new();
    let mut granted = secured();
    granted.subsystems[0].fence_generation = 2;
    let calls = std::cell::Cell::new(0);
    let run = |cfg: &NvmetConfig, keys: &dyn crate::SecretSource| {
        apply_node_fixture(
            target.path(),
            target.state(),
            cfg,
            keys,
            SUBSYSTEM,
            None,
            &mut |_| {
                assert_attr(
                    target.path(),
                    Path::new("hosts").join(HOST).join("dhchap_key"),
                    &test_key(&SecretRef("initiator".into())).unwrap(),
                );
                assert_attr(
                    target.path(),
                    Path::new("hosts").join(HOST).join("dhchap_ctrl_key"),
                    &test_key(&SecretRef("controller".into())).unwrap(),
                );
                assert!(target
                    .path()
                    .join("ports/1/subsystems")
                    .join(SUBSYSTEM)
                    .symlink_metadata()
                    .is_err());
                calls.set(calls.get() + 1);
                Ok(())
            },
        )
    };
    assert!(matches!(
        run(&granted, &test_key),
        Err(StorageError::FenceRequired(_))
    ));
    assert_eq!(
        calls.get(),
        0,
        "failed fence check must leave mapper inactive"
    );

    let mut fenced = granted.clone();
    fenced.subsystems[0].hosts.clear();
    fenced.subsystems[0].fence_generation = 1;
    run(&fenced, &test_key).unwrap();
    verify_fence(target.path(), target.state(), SUBSYSTEM, 1).unwrap();
    assert!(matches!(
        run(&granted, &|_: &SecretRef| None),
        Err(StorageError::Secret)
    ));
    assert_eq!(
        calls.get(),
        0,
        "failed credential staging must leave mapper inactive"
    );
    run(&granted, &test_key).unwrap();
    assert_eq!(calls.get(), 1);
}

#[test]
fn node_deletion_attests_commanded_generation_after_interrupted_drain() {
    use crate::{
        apply::{apply_fixture_authenticated, apply_node_fixture, failpoints},
        DeletionFence,
    };

    let target = Target::new();
    let granted = secured();
    let disk_uid = granted.subsystems[0].namespaces[0].disk_uid;
    apply_fixture_authenticated(target.path(), target.state(), &granted, &test_key, |_| {
        Ok(())
    })
    .unwrap();

    let remove = || {
        apply_node_fixture(
            target.path(),
            target.state(),
            &NvmetConfig::default(),
            &test_key,
            SUBSYSTEM,
            Some(DeletionFence {
                nqn: SUBSYSTEM,
                disk_uid,
                generation: 4,
            }),
            &mut |_| panic!("deletion must not prepare a mapper"),
        )
    };
    failpoints::fail("persist", target.state().join("nvmet-state"), 1);
    assert!(remove().is_err());
    assert!(verify_fence(target.path(), target.state(), SUBSYSTEM, 4).is_err());
    remove().unwrap();
    assert_eq!(
        verify_fence(target.path(), target.state(), SUBSYSTEM, 4)
            .unwrap()
            .generation,
        4
    );
    assert!(verify_fence(target.path(), target.state(), SUBSYSTEM, 0).is_err());
    assert!(remove().is_ok());
}

#[test]
fn dormant_sibling_restores_the_same_acl_generation_after_reboot() {
    use crate::apply::{apply_fixture_authenticated, apply_node_fixture};

    let target = Target::new();
    let granted = secured();
    apply_fixture_authenticated(target.path(), target.state(), &granted, &test_key, |_| {
        Ok(())
    })
    .unwrap();
    fs::remove_dir_all(target.path()).unwrap();
    fs::create_dir(target.path()).unwrap();

    let run = |nqn: &str, config: &NvmetConfig| {
        apply_node_fixture(
            target.path(),
            target.state(),
            config,
            &test_key,
            nqn,
            None,
            &mut |_| Ok(()),
        )
    };
    let mut first = granted.clone();
    first.subsystems[0].nqn = STALE.into();
    first.subsystems[0].hosts.clear();
    first.subsystems[0].namespaces[0].disk_uid = uuid::Uuid::from_u128(2);
    first.ports[0].subsystems = vec![STALE.into()];
    run(STALE, &first).unwrap();
    assert!(fs::read_to_string(target.state().join("nvmet-state"))
        .unwrap()
        .contains(&format!("{SUBSYSTEM}\tdormant\t")));

    // The next boot-bound full-node snapshot restores the original grant.
    first.subsystems.push(granted.subsystems[0].clone());
    first.ports[0].subsystems = vec![SUBSYSTEM.into()];
    run(SUBSYSTEM, &first).unwrap();
    assert_link(
        target.path(),
        &subsystem(SUBSYSTEM).join("allowed_hosts").join(HOST),
        &Path::new("hosts").join(HOST),
    );
}

#[test]
fn node_export_rejects_disabled_namespace_before_changing_a_live_export() {
    use crate::apply::{apply_fixture_authenticated, apply_node_fixture};

    let target = Target::new();
    let mut config = secured();
    apply_fixture_authenticated(
        target.path(),
        target.state(),
        &config,
        &test_key,
        |_| Ok(()),
    )
    .unwrap();
    let state_path = target.state().join("nvmet-state");
    let state_before = fs::read(&state_path).unwrap();
    config.subsystems[0].namespaces[0].enabled = false;

    let result = apply_node_fixture(
        target.path(),
        target.state(),
        &config,
        &test_key,
        SUBSYSTEM,
        None,
        &mut |_| panic!("disabled export must fail preflight"),
    );
    assert!(matches!(
        result,
        Err(StorageError::Invalid(
            "a node export requires an enabled namespace"
        ))
    ));
    assert_eq!(fs::read(state_path).unwrap(), state_before);
    assert_attr(
        target.path(),
        subsystem(SUBSYSTEM).join("namespaces/1/enable"),
        "1",
    );
    assert_link(
        target.path(),
        &Path::new("ports/1/subsystems").join(SUBSYSTEM),
        &subsystem(SUBSYSTEM),
    );
}

#[test]
fn drbd_reference_requires_a_canonical_secrets_generation_and_number() {
    let pin = peer([0, 1]).credential;
    let valid = serde_json::to_value(pin).unwrap();
    assert_eq!(
        serde_json::from_value::<DrbdCredentialRef>(valid.clone()).unwrap(),
        pin
    );
    for id in [
        "cv129-plaintext-peer-secret",
        "projects/test/secrets/peer",
        "00000000-0000-0000-0000-000000000000",
        "A0000000-0000-4000-8000-000000000000",
        "10000000000040008000000000000000",
    ] {
        let mut invalid = valid.clone();
        invalid["id"] = serde_json::json!(id);
        let error = serde_json::from_value::<DrbdCredentialRef>(invalid).unwrap_err();
        assert!(!error.to_string().contains(id));
    }
    for version in [
        serde_json::json!("07"),
        serde_json::json!("latest"),
        serde_json::json!(0),
    ] {
        let mut invalid = valid.clone();
        invalid["version"] = version;
        assert!(serde_json::from_value::<DrbdCredentialRef>(invalid).is_err());
    }
    assert!(serde_json::to_value(DrbdCredentialRef {
        id: uuid::Uuid::nil(),
        ..pin
    })
    .is_err());
}
