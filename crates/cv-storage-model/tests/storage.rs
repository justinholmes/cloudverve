use std::{
    fs,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
};

use cv_storage_model::{
    apply, AdrFam, AnaState, ApplyOperation, DrbdNode, DrbdResource, DrbdVolume, HostNqn,
    Namespace, NvmetConfig, OnNoQuorum, Port, Protocol, Quorum, SecretRef, StorageError, Subsystem,
    TrType,
};
use serde::{
    de::value::{Error as DeserializeError, StrDeserializer},
    Deserialize,
};
use tempfile::tempdir;

const OWNER: &str = "cv";
const SUBSYSTEM: &str = "nqn.2026-01.internal.example:cv:volume-a";
const STALE: &str = "nqn.2026-01.internal.example:cv:stale";
const FOREIGN: &str = "nqn.2026-01.internal.example:other-cv:cv:volume-a";
const HOST: &str = "nqn.2026-01.internal.example:compute-a";
const REVOKED: &str = "nqn.2026-01.internal.example:compute-b";
const KEY: &str = "DHHC-1:00:example-test-value:";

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
            diskless,
        })
        .collect(),
        volumes: vec![DrbdVolume {
            number: 0,
            minor: 10,
            backing_disk: "/dev/example/volume-a".into(),
        }],
    }
}

#[test]
fn res_render_two_diskful_one_diskless() {
    let resource = resource();
    resource.validate().unwrap();
    assert_eq!(resource.render(), include_str!("fixtures/replicated.res"));
}

#[test]
fn res_rejects_injection() {
    for ch in [' ', '{', '}', '"', '\n', '\r', '\t', '#', '\\', '\'', ';'] {
        let mut resource = resource();
        resource.name.push(ch);
        assert!(resource.validate().is_err());
        assert!(resource.render().is_empty());

        let mut resource = self::resource();
        resource.nodes[0].host.push(ch);
        assert!(resource.validate().is_err());
        assert!(resource.render().is_empty());

        let mut resource = self::resource();
        resource.volumes[0].backing_disk = format!("/dev/example/a{ch}b").into();
        assert!(resource.validate().is_err());
        assert!(resource.render().is_empty());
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
    resource.nodes[1].diskless = true;
    assert!(resource.validate().is_err());
    assert!(resource.render().is_empty());
}

#[test]
fn res_checks_node_endpoints_and_volumes() {
    let mut invalid = resource();
    invalid.nodes[1].node_id = invalid.nodes[0].node_id;
    assert!(invalid.validate().is_err());
    invalid.nodes[1].node_id = 32;
    assert!(invalid.validate().is_err());
    invalid.nodes[1].node_id = 31;
    invalid.validate().unwrap();
    invalid.nodes[1].address = invalid.nodes[0].address;
    assert!(invalid.validate().is_err());
    invalid.nodes[1].address = "192.0.2.11:1".parse().unwrap();
    assert!(invalid.validate().is_err());
    invalid.nodes[1].address = "192.0.2.11:7789".parse().unwrap();
    invalid.volumes[0].backing_disk = "dev/example/relative".into();
    assert!(invalid.validate().is_err());
}

fn desired() -> NvmetConfig {
    NvmetConfig {
        subsystems: vec![Subsystem {
            nqn: SUBSYSTEM.into(),
            allow_any_host: false,
            hosts: vec![HostNqn {
                nqn: HOST.into(),
                dhchap_key: None,
            }],
            namespaces: vec![Namespace {
                nsid: 1,
                device_path: "/dev/drbd10".into(),
                ana_group: 2,
                enabled: true,
            }],
        }],
        ports: vec![Port {
            id: 1,
            trtype: TrType::Tcp,
            adrfam: AdrFam::Ipv4,
            traddr: "192.0.2.10".parse().unwrap(),
            trsvcid: 4420,
            ana_groups: [(2, AnaState::Optimized)].into(),
            subsystems: vec![SUBSYSTEM.into()],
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
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    let report = apply(root, &desired(), OWNER, &no_secrets).unwrap();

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
    let tmp = tempdir().unwrap();
    let mut desired = desired();
    desired.subsystems[0].hosts[0].dhchap_key = Some(SecretRef("compute-a-key".into()));
    let secrets = |_: &SecretRef| Some(KEY.into());
    assert!(!apply(tmp.path(), &desired, OWNER, &secrets)
        .unwrap()
        .is_empty());

    // Real configfs readback generally includes a trailing newline.
    fs::write(
        tmp.path().join("ports/1/ana_groups/2/ana_state"),
        "optimized\n",
    )
    .unwrap();
    assert!(apply(tmp.path(), &desired, OWNER, &secrets)
        .unwrap()
        .is_empty());
}

#[test]
fn applier_converges_after_partial_apply() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    let mut old = desired();
    let mut stale = old.subsystems[0].clone();
    stale.nqn = STALE.into();
    old.subsystems.push(stale);
    old.ports[0].subsystems.push(STALE.into());
    old.subsystems[0].namespaces[0].device_path = "/dev/drbd11".into();
    apply(root, &old, OWNER, &no_secrets).unwrap();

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

    let report = apply(root, &desired(), OWNER, &no_secrets).unwrap();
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
    assert!(apply(root, &desired(), OWNER, &no_secrets)
        .unwrap()
        .is_empty());
}

#[test]
fn revoke_host_first() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    let mut old = desired();
    old.subsystems[0].hosts.push(HostNqn {
        nqn: REVOKED.into(),
        dhchap_key: None,
    });
    apply(root, &old, OWNER, &no_secrets).unwrap();

    let mut desired = desired();
    desired.subsystems[0].namespaces.clear();
    desired.ports[0]
        .ana_groups
        .insert(2, AnaState::Inaccessible);
    desired.ports[0].subsystems.clear();
    let dir = subsystem(SUBSYSTEM);
    let revoked = dir.join("allowed_hosts").join(REVOKED);
    let report = apply(root, &desired, OWNER, &no_secrets).unwrap();
    assert_eq!(
        report.operations,
        [
            ApplyOperation::Unlink(revoked.clone()),
            ApplyOperation::WriteAttr("ports/1/ana_groups/2/ana_state".into()),
            ApplyOperation::Unlink(Path::new("ports/1/subsystems").join(SUBSYSTEM)),
            ApplyOperation::WriteAttr(dir.join("namespaces/1/enable")),
            ApplyOperation::Rmdir(dir.join("namespaces/1")),
        ]
    );
    assert!(root.join(revoked).symlink_metadata().is_err());
}

#[test]
fn ana_flip_primary_to_inaccessible() {
    let tmp = tempdir().unwrap();
    let mut old = desired();
    let mut standby = old.ports[0].clone();
    old.ports[0].id = 2;
    standby.traddr = "192.0.2.11".parse().unwrap();
    standby.ana_groups.insert(2, AnaState::Inaccessible);
    old.ports.push(standby);
    apply(tmp.path(), &old, OWNER, &no_secrets).unwrap();

    old.ports[0].ana_groups.insert(2, AnaState::Inaccessible);
    old.ports[1].ana_groups.insert(2, AnaState::Optimized);
    let report = apply(tmp.path(), &old, OWNER, &no_secrets).unwrap();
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
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    let mut foreign = desired();
    foreign.subsystems[0].nqn = FOREIGN.into();
    foreign.ports[0].subsystems = vec![FOREIGN.into()];
    apply(root, &foreign, "other-cv", &no_secrets).unwrap();

    // A kernel-style relative link may use a name that differs from its target.
    let links = root.join("ports/1/subsystems");
    fs::remove_file(links.join(FOREIGN)).unwrap();
    symlink(
        format!("../../../subsystems/{FOREIGN}"),
        links.join("foreign-alias"),
    )
    .unwrap();

    let mut desired = desired();
    apply(root, &desired, OWNER, &no_secrets).unwrap();
    desired.ports[0]
        .ana_groups
        .insert(2, AnaState::Inaccessible);
    assert!(matches!(
        apply(root, &desired, OWNER, &no_secrets),
        Err(StorageError::Shared(_))
    ));
    desired.ports[0].ana_groups.insert(2, AnaState::Optimized);
    desired.subsystems[0].hosts[0].dhchap_key = Some(SecretRef("compute-a-key".into()));
    assert!(matches!(
        apply(root, &desired, OWNER, &|_: &SecretRef| Some(KEY.into())),
        Err(StorageError::Shared(_))
    ));

    apply(root, &NvmetConfig::default(), OWNER, &no_secrets).unwrap();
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
    let tmp = tempdir().unwrap();
    let mut desired = desired();
    let reference = SecretRef("compute-a-key".into());
    desired.subsystems[0].hosts[0].dhchap_key = Some(reference.clone());
    let secrets = |requested: &SecretRef| (requested == &reference).then(|| KEY.into());
    let report = apply(tmp.path(), &desired, OWNER, &secrets).unwrap();
    assert_attr(
        tmp.path(),
        Path::new("hosts").join(HOST).join("dhchap_key"),
        KEY,
    );
    let debug = format!("{desired:?} {report:?}");
    assert!(!debug.contains(KEY));
    assert!(!debug.contains(&reference.0));
    let error = apply(tmp.path(), &desired, OWNER, &|_: &SecretRef| {
        Some(format!("{KEY}\n"))
    })
    .unwrap_err();
    assert!(matches!(error, StorageError::Secret));
    assert!(!format!("{error:?} {error}").contains(KEY));
}

#[test]
fn clears_a_host_key_before_restoring_its_grant() {
    let tmp = tempdir().unwrap();
    let mut keyed = desired();
    keyed.subsystems[0].hosts[0].dhchap_key = Some(SecretRef("compute-a-key".into()));
    apply(tmp.path(), &keyed, OWNER, &|_: &SecretRef| Some(KEY.into())).unwrap();

    let report = apply(tmp.path(), &desired(), OWNER, &no_secrets).unwrap();
    let grant = subsystem(SUBSYSTEM).join("allowed_hosts").join(HOST);
    let host = Path::new("hosts").join(HOST);
    assert_eq!(
        report.operations,
        [
            ApplyOperation::Unlink(grant.clone()),
            ApplyOperation::Rmdir(host.clone()),
            ApplyOperation::Mkdir(host.clone()),
            ApplyOperation::Link(grant.clone()),
        ]
    );
    assert!(!tmp.path().join(host.join("dhchap_key")).exists());
    assert_link(tmp.path(), &grant, &host);
    assert!(apply(tmp.path(), &desired(), OWNER, &no_secrets)
        .unwrap()
        .is_empty());
}

#[test]
fn revocation_survives_an_apply_interrupted_by_an_unavailable_key() {
    let tmp = tempdir().unwrap();
    let mut desired = desired();
    apply(tmp.path(), &desired, OWNER, &no_secrets).unwrap();
    desired.subsystems[0].hosts = vec![HostNqn {
        nqn: REVOKED.into(),
        dhchap_key: Some(SecretRef("compute-b-key".into())),
    }];
    assert!(matches!(
        apply(tmp.path(), &desired, OWNER, &no_secrets),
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
    apply(tmp.path(), &desired, OWNER, &secrets).unwrap();
    assert_link(
        tmp.path(),
        &allowed.join(REVOKED),
        &Path::new("hosts").join(REVOKED),
    );
    assert!(apply(tmp.path(), &desired, OWNER, &secrets)
        .unwrap()
        .is_empty());
}

#[test]
fn rejects_invalid_nvmet_config_before_mutating_the_tree() {
    let tmp = tempdir().unwrap();
    let mut invalid = desired();
    invalid.subsystems[0].hosts[0].nqn = format!("{HOST}/../example.internal");
    assert!(matches!(
        apply(tmp.path(), &invalid, OWNER, &no_secrets),
        Err(StorageError::Invalid(_))
    ));
    invalid.subsystems[0].hosts[0].nqn = HOST.into();
    invalid.subsystems[0].allow_any_host = true;
    assert!(matches!(
        apply(tmp.path(), &invalid, OWNER, &no_secrets),
        Err(StorageError::Invalid(_))
    ));
    assert!(fs::read_dir(tmp.path()).unwrap().next().is_none());
}

#[test]
fn changes_port_address_offline_and_relinks_after_namespace_enable() {
    let tmp = tempdir().unwrap();
    let mut desired = desired();
    apply(tmp.path(), &desired, OWNER, &no_secrets).unwrap();
    desired.ports[0].trsvcid += 1;
    desired.subsystems[0].namespaces[0].device_path = "/dev/drbd11".into();

    let report = apply(tmp.path(), &desired, OWNER, &no_secrets).unwrap();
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
    assert!(apply(tmp.path(), &desired, OWNER, &no_secrets)
        .unwrap()
        .is_empty());
}
