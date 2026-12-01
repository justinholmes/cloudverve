use std::{
    fs,
    io::Read,
    os::unix::fs::{symlink, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::mpsc,
    thread,
    time::Duration,
};

use cv_storage_model::{
    apply, AdrFam, AnaState, AppliedFence, ApplyOperation, DrbdNode, DrbdResource, DrbdVolume,
    HostNqn, Namespace, NvmetConfig, OnNoQuorum, Port, Protocol, Quorum, SecretRef, StorageError,
    Subsystem, TrType,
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
            fence_generation: 0,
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
            ana_groups: [(1, AnaState::Optimized), (2, AnaState::Optimized)].into(),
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
    resource.volumes[0].minor = 1_048_575;
    resource.validate().unwrap();
    resource.volumes[0].number += 1;
    assert!(resource.render().is_empty());
    resource.volumes[0].number -= 1;
    resource.volumes[0].minor += 1;
    assert!(resource.render().is_empty());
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
        assert!(!fs::read_to_string(&state_path).unwrap().contains(SUBSYSTEM));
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
    assert_eq!(
        fs::read_to_string(&state_path).unwrap(),
        "cv-nvmet-state-v3\n"
    );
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
