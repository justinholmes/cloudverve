use std::{
    collections::BTreeMap,
    os::unix::fs::PermissionsExt,
    process::Command,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use cv_storage::{
    fabric::{
        CommandBinding, DrbdWriter, StorageAction, StorageCommand, StorageFailure,
        StorageObservation,
    },
    model::NodeBoot,
};
use cv_storage_model::{
    DrbdBacking, DrbdCredentialRef, DrbdNode, DrbdPeer, DrbdVolume, Geometry, OnNoQuorum, Quorum,
};
use sha2::{Sha224, Sha384, Sha512};
use tonic::Status;
use zeroize::Zeroizing;

use crate::storage::{
    access,
    commands::StorageHost,
    drbd::{AssignedDrbdHost, DrbdCredentials, DrbdRelease, StorageNetwork},
    host::tests::{fixture_host, Fixture},
    HostDeadline,
};

use super::*;

const MARKER: &str = "cv129-real-linux-peer-credential";
const TEST_DIR: &str = "CV129_DRBD_TEST_DIR";

struct Network;

impl StorageNetwork for Network {
    fn verify_drbd(
        &self,
        local: std::net::SocketAddr,
        peers: &[std::net::SocketAddr],
    ) -> Result<(), Status> {
        assert_eq!(local, ([192, 0, 2, 10], 7789).into());
        assert_eq!(peers.len(), 3);
        Ok(())
    }

    fn verify_nvmet(&self, _: std::net::SocketAddr) -> Result<(), Status> {
        unreachable!("the fixture only configures DRBD")
    }
}

#[derive(Default)]
struct Credentials {
    revoked: AtomicBool,
    releases: AtomicUsize,
}

impl DrbdCredentials for Credentials {
    fn release(&self, request: DrbdRelease<'_>) -> Result<Zeroizing<String>, Status> {
        assert_eq!(request.resource.name, Drbd::name(request.binding.disk_uid));
        assert_eq!(
            request.binding.recipient.boot_id,
            access::boot_id().unwrap()
        );
        assert_eq!(request.binding.recipient.node_id, "node-a");
        assert_eq!(request.local, 0);
        assert!(request.peer.node_ids.contains(&request.local));
        self.releases.fetch_add(1, Ordering::SeqCst);
        if self.revoked.load(Ordering::SeqCst) {
            return Err(StorageFailure::DrbdCredentialUnavailable.status());
        }
        Ok(Zeroizing::new(secret(
            request.peer.node_ids[1],
            request.peer.credential.version.get(),
        )))
    }
}

fn topology(uid: Uuid, host: String) -> DrbdResource {
    DrbdResource {
        name: Drbd::name(uid),
        port: 7789,
        protocol: Protocol::C,
        quorum: Quorum::Majority,
        on_no_quorum: OnNoQuorum::IoError,
        volumes: vec![DrbdVolume {
            number: 0,
            minor: 7,
        }],
        nodes: [host, "node-b".into(), "node-c".into()]
            .into_iter()
            .enumerate()
            .map(|(n, host)| DrbdNode {
                host,
                node_id: n as u8,
                address: ([192, 0, 2, 10 + n as u8], 7789).into(),
                role: if n == 2 {
                    DrbdRole::Tiebreaker
                } else {
                    DrbdRole::Diskful
                },
                backing: if n == 2 {
                    BTreeMap::new()
                } else {
                    [(
                        0,
                        DrbdBacking {
                            data: ThinVolumes::device("test-vg", uid),
                            metadata: None,
                        },
                    )]
                    .into()
                },
            })
            .collect(),
        peers: [[0, 1], [0, 2], [1, 2]]
            .into_iter()
            .map(|node_ids| DrbdPeer {
                node_ids,
                credential: DrbdCredentialRef {
                    id: Uuid::new_v4(),
                    version: 1.try_into().unwrap(),
                },
            })
            .collect(),
    }
}

fn secret(peer: u8, version: u64) -> String {
    format!("{MARKER}-{peer}-v{version}")
}

fn scan(bytes: &[u8], location: &impl std::fmt::Debug) {
    use base64::Engine;
    let compact: Vec<_> = bytes
        .iter()
        .copied()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    let assert_absent = |needle: &[u8]| {
        assert!(
            !bytes.windows(needle.len()).any(|window| window == needle),
            "credential material in {location:?}"
        );
    };
    assert_absent(MARKER.as_bytes());
    for value in std::iter::once(MARKER.to_owned())
        .chain((1..=3).flat_map(|peer| (1..=2).map(move |version| secret(peer, version))))
    {
        for hash in [
            Sha224::digest(&value).to_vec(),
            Sha256::digest(&value).to_vec(),
            Sha384::digest(&value).to_vec(),
            Sha512::digest(&value).to_vec(),
        ] {
            assert_absent(&hash);
            let hex: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
            assert_absent(hex.as_bytes());
            assert_absent(hex.to_ascii_uppercase().as_bytes());
            assert_absent(
                base64::engine::general_purpose::STANDARD_NO_PAD
                    .encode(&hash)
                    .as_bytes(),
            );
            assert_absent(
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(&hash)
                    .as_bytes(),
            );
            let array = serde_json::to_vec(&hash).unwrap();
            assert!(
                !compact.windows(array.len()).any(|window| window == array),
                "credential digest array in {location:?}"
            );
        }
    }
}

fn fake_tools(directory: &Path) {
    let write = |name, data| {
        let script = directory.join(name);
        fs::write(&script, data).unwrap();
        fs::set_permissions(script, fs::Permissions::from_mode(0o700)).unwrap();
    };
    write(
        "drbdadm",
        r#"#!/bin/sh
set -eu
dir=${0%/*}
printf '%s\n' "$@" >> "$dir/arguments"
shift 4
keys=$(sed -n 's/.*shared-secret "\([^"]*\)";/\1/p' "$2")
printf '%s\n' "$keys" >&2
if [ "$3" = "-d" ]; then
    if [ "$4" = up ]; then exit 0; fi
    test "$4" = adjust
    if [ -f "$dir/echo-stdout" ]; then printf '%s\n' "$keys"; fi
    if [ -f "$dir/expected-consumer-version" ] && [ ! -f "$dir/consumer" ]; then
        version=$(cat "$dir/expected-consumer-version")
        test "$(printf '%s\n' "$keys" | wc -l)" -eq 3
        test "$(printf '%s\n' "$keys" | tail -1)" = "$(cat "$dir/../fixture-secret")-3-v$version"
        printf '%s/drbdsetup connect %s 3\n' "$dir" "$5"
    fi
else
    exit 1
fi
"#,
    );
    write(
        "drbdsetup",
        r#"#!/bin/sh
set -eu
dir=${0%/*}
name=$(cat "$dir/resource")
printf '%s\n' "$@" >> "$dir/arguments"
case "$1" in
    show) exec python3 "$dir/show-kernel" ;;
    events2)
        if [ ! -f "$dir/down" ]; then
            role=$(cat "$dir/role")
            printf 'exists resource name:%s role:%s suspended:no\n' "$name" "$role"
            printf 'exists device name:%s volume:0 minor:7 quorum:yes disk:UpToDate\n' "$name"
            if [ ! -f "$dir/removed" ]; then
                connected=Connected
                if [ -f "$dir/disconnected" ]; then connected=StandAlone; fi
                printf 'exists connection name:%s peer-node-id:1 connection:%s role:Secondary\n' "$name" "$connected"
                printf 'exists peer-device name:%s peer-node-id:1 volume:0 peer-disk:UpToDate\n' "$name"
            fi
            printf 'exists connection name:%s peer-node-id:2 connection:Connected role:Secondary\n' "$name"
            printf 'exists peer-device name:%s peer-node-id:2 volume:0 peer-disk:Diskless\n' "$name"
            if [ -f "$dir/consumer" ]; then
                printf 'exists connection name:%s peer-node-id:3 connection:Connected role:Secondary\n' "$name"
                printf 'exists peer-device name:%s peer-node-id:3 volume:0 peer-disk:Diskless\n' "$name"
            fi
        fi
        printf 'exists -\n'
        ;;
    get-gi) printf '123:456\n' ;;
    primary) printf Primary > "$dir/role" ;;
    secondary) printf Secondary > "$dir/role" ;;
    connect) test "$3" = 3; cp "$dir/expected-consumer-version" "$dir/consumer" ;;
    disconnect) test "$3" = 3 ;;
    del-peer)
        if [ "$3" = 3 ]; then rm "$dir/consumer"; else touch "$dir/removed"; fi
        ;;
    down) touch "$dir/down" ;;
    *) exit 1 ;;
esac
"#,
    );
    write(
        "show-kernel",
        r#"import json
from pathlib import Path
directory = Path(__file__).parent
name = (directory / "resource").read_text()
key = (directory.parent / "fixture-secret").read_text()
def endpoint(octet):
    return {"family": "ipv4", "address": f"192.0.2.{octet}", "port": 7789}
def connection(peer, version):
    address = 10 + peer
    if (directory / "endpoint-drift").exists():
        address += 10
    net = {"protocol": "C", "allow-two-primaries": False, "cram-hmac-alg": "sha256"}
    if not (directory / "hide-credential").exists():
        net["shared-secret"] = f"{key}-{peer}-v{version}"
    if peer == 2 and (directory / "empty-credential").exists():
        net["shared-secret"] = ""
    if peer == 2 and (directory / "changed-credential").exists():
        net["shared-secret"] = f"{key}-{peer}-v2"
    return {"_peer_node_id": peer, "paths": [{"this_host": endpoint(10), "remote_host": endpoint(address)}], "net": net}
connections = [connection(2, 1)]
if not (directory / "removed").exists():
    connections.append(connection(1, 1))
if (directory / "consumer").exists():
    connections.append(connection(3, (directory / "consumer").read_text()))
volume = {"volume_nr": 0, "device_minor": 7, "backing-disk": "/dev/test-vg/" + name,
          "meta-disk": "internal", "disk": {"disk-barrier": False, "disk-flushes": True,
          "disk-drain": True, "md-flushes": not (directory / "option-drift").exists()}}
options = {"auto-promote": False, "quorum": "majority", "on-no-quorum": "io-error", "on-no-data-accessible": "io-error"}
print(json.dumps([{"resource": name, "options": options, "_this_host": {"node-id": 0, "volumes": [volume]}, "connections": connections}]))
"#,
    );
    write(
        "benchmark-worker",
        r#"#!/bin/sh
set -eu
dir=${0%/*}
test -s "$dir/namespace-connected"
printf '%s\n' "$@" >> "$dir/benchmark-arguments"
printf '%s\n' '{"read": 300, "written": 300}' | tee -a "$dir/benchmark-output"
"#,
    );
    write(
        "dmsetup",
        r#"#!/bin/sh
set -eu
printf '%s\n' "$@" >> "${0%/*}/arguments"
test "$2" = --target
test "$3" = thin-pool
test "$4" = /dev/mapper/test--vg-test--pool-tpool
case "$1" in
    table) printf '%s\n' '0 409600 thin-pool 253:1 253:2 128 1 0' ;;
    status) printf '%s\n' '0 409600 thin-pool 7 35/50 50/500 - rw discard_passdown queue_if_no_space - 1' ;;
    *) exit 1 ;;
esac
"#,
    );
    write(
        "lvs",
        r#"#!/bin/sh
printf '%s\n' "$@" >> "${0%/*}/arguments"
cat "${0%/*}/lvm.json"
"#,
    );
}

#[tokio::test]
async fn linux_commands_and_benchmark_keep_credentials_ephemeral_and_fence_after_revocation() {
    let Some(directory) = std::env::var_os(TEST_DIR).map(PathBuf::from) else {
        let fixture = tempfile::tempdir().unwrap();
        let directory = fixture.path().join("run");
        fs::create_dir(&directory).unwrap();
        // Supply fixture input outside the directory scanned for credential leaks.
        fs::write(fixture.path().join("fixture-secret"), MARKER).unwrap();
        fake_tools(&directory);
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "storage::benchmark::tests::drbd::linux_commands_and_benchmark_keep_credentials_ephemeral_and_fence_after_revocation", "--nocapture"])
            .env(TEST_DIR, &directory)
            .env("CV129_FIXTURE_SECRET", MARKER)
            .output().unwrap();
        scan(&output.stdout, &"test stdout");
        scan(&output.stderr, &"test stderr");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(directory.join("down").exists());
        assert!(directory.join("benchmark-arguments").exists());
        return;
    };
    cv_hostcmd::test_support::use_tools_in_test_process(&directory);
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .try_init()
        .unwrap();
    fs::create_dir(directory.join("ports")).unwrap();
    fs::create_dir(directory.join("subsystems")).unwrap();
    let uid = Uuid::new_v4();
    let hostname = fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
    let resource = topology(uid, hostname.trim().into());
    fs::write(directory.join("resource"), &resource.name).unwrap();
    fs::write(directory.join("role"), "Secondary").unwrap();
    let credentials = Arc::new(Credentials::default());
    let drbd = || {
        let mut drbd = Drbd::new(
            directory.clone(),
            resource
                .nodes
                .iter()
                .cloned()
                .chain(std::iter::once(consumer_node()))
                .zip(["node-a", "node-b", "node-c", "compute"])
                .map(|(node, id)| {
                    (
                        node.host.clone(),
                        AssignedDrbdHost {
                            node_id: id.into(),
                            storage_address: node.address.ip(),
                            storage: true,
                            diskless_compute: node.role == DrbdRole::Consumer,
                        },
                    )
                })
                .collect(),
            Arc::new(Network),
            credentials.clone(),
        )
        .unwrap();
        drbd.kernel_version_fixture = Some(directory.join("kernel-version"));
        drbd
    };
    fs::write(directory.join("kernel-version"), "9.2.0").unwrap();
    let volumes = ThinVolumes::new([("test-vg".into(), "test-pool".into())].into()).unwrap();
    let host = fixture_host(&directory, drbd(), volumes);
    let binding = CommandBinding {
        disk_uid: uid,
        membership_revision: 1,
        attachment_generation: 1,
        primary_epoch: 1,
        recipient: NodeBoot {
            node_id: "node-a".into(),
            boot_id: access::boot_id().unwrap(),
        },
    };
    let command = |action| StorageCommand {
        operation: "test-drbd".into(),
        step: "test-step".into(),
        effect_step_id: None,
        node_effect_id: None,
        binding: binding.clone(),
        deadline_unix_ms: u64::MAX,
        worker_claim_id: None,
        action,
    };
    let deadline = || HostDeadline::from_budget(Duration::from_secs(10));
    let promote = command(StorageAction::Promote(resource.clone()));
    for wrong in [
        CommandBinding {
            disk_uid: Uuid::new_v4(),
            ..binding.clone()
        },
        CommandBinding {
            recipient: NodeBoot {
                node_id: "node-b".into(),
                ..binding.recipient.clone()
            },
            ..binding.clone()
        },
        CommandBinding {
            recipient: NodeBoot {
                boot_id: Uuid::new_v4(),
                ..binding.recipient.clone()
            },
            ..binding.clone()
        },
    ] {
        assert!(host
            .observe(
                &StorageCommand {
                    binding: wrong,
                    ..promote.clone()
                },
                deadline()
            )
            .await
            .is_err());
    }
    assert_eq!(credentials.releases.load(Ordering::SeqCst), 0);
    fs::write(directory.join("echo-stdout"), "").unwrap();
    let error = host.observe(&promote, deadline()).await.unwrap_err();
    assert_eq!(
        error.message(),
        "DRBD tool would expose a peer credential in process arguments"
    );
    assert!(!format!("{error:?}").contains(MARKER));
    fs::remove_file(directory.join("echo-stdout")).unwrap();
    host.apply(&promote, deadline()).await.unwrap();
    let observed = host.observe(&promote, deadline()).await.unwrap().unwrap();
    assert!(matches!(&observed, StorageObservation::Drbd(state) if state.primary));
    assert!(!format!("{promote:?} {observed:?}").contains(MARKER));
    let configuration = fs::read(directory.join(format!("drbd-configured-{uid}.json"))).unwrap();
    scan(&configuration, &"configuration record");
    let record: serde_json::Value = serde_json::from_slice(&configuration).unwrap();
    let key = aws_lc_rs::hmac::Key::new(
        aws_lc_rs::hmac::HMAC_SHA256,
        &fs::read(directory.join("drbd-fingerprint.key")).unwrap(),
    );
    for peer in [1, 2] {
        let expected = aws_lc_rs::hmac::sign(&key, secret(peer, 1).as_bytes());
        assert_eq!(
            record["keyed_credentials"][peer.to_string()]["digest"],
            serde_json::json!(expected.as_ref())
        );
        let key_id = aws_lc_rs::hmac::sign(&key, b"cloudverve/drbd-fingerprint-key/v1");
        assert_eq!(
            record["keyed_credentials"][peer.to_string()]["key_id"],
            serde_json::json!(key_id.as_ref())
        );
    }

    let release_count = credentials.releases.load(Ordering::SeqCst);
    assert!(release_count > 0);
    credentials.revoked.store(true, Ordering::SeqCst);
    fs::write(
        directory.join("lvm.json"),
        serde_json::to_vec(&serde_json::json!({
            "report": [{"lv": [{
                "vg_name": "test-vg", "lv_name": ThinVolumes::name(uid), "pool_lv": "test-pool",
                "lv_size": WORKING_SET.to_string(),
                "lv_tags": format!("{},cv-qualification-{}", ThinVolumes::name(uid), uid.simple()),
                "lv_active": "active", "vg_uuid": "a".repeat(32), "lv_uuid": "b".repeat(32),
                "lv_kernel_major": "253", "lv_kernel_minor": "7", "origin_uuid": "", "lv_attr": ""
            }]}]
        }))
        .unwrap(),
    )
    .unwrap();
    let mut qualification = LinuxQualificationPath::new(
        "test-vg".into(),
        "test-pool".into(),
        "eth0".into(),
        BTreeSet::new(),
        QualificationMapping::Replicated(Box::new(ReplicatedQualification {
            uid,
            backing_bytes: WORKING_SET,
            drbd: drbd(),
            resource: resource.clone(),
            initiator: Initiator::new(Arc::new(Fixture::default())),
            paths: NvmePaths {
                subsystem_nqn: "test".into(),
                namespace_uuid: uid,
                nsid: 1,
                geometry: Geometry {
                    size_bytes: WORKING_SET,
                    logical_block_size: 512,
                },
                host_nqn: "test".into(),
                host_id: Uuid::new_v4(),
                host_secret: cv_storage_model::SecretRef("unused".into()),
                tls_required: false,
                targets: vec![],
            },
        })),
    )
    .unwrap();
    let block = directory.join("devices/thin-pool");
    for subdir in ["dm", "queue", "slaves"] {
        fs::create_dir_all(block.join(subdir)).unwrap();
    }
    fs::write(block.join("dm/uuid"), "test-pool-uuid").unwrap();
    fs::write(block.join("wwid"), "test-pool-media").unwrap();
    fs::write(block.join("queue/rotational"), "0").unwrap();
    let link = directory.join("eth0");
    fs::create_dir(&link).unwrap();
    fs::write(link.join("speed"), "10000").unwrap();
    fs::write(link.join("mtu"), "9000").unwrap();
    qualification.thin_pool.block_fixture = Some(block);
    qualification.fixture = Some(directory.clone());
    let profile = qualification.current_profile().unwrap();
    assert_eq!(profile.replication, ReplicationMode::DrbdProtocolC);
    let pool = PoolIdentity {
        id: "test-pool".into(),
        media: qualification.current_media().unwrap(),
        path: Arc::new(qualification),
    };
    let result = qualify_pool(&pool, &profile).unwrap();
    assert_eq!(result.random_4k[0].read.iops, 10);
    assert_eq!(result.mixed_workload.len(), 5);
    assert_eq!(result.thin_pool.data.used_bytes, 50 * 65_536);
    assert!(!directory.join("namespace-connected").exists());
    assert!(pool.path.disposable.lock().unwrap().is_empty());
    scan(
        &serde_json::to_vec(&result).unwrap(),
        &"qualification output",
    );
    assert_eq!(
        fs::read_to_string(directory.join("benchmark-output"))
            .unwrap()
            .lines()
            .count(),
        12
    );
    assert_eq!(credentials.releases.load(Ordering::SeqCst), release_count);

    let error = host.observe(&promote, deadline()).await.unwrap_err();
    assert_eq!(
        StorageFailure::from_status(&error),
        Some(StorageFailure::DrbdCredentialUnavailable)
    );
    let release_count = credentials.releases.load(Ordering::SeqCst);
    let demote = command(StorageAction::Demote(resource.clone()).without_unused_drbd_credentials());
    host.apply(&demote, deadline()).await.unwrap();
    assert_eq!(
        fs::read_to_string(directory.join("role")).unwrap(),
        "Secondary"
    );
    fs::write(directory.join("disconnected"), "").unwrap();
    let fence = command(
        StorageAction::ExcludeDrbd {
            resource: resource.clone(),
            peer_id: 1,
            writer: DrbdWriter {
                node: NodeBoot {
                    node_id: "node-b".into(),
                    boot_id: Uuid::new_v4(),
                },
                membership_revision: 1,
                primary_epoch: 1,
                attachment: None,
            },
        }
        .without_unused_drbd_credentials(),
    );
    for drift in [
        "endpoint-drift",
        "option-drift",
        "empty-credential",
        "changed-credential",
    ] {
        fs::write(directory.join(drift), "").unwrap();
        assert!(drbd().configured(&resource, uid).unwrap().is_none());
        assert!(host.apply(&fence, deadline()).await.is_err());
        assert!(!directory.join("removed").exists());
        fs::remove_file(directory.join(drift)).unwrap();
    }
    host.apply(&fence, deadline()).await.unwrap();
    for drift in ["endpoint-drift", "empty-credential", "changed-credential"] {
        fs::write(directory.join(drift), "").unwrap();
        assert!(host.observe(&fence, deadline()).await.unwrap().is_none());
        fs::remove_file(directory.join(drift)).unwrap();
    }
    assert!(matches!(
        host.observe(&fence, deadline()).await.unwrap(),
        Some(StorageObservation::DrbdExcluded { .. })
    ));
    assert_eq!(credentials.releases.load(Ordering::SeqCst), release_count);
    consumer_exclusion_checks_installed_credentials(
        &directory,
        &host,
        &resource,
        &command,
        &credentials,
    )
    .await;
    let release_count = credentials.releases.load(Ordering::SeqCst);
    let remove = command(StorageAction::RemoveDrbd(resource).without_unused_drbd_credentials());
    host.apply(&remove, deadline()).await.unwrap();
    assert_eq!(
        host.observe(&remove, deadline()).await.unwrap(),
        Some(StorageObservation::DrbdAbsent)
    );
    assert_eq!(credentials.releases.load(Ordering::SeqCst), release_count);
    scan_files(&directory);
    let state = directory.join("drbd-fingerprint.key");
    assert_eq!(
        fs::metadata(state).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

fn scan_files(directory: &Path) {
    for item in fs::read_dir(directory).unwrap() {
        let item = item.unwrap();
        let kind = item.file_type().unwrap();
        if kind.is_dir() {
            scan_files(&item.path());
        } else if kind.is_file() {
            scan(&fs::read(item.path()).unwrap(), &item.path());
        }
    }
}

fn consumer_node() -> DrbdNode {
    DrbdNode {
        host: "compute".into(),
        node_id: 3,
        address: ([192, 0, 2, 13], 7789).into(),
        role: DrbdRole::Consumer,
        backing: BTreeMap::new(),
    }
}

async fn consumer_exclusion_checks_installed_credentials(
    directory: &Path,
    host: &impl StorageHost,
    base: &DrbdResource,
    command: &impl Fn(StorageAction) -> StorageCommand,
    credentials: &Credentials,
) {
    use crate::storage::commands::{record_consumer_fence, verify_consumer_rotation};
    use cv_storage::model::Attachment;

    let mut resource = base.clone();
    resource.nodes.push(consumer_node());
    for id in 0..3 {
        resource.peers.push(DrbdPeer {
            node_ids: [id, 3],
            credential: DrbdCredentialRef {
                id: Uuid::new_v4(),
                version: 1.try_into().unwrap(),
            },
        });
    }
    fs::remove_file(directory.join("removed")).unwrap();
    let binding = command(StorageAction::Retire).binding;
    fs::remove_file(directory.join(format!("drbd-peer-fence-{}.json", binding.disk_uid))).unwrap();
    let compute = NodeBoot {
        node_id: "compute".into(),
        boot_id: Uuid::new_v4(),
    };
    let attachment: Attachment = serde_json::from_value(serde_json::json!({
        "disk_uid": binding.disk_uid,
        "vm_uid": Uuid::new_v4(),
        "compute": compute,
        "method": "drbd-diskless",
        "generation": 1,
    }))
    .unwrap();
    let deadline = || HostDeadline::from_budget(Duration::from_secs(10));
    credentials.revoked.store(false, Ordering::SeqCst);
    fs::write(directory.join("expected-consumer-version"), "1").unwrap();
    host.apply(
        &command(StorageAction::ConfigureDrbdConsumer {
            resource: resource.clone(),
            attachment: attachment.clone(),
            consumer_id: 3,
        }),
        deadline(),
    )
    .await
    .unwrap();
    credentials.revoked.store(true, Ordering::SeqCst);
    let mut configured = resource.clone();
    for peer in &mut configured.peers {
        peer.credential.version = 2.try_into().unwrap();
    }
    let fence = command(
        StorageAction::ExcludeDrbd {
            resource: configured,
            writer: DrbdWriter {
                node: compute,
                membership_revision: 1,
                primary_epoch: 1,
                attachment: Some(attachment.clone()),
            },
            peer_id: 3,
        }
        .without_unused_drbd_credentials(),
    );
    fs::write(directory.join("changed-credential"), "").unwrap();
    assert!(host.apply(&fence, deadline()).await.is_err());
    assert!(directory.join("consumer").exists());
    fs::remove_file(directory.join("changed-credential")).unwrap();

    let record = directory.join(format!("drbd-configured-{}.json", binding.disk_uid));
    let saved = directory.join("saved-configuration");
    fs::rename(&record, &saved).unwrap();
    let error = host
        .drbd_peer_credentials(&fence, deadline())
        .await
        .unwrap_err();
    assert_eq!(
        StorageFailure::from_status(&error),
        Some(StorageFailure::DrbdFingerprintUnavailable)
    );
    assert!(directory.join("consumer").exists());
    let error = host.apply(&fence, deadline()).await.unwrap_err();
    assert_eq!(
        StorageFailure::from_status(&error),
        Some(StorageFailure::DrbdFingerprintUnavailable)
    );
    fs::rename(saved, record).unwrap();
    let retired = host
        .drbd_peer_credentials(&fence, deadline())
        .await
        .unwrap();
    assert_eq!(retired.len(), 1);
    host.apply(&fence, deadline()).await.unwrap();
    assert_eq!(
        host.drbd_peer_credentials(&fence, deadline())
            .await
            .unwrap(),
        retired
    );
    assert!(matches!(
        host.observe(&fence, deadline()).await.unwrap(),
        Some(StorageObservation::DrbdExcluded { .. })
    ));
    fs::write(directory.join("changed-credential"), "").unwrap();
    assert!(host.observe(&fence, deadline()).await.unwrap().is_none());
    fs::remove_file(directory.join("changed-credential")).unwrap();
    let gate_path = directory.join(format!("gate-{}.json", binding.disk_uid));
    record_consumer_fence(&gate_path, &fence, &retired);

    let mut rotated = resource;
    for peer in rotated
        .peers
        .iter_mut()
        .filter(|peer| peer.node_ids.contains(&3))
    {
        peer.credential.version = 2.try_into().unwrap();
    }
    let mut attach = command(StorageAction::ConfigureDrbdConsumer {
        resource: rotated,
        attachment: Attachment {
            generation: 2,
            ..attachment
        },
        consumer_id: 3,
    });
    attach.binding.attachment_generation = 2;
    credentials.revoked.store(false, Ordering::SeqCst);
    let proposed = host
        .drbd_peer_credentials(&attach, deadline())
        .await
        .unwrap();
    let mut reused = attach.clone();
    let StorageAction::ConfigureDrbdConsumer { resource, .. } = &mut reused.action else {
        unreachable!()
    };
    for peer in resource
        .peers
        .iter_mut()
        .filter(|peer| peer.node_ids.contains(&3))
    {
        peer.credential.version = 1.try_into().unwrap();
    }
    assert_eq!(
        host.drbd_peer_credentials(&reused, deadline())
            .await
            .unwrap(),
        retired
    );
    let key_path = directory.join("drbd-fingerprint.key");
    let saved_key = directory.join("saved-fingerprint-key");
    fs::rename(&key_path, &saved_key).unwrap();
    let after_key_loss = host
        .drbd_peer_credentials(&reused, deadline())
        .await
        .unwrap();
    assert_ne!(fs::read(&key_path).unwrap(), fs::read(&saved_key).unwrap());
    verify_consumer_rotation(&gate_path, &retired, &reused, &proposed, &after_key_loss);
    fs::rename(saved_key, key_path).unwrap();
    fs::write(directory.join("expected-consumer-version"), "2").unwrap();
    host.apply(&attach, deadline()).await.unwrap();
    assert!(
        matches!(host.observe(&attach, deadline()).await.unwrap(), Some(StorageObservation::Drbd(state))
        if state.peers.iter().any(|peer| peer.node_id == 3 && peer.connected))
    );
    credentials.revoked.store(true, Ordering::SeqCst);
}
