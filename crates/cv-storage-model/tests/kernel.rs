#![cfg(target_os = "linux")]

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    thread,
    time::{Duration, Instant},
};

use cv_storage_model::{
    apply, verify_fence, AdrFam, AnaState, Geometry, HostNqn, Namespace, NamespaceBacking,
    NvmetConfig, Port, SecretRef, Subsystem, TrType,
};
use tempfile::TempDir;
use uuid::Uuid;

const ROOT: &str = "/sys/kernel/config/nvmet";
const NQN: &str = "nqn.2026-01.internal.example:cv:kernel-fence";
const OLD_HOST: &str = "nqn.2026-01.internal.example:cv:kernel-fence-old";
const NEW_HOST: &str = "nqn.2026-01.internal.example:cv:kernel-fence-new";
const OLD_HOST_ID: &str = "00000000-0000-4000-8000-000000000089";
const NEW_HOST_ID: &str = "00000000-0000-4000-8000-000000000090";
const DISK_UID: Uuid = Uuid::from_u128(0xf31a_581e_2ea3_43a1_bc36_d4be_369f_190b);
const PORT_ID: u16 = 6089;
const SERVICE: u16 = 46089;
const SIZE: u64 = 8 << 20;

struct Lab {
    scratch: TempDir,
    loop_device: Option<String>,
    active: String,
    passive: String,
}

impl Lab {
    fn new() -> Self {
        assert_eq!(
            std::env::var("CV_NVMET_KERNEL_TEST").as_deref(),
            Ok("disposable"),
            "run on a disposable Linux host with CV_NVMET_KERNEL_TEST=disposable"
        );
        assert!(
            Path::new(ROOT).join("subsystems").is_dir(),
            "load the nvmet, nvmet-tcp and nvme-tcp modules first"
        );
        // Apply owns the whole tree for the duration of this test.
        for group in ["subsystems", "ports", "hosts"] {
            assert!(
                fs::read_dir(Path::new(ROOT).join(group))
                    .unwrap()
                    .next()
                    .is_none(),
                "the disposable configfs target must be empty"
            );
        }
        let scratch = tempfile::tempdir().unwrap();
        let suffix = std::process::id();
        let mut lab = Self {
            scratch,
            loop_device: None,
            active: format!("cv-fence-active-{suffix}"),
            passive: format!("cv-fence-passive-{suffix}"),
        };
        let file = lab.scratch.path().join("disk");
        fs::File::create(&file).unwrap().set_len(2 * SIZE).unwrap();
        let loop_device = text("losetup", &["--find", "--show", file.to_str().unwrap()]);
        lab.loop_device = Some(loop_device.trim().to_owned());
        let linear = lab.linear_table(SIZE);
        text("dmsetup", &["create", &lab.active, "--table", &linear]);
        let error = format!("0 {} error", SIZE / 512);
        text("dmsetup", &["create", &lab.passive, "--table", &error]);
        lab
    }

    fn state(&self) -> &Path {
        self.scratch.path()
    }

    fn linear_table(&self, size: u64) -> String {
        format!(
            "0 {} linear {} 0",
            size / 512,
            self.loop_device.as_ref().unwrap()
        )
    }

    fn config(&self, generation: u64, host: Option<&str>, passive: bool, size: u64) -> NvmetConfig {
        NvmetConfig {
            subsystems: vec![Subsystem {
                nqn: NQN.into(),
                fence_generation: generation,
                allow_any_host: false,
                hosts: host
                    .into_iter()
                    .map(|name| HostNqn {
                        nqn: name.into(),
                        dhchap_key: Some(SecretRef(format!("{name}/initiator"))),
                        dhchap_ctrl_key: Some(SecretRef(format!("{name}/controller"))),
                    })
                    .collect(),
                namespaces: vec![Namespace {
                    nsid: 1,
                    device_path: Path::new("/dev/mapper").join(if passive {
                        &self.passive
                    } else {
                        &self.active
                    }),
                    ana_group: 2,
                    enabled: true,
                    disk_uid: DISK_UID,
                    geometry: Geometry {
                        size_bytes: size,
                        logical_block_size: 512,
                    },
                    backing: if passive {
                        NamespaceBacking::Passive
                    } else {
                        NamespaceBacking::Serving
                    },
                }],
            }],
            ports: vec![Port {
                id: PORT_ID,
                trtype: TrType::Tcp,
                adrfam: AdrFam::Ipv4,
                traddr: "127.0.0.1".parse().unwrap(),
                trsvcid: SERVICE,
                ana_groups: [
                    (1, AnaState::Optimized),
                    (
                        2,
                        if passive {
                            AnaState::Inaccessible
                        } else {
                            AnaState::Optimized
                        },
                    ),
                ]
                .into(),
                subsystems: vec![NQN.into()],
                tls_psks: None,
            }],
        }
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = run("nvme", &["disconnect", "--nqn", NQN]);
        let _ = apply(
            Path::new(ROOT),
            self.state(),
            &NvmetConfig::default(),
            &|_: &SecretRef| None,
        );
        let _ = fs::remove_dir(
            Path::new(ROOT)
                .join("ports")
                .join(PORT_ID.to_string())
                .join("ana_groups/2"),
        );
        let _ = fs::remove_dir(Path::new(ROOT).join("ports").join(PORT_ID.to_string()));
        for host in [OLD_HOST, NEW_HOST] {
            let _ = fs::remove_dir(Path::new(ROOT).join("hosts").join(host));
        }
        let _ = run("dmsetup", &["remove", &self.passive]);
        let _ = run("dmsetup", &["remove", &self.active]);
        if let Some(device) = &self.loop_device {
            let _ = run("losetup", &["--detach", device]);
        }
    }
}

fn run(program: &str, args: &[&str]) -> Output {
    Command::new("timeout")
        .args(["15", program])
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("{program} could not be run: {error}"))
}

fn text(program: &str, args: &[&str]) -> String {
    let result = run(program, args);
    assert!(
        result.status.success(),
        "{program} failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap()
}

fn fixture_key(host: &str, role: &str) -> String {
    let octet = match (host, role) {
        (OLD_HOST, "initiator") => "11",
        (OLD_HOST, "controller") => "22",
        (NEW_HOST, "initiator") => "33",
        (NEW_HOST, "controller") => "44",
        _ => panic!("unknown fixture key"),
    };
    text(
        "nvme",
        &[
            "gen-dhchap-key",
            "--hmac",
            "1",
            "--secret",
            &octet.repeat(32),
        ],
    )
    .split_whitespace()
    .find(|part| part.starts_with("DHHC-1:"))
    .unwrap()
    .to_owned()
}

fn connect(host: &str, keys: &impl Fn(&SecretRef) -> Option<String>) -> Output {
    connect_with_keys(
        host,
        &keys(&SecretRef(format!("{host}/initiator"))).unwrap(),
        &keys(&SecretRef(format!("{host}/controller"))).unwrap(),
    )
}

fn connect_with_keys(host: &str, initiator: &str, controller: &str) -> Output {
    let host_id = match host {
        OLD_HOST => OLD_HOST_ID,
        NEW_HOST => NEW_HOST_ID,
        _ => panic!("unknown fixture host"),
    };
    run(
        "nvme",
        &[
            "connect",
            "--transport",
            "tcp",
            "--traddr",
            "127.0.0.1",
            "--trsvcid",
            &SERVICE.to_string(),
            "--nqn",
            NQN,
            "--hostnqn",
            host,
            "--hostid",
            host_id,
            "--dhchap-secret",
            initiator,
            "--dhchap-ctrl-secret",
            controller,
            "--ctrl-loss-tmo",
            "0",
        ],
    )
}

fn wait_for<T>(mut condition: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(value) = condition() {
            return value;
        }
        assert!(Instant::now() < deadline, "kernel postcondition timed out");
        thread::sleep(Duration::from_millis(50));
    }
}

fn controller() -> Option<PathBuf> {
    fs::read_dir("/sys/class/nvme")
        .unwrap()
        .flatten()
        .find_map(|entry| {
            let nqn = fs::read_to_string(entry.path().join("subsysnqn")).ok()?;
            (nqn.trim() == NQN).then(|| Path::new("/dev").join(entry.file_name()))
        })
}

fn read_block(controller: &Path) -> bool {
    run(
        "nvme",
        &[
            "read",
            controller.to_str().unwrap(),
            "--namespace-id",
            "1",
            "--start-block",
            "0",
            "--block-count",
            "0",
            "--data-size",
            "512",
            "--data",
            "/dev/null",
        ],
    )
    .status
    .success()
}

fn identify(controller: &Path, size: u64) {
    let ctrl = controller.to_str().unwrap();
    let identify = text("nvme", &["id-ns", ctrl, "--namespace-id", "1"]);
    let nsze = identify
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            (name.trim() == "nsze").then(|| value.trim())
        })
        .unwrap();
    assert_eq!(
        u64::from_str_radix(nsze.trim_start_matches("0x"), 16).unwrap(),
        size / 512
    );
    let descriptors = text("nvme", &["ns-descs", ctrl, "--namespace-id", "1"]);
    assert!(descriptors.contains(&DISK_UID.to_string()), "{descriptors}");
}

#[test]
#[ignore = "requires an empty nvmet target, authenticated NVMe/TCP loopback, loop devices and device mapper"]
fn kernel_nvmet_fence_closes_live_controllers_and_gates_passive_paths() {
    let lab = Lab::new();
    let root = Path::new(ROOT);
    let keys: Vec<_> = [OLD_HOST, NEW_HOST]
        .into_iter()
        .flat_map(|host| {
            ["initiator", "controller"]
                .into_iter()
                .map(move |role| (format!("{host}/{role}"), fixture_key(host, role)))
        })
        .collect();
    let key_source = |reference: &SecretRef| {
        keys.iter()
            .find(|(name, _)| name == &reference.0)
            .map(|(_, key)| key.clone())
    };

    let mut active = lab.config(1, Some(OLD_HOST), false, SIZE);
    apply(root, lab.state(), &active, &key_source).unwrap();
    let connected = connect(OLD_HOST, &key_source);
    assert!(
        connected.status.success(),
        "{}",
        String::from_utf8_lossy(&connected.stderr)
    );
    let old_controller = wait_for(controller);
    identify(&old_controller, SIZE);
    assert!(read_block(&old_controller));

    text("dmsetup", &["suspend", &lab.active]);
    text(
        "dmsetup",
        &[
            "reload",
            &lab.active,
            "--table",
            &lab.linear_table(2 * SIZE),
        ],
    );
    text("dmsetup", &["resume", &lab.active]);
    active.subsystems[0].namespaces[0].geometry.size_bytes = 2 * SIZE;
    let report = apply(root, lab.state(), &active, &key_source).unwrap();
    assert!(report.operations.iter().any(|op| matches!(
        op, cv_storage_model::ApplyOperation::WriteAttr(path) if path.ends_with("revalidate_size")
    )));
    identify(&old_controller, 2 * SIZE);

    let fenced = lab.config(2, None, false, 2 * SIZE);
    thread::scope(|scope| {
        let io = scope.spawn(|| {
            wait_for(|| (!read_block(&old_controller)).then_some(()));
        });
        apply(root, lab.state(), &fenced, &key_source).unwrap();
        verify_fence(root, lab.state(), NQN, 2).unwrap();
        io.join().unwrap();
    });
    wait_for(|| controller().is_none().then_some(()));
    assert!(!connect(OLD_HOST, &key_source).status.success());

    // The passive path exposes the same namespace identity and geometry as
    // the serving path, while the backing mapping and the ANA state gate I/O.
    text("dmsetup", &["suspend", &lab.passive]);
    text(
        "dmsetup",
        &[
            "reload",
            &lab.passive,
            "--table",
            &format!("0 {} error", 2 * SIZE / 512),
        ],
    );
    text("dmsetup", &["resume", &lab.passive]);
    let passive = lab.config(3, Some(NEW_HOST), true, 2 * SIZE);
    apply(root, lab.state(), &passive, &key_source).unwrap();

    let new_initiator = key_source(&SecretRef(format!("{NEW_HOST}/initiator"))).unwrap();
    let new_controller = key_source(&SecretRef(format!("{NEW_HOST}/controller"))).unwrap();
    let old_initiator = key_source(&SecretRef(format!("{OLD_HOST}/initiator"))).unwrap();
    let old_controller_key = key_source(&SecretRef(format!("{OLD_HOST}/controller"))).unwrap();
    for (host, initiator, controller_key, reason) in [
        (
            OLD_HOST,
            &old_initiator,
            &old_controller_key,
            "unlisted host NQN",
        ),
        (
            NEW_HOST,
            &old_initiator,
            &new_controller,
            "wrong initiator credential",
        ),
        (
            NEW_HOST,
            &new_initiator,
            &old_controller_key,
            "wrong controller credential",
        ),
    ] {
        let refused = connect_with_keys(host, initiator, controller_key);
        assert!(
            refused
                .status
                .code()
                .is_some_and(|code| code != 0 && !(124..=127).contains(&code)),
            "the live export must refuse {reason}"
        );
        wait_for(|| controller().is_none().then_some(()));
    }

    let connected = connect(NEW_HOST, &key_source);
    assert!(
        connected.status.success(),
        "{}",
        String::from_utf8_lossy(&connected.stderr)
    );
    let passive_controller = wait_for(controller);
    identify(&passive_controller, 2 * SIZE);
    assert!(!read_block(&passive_controller));
}
