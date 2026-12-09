#![cfg(target_os = "linux")]

#[path = "../../cv-storage/tests/common/mod.rs"]
mod common;
#[path = "../../cv-storage/tests/common/lifecycle.rs"]
mod lifecycle_fixture;
#[path = "common/storage_peer.rs"]
mod storage_peer;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    net::SocketAddr,
    os::unix::{
        fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use cv_kms::WrappedDek;
use cv_meta::MetaStore;
use cv_node::storage::{
    commands::{StorageAgent, StorageHost},
    crypt::Crypt,
    drbd::{AssignedDrbdHost, Drbd, StorageNetwork},
    host::{LinuxStorage, NodeKeys, Workloads},
    lvm::ThinVolumes,
    nvme::{Credentials, Initiator, Target},
    HostDeadline,
};
use cv_storage::{
    clone::{CopyDestination, CopyRead, CopyWrite},
    fabric::{
        AuthorizedCaller, BackingVolume, CommandBinding, CryptVolume, IntentAuthority, MappedDisk,
        NvmePaths, NvmeTarget, ServiceAuthority, ServiceCall, ServiceRequest, StorageAction,
        StorageCommand, StorageObservation, StorageReceipt, VerifiedCallerContext,
    },
    keys::{KeyPurpose, KeyRequest},
    lifecycle::{LifecycleTransport, LifecycleWorker},
    model::{IoLimits, NodeBoot},
    snapshot::{BarrierObservation, CaptureBarrier, SnapshotVolume, SnapshotWorker},
    StorageMutation,
};
use cv_storage_model::{SecretRef, SecretSource};
use serde_json::json;
use tonic::Status;
use uuid::Uuid;
use zeroize::Zeroizing;

const BLOCK: usize = 4096;
const MIB: u64 = 1 << 20;

fn checked(command: &mut Command) -> String {
    let result = command.output().unwrap();
    assert!(
        result.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap().trim().into()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn boot() -> Uuid {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

fn number(path: &Path) -> String {
    let device = fs::metadata(path).unwrap().rdev();
    format!(
        "{}:{}",
        rustix::fs::major(device),
        rustix::fs::minor(device)
    )
}

fn until(mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !predicate() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for the lab postcondition"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

struct Loop(PathBuf);

impl Loop {
    fn new(dir: &Path, bytes: u64) -> Self {
        let file = dir.join("loop-data");
        File::create(&file).unwrap().set_len(bytes).unwrap();
        Self(checked(Command::new("losetup").args(["--find", "--show"]).arg(file)).into())
    }
}

impl Drop for Loop {
    fn drop(&mut self) {
        let _ = Command::new("losetup")
            .arg("--detach")
            .arg(&self.0)
            .output();
    }
}

struct Dm(String);
impl Drop for Dm {
    fn drop(&mut self) {
        let _ = Command::new("dmsetup")
            .args(["resume", "--uuid", &self.0])
            .output();
        let _ = Command::new("dmsetup")
            .args(["remove", "--uuid", &self.0])
            .output();
    }
}

const AGENT_MANIFEST: &str = "CV_LAB_SNAPSHOT_AGENT";

struct AgentAuthority {
    command: StorageCommand,
    caller: AuthorizedCaller,
}

#[tonic::async_trait]
impl IntentAuthority for AgentAuthority {
    async fn validate(&self, command: &StorageCommand) -> Result<(), Status> {
        if command != &self.command {
            return Err(Status::permission_denied(
                "lab command differs from committed intent",
            ));
        }
        Ok(())
    }
}

#[tonic::async_trait]
impl ServiceAuthority for AgentAuthority {
    async fn authorize(&self, call: ServiceCall<'_>) -> Result<AuthorizedCaller, Status> {
        if call.token != "bound-token" || call.delegation != Some("delegated-operation") {
            return Err(Status::permission_denied(
                "lab delegation differs from committed intent",
            ));
        }
        let ServiceRequest::Execute(command) = call.request else {
            return Err(Status::permission_denied("invalid lab service request"));
        };
        self.validate(command).await?;
        Ok(self.caller.clone())
    }
}

async fn open_lab_agent(
    dir: &Path,
    host: Arc<LinuxStorage>,
    command: &StorageCommand,
) -> (StorageAgent, Arc<VerifiedCallerContext>) {
    let assignment = Uuid::new_v4();
    let authority = Arc::new(AgentAuthority {
        command: command.clone(),
        caller: AuthorizedCaller {
            account_uid: Uuid::new_v4(),
            instance_id: Uuid::new_v4(),
            assignment_id: assignment,
        },
    });
    let agent = StorageAgent::open(
        command.binding.recipient.clone(),
        dir,
        32,
        authority.clone(),
        host,
        authority,
    )
    .unwrap();
    let caller = storage_peer::verified_context(
        &command.binding.recipient.node_id,
        assignment,
        Duration::from_secs(2),
    )
    .await;
    (agent, caller)
}

struct WatchdogTransport {
    fake: Arc<lifecycle_fixture::Transport>,
    state_dir: PathBuf,
    mapper: PathBuf,
    suspended: PathBuf,
    raw: PathBuf,
    gate_uuid: String,
    agent: Mutex<Option<std::process::Child>>,
}

#[tonic::async_trait]
impl LifecycleTransport for WatchdogTransport {
    async fn check_nvme_takeover(&self, node: &NodeBoot) -> Result<(), Status> {
        self.fake.check_nvme_takeover(node).await
    }

    async fn execute(&self, command: StorageCommand) -> Result<StorageReceipt, Status> {
        let observation = match &command.action {
            StorageAction::HoldBarrier(request) => {
                self.fake.repo.validate(&command).await?;
                let path = self
                    .state_dir
                    .join(format!("capture-{}.json", request.barrier.id));
                let length_bytes = request.visible_bytes + 16 * MIB;
                let hold = json!({
                    "raw": {"path": self.raw, "number": number(&self.raw), "dm_uuid": null},
                    "gate": {"path": self.mapper, "number": number(&self.mapper), "dm_uuid": self.gate_uuid},
                    "drbd": null, "bytes": length_bytes, "snapshot_uid": request.snapshot_uid,
                    "replicas": request.replicas,
                });
                let file = OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(path)
                    .unwrap();
                serde_json::to_writer(
                    &file,
                    &json!({
                        "barrier": request.barrier, "boot": boot(), "phase": {"Armed": hold},
                    }),
                )
                .unwrap();
                file.sync_all().unwrap();
                File::open(&self.state_dir).unwrap().sync_all().unwrap();

                let manifest = self.state_dir.join("agent-command.json");
                fs::write(&manifest, serde_json::to_vec(&command).unwrap()).unwrap();
                let agent = Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "kernel_snapshot_watchdog_resumes_io_and_rejects_late_receipts",
                        "--ignored",
                    ])
                    .env(AGENT_MANIFEST, manifest)
                    .stdin(Stdio::null())
                    .spawn()
                    .unwrap();
                *self.agent.lock().unwrap() = Some(agent);
                until(|| self.state_dir.join("agent-held").is_file());
                assert_eq!(fs::read_to_string(&self.suspended).unwrap().trim(), "1");
                StorageObservation::Barrier(BarrierObservation::Held { length_bytes })
            }
            StorageAction::FinishBarrier { request, captures } => {
                self.fake.repo.validate(&command).await?;
                assert_eq!(captures.len(), request.replicas.len());
                assert!(!captures.is_empty());
                let mut agent = self.agent.lock().unwrap().take().unwrap();
                assert_eq!(fs::read_to_string(&self.suspended).unwrap().trim(), "1");
                agent.kill().unwrap();
                use std::os::unix::process::ExitStatusExt;
                assert_eq!(agent.wait().unwrap().signal(), Some(9));

                let mapper = self.mapper.clone();
                let writer = thread::spawn(move || {
                    let file = OpenOptions::new().write(true).open(mapper).unwrap();
                    file.write_all_at(&[3; BLOCK], 0).unwrap();
                    file.sync_all().unwrap();
                });
                until(|| fs::read_to_string(&self.suspended).unwrap().trim() == "0");
                writer.join().unwrap();
                assert!(now() >= request.barrier.deadline_unix_ms);
                let path = self
                    .state_dir
                    .join(format!("capture-{}.json", request.barrier.id));
                let aborted = || {
                    let state: serde_json::Value =
                        serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
                    state["phase"] == "Aborted"
                };
                until(aborted);
                // Resubmit the exact finish command, including its delayed
                // capture receipts, to a newly opened node storage host.
                let linux = linux_host(&self.state_dir, ThinVolumes::new(BTreeSet::new()).unwrap());
                let (agent, caller) =
                    open_lab_agent(&self.state_dir, Arc::new(linux), &command).await;
                let receipt = agent.execute(caller, command.clone()).await?.observation;
                assert_eq!(
                    receipt,
                    StorageObservation::Barrier(BarrierObservation::Aborted)
                );
                assert!(aborted());
                fs::write(self.state_dir.join("late-receipt-rejected"), []).unwrap();
                receipt
            }
            _ => return self.fake.execute(command).await,
        };
        Ok(StorageReceipt {
            operation: command.operation,
            step: command.step,
            binding: command.binding,
            observation,
        })
    }
}

async fn hold_in_agent_process(manifest: &Path) {
    let directory = manifest.parent().unwrap();
    let mut command: StorageCommand = serde_json::from_slice(&fs::read(manifest).unwrap()).unwrap();
    let StorageAction::HoldBarrier(request) = &command.action else {
        panic!("expected hold");
    };
    let state = directory.join(format!("capture-{}.json", request.barrier.id));
    let mut helper = Command::new(env!("CARGO_BIN_EXE_cv-node"))
        .arg("--storage-watchdog")
        .arg(state)
        .process_group(0)
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let hold = command.clone();
    command.action = StorageAction::InspectBarrier(request.clone());
    let host = Arc::new(linux_host(
        directory,
        ThinVolumes::new(BTreeSet::new()).unwrap(),
    ));
    loop {
        let state = host
            .apply_with_observation(&command, HostDeadline::from_budget(Duration::from_secs(2)))
            .await
            .unwrap();
        if matches!(
            state,
            Some(StorageObservation::Barrier(BarrierObservation::Held { .. }))
        ) {
            break;
        }
        assert!(helper.try_wait().unwrap().is_none());
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let (agent, caller) = open_lab_agent(directory, host, &hold).await;
    let receipt = agent.execute(caller, hold).await.unwrap();
    assert!(matches!(
        receipt.observation,
        StorageObservation::Barrier(BarrierObservation::Held { .. })
    ));
    fs::write(directory.join("agent-held"), []).unwrap();
    helper.wait().unwrap();
    drop(agent);
}

#[tokio::test]
#[ignore = "Lab: requires loop and device-mapper privileges"]
async fn kernel_snapshot_watchdog_resumes_io_and_rejects_late_receipts() {
    if let Some(path) = std::env::var_os(AGENT_MANIFEST) {
        hold_in_agent_process(Path::new(&path)).await;
        return;
    }

    use common::{create, request, Checks, Fixture, DISK, PROJECT, SNAPSHOT};
    use lifecycle_fixture::{work, worker, Config};
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let bytes = 2 * common::GIB;
    let raw = Loop::new(dir.path(), bytes);
    let gate = Dm(format!("cv-test-{}", Uuid::new_v4().simple()));
    let raw_number = number(&raw.0);
    checked(Command::new("dmsetup").args([
        "create",
        &gate.0,
        "--uuid",
        &gate.0,
        "--table",
        &format!("0 {} linear {raw_number} 0", bytes / 512),
    ]));
    let mapper = Path::new("/dev/mapper").join(&gate.0);
    let suspended = Path::new("/sys/dev/block")
        .join(number(&mapper))
        .join("dm/suspended");

    let f = Fixture::new().await;
    f.storage_nodes().await;
    let (base, fake) = worker(&f);
    let disk = f
        .repo
        .admit(
            &f.owner,
            &request(DISK, StorageMutation::Create { disk: create(1) }),
            &Checks,
        )
        .await
        .unwrap();
    work(&f, &base, &disk.name).await.unwrap();
    let quota = format!("/storage/budgets/quota/{PROJECT}");
    let initial = f.meta.get(quota.as_bytes()).await.unwrap().unwrap();
    let pools = || async {
        f.meta
            .range(b"/storage/budgets/pools/", usize::MAX)
            .await
            .unwrap()
            .0
            .into_iter()
            .map(|entry| (entry.key, entry.value))
            .collect::<BTreeMap<_, _>>()
    };
    let initial_pools = pools().await;
    let snapshot = f
        .repo
        .admit(
            &f.owner,
            &request(SNAPSHOT, StorageMutation::CreateSnapshot),
            &Checks,
        )
        .await
        .unwrap();
    let reserved = f.meta.get(quota.as_bytes()).await.unwrap().unwrap();
    assert_ne!(reserved.value, initial.value);
    assert_ne!(pools().await, initial_pools);
    let admitted = f.repo.current_step(&snapshot.name).await.unwrap();
    let capture = admitted.observed_snapshot.unwrap();
    let identity = &admitted.transition.disks[0].intended;
    let barrier = CaptureBarrier {
        id: capture.barrier_id,
        disk_uid: identity.uid,
        membership_revision: identity.membership_revision,
        attachment_generation: identity.attachment_generation,
        primary_epoch: identity.primary_epoch,
        deadline_unix_ms: now() + 5_000,
    };
    f.meta
        .put(
            format!("/storage/capture-barriers/{}", capture.uid).into_bytes(),
            serde_json::to_vec(&barrier).unwrap(),
            None,
        )
        .await
        .unwrap();
    let controller = LifecycleWorker::new(
        fake.repo.clone(),
        Arc::new(WatchdogTransport {
            fake: fake.clone(),
            state_dir: dir.path().into(),
            mapper,
            suspended,
            raw: raw.0.clone(),
            gate_uuid: gate.0.clone(),
            agent: Mutex::new(None),
        }),
        Arc::new(Config(fake)),
    );
    let claim = f.repo.claim(&snapshot.name).await.unwrap();
    SnapshotWorker::new(controller)
        .reconcile(&claim)
        .await
        .unwrap();
    assert!(dir.path().join("late-receipt-rejected").is_file());
    assert!(f.repo.get_snapshot(&f.owner, SNAPSHOT).await.is_err());
    assert!(f
        .repo
        .current_step(&snapshot.name)
        .await
        .unwrap()
        .observed_snapshot
        .is_none());
    assert!(f
        .meta
        .get(format!("/storage/snapshot-state/{}", capture.uid).as_bytes())
        .await
        .unwrap()
        .is_none());
    let released = f.meta.get(quota.as_bytes()).await.unwrap().unwrap();
    let initial: serde_json::Value = serde_json::from_slice(&initial.value).unwrap();
    let released: serde_json::Value = serde_json::from_slice(&released.value).unwrap();
    let reserved: serde_json::Value = serde_json::from_slice(&reserved.value).unwrap();
    for metric in ["snapshot-count", "snapshot-gib"] {
        assert!(reserved[metric].as_u64().unwrap() > 0);
        assert_eq!(
            released[metric].as_u64().unwrap_or(0),
            initial[metric].as_u64().unwrap_or(0)
        );
    }
    assert_eq!(pools().await, initial_pools);
}

struct Host;
impl StorageNetwork for Host {
    fn verify_drbd(&self, _: SocketAddr, _: &[SocketAddr]) -> Result<(), Status> {
        unreachable!("local capture fixture")
    }
    fn verify_nvmet(&self, _: SocketAddr) -> Result<(), Status> {
        unreachable!("local capture fixture")
    }
}
impl cv_node::storage::drbd::DrbdCredentials for Host {
    fn release(
        &self,
        _: cv_node::storage::drbd::DrbdRelease<'_>,
    ) -> Result<zeroize::Zeroizing<String>, Status> {
        Err(cv_storage::fabric::StorageFailure::DrbdCredentialUnavailable.status())
    }
}

impl SecretSource for Host {
    fn resolve(&self, _: &SecretRef) -> Option<String> {
        None
    }
}
impl Credentials for Host {
    fn tls_psk(&self, _: &SecretRef, _: &NvmePaths, _: &NvmeTarget) -> Option<u32> {
        None
    }
    fn mutually_authenticated(&self, _: &Path, _: &NvmePaths, _: &NvmeTarget) -> bool {
        false
    }
}
#[tonic::async_trait]
impl NodeKeys for Host {
    async fn release(&self, request: &KeyRequest, _: u64) -> Result<Zeroizing<[u8; 32]>, Status> {
        let byte = if request.purpose == KeyPurpose::CloneSource {
            17
        } else {
            18
        };
        Ok(Zeroizing::new([byte; 32]))
    }
}
#[tonic::async_trait]
impl Workloads for Host {
    async fn observe(
        &self,
        _: &StorageCommand,
        _: Option<&MappedDisk>,
        _: HostDeadline,
    ) -> Result<Option<StorageObservation>, Status> {
        unreachable!("local capture fixture")
    }
    async fn apply(
        &self,
        _: &StorageCommand,
        _: Option<&MappedDisk>,
        _: HostDeadline,
    ) -> Result<(), Status> {
        unreachable!("local capture fixture")
    }
    async fn limits(&self, _: &MappedDisk, _: HostDeadline) -> Result<IoLimits, Status> {
        unreachable!("local capture fixture")
    }
}

fn linux_host(root: &Path, volumes: ThinVolumes) -> LinuxStorage {
    let hostname = fs::read_to_string("/proc/sys/kernel/hostname")
        .unwrap()
        .trim()
        .to_owned();
    let host = Arc::new(Host);
    let drbd = Drbd::new(
        root.into(),
        BTreeMap::from([(
            hostname,
            AssignedDrbdHost {
                node_id: "lab".into(),
                storage_address: "192.0.2.1".parse().unwrap(),
                storage: true,
                diskless_compute: false,
            },
        )]),
        host.clone(),
        host.clone(),
    )
    .unwrap();
    let configfs = root.join("isolated-configfs");
    fs::create_dir_all(configfs.join("subsystems")).unwrap();
    fs::create_dir_all(configfs.join("ports")).unwrap();
    let targets = Target::new(
        configfs,
        root.into(),
        BTreeSet::new(),
        host.clone(),
        host.clone(),
    );
    LinuxStorage::new(
        root.into(),
        volumes,
        drbd,
        targets,
        Initiator::new(host.clone()),
        host.clone(),
        host,
    )
}

struct Group(String);
impl Drop for Group {
    fn drop(&mut self) {
        let _ = Command::new("vgremove")
            .args(["--force", "--yes", &self.0])
            .output();
    }
}

#[tokio::test]
#[ignore = "Lab: requires disposable LVM thin, loop, cryptsetup and device-mapper devices"]
async fn kernel_snapshot_and_clone_preserve_capture_and_independence() {
    let root = tempfile::tempdir().unwrap();
    let raw = Loop::new(root.path(), 256 * MIB);
    let group = Group(format!("cv-test-{}", Uuid::new_v4().simple()));
    checked(Command::new("vgcreate").arg(&group.0).arg(&raw.0));
    checked(Command::new("lvcreate").args([
        "--yes",
        "--type",
        "thin-pool",
        "--size",
        "128M",
        "--name",
        "thin",
        &group.0,
    ]));
    let spec = BackingVolume {
        volume_group: group.0.clone(),
        thin_pool: "thin".into(),
        size_bytes: 48 * MIB,
    };
    let volumes = ThinVolumes::with_qualified_pools(BTreeMap::from([(
        "pool".into(),
        (group.0.clone(), "thin".into()),
    )]))
    .unwrap();
    let orig_uid = Uuid::new_v4();
    let dest_uid = Uuid::new_v4();
    let crypt = Crypt::new(root.path().into());
    let create = |uid, key: u8| {
        volumes.prepare(&spec, uid).unwrap();
        let volume = CryptVolume {
            device: ThinVolumes::device(&group.0, uid),
            luks_uuid: Uuid::new_v4(),
            envelope: WrappedDek {
                key_version: "test".into(),
                ciphertext: format!("fixture-{key}"),
            },
        };
        crypt.format(uid, &volume, &[key; 32]).unwrap();
        volume
    };
    let origin = create(orig_uid, 17);
    let dest = create(dest_uid, 18);
    let write = |uid, volume: &CryptVolume, key, bytes| {
        let path = Crypt::open(uid, &volume.device, volume.luks_uuid, &[key; 32]).unwrap();
        let file = OpenOptions::new().write(true).open(path).unwrap();
        file.write_all_at(&[bytes; BLOCK], 0).unwrap();
        file.sync_all().unwrap();
        drop(file);
        Crypt::close(uid, volume.luks_uuid).unwrap();
    };
    write(orig_uid, &origin, 17, 23);
    let offset = checked(
        Command::new("cryptsetup")
            .args(["luksDump", "--dump-json-metadata"])
            .arg(&origin.device),
    );
    let metadata: serde_json::Value = serde_json::from_str(&offset).unwrap();
    let offset: u64 = metadata["segments"]["0"]["offset"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let linux = linux_host(root.path(), volumes);
    let cmd = |uid, action| StorageCommand {
        operation: "test".into(),
        step: "test".into(),
        effect_step_id: None,
        node_effect_id: None,
        binding: CommandBinding {
            disk_uid: uid,
            membership_revision: 1,
            attachment_generation: 0,
            primary_epoch: 0,
            recipient: NodeBoot {
                node_id: "lab".into(),
                boot_id: boot(),
            },
        },
        deadline_unix_ms: now() + 15_000,
        worker_claim_id: None,
        action,
    };
    let apply = |uid, action| {
        let linux = &linux;
        let command = cmd(uid, action);
        async move {
            linux
                .apply_with_observation(
                    &command,
                    HostDeadline::from_budget(Duration::from_secs(15)),
                )
                .await
                .unwrap()
                .unwrap()
        }
    };
    let barrier = CaptureBarrier {
        id: Uuid::new_v4(),
        disk_uid: orig_uid,
        membership_revision: 1,
        attachment_generation: 0,
        primary_epoch: 0,
        deadline_unix_ms: now() + 15_000,
    };
    let volume = SnapshotVolume {
        snapshot_uid: Uuid::new_v4(),
        disk_uid: orig_uid,
        barrier_id: barrier.id,
        pool_id: "pool".into(),
        volume: spec.clone(),
    };
    let StorageObservation::SnapshotCaptured(capture) = apply(
        orig_uid,
        StorageAction::CaptureSnapshot {
            barrier,
            volume: volume.clone(),
            length_bytes: offset + BLOCK as u64,
        },
    )
    .await
    else {
        panic!("missing capture receipt");
    };
    let capture_path = ThinVolumes::device(&group.0, volume.snapshot_uid);
    assert!(OpenOptions::new().write(true).open(capture_path).is_err());
    write(orig_uid, &origin, 17, 47);
    let limits = IoLimits {
        iops: 3_000,
        mbps: 125,
    };
    let read = CopyRead {
        volume: volume.clone(),
        copy: capture.copy.clone(),
        luks_uuid: Some(origin.luks_uuid),
        extent_bytes: BLOCK as u64,
        limits,
        offset: 0,
        bytes: BLOCK as u64,
    };
    let StorageObservation::CopyRead(chunk) =
        apply(dest_uid, StorageAction::ReadCopy(read.clone())).await
    else {
        panic!("missing clone payload");
    };
    assert_eq!(chunk.data, [23; BLOCK]);
    apply(
        dest_uid,
        StorageAction::WriteCopy(CopyWrite {
            destination: CopyDestination::Clone {
                volume: dest.clone(),
                drbd: None,
                local_pool: Some(("pool".into(), spec.clone())),
            },
            limits,
            chunk,
        }),
    )
    .await;
    apply(
        dest_uid,
        StorageAction::CloseClone {
            luks_uuid: dest.luks_uuid,
        },
    )
    .await;
    let read_disk = |uid, volume: &CryptVolume, key| {
        let path = Crypt::open(uid, &volume.device, volume.luks_uuid, &[key; 32]).unwrap();
        let mut bytes = [0; BLOCK];
        File::open(path)
            .unwrap()
            .read_exact_at(&mut bytes, 0)
            .unwrap();
        Crypt::close(uid, volume.luks_uuid).unwrap();
        bytes
    };
    assert_eq!(read_disk(dest_uid, &dest, 18), [23; BLOCK]);
    assert!(Crypt::open(dest_uid, &dest.device, dest.luks_uuid, &[17; 32]).is_err());
    assert_ne!(origin.luks_uuid, dest.luks_uuid);
    write(dest_uid, &dest, 18, 71);
    assert_eq!(read_disk(orig_uid, &origin, 17), [47; BLOCK]);
    apply(dest_uid, StorageAction::CloseCopySource(read)).await;
    apply(
        orig_uid,
        StorageAction::RemoveSnapshot {
            volume,
            copy: Some(capture.copy),
        },
    )
    .await;
}
