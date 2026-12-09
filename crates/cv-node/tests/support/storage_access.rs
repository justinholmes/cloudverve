//! Disposable lab fixture for the real authenticated storage command path.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Command,
};

use cv_kms::WrappedDek;
use cv_node::storage::{
    crypt::Crypt,
    drbd::{AssignedDrbdHost, Drbd, StorageNetwork},
    host::{LinuxStorage, NodeKeys, Workloads},
    lvm::ThinVolumes,
    nvme::{Credentials, Initiator, Target},
};
use cv_storage::{
    fabric::{AttachmentPath, MapRequest, MappedDisk, NvmePaths, NvmeTarget, TargetChange},
    keys::KeyRequest,
};
use cv_storage_model::{NamespaceBacking, NvmetConfig, SecretRef, SecretSource};
use serde::Deserialize;
use zeroize::Zeroizing;

use super::*;

#[derive(Deserialize)]
struct AttachmentFixture {
    paths: NvmePaths,
    config: NvmetConfig,
}

#[derive(Deserialize)]
struct Lab {
    source: PathBuf,
    volume_group: String,
    thin_pool: String,
    luks_uuid: Uuid,
    visible_bytes: u64,
    failed: AttachmentFixture,
    stopped: AttachmentFixture,
    authenticate: PathBuf,
    secret_files: BTreeMap<String, PathBuf>,
    #[serde(skip)]
    verified_sessions: AtomicUsize,
    #[serde(skip)]
    wrong_key: AtomicBool,
}

impl cv_node::storage::drbd::DrbdCredentials for Lab {
    fn release(
        &self,
        _: cv_node::storage::drbd::DrbdRelease<'_>,
    ) -> Result<zeroize::Zeroizing<String>, tonic::Status> {
        Err(cv_storage::fabric::StorageFailure::DrbdCredentialUnavailable.status())
    }
}

impl SecretSource for Lab {
    fn resolve(&self, reference: &SecretRef) -> Option<String> {
        fs::read_to_string(self.secret_files.get(&reference.0)?)
            .ok()
            .map(|file| file.trim().into())
    }
}

impl Credentials for Lab {
    fn tls_psk(&self, _: &SecretRef, _: &NvmePaths, _: &NvmeTarget) -> Option<u32> {
        None
    }

    fn mutually_authenticated(
        &self,
        controller: &Path,
        paths: &NvmePaths,
        target: &NvmeTarget,
    ) -> bool {
        let verified = Command::new(&self.authenticate)
            .arg(controller)
            .arg(&paths.host_nqn)
            .arg(&paths.subsystem_nqn)
            .arg(target.endpoint.to_string())
            .status()
            .is_ok_and(|status| status.success());
        if verified {
            self.verified_sessions.fetch_add(1, Ordering::SeqCst);
        }
        verified
    }
}

impl StorageNetwork for Lab {
    fn verify_drbd(&self, _: SocketAddr, _: &[SocketAddr]) -> Result<(), Status> {
        Err(Status::failed_precondition("lab storage path is local"))
    }

    fn verify_nvmet(&self, endpoint: SocketAddr) -> Result<(), Status> {
        if self
            .failed
            .paths
            .targets
            .iter()
            .any(|target| target.endpoint == endpoint)
        {
            Ok(())
        } else {
            Err(Status::permission_denied("unassigned lab target"))
        }
    }
}

#[tonic::async_trait]
impl NodeKeys for Lab {
    async fn release(&self, _: &KeyRequest, _: u64) -> Result<Zeroizing<[u8; 32]>, Status> {
        Ok(Zeroizing::new(
            [if self.wrong_key.load(Ordering::SeqCst) {
                18
            } else {
                17
            }; 32],
        ))
    }
}

#[tonic::async_trait]
impl Workloads for Lab {
    async fn observe(
        &self,
        command: &StorageCommand,
        _: Option<&MappedDisk>,
        _: HostDeadline,
    ) -> Result<Option<StorageObservation>, Status> {
        match command.action {
            StorageAction::WithdrawVm { vm_uid } => {
                Ok(Some(StorageObservation::VmDeviceWithdrawn { vm_uid }))
            }
            _ => Err(Status::invalid_argument("unexpected lab workload command")),
        }
    }

    async fn apply(
        &self,
        _: &StorageCommand,
        _: Option<&MappedDisk>,
        _: HostDeadline,
    ) -> Result<(), Status> {
        Err(Status::invalid_argument("lab fixture has no VM device"))
    }

    async fn limits(&self, _: &MappedDisk, _: HostDeadline) -> Result<IoLimits, Status> {
        Err(Status::invalid_argument("lab fixture has no VM limiter"))
    }
}

impl Lab {
    fn target(&self, fixture: &AttachmentFixture, generation: u64, fence: bool) -> StorageAction {
        let mut config = fixture.config.clone();
        let sub = config
            .subsystems
            .iter_mut()
            .find(|sub| sub.nqn == fixture.paths.subsystem_nqn)
            .unwrap();
        sub.fence_generation = generation;
        if fence {
            sub.hosts.clear();
            for namespace in &mut sub.namespaces {
                namespace.enabled = false;
                namespace.backing = NamespaceBacking::Passive;
            }
            config.ports.clear();
        }
        let change = TargetChange {
            config,
            subsystem_nqn: fixture.paths.subsystem_nqn.clone(),
            drbd_resource: None,
            serving_device: (!fence).then(|| self.source.clone()),
        };
        if fence {
            StorageAction::FencePath { change, generation }
        } else {
            StorageAction::ExportPath { change, generation }
        }
    }

    fn mapping(&self, fixture: &AttachmentFixture) -> MapRequest {
        MapRequest {
            luks_uuid: self.luks_uuid,
            envelope: WrappedDek {
                key_version: "lab".into(),
                ciphertext: "lab".into(),
            },
            visible_bytes: self.visible_bytes,
            path: AttachmentPath::NvmeTcp(fixture.paths.clone()),
        }
    }
}

struct Runner {
    agent: StorageAgent,
    authority: Arc<Intent>,
    services: Arc<Services>,
    template: StorageCommand,
}

impl Runner {
    async fn execute(
        &mut self,
        step: &str,
        attachment_generation: u64,
        action: StorageAction,
    ) -> Result<cv_storage::fabric::StorageReceipt, Status> {
        let command = StorageCommand {
            step: step.into(),
            action,
            binding: CommandBinding {
                attachment_generation,
                ..self.template.binding.clone()
            },
            ..self.template.clone()
        };
        *self.authority.current.lock().unwrap() = command.clone();
        let caller = verified_context_with_budget(
            self.services.caller.assignment_id,
            transport::RPC_TIMEOUT,
        )
        .await;
        self.agent.execute(caller, command).await
    }
}

#[tokio::test]
#[ignore = "Lab: requires a disposable preformatted LUKS2 thin LV, isolated nvmet/TCP port and mutual CHAP credentials"]
async fn kernel_failed_unlock_and_stop_leave_no_open_mapping() {
    let config = std::env::var_os("CV_TEST_STORAGE_ACCESS_FIXTURE")
        .expect("path to the disposable storage access fixture");
    let lab: Arc<Lab> = Arc::new(serde_json::from_slice(&fs::read(config).unwrap()).unwrap());
    let uid = lab.failed.paths.namespace_uuid;
    assert_eq!(uid, lab.stopped.paths.namespace_uuid);
    assert_ne!(lab.failed.paths.host_nqn, lab.stopped.paths.host_nqn);
    assert!(!lab.failed.paths.tls_required && !lab.stopped.paths.tls_required);

    let state = state_dir();
    let root = PathBuf::from("/sys/kernel/config/nvmet");
    let volumes = ThinVolumes::new(BTreeSet::from([(
        lab.volume_group.clone(),
        lab.thin_pool.clone(),
    )]))
    .unwrap();
    volumes.verify_device(&lab.source, uid).unwrap();
    let endpoints: BTreeSet<_> = lab
        .failed
        .paths
        .targets
        .iter()
        .map(|target| target.endpoint)
        .collect();
    let hostname = fs::read_to_string("/proc/sys/kernel/hostname")
        .unwrap()
        .trim()
        .to_owned();
    let drbd = Drbd::new(
        state.path().into(),
        BTreeMap::from([(
            hostname,
            AssignedDrbdHost {
                node_id: "lab".into(),
                storage_address: endpoints.first().unwrap().ip(),
                storage: true,
                diskless_compute: false,
            },
        )]),
        lab.clone(),
        lab.clone(),
    )
    .unwrap();
    let initiator = Initiator::new(lab.clone());
    let host = Arc::new(LinuxStorage::new(
        state.path().into(),
        volumes,
        drbd,
        Target::new(
            root.clone(),
            state.path().into(),
            endpoints,
            lab.clone(),
            lab.clone(),
        ),
        Initiator::new(lab.clone()),
        lab.clone(),
        lab.clone(),
    ));
    let mut template = command();
    template.binding.disk_uid = uid;
    template.deadline_unix_ms = u64::MAX;
    let authority = authority(&template);
    let services = Services::new();
    let agent = StorageAgent::open(
        template.binding.recipient.clone(),
        state.path(),
        64,
        authority.clone(),
        host,
        services.clone(),
    )
    .unwrap();
    let mut runner = Runner {
        agent,
        authority,
        services,
        template,
    };
    let failed = &lab.failed;
    runner
        .execute("initial-fence", 1, lab.target(failed, 1, true))
        .await
        .unwrap();
    runner
        .execute("stage-attach", 1, lab.target(failed, 2, false))
        .await
        .unwrap();
    lab.wrong_key.store(true, Ordering::SeqCst);
    assert_eq!(
        runner
            .execute("failed-map", 1, StorageAction::Map(lab.mapping(failed)))
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    assert!(lab.verified_sessions.load(Ordering::SeqCst) > 0);
    runner
        .execute("failed-attach-fence", 1, lab.target(failed, 3, true))
        .await
        .unwrap();
    runner
        .execute(
            "failed-attach-unmap",
            1,
            StorageAction::Unmap(lab.mapping(failed)),
        )
        .await
        .unwrap();
    assert!(initiator.disconnected(&failed.paths, uid).unwrap());
    assert!(Crypt::absent(uid, lab.luks_uuid).unwrap());
    assert!(!root.join("hosts").join(&failed.paths.host_nqn).exists());

    let stopped = &lab.stopped;
    lab.wrong_key.store(false, Ordering::SeqCst);
    runner
        .execute("attach", 2, lab.target(stopped, 4, false))
        .await
        .unwrap();
    runner
        .execute("map-running", 2, StorageAction::Map(lab.mapping(stopped)))
        .await
        .unwrap();
    assert!(!initiator.disconnected(&stopped.paths, uid).unwrap());
    assert!(!Crypt::absent(uid, lab.luks_uuid).unwrap());
    runner
        .execute(
            "stop-withdraw",
            2,
            StorageAction::WithdrawVm {
                vm_uid: Uuid::new_v4(),
            },
        )
        .await
        .unwrap();
    runner
        .execute("stop-unmap", 2, StorageAction::Unmap(lab.mapping(stopped)))
        .await
        .unwrap();
    assert!(initiator.disconnected(&stopped.paths, uid).unwrap());
    assert!(Crypt::absent(uid, lab.luks_uuid).unwrap());
    runner
        .execute("detach-fence", 3, lab.target(stopped, 5, true))
        .await
        .unwrap();
    assert!(!root.join("hosts").join(&stopped.paths.host_nqn).exists());
    runner
        .execute(
            "remove-target",
            3,
            StorageAction::FencePath {
                change: TargetChange {
                    config: NvmetConfig::default(),
                    subsystem_nqn: stopped.paths.subsystem_nqn.clone(),
                    drbd_resource: None,
                    serving_device: None,
                },
                generation: 6,
            },
        )
        .await
        .unwrap();
}
