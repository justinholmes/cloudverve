#[path = "common/storage_peer.rs"]
mod storage_peer;

use std::{
    io,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use cv_fabric::{transport, ClientTls, CredentialKind};
use cv_node::storage::{
    commands::{StorageAgent, StorageHost},
    HostDeadline,
};
use cv_storage::{
    fabric::{
        encode,
        wire::{
            node_storage_client::NodeStorageClient, CheckNvmeTakeoverRequest, ExecuteRequest,
            StorageFailureReason,
        },
        AuthorizedCaller, CommandBinding, IntentAuthority, ServiceAuthority, ServiceCall,
        ServiceRequest, StorageAction, StorageCommand, StorageMethod, StorageObservation,
        VerifiedCallerContext, NVME_TAKEOVER_VERSION,
    },
    model::{IoLimits, NodeBoot},
};
use cv_storage_model::DrbdResource;
use hyper_util::rt::TokioIo;
use rustls::sign::SingleCertAndKey;
use storage_peer::Pki;
use tokio::{
    io::{duplex, DuplexStream},
    sync::mpsc,
};
use tokio_rustls::{server::TlsStream, TlsAcceptor, TlsConnector};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{
    transport::{Channel, Endpoint, Server},
    Code, Status,
};
use tower::service_fn;
use uuid::Uuid;

struct Intent {
    current: Mutex<StorageCommand>,
    available: AtomicBool,
}

#[tonic::async_trait]
impl IntentAuthority for Intent {
    async fn validate(&self, command: &StorageCommand) -> Result<(), Status> {
        if !self.available.load(Ordering::SeqCst) {
            return Err(Status::unavailable("authoritative state unavailable"));
        }
        if *self.current.lock().unwrap() != *command {
            return Err(Status::permission_denied(
                "command differs from committed intent",
            ));
        }
        Ok(())
    }
}

#[derive(Default)]
struct Host {
    applied: AtomicUsize,
    observed: AtomicUsize,
    interrupt: AtomicBool,
    slow_apply_preflight: AtomicBool,
    installed: Mutex<Option<CommandBinding>>,
}

#[tonic::async_trait]
impl StorageHost for Host {
    async fn validate_drbd(&self, _: &DrbdResource, _: HostDeadline) -> Result<(), Status> {
        Ok(())
    }

    async fn observe(
        &self,
        command: &StorageCommand,
        _: HostDeadline,
    ) -> Result<Option<StorageObservation>, Status> {
        self.observed.fetch_add(1, Ordering::SeqCst);
        let installed = self.installed.lock().unwrap();
        let observed = match &command.action {
            StorageAction::SetLimits(limits) if installed.as_ref() == Some(&command.binding) => {
                Some(StorageObservation::LimitsApplied(*limits))
            }
            StorageAction::Map(request) if installed.as_ref() == Some(&command.binding) => {
                Some(StorageObservation::Mapped(cv_storage::fabric::MappedDisk {
                    device: "/dev/mapper/fixture".into(),
                    visible_bytes: request.visible_bytes,
                    binding: command.binding.clone(),
                }))
            }
            StorageAction::GrowMapping(grow) if installed.as_ref() == Some(&command.binding) => {
                Some(StorageObservation::Mapped(cv_storage::fabric::MappedDisk {
                    device: "/dev/mapper/fixture".into(),
                    visible_bytes: grow.mapping.visible_bytes,
                    binding: command.binding.clone(),
                }))
            }
            StorageAction::PrepareBacking(spec)
                if installed
                    .as_ref()
                    .is_some_and(|old| old.disk_uid == command.binding.disk_uid) =>
            {
                Some(StorageObservation::OwnedBacking(Some(spec.size_bytes)))
            }
            _ => None,
        };
        Ok(observed)
    }

    async fn apply(&self, command: &StorageCommand, deadline: HostDeadline) -> Result<(), Status> {
        if self.slow_apply_preflight.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        deadline.check()?;
        self.applied.fetch_add(1, Ordering::SeqCst);
        *self.installed.lock().unwrap() = Some(command.binding.clone());
        if self.interrupt.swap(false, Ordering::SeqCst) {
            return Err(Status::unavailable("interrupted after kernel apply"));
        }
        Ok(())
    }
}

fn command() -> StorageCommand {
    StorageCommand {
        operation: "projects/tenant-one/operations/e682f28d-ecef-4326-80ba-8db1b9570e74".into(),
        step: "limit".into(),
        effect_step_id: None,
        node_effect_id: None,
        binding: CommandBinding {
            disk_uid: Uuid::new_v4(),
            membership_revision: 2,
            attachment_generation: 3,
            primary_epoch: 4,
            recipient: NodeBoot {
                node_id: "node-a".into(),
                boot_id: Uuid::new_v4(),
            },
        },
        deadline_unix_ms: (SystemTime::now().duration_since(UNIX_EPOCH).unwrap()
            + Duration::from_secs(90))
        .as_millis() as u64,
        worker_claim_id: None,
        action: StorageAction::SetLimits(IoLimits {
            iops: 500,
            mbps: 50,
        }),
    }
}

fn authority(command: &StorageCommand) -> Arc<Intent> {
    Arc::new(Intent {
        current: Mutex::new(command.clone()),
        available: AtomicBool::new(true),
    })
}

fn state_dir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn storage_command_buffers_disk_gate_writes() {
    fn thread_writes() -> u64 {
        std::fs::read_to_string("/proc/thread-self/io")
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix("syscw: "))
            .unwrap()
            .parse()
            .unwrap()
    }

    let cmd = command();
    let dir = state_dir();
    let host = Arc::new(Host::default());
    let services = Services::new();
    let caller = verified_context(services.caller.assignment_id).await;
    let agent = StorageAgent::open(
        cmd.binding.recipient.clone(),
        dir.path(),
        1,
        authority(&cmd),
        host.clone(),
        services,
    )
    .unwrap();

    // The agent runs on this test's runtime thread. Journal I/O already runs
    // on blocking workers, so this measures the disk gate's write calls.
    let before = thread_writes();
    let receipt = agent.execute(caller, cmd.clone()).await.unwrap();
    let writes = thread_writes() - before;
    assert!(receipt.matches(&cmd));
    assert_eq!(host.applied.load(Ordering::SeqCst), 1);
    assert!(writes <= 2, "persisting the gate took {writes} write calls");
}

#[tokio::test(start_paused = true)]
async fn node_replay_checks_all_bindings_before_touching_access() {
    let cmd = command();
    let dir = state_dir();
    let host = Arc::new(Host::default());
    let intent = authority(&cmd);
    let mut local = cmd.binding.recipient.clone();
    let services = Services::new();
    let peer = verified_context(services.caller.assignment_id).await;
    let open = |local| {
        StorageAgent::open(
            local,
            dir.path(),
            16,
            intent.clone(),
            host.clone(),
            services.clone(),
        )
        .unwrap()
    };
    let agent = open(local.clone());
    host.interrupt.store(true, Ordering::SeqCst);
    assert_eq!(
        agent
            .execute(peer.clone(), cmd.clone())
            .await
            .unwrap_err()
            .code(),
        Code::Unavailable
    );
    assert_eq!(host.applied.load(Ordering::SeqCst), 1);
    drop(agent);

    let agent = open(local.clone());
    assert_eq!(
        agent
            .execute(peer.clone(), cmd.clone())
            .await
            .unwrap()
            .binding,
        cmd.binding
    );
    assert_eq!(host.applied.load(Ordering::SeqCst), 1);
    let monitors = host.observed.load(Ordering::SeqCst);
    let changes: [fn(&mut CommandBinding); 5] = [
        |binding| binding.disk_uid = Uuid::new_v4(),
        |binding| binding.recipient.boot_id = Uuid::new_v4(),
        |binding| binding.membership_revision -= 1,
        |binding| binding.attachment_generation -= 1,
        |binding| binding.primary_epoch -= 1,
    ];
    for (index, change) in changes.into_iter().enumerate() {
        let mut stale = cmd.clone();
        change(&mut stale.binding);
        if index >= 2 {
            *intent.current.lock().unwrap() = stale.clone();
        }
        let error = agent.execute(peer.clone(), stale).await.unwrap_err();
        assert!(matches!(
            error.code(),
            Code::PermissionDenied | Code::FailedPrecondition
        ));
    }
    assert_eq!(host.observed.load(Ordering::SeqCst), monitors);
    drop(agent);

    local.boot_id = Uuid::new_v4();
    let agent = open(local.clone());
    let mut after_boot = cmd;
    after_boot.binding.recipient = local;
    after_boot.binding.primary_epoch += 1;
    after_boot.effect_step_id = Some(after_boot.step.clone());
    after_boot.step = "reissue-limit".into();
    assert_eq!(
        agent
            .execute(peer.clone(), after_boot.clone())
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(host.applied.load(Ordering::SeqCst), 1);
    *intent.current.lock().unwrap() = after_boot.clone();
    assert_eq!(
        agent
            .execute(peer.clone(), after_boot.clone())
            .await
            .unwrap()
            .binding,
        after_boot.binding
    );
    assert_eq!(host.applied.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn stable_node_effect_rebinds_the_receipt_without_repeating_a_persistent_mutation() {
    let mut cmd = command();
    cmd.action = StorageAction::PrepareBacking(cv_storage::fabric::BackingVolume {
        volume_group: "vg".into(),
        thin_pool: "thin".into(),
        size_bytes: 4096,
    });
    let dir = state_dir();
    let host = Arc::new(Host::default());
    let intent = authority(&cmd);
    let services = Services::new();
    let caller = verified_context(services.caller.assignment_id).await;
    let open = |local| {
        StorageAgent::open(
            local,
            dir.path(),
            1,
            intent.clone(),
            host.clone(),
            services.clone(),
        )
        .unwrap()
    };
    let agent = open(cmd.binding.recipient.clone());
    assert!(agent.execute(caller.clone(), cmd.clone()).await.is_ok());
    drop(agent);

    cmd.effect_step_id = Some(cmd.step.clone());
    cmd.step = "reissue-limit".into();
    cmd.binding.recipient.boot_id = Uuid::new_v4();
    cmd.binding.primary_epoch += 1;
    *intent.current.lock().unwrap() = cmd.clone();
    let agent = open(cmd.binding.recipient.clone());
    let receipt = agent.execute(caller.clone(), cmd.clone()).await.unwrap();
    assert_eq!(receipt.step, cmd.step);
    assert_eq!(receipt.binding, cmd.binding);
    assert_eq!(host.applied.load(Ordering::SeqCst), 1);

    let StorageAction::PrepareBacking(spec) = &mut cmd.action else {
        unreachable!()
    };
    spec.size_bytes *= 2;
    *intent.current.lock().unwrap() = cmd.clone();
    assert_eq!(
        agent.execute(caller, cmd).await.unwrap_err().code(),
        Code::AlreadyExists
    );
    assert_eq!(host.applied.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn completed_grow_mapping_rebinds_only_through_a_new_epoch_attempt_on_same_compute_boot() {
    use cv_kms::WrappedDek;
    use cv_storage::fabric::{AttachmentPath, GrowMapping, MapRequest, NvmePaths};
    use cv_storage_model::{Geometry, SecretRef};

    let mut cmd = command();
    let uid = cmd.binding.disk_uid;
    cmd.step = "grow-mapping".into();
    cmd.action = StorageAction::GrowMapping(GrowMapping {
        previous_visible_bytes: 4096,
        path_bytes: 16384,
        mapping: MapRequest {
            luks_uuid: Uuid::new_v4(),
            envelope: WrappedDek {
                key_version: "fixture".into(),
                ciphertext: "wrapped".into(),
            },
            visible_bytes: 8192,
            path: AttachmentPath::NvmeTcp(NvmePaths {
                subsystem_nqn: format!("nqn.2014-08.org.nvmexpress:uuid:{uid}"),
                namespace_uuid: uid,
                nsid: 1,
                geometry: Geometry {
                    size_bytes: 16384,
                    logical_block_size: 512,
                },
                host_nqn: "nqn.2026-01.internal.example:compute-a".into(),
                host_id: Uuid::new_v4(),
                host_secret: SecretRef("fixture".into()),
                tls_required: false,
                targets: vec![],
            }),
        },
    });
    let dir = state_dir();
    let host = Arc::new(Host::default());
    let intent = authority(&cmd);
    let services = Services::new();
    let caller = verified_context(services.caller.assignment_id).await;
    let agent = StorageAgent::open(
        cmd.binding.recipient.clone(),
        dir.path(),
        16,
        intent.clone(),
        host.clone(),
        services,
    )
    .unwrap();

    agent.execute(caller.clone(), cmd.clone()).await.unwrap();
    let mut same_attempt = cmd.clone();
    same_attempt.binding.primary_epoch += 1;
    *intent.current.lock().unwrap() = same_attempt.clone();
    assert_eq!(
        agent
            .execute(caller.clone(), same_attempt.clone())
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    assert_eq!(host.applied.load(Ordering::SeqCst), 1);

    let mut rebound = same_attempt;
    rebound.effect_step_id = Some(cmd.step.clone());
    rebound.step = "reissued-grow-mapping".into();
    *intent.current.lock().unwrap() = rebound.clone();
    let proof = agent
        .execute(caller.clone(), rebound.clone())
        .await
        .unwrap();
    assert_eq!(proof.binding, rebound.binding);
    assert_eq!(proof.binding.recipient, cmd.binding.recipient);
    agent.execute(caller.clone(), rebound).await.unwrap();
    assert_eq!(host.applied.load(Ordering::SeqCst), 2);
    *intent.current.lock().unwrap() = cmd.clone();
    assert_eq!(
        agent.execute(caller, cmd).await.unwrap_err().code(),
        Code::FailedPrecondition
    );
}

#[tokio::test(start_paused = true)]
async fn effects_in_one_step_have_distinct_disk_action_and_effect_keys() {
    use cv_storage::fabric::BackingVolume;

    let original = command();
    let dir = state_dir();
    let host = Arc::new(Host::default());
    let intent = authority(&original);
    let services = Services::new();
    let assignment = services.caller.assignment_id;
    let agent = StorageAgent::open(
        original.binding.recipient.clone(),
        dir.path(),
        5,
        intent.clone(),
        host,
        services,
    )
    .unwrap();

    let mut other_disk = original.clone();
    other_disk.binding.disk_uid = Uuid::new_v4();
    let mut other_action = original.clone();
    other_action.action = StorageAction::PrepareBacking(BackingVolume {
        volume_group: "vg".into(),
        thin_pool: "thin".into(),
        size_bytes: 4096,
    });
    let mut other_effect = original.clone();
    other_effect.node_effect_id = Some("other-effect".into());
    other_effect.action = StorageAction::SetLimits(IoLimits {
        iops: 700,
        mbps: 50,
    });
    let mut other_step = other_effect.clone();
    other_step.step = "other-step".into();
    for command in [original, other_disk, other_action, other_effect, other_step] {
        *intent.current.lock().unwrap() = command.clone();
        let caller = verified_context(assignment).await;
        let receipt = agent.execute(caller, command.clone()).await.unwrap();
        assert!(receipt.matches(&command));
    }
    let journal: Vec<serde_json::Value> =
        serde_json::from_reader(std::fs::File::open(dir.path().join("commands.json")).unwrap())
            .unwrap();
    assert_eq!(journal.len(), 5);
}

#[tokio::test(start_paused = true)]
async fn completed_map_reconnects_after_confirmed_path_loss_under_fresh_authorization() {
    use cv_kms::WrappedDek;
    use cv_storage::fabric::{AttachmentPath, MapRequest, NvmePaths};
    use cv_storage_model::{Geometry, SecretRef};

    let mut cmd = command();
    cmd.step = "map".into();
    cmd.action = StorageAction::Map(MapRequest {
        luks_uuid: Uuid::new_v4(),
        envelope: WrappedDek {
            key_version: "test".into(),
            ciphertext: "wrapped".into(),
        },
        visible_bytes: 4096,
        path: AttachmentPath::NvmeTcp(NvmePaths {
            subsystem_nqn: format!("nqn.2014-08.org.nvmexpress:uuid:{}", cmd.binding.disk_uid),
            namespace_uuid: cmd.binding.disk_uid,
            nsid: 1,
            geometry: Geometry {
                size_bytes: 8192,
                logical_block_size: 512,
            },
            host_nqn: "nqn.2026-01.internal.example:compute-a".into(),
            host_id: Uuid::new_v4(),
            host_secret: SecretRef("host".into()),
            tls_required: false,
            targets: Vec::new(),
        }),
    });
    let dir = state_dir();
    let host = Arc::new(Host::default());
    let intent = authority(&cmd);
    let services = Services::new();
    let caller = verified_context(services.caller.assignment_id).await;
    let agent = StorageAgent::open(
        cmd.binding.recipient.clone(),
        dir.path(),
        1,
        intent.clone(),
        host.clone(),
        services.clone(),
    )
    .unwrap();
    let original = agent.execute(caller.clone(), cmd.clone()).await.unwrap();
    *host.installed.lock().unwrap() = None;
    services.allowed.store(false, Ordering::SeqCst);
    assert_eq!(
        agent
            .execute(caller.clone(), cmd.clone())
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(host.applied.load(Ordering::SeqCst), 1);
    services.allowed.store(true, Ordering::SeqCst);
    assert_eq!(agent.execute(caller, cmd).await.unwrap(), original);
    assert_eq!(host.applied.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn storage_deadline_expires_during_preflight_before_any_host_mutation() {
    let mut cmd = command();
    let dir = state_dir();
    let host = Arc::new(Host::default());
    host.slow_apply_preflight.store(true, Ordering::SeqCst);
    let services = Services::new();
    let caller = verified_context(services.caller.assignment_id).await;
    cmd.deadline_unix_ms = (SystemTime::now().duration_since(UNIX_EPOCH).unwrap()
        + Duration::from_millis(120))
    .as_millis() as u64;
    let intent = authority(&cmd);
    let agent = StorageAgent::open(
        cmd.binding.recipient.clone(),
        dir.path(),
        1,
        intent,
        host.clone(),
        services,
    )
    .unwrap();
    assert_eq!(
        agent.execute(caller, cmd).await.unwrap_err().code(),
        Code::DeadlineExceeded
    );
    assert_eq!(host.applied.load(Ordering::SeqCst), 0);
}

struct Services {
    allowed: AtomicBool,
    delegated: Mutex<Option<StorageCommand>>,
    caller: AuthorizedCaller,
}

impl Services {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            allowed: AtomicBool::new(true),
            delegated: Mutex::new(None),
            caller: AuthorizedCaller {
                account_uid: Uuid::new_v4(),
                instance_id: Uuid::new_v4(),
                assignment_id: Uuid::new_v4(),
            },
        })
    }
}

async fn verified_context(assignment: Uuid) -> Arc<VerifiedCallerContext> {
    verified_context_with_budget(assignment, Duration::from_secs(2)).await
}

async fn verified_context_with_budget(
    assignment: Uuid,
    budget: Duration,
) -> Arc<VerifiedCallerContext> {
    storage_peer::verified_context("node-a", assignment, budget).await
}

#[tonic::async_trait]
impl ServiceAuthority for Services {
    async fn authorize(&self, call: ServiceCall<'_>) -> Result<AuthorizedCaller, Status> {
        assert_eq!(call.method, StorageMethod::Execute);
        assert_eq!(call.method.permission(), "system:commands.execute-storage");
        assert_eq!(call.method.audience(), "cv:node-agent");
        if call.token != "bound-token" || call.delegation != Some("delegated-operation") {
            return Err(Status::unauthenticated("service token mismatch"));
        }
        if !self.allowed.load(Ordering::SeqCst) {
            return Err(Status::permission_denied("caller has no command authority"));
        }
        let ServiceRequest::Execute(command) = call.request else {
            return Err(Status::permission_denied("unexpected delegated method"));
        };
        if self
            .delegated
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|expected| {
                expected.step != command.step || expected.action != command.action
            })
        {
            return Err(Status::permission_denied(
                "delegated command does not match",
            ));
        }
        Ok(self.caller.clone())
    }
}

type TlsConnections = mpsc::Sender<io::Result<TlsStream<DuplexStream>>>;

fn connect(
    pki: &Pki,
    leaf: Arc<SingleCertAndKey>,
    assignment: Uuid,
    acceptor: TlsAcceptor,
    connections: TlsConnections,
) -> NodeStorageClient<Channel> {
    let config = ClientTls::new(pki.roots.clone(), leaf, vec![b"h2".to_vec()]);
    let tls = TlsConnector::from(
        config
            .for_node_assignment("node-a", "node-agent", &assignment.to_string())
            .unwrap(),
    );
    let channel = Endpoint::from_static("http://test.invalid").connect_with_connector_lazy(
        service_fn(move |_| {
            let (tls, server, connections) = (tls.clone(), acceptor.clone(), connections.clone());
            async move {
                let (client_io, server_io) = duplex(64 * 1024);
                let (client, server) = tokio::try_join!(
                    tls.connect("node-a".try_into().unwrap(), client_io),
                    server.accept(server_io)
                )?;
                connections
                    .send(Ok(server))
                    .await
                    .map_err(io::Error::other)?;
                Ok::<_, io::Error>(TokioIo::new(client))
            }
        }),
    );
    NodeStorageClient::new(channel)
}

fn request(
    command: &StorageCommand,
    sender: &str,
    recipient: &str,
    token: &str,
) -> tonic::Request<ExecuteRequest> {
    let mut request = transport::request(
        ExecuteRequest {
            command: encode(command).unwrap(),
        },
        sender,
        recipient,
        Duration::from_secs(2),
    );
    request
        .metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    request
        .metadata_mut()
        .insert("cv-delegation", "delegated-operation".parse().unwrap());
    request
}

#[tokio::test(start_paused = true)]
async fn fabric_rejects_unauthorized_storage_commands_on_open_channel() {
    let cmd = command();
    let pki = Pki::new();
    let intent = authority(&cmd);
    let host = Arc::new(Host::default());
    let services = Services::new();
    *services.delegated.lock().unwrap() = Some(cmd.clone());
    let dir = state_dir();
    let agent = StorageAgent::open(
        cmd.binding.recipient.clone(),
        dir.path(),
        16,
        intent.clone(),
        host.clone(),
        services.clone(),
    )
    .unwrap();
    let assignment = Uuid::new_v4();
    let server = pki.leaf("node-a", CredentialKind::Node, assignment);
    let tls = transport::server_tls(server.1, pki.roots.clone()).unwrap();
    let (tx, rx) = mpsc::channel(8);
    let router = agent.into_rpc();
    let task = tokio::spawn(async move {
        Server::builder()
            .add_service(router)
            .serve_with_incoming(ReceiverStream::new(rx))
            .await
            .unwrap()
    });
    let command_leaf = pki.leaf(
        "control-a",
        CredentialKind::Command,
        services.caller.assignment_id,
    );
    let mut client = connect(
        &pki,
        command_leaf.1.clone(),
        assignment,
        tls.clone().into(),
        tx.clone(),
    );
    let good = || request(&cmd, "control-a", "node-a", "bound-token");

    let check = |recipient: &NodeBoot, version| {
        transport::request(
            CheckNvmeTakeoverRequest {
                recipient: encode(recipient).unwrap(),
                version,
            },
            "control-a",
            "node-a",
            Duration::from_secs(2),
        )
    };
    assert!(client
        .check_nvme_takeover(check(&cmd.binding.recipient, NVME_TAKEOVER_VERSION))
        .await
        .is_ok());
    let error = client
        .check_nvme_takeover(check(&cmd.binding.recipient, 1))
        .await
        .unwrap_err();
    assert!(StorageFailureReason::NvmeTakeoverVersionMismatch.matches(&error));
    let mut wrong_boot = cmd.binding.recipient.clone();
    wrong_boot.boot_id = Uuid::new_v4();
    assert_eq!(
        client
            .check_nvme_takeover(check(&wrong_boot, NVME_TAKEOVER_VERSION))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    let mut legacy = serde_json::to_value(&cmd).unwrap();
    legacy["action"] = serde_json::json!({"disconnect-nvme": {"paths": {}, "endpoints": []}});
    let mut legacy_request = good();
    legacy_request.get_mut().command = serde_json::to_vec(&legacy).unwrap();
    let error = client.execute(legacy_request).await.unwrap_err();
    assert!(StorageFailureReason::NvmeTakeoverVersionMismatch.matches(&error));
    assert_eq!(host.observed.load(Ordering::SeqCst), 0);
    assert!(!dir
        .path()
        .join(format!("gate-{}.json", cmd.binding.disk_uid))
        .exists());

    for (req, code) in [
        (
            request(&cmd, "control-b", "node-a", "bound-token"),
            Code::PermissionDenied,
        ),
        (
            request(&cmd, "control-a", "node-b", "bound-token"),
            Code::PermissionDenied,
        ),
        (
            request(&cmd, "control-a", "node-a", "wrong-token"),
            Code::Unauthenticated,
        ),
        (
            {
                let mut expired = cmd.clone();
                expired.deadline_unix_ms = 1;
                request(&expired, "control-a", "node-a", "bound-token")
            },
            Code::DeadlineExceeded,
        ),
    ] {
        assert_eq!(client.execute(req).await.unwrap_err().code(), code);
    }
    let mut substituted = cmd.clone();
    substituted.step = "different-step".into();
    *intent.current.lock().unwrap() = substituted.clone();
    assert_eq!(
        client
            .execute(request(&substituted, "control-a", "node-a", "bound-token"))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    substituted.step = cmd.step.clone();
    substituted.action = StorageAction::Measure;
    *intent.current.lock().unwrap() = substituted.clone();
    assert_eq!(
        client
            .execute(request(&substituted, "control-a", "node-a", "bound-token"))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    *intent.current.lock().unwrap() = cmd.clone();

    let ordinary = pki.leaf(
        "control-a",
        CredentialKind::Node,
        services.caller.assignment_id,
    );
    let mut colocated = connect(&pki, ordinary.1, assignment, tls.clone().into(), tx.clone());
    assert_eq!(
        colocated.execute(good()).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    let mut wrong_server = connect(&pki, command_leaf.1, Uuid::new_v4(), tls.into(), tx);
    assert_eq!(
        wrong_server.execute(good()).await.unwrap_err().code(),
        Code::Unavailable
    );
    assert_eq!(host.applied.load(Ordering::SeqCst), 0);

    assert!(client.execute(good()).await.is_ok());
    services.allowed.store(false, Ordering::SeqCst);
    assert_eq!(
        client.execute(good()).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    services.allowed.store(true, Ordering::SeqCst);
    intent.available.store(false, Ordering::SeqCst);
    assert_eq!(
        client.execute(good()).await.unwrap_err().code(),
        Code::Unavailable
    );
    assert_eq!(host.applied.load(Ordering::SeqCst), 1);
    task.abort();
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "Controller: requires a disposable loop device and cryptsetup"]
fn kernel_luks_format_retry_checks_header_and_key() {
    use cv_kms::WrappedDek;
    use cv_node::storage::crypt::Crypt;
    use cv_storage::fabric::CryptVolume;
    use std::process::Command;

    struct LoopDevice(std::path::PathBuf);
    impl Drop for LoopDevice {
        fn drop(&mut self) {
            let _ = Command::new("losetup")
                .arg("--detach")
                .arg(&self.0)
                .status();
        }
    }

    let state = state_dir();
    let backing = tempfile::NamedTempFile::new_in(state.path()).unwrap();
    backing.as_file().set_len(64 * 1024 * 1024).unwrap();
    let device = Command::new("losetup")
        .args(["--find", "--show"])
        .arg(backing.path())
        .output()
        .unwrap();
    assert!(device.status.success());
    let device = LoopDevice(String::from_utf8(device.stdout).unwrap().trim().into());
    let uid = Uuid::new_v4();
    let volume = CryptVolume {
        device: device.0.clone(),
        luks_uuid: Uuid::new_v4(),
        envelope: WrappedDek {
            key_version: "test".into(),
            ciphertext: "wrapped".into(),
        },
    };
    let key = [17; 32];
    Crypt::new(state.path().into())
        .format(uid, &volume, &key)
        .unwrap();
    let restarted = Crypt::new(state.path().into());
    restarted.format(uid, &volume, &key).unwrap();
    assert_eq!(
        restarted
            .format(uid, &volume, &[18; 32])
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    assert_eq!(
        restarted.format(uid, &volume, &key).unwrap_err().code(),
        Code::FailedPrecondition
    );
    let unexpected = CryptVolume {
        luks_uuid: Uuid::new_v4(),
        ..volume.clone()
    };
    assert_eq!(
        restarted
            .format(Uuid::new_v4(), &unexpected, &key)
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    assert!(Crypt::open(uid, &unexpected.device, unexpected.luks_uuid, &key).is_err());
    Crypt::open(uid, &volume.device, volume.luks_uuid, &key).unwrap();
    assert!(Crypt::open(uid, &volume.device, volume.luks_uuid, &[18; 32]).is_err());
    assert!(Crypt::inspect(uid, &volume.device, volume.luks_uuid)
        .unwrap()
        .is_some());
    Crypt::close(uid, volume.luks_uuid).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "Controller: requires disposable NVMe/TCP targets and kernel handshake evidence"]
fn kernel_nvme_transport_rejects_substitution_and_downgrade() {
    use cv_node::storage::nvme::{Credentials, Initiator};
    use cv_storage::fabric::{NvmePaths, NvmeTarget};
    use cv_storage_model::{SecretRef, SecretSource};
    use std::{
        collections::BTreeMap,
        fs,
        path::{Path, PathBuf},
        process::Command,
    };

    #[derive(serde::Deserialize)]
    struct Lab {
        plaintext: NvmePaths,
        tls: NvmePaths,
        substituted_endpoint: std::net::SocketAddr,
        wrong_initiator: SecretRef,
        wrong_controller: SecretRef,
        wrong_tls_psk: SecretRef,
        authenticate: PathBuf,
        secret_files: BTreeMap<String, PathBuf>,
        psk_serials: BTreeMap<String, u32>,
    }

    impl SecretSource for Lab {
        fn resolve(&self, reference: &SecretRef) -> Option<String> {
            fs::read_to_string(self.secret_files.get(&reference.0)?)
                .ok()
                .map(|s| s.trim().to_string())
        }
    }

    impl Credentials for Lab {
        fn tls_psk(&self, reference: &SecretRef, _: &NvmePaths, _: &NvmeTarget) -> Option<u32> {
            self.psk_serials.get(&reference.0).copied()
        }

        fn mutually_authenticated(
            &self,
            controller: &Path,
            paths: &NvmePaths,
            target: &NvmeTarget,
        ) -> bool {
            Command::new(&self.authenticate)
                .arg(controller)
                .arg(&paths.host_nqn)
                .arg(&paths.subsystem_nqn)
                .arg(target.endpoint.to_string())
                .status()
                .is_ok_and(|status| status.success())
        }
    }

    let fixture =
        std::env::var_os("CV_TEST_NVME_FIXTURE").expect("path to the disposable NVMe fixture");
    let lab: Arc<Lab> = Arc::new(serde_json::from_slice(&fs::read(fixture).unwrap()).unwrap());
    let initiator = Initiator::new(lab.clone());
    let plain = &lab.plaintext;
    let tls = &lab.tls;
    assert!(!plain.tls_required && tls.tls_required);
    let positive = |path: &NvmePaths| {
        initiator.connect(path, path.namespace_uuid).unwrap();
        initiator.disconnect(path, path.namespace_uuid).unwrap();
    };
    positive(plain);
    positive(tls);

    let mut substituted = plain.clone();
    substituted.targets[0].endpoint = lab.substituted_endpoint;
    let mut wrong_nqn = plain.clone();
    wrong_nqn.host_nqn = format!("nqn.2014-08.org.nvmexpress:uuid:{}", Uuid::new_v4());
    let mut wrong_initiator = plain.clone();
    wrong_initiator.host_secret = lab.wrong_initiator.clone();
    let mut wrong_controller = plain.clone();
    wrong_controller.targets[0].controller_secret = lab.wrong_controller.clone();
    let mut downgrade = tls.clone();
    downgrade.tls_required = false;
    for target in &mut downgrade.targets {
        target.tls_psk = None;
    }
    let mut failed_handshake = tls.clone();
    failed_handshake.targets[0].tls_psk = Some(lab.wrong_tls_psk.clone());
    for path in [
        &substituted,
        &wrong_nqn,
        &wrong_initiator,
        &wrong_controller,
        &downgrade,
        &failed_handshake,
    ] {
        assert!(initiator.connect(path, path.namespace_uuid).is_err());
    }
    positive(plain);
    assert!(initiator
        .connect(&substituted, substituted.namespace_uuid)
        .is_err());
    positive(tls);
}

#[cfg(target_os = "linux")]
#[path = "support/storage_access.rs"]
mod storage_access;

#[tokio::test]
async fn legacy_drbd_journal_entry_fails_closed_without_blocking_other_effects() {
    use cv_storage::fabric::StorageFailure;
    use cv_storage_model::{DrbdCredentialRef, DrbdPeer, OnNoQuorum, Protocol, Quorum};
    use sha2::{Digest, Sha256};
    use std::{fs, os::unix::fs::PermissionsExt};

    let dir = state_dir();
    let limits = command();
    let cmd = StorageCommand {
        action: StorageAction::AdjustDrbd(DrbdResource {
            name: format!("cv-{}", limits.binding.disk_uid.simple()),
            port: 7789,
            protocol: Protocol::C,
            quorum: Quorum::Majority,
            on_no_quorum: OnNoQuorum::IoError,
            nodes: vec![],
            volumes: vec![],
            peers: vec![DrbdPeer {
                node_ids: [0, 1],
                credential: DrbdCredentialRef {
                    id: Uuid::new_v4(),
                    version: 1.try_into().unwrap(),
                },
            }],
        }),
        ..limits.clone()
    };
    let scope = serde_json::json!({
        "caller": "storage-authority",
        "target": cmd.binding.recipient.node_id,
        "method": StorageMethod::Execute.path(),
    });
    let key = format!(
        "{:x}",
        Sha256::digest(
            encode(&(
                cmd.binding.disk_uid,
                &cmd.operation,
                cmd.effect_step_id(),
                cmd.action.name(),
                cmd.node_effect_id(),
            ))
            .unwrap()
        )
    );
    let mut inline = serde_json::to_value(&cmd.action).unwrap();
    let peer = inline["adjust-drbd"]["peers"][0].as_object_mut().unwrap();
    peer.remove("credential");
    peer.insert(
        "secret".into(),
        serde_json::json!("cv129-old-peer-argument"),
    );
    let old_arguments = Sha256::digest(
        encode(&(
            cmd.binding.disk_uid,
            cmd.binding.membership_revision,
            cmd.binding.attachment_generation,
            inline,
        ))
        .unwrap(),
    );
    let journal = dir.path().join("commands.json");
    let legacy = serde_json::to_vec(&serde_json::json!([
        [[scope, key], {"arguments": old_arguments.as_slice(), "outcome": "pending"}]
    ]))
    .unwrap();
    fs::write(&journal, &legacy).unwrap();
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o600)).unwrap();
    let services = Services::new();
    let intent = authority(&cmd);
    let host = Arc::new(Host::default());
    let agent = StorageAgent::open(
        cmd.binding.recipient.clone(),
        dir.path(),
        4,
        intent.clone(),
        host.clone(),
        services.clone(),
    )
    .unwrap();
    for _ in 0..2 {
        let caller = verified_context(services.caller.assignment_id).await;
        let err = agent.execute(caller, cmd.clone()).await.unwrap_err();
        assert_eq!(
            StorageFailure::from_status(&err),
            Some(StorageFailure::LegacyDrbdJournal)
        );
    }
    assert_eq!(host.observed.load(Ordering::SeqCst), 0);
    assert_eq!(host.applied.load(Ordering::SeqCst), 0);
    assert_eq!(fs::read(&journal).unwrap(), legacy);
    *intent.current.lock().unwrap() = limits.clone();
    let caller = verified_context(services.caller.assignment_id).await;
    agent.execute(caller, limits).await.unwrap();
    assert_eq!(host.applied.load(Ordering::SeqCst), 1);
    assert!(!fs::read_to_string(journal)
        .unwrap()
        .contains("cv129-old-peer-argument"));
}
