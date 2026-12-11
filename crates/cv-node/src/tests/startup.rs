use std::os::unix::fs::PermissionsExt;

use cv_registry::service::rpc::CommandAuthorization;
use cv_storage::{
    fabric::{
        encode,
        wire::{node_storage_client::NodeStorageClient, ExecuteRequest, ValidateDrbdRequest},
        CommandBinding, StorageAction, StorageCommand, StorageFailure,
    },
    model::NodeBoot,
};
use cv_storage_model::{DrbdResource, OnNoQuorum, Protocol, Quorum};

use crate::startup::{command_server, open_storage};

use super::*;

fn command_request<T>(caller: &str, body: T) -> tonic::Request<T> {
    let mut request = transport::request(body, caller, NODE, RPC_TIMEOUT);
    request
        .metadata_mut()
        .insert("cv-delegation", "qualification-fixture".parse().unwrap());
    request
}

#[tokio::test]
async fn startup_serves_storage_on_the_authenticated_command_server() {
    let fixture = Fixture::new().await;
    let mut registry = fixture.registry(NODE, CONTROL).await;
    registry.register(report(registration(0))).await.unwrap();
    let (generation, active) = watch::channel(Some(1));

    let trust = Arc::new(
        ServiceTrust::new([
            fixture.command_ca.trust(ComponentKind::Control),
            fixture.storage_ca.trust(ComponentKind::StorageWorker),
        ])
        .unwrap(),
    );
    let tls =
        transport::server_tls(fixture.ca.leaf(NODE, "node-agent"), trust.roots().clone()).unwrap();
    let clients = RegistryClients::from_clients(NODE, vec![(CONTROL.into(), registry.clone())]);
    let verifier = ServiceVerifier::new(
        trust,
        fixture.keys.clone(),
        Arc::new(CommandAuthorizer {
            registry: clients,
            generation: active,
            methods: [
                (
                    fixture.command_ca.thumbprint(),
                    [
                        "Ping".into(),
                        "Describe".into(),
                        "Execute".into(),
                        "ValidateDrbd".into(),
                    ]
                    .into(),
                ),
                (
                    fixture.storage_ca.thumbprint(),
                    ["Ping".into(), "Execute".into(), "ValidateDrbd".into()].into(),
                ),
            ]
            .into(),
        }),
    );
    let assignment_id = assignment(NODE).assignment_id().to_string();
    let temp = tempfile::tempdir().unwrap();
    let state_dir = temp.path().join("storage");
    let storage = open_storage(NODE, REGION, &assignment_id, verifier.clone(), &state_dir).unwrap();
    assert_eq!(
        state_dir.metadata().unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(state_dir.join("commands.json.lock").is_file());
    let (_, roles) = watch::channel(vec![Role::Compute]);
    let commands = Commands::new(NODE, REGION, &assignment_id, verifier.clone(), roles);

    let mut anonymous = cv_tls::client_config(fixture.ca.roots(), None);
    Arc::make_mut(&mut anonymous).alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(tls.clone());
    let (client_io, server_io) = duplex(64 * 1024);
    let (_, handshake) = tokio::join!(
        TlsConnector::from(anonymous).connect(NODE.try_into().unwrap(), client_io),
        acceptor.accept(server_io),
    );
    assert!(handshake.is_err());

    let server = command_server(commands.clone(), Ok(storage.clone()));
    let agent = storage;
    let fabric = Fabric::start(tls.clone(), |incoming| {
        tokio::spawn(async move { server.serve_with_incoming(incoming).await.unwrap() })
    });
    let recipient = NodeBoot {
        node_id: NODE.into(),
        boot_id: std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .unwrap()
            .trim()
            .parse()
            .unwrap(),
    };
    let execute = ExecuteRequest {
        command: encode(&StorageCommand {
            operation: "qualification".into(),
            step: "measure".into(),
            effect_step_id: None,
            node_effect_id: None,
            binding: CommandBinding {
                disk_uid: Uuid::new_v4(),
                membership_revision: 1,
                attachment_generation: 1,
                primary_epoch: 1,
                recipient: recipient.clone(),
            },
            deadline_unix_ms: u64::MAX,
            worker_claim_id: None,
            action: StorageAction::Measure,
        })
        .unwrap(),
    };
    let validate = ValidateDrbdRequest {
        candidate: encode(&DrbdResource {
            name: "cv-test".into(),
            port: 7789,
            protocol: Protocol::C,
            quorum: Quorum::Majority,
            on_no_quorum: OnNoQuorum::IoError,
            nodes: vec![],
            volumes: vec![],
            peers: vec![],
        })
        .unwrap(),
        deadline_unix_ms: u64::MAX,
        recipient: encode(&recipient).unwrap(),
    };
    let command_tls = ClientTls::new(
        fixture.ca.roots(),
        Arc::<SingleCertAndKey>::new(
            fixture
                .command_ca
                .credential(
                    CONTROL,
                    CredentialKind::Command,
                    "control",
                    assignment(CONTROL).assignment_id(),
                )
                .into(),
        ),
        vec![b"h2".to_vec()],
    );
    let channel = fabric.channel(command_tls, NODE);
    let mut ping = NodeClient::new(channel.clone());
    let mut storage = NodeStorageClient::new(channel);
    assert_eq!(
        ping.ping(command_request(CONTROL, PingRequest {}))
            .await
            .unwrap_err()
            .code(),
        Code::Unauthenticated
    );
    assert_eq!(
        storage
            .execute(command_request(CONTROL, execute.clone()))
            .await
            .unwrap_err()
            .code(),
        Code::Unauthenticated
    );
    assert_eq!(
        storage
            .validate_drbd(command_request(CONTROL, validate.clone()))
            .await
            .unwrap_err()
            .code(),
        Code::Unauthenticated
    );

    let controller = fixture
        .command_token(
            &fixture.command_ca,
            CONTROL,
            assignment(CONTROL).assignment_id(),
        )
        .await;
    let channel = fabric
        .service_channel(
            &controller,
            ServiceResource::NodeAgent,
            &fixture.ca,
            NODE,
            "node-agent",
        )
        .await
        .unwrap();
    let mut ping = NodeClient::new(channel.clone());
    let mut storage = NodeStorageClient::new(channel);
    ping.ping(command_request(CONTROL, PingRequest {}))
        .await
        .unwrap();
    assert_eq!(
        storage
            .execute(command_request(CONTROL, execute.clone()))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        storage
            .validate_drbd(command_request(CONTROL, validate.clone()))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    let worker = register_credential(
        &fixture.exchange,
        &fixture.keys,
        &fixture.admin,
        fixture.storage_ca.credential(
            STORAGE_WORKER,
            CredentialKind::Command,
            "storage-worker",
            assignment(STORAGE_WORKER).assignment_id(),
        ),
        STORAGE_WORKER,
        ServiceResource::NodeAgent,
        "system.storage-worker",
    )
    .await;
    for (manager, node, permissions) in [
        (&controller, CONTROL, [true, false, false]),
        (&worker, STORAGE_WORKER, [false, true, true]),
    ] {
        let caller = fixture
            .exchange
            .iam
            .get_service_account(&format!("cv-system/{}", manager.client_id()))
            .await
            .unwrap();
        let registration = fixture
            .exchange
            .iam
            .system_assignment(&assignment(node).assignment_id().to_string())
            .await
            .unwrap();
        for (method, allowed) in ["Ping", "Execute", "ValidateDrbd"]
            .into_iter()
            .zip(permissions)
        {
            let query = transport::request(
                CommandAuthorization {
                    caller_assignment_id: registration.instance.identity.assignment_id.clone(),
                    caller_principal: format!("sa:{}", registration.account),
                    caller_uid: caller.uid.clone(),
                    credential_epoch: registration.credential_epoch,
                    method: method.into(),
                    target_region: REGION.into(),
                    target_node: NODE.into(),
                    target_assignment_id: assignment_id.clone(),
                    target_generation: 1,
                    expected_fences: vec![],
                },
                NODE,
                CONTROL,
                RPC_TIMEOUT,
            );
            let result = registry.authorize_command(query).await;
            if allowed {
                assert!(result.unwrap().into_inner().allowed, "{node} {method}");
            } else {
                assert_eq!(
                    result.unwrap_err().code(),
                    Code::PermissionDenied,
                    "{node} {method}"
                );
            }
        }
    }
    let channel = fabric
        .service_channel(
            &worker,
            ServiceResource::NodeAgent,
            &fixture.ca,
            NODE,
            "node-agent",
        )
        .await
        .unwrap();
    assert_eq!(
        NodeClient::new(channel.clone())
            .ping(command_request(STORAGE_WORKER, PingRequest {}))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    let mut storage = NodeStorageClient::new(channel);
    let blocked = storage
        .execute(command_request(STORAGE_WORKER, execute.clone()))
        .await
        .unwrap_err();
    assert_eq!(blocked.code(), Code::FailedPrecondition);
    assert_eq!(blocked.message(), "live storage commissioning is closed");
    let validation = storage
        .validate_drbd(command_request(STORAGE_WORKER, validate.clone()))
        .await
        .unwrap_err();
    assert_eq!(validation.code(), Code::InvalidArgument);
    assert_eq!(validation.message(), "invalid DRBD candidate");

    let failed_storage = open_storage(
        NODE,
        REGION,
        &assignment_id,
        verifier,
        &temp.path().join("missing-parent/storage"),
    );
    assert!(failed_storage.is_err());
    let server = command_server(commands, failed_storage);
    let degraded = Fabric::start(tls, |incoming| {
        tokio::spawn(async move { server.serve_with_incoming(incoming).await.unwrap() })
    });
    let channel = degraded
        .service_channel(
            &controller,
            ServiceResource::NodeAgent,
            &fixture.ca,
            NODE,
            "node-agent",
        )
        .await
        .unwrap();
    let mut diagnostics = NodeClient::new(channel.clone());
    diagnostics
        .ping(command_request(CONTROL, PingRequest {}))
        .await
        .unwrap();
    let description = diagnostics
        .describe(command_request(CONTROL, DescribeRequest {}))
        .await
        .unwrap();
    assert_eq!(description.into_inner().node_id, NODE);
    let denied = NodeStorageClient::new(channel)
        .execute(command_request(CONTROL, execute.clone()))
        .await
        .unwrap_err();
    assert_eq!(denied.code(), Code::PermissionDenied);

    let channel = degraded
        .service_channel(
            &worker,
            ServiceResource::NodeAgent,
            &fixture.ca,
            NODE,
            "node-agent",
        )
        .await
        .unwrap();
    let mut unavailable = NodeStorageClient::new(channel);
    for error in [
        unavailable
            .execute(command_request(STORAGE_WORKER, execute.clone()))
            .await
            .unwrap_err(),
        unavailable
            .validate_drbd(command_request(STORAGE_WORKER, validate.clone()))
            .await
            .unwrap_err(),
    ] {
        assert_eq!(error.code(), Code::Unavailable);
        assert_eq!(
            StorageFailure::from_status(&error),
            Some(StorageFailure::NodeStateUnavailable)
        );
    }

    // The node's registry still has generation one. A stale decision must deny
    // every method even on the existing mTLS channel with a valid token.
    generation.send_replace(Some(2));
    let denied = ping
        .ping(command_request(CONTROL, PingRequest {}))
        .await
        .unwrap_err();
    assert_eq!(denied.code(), Code::PermissionDenied);
    // A valid worker loses method authorization when the target generation goes
    // stale. It must receive that decision even with the host lock held.
    let _access = agent.lock_access().await;
    let denied_before_work = async {
        let execute_denied = storage
            .execute(command_request(STORAGE_WORKER, execute))
            .await
            .unwrap_err();
        let validate_denied = storage
            .validate_drbd(command_request(STORAGE_WORKER, validate))
            .await
            .unwrap_err();
        assert_eq!(execute_denied.code(), Code::PermissionDenied);
        assert_eq!(validate_denied.code(), Code::PermissionDenied);
        let execute_denied = storage
            .execute(command_request(
                STORAGE_WORKER,
                ExecuteRequest {
                    command: b"invalid JSON".to_vec(),
                },
            ))
            .await
            .unwrap_err();
        let validate_denied = storage
            .validate_drbd(command_request(
                STORAGE_WORKER,
                ValidateDrbdRequest {
                    recipient: b"invalid JSON".to_vec(),
                    candidate: b"invalid JSON".to_vec(),
                    deadline_unix_ms: u64::MAX,
                },
            ))
            .await
            .unwrap_err();
        assert_eq!(execute_denied.code(), Code::PermissionDenied);
        assert_eq!(validate_denied.code(), Code::PermissionDenied);
    };
    timeout(MAX_WAIT, denied_before_work)
        .await
        .expect("authorization waited for storage lock");
}
