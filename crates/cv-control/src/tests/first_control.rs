use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

use cv_control::listener::TlsFiles;
use cv_fabric::{
    service::{ServiceCredential, ServiceTokenManager},
    transport, CredentialKind, ServerBinding,
};
use cv_iam::{ComponentKind, InstanceSpec, ServiceResource};
use cv_meta::{MetaConfig, MetaError, TlsPaths};
use cv_node_inventory::{Component, ComponentStatus, Cpu, Inventory, Memory};
use cv_registry::{
    service::{
        rpc::{registry_client::RegistryClient, RegisterRequest, Session},
        RegistryService,
    },
    IssuerRetirement, NodeAssignment, RegistryError, Role,
};
use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use rustls::{client::ResolvesClientCert, pki_types::ServerName, RootCertStore};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Server;

use super::*;

const REGION: &str = "region-one";
const CONTROL: &str = "control-one";
const COMPUTE_A: &str = "compute-one";
const COMPUTE_B: &str = "compute-two";

#[derive(Default)]
struct TestIssuerFence(AtomicBool);

#[async_trait::async_trait]
impl IssuerRetirement for TestIssuerFence {
    async fn fenced(&self, _: &NodeAssignment) -> Result<bool, Box<dyn Error + Send + Sync>> {
        Ok(self.0.load(Ordering::SeqCst))
    }
}

fn assignments() -> [NodeAssignment; 3] {
    [CONTROL, COMPUTE_A, COMPUTE_B]
        .map(|node| NodeAssignment::new(REGION, node, Uuid::new_v4()).unwrap())
}

fn deployment(assignments: &[NodeAssignment; 3]) -> Value {
    let nodes = assignments
        .iter()
        .zip([
            ("control", "192.0.2.10"),
            ("compute", "192.0.2.11"),
            ("compute", "192.0.2.12"),
        ])
        .map(|(assignment, (role, endpoint))| {
            json!({
                "node_id": assignment.node_id(),
                "assignment_id": assignment.assignment_id().to_string(),
                "zone": "zone-one",
                "roles": [role],
                "underlay": (role == "compute").then(|| json!({
                    "interface": "fabric0", "endpoint": endpoint,
                    "ingress_path": "fabric0", "path_mtu": 1500,
                })),
                "labels": {"pool": "initial"},
                "schedulable": true,
            })
        })
        .collect::<Vec<_>>();
    json!({ "region": REGION, "nodes": nodes })
}

pub(super) struct Ca {
    issuer: Issuer<'static, KeyPair>,
    pub(super) pem: PathBuf,
    roots: RootCertStore,
    fingerprint: String,
}

impl Ca {
    pub(super) fn new(directory: &Path, name: &str) -> Self {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.distinguished_name.push(DnType::CommonName, name);
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let pem = directory.join(format!("{name}.pem"));
        fs::write(&pem, cert.pem()).unwrap();
        let roots = cv_tls::load_roots(&pem).unwrap();
        Self {
            issuer: Issuer::new(params, key),
            pem,
            roots,
            fingerprint: cv_token::certificate_thumbprint(cert.der().as_ref()),
        }
    }

    pub(super) fn leaf(
        &self,
        directory: &Path,
        label: &str,
        assignment: &NodeAssignment,
        kind: CredentialKind,
        component: &str,
        instance: Uuid,
    ) -> TlsFiles {
        let node = assignment.node_id();
        let mut params = CertificateParams::new(vec![node.into(), kind.san().into()]).unwrap();
        params.distinguished_name.push(DnType::CommonName, node);
        params
            .distinguished_name
            .push(DnType::OrganizationalUnitName, component);
        params.distinguished_name.push(
            DnType::CustomDnType(vec![2, 5, 4, 5]),
            assignment.assignment_id().to_string(),
        );
        params.distinguished_name.push(
            DnType::CustomDnType(vec![0, 9, 2342, 19200300, 100, 1, 1]),
            instance.to_string(),
        );
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        let files = TlsFiles {
            cert: directory.join(format!("{label}.pem")),
            key: directory.join(format!("{label}.key")),
        };
        fs::write(&files.cert, cert.pem()).unwrap();
        fs::write(&files.key, key.serialize_pem()).unwrap();
        fs::set_permissions(&files.key, fs::Permissions::from_mode(0o600)).unwrap();
        files
    }
}

fn inventory_at(endpoint: Option<&str>) -> Vec<u8> {
    let endpoint = endpoint.map(|ip| ip.parse::<std::net::Ipv4Addr>().unwrap());
    Inventory {
        boot_id: None,
        cpu: Cpu {
            model: None,
            sockets: 1,
            cores: 1,
            threads: 1,
            numa_nodes: 1,
            flags: Default::default(),
        },
        memory: Memory {
            total_bytes: 1024,
            allocatable_bytes: 1024,
        },
        kernel_version: "test".into(),
        block_devices: vec![],
        network_interfaces: endpoint
            .into_iter()
            .map(|ip| cv_node_inventory::NetworkInterface {
                name: "fabric0".into(),
                mac: "02:00:00:00:00:01".into(),
                mtu: 1500,
                speed_mbps: None,
                addresses: vec![cv_node_inventory::InterfaceAddress {
                    address: ip.into(),
                    prefix_len: 24,
                }],
            })
            .collect(),
        components: [Component::CloudHypervisor, Component::Nftables]
            .map(|component| (component, ComponentStatus::Present { version: None }))
            .into(),
        network: endpoint.map(|ip| cv_node_inventory::NetworkReadiness {
            ready: true,
            interface: "fabric0".into(),
            endpoint: ip,
            min_usable_underlay_mtu: 1500,
        }),
        storage: None,
    }
    .to_json()
    .unwrap()
}

fn service_settings(
    registry: &TlsFiles,
    command: &Ca,
    control: &NodeAssignment,
    instance: Uuid,
) -> ServiceIdentitySettings {
    serde_json::from_value(json!({
        "listen": "127.0.0.1:8444",
        "endpoint": "https://control-one/v1/token",
        "registry_region": REGION,
        "tls": registry,
        "issuing_cas": [{"region": REGION, "component": "control", "cert": command.pem}],
        "controls": [{
            "account": "controller",
            "instance": {
                "client_id": "control-one",
                "tls_client_auth_san_dns": CONTROL,
                "identity": {
                    "trust": {"region": REGION, "component": "control", "issuer_sha256": command.fingerprint},
                    "node_id": CONTROL,
                    "instance_id": instance.to_string(),
                    "assignment_id": control.assignment_id().to_string(),
                },
                "resources": ["urn:cloudverve:node-agent"],
            },
        }],
    })).unwrap()
}

#[test]
fn production_configuration_requires_service_identity() {
    let settings: config::Settings = serde_json::from_value(json!({
        "profile": "production",
        "meta": { "mode": "raft", "raft": {
            "node_id": 1, "listen": "127.0.0.1:7443", "data_dir": "/var/lib/cloudverve/meta",
            "initial_members": {"1": CONTROL}, "cluster_token": "startup-test",
            "peer_identities": [CONTROL],
        "tls": {"ca": "ca.pem", "cert": "cert.pem", "key": "key.pem"}
        }},
        "token_ttl_secs": 900
    }))
    .unwrap();
    assert!(
        matches!(Config::try_from(settings), Err(config::ConfigError::Invalid(message))
        if message.contains("service_identity is required"))
    );
}

#[tokio::test]
async fn first_control_bootstraps_three_node_lifecycle() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let assignments = assignments();
    let control = &assignments[0];
    let clock = ManualClock::new();
    let mut fixture = Fixture::new(Arc::new(MemStore::with_clock(clock.clone())), 900);
    let fence = Arc::new(TestIssuerFence::default());
    let repo = Arc::new(
        RegistryRepo::new(fixture.store.clone(), REGION)
            .unwrap()
            .with_issuer_retirement(Some(fence.clone())),
    );

    let fabric = Ca::new(root, "fabric-ca");
    let command = Ca::new(root, "command-ca");
    let instance = Uuid::new_v4();
    let registry = fabric.leaf(
        root,
        "registry",
        control,
        CredentialKind::Node,
        "registry",
        Uuid::new_v4(),
    );
    let control_tls = command.leaf(
        root,
        "command",
        control,
        CredentialKind::Command,
        "control",
        instance,
    );
    let mut settings = service_settings(&registry, &command, control, instance);
    settings
        .issuing_cas
        .push(cv_control::service_tokens::IssuingCaFile {
            region: REGION.into(),
            component: ComponentKind::NodeAgent,
            cert: fabric.pem.clone(),
        });
    let bootstrap = serde_json::from_value::<bootstrap::Settings>(deployment(&assignments))
        .unwrap()
        .validate(None, Some((REGION, CONTROL)), Some(&settings))
        .unwrap();
    let issuer = Arc::new(
        ServiceTokens::new(
            settings,
            ISSUER.into(),
            fixture.key.clone(),
            fixture.store.clone(),
            [(REGION.into(), fixture.store.clone())].into(),
        )
        .unwrap(),
    );
    let exchange = || {
        issuer.issue_in_process(
            cv_tls::client_config(
                fabric.roots.clone(),
                Some(cv_tls::load_cert_resolver(&control_tls.cert, &control_tls.key).unwrap()),
            ),
            ServerName::try_from(CONTROL).unwrap(),
            CONTROL,
            ServiceResource::NodeAgent,
        )
    };
    assert!(repo.list().await.unwrap().is_empty());
    assert!(exchange().await.is_err());
    assert!(matches!(
        init_system(fixture.store.clone(), None, None, Some(&bootstrap)).await,
        Err(bootstrap::SystemBootstrapError::MissingServiceIdentity)
    ));
    let project = b"/iam/projects/cv-system";
    fixture
        .store
        .put(project.to_vec(), b"tenant collision".to_vec(), None)
        .await
        .unwrap();
    assert!(matches!(
        init_system(fixture.store.clone(), None, Some(&issuer), Some(&bootstrap)).await,
        Err(bootstrap::SystemBootstrapError::Iam(
            cv_iam::IamError::FailedPrecondition(_)
        ))
    ));
    let marker = RegistryRepo::<dyn MetaStore>::bootstrap_marker(REGION);
    assert!(fixture.store.get(&marker).await.unwrap().is_none());
    assert!(repo.list().await.unwrap().is_empty());
    fixture.store.delete(project.to_vec()).await.unwrap();
    init_system(fixture.store.clone(), None, Some(&issuer), Some(&bootstrap))
        .await
        .unwrap();
    let revision = fixture
        .store
        .get(&marker)
        .await
        .unwrap()
        .unwrap()
        .mod_revision;
    for key in [
        project.as_slice(),
        b"/iam/system/bootstrap",
        b"/iam/system/clients/control-one",
        b"/iam/policies/projects/cv-system",
        b"nodes/control-one",
    ] {
        assert_eq!(
            fixture.store.get(key).await.unwrap().unwrap().mod_revision,
            revision
        );
    }
    assert_eq!(repo.list().await.unwrap().len(), 3);
    assert!(repo
        .record(CONTROL)
        .await
        .unwrap()
        .operator
        .roles
        .contains(&Role::Control));
    assert_eq!(exchange().await.unwrap().token_type, "Bearer");

    let tls = transport::server_tls(
        cv_tls::load_cert_resolver(&registry.cert, &registry.key).unwrap(),
        fabric.roots.clone(),
    )
    .unwrap();
    let (connections, incoming) = mpsc::channel::<io::Result<_>>(2);
    let (id, secret) = fixture.bootstrap().await;
    let admin = fixture.repo.verify_access_key(&id, &secret).await.unwrap();
    let keys = issuer.issuer_keys().unwrap();
    let trust = issuer.trust();
    let rpc = RegistryService::new(
        CONTROL.into(),
        repo.clone(),
        IamRepo::from_shared(fixture.store.clone()),
        trust.clone(),
        keys.clone(),
    )
    .unwrap()
    .into_rpc();
    let server = tokio::spawn(
        Server::builder()
            .add_service(rpc)
            .serve_with_incoming(ReceiverStream::new(incoming)),
    );
    let mut clients = Vec::new();
    for compute in &assignments[1..] {
        let name = compute.node_id();
        let files = fabric.leaf(
            root,
            name,
            compute,
            CredentialKind::Node,
            "node-agent",
            Uuid::new_v4(),
        );
        let key = cv_tls::load_cert_resolver(&files.cert, &files.key)
            .unwrap()
            .resolve(&[], &[])
            .unwrap();
        let identity = trust.identify(&key.cert[0], CredentialKind::Node).unwrap();
        let account = fixture
            .repo
            .create_service_account("cv-system", name)
            .await
            .unwrap();
        let account_name = format!("cv-system/{name}");
        fixture
            .repo
            .register_system_instance(
                &admin,
                InstanceSpec {
                    client_id: name.into(),
                    tls_client_auth_san_dns: name.into(),
                    identity,
                    resources: [ServiceResource::Registry].into(),
                    meta_grants: vec![],
                },
                &account_name,
                &account.uid,
            )
            .await
            .unwrap();
        let mut policy = fixture
            .repo
            .get_iam_policy("projects/cv-system")
            .await
            .unwrap();
        let member = format!("sa:{account_name}#{}", account.uid)
            .parse()
            .unwrap();
        if let Some(binding) = policy
            .bindings
            .iter_mut()
            .find(|binding| binding.role == "system.node-agent")
        {
            binding.members.push(member);
        } else {
            policy.bindings.push(Binding {
                role: "system.node-agent".into(),
                members: vec![member],
                import_pair: None,
            });
        }
        fixture
            .repo
            .set_iam_policy("projects/cv-system", policy)
            .await
            .unwrap();
        let manager = Arc::new(
            ServiceTokenManager::new(
                keys.clone(),
                Arc::new(issuer.clone().in_process_exchange(fabric.roots.clone())),
                name.into(),
                Arc::new(ServiceCredential::new((*key).clone()).unwrap()),
            )
            .unwrap(),
        );
        let acceptor = TlsAcceptor::from(tls.clone());
        let connections = connections.clone();
        let channel = manager
            .bind_with_connector(
                ServiceResource::Registry,
                transport::FabricEndpoint {
                    address: "control-one:8444".into(),
                    node_id: CONTROL.into(),
                },
                fabric.roots.clone(),
                CredentialKind::Node,
                ServerBinding {
                    component: "registry".into(),
                    assignment_id: control.assignment_id().to_string(),
                },
                move || {
                    let (acceptor, connections) = (acceptor.clone(), connections.clone());
                    async move {
                        let (client, server) = tokio::io::duplex(64 * 1024);
                        tokio::spawn(async move {
                            if let Ok(server) = acceptor.accept(server).await {
                                let _ = connections.send(Ok(server)).await;
                            }
                        });
                        Ok(client)
                    }
                },
            )
            .await
            .unwrap();
        let mut client = RegistryClient::new(channel);
        let request = transport::request(
            RegisterRequest {
                expected_generation: 0,
                request_id: Uuid::new_v4().to_string(),
                fabric_address: "192.0.2.11:8443".into(),
                version: "test".into(),
                inventory_json: inventory_at(Some(match name {
                    COMPUTE_A => "192.0.2.11",
                    COMPUTE_B => "192.0.2.12",
                    _ => unreachable!(),
                })),
            },
            name,
            CONTROL,
            transport::RPC_TIMEOUT,
        );
        assert_eq!(
            client
                .register(request)
                .await
                .unwrap()
                .into_inner()
                .generation,
            1
        );
        clients.push(client);
    }
    let placements = || async {
        repo.list()
            .await
            .unwrap()
            .into_iter()
            .filter(|status| status.placement_eligible(Role::Compute))
            .map(|status| status.record.assignment.node_id().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(placements().await, [COMPUTE_A, COMPUTE_B]);

    let operator = "user:operator@example.internal";
    let mut policy = fixture.repo.get_iam_policy("org").await.unwrap();
    policy.bindings.push(Binding {
        role: "org.node-admin".into(),
        members: vec![operator.parse().unwrap()],
        import_pair: None,
    });
    fixture.repo.set_iam_policy("org", policy).await.unwrap();
    fixture.app = app(
        fixture.store.clone(),
        fixture.repo.clone(),
        fixture.tokens.clone(),
        None,
        None,
        Some(repo.clone()),
        false,
    );
    let token = cv_token::mint(
        fixture.key.as_ref(),
        &Claims::new(ISSUER, operator, AUDIENCE),
        TokenType::Access,
    )
    .unwrap();
    let response = fixture
        .request(
            Method::POST,
            "/v1/org/nodes/compute-one:cordon",
            Some(&token),
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(repo.get(COMPUTE_A).await.unwrap().unwrap().alive);
    assert_eq!(placements().await, [COMPUTE_B]);

    clock.advance(Duration::from_secs(10));
    clients[1]
        .renew(transport::request(
            Session { generation: 1 },
            COMPUTE_B,
            CONTROL,
            transport::RPC_TIMEOUT,
        ))
        .await
        .unwrap();
    clock.advance(Duration::from_secs(5));
    let expired = repo.get(COMPUTE_A).await.unwrap().unwrap();
    assert!(!expired.alive && expired.inventory.is_none());
    assert_eq!(expired.record.operator.labels["pool"], "initial");
    assert_eq!(placements().await, [COMPUTE_B]);
    clock.advance(Duration::from_secs(10));
    assert!(placements().await.is_empty());
    assert!(repo.record(COMPUTE_B).await.unwrap().agent.is_some());

    assert!(matches!(
        repo.delete(COMPUTE_B, assignments[2].assignment_id()).await,
        Err(RegistryError::IssuerNotFenced)
    ));
    assert!(repo.get(COMPUTE_B).await.unwrap().is_some());
    fence.0.store(true, Ordering::SeqCst);
    repo.delete(COMPUTE_B, assignments[2].assignment_id())
        .await
        .unwrap();
    init_system(fixture.store, None, Some(&issuer), Some(&bootstrap))
        .await
        .unwrap();
    assert!(!repo.record(COMPUTE_A).await.unwrap().operator.schedulable);
    assert!(repo.get(COMPUTE_B).await.unwrap().is_none());
    server.abort();
}

#[tokio::test]
#[ignore = "Controller: requires TCP loopback sockets disabled in the workspace sandbox"]
async fn controller_probes_nvme_takeover_version() {
    use cv_control::storage::fabric::{CommandTransport, StorageDelegations};
    use cv_registry::{AgentFields, RegistrationRequest};
    use cv_storage::{
        fabric::{
            decode, nvme_takeover_version_mismatch, wire, StorageCommand, NVME_TAKEOVER_VERSION,
        },
        lifecycle::LifecycleTransport,
        model::NodeBoot,
    };
    use tokio::net::TcpListener;
    use tonic::{metadata::AsciiMetadataValue, Status};

    struct ProbeNode {
        boot: NodeBoot,
        older_version: Arc<AtomicBool>,
    }

    #[tonic::async_trait]
    impl wire::node_storage_server::NodeStorage for ProbeNode {
        async fn check_nvme_takeover(
            &self,
            request: tonic::Request<wire::CheckNvmeTakeoverRequest>,
        ) -> Result<tonic::Response<wire::CheckNvmeTakeoverReply>, Status> {
            let peer = transport::BoundPeer::from_request(&request, &self.boot.node_id)?;
            peer.require_kind(CredentialKind::Command)?;
            assert_eq!(peer.node_id(), CONTROL);
            assert!(peer.bearer_token().is_some());
            let recipient: NodeBoot = decode(&request.get_ref().recipient)?;
            assert_eq!(recipient, self.boot);
            let version =
                NVME_TAKEOVER_VERSION - u32::from(self.older_version.load(Ordering::SeqCst));
            if request.get_ref().version != version {
                return Err(nvme_takeover_version_mismatch());
            }
            Ok(tonic::Response::new(wire::CheckNvmeTakeoverReply {}))
        }

        async fn execute(
            &self,
            _: tonic::Request<wire::ExecuteRequest>,
        ) -> Result<tonic::Response<wire::ExecuteReply>, Status> {
            unreachable!("the probe must not execute storage commands")
        }

        async fn validate_drbd(
            &self,
            _: tonic::Request<wire::ValidateDrbdRequest>,
        ) -> Result<tonic::Response<wire::ValidateDrbdReply>, Status> {
            unreachable!("the probe must not validate DRBD")
        }
    }

    struct NoDelegation;

    #[tonic::async_trait]
    impl StorageDelegations for NoDelegation {
        async fn execute(&self, _: &StorageCommand, _: Uuid) -> Result<AsciiMetadataValue, Status> {
            unreachable!("the probe requires no storage delegation")
        }
    }

    let fixture = Fixture::memory();
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let assignments = assignments();
    let [control, compute, _] = &assignments;
    let fabric = Ca::new(root, "fabric-ca");
    let command = Ca::new(root, "command-ca");
    let instance = Uuid::new_v4();
    let registry_tls = fabric.leaf(
        root,
        "registry",
        control,
        CredentialKind::Node,
        "registry",
        Uuid::new_v4(),
    );
    let command_tls = command.leaf(
        root,
        "command",
        control,
        CredentialKind::Command,
        "control",
        instance,
    );
    let node_tls = fabric.leaf(
        root,
        "compute",
        compute,
        CredentialKind::Node,
        "node-agent",
        Uuid::new_v4(),
    );
    let settings = service_settings(&registry_tls, &command, control, instance);
    let bootstrap = serde_json::from_value::<bootstrap::Settings>(deployment(&assignments))
        .unwrap()
        .validate(None, Some((REGION, CONTROL)), Some(&settings))
        .unwrap();
    let issuer = Arc::new(
        ServiceTokens::new(
            settings,
            ISSUER.into(),
            fixture.key,
            fixture.store.clone(),
            [(REGION.into(), fixture.store.clone())].into(),
        )
        .unwrap(),
    );
    init_system(fixture.store.clone(), None, Some(&issuer), Some(&bootstrap))
        .await
        .unwrap();
    let key = cv_tls::load_cert_resolver(&command_tls.cert, &command_tls.key)
        .unwrap()
        .resolve(&[], &[])
        .unwrap();
    let tokens = ServiceTokenManager::new(
        issuer.issuer_keys().unwrap(),
        Arc::new(issuer.in_process_exchange(fabric.roots.clone())),
        CONTROL.into(),
        Arc::new(ServiceCredential::new((*key).clone()).unwrap()),
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let registry = Arc::new(RegistryRepo::new(fixture.store, REGION).unwrap());
    let boot = NodeBoot {
        node_id: compute.node_id().into(),
        boot_id: Uuid::new_v4(),
    };
    let mut inventory: Inventory =
        serde_json::from_slice(&inventory_at(Some("192.0.2.11"))).unwrap();
    inventory.boot_id = Some(boot.boot_id);
    registry
        .register(
            compute,
            &RegistrationRequest {
                expected_generation: 0,
                request_id: Uuid::new_v4(),
                agent: AgentFields {
                    fabric_address: listener.local_addr().unwrap().to_string(),
                    version: "test".into(),
                },
                inventory,
            },
        )
        .await
        .unwrap();
    let tls = transport::server_tls(
        cv_tls::load_cert_resolver(&node_tls.cert, &node_tls.key).unwrap(),
        command.roots,
    )
    .unwrap();
    let older_version = Arc::new(AtomicBool::new(false));
    let server = tokio::spawn(
        Server::builder()
            .add_service(wire::node_storage_server::NodeStorageServer::new(
                ProbeNode {
                    boot: boot.clone(),
                    older_version: older_version.clone(),
                },
            ))
            .serve_with_incoming(transport::incoming(listener, tls)),
    );
    let transport = CommandTransport::new(
        CONTROL.into(),
        registry,
        fabric.roots,
        Arc::new(tokens),
        Arc::new(NoDelegation),
    )
    .unwrap();

    transport.check_nvme_takeover(&boot).await.unwrap();
    older_version.store(true, Ordering::SeqCst);
    let error = transport.check_nvme_takeover(&boot).await.unwrap_err();
    assert!(wire::StorageFailureReason::NvmeTakeoverVersionMismatch.matches(&error));
    server.abort();
}

#[tokio::test]
#[ignore = "Controller: requires a TCP loopback listener for the first Raft voter"]
async fn first_control_raft_genesis_seeds_once() {
    let assignments = assignments();
    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new(dir.path(), "meta-ca");
    let files = ca.leaf(
        dir.path(),
        "peer",
        &assignments[0],
        CredentialKind::MetaPeer,
        "meta-peer",
        Uuid::new_v4(),
    );
    let config: MetaConfig = serde_json::from_value(json!({
        "node_id": 1,
        "listen": "127.0.0.1:0",
        "data_dir": dir.path().join("raft"),
        "initial_members": {"1": CONTROL},
        "cluster_token": "first-control-test",
        "peers": {"1": {"addr": "localhost:1234", "node_id": CONTROL}},
        "peer_identities": [CONTROL],
        "peer_assignments": { CONTROL: assignments[0].assignment_id().to_string() },
        "rpc_timeout_ms": 30000,
        "tls": TlsPaths { ca: ca.pem, cert: files.cert, key: files.key }
    }))
    .unwrap();
    let service_ca = Ca::new(dir.path(), "registry-ca");
    let command = Ca::new(dir.path(), "command-ca");
    let control = &assignments[0];
    let registry = service_ca.leaf(
        dir.path(),
        "registry",
        control,
        CredentialKind::Node,
        "registry",
        Uuid::new_v4(),
    );
    let instance = Uuid::new_v4();
    let config_service = || service_settings(&registry, &command, control, instance);
    let fixture = Fixture::memory();
    let settings = serde_json::from_value::<bootstrap::Settings>(deployment(&assignments))
        .unwrap()
        .validate(
            Some(&config),
            Some((REGION, CONTROL)),
            Some(&config_service()),
        )
        .unwrap();
    for attempt in 0..2 {
        let raft = RaftStore::start(config.clone()).await.unwrap();
        let local: Arc<dyn MetaStore> = Arc::new(raft.leader_local());
        timeout(Duration::from_secs(60), async {
            loop {
                if raft.is_local_leader() {
                    match local.get(b"nodes/").await {
                        Ok(_) => break,
                        Err(MetaError::NotLeader { .. } | MetaError::Unavailable(_)) => {}
                        Err(error) => panic!("Raft readiness read failed: {error}"),
                    }
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("first Raft voter did not become ready");
        let issuer = ServiceTokens::new(
            config_service(),
            ISSUER.into(),
            fixture.key.clone(),
            local.clone(),
            [(REGION.into(), local.clone())].into(),
        )
        .unwrap();
        init_system(local.clone(), Some(&raft), Some(&issuer), Some(&settings))
            .await
            .unwrap();
        let repo = RegistryRepo::new(local, REGION).unwrap();
        assert_eq!(repo.list().await.unwrap().len(), 3);
        assert_eq!(
            repo.record(CONTROL).await.unwrap().operator.schedulable,
            attempt == 0
        );
        repo.cordon(CONTROL).await.unwrap();
        drop(repo);
        drop(issuer);
        raft.shutdown().await.unwrap();
    }
}
