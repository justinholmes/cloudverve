use std::{future::Future, io, sync::Arc, time::Duration};

use cv_fabric::{
    node::{node_client::NodeClient, DescribeRequest, PingRequest},
    transport::{self, MAX_MESSAGE_BYTES, RPC_TIMEOUT},
    ClientTls,
};
use cv_meta::{ManualClock, MemStore, MetaStore};
use cv_node_inventory::{Cpu, Inventory, Memory, MAX_INVENTORY_BYTES};
use cv_registry::{
    service::{
        rpc::{
            registry_client::RegistryClient, InventoryReport, ObserveRequest, RegisterRequest,
            Session,
        },
        RegistryService,
    },
    AssignmentRevocations, DrainState, NodeAssignment, OperatorFields, RegistryRepo, Role,
};
use hyper_util::rt::TokioIo;
use rcgen::{
    Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
};
use rustls::{pki_types::ServerName, sign::SingleCertAndKey, RootCertStore};
use tokio::{
    io::{duplex, DuplexStream},
    sync::{mpsc, watch},
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::{server::TlsStream, TlsAcceptor, TlsConnector};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{
    transport::{Channel, Endpoint, Server},
    Code,
};
use tower::service_fn;
use uuid::Uuid;

use crate::{
    agent::{Agent, Snapshot},
    clients::RegistryClients,
    command::{CommandAuthority, Commands},
    config::{CommandGrant, CommandMethod},
};

const CONTROL: &str = "control-a";
const NODE: &str = "node-a";
const REGION: &str = "region-a";
const ZONE: &str = "zone-a";
const ADDRESS: &str = "127.0.0.1:8443";
const MAX_WAIT: Duration = Duration::from_secs(3);

struct Ca {
    issuer: Issuer<'static, KeyPair>,
    cert: Certificate,
}

impl Ca {
    fn new() -> Self {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        Self {
            issuer: Issuer::new(params, key),
            cert,
        }
    }

    fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.cert.der().clone()).unwrap();
        roots
    }

    fn leaf(&self, node: &str) -> Arc<SingleCertAndKey> {
        self.credential(node, cv_fabric::CredentialKind::Node)
    }

    fn credential(&self, node: &str, kind: cv_fabric::CredentialKind) -> Arc<SingleCertAndKey> {
        self.credential_for_assignment(node, kind, None)
    }

    fn credential_for_assignment(
        &self,
        node: &str,
        kind: cv_fabric::CredentialKind,
        assignment_id: Option<Uuid>,
    ) -> Arc<SingleCertAndKey> {
        let mut params = CertificateParams::new(vec![node.into(), kind.san().into()]).unwrap();
        params.distinguished_name.push(DnType::CommonName, node);
        if let Some(id) = assignment_id {
            params
                .distinguished_name
                .push(DnType::CustomDnType(vec![2, 5, 4, 5]), id.to_string());
        }
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(
            &key.serialize_der().try_into().unwrap(),
        )
        .unwrap();
        Arc::new(rustls::sign::CertifiedKey::new(vec![cert.der().clone()], key).into())
    }
}

type Incoming = ReceiverStream<io::Result<TlsStream<DuplexStream>>>;

struct Fabric {
    tls: TlsAcceptor,
    connections: mpsc::Sender<io::Result<TlsStream<DuplexStream>>>,
    task: JoinHandle<()>,
}

impl Fabric {
    fn start(
        tls: Arc<rustls::ServerConfig>,
        serve: impl FnOnce(Incoming) -> JoinHandle<()>,
    ) -> Self {
        let (connections, incoming) = mpsc::channel(8);
        let incoming = ReceiverStream::new(incoming);
        Self {
            tls: tls.into(),
            connections,
            task: serve(incoming),
        }
    }

    fn channel(&self, tls: ClientTls, expected: &str) -> Channel {
        let (tls, server, connections) = (
            TlsConnector::from(tls.for_node(expected).unwrap()),
            self.tls.clone(),
            self.connections.clone(),
        );
        let expected = ServerName::try_from(expected.to_owned()).unwrap();
        Endpoint::from_static("http://test.invalid").connect_with_connector_lazy(service_fn(
            move |_| {
                let (tls, server, connections, expected) = (
                    tls.clone(),
                    server.clone(),
                    connections.clone(),
                    expected.clone(),
                );
                async move {
                    let (client_io, server_io) = duplex(64 * 1024);
                    let (client, server) = tokio::try_join!(
                        tls.connect(expected, client_io),
                        server.accept(server_io),
                    )?;
                    connections
                        .send(Ok(server))
                        .await
                        .map_err(io::Error::other)?;
                    Ok::<_, io::Error>(TokioIo::new(client))
                }
            },
        ))
    }
}

impl Drop for Fabric {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Fixture {
    ca: Ca,
    clock: ManualClock,
    store: Arc<MemStore>,
    repo: Arc<RegistryRepo<MemStore>>,
    fabric: Fabric,
}

impl Fixture {
    async fn new() -> Self {
        let ca = Ca::new();
        let clock = ManualClock::new();
        let store = Arc::new(MemStore::with_clock(clock.clone()));
        let repo = Arc::new(RegistryRepo::new(store.clone(), REGION).unwrap());
        for (node_id, role) in [(CONTROL, Role::Control), (NODE, Role::Compute)] {
            repo.admit(
                &assignment(node_id),
                OperatorFields {
                    zone: ZONE.into(),
                    roles: vec![role],
                    labels: Default::default(),
                    schedulable: true,
                    underlay: None,
                    drain: DrainState::None,
                },
            )
            .await
            .unwrap();
        }
        let tls = transport::server_tls(ca.leaf(CONTROL), ca.roots()).unwrap();
        let rpc = RegistryService::new(CONTROL.into(), repo.clone())
            .unwrap()
            .into_rpc();
        let fabric = Fabric::start(tls, |incoming| {
            tokio::spawn(async move {
                Server::builder()
                    .add_service(rpc)
                    .serve_with_incoming(incoming)
                    .await
                    .unwrap();
            })
        });
        Self {
            ca,
            clock,
            store,
            repo,
            fabric,
        }
    }

    fn registry(&self, sender: &str, expected: &str) -> RegistryClient<Channel> {
        let tls = ClientTls::new(self.ca.roots(), self.ca.leaf(sender), vec![b"h2".to_vec()]);
        RegistryClient::new(self.fabric.channel(tls, expected))
            .max_decoding_message_size(MAX_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_MESSAGE_BYTES)
    }

    fn agent(&self, clients: RegistryClients) -> RunningAgent {
        let (roles, _) = watch::channel(vec![Role::Compute]);
        let (registered, active) = watch::channel(None);
        let (latest, inventory) = watch::channel(Some(Snapshot {
            roles: vec![Role::Compute],
            bytes: inventory_bytes(),
        }));
        let agent = Agent {
            region: REGION.into(),
            zone: ZONE.into(),
            address: ADDRESS.into(),
            renew_every: Duration::from_secs(5),
            clients,
        };
        let task = tokio::spawn(agent.run(roles, inventory, registered));
        RunningAgent {
            task,
            active,
            latest,
        }
    }
}

struct RunningAgent {
    task: JoinHandle<Result<(), tonic::Status>>,
    active: watch::Receiver<Option<u64>>,
    latest: watch::Sender<Option<Snapshot>>,
}

impl RunningAgent {
    async fn registered(&mut self, generation: u64) {
        within(self.active.wait_for(|value| *value == Some(generation)))
            .await
            .unwrap();
    }

    async fn stop(self) {
        self.task.abort();
        assert!(self.task.await.unwrap_err().is_cancelled());
    }
}

fn assignment(node: &str) -> NodeAssignment {
    NodeAssignment::legacy(REGION, node).unwrap()
}

fn inventory_bytes() -> Vec<u8> {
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
        block_devices: vec![],
        network_interfaces: vec![],
        kernel_version: "test".into(),
        components: Default::default(),
        network: None,
        storage: None,
    }
    .to_json()
    .unwrap()
}

fn registration(expected_generation: u64) -> RegisterRequest {
    RegisterRequest {
        expected_generation,
        request_id: Uuid::new_v4().to_string(),
        fabric_address: ADDRESS.into(),
        version: "test".into(),
        inventory_json: inventory_bytes(),
    }
}

fn report<T>(body: T) -> tonic::Request<T> {
    transport::request(body, NODE, CONTROL, RPC_TIMEOUT)
}

async fn within<T>(future: impl Future<Output = T>) -> T {
    timeout(MAX_WAIT, future).await.expect("test timeout")
}

#[tokio::test]
async fn registry_binds_sender_recipient_and_retirement_to_the_tls_peer() {
    let fixture = Fixture::new().await;
    let mut registry = fixture.registry(NODE, CONTROL);
    for (sender, target) in [(CONTROL, CONTROL), (NODE, NODE)] {
        let request = transport::request(registration(0), sender, target, RPC_TIMEOUT);
        assert_eq!(
            registry.register(request).await.unwrap_err().code(),
            Code::PermissionDenied
        );
    }
    assert_eq!(
        registry
            .register(report(registration(0)))
            .await
            .unwrap()
            .into_inner()
            .generation,
        1
    );
    assert!(fixture.repo.record(CONTROL).await.unwrap().agent.is_none());
    fixture
        .registry(NODE, CONTROL)
        .renew(report(Session { generation: 1 }))
        .await
        .unwrap();
    fixture
        .repo
        .delete(NODE, assignment(NODE).assignment_id())
        .await
        .unwrap();
    assert!(
        AssignmentRevocations::is_revoked(fixture.store.as_ref(), &assignment(NODE))
            .await
            .unwrap()
    );
    assert_eq!(
        registry
            .renew(report(Session { generation: 1 }))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        registry
            .register(report(registration(1)))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert!(fixture.repo.get(NODE).await.unwrap().is_none());
}

#[tokio::test]
async fn registry_enforces_inventory_and_rpc_limits() {
    let fixture = Fixture::new().await;
    let mut registry = fixture.registry(NODE, CONTROL);
    registry.register(report(registration(0))).await.unwrap();
    let initial = fixture.repo.get(NODE).await.unwrap().unwrap();
    let report_inventory = |size| {
        report(InventoryReport {
            generation: 1,
            inventory_json: vec![b'a'; size],
        })
    };
    assert_eq!(
        registry
            .publish_inventory(report_inventory(MAX_INVENTORY_BYTES + 1))
            .await
            .unwrap_err()
            .code(),
        Code::ResourceExhausted
    );
    // Give this client a larger send limit so the server rejects the wire message.
    let mut registry = fixture
        .registry(NODE, CONTROL)
        .max_encoding_message_size(MAX_MESSAGE_BYTES * 2);
    assert_eq!(
        registry
            .publish_inventory(report_inventory(MAX_MESSAGE_BYTES + 1))
            .await
            .unwrap_err()
            .code(),
        Code::OutOfRange
    );
    assert_eq!(fixture.repo.get(NODE).await.unwrap().unwrap(), initial);
}

#[tokio::test]
async fn agent_fails_over_and_restarts_before_and_after_expiry() {
    let fixture = Fixture::new().await;
    let wrong = fixture.registry(NODE, "wrong-controller");
    let good = fixture.registry(NODE, CONTROL);
    let clients = RegistryClients::from_clients(
        NODE,
        vec![
            ("wrong-controller".into(), wrong),
            (CONTROL.into(), good.clone()),
        ],
    );

    let mut first = fixture.agent(clients.clone());
    first.registered(1).await;
    let first_alive = fixture
        .store
        .get(b"nodes/node-a/alive")
        .await
        .unwrap()
        .unwrap();
    first.stop().await;
    fixture.clock.advance(Duration::from_secs(10));

    let mut second = fixture.agent(clients.clone());
    second.registered(2).await;
    let replaced = fixture
        .store
        .get(b"nodes/node-a/alive")
        .await
        .unwrap()
        .unwrap();
    let inventory = fixture
        .store
        .get(b"nodes/node-a/inventory")
        .await
        .unwrap()
        .unwrap();
    assert_ne!(replaced.lease, first_alive.lease);
    assert_eq!(replaced.lease, inventory.lease);
    assert_eq!(replaced.mod_revision, inventory.mod_revision);
    assert_eq!(
        good.clone()
            .publish_inventory(report(InventoryReport {
                generation: 1,
                inventory_json: inventory_bytes()
            }))
            .await
            .unwrap_err()
            .code(),
        Code::Aborted
    );
    fixture.clock.advance(Duration::from_secs(5));
    assert!(fixture.repo.get(NODE).await.unwrap().unwrap().alive);
    second.stop().await;

    fixture.clock.advance(Duration::from_secs(15));
    assert!(!fixture.repo.get(NODE).await.unwrap().unwrap().alive);
    let mut third = fixture.agent(clients);
    third.registered(3).await;
    assert!(fixture.repo.get(NODE).await.unwrap().unwrap().alive);
    third.stop().await;
}

#[tokio::test]
async fn agent_publishes_changed_inventory_and_refreshes_it_after_thirty_seconds() {
    use futures::StreamExt;

    let fixture = Fixture::new().await;
    let registry = fixture.registry(NODE, CONTROL);
    let clients = RegistryClients::from_clients(NODE, vec![(CONTROL.into(), registry)]);
    let mut agent = fixture.agent(clients);
    agent.registered(1).await;
    let key = b"nodes/node-a/inventory";
    let initial = fixture.store.get(key).await.unwrap().unwrap();
    let mut events = fixture
        .store
        .watch(key, initial.mod_revision + 1)
        .await
        .unwrap();
    let mut inventory: Inventory = serde_json::from_slice(&initial.value).unwrap();
    inventory.kernel_version = "new-kernel-version".into();
    agent.latest.send_replace(Some(Snapshot {
        roles: vec![Role::Compute],
        bytes: inventory.to_json().unwrap(),
    }));
    let changed = within(events.next()).await.unwrap().unwrap();
    assert_eq!(
        fixture.repo.get(NODE).await.unwrap().unwrap().inventory,
        Some(inventory)
    );
    assert_eq!(
        fixture.store.get(key).await.unwrap().unwrap().mod_revision,
        changed.revision
    );

    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(30)).await;
    let refreshed = within(events.next()).await.unwrap().unwrap();
    assert!(refreshed.revision > changed.revision);
    assert_eq!(
        fixture.store.get(key).await.unwrap().unwrap().lease,
        initial.lease
    );
    agent.stop().await;
}

#[tokio::test]
async fn command_authority_and_role_are_checked_on_an_open_stream() {
    let fixture = Fixture::new().await;
    let mut registry = fixture.registry(NODE, CONTROL);
    registry.register(report(registration(0))).await.unwrap();
    let (_, generation) = watch::channel(Some(1));

    let command_ca = Ca::new();
    let describe_ca = Ca::new();
    let temp = tempfile::tempdir().unwrap();
    let ca_pem = temp.path().join("command-ca.pem");
    std::fs::write(&ca_pem, command_ca.cert.pem()).unwrap();
    let describe_ca_pem = temp.path().join("describe-ca.pem");
    std::fs::write(&describe_ca_pem, describe_ca.cert.pem()).unwrap();
    let (authority, roots) = CommandAuthority::load(
        vec![
            CommandGrant {
                node_id: CONTROL.into(),
                ca_pem,
                methods: vec![CommandMethod::Ping, CommandMethod::PingStream],
            },
            CommandGrant {
                node_id: CONTROL.into(),
                ca_pem: describe_ca_pem,
                methods: vec![CommandMethod::Describe],
            },
        ],
        &fixture.ca.roots(),
    )
    .unwrap();
    let tls = transport::server_tls(fixture.ca.leaf(NODE), roots).unwrap();
    let clients = RegistryClients::from_clients(NODE, vec![(CONTROL.into(), registry)]);
    let commands = Commands::new(NODE, authority, clients, generation).into_rpc();
    let fabric = Fabric::start(tls, |incoming| {
        tokio::spawn(async move {
            Server::builder()
                .add_service(commands)
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        })
    });
    let client = |issuer: &Ca, kind| {
        let tls = ClientTls::new(
            fixture.ca.roots(),
            issuer.credential(CONTROL, kind),
            vec![b"h2".to_vec()],
        );
        NodeClient::new(fabric.channel(tls, NODE))
    };
    let ping = || transport::request(PingRequest {}, CONTROL, NODE, RPC_TIMEOUT);
    assert_eq!(
        client(&fixture.ca, cv_fabric::CredentialKind::Node)
            .ping(ping())
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        client(&fixture.ca, cv_fabric::CredentialKind::Command)
            .ping(ping())
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied,
    );
    let describe = || transport::request(DescribeRequest {}, CONTROL, NODE, RPC_TIMEOUT);
    let description = client(&describe_ca, cv_fabric::CredentialKind::Command)
        .describe(describe())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(description.node_id, NODE);
    assert_eq!(description.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(description.roles, ["compute"]);

    let mut client = client(&command_ca, cv_fabric::CredentialKind::Command);
    client.ping(ping()).await.unwrap();
    assert_eq!(
        client.describe(describe()).await.unwrap_err().code(),
        Code::PermissionDenied
    );

    let (send, requests) = mpsc::channel(2);
    send.send(PingRequest {}).await.unwrap();
    let request = transport::request(ReceiverStream::new(requests), CONTROL, NODE, RPC_TIMEOUT);
    let mut replies = client.ping_stream(request).await.unwrap().into_inner();
    assert!(within(replies.message()).await.unwrap().is_some());
    fixture
        .repo
        .set_roles(CONTROL, vec![Role::Compute])
        .await
        .unwrap();
    send.send(PingRequest {}).await.unwrap();
    assert_eq!(
        within(replies.message()).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    assert_eq!(
        client.ping(ping()).await.unwrap_err().code(),
        Code::PermissionDenied
    );

    let mut operator = fixture.repo.record(CONTROL).await.unwrap().operator;
    operator.roles = vec![Role::Control];
    fixture
        .repo
        .delete(CONTROL, assignment(CONTROL).assignment_id())
        .await
        .unwrap();
    let replacement = Uuid::new_v4();
    fixture
        .repo
        .admit(
            &NodeAssignment::new(REGION, CONTROL, replacement).unwrap(),
            operator,
        )
        .await
        .unwrap();
    assert_eq!(
        client.ping(ping()).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    let tls = ClientTls::new(
        fixture.ca.roots(),
        command_ca.credential_for_assignment(
            CONTROL,
            cv_fabric::CredentialKind::Command,
            Some(replacement),
        ),
        vec![b"h2".to_vec()],
    );
    let mut client = NodeClient::new(fabric.channel(tls, NODE));
    client.ping(ping()).await.unwrap();
    fixture
        .repo
        .delete(NODE, assignment(NODE).assignment_id())
        .await
        .unwrap();
    assert_eq!(
        client.ping(ping()).await.unwrap_err().code(),
        Code::PermissionDenied
    );
}

#[tokio::test]
async fn registry_deadline_is_required() {
    let fixture = Fixture::new().await;
    let mut registry = fixture.registry(NODE, CONTROL);
    let mut request = report(ObserveRequest {});
    request.metadata_mut().remove("grpc-timeout");
    assert_eq!(
        registry.observe(request).await.unwrap_err().code(),
        Code::InvalidArgument
    );
}

mod network;
