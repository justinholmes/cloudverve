use std::{
    future::Future,
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use cv_fabric::{
    node::{node_client::NodeClient, DescribeRequest, PingRequest},
    service::{
        certificate_thumbprint, IssuerKeys, PublishedKeys, ServiceAuthError, ServiceCa,
        ServiceChannel, ServiceCredential, ServiceTokenManager, ServiceTrust, ServiceVerifier,
        TokenExchange,
    },
    transport::{self, MAX_MESSAGE_BYTES, RPC_TIMEOUT},
    ClientTls, CredentialKind, ServerBinding,
};
use cv_iam::{
    Binding, ComponentKind, IamRepo, InstanceSpec, Principal, ServiceResource, SystemBootstrap,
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
use cv_token::{Claims, SigningKey, SigningKeyProvider, TokenType, VerificationKey};
use hyper_util::rt::TokioIo;
use rcgen::{
    Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
};
use rustls::{
    pki_types::ServerName,
    sign::{CertifiedKey, SingleCertAndKey},
    RootCertStore,
};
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
use tower::{service_fn, Service};
use uuid::Uuid;

use crate::{
    agent::{Agent, Snapshot},
    clients::{OpenClient, RegistryClients},
    command::{CommandAuthorizer, Commands},
};

pub(crate) const CONTROL: &str = "control-a";
pub(crate) const NODE: &str = "node-a";
const REGION: &str = "region-a";
const ZONE: &str = "zone-a";
const ADDRESS: &str = "127.0.0.1:8443";
const ISSUER: &str = "https://issuer.example.internal";
const DESCRIBER: &str = "control-describe";
const DENIED: &str = "control-denied";
const STORAGE_WORKER: &str = "storage-worker-a";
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

    fn leaf(&self, node: &str, component: &str) -> Arc<SingleCertAndKey> {
        Arc::new(
            self.credential(
                node,
                CredentialKind::Node,
                component,
                assignment(node).assignment_id(),
            )
            .into(),
        )
    }

    fn credential(
        &self,
        node: &str,
        kind: CredentialKind,
        component: &str,
        assignment_id: Uuid,
    ) -> CertifiedKey {
        let mut params = CertificateParams::new(vec![node.into(), kind.san().into()]).unwrap();
        params.distinguished_name.push(DnType::CommonName, node);
        params
            .distinguished_name
            .push(DnType::OrganizationalUnitName, component);
        params.distinguished_name.push(
            DnType::CustomDnType(vec![2, 5, 4, 5]),
            assignment_id.to_string(),
        );
        params.distinguished_name.push(
            DnType::CustomDnType(vec![0, 9, 2342, 19200300, 100, 1, 1]),
            Uuid::new_v4().to_string(),
        );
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
        CertifiedKey::new(vec![cert.der().clone()], key)
    }

    fn trust(&self, component: ComponentKind) -> ServiceCa {
        ServiceCa {
            region: REGION.into(),
            component,
            certificate: self.cert.der().clone(),
        }
    }

    fn thumbprint(&self) -> String {
        certificate_thumbprint(self.cert.der().as_ref())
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
    async fn service_channel(
        &self,
        manager: &Arc<ServiceTokenManager>,
        resource: ServiceResource,
        ca: &Ca,
        node: &str,
        component: &str,
    ) -> Result<ServiceChannel, ServiceAuthError> {
        let acceptor = self.tls.clone();
        let connections = self.connections.clone();
        manager
            .bind_with_connector(
                resource,
                transport::FabricEndpoint {
                    address: ADDRESS.into(),
                    node_id: node.into(),
                },
                ca.roots(),
                CredentialKind::Node,
                ServerBinding {
                    component: component.into(),
                    assignment_id: assignment(node).assignment_id().to_string(),
                },
                move || {
                    let acceptor = acceptor.clone();
                    let connections = connections.clone();
                    async move {
                        let (client, server) = duplex(64 * 1024);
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
    }
}

impl Drop for Fabric {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct TestKey(SigningKey);

impl SigningKeyProvider for TestKey {
    fn current(&self) -> cv_token::Result<SigningKey> {
        Ok(self.0.clone())
    }
    fn verification_keys(&self) -> cv_token::Result<Vec<VerificationKey>> {
        Ok(vec![self.0.verification_key().clone()])
    }
}

struct Exchange {
    iam: IamRepo<MemStore>,
    trust: Arc<ServiceTrust>,
    signing: Arc<TestKey>,
}

#[tonic::async_trait]
impl TokenExchange for Exchange {
    async fn exchange(
        &self,
        client: &str,
        resource: ServiceResource,
        credential: &ServiceCredential,
    ) -> Result<String, ServiceAuthError> {
        let leaf = credential.leaf();
        let peer =
            cv_fabric::PeerIdentity::from_leaf(leaf).ok_or(ServiceAuthError::InvalidCredentials)?;
        let identity = self
            .trust
            .identify(leaf, peer.kind())
            .ok_or(ServiceAuthError::InvalidCredentials)?;
        let principal = self
            .iam
            .authenticate_system_instance(client, &identity, resource, ISSUER)
            .await
            .map_err(|_| ServiceAuthError::InvalidCredentials)?;
        let claims = Claims::certificate_bound(
            ISSUER,
            &principal,
            resource,
            &identity.node_id,
            leaf.as_ref(),
        )
        .map_err(|_| ServiceAuthError::Unavailable)?;
        cv_token::mint(self.signing.as_ref(), &claims, TokenType::Access)
            .map_err(|_| ServiceAuthError::Unavailable)
    }
}

pub(crate) struct Fixture {
    ca: Ca,
    command_ca: Ca,
    describe_ca: Ca,
    denied_ca: Ca,
    storage_ca: Ca,
    clock: ManualClock,
    store: Arc<MemStore>,
    repo: Arc<RegistryRepo<MemStore>>,
    fabric: Fabric,
    keys: Arc<IssuerKeys>,
    exchange: Arc<Exchange>,
    admin: Principal,
    agent_manager: Arc<ServiceTokenManager>,
}

impl Fixture {
    pub(crate) async fn new() -> Self {
        Self::with_legacy_renewal(false).await
    }

    async fn with_legacy_renewal(require_registration: bool) -> Self {
        let ca = Ca::new();
        let command_ca = Ca::new();
        let describe_ca = Ca::new();
        let denied_ca = Ca::new();
        let storage_ca = Ca::new();
        let trust = Arc::new(
            ServiceTrust::new([
                ca.trust(ComponentKind::NodeAgent),
                command_ca.trust(ComponentKind::Control),
                describe_ca.trust(ComponentKind::Control),
                denied_ca.trust(ComponentKind::Control),
                storage_ca.trust(ComponentKind::StorageWorker),
            ])
            .unwrap(),
        );
        let clock = ManualClock::new();
        let store = Arc::new(MemStore::with_clock(clock.clone()));
        let repo = Arc::new(RegistryRepo::new(store.clone(), REGION).unwrap());
        for (node_id, role) in [
            (CONTROL, Role::Control),
            (NODE, Role::Compute),
            (DESCRIBER, Role::Control),
            (DENIED, Role::Control),
            (STORAGE_WORKER, Role::Control),
        ] {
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
        let iam = IamRepo::from_shared(store.clone());
        iam.bootstrap_system_identity(
            &SystemBootstrap {
                issuer: ISSUER.into(),
                trust: trust.identities().cloned().collect(),
            },
            &[],
        )
        .await
        .unwrap();
        let plan = iam
            .plan_bootstrap_owner("admin-project", "admin", false, false)
            .await
            .unwrap();
        assert!(
            store
                .txn(plan.compares, plan.ops, vec![])
                .await
                .unwrap()
                .succeeded
        );
        let admin = iam
            .verify_access_key(&plan.result.0, &plan.result.1)
            .await
            .unwrap();
        let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let signing = Arc::new(TestKey(
            SigningKey::from_pkcs8(&key.serialize_der()).unwrap(),
        ));
        let keys = Arc::new(
            IssuerKeys::new(
                ISSUER.into(),
                Arc::new(PublishedKeys(signing.clone())),
                Duration::from_secs(30),
            )
            .unwrap(),
        );
        let exchange = Arc::new(Exchange {
            iam: iam.clone(),
            trust: trust.clone(),
            signing,
        });
        let agent_manager = register_credential(
            &exchange,
            &keys,
            &admin,
            ca.credential(
                NODE,
                CredentialKind::Node,
                "node-agent",
                assignment(NODE).assignment_id(),
            ),
            NODE,
            ServiceResource::Registry,
            "system.node-agent",
        )
        .await;
        let tls = transport::server_tls(ca.leaf(CONTROL, "registry"), ca.roots()).unwrap();
        let rpc = RegistryService::new(CONTROL.into(), repo.clone(), iam, trust, keys.clone())
            .unwrap()
            .into_rpc();
        let legacy = Arc::new(AtomicBool::new(require_registration));
        let fabric = Fabric::start(tls, |incoming| {
            tokio::spawn(async move {
                Server::builder()
                    .layer(tower::layer::layer_fn(
                        move |inner: tonic::service::Routes| {
                            let legacy = legacy.clone();
                            let mut inner = inner;
                            service_fn(
                                move |request: tonic::codegen::http::Request<tonic::body::Body>| {
                                    let requires_registration = request.uri().path()
                                        == "/cloudverve.registry.v1.Registry/Renew"
                                        && legacy.swap(false, Ordering::Relaxed);
                                    let result =
                                        (!requires_registration).then(|| inner.call(request));
                                    async move {
                                        match result {
                                            Some(result) => result.await,
                                            None => Ok(tonic::Status::failed_precondition(
                                                "re-register required",
                                            )
                                            .into_http()),
                                        }
                                    }
                                },
                            )
                        },
                    ))
                    .add_service(rpc)
                    .serve_with_incoming(incoming)
                    .await
                    .unwrap();
            })
        });
        Self {
            ca,
            command_ca,
            describe_ca,
            denied_ca,
            storage_ca,
            clock,
            store,
            repo,
            fabric,
            keys,
            exchange,
            admin,
            agent_manager,
        }
    }

    pub(crate) async fn registry(
        &self,
        _sender: &str,
        expected: &str,
    ) -> RegistryClient<ServiceChannel> {
        let channel = self
            .fabric
            .service_channel(
                &self.agent_manager,
                ServiceResource::Registry,
                &self.ca,
                expected,
                "registry",
            )
            .await
            .unwrap();
        RegistryClient::new(channel)
            .max_decoding_message_size(MAX_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_MESSAGE_BYTES)
    }

    async fn command_token(
        &self,
        ca: &Ca,
        name: &str,
        assignment: Uuid,
    ) -> Arc<ServiceTokenManager> {
        register_credential(
            &self.exchange,
            &self.keys,
            &self.admin,
            ca.credential(name, CredentialKind::Command, "control", assignment),
            &format!("control-{}", Uuid::new_v4()),
            ServiceResource::NodeAgent,
            "system.control",
        )
        .await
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

async fn register_credential(
    exchange: &Arc<Exchange>,
    keys: &Arc<IssuerKeys>,
    admin: &Principal,
    key: CertifiedKey,
    client_id: &str,
    resource: ServiceResource,
    role: &str,
) -> Arc<ServiceTokenManager> {
    let peer = cv_fabric::PeerIdentity::from_leaf(&key.cert[0]).unwrap();
    let identity = exchange.trust.identify(&key.cert[0], peer.kind()).unwrap();
    let account = exchange
        .iam
        .create_service_account("cv-system", client_id)
        .await
        .unwrap();
    let name = format!("cv-system/{client_id}");
    exchange
        .iam
        .register_system_instance(
            admin,
            InstanceSpec {
                client_id: client_id.into(),
                tls_client_auth_san_dns: identity.node_id.clone(),
                identity,
                resources: [resource].into(),
                meta_grants: vec![],
            },
            &name,
            &account.uid,
        )
        .await
        .unwrap();
    let mut policy = exchange
        .iam
        .get_iam_policy("projects/cv-system")
        .await
        .unwrap();
    let member = format!("sa:{name}#{}", account.uid).parse().unwrap();
    if let Some(binding) = policy
        .bindings
        .iter_mut()
        .find(|binding| binding.role == role)
    {
        binding.members.push(member);
    } else {
        policy.bindings.push(Binding {
            role: role.into(),
            members: vec![member],
            import_pair: None,
        });
    }
    exchange
        .iam
        .set_iam_policy("projects/cv-system", policy)
        .await
        .unwrap();
    Arc::new(
        ServiceTokenManager::new(
            keys.clone(),
            exchange.clone(),
            client_id.into(),
            Arc::new(ServiceCredential::new(key).unwrap()),
        )
        .unwrap(),
    )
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
    let mut registry = fixture.registry(NODE, CONTROL).await;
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
        .await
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
    let mut registry = fixture.registry(NODE, CONTROL).await;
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
        .await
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
    let good = fixture.registry(NODE, CONTROL).await;
    let wrong: OpenClient = Arc::new(|| {
        Box::pin(std::future::ready(Err(tonic::Status::unavailable(
            "wrong controller",
        ))))
    });
    let working = good.clone();
    let right: OpenClient = Arc::new(move || Box::pin(std::future::ready(Ok(working.clone()))));
    let clients = RegistryClients::from_openers(
        NODE,
        vec![("wrong-controller".into(), wrong), (CONTROL.into(), right)],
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
async fn agent_reregisters_on_legacy_renewal_and_keeps_serving() {
    let fixture = Fixture::with_legacy_renewal(true).await;
    let mut registry = fixture.registry(NODE, CONTROL).await;
    let clients = RegistryClients::from_clients(NODE, vec![(CONTROL.into(), registry.clone())]);
    let mut agent = fixture.agent(clients);
    agent.registered(2).await;

    let renewed = registry
        .renew(report(Session { generation: 2 }))
        .await
        .unwrap();
    assert_eq!(renewed.into_inner().generation, 2);
    assert!(fixture.repo.get(NODE).await.unwrap().unwrap().alive);
    assert!(!agent.task.is_finished());
    agent.stop().await;
}

#[tokio::test]
async fn agent_publishes_changed_inventory_and_refreshes_it_after_thirty_seconds() {
    use futures::StreamExt;

    let fixture = Fixture::new().await;
    let registry = fixture.registry(NODE, CONTROL).await;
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
    let mut registry = fixture.registry(NODE, CONTROL).await;
    registry.register(report(registration(0))).await.unwrap();
    let (_, generation) = watch::channel(Some(1));

    let trust = Arc::new(
        ServiceTrust::new([
            fixture.command_ca.trust(ComponentKind::Control),
            fixture.describe_ca.trust(ComponentKind::Control),
            fixture.denied_ca.trust(ComponentKind::Control),
        ])
        .unwrap(),
    );
    let mut roots = trust.roots().clone();
    roots.extend(fixture.ca.roots().roots);
    let tls = transport::server_tls(fixture.ca.leaf(NODE, "node-agent"), roots).unwrap();
    let clients = RegistryClients::from_clients(NODE, vec![(CONTROL.into(), registry)]);
    let (_roles, assigned) = watch::channel(vec![Role::Compute]);
    let verifier = ServiceVerifier::new(
        trust,
        fixture.keys.clone(),
        Arc::new(CommandAuthorizer {
            registry: clients,
            generation,
            methods: [
                (
                    fixture.command_ca.thumbprint(),
                    ["Ping".into(), "PingStream".into()].into(),
                ),
                (fixture.describe_ca.thumbprint(), ["Describe".into()].into()),
                (fixture.denied_ca.thumbprint(), ["Describe".into()].into()),
            ]
            .into(),
        }),
    );
    let commands = Commands::new(
        NODE,
        REGION,
        &assignment(NODE).assignment_id().to_string(),
        verifier,
        assigned,
    )
    .into_rpc();
    let fabric = Fabric::start(tls, |incoming| {
        tokio::spawn(async move {
            Server::builder()
                .add_service(commands)
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        })
    });
    let ping = || transport::request(PingRequest {}, CONTROL, NODE, RPC_TIMEOUT);
    let plain_tls = ClientTls::new(
        fixture.ca.roots(),
        fixture.ca.leaf(CONTROL, "node-agent"),
        vec![b"h2".to_vec()],
    );
    assert_eq!(
        NodeClient::new(fabric.channel(plain_tls, NODE))
            .ping(ping())
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    let denied = fixture
        .command_token(
            &fixture.denied_ca,
            DENIED,
            assignment(DENIED).assignment_id(),
        )
        .await;
    let denied = fabric
        .service_channel(
            &denied,
            ServiceResource::NodeAgent,
            &fixture.ca,
            NODE,
            "node-agent",
        )
        .await
        .unwrap();
    assert_eq!(
        NodeClient::new(denied)
            .ping(transport::request(
                PingRequest {},
                DENIED,
                NODE,
                RPC_TIMEOUT
            ))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    let describe = fixture
        .command_token(
            &fixture.describe_ca,
            DESCRIBER,
            assignment(DESCRIBER).assignment_id(),
        )
        .await;
    let describe = fabric
        .service_channel(
            &describe,
            ServiceResource::NodeAgent,
            &fixture.ca,
            NODE,
            "node-agent",
        )
        .await
        .unwrap();
    let description = NodeClient::new(describe)
        .describe(transport::request(
            DescribeRequest {},
            DESCRIBER,
            NODE,
            RPC_TIMEOUT,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(description.node_id, NODE);
    assert_eq!(description.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(description.roles, ["compute"]);

    let command = fixture
        .command_token(
            &fixture.command_ca,
            CONTROL,
            assignment(CONTROL).assignment_id(),
        )
        .await;
    let channel = fabric
        .service_channel(
            &command,
            ServiceResource::NodeAgent,
            &fixture.ca,
            NODE,
            "node-agent",
        )
        .await
        .unwrap();
    let mut client = NodeClient::new(channel);
    client.ping(ping()).await.unwrap();
    assert_eq!(
        client
            .describe(transport::request(
                DescribeRequest {},
                CONTROL,
                NODE,
                RPC_TIMEOUT
            ))
            .await
            .unwrap_err()
            .code(),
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
    let command = fixture
        .command_token(&fixture.command_ca, CONTROL, replacement)
        .await;
    let channel = fabric
        .service_channel(
            &command,
            ServiceResource::NodeAgent,
            &fixture.ca,
            NODE,
            "node-agent",
        )
        .await
        .unwrap();
    let mut client = NodeClient::new(channel);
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
    let mut registry = fixture.registry(NODE, CONTROL).await;
    let mut request = report(ObserveRequest {});
    request.metadata_mut().remove("grpc-timeout");
    assert_eq!(
        registry.observe(request).await.unwrap_err().code(),
        Code::InvalidArgument
    );
}

mod network;
mod startup;
