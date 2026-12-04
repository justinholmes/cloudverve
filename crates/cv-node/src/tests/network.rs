use std::{
    any::Any,
    sync::atomic::{AtomicBool, Ordering},
};

use cv_fabric::{
    network as pb,
    node::compute_network_client::ComputeNetworkClient,
    service::{
        AuthorizationDecision, CommandQuery, IssuerKeys, JwksSource, RegistryCommandDecision,
        RpcTarget, ServiceAuthError, ServiceAuthorizer, ServiceCa, ServiceCaller, ServiceGrant,
        ServiceMethod, ServiceTrust, ServiceVerifier,
    },
    CredentialKind,
};
use cv_iam::{ComponentKind, Principal, Provenance, ServiceResource};
use cv_net::{
    host::{HostKernel, HostNetwork, KernelState, ProjectIntent},
    kernel::NetError,
    model::AttachmentKey,
};
use cv_node::network::{command_intent_digest, CommitAuthority, NetworkCommands};
use cv_token::{Claims, SigningKey, SigningKeyProvider, TokenType, VerificationKey};
use tokio::time::Instant;

use super::*;

struct Keys(SigningKey);

impl SigningKeyProvider for Keys {
    fn current(&self) -> cv_token::Result<SigningKey> {
        Ok(self.0.clone())
    }

    fn verification_keys(&self) -> cv_token::Result<Vec<VerificationKey>> {
        Ok(vec![self.0.verification_key().clone()])
    }
}

#[tonic::async_trait]
impl JwksSource for Keys {
    async fn fetch(&self) -> Result<Vec<VerificationKey>, ServiceAuthError> {
        Ok(self.verification_keys().unwrap())
    }
}

struct Grant {
    allowed: AtomicBool,
    revoke_at_commit: AtomicBool,
    store: Arc<MemStore>,
}

const COMMIT_FENCE: &[u8] = b"network-fixture/commit-fence";

#[tonic::async_trait]
impl ServiceAuthorizer for Grant {
    async fn authorize(
        &self,
        caller: &ServiceCaller,
        method: ServiceMethod,
        target: RpcTarget<'_>,
        _: &(dyn Any + Sync),
    ) -> Result<AuthorizationDecision, ServiceAuthError> {
        let ServiceGrant::Iam(permission) = method.grant else {
            return Err(ServiceAuthError::Denied);
        };
        if method.rpc != "EnsureProjectNetwork"
            || permission.as_str() != "system:commands.ensure-project-network"
            || !self.allowed.load(Ordering::SeqCst)
        {
            return Err(ServiceAuthError::Denied);
        }
        let query = CommandQuery::for_call(caller, method, target)?.unwrap();
        // Let the request's deadline govern the call, including journal syncs.
        let valid_until = Instant::now() + RPC_TIMEOUT;
        let revision = self
            .store
            .get(COMMIT_FENCE)
            .await
            .unwrap()
            .map_or(0, |entry| entry.mod_revision);
        Ok(
            AuthorizationDecision::allow_until(valid_until, vec![])?.with_registry_command(
                RegistryCommandDecision {
                    query,
                    allowed: true,
                    valid_until,
                    revision: 1,
                    compares: vec![cv_meta::Compare::ModRevision(
                        COMMIT_FENCE.to_vec(),
                        revision,
                    )],
                },
            ),
        )
    }
}

#[tonic::async_trait]
impl CommitAuthority for Grant {
    async fn check(
        &self,
        _: &CommandQuery,
        _: u64,
        evidence: &cv_fabric::service::AuthorizedService,
    ) -> Result<(), tonic::Status> {
        if self.revoke_at_commit.swap(false, Ordering::SeqCst) {
            self.store
                .put(COMMIT_FENCE.to_vec(), vec![1], None)
                .await
                .unwrap();
        }
        if self.allowed.load(Ordering::SeqCst)
            && self
                .store
                .txn(evidence.compares().to_vec(), vec![], vec![])
                .await
                .unwrap()
                .succeeded
        {
            Ok(())
        } else {
            Err(ServiceAuthError::Denied.into())
        }
    }
}

#[derive(Default)]
struct Host(KernelState);

impl HostKernel for Host {
    fn boot_id(&self) -> Result<String, NetError> {
        Ok("boot-one".into())
    }
    fn install_base(&mut self, _: &[(String, u32)]) -> Result<(), NetError> {
        Ok(())
    }
    fn quarantine(&mut self, _: &str, _: u32) -> Result<(), NetError> {
        self.0 = KernelState::default();
        Ok(())
    }
    fn withdraw(&mut self, intent: &ProjectIntent<'_>) -> Result<(), NetError> {
        self.reconcile(intent)
    }

    fn reconcile(&mut self, intent: &ProjectIntent<'_>) -> Result<(), NetError> {
        self.0.path_ready = intent.topology.is_some();
        self.0.local_ready = self.0.path_ready;
        Ok(())
    }
    fn inspect(&self, _: &ProjectIntent<'_>) -> Result<KernelState, NetError> {
        Ok(self.0.clone())
    }
    fn withdrawn(&self, _: &str, _: u32, _: AttachmentKey) -> Result<bool, NetError> {
        Ok(true)
    }
}

fn service_leaf(
    ca: &Ca,
    node: &str,
    kind: CredentialKind,
    component: &str,
) -> rustls::sign::CertifiedKey {
    let mut params = CertificateParams::new(vec![node.into(), kind.san().into()]).unwrap();
    params.distinguished_name.push(DnType::CommonName, node);
    params
        .distinguished_name
        .push(DnType::OrganizationalUnitName, component);
    params.distinguished_name.push(
        DnType::CustomDnType(vec![2, 5, 4, 5]),
        assignment(node).assignment_id().to_string(),
    );
    params.distinguished_name.push(
        DnType::CustomDnType(vec![0, 9, 2342, 19200300, 100, 1, 1]),
        Uuid::from_u128(if node == CONTROL { 31 } else { 32 }).to_string(),
    );
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, &ca.issuer).unwrap();
    let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(
        &key.serialize_der().try_into().unwrap(),
    )
    .unwrap();
    rustls::sign::CertifiedKey::new(vec![cert.der().clone()], key)
}

fn ensure(key: &str, generation: u64, revision: u64, mtu: u32) -> pb::EnsureProjectNetworkCommand {
    let session = pb::NodeSession {
        node: NODE.into(),
        generation,
    };
    let intent = pb::ProjectSnapshot {
        project: "example-project".into(),
        target: Some(session.clone()),
        vni: 77,
        revision,
        mtu,
        metadata_ip: u32::from("169.254.169.254".parse::<std::net::Ipv4Addr>().unwrap()),
        endpoints: vec![pb::Endpoint {
            session: Some(session.clone()),
            ip: u32::from("192.0.2.10".parse::<std::net::Ipv4Addr>().unwrap()),
            gateway_mac: vec![2, 0, 0, 0, 0, 1],
        }],
        ..Default::default()
    };
    pb::EnsureProjectNetworkCommand {
        idempotency_key: key.into(),
        target: Some(session),
        intent_digest: command_intent_digest(&intent).to_vec(),
        intent: Some(intent),
    }
}

// The duplex test exercises the actual deadline checks with a virtual clock.
// Tokio keeps the clock paused while the journals sync in blocking tasks.
#[tokio::test(start_paused = true)]
async fn network_commands_deny_unauthorized_foreign_and_stale_assignments() {
    const ISSUER: &str = "https://issuer.example.internal";
    const EXPIRE_ON_RECEIPT: &str = "test-expire-on-receipt";
    let fixture = Fixture::new().await;
    fixture
        .repo
        .register(
            &assignment(NODE),
            &cv_registry::RegistrationRequest {
                expected_generation: 0,
                request_id: Uuid::new_v4(),
                agent: cv_registry::AgentFields {
                    fabric_address: ADDRESS.into(),
                    version: "test".into(),
                },
                inventory: serde_json::from_slice(&inventory_bytes()).unwrap(),
            },
        )
        .await
        .unwrap();
    let registry = RegistryClients::from_clients(
        NODE,
        vec![(CONTROL.into(), fixture.registry(NODE, CONTROL))],
    );
    let dir = tempfile::tempdir().unwrap();
    let command_ca = Ca::new();
    let ca_path = dir.path().join("command-ca.pem");
    std::fs::write(&ca_path, command_ca.cert.pem()).unwrap();
    let (authority, roots) = CommandAuthority::load(
        vec![CommandGrant {
            node_id: CONTROL.into(),
            ca_pem: ca_path,
            methods: vec![
                CommandMethod::EnsureProjectNetwork,
                CommandMethod::DescribeProjectNetwork,
            ],
        }],
        &fixture.ca.roots(),
    )
    .unwrap();
    let signing = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let signing = Arc::new(Keys(
        SigningKey::from_pkcs8(&signing.serialize_der()).unwrap(),
    ));
    let granting = Arc::new(Grant {
        allowed: AtomicBool::new(false),
        revoke_at_commit: AtomicBool::new(false),
        store: fixture.store.clone(),
    });
    let trust = ServiceTrust::new([ServiceCa {
        region: REGION.into(),
        component: ComponentKind::Control,
        certificate: command_ca.cert.der().clone(),
    }])
    .unwrap();
    let issuer = IssuerKeys::new(ISSUER.into(), signing.clone(), Duration::from_secs(30)).unwrap();
    let verifier = ServiceVerifier::new(Arc::new(trust), Arc::new(issuer), granting.clone());
    let host = HostNetwork::open(NODE, dir.path(), Box::<Host>::default()).unwrap();
    let commands = NetworkCommands::new(
        host,
        dir.path(),
        16,
        verifier,
        granting.clone(),
        REGION.into(),
        assignment(NODE).assignment_id().to_string(),
    )
    .unwrap();
    let (_generation, active) = watch::channel(Some(1));
    let service = Commands::new(NODE, authority, registry, active)
        .with_network(commands)
        .into_network_rpc();
    let service = tonic::service::interceptor::InterceptedService::new(
        service,
        |mut request: tonic::Request<()>| {
            if request.metadata_mut().remove(EXPIRE_ON_RECEIPT).is_some() {
                request.set_timeout(Duration::ZERO);
            }
            Ok(request)
        },
    );
    let tls = transport::server_tls(fixture.ca.leaf(NODE), roots).unwrap();
    let fabric = Fabric::start(tls, |incoming| {
        tokio::spawn(async move {
            Server::builder()
                .add_service(service)
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        })
    });
    let leaf = service_leaf(&command_ca, CONTROL, CredentialKind::Command, "control");
    let principal = Principal::new(
        format!("sa:cv-system/controller#{}", Uuid::from_u128(32))
            .parse()
            .unwrap(),
        vec![],
        Provenance::Native,
    )
    .unwrap()
    .with_credential_epoch(1);
    let mint = |audience| {
        let claims =
            Claims::certificate_bound(ISSUER, &principal, audience, CONTROL, leaf.cert[0].as_ref())
                .unwrap();
        cv_token::mint(signing.as_ref(), &claims, TokenType::Access).unwrap()
    };
    let token = mint(ServiceResource::NodeAgent);
    let foreign_token = mint(ServiceResource::Registry);
    let tls = ClientTls::new(
        fixture.ca.roots(),
        Arc::new(SingleCertAndKey::from(leaf)),
        vec![b"h2".to_vec()],
    );
    let mut client = ComputeNetworkClient::new(fabric.channel(tls, NODE));
    let request = |body, target, budget, token: &str| {
        let mut request = transport::request(body, CONTROL, target, budget);
        request
            .metadata_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
        request
    };
    let initial = ensure("initial", 1, 10, 1450);
    assert_eq!(
        client
            .ensure_project_network(request(initial.clone(), NODE, RPC_TIMEOUT, &token))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    granting.allowed.store(true, Ordering::SeqCst);
    assert_eq!(
        client
            .ensure_project_network(request(initial.clone(), NODE, RPC_TIMEOUT, &foreign_token))
            .await
            .unwrap_err()
            .code(),
        Code::Unauthenticated
    );
    assert_eq!(
        client
            .ensure_project_network(request(initial.clone(), CONTROL, RPC_TIMEOUT, &token))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        client
            .ensure_project_network(request(
                ensure("stale", 2, 10, 1450),
                NODE,
                RPC_TIMEOUT,
                &token
            ))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    // Exercise the zero command budget independent of transport cancellation.
    let mut expired = request(initial.clone(), NODE, RPC_TIMEOUT, &token);
    expired
        .metadata_mut()
        .insert(EXPIRE_ON_RECEIPT, "1".parse().unwrap());
    assert_eq!(
        client
            .ensure_project_network(expired)
            .await
            .unwrap_err()
            .code(),
        Code::DeadlineExceeded
    );
    assert!(
        client
            .ensure_project_network(request(initial.clone(), NODE, RPC_TIMEOUT, &token))
            .await
            .unwrap()
            .into_inner()
            .path_ready
    );
    assert_eq!(
        client
            .ensure_project_network(request(
                ensure("initial", 1, 10, 1451),
                NODE,
                RPC_TIMEOUT,
                &token
            ))
            .await
            .unwrap_err()
            .code(),
        Code::AlreadyExists
    );
    client
        .ensure_project_network(request(
            ensure("next", 1, 11, 1450),
            NODE,
            RPC_TIMEOUT,
            &token,
        ))
        .await
        .unwrap();
    assert_eq!(
        client
            .ensure_project_network(request(initial, NODE, RPC_TIMEOUT, &token))
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );

    assert_eq!(
        client
            .ensure_project_network(request(
                ensure("reject-stale", 1, 9, 1450),
                NODE,
                RPC_TIMEOUT,
                &token
            ))
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition,
    );
    let journal: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("network-commands.json")).unwrap())
            .unwrap();
    let rejected = journal
        .as_array()
        .unwrap()
        .iter()
        .find(|record| record[0][1] == "reject-stale")
        .unwrap();
    assert_eq!(
        rejected[1]["outcome"]["failed"]["code"],
        Code::FailedPrecondition as i32
    );

    let before = std::fs::read(dir.path().join("network.json")).unwrap();
    granting.revoke_at_commit.store(true, Ordering::SeqCst);
    assert_eq!(
        client
            .ensure_project_network(request(
                ensure("fenced", 1, 12, 1450),
                NODE,
                RPC_TIMEOUT,
                &token
            ))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied,
    );
    assert_eq!(
        std::fs::read(dir.path().join("network.json")).unwrap(),
        before
    );

    fixture
        .repo
        .set_roles(CONTROL, vec![Role::Storage])
        .await
        .unwrap();
    assert_eq!(
        client
            .ensure_project_network(request(
                ensure("next", 1, 11, 1450),
                NODE,
                RPC_TIMEOUT,
                &token
            ))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
}

#[tokio::test]
async fn registry_command_decision_binds_token_agent_method_and_commit_fences() {
    use cv_iam::{IamRepo, InstanceSpec, Member, SystemBootstrap, SystemControlSeed};
    use cv_registry::service::{
        command_fence_digest, rpc::CommandAuthorization, CommandAuthorizationService,
    };

    const ISSUER: &str = "https://issuer.example.internal";
    let fixture = Fixture::new().await;
    fixture
        .repo
        .register(
            &assignment(NODE),
            &cv_registry::RegistrationRequest {
                expected_generation: 0,
                request_id: Uuid::new_v4(),
                agent: cv_registry::AgentFields {
                    fabric_address: ADDRESS.into(),
                    version: "test".into(),
                },
                inventory: serde_json::from_slice(&inventory_bytes()).unwrap(),
            },
        )
        .await
        .unwrap();
    let command_ca = Ca::new();
    let agent_ca = Ca::new();
    let trust = Arc::new(
        ServiceTrust::new([
            ServiceCa {
                region: REGION.into(),
                component: ComponentKind::Control,
                certificate: command_ca.cert.der().clone(),
            },
            ServiceCa {
                region: REGION.into(),
                component: ComponentKind::NodeAgent,
                certificate: agent_ca.cert.der().clone(),
            },
        ])
        .unwrap(),
    );
    let control = service_leaf(&command_ca, CONTROL, CredentialKind::Command, "control");
    let agent = service_leaf(&agent_ca, NODE, CredentialKind::Node, "node-agent");
    let control = trust
        .identify(&control.cert[0], CredentialKind::Command)
        .unwrap();
    let agent_id = trust
        .identify(&agent.cert[0], CredentialKind::Node)
        .unwrap();
    let iam = IamRepo::from_shared(fixture.store.clone());
    iam.bootstrap_system_identity(
        &SystemBootstrap {
            issuer: ISSUER.into(),
            trust: trust.identities().cloned().collect(),
        },
        &[SystemControlSeed {
            account: "controller".into(),
            instance: InstanceSpec {
                client_id: "control-fixture".into(),
                tls_client_auth_san_dns: CONTROL.into(),
                identity: control.clone(),
                resources: [ServiceResource::NodeAgent].into(),
            },
        }],
    )
    .await
    .unwrap();
    let plan = iam
        .plan_bootstrap_owner("admin-project", "admin", false, false)
        .await
        .unwrap();
    assert!(
        fixture
            .store
            .txn(plan.compares, plan.ops, vec![])
            .await
            .unwrap()
            .succeeded
    );
    let admin = iam
        .verify_access_key(&plan.result.0, &plan.result.1)
        .await
        .unwrap();
    let account = iam
        .create_service_account("cv-system", "agent-one")
        .await
        .unwrap();
    iam.register_system_instance(
        &admin,
        InstanceSpec {
            client_id: "agent-fixture".into(),
            tls_client_auth_san_dns: NODE.into(),
            identity: agent_id.clone(),
            resources: [ServiceResource::Registry].into(),
        },
        "cv-system/agent-one",
        &account.uid,
    )
    .await
    .unwrap();
    let agent_principal = iam
        .authenticate_system_assignment(&agent_id, ServiceResource::Registry, ISSUER)
        .await
        .unwrap()
        .0;
    let mut policy = iam.get_iam_policy("projects/cv-system").await.unwrap();
    policy.bindings.push(cv_iam::Binding {
        role: "system.node-agent".into(),
        members: vec![agent_principal.member().clone()],
        import_pair: None,
    });
    iam.set_iam_policy("projects/cv-system", policy)
        .await
        .unwrap();
    let caller = iam
        .authenticate_system_assignment(&control, ServiceResource::NodeAgent, ISSUER)
        .await
        .unwrap()
        .0;
    let Member::ServiceAccount {
        account,
        uid: Some(uid),
    } = caller.member()
    else {
        panic!("control account");
    };
    let signing = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let signing = Arc::new(Keys(
        SigningKey::from_pkcs8(&signing.serialize_der()).unwrap(),
    ));
    let issuer =
        Arc::new(IssuerKeys::new(ISSUER.into(), signing.clone(), Duration::from_secs(30)).unwrap());
    let claims = Claims::certificate_bound(
        ISSUER,
        &agent_principal,
        ServiceResource::Registry,
        NODE,
        agent.cert[0].as_ref(),
    )
    .unwrap();
    let token = cv_token::mint(signing.as_ref(), &claims, TokenType::Access).unwrap();
    let service = RegistryService::new(CONTROL.into(), fixture.repo.clone())
        .unwrap()
        .with_command_authorization(CommandAuthorizationService::new(
            iam.clone(),
            issuer,
            trust,
            fixture.repo.clone(),
        ))
        .into_rpc();
    let tls = transport::server_tls(fixture.ca.leaf(CONTROL), agent_ca.roots()).unwrap();
    let fabric = Fabric::start(tls, |incoming| {
        tokio::spawn(async move {
            Server::builder()
                .add_service(service)
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        })
    });
    let client_tls = ClientTls::new(
        fixture.ca.roots(),
        Arc::new(SingleCertAndKey::from(agent)),
        vec![b"h2".to_vec()],
    );
    let mut client = RegistryClient::new(fabric.channel(client_tls, CONTROL));
    let request = |body, token: Option<&str>| {
        let mut request = transport::request(body, NODE, CONTROL, RPC_TIMEOUT);
        if let Some(token) = token {
            request
                .metadata_mut()
                .insert("authorization", format!("Bearer {token}").parse().unwrap());
        }
        request
    };
    let mut query = CommandAuthorization {
        caller_assignment_id: control.assignment_id,
        caller_principal: format!("sa:{account}"),
        caller_uid: uid.clone(),
        credential_epoch: caller.credential_epoch(),
        method: "EnsureProjectNetwork".into(),
        target_region: REGION.into(),
        target_node: NODE.into(),
        target_assignment_id: agent_id.assignment_id,
        target_generation: 1,
        expected_fences: vec![],
    };
    assert_eq!(
        client
            .authorize_command(request(query.clone(), None))
            .await
            .unwrap_err()
            .code(),
        Code::Unauthenticated
    );
    let mut foreign = query.clone();
    foreign.target_node = CONTROL.into();
    assert_eq!(
        client
            .authorize_command(request(foreign, Some(&token)))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    for method in [
        "EnsureProjectNetwork",
        "AttachVmNetwork",
        "DetachVmNetwork",
        "ApplyProjectFirewall",
        "RemoveProjectNetwork",
        "DescribeProjectNetwork",
    ] {
        let mut exact = query.clone();
        exact.method = method.into();
        let decision = client
            .authorize_command(request(exact.clone(), Some(&token)))
            .await
            .unwrap()
            .into_inner();
        assert!(decision.allowed);
        assert_eq!(decision.query, Some(exact));
    }
    let mut forbidden = query.clone();
    forbidden.method = "InvalidMethod".into();
    assert_eq!(
        client
            .authorize_command(request(forbidden, Some(&token)))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    let decision = client
        .authorize_command(request(query.clone(), Some(&token)))
        .await
        .unwrap()
        .into_inner();
    let compares =
        serde_json::from_slice::<Vec<cv_meta::Compare>>(&decision.comparisons_json).unwrap();
    query.expected_fences = command_fence_digest(&compares).unwrap().to_vec();
    client
        .authorize_command(request(query.clone(), Some(&token)))
        .await
        .unwrap();
    fixture
        .repo
        .set_roles(CONTROL, vec![Role::Control, Role::Storage])
        .await
        .unwrap();
    assert_eq!(
        client
            .authorize_command(request(query.clone(), Some(&token)))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    query.expected_fences.clear();
    client
        .authorize_command(request(query.clone(), Some(&token)))
        .await
        .unwrap();
    fixture
        .repo
        .set_roles(NODE, vec![Role::Storage])
        .await
        .unwrap();
    assert_eq!(
        client
            .authorize_command(request(query, Some(&token)))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
}
