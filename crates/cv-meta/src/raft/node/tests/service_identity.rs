use std::sync::Mutex;

use cv_fabric::{
    service::{
        IssuerKeys, PublishedKeys, ServiceAuthError, ServiceCa, ServiceCredential,
        ServiceTokenManager, ServiceTrust, TokenExchange,
    },
    transport::FabricEndpoint,
    CredentialKind, ServerBinding,
};
use cv_iam::{
    ComponentKind, IamRepo, InstanceSpec, MetaAction, MetaGrant, Principal, ServiceResource,
    SystemBootstrap,
};
use cv_token::{Claims, SigningKey, SigningKeyProvider, TokenType, VerificationKey};
use rcgen::DnType;
use rustls::{client::ResolvesClientCert, sign::CertifiedKey};
use tonic::Code;

use crate::raft::{
    network::{service_rpc_client, ServiceClient},
    rpc::Payload,
};

use super::*;

const ISSUER: &str = "https://issuer.example.internal";
const ASSIGNMENT: &str = "d2db141e-95c2-42ba-9bc2-aca90970166b";
const INSTANCE: &str = "9d289dc1-589f-4497-9d9c-1b1042b76795";

struct Key(SigningKey);

impl SigningKeyProvider for Key {
    fn current(&self) -> cv_token::Result<SigningKey> {
        Ok(self.0.clone())
    }

    fn verification_keys(&self) -> cv_token::Result<Vec<VerificationKey>> {
        Ok(vec![self.0.verification_key().clone()])
    }
}

struct Exchange {
    iam: IamRepo<dyn MetaStore>,
    trust: Arc<ServiceTrust>,
    signer: Arc<Key>,
}

#[async_trait::async_trait]
impl TokenExchange for Exchange {
    async fn exchange(
        &self,
        client_id: &str,
        resource: ServiceResource,
        credential: &ServiceCredential,
    ) -> Result<String, ServiceAuthError> {
        let leaf = credential.leaf();
        let identity = self
            .trust
            .identify(leaf, CredentialKind::Node)
            .ok_or(ServiceAuthError::InvalidCredentials)?;
        let principal = self
            .iam
            .authenticate_system_instance(client_id, &identity, resource, ISSUER)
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
        cv_token::mint(self.signer.as_ref(), &claims, TokenType::Access)
            .map_err(|_| ServiceAuthError::Unavailable)
    }
}

fn leaf(issuer: &Issuer<'_, KeyPair>, node: &str) -> CertifiedKey {
    client_leaf(issuer, node, ASSIGNMENT, INSTANCE)
}

fn client_leaf(
    issuer: &Issuer<'_, KeyPair>,
    node: &str,
    assignment: &str,
    instance: &str,
) -> CertifiedKey {
    let mut params =
        CertificateParams::new(vec![node.into(), cv_fabric::FABRIC_NAME.into()]).unwrap();
    params.distinguished_name.push(DnType::CommonName, node);
    params
        .distinguished_name
        .push(DnType::OrganizationalUnitName, "meta-client");
    params
        .distinguished_name
        .push(DnType::CustomDnType(vec![2, 5, 4, 5]), assignment);
    params.distinguished_name.push(
        DnType::CustomDnType(vec![0, 9, 2342, 19200300, 100, 1, 1]),
        instance,
    );
    params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ClientAuth);
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, issuer).unwrap();
    let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(
        &key.serialize_der().try_into().unwrap(),
    )
    .unwrap();
    CertifiedKey::new(vec![cert.der().clone()], key)
}

pub(super) async fn serve(
    cfg: &MetaConfig,
    raft: &MetaRaft,
    state: &RedbStateMachine,
    sender: u64,
    sender_node: &str,
) -> (ServiceClient, oneshot::Sender<()>, ServerTask) {
    let (client, stop, server, _) =
        serve_scoped(cfg, raft, state, sender, sender_node, |_| {}).await;
    (client, stop, server)
}

struct ScopedIdentity {
    store: RaftStore,
    iam: IamRepo<dyn MetaStore>,
    admin: Principal,
    service: Arc<crate::MetaServiceIdentity>,
    manager: Arc<ServiceTokenManager>,
}

async fn serve_scoped(
    cfg: &MetaConfig,
    raft: &MetaRaft,
    state: &RedbStateMachine,
    sender: u64,
    sender_node: &str,
    scope: impl FnOnce(&mut Vec<MetaGrant>),
) -> (
    ServiceClient,
    oneshot::Sender<()>,
    ServerTask,
    ScopedIdentity,
) {
    let directory = tempfile::tempdir().unwrap();
    let client_ca = Certificates::new(directory.path(), "meta-client-ca");
    let leaf = leaf(&client_ca.issuer, sender_node);
    let trust = Arc::new(
        ServiceTrust::new([ServiceCa {
            region: "region-one".into(),
            component: ComponentKind::MetaClient,
            certificate: cv_tls::load_cert_chain(&client_ca.ca).unwrap().remove(0),
        }])
        .unwrap(),
    );
    let identity = trust.identify(&leaf.cert[0], CredentialKind::Node).unwrap();
    let (_, client_tls) = tls::configs(&cfg.tls).unwrap();
    let digest = test_cluster(cfg).digest;
    let network = Network::new(
        client_tls,
        cfg.node_id,
        WAIT,
        WAIT,
        cfg.max_rpc_message_bytes,
        digest,
    );
    let protocol = Arc::new(RwLock::new(()));
    let store = RaftStore::from_node(super::super::Node {
        raft: raft.clone(),
        state: state.clone(),
        address: cfg.listen,
        rpc_timeout: WAIT,
        max_command_bytes: cfg.max_command_bytes,
        protocol: protocol.clone(),
        lease_clock: Arc::default(),
        admin: Arc::new(crate::raft::admin::Admin::new(
            network.clone(),
            cfg.admin_identities.clone(),
        )),
        services: Arc::new(crate::raft::service_identity::ServiceSlot::new(true)),
        assignment_id: raft_config::assignment("node-1"),
        cluster_digest: digest,
        network,
        stop: None,
        worker: None,
        runtime: tokio::runtime::Handle::current(),
        log: None,
    });
    let local: Arc<dyn MetaStore> = Arc::new(store.leader_local());
    let iam = IamRepo::from_shared(local.clone());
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
        local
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
        .create_service_account("cv-system", "meta-test")
        .await
        .unwrap();
    let mut meta_grants: Vec<_> = [
        MetaAction::Forward,
        MetaAction::ReadIndex,
        MetaAction::Status,
        MetaAction::AddLearner,
        MetaAction::Promote,
        MetaAction::Remove,
        MetaAction::UpdateAddress,
    ]
    .into_iter()
    .map(|action| MetaGrant {
        cluster: digest,
        sender,
        action,
        members: [1, 2, 3].into(),
        key_prefixes: [String::new()].into(),
        manage_leases: true,
        relay: false,
    })
    .collect();
    scope(&mut meta_grants);
    iam.register_system_instance(
        &admin,
        InstanceSpec {
            client_id: "meta-test".into(),
            tls_client_auth_san_dns: sender_node.into(),
            identity,
            resources: [ServiceResource::Meta].into(),
            meta_grants,
        },
        "cv-system/meta-test",
        &account.uid,
    )
    .await
    .unwrap();
    let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let signer = Arc::new(Key(SigningKey::from_pkcs8(&key.serialize_der()).unwrap()));
    let keys = Arc::new(
        IssuerKeys::new(
            ISSUER.into(),
            Arc::new(PublishedKeys(signer.clone())),
            Duration::from_secs(30),
        )
        .unwrap(),
    );
    let exchange = Arc::new(Exchange {
        iam: iam.clone(),
        trust: trust.clone(),
        signer: signer.clone(),
    });
    let manager = Arc::new(
        ServiceTokenManager::new(
            keys.clone(),
            exchange,
            "meta-test".into(),
            Arc::new(ServiceCredential::new(leaf).unwrap()),
        )
        .unwrap(),
    );
    let service = store.prepare_service_identity("region-one".into(), trust, keys, manager.clone());
    service.configure_delegation_signer(signer).unwrap();
    let (tls, _) = tls::configs_with_clients(&cfg.tls, Some(&client_ca.ca)).unwrap();
    let (io, stop, server) =
        serve_duplex_impl(cfg, raft, state, protocol, Some((service.clone(), tls)));
    let io = Mutex::new(Some(io));
    let roots = cv_tls::load_roots(&cfg.tls.ca).unwrap();
    let local_key = cv_tls::load_cert_resolver(&cfg.tls.cert, &cfg.tls.key)
        .unwrap()
        .resolve(&[], &[])
        .unwrap();
    let node = cv_fabric::PeerIdentity::from_leaf(&local_key.cert[0])
        .unwrap()
        .node_id()
        .to_owned();
    let channel = manager
        .bind_with_connector(
            ServiceResource::Meta,
            FabricEndpoint {
                address: "test.invalid:443".into(),
                node_id: node,
            },
            roots,
            CredentialKind::MetaPeer,
            ServerBinding::from_leaf(&local_key.cert[0]).unwrap(),
            move || {
                ready(
                    io.lock()
                        .unwrap()
                        .take()
                        .ok_or_else(|| io::Error::other("test connection already opened")),
                )
            },
        )
        .await
        .unwrap();
    (
        service_rpc_client(channel, cfg.max_rpc_message_bytes, digest),
        stop,
        server,
        ScopedIdentity {
            store,
            iam,
            admin,
            service,
            manager,
        },
    )
}

/// Provisions separate registered client leaves before the TCP fixtures exercise forwarding.
pub(super) struct TcpClients {
    pub ca: std::path::PathBuf,
    identities: BTreeMap<u64, CertifiedKey>,
    trust: Arc<ServiceTrust>,
    signer: Arc<Key>,
    keys: Arc<IssuerKeys>,
}

struct IssuedClient {
    signer: Arc<Key>,
    principal: Principal,
    node: String,
    client: String,
}

#[async_trait::async_trait]
impl TokenExchange for IssuedClient {
    async fn exchange(
        &self,
        client: &str,
        resource: ServiceResource,
        credential: &ServiceCredential,
    ) -> Result<String, ServiceAuthError> {
        if client != self.client || resource != ServiceResource::Meta {
            return Err(ServiceAuthError::InvalidCredentials);
        }
        let claims = Claims::certificate_bound(
            ISSUER,
            &self.principal,
            resource,
            &self.node,
            credential.leaf().as_ref(),
        )
        .map_err(|_| ServiceAuthError::Unavailable)?;
        cv_token::mint(self.signer.as_ref(), &claims, TokenType::Access)
            .map_err(|_| ServiceAuthError::Unavailable)
    }
}

impl TcpClients {
    pub(super) fn new(root: &Path, count: u64) -> Self {
        let ca = Certificates::new(root, "client-ca");
        let trust = Arc::new(
            ServiceTrust::new([ServiceCa {
                region: "region-one".into(),
                component: ComponentKind::MetaClient,
                certificate: cv_tls::load_cert_chain(&ca.ca).unwrap().remove(0),
            }])
            .unwrap(),
        );
        let identities = (1..=count)
            .map(|id| {
                let node = format!("node-{id}");
                (
                    id,
                    client_leaf(
                        &ca.issuer,
                        &node,
                        &raft_config::assignment(&format!("client-{id}")),
                        &raft_config::assignment(&format!("instance-{id}")),
                    ),
                )
            })
            .collect();
        let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let signer = Arc::new(Key(SigningKey::from_pkcs8(&key.serialize_der()).unwrap()));
        let keys = Arc::new(
            IssuerKeys::new(
                ISSUER.into(),
                Arc::new(PublishedKeys(signer.clone())),
                Duration::from_secs(30),
            )
            .unwrap(),
        );
        Self {
            ca: ca.ca,
            identities,
            trust,
            signer,
            keys,
        }
    }

    pub(super) async fn register(
        &self,
        leader: &RaftStore,
    ) -> BTreeMap<u64, Arc<ServiceTokenManager>> {
        let store = Arc::new(leader.leader_local());
        let iam = IamRepo::from_shared(store.clone());
        iam.bootstrap_system_identity(
            &SystemBootstrap {
                issuer: ISSUER.into(),
                trust: self.trust.identities().cloned().collect(),
            },
            &[],
        )
        .await
        .unwrap();
        let admin = if iam.get_service_account("cv-system/meta-1").await.is_err() {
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
            Some(
                iam.verify_access_key(&plan.result.0, &plan.result.1)
                    .await
                    .unwrap(),
            )
        } else {
            None
        };
        let mut managers = BTreeMap::new();
        for (&id, leaf) in &self.identities {
            let identity = self
                .trust
                .identify(&leaf.cert[0], CredentialKind::Node)
                .unwrap();
            let client = format!("meta-{id}");
            let node = identity.node_id.clone();
            if let Some(admin) = &admin {
                let account = iam
                    .create_service_account("cv-system", &client)
                    .await
                    .unwrap();
                iam.register_system_instance(
                    admin,
                    InstanceSpec {
                        client_id: client.clone(),
                        tls_client_auth_san_dns: node.clone(),
                        identity: identity.clone(),
                        resources: [ServiceResource::Meta].into(),
                        meta_grants: [
                            MetaAction::Forward,
                            MetaAction::ReadIndex,
                            MetaAction::Status,
                            MetaAction::AddLearner,
                            MetaAction::Promote,
                            MetaAction::Remove,
                            MetaAction::UpdateAddress,
                        ]
                        .into_iter()
                        .map(|action| MetaGrant {
                            cluster: leader.node().cluster_digest,
                            sender: id,
                            action,
                            members: (1..=100).collect(),
                            key_prefixes: [String::new()].into(),
                            manage_leases: true,
                            relay: false,
                        })
                        .collect(),
                    },
                    &format!("cv-system/{client}"),
                    &account.uid,
                )
                .await
                .unwrap();
            }
            let principal = iam
                .authenticate_system_instance(&client, &identity, ServiceResource::Meta, ISSUER)
                .await
                .unwrap();
            let exchange = Arc::new(IssuedClient {
                signer: self.signer.clone(),
                principal,
                node,
                client: client.clone(),
            });
            managers.insert(
                id,
                Arc::new(
                    ServiceTokenManager::new(
                        self.keys.clone(),
                        exchange,
                        client,
                        Arc::new(ServiceCredential::new(leaf.clone()).unwrap()),
                    )
                    .unwrap(),
                ),
            );
        }
        managers
    }

    pub(super) fn enable(&self, node: &mut RaftStore, manager: Arc<ServiceTokenManager>) {
        node.fixture_service_identity = Some(
            node.configure_service_identity(
                "region-one".into(),
                self.trust.clone(),
                self.keys.clone(),
                manager,
            )
            .unwrap(),
        );
    }

    pub(super) async fn enable_all(&self, nodes: &mut [RaftStore], leader: usize) {
        let managers = self.register(&nodes[leader]).await;
        for node in nodes {
            let manager = managers[&id(node)].clone();
            self.enable(node, manager);
        }
    }
}

#[tokio::test]
async fn grants_distinguish_actions_and_all_parts_of_forward_transactions() {
    use crate::raft::{admin::AdminRequest, rpc::ReadIndexRequest};

    let (_root, mut cfg, raft, state, _) = rpc_fixture().await;
    cfg.admin_identities.insert("node-1".into());
    bootstrap(&raft, &cfg).await;
    let (mut client, stop, server, _) = serve_scoped(&cfg, &raft, &state, 1, "node-1", |grants| {
        grants.retain_mut(|grant| match grant.action {
            MetaAction::Status => true,
            MetaAction::Forward => {
                grant.key_prefixes = ["allowed/".into()].into();
                grant.manage_leases = false;
                true
            }
            _ => false,
        });
    })
    .await;
    let status = client
        .admin(targeted(encode(&AdminRequest::Status).unwrap(), 1, 1))
        .await;
    assert!(status.is_ok());
    let denied = [
        client
            .admin(targeted(encode(&AdminRequest::Remove(1)).unwrap(), 1, 1))
            .await
            .unwrap_err(),
        client
            .read_index(targeted(ReadIndexRequest {}, 1, 1))
            .await
            .unwrap_err(),
    ];
    assert!(denied
        .iter()
        .all(|error| error.code() == tonic::Code::PermissionDenied));

    let permitted = vec![put(b"allowed/key", b"ok", None)];
    for command in [
        Command::transaction(
            vec![Compare::Missing(b"other/key".to_vec())],
            permitted.clone(),
            vec![],
        ),
        Command::transaction(
            vec![],
            vec![put(b"other/key", b"denied", None)],
            permitted.clone(),
        ),
        Command::transaction(
            vec![],
            permitted.clone(),
            vec![put(b"other/key", b"denied", None)],
        ),
        Command::transaction(
            vec![],
            vec![Op::DeletePrefix {
                prefix: b"allow".to_vec(),
            }],
            vec![],
        ),
        Command::LeaseGrant {
            id: 1,
            ttl_s: 30,
            deadline: 0,
        },
    ] {
        let error = client
            .forward(targeted(encode(&command).unwrap(), 1, 1))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::PermissionDenied, "{command}");
    }
    assert!(state.get(b"allowed/key").unwrap().is_none());
    let allowed = Command::transaction(vec![], permitted, vec![]);
    let response = client
        .forward(targeted(encode(&allowed).unwrap(), 1, 1))
        .await
        .unwrap();
    let result: WriteAttempt = crate::raft::decode(&response.into_inner().data).unwrap();
    assert!(result.unwrap().is_ok());
    finish_server(stop, server).await;
}

#[tokio::test]
async fn relayed_forward_requires_the_exact_command_and_recipient_signed_by_the_issuer() {
    let (_root, cfg, raft, state, _) = rpc_fixture().await;
    bootstrap(&raft, &cfg).await;
    let (mut client, stop, server, identity) =
        serve_scoped(&cfg, &raft, &state, 1, "node-1", |grants| {
            let mut relay = grants
                .iter()
                .find(|grant| grant.action == MetaAction::Forward)
                .unwrap()
                .clone();
            relay.relay = true;
            grants.push(relay);
        })
        .await;
    let command = Command::Put {
        key: b"relay/allowed".to_vec(),
        value: b"allowed".to_vec(),
        lease: None,
    };
    let tampered = Command::Put {
        key: b"relay/other".to_vec(),
        value: b"denied".to_vec(),
        lease: None,
    };
    let recipient = raft_config::assignment("node-1");
    let proof = identity
        .service
        .sign_forward(1, recipient, &command, &identity.manager, false)
        .await
        .unwrap()
        .unwrap();
    let wrong_recipient = identity
        .service
        .sign_forward(
            1,
            raft_config::assignment("node-2"),
            &command,
            &identity.manager,
            false,
        )
        .await
        .unwrap()
        .unwrap();
    let request = |command: &Command, proof: &str| {
        let mut request = targeted(encode(command).unwrap(), 1, 1);
        request
            .metadata_mut()
            .insert("cv-delegation", proof.parse().unwrap());
        request
    };
    for bad in [
        request(&tampered, &proof),
        request(&command, &wrong_recipient),
    ] {
        assert_eq!(
            client.forward(bad).await.unwrap_err().code(),
            tonic::Code::PermissionDenied
        );
    }
    let response = client.forward(request(&command, &proof)).await.unwrap();
    let result: WriteAttempt = crate::raft::decode(&response.into_inner().data).unwrap();
    assert!(result.unwrap().is_ok());
    assert!(state.get(b"relay/other").unwrap().is_none());
    finish_server(stop, server).await;
}

#[tokio::test]
async fn forward_rechecks_decoded_effects_against_the_request_origin() {
    let (_root, cfg, raft, state, _) = rpc_fixture().await;
    bootstrap(&raft, &cfg).await;
    let (mut client, stop, server, identity) =
        serve_scoped(&cfg, &raft, &state, 1, "node-1", |grants| {
            let mut relay = grants
                .iter()
                .find(|grant| grant.action == MetaAction::Forward)
                .unwrap()
                .clone();
            relay.relay = true;
            grants.push(relay);
        })
        .await;
    let permission = "projects:projects.create";
    let allowed = b"/iam/projects/allowed-project";
    let unrelated = b"/iam/service-accounts/allowed-project/admin";
    let valid_op = put(
        allowed,
        br#"{"id":"allowed-project","name":"projects/allowed-project"}"#,
        None,
    );
    let identity = &identity;
    let send = |command| async move {
        let proof = cv_iam::with_forward_origin(identity.admin.clone(), async {
            let (granted, _) = identity
                .iam
                .authorize(
                    &identity.admin,
                    cv_iam::ResourceName::parse("org").unwrap(),
                    &[permission],
                    cv_iam::AuthorizationContext::None,
                )
                .await
                .unwrap();
            assert!(granted.contains(permission));
            identity
                .service
                .sign_forward(
                    1,
                    raft_config::assignment("node-1"),
                    &command,
                    &identity.manager,
                    false,
                )
                .await
                .unwrap()
                .unwrap()
        })
        .await;
        let mut request = targeted(encode(&command).unwrap(), 1, 1);
        request
            .metadata_mut()
            .insert("cv-delegation", proof.parse().unwrap());
        request
    };
    for command in [
        Command::transaction(vec![], vec![put(unrelated, b"bad", None)], vec![]),
        Command::transaction(
            vec![Compare::Missing(unrelated.to_vec())],
            vec![valid_op.clone()],
            vec![],
        ),
        Command::transaction(
            vec![],
            vec![valid_op.clone()],
            vec![put(unrelated, b"bad", None)],
        ),
        Command::transaction(
            vec![],
            vec![Op::DeletePrefix {
                prefix: b"/iam/projects/".to_vec(),
            }],
            vec![],
        ),
        Command::LeaseGrant {
            id: 5,
            ttl_s: 30,
            deadline: 0,
        },
    ] {
        let request = send(command).await;
        assert_eq!(
            client.forward(request).await.unwrap_err().code(),
            Code::PermissionDenied
        );
    }
    assert!(state.get(allowed).unwrap().is_none());
    let request = send(Command::transaction(vec![], vec![valid_op], vec![])).await;
    let response = client.forward(request).await.unwrap().into_inner();
    let result: WriteAttempt = crate::raft::decode(&response.data).unwrap();
    assert!(result.unwrap().is_ok());
    assert!(state.get(allowed).unwrap().is_some());
    assert!(state.get(unrelated).unwrap().is_none());
    finish_server(stop, server).await;
}

#[tokio::test]
async fn delegated_kms_version_update_rejects_another_tenants_backing() {
    let (_root, cfg, raft, state, _) = rpc_fixture().await;
    bootstrap(&raft, &cfg).await;
    let (mut client, stop, server, identity) =
        serve_scoped(&cfg, &raft, &state, 1, "node-1", |grants| {
            let mut relay = grants[0].clone();
            relay.relay = true;
            grants.push(relay);
        })
        .await;
    let alice = identity
        .iam
        .create_service_account("admin-project", "alice")
        .await
        .unwrap();
    let (key, secret) = identity.iam.create_access_key(&alice.id()).await.unwrap();
    let alice = identity.iam.verify_access_key(&key, &secret).await.unwrap();
    let project = "projects/admin-project";
    let mut policy = identity.iam.get_iam_policy(project).await.unwrap();
    policy.bindings.push(cv_iam::Binding {
        role: "kms.admin".into(),
        members: [alice.member().clone()].into(),
        import_pair: None,
    });
    identity.iam.set_iam_policy(project, policy).await.unwrap();

    let tenant_a = format!("{project}/regions/r/kms/key-rings/ring/keys/key");
    let tenant_b = "projects/tenant-b/regions/r/kms/key-rings/ring/keys/key";
    let a = format!("/kms/versions/{tenant_a}/{:020}", 1).into_bytes();
    let b = format!("/kms/versions/{tenant_b}/{:020}", 1).into_bytes();
    let version = format!("{tenant_a}/versions/1");
    let a_backing = "cv-kms-2711992e-3895-4efa-9fd3-249da628fda8";
    let b_backing = "cv-kms-507fea3b-c604-4556-a6b4-a5bfbed12b91";
    let record = |name: &str, state: &str, backing: &str| {
        serde_json::to_vec(&serde_json::json!({
            "version": {"name": name, "state": state, "restore_until": null},
            "backing": backing
        }))
        .unwrap()
    };
    let local = identity.store.leader_local();
    local
        .put(a.clone(), record(&version, "Enabled", a_backing), None)
        .await
        .unwrap();
    local
        .put(
            b.clone(),
            record(&format!("{tenant_b}/versions/1"), "Enabled", b_backing),
            None,
        )
        .await
        .unwrap();
    let before_a = state.get(&a).unwrap();
    let before_b = state.get(&b).unwrap();

    let identity = &identity;
    let send = |backing| {
        let command = Command::transaction(
            vec![],
            vec![put(&a, &record(&version, "Disabled", backing), None)],
            vec![],
        );
        let alice = alice.clone();
        let version = &version;
        async move {
            let proof = cv_iam::with_forward_origin(alice.clone(), async {
                let permission = "kms:versions.update";
                let (grants, _) = identity
                    .iam
                    .authorize(
                        &alice,
                        cv_iam::ResourceName::parse(version).unwrap(),
                        &[permission],
                        cv_iam::AuthorizationContext::None,
                    )
                    .await
                    .unwrap();
                assert!(grants.contains(permission));
                identity
                    .service
                    .sign_forward(
                        1,
                        raft_config::assignment("node-1"),
                        &command,
                        &identity.manager,
                        false,
                    )
                    .await
                    .unwrap()
                    .unwrap()
            })
            .await;
            let mut request = targeted(encode(&command).unwrap(), 1, 1);
            request
                .metadata_mut()
                .insert("cv-delegation", proof.parse().unwrap());
            request
        }
    };
    assert_eq!(
        client
            .forward(send(b_backing).await)
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(state.get(&a).unwrap(), before_a);
    assert_eq!(state.get(&b).unwrap(), before_b);

    let response = client
        .forward(send(a_backing).await)
        .await
        .unwrap()
        .into_inner();
    let result: WriteAttempt = crate::raft::decode(&response.data).unwrap();
    assert!(result.unwrap().is_ok());
    assert_eq!(
        state.get(&a).unwrap().unwrap().value,
        record(&version, "Disabled", a_backing)
    );
    finish_server(stop, server).await;
}

#[tokio::test]
async fn preparation_does_not_publish_service_identity_or_open_component_views() {
    let (_root, cfg, raft, state, _) = rpc_fixture().await;
    bootstrap(&raft, &cfg).await;
    let (_, stop, server, identity) = serve_scoped(&cfg, &raft, &state, 1, "node-1", |_| {}).await;
    let component = identity
        .store
        .component_client(
            &identity.service,
            identity.manager,
            std::path::PathBuf::from("not-installed.pem"),
            std::path::PathBuf::from("not-installed.key"),
        )
        .unwrap();
    // Configuring the first client or staging a component view is insufficient
    // to publish the RPC verifier. Failure can drop both staged handles safely.
    assert!(identity.store.node().services.get().is_err());
    assert!(matches!(
        identity.store.verify_client_member("unregistered-registry"),
        Err(MetaError::PermissionDenied(_))
    ));
    assert!(matches!(
        component.get(b"key").await,
        Err(MetaError::Unavailable(_))
    ));
    assert!(matches!(
        component.put(b"key".to_vec(), vec![], None).await,
        Err(MetaError::Unavailable(_))
    ));
    drop(component);
    assert!(identity.store.node().services.get().is_err());
    identity
        .store
        .enable_service_identity(&identity.service)
        .unwrap();
    assert!(identity.store.node().services.get().is_ok());
    identity.store.disable_service_identity();
    assert!(identity.store.node().services.get().is_err());
    assert!(matches!(
        identity.store.get(b"key").await,
        Err(MetaError::Unavailable(_))
    ));
    assert!(matches!(
        identity.store.put(b"key".to_vec(), vec![], None).await,
        Err(MetaError::Unavailable(_))
    ));
    finish_server(stop, server).await;
}

#[tokio::test]
async fn forward_rejects_excessive_nesting_before_checking_the_forward_grant() {
    let (_root, cfg, raft, state, _) = rpc_fixture().await;
    bootstrap(&raft, &cfg).await;
    let (mut client, stop, server, _) = serve_scoped(&cfg, &raft, &state, 1, "node-1", |grants| {
        grants.retain(|grant| grant.action == MetaAction::ReadIndex);
    })
    .await;
    // Postcard Txn, one comparison, All with one child repeated, a leaf
    // Exists("x"), then two empty branches. Build bytes without recursing in
    // the test's own serializer or dropping a deeply nested Rust value.
    let mut nested = vec![0, 1];
    nested.extend([5, 1].repeat(32_768));
    nested.extend([0, 1, b'x', 0, 0]);
    let error = client
        .forward(targeted(Payload { data: nested }, 1, 1))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::InvalidArgument);

    let too_many = Command::transaction(
        vec![
            Compare::All(vec![Compare::Exists(b"x".to_vec()); 3000]),
            Compare::All(vec![Compare::Exists(b"y".to_vec()); 3000]),
        ],
        vec![],
        vec![],
    );
    let error = client
        .forward(targeted(encode(&too_many).unwrap(), 1, 1))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::InvalidArgument);

    let envelope = postcard::to_stdvec(&crate::command::AUTHORIZED_COMMAND_TAG).unwrap();
    let response = client
        .forward(targeted(
            Payload {
                data: envelope.repeat(32_768),
            },
            1,
            1,
        ))
        .await
        .unwrap()
        .into_inner();
    let failure: WriteAttempt = crate::raft::decode(&response.data).unwrap();
    assert!(matches!(failure, Ok(Err(MetaError::InvalidArgument(_)))));

    let response = client
        .forward(targeted(
            Payload {
                data: vec![0; cfg.max_command_bytes + 1],
            },
            1,
            1,
        ))
        .await
        .unwrap()
        .into_inner();
    let failure: WriteAttempt = crate::raft::decode(&response.data).unwrap();
    assert!(matches!(failure, Ok(Err(MetaError::TooLarge))));
    finish_server(stop, server).await;
}
