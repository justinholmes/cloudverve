use std::{fs, net::TcpListener, os::unix::fs::PermissionsExt, time::Duration};

use cv_fabric::{
    service::{
        IssuerKeys, PublishedKeys, ServiceAuthError, ServiceCa, ServiceCredential,
        ServiceTokenManager, ServiceTrust, TokenExchange,
    },
    CredentialKind,
};
use cv_iam::{
    ComponentKind, InstanceSpec, MetaAction, MetaGrant, Principal, ServiceResource, SystemBootstrap,
};
use cv_meta::{MetaConfig, MetaError, TlsPaths};
use rustls::client::ResolvesClientCert;

use super::first_control::Ca;
use cv_registry::{DrainState, NodeAssignment, OperatorFields, RegistryRepo, Role};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use tokio::time::{interval, timeout, MissedTickBehavior};

use super::*;

struct Exchange {
    client: String,
    node: String,
    principal: Principal,
    keys: Arc<TestKey>,
}

#[async_trait::async_trait]
impl TokenExchange for Exchange {
    async fn exchange(
        &self,
        client_id: &str,
        audience: ServiceResource,
        credential: &ServiceCredential,
    ) -> Result<String, ServiceAuthError> {
        if client_id != self.client || audience != ServiceResource::Meta {
            return Err(ServiceAuthError::InvalidCredentials);
        }
        let claims = Claims::certificate_bound(
            ISSUER,
            &self.principal,
            audience,
            &self.node,
            credential.leaf().as_ref(),
        )
        .map_err(|_| ServiceAuthError::Unavailable)?;
        cv_token::mint(self.keys.as_ref(), &claims, TokenType::Access)
            .map_err(|_| ServiceAuthError::Unavailable)
    }
}

#[tokio::test]
#[ignore = "Controller: requires TCP loopback sockets for Raft ReadIndex and Forward"]
async fn node_routes_work_on_follower() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    const REGION: &str = "region-one";
    let client_ca = Ca::new(root, "meta-client-ca");
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages.push(KeyUsagePurpose::KeyCertSign);
    let ca_key = KeyPair::generate().unwrap();
    let ca_path = root.join("ca.pem");
    fs::write(&ca_path, ca.self_signed(&ca_key).unwrap().pem()).unwrap();
    let issuer = Issuer::new(ca, ca_key);

    let sockets =
        ["node-one", "node-two"].map(|name| (name, TcpListener::bind("127.0.0.1:0").unwrap()));
    let [one, two] = sockets
        .each_ref()
        .map(|(_, socket)| socket.local_addr().unwrap());
    let peers = json!({
        "1": { "addr": one.to_string(), "node_id": "node-one" },
        "2": { "addr": two.to_string(), "node_id": "node-two" },
    });
    let peer_assignments = [
        ("node-one", Uuid::new_v4().to_string()),
        ("node-two", Uuid::new_v4().to_string()),
    ]
    .into_iter()
    .collect::<std::collections::BTreeMap<_, _>>();
    let mut cluster = Vec::new();
    let mut clients = Vec::new();
    for (index, (name, socket)) in sockets.into_iter().enumerate() {
        let mut cert =
            CertificateParams::new(vec![cv_fabric::META_NAME.into(), name.into()]).unwrap();
        cert.distinguished_name.push(DnType::CommonName, name);
        cert.distinguished_name
            .push(DnType::OrganizationalUnitName, "meta-peer");
        cert.distinguished_name.push(
            DnType::CustomDnType(vec![2, 5, 4, 5]),
            peer_assignments[name].clone(),
        );
        let assignment = NodeAssignment::new(REGION, name, Uuid::new_v4()).unwrap();
        clients.push(client_ca.leaf(
            root,
            &format!("client-{name}"),
            &assignment,
            CredentialKind::Node,
            "meta-client",
            Uuid::new_v4(),
        ));
        cert.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::ServerAuth,
        ];
        cert.key_usages.push(KeyUsagePurpose::DigitalSignature);
        let key = KeyPair::generate().unwrap();
        let tls = TlsPaths {
            ca: ca_path.clone(),
            cert: root.join(format!("{name}.pem")),
            key: root.join(format!("{name}.key")),
        };
        fs::write(&tls.cert, cert.signed_by(&key, &issuer).unwrap().pem()).unwrap();
        fs::write(&tls.key, key.serialize_pem()).unwrap();
        fs::set_permissions(&tls.key, fs::Permissions::from_mode(0o600)).unwrap();
        let config: MetaConfig = serde_json::from_value(json!({
            "node_id": index + 1,
            "listen": socket.local_addr().unwrap(),
            "data_dir": root.join(name),
            "peers": peers,
            "initial_members": { "1": "node-one", "2": "node-two" },
            "cluster_token": "follower-test",
            "peer_identities": ["node-one", "node-two"],
            "peer_assignments": peer_assignments,
            "service_client_ca": client_ca.pem,
            "tls": tls,
            "rpc_timeout_ms": 30000,
        }))
        .unwrap();
        drop(socket);
        cluster.push(Arc::new(RaftStore::start(config).await.unwrap()));
    }

    let pairs = [(&cluster[0], &cluster[1]), (&cluster[1], &cluster[0])];
    let (leader, _) = timeout(Duration::from_secs(60), async {
        let mut readiness = interval(Duration::from_millis(50));
        readiness.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            readiness.tick().await;
            if let Some(pair) = pairs.into_iter().find(|(leader, follower)| {
                leader.is_local_leader() && follower.has_known_remote_leader()
            }) {
                return pair;
            }
        }
    })
    .await
    .expect("Raft leader and follower did not discover each other within 60 seconds");

    let local: Arc<dyn MetaStore> = Arc::new(leader.leader_local());
    let fixture = Fixture::new(local.clone(), 900);
    let trust = Arc::new(
        ServiceTrust::new([ServiceCa {
            region: REGION.into(),
            component: ComponentKind::MetaClient,
            certificate: cv_tls::load_cert_chain(&client_ca.pem).unwrap().remove(0),
        }])
        .unwrap(),
    );
    fixture
        .repo
        .bootstrap_system_identity(
            &SystemBootstrap {
                issuer: ISSUER.into(),
                trust: trust.identities().cloned().collect(),
            },
            &[],
        )
        .await
        .unwrap();
    let (id, secret) = fixture.bootstrap().await;
    let admin = fixture.repo.verify_access_key(&id, &secret).await.unwrap();
    let keys = Arc::new(
        IssuerKeys::new(
            ISSUER.into(),
            Arc::new(PublishedKeys(fixture.key.clone())),
            Duration::from_secs(30),
        )
        .unwrap(),
    );
    let digest = leader.cluster_digest();
    let mut identities = Vec::new();
    for (index, (files, store)) in clients.into_iter().zip(&cluster).enumerate() {
        let key = cv_tls::load_cert_resolver(&files.cert, &files.key)
            .unwrap()
            .resolve(&[], &[])
            .unwrap();
        let instance = trust.identify(&key.cert[0], CredentialKind::Node).unwrap();
        let node = instance.node_id.clone();
        let name = format!("meta-{}", index + 1);
        let account = fixture
            .repo
            .create_service_account("cv-system", &name)
            .await
            .unwrap();
        fixture
            .repo
            .register_system_instance(
                &admin,
                InstanceSpec {
                    client_id: name.clone(),
                    tls_client_auth_san_dns: node.clone(),
                    identity: instance.clone(),
                    resources: [ServiceResource::Meta].into(),
                    meta_grants: [MetaAction::Forward, MetaAction::ReadIndex]
                        .into_iter()
                        .map(|action| MetaGrant {
                            action,
                            cluster: digest,
                            sender: index as u64 + 1,
                            members: Default::default(),
                            key_prefixes: [String::new()].into(),
                            manage_leases: true,
                            relay: false,
                        })
                        .collect(),
                },
                &format!("cv-system/{name}"),
                &account.uid,
            )
            .await
            .unwrap();
        let principal = fixture
            .repo
            .authenticate_system_instance(&name, &instance, ServiceResource::Meta, ISSUER)
            .await
            .unwrap();
        let exchange = Arc::new(Exchange {
            client: name.clone(),
            node,
            principal,
            keys: fixture.key.clone(),
        });
        let manager = Arc::new(
            ServiceTokenManager::new(
                keys.clone(),
                exchange,
                name,
                Arc::new(ServiceCredential::new((*key).clone()).unwrap()),
            )
            .unwrap(),
        );
        identities.push(
            store
                .configure_service_identity(REGION.into(), trust.clone(), keys.clone(), manager)
                .unwrap(),
        );
    }
    drop(fixture);
    drop(local);
    let pairs = [(&cluster[0], &cluster[1]), (&cluster[1], &cluster[0])];
    let (leader, follower) = timeout(Duration::from_secs(60), async {
        let mut readiness = interval(Duration::from_millis(50));
        readiness.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            readiness.tick().await;
            let Some((leader, follower)) = pairs.into_iter().find(|(leader, follower)| {
                leader.is_local_leader() && follower.has_known_remote_leader()
            }) else {
                continue;
            };
            // A successful follower read confirms quorum and local application through ReadIndex.
            match follower.get(b"nodes/worker").await {
                Ok(_) if leader.is_local_leader() && follower.has_known_remote_leader() => {
                    return (leader, follower);
                }
                Ok(_) | Err(MetaError::NotLeader { .. } | MetaError::Unavailable(_)) => {}
                Err(error) => panic!("follower readiness read failed: {error}"),
            }
        }
    })
    .await
    .expect("Raft leader and caught-up follower did not become ready within 60 seconds");
    assert!(leader.is_local_leader());
    assert!(!follower.is_local_leader());
    assert!(follower.leader_local().get(b"nodes/worker").await.is_err());

    {
        const NODE: &str = "worker";
        let mut fixture = Fixture::new(follower.clone(), 900);
        let member = "user:operator@example.internal";
        let mut policy = fixture.repo.get_iam_policy("org").await.unwrap();
        policy.bindings.push(Binding {
            role: "org.node-admin".into(),
            members: vec![member.parse().unwrap()],
            import_pair: None,
        });
        fixture.repo.set_iam_policy("org", policy).await.unwrap();
        let token = cv_token::mint(
            fixture.key.as_ref(),
            &Claims::new(ISSUER, member, AUDIENCE),
            TokenType::Access,
        )
        .unwrap();
        fixture.app = app(
            fixture.store.clone(),
            fixture.repo.clone(),
            fixture.tokens.clone(),
            None,
            None,
            Some(Arc::new(
                RegistryRepo::new(fixture.store.clone(), REGION).unwrap(),
            )),
            false,
        );

        let registry = RegistryRepo::new(leader.clone(), REGION).unwrap();
        let assignment_id = Uuid::new_v4();
        let assignment = NodeAssignment::new(REGION, NODE, assignment_id).unwrap();
        registry
            .admit(
                &assignment,
                OperatorFields {
                    zone: "zone-one".into(),
                    roles: vec![Role::Compute],
                    labels: Default::default(),
                    schedulable: true,
                    underlay: None,
                    drain: DrainState::None,
                },
            )
            .await
            .unwrap();

        let node = "/v1/org/nodes/worker";
        let get = fixture.request(Method::GET, node, Some(&token), None).await;
        assert_eq!(get.status(), StatusCode::OK);
        assert_eq!(
            json_body(get).await["record"]["assignment"]["assignment_id"],
            assignment_id.to_string()
        );
        let list = fixture
            .request(Method::GET, "/v1/org/nodes", Some(&token), None)
            .await;
        assert_eq!(list.status(), StatusCode::OK);
        assert_eq!(
            json_body(list).await["nodes"][0]["record"]["assignment"]["assignment_id"],
            assignment_id.to_string()
        );
        let delete = fixture
            .request(
                Method::DELETE,
                &format!("{node}?assignment_id={assignment_id}"),
                Some(&token),
                None,
            )
            .await;
        assert_eq!(delete.status(), StatusCode::NO_CONTENT);
        assert!(registry.get(NODE).await.unwrap().is_none());
        assert!(registry.is_assignment_retired(assignment_id).await.unwrap());
        assert_eq!(
            fixture
                .request(Method::GET, node, Some(&token), None)
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
    }

    drop(identities);
    for store in cluster {
        Arc::into_inner(store).unwrap().shutdown().await.unwrap();
    }
}
