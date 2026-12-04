use std::{fs, net::TcpListener, os::unix::fs::PermissionsExt, time::Duration};

use cv_meta::{MetaConfig, MetaError, TlsPaths};
use cv_registry::{DrainState, NodeAssignment, OperatorFields, RegistryRepo, Role};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use tokio::time::{interval, timeout, MissedTickBehavior};

use super::*;

#[tokio::test]
#[ignore = "Controller: requires TCP loopback sockets for Raft ReadIndex and Forward"]
async fn node_routes_work_on_follower() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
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
    let mut cluster = Vec::new();
    for (index, (name, socket)) in sockets.into_iter().enumerate() {
        let mut cert =
            CertificateParams::new(vec![cv_fabric::META_NAME.into(), name.into()]).unwrap();
        cert.distinguished_name.push(DnType::CommonName, name);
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
            "tls": tls,
            "rpc_timeout_ms": 30000,
        }))
        .unwrap();
        drop(socket);
        cluster.push(Arc::new(RaftStore::start(config).await.unwrap()));
    }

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
        const REGION: &str = "region-one";
        const NODE: &str = "worker";
        let mut fixture = Fixture::new(follower.clone(), 900);
        fixture.bootstrap().await;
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

    for store in cluster {
        Arc::into_inner(store).unwrap().shutdown().await.unwrap();
    }
}
