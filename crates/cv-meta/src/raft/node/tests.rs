use std::{
    collections::BTreeMap,
    fs,
    future::{ready, Ready},
    io,
    path::Path,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use futures::{stream, StreamExt};
use openraft::{
    async_runtime::watch::WatchReceiver, storage::RaftStateMachine, BasicNode, Config, Raft,
    RaftSnapshotBuilder,
};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::{pki_types::ServerName, NamedGroup, ProtocolVersion};
use tempfile::TempDir;
use tokio::{io::DuplexStream, net::TcpListener, time::timeout};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tonic::{
    codegen::Service,
    transport::{Endpoint, Server, Uri},
};

use crate::{
    raft::{
        network::send_snapshot,
        rpc::{
            meta_rpc_client::MetaRpcClient, snapshot_frame::Frame, snapshot_reply::Reply,
            SnapshotChunk, SnapshotFrame,
        },
        Command, RedbLogStore, RedbStateMachine,
    },
    tls, Compare, MetaConfig, MetaError, MetaStore, Op, RaftStore, TlsPaths, WatchEvent,
};

use super::{applied_leader, encode, MetaRaft, MetaRpcServer, Network, Rpc, SnapshotHeader};

const WAIT: Duration = Duration::from_secs(45);
const RPC_TIMEOUT_MS: u64 = 15_000;
const LOOPBACK: &str = "127.0.0.1";

struct Certificates {
    ca: std::path::PathBuf,
    issuer: Issuer<'static, KeyPair>,
}

impl Certificates {
    fn new(root: &Path, name: &str) -> Self {
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let key = KeyPair::generate()
            .unwrap_or_else(|error| panic!("CA {name}, generate key: {error:?}"));
        let cert = params
            .self_signed(&key)
            .unwrap_or_else(|error| panic!("CA {name}, sign certificate: {error:?}"));
        let ca = root.join(format!("{name}.pem"));
        fs::write(&ca, cert.pem())
            .unwrap_or_else(|error| panic!("CA {name}, write certificate: {error:?}"));
        Self {
            ca,
            issuer: Issuer::new(params, key),
        }
    }

    fn node(&self, root: &Path, name: &str) -> TlsPaths {
        let mut params = CertificateParams::new(vec![LOOPBACK.to_owned()])
            .unwrap_or_else(|error| panic!("{name}, set certificate SAN: {error:?}"));
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let key_pair =
            KeyPair::generate().unwrap_or_else(|error| panic!("{name}, generate key: {error:?}"));
        let certificate = params
            .signed_by(&key_pair, &self.issuer)
            .unwrap_or_else(|error| panic!("{name}, sign certificate: {error:?}"));
        let cert = root.join(format!("{name}.pem"));
        let key = root.join(format!("{name}.key"));
        fs::write(&cert, certificate.pem())
            .unwrap_or_else(|error| panic!("{name}, write certificate: {error:?}"));
        fs::write(&key, key_pair.serialize_pem())
            .unwrap_or_else(|error| panic!("{name}, write key: {error:?}"));
        TlsPaths {
            ca: self.ca.clone(),
            cert,
            key,
        }
    }
}

fn config(
    root: &Path,
    certs: &Certificates,
    node_id: u64,
    listen: std::net::SocketAddr,
    peers: BTreeMap<u64, String>,
) -> MetaConfig {
    MetaConfig {
        node_id,
        listen,
        data_dir: root.join(format!("node-{node_id}")),
        peers,
        tls: certs.node(root, &format!("node-{node_id}")),
        snapshot_every: 10_000,
        watch_history: 100_000,
        election_timeout_min_ms: 3_000,
        election_timeout_max_ms: 6_000,
        heartbeat_interval_ms: 250,
        rpc_timeout_ms: RPC_TIMEOUT_MS,
    }
}

fn check<T, E: std::fmt::Debug>(node: u64, step: &str, result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| panic!("node {node}, {step}: {error:?}"))
}

fn id(store: &RaftStore) -> u64 {
    *store.node().raft.node_id()
}

struct Cluster {
    nodes: Vec<RaftStore>,
    _root: TempDir,
}

impl Cluster {
    async fn start(count: u64) -> Self {
        let root = tempfile::tempdir().expect("create tempdir for cluster nodes");
        let certs = Certificates::new(root.path(), "cluster-ca");
        let mut listeners = Vec::new();
        let mut peers = BTreeMap::new();
        for node_id in 1..=count {
            let listener = check(
                node_id,
                "bind TCP listener",
                TcpListener::bind((LOOPBACK, 0)).await,
            );
            let address = check(node_id, "read bound address", listener.local_addr());
            peers.insert(node_id, address.to_string());
            listeners.push((node_id, listener));
        }

        let mut nodes = Vec::new();
        for (node_id, listener) in listeners {
            let cfg = config(
                root.path(),
                &certs,
                node_id,
                check(node_id, "read address for config", listener.local_addr()),
                peers.clone(),
            );
            nodes.push(check(
                node_id,
                "start RaftStore",
                RaftStore::start_with_listener(cfg, listener).await,
            ));
        }
        check(
            id(&nodes[0]),
            "initialize voters",
            nodes[0].initialize().await,
        );
        Self { nodes, _root: root }
    }

    async fn leader(&self) -> usize {
        let mut views = self
            .nodes
            .iter()
            .map(|store| store.node().raft.metrics())
            .collect::<Vec<_>>();
        let wait = timeout(WAIT, async {
            loop {
                let states = views
                    .iter_mut()
                    .map(|view| view.borrow_and_update().clone())
                    .collect::<Vec<_>>();
                if let Some(leader) = states[0].current_leader {
                    let term = states[0].current_term;
                    let agrees = states.iter().all(|state| {
                        state.current_leader == Some(leader) && state.current_term == term
                    });
                    if agrees {
                        if let Some(index) = states
                            .iter()
                            .position(|state| state.id == leader && applied_leader(state).is_some())
                        {
                            return index;
                        }
                    }
                }
                let mut changes: stream::FuturesUnordered<_> = views
                    .iter_mut()
                    .zip(&self.nodes)
                    .map(|(view, store)| async move { (id(store), view.changed().await) })
                    .collect();
                let (node, result) = changes.next().await.expect("cluster has metrics watchers");
                check(node, "wait for cluster election metrics", result);
            }
        })
        .await;
        wait.unwrap_or_else(|error| {
            let states = views.iter().map(|view| view.borrow_watched().to_string()).collect::<Vec<_>>();
            panic!("cluster nodes did not agree on a leader with its term applied: {error:?}; {states:?}");
        })
    }

    async fn shutdown(self) {
        for store in self.nodes {
            let node = id(&store);
            let result = check(
                node,
                "wait for shutdown",
                timeout(WAIT, store.shutdown()).await,
            );
            check(node, "shut down RaftStore", result);
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn three_node_put_get_linearizable() {
    let cluster = Cluster::start(3).await;
    let leader = cluster.leader().await;
    let leader = &cluster.nodes[leader];
    let value = vec![6; 1024 * 1024];
    let revision = check(
        id(leader),
        "write 1 MiB value",
        leader.put(b"key".to_vec(), value.clone(), None).await,
    );
    for store in &cluster.nodes {
        let node = id(store);
        let entry = check(node, "linearizable get", store.get(b"key").await).unwrap_or_else(|| {
            panic!("node {node}, linearizable get: key absent at revision {revision}")
        });
        assert!(
            entry.value == value,
            "node {node}, linearizable get: value differs (actual length {})",
            entry.value.len()
        );
        assert_eq!(entry.mod_revision, revision, "node {node}, get revision");
        let (entries, range_revision) =
            check(node, "linearizable range", store.range(b"k", 1).await);
        assert_eq!(range_revision, revision, "node {node}, range revision");
        assert!(
            entries == [entry],
            "node {node}, linearizable range differs from get ({} rows)",
            entries.len()
        );
    }
    cluster.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn follower_forwards_writes() {
    let cluster = Cluster::start(3).await;
    let leader = cluster.leader().await;
    let follower = &cluster.nodes[(leader + 1) % cluster.nodes.len()];
    let leader = &cluster.nodes[leader];
    let follower_id = id(follower);
    let leader_id = id(leader);
    let lease = check(
        follower_id,
        "forward lease grant",
        follower.lease_grant(30).await,
    );
    let revision = check(
        follower_id,
        "forward leased put",
        follower
            .put(b"key".to_vec(), b"value".to_vec(), Some(lease))
            .await,
    );
    let ttl = check(
        follower_id,
        "forward lease renewal",
        follower.lease_keepalive(lease).await,
    );
    assert_eq!(ttl, 30, "node {follower_id}, lease renewal TTL");
    let entry =
        check(leader_id, "read forwarded put", leader.get(b"key").await).unwrap_or_else(|| {
            panic!("node {leader_id}, read forwarded put: key absent at revision {revision}")
        });
    assert_eq!(
        entry.value, b"value",
        "node {leader_id}, forwarded put value"
    );
    assert_eq!(
        entry.mod_revision, revision,
        "node {leader_id}, forwarded put revision"
    );
    assert_eq!(
        entry.lease,
        Some(lease),
        "node {leader_id}, forwarded put lease"
    );
    check(
        follower_id,
        "forward lease revoke",
        follower.lease_revoke(lease).await,
    );
    assert_eq!(
        check(
            leader_id,
            "read after forwarded revoke",
            leader.get(b"key").await
        ),
        None,
        "node {leader_id}, forwarded revoke left a key"
    );
    assert_eq!(
        follower.lease_revoke(lease).await,
        Err(MetaError::LeaseNotFound(lease)),
        "node {follower_id}, second forwarded revoke"
    );
    cluster.shutdown().await;
}

fn put(key: &[u8], value: &[u8], lease: Option<u64>) -> Op {
    Op::Put {
        key: key.to_vec(),
        value: value.to_vec(),
        lease,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn txn_vs_lease_expiry_serializable() {
    let cluster = Cluster::start(3).await;
    let leader = &cluster.nodes[cluster.leader().await];
    let leader_id = id(leader);
    let lease = check(
        leader_id,
        "grant lease for transaction race",
        leader.lease_grant(1).await,
    );
    let initial = check(
        leader_id,
        "attach both keys to lease",
        leader
            .txn(
                vec![],
                vec![
                    put(b"leased", b"old", Some(lease)),
                    put(b"other", b"old", Some(lease)),
                ],
                vec![],
            )
            .await,
    )
    .revision;

    let txn = leader.txn(
        vec![Compare::ModRevision(b"leased".to_vec(), initial)],
        vec![
            put(b"leased", b"rescued", None),
            put(b"marker", b"txn first", None),
        ],
        vec![put(b"marker", b"expiry first", None)],
    );
    let expiry = leader.propose(Command::LeaseExpire { ids: vec![lease] });
    let (txn, expiry) = tokio::join!(txn, expiry);
    let txn = check(leader_id, "commit CAS in race", txn);
    check(leader_id, "commit expiry in race", expiry);

    for store in &cluster.nodes {
        let node = id(store);
        let (entries, revision) = check(
            node,
            "range after CAS/expiry race",
            store.range(b"", 10).await,
        );
        assert_eq!(
            revision,
            initial + 2,
            "node {node}, range revision after CAS/expiry"
        );
        let marker = entries
            .iter()
            .find(|entry| entry.key == b"marker")
            .unwrap_or_else(|| panic!("node {node}, CAS marker absent: {entries:?}"));
        assert_eq!(
            marker.mod_revision, txn.revision,
            "node {node}, CAS marker revision"
        );
        if txn.succeeded {
            assert_eq!(txn.revision, initial + 1, "node {node}, CAS-first revision");
            assert_eq!(marker.value, b"txn first", "node {node}, CAS-first marker");
            assert_eq!(
                entries.len(),
                2,
                "node {node}, CAS-first range: {entries:?}"
            );
            assert_eq!(entries[0].key, b"leased", "node {node}, rescued key");
            assert_eq!(entries[0].value, b"rescued", "node {node}, rescued value");
            assert_eq!(entries[0].lease, None, "node {node}, rescued key's lease");
        } else {
            assert_eq!(
                txn.revision,
                initial + 2,
                "node {node}, expiry-first revision"
            );
            assert_eq!(
                marker.value, b"expiry first",
                "node {node}, expiry-first marker"
            );
            assert_eq!(
                entries.len(),
                1,
                "node {node}, expiry-first range: {entries:?}"
            );
        }
    }
    cluster.shutdown().await;
}

#[tokio::test]
async fn tls_hybrid_group_negotiated() {
    let root = tempfile::tempdir().unwrap();
    let certs = Certificates::new(root.path(), "cluster-ca");
    let (server, _) = tls::configs(&certs.node(root.path(), "server")).unwrap();
    let (_, client) = tls::configs(&certs.node(root.path(), "client")).unwrap();
    let (server_io, client_io) = tokio::io::duplex(16 * 1024);
    let (server, client) = timeout(WAIT, async {
        tokio::join!(
            TlsAcceptor::from(server).accept(server_io),
            TlsConnector::from(client).connect(ServerName::try_from(LOOPBACK).unwrap(), client_io),
        )
    })
    .await
    .unwrap();
    let server = server.unwrap();
    let client = client.unwrap();
    let server_session = server.get_ref().1;
    let client_session = client.get_ref().1;
    assert_eq!(
        server_session
            .negotiated_key_exchange_group()
            .unwrap()
            .name(),
        NamedGroup::X25519MLKEM768
    );
    assert_eq!(
        client_session
            .negotiated_key_exchange_group()
            .unwrap()
            .name(),
        NamedGroup::X25519MLKEM768
    );
    assert_eq!(
        server_session.protocol_version(),
        Some(ProtocolVersion::TLSv1_3)
    );
    assert!(server_session.peer_certificates().is_some());
}

#[tokio::test]
async fn untrusted_client_cert_rejected() {
    let root = tempfile::tempdir().unwrap();
    let trusted = Certificates::new(root.path(), "cluster-ca");
    let untrusted = Certificates::new(root.path(), "other-ca");
    let (server, _) = tls::configs(&trusted.node(root.path(), "server")).unwrap();
    let mut paths = untrusted.node(root.path(), "outsider");
    paths.ca = trusted.ca;
    let (_, client) = tls::configs(&paths).unwrap();
    let (server_io, client_io) = tokio::io::duplex(16 * 1024);
    let (server, _) = timeout(WAIT, async {
        tokio::join!(
            TlsAcceptor::from(server).accept(server_io),
            TlsConnector::from(client).connect(ServerName::try_from(LOOPBACK).unwrap(), client_io),
        )
    })
    .await
    .unwrap();
    assert!(matches!(
        server
            .unwrap_err()
            .get_ref()
            .and_then(|error| error.downcast_ref::<rustls::Error>()),
        Some(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer
        ))
    ));
}

#[tokio::test]
async fn data_dir_created_durably() {
    let root = check(1, "create tempdir for durable open", tempfile::tempdir());
    let certs = Certificates::new(root.path(), "cluster-ca");
    let mut cfg = config(
        root.path(),
        &certs,
        1,
        std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
        BTreeMap::new(),
    );
    cfg.data_dir = root.path().join("missing/levels/meta");
    assert!(
        !cfg.data_dir.exists(),
        "node 1, nested data directory must start absent"
    );
    let node = cfg.node_id;
    let store = check(
        node,
        "start with missing nested data directory",
        RaftStore::start(cfg.clone()).await,
    );
    assert_ne!(
        store.local_addr().port(),
        0,
        "node {node}, bind ephemeral port"
    );
    assert_eq!(
        store.put(b"key".to_vec(), b"value".to_vec(), None).await,
        Err(MetaError::NotLeader { leader: None }),
        "node {node}, write without initialized voters"
    );
    check(node, "shut down after durable open", store.shutdown().await);
    assert!(
        cfg.data_dir.join("log.redb").is_file(),
        "node {node}, durable log file missing"
    );
    assert!(
        cfg.data_dir.join("state.redb").is_file(),
        "node {node}, durable state file missing"
    );
}

struct DuplexConnector(Option<DuplexStream>);

impl Service<Uri> for DuplexConnector {
    type Response = hyper_util::rt::TokioIo<DuplexStream>;
    type Error = io::Error;
    type Future = Ready<io::Result<Self::Response>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: Uri) -> Self::Future {
        ready(
            self.0
                .take()
                .map(hyper_util::rt::TokioIo::new)
                .ok_or_else(|| io::Error::other("test connection closed")),
        )
    }
}

async fn raft_without_listener(
    dir: &Path,
    node_id: u64,
    network: Network,
) -> (MetaRaft, RedbStateMachine) {
    fs::create_dir(dir).unwrap();
    let log = RedbLogStore::open(dir.join("log.redb")).unwrap();
    let state = RedbStateMachine::open(dir.join("state.redb"), 100).unwrap();
    let raft = Raft::new(
        node_id,
        Arc::new(Config::default()),
        network,
        log,
        state.clone(),
    )
    .await
    .unwrap();
    (raft, state)
}

#[tokio::test]
async fn write_waits_for_initial_election_and_applies_once() {
    let root = tempfile::tempdir().unwrap();
    let certs = Certificates::new(root.path(), "cluster-ca");
    let (_, client_tls) = tls::configs(&certs.node(root.path(), "node")).unwrap();
    let network = Network::new(client_tls, WAIT, WAIT);
    let (raft, state) = raft_without_listener(&root.path().join("data"), 1, network.clone()).await;
    let store = RaftStore::from_node(
        super::Node {
            raft,
            state,
            network,
            address: std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
            rpc_timeout: WAIT,
            stop: None,
            server: None,
        },
        BTreeMap::from([(1, BasicNode::default())]),
    );

    {
        let write = store.put(b"key".to_vec(), b"value".to_vec(), None);
        tokio::pin!(write);
        assert!(
            futures::poll!(&mut write).is_pending(),
            "startup write failed or completed before election"
        );
        store.initialize().await.unwrap();
        assert_eq!(write.await.unwrap(), 1);
    }
    let entry = store.get(b"key").await.unwrap().unwrap();
    assert_eq!(entry.version, 1);
    store.node().raft.try_shutdown().await.unwrap();
}

#[test]
fn discarded_log_entry_cannot_be_retried_as_a_redirect() {
    use openraft::errors::{ClientWriteError, ForwardToLeader};

    let hint = ForwardToLeader::new(2, BasicNode::new("other.invalid:1"));
    assert!(matches!(
        super::write_failure(ClientWriteError::LogEntryDiscarded(hint.clone())),
        super::WriteFailure::Unknown(_)
    ));
    assert!(matches!(
        super::write_failure(ClientWriteError::ForwardToLeader(hint)),
        super::WriteFailure::Rejected(_)
    ));
}

#[tokio::test]
async fn interrupted_snapshot_resumes_at_received_offset() {
    timeout(WAIT, snapshot_resume_roundtrip()).await.unwrap();
}

async fn snapshot_resume_roundtrip() {
    let root = tempfile::tempdir().unwrap();
    let certs = Certificates::new(root.path(), "cluster-ca");
    let (_, client_tls) = tls::configs(&certs.node(root.path(), "node")).unwrap();
    let budget = Duration::from_millis(RPC_TIMEOUT_MS);
    let network = Network::new(client_tls, budget, budget);
    let (source, mut source_state) =
        raft_without_listener(&root.path().join("source"), 1, network.clone()).await;
    let (target, target_state) =
        raft_without_listener(&root.path().join("target"), 2, network).await;
    source
        .initialize(BTreeMap::from([(1, BasicNode::default())]))
        .await
        .unwrap();
    source
        .wait(Some(WAIT))
        .current_leader(1, "source leader")
        .await
        .unwrap();

    let key = b"snapshotted";
    let value = vec![3; super::SNAPSHOT_CHUNK_BYTES * 2];
    source
        .client_write(Command::Put {
            key: key.to_vec(),
            value: value.clone(),
            lease: None,
        })
        .await
        .unwrap()
        .data
        .unwrap();
    let snapshot = source_state
        .get_snapshot_builder()
        .await
        .build_snapshot()
        .await
        .unwrap();
    let vote = source
        .with_raft_state(|state| *state.vote_ref())
        .await
        .unwrap();

    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    let service = MetaRpcServer::new(Rpc {
        raft: target.clone(),
        rpc_timeout: budget,
        staged: Arc::default(),
    });
    let server = tokio::spawn(Server::builder().add_service(service).serve_with_incoming(
        stream::iter([Ok::<_, io::Error>(server_io)]).chain(stream::pending()),
    ));
    let channel = Endpoint::from_static("http://test.invalid")
        .connect_with_connector(DuplexConnector(Some(client_io)))
        .await
        .unwrap();
    let mut client = MetaRpcClient::new(channel);
    let response = client
        .forward(encode(&Command::Delete { key: key.to_vec() }).unwrap())
        .await
        .unwrap()
        .into_inner();
    let result: crate::raft::network::WriteAttempt = crate::raft::decode(&response.data).unwrap();
    assert!(
        matches!(result, Err(super::WriteFailure::Rejected(forward)) if forward.leader_id.is_none())
    );

    let header = SnapshotHeader {
        vote: encode(&vote).unwrap().data,
        metadata: encode(&snapshot.meta).unwrap().data,
        size: snapshot.snapshot.len() as u64,
    };
    let chunk = SnapshotChunk {
        offset: 0,
        data: snapshot.snapshot[..super::SNAPSHOT_CHUNK_BYTES].to_vec(),
    };
    let input = stream::iter(
        [Frame::Header(header.clone()), Frame::Chunk(chunk)]
            .map(|frame| SnapshotFrame { frame: Some(frame) }),
    );
    let mut first = client.install_snapshot(input).await.unwrap().into_inner();
    assert_eq!(
        first.message().await.unwrap().unwrap().reply,
        Some(Reply::Offset(0))
    );
    assert_eq!(
        first.message().await.unwrap_err().code(),
        tonic::Code::FailedPrecondition
    );

    let input = stream::iter([SnapshotFrame {
        frame: Some(Frame::Header(header)),
    }]);
    let mut resume = client.install_snapshot(input).await.unwrap().into_inner();
    assert_eq!(
        resume.message().await.unwrap().unwrap().reply,
        Some(Reply::Offset(super::SNAPSHOT_CHUNK_BYTES as u64))
    );
    assert_eq!(
        resume.message().await.unwrap_err().code(),
        tonic::Code::FailedPrecondition
    );

    send_snapshot(&mut client, vote, snapshot, budget)
        .await
        .unwrap();
    assert_eq!(target_state.get(key).unwrap().unwrap().value, value);
    source.shutdown().await.unwrap();
    target.shutdown().await.unwrap();
    server.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn watch_replays_batches_and_reports_compaction() {
    let cluster = Cluster::start(3).await;
    let leader_index = cluster.leader().await;
    let leader = &cluster.nodes[leader_index];
    let follower = &cluster.nodes[(leader_index + 1) % 3];
    let leader_id = id(leader);
    let follower_id = id(follower);
    let first = check(
        leader_id,
        "write initial watch batch",
        leader
            .txn(
                vec![],
                vec![put(b"a/1", b"1", None), put(b"a/2", b"2", None)],
                vec![],
            )
            .await,
    );
    check(
        follower_id,
        "apply initial batch through read barrier",
        follower.get(b"a/1").await,
    );
    let mut watch = check(
        follower_id,
        "register watch for first revision",
        follower.watch(b"a/", first.revision).await,
    );
    let batch = watch_batch(follower_id, "replay initial watch batch", &mut watch).await;
    assert_eq!(
        batch.events.len(),
        2,
        "node {follower_id}, replay batch: {batch:?}"
    );

    let latest = check(
        leader_id,
        "delete watched key",
        leader.delete(b"a/1".to_vec()).await,
    );
    let batch = watch_batch(follower_id, "receive live watch batch", &mut watch).await;
    assert_eq!(
        batch.revision, latest,
        "node {follower_id}, live watch revision"
    );
    assert!(
        matches!(batch.events.as_slice(), [WatchEvent::Delete { key, .. }] if key == b"a/1"),
        "node {follower_id}, live watch batch: {batch:?}"
    );

    check(
        leader_id,
        "compact first watch revision",
        leader.propose(Command::Compact { floor: latest }).await,
    );
    check(
        follower_id,
        "apply compaction through read barrier",
        follower.get(b"a/1").await,
    );
    match follower.watch(b"a/", first.revision).await {
        Err(error) => assert_eq!(
            error,
            MetaError::Compacted { floor: latest },
            "node {follower_id}, register at compacted revision"
        ),
        Ok(_) => panic!(
            "node {follower_id}, register at compacted revision {} succeeded (floor {latest})",
            first.revision
        ),
    }
    drop(watch);
    cluster.shutdown().await;
}

async fn watch_batch(node: u64, step: &str, watch: &mut crate::WatchStream) -> crate::WatchBatch {
    let item = check(node, step, timeout(WAIT, watch.next()).await)
        .unwrap_or_else(|| panic!("node {node}, {step}: watch ended"));
    check(node, step, item)
}
