use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    future::{ready, Ready},
    io::{self, Write},
    path::Path,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use futures::{stream, StreamExt};
use openraft::{
    async_runtime::watch::WatchReceiver,
    raft::{AppendEntriesRequest, StreamAppendResult},
    storage::RaftStateMachine,
    Config, Raft, RaftSnapshotBuilder,
};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::{pki_types::ServerName, NamedGroup, ProtocolVersion};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::{
    io::DuplexStream,
    net::TcpListener,
    sync::{mpsc, oneshot, RwLock},
    time::{timeout, Instant},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tonic::{
    codegen::{http, Bytes, Service},
    transport::{Channel, Endpoint, Uri},
};

use crate::{
    raft::{
        network::{
            rpc_client, send_snapshot, snapshot_header, snapshot_id, targeted, Client,
            WriteAttempt, SNAPSHOT_CHUNK_BYTES,
        },
        rpc::{snapshot_frame::Frame, snapshot_reply::Reply, SnapshotChunk, SnapshotFrame},
        Command, MemberNode, RedbLogStore, RedbStateMachine, TypeConfig,
    },
    raft_store::{default_max_command_bytes, default_max_rpc_message_bytes},
    tls, Compare, MetaConfig, MetaError, MetaStore, Op, RaftStore, TlsPaths, WatchEvent,
};

use super::{
    applied_leader, encode, server, Connections, IncomingSnapshots, MetaRaft, Network, Rpc,
};

mod admin;
mod fabric;
mod lease;
#[path = "../../../test-support/raft_config.rs"]
mod raft_config;
mod service_identity;
mod watch;

const WAIT: Duration = Duration::from_secs(45);
const RPC_TIMEOUT_MS: u64 = 30_000;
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

    fn meta_peer(&self, root: &Path, name: &str) -> TlsPaths {
        self.credential(root, name, cv_fabric::CredentialKind::MetaPeer)
    }

    fn credential(&self, root: &Path, name: &str, kind: cv_fabric::CredentialKind) -> TlsPaths {
        let mut params = CertificateParams::new(vec![kind.san().to_owned(), name.to_owned()])
            .unwrap_or_else(|error| panic!("{name}, set certificate SAN: {error:?}"));
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.distinguished_name.push(
            rcgen::DnType::OrganizationalUnitName,
            if kind == cv_fabric::CredentialKind::MetaPeer {
                "meta-peer"
            } else {
                "node-agent"
            },
        );
        params.distinguished_name.push(
            rcgen::DnType::CustomDnType(vec![2, 5, 4, 5]),
            raft_config::assignment(name),
        );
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
        let cert = root.join(format!("{name}-{}.pem", kind.san()));
        let key = root.join(format!("{name}-{}.key", kind.san()));
        fs::write(&cert, certificate.pem())
            .unwrap_or_else(|error| panic!("{name}, write certificate: {error:?}"));
        let mut key_file = fs::OpenOptions::new();
        key_file.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            key_file.mode(0o600);
        }
        key_file
            .open(&key)
            .and_then(|mut file| file.write_all(key_pair.serialize_pem().as_bytes()))
            .unwrap_or_else(|error| panic!("{name}, write key: {error:?}"));
        TlsPaths {
            ca: self.ca.clone(),
            cert,
            key,
        }
    }
}

fn member(id: u64, addr: impl ToString) -> MemberNode {
    MemberNode {
        addr: addr.to_string(),
        node_id: format!("node-{id}"),
    }
}

fn config(
    root: &Path,
    certs: &Certificates,
    node_id: u64,
    listen: std::net::SocketAddr,
    peers: &BTreeMap<u64, MemberNode>,
) -> MetaConfig {
    let certificate_id = format!("node-{node_id}");
    let mut config = raft_config::config(
        &root.join(&certificate_id),
        node_id,
        &certificate_id,
        listen,
        certs.meta_peer(root, &certificate_id),
        peers,
    );
    config.election_timeout_min_ms = 3_000;
    config.election_timeout_max_ms = 6_000;
    config.rpc_timeout_ms = RPC_TIMEOUT_MS;
    config
}

#[test]
fn tcp_cluster_config_issues_meta_peer_leaves() {
    use cv_fabric::{CredentialKind, PeerIdentity};

    let root = tempfile::tempdir().unwrap();
    let certs = Certificates::new(root.path(), "cluster-ca");
    let members: BTreeMap<_, _> = (1..=4)
        .map(|id| (id, member(id, format!("127.0.0.1:{}", 8000 + id))))
        .collect();
    let peers: BTreeMap<_, _> = members
        .range(..=3)
        .map(|(&id, node)| (id, node.clone()))
        .collect();
    let expected_members: BTreeMap<_, _> = peers
        .iter()
        .map(|(&id, peer)| (id, peer.node_id.clone()))
        .collect();
    let mut cluster_digest = None;
    for (id, expected) in &members {
        let cfg = config(
            root.path(),
            &certs,
            *id,
            expected.addr.parse().unwrap(),
            &peers,
        );
        assert_eq!(cfg.initial_members, expected_members);
        let actual_digest = test_cluster(&cfg).digest;
        assert_eq!(*cluster_digest.get_or_insert(actual_digest), actual_digest);
        let chain = cv_tls::load_cert_chain(&cfg.tls.cert).unwrap();
        let leaf = PeerIdentity::from_leaf(&chain[0]).unwrap();
        assert_eq!(leaf.kind(), CredentialKind::MetaPeer);
        assert_eq!(leaf.node_id(), expected.node_id);
    }
}

fn check<T, E: std::fmt::Debug>(node: u64, step: &str, result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| panic!("node {node}, {step}: {error:?}"))
}

fn id(store: &RaftStore) -> u64 {
    *store.node().raft.node_id()
}

async fn cluster_configs(
    voters: u64,
    count: u64,
) -> (
    TempDir,
    Vec<(MetaConfig, TcpListener)>,
    service_identity::TcpClients,
) {
    assert!((1..=count).contains(&voters));
    let root = tempfile::tempdir().expect("create tempdir for cluster nodes");
    let certs = Certificates::new(root.path(), "cluster-ca");
    let service = service_identity::TcpClients::new(root.path(), count);
    let mut listeners = Vec::new();
    let mut peers = BTreeMap::new();
    for node_id in 1..=count {
        let listener = check(
            node_id,
            "bind TCP listener",
            TcpListener::bind((LOOPBACK, 0)).await,
        );
        let address = check(node_id, "read bound address", listener.local_addr());
        if node_id <= voters {
            peers.insert(node_id, member(node_id, address));
        }
        listeners.push((node_id, address, listener));
    }
    let peer_identities: BTreeSet<_> = (1..=count).map(|id| format!("node-{id}")).collect();
    let admin_identities: BTreeSet<_> = peers.values().map(|peer| peer.node_id.clone()).collect();
    let nodes = listeners
        .into_iter()
        .map(|(node_id, address, listener)| {
            let mut cfg = config(root.path(), &certs, node_id, address, &peers);
            cfg.service_client_ca = Some(service.ca.clone());
            cfg.peer_identities = peer_identities.clone();
            cfg.admin_identities = admin_identities.clone();
            (cfg, listener)
        })
        .collect();
    (root, nodes, service)
}

struct Cluster {
    nodes: Vec<RaftStore>,
    _root: TempDir,
}

impl Cluster {
    async fn start(count: u64) -> Self {
        Self::start_with(count, |_| {}).await
    }

    async fn start_with(count: u64, configure: impl Fn(&mut MetaConfig)) -> Self {
        Self::start_with_clock(count, configure, Default::default).await
    }

    async fn start_with_clock(
        count: u64,
        configure: impl Fn(&mut MetaConfig),
        clock: impl Fn() -> super::lease::LeaderClock,
    ) -> Self {
        let (root, configs, service) = cluster_configs(count, count).await;
        let mut nodes = Vec::new();
        for (mut cfg, listener) in configs {
            configure(&mut cfg);
            nodes.push(check(
                cfg.node_id,
                "start RaftStore",
                RaftStore::start_with_listener(cfg, listener, clock()).await,
            ));
        }
        let mut cluster = Self { nodes, _root: root };
        let leader = cluster.leader().await;
        service.enable_all(&mut cluster.nodes, leader).await;
        cluster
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
        follower.lease_grant(120).await,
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
    assert_eq!(ttl, 120, "node {follower_id}, lease renewal TTL");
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
        leader.lease_grant(120).await,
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
    let expiry = leader.node().raft.client_write(Command::LeaseExpire {
        ids: vec![lease],
        as_of_ms: u64::MAX,
    });
    let (txn, expiry) = tokio::join!(txn, expiry);
    let txn = check(leader_id, "commit CAS in race", txn);
    let expiry = check(leader_id, "commit expiry in race", expiry);
    check(leader_id, "apply expiry in race", expiry.data);

    for store in &cluster.nodes {
        let node = id(store);
        let (mut entries, revision) = check(
            node,
            "range after CAS/expiry race",
            store.range(b"", usize::MAX).await,
        );
        entries.retain(|entry| !entry.key.starts_with(b"/iam/"));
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
    let (server, _) = tls::configs(&certs.meta_peer(root.path(), "server")).unwrap();
    let (_, client) = tls::configs(&certs.meta_peer(root.path(), "client")).unwrap();
    let (server_io, client_io) = tokio::io::duplex(16 * 1024);
    let (server, client) = timeout(WAIT, async {
        tokio::join!(
            TlsAcceptor::from(server).accept(server_io),
            TlsConnector::from(
                client
                    .for_peer("server", cv_fabric::CredentialKind::MetaPeer)
                    .unwrap()
            )
            .connect(ServerName::try_from(LOOPBACK).unwrap(), client_io),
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
    let (server, _) = tls::configs(&trusted.meta_peer(root.path(), "server")).unwrap();
    let mut paths = untrusted.meta_peer(root.path(), "outsider");
    paths.ca = trusted.ca;
    let (_, client) = tls::configs(&paths).unwrap();
    let (server_io, client_io) = tokio::io::duplex(16 * 1024);
    let (server, _) = timeout(WAIT, async {
        tokio::join!(
            TlsAcceptor::from(server).accept(server_io),
            TlsConnector::from(
                client
                    .for_peer("server", cv_fabric::CredentialKind::MetaPeer)
                    .unwrap()
            )
            .connect(ServerName::try_from(LOOPBACK).unwrap(), client_io),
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
    let mut cfg = local_config(root.path(), &certs, 1);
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
    check(
        node,
        "write after automatic initialization",
        store.put(b"key".to_vec(), b"value".to_vec(), None).await,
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

struct DuplexConnector<T>(Option<T>);

impl<T> Service<Uri> for DuplexConnector<T> {
    type Response = hyper_util::rt::TokioIo<T>;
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
    let (raft, state, _) = raft_without_listener_with_log(dir, node_id, network).await;
    (raft, state)
}

async fn raft_without_listener_with_log(
    dir: &Path,
    node_id: u64,
    network: Network,
) -> (MetaRaft, RedbStateMachine, RedbLogStore) {
    fs::create_dir(dir).unwrap();
    let log = RedbLogStore::open(dir.join("log.redb")).unwrap();
    let state = RedbStateMachine::open(dir.join("state.redb"), 100).unwrap();
    let raft = Raft::new(
        node_id,
        Arc::new(Config::default()),
        network,
        log.clone(),
        state.clone(),
    )
    .await
    .unwrap();
    (raft, state, log)
}

#[tokio::test]
async fn write_waits_for_initial_election_and_applies_once() {
    let root = tempfile::tempdir().unwrap();
    let certs = Certificates::new(root.path(), "cluster-ca");
    let (_, client_tls) = tls::configs(&certs.meta_peer(root.path(), "node")).unwrap();
    let network = Network::new(
        client_tls,
        1,
        WAIT,
        WAIT,
        default_max_rpc_message_bytes(),
        [0; 32],
    );
    let (raft, state) = raft_without_listener(&root.path().join("data"), 1, network.clone()).await;
    let store = RaftStore::from_node(super::Node {
        services: Arc::default(),
        assignment_id: raft_config::assignment("node-1"),
        cluster_digest: [0; 32],
        raft,
        state,
        admin: Arc::new(crate::raft::admin::Admin::new(
            network.clone(),
            Default::default(),
        )),
        network,
        address: std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
        rpc_timeout: WAIT,
        max_command_bytes: default_max_command_bytes(),
        protocol: Arc::new(RwLock::new(())),
        lease_clock: Arc::default(),
        stop: None,
        worker: None,
        runtime: tokio::runtime::Handle::current(),
        log: None,
    });

    {
        let write = store.put(b"key".to_vec(), b"value".to_vec(), None);
        tokio::pin!(write);
        assert!(
            futures::poll!(&mut write).is_pending(),
            "startup write failed or completed before election"
        );
        store
            .node()
            .raft
            .initialize(BTreeMap::from([(1, member(1, "localhost:1234"))]))
            .await
            .unwrap();
        assert_eq!(write.await.unwrap(), 1);
    }
    let entry = store.get(b"key").await.unwrap().unwrap();
    assert_eq!(entry.version, 1);
    store.node().raft.try_shutdown().await.unwrap();
}

#[test]
fn discarded_log_entry_cannot_be_retried_as_a_redirect() {
    use openraft::errors::{ClientWriteError, ForwardToLeader};

    let hint = ForwardToLeader::new(2, member(2, "other.invalid:1"));
    assert!(matches!(
        super::write_failure(ClientWriteError::LogEntryDiscarded(hint.clone())),
        super::WriteFailure::Unknown(_)
    ));
    assert!(matches!(
        super::write_failure(ClientWriteError::ForwardToLeader(hint)),
        super::WriteFailure::Rejected(_)
    ));
}

fn test_cluster(cfg: &MetaConfig) -> super::ClusterIdentity {
    super::ClusterIdentity::from_config(cfg).unwrap()
}

fn local_config(root: &Path, certs: &Certificates, node: u64) -> MetaConfig {
    let listen = (std::net::Ipv4Addr::LOCALHOST, 0).into();
    config(
        root,
        certs,
        node,
        listen,
        &BTreeMap::from([(node, member(node, "localhost:1234"))]),
    )
}

type ServerTask = tokio::task::JoinHandle<Result<(), MetaError>>;

fn serve_duplex(
    cfg: &MetaConfig,
    raft: &MetaRaft,
    state: &RedbStateMachine,
) -> (DuplexStream, oneshot::Sender<()>, ServerTask) {
    serve_duplex_with_protocol(cfg, raft, state, Arc::new(RwLock::new(())))
}

fn serve_duplex_with_protocol(
    cfg: &MetaConfig,
    raft: &MetaRaft,
    state: &RedbStateMachine,
    protocol: Arc<RwLock<()>>,
) -> (DuplexStream, oneshot::Sender<()>, ServerTask) {
    serve_duplex_impl(cfg, raft, state, protocol, None)
}

fn serve_duplex_impl(
    cfg: &MetaConfig,
    raft: &MetaRaft,
    state: &RedbStateMachine,
    protocol: Arc<RwLock<()>>,
    service: Option<(Arc<super::MetaServiceIdentity>, Arc<rustls::ServerConfig>)>,
) -> (DuplexStream, oneshot::Sender<()>, ServerTask) {
    let staged = IncomingSnapshots::open(
        &cfg.data_dir,
        cfg.max_snapshot_bytes,
        cfg.max_connections,
        Duration::from_millis(cfg.snapshot_transfer_ttl_ms),
    )
    .unwrap();
    let (server_tls, client_tls) = tls::configs(&cfg.tls).unwrap();
    let services = Arc::new(super::ServiceSlot::default());
    let server_tls = service.as_ref().map_or(server_tls, |(identity, tls)| {
        services.set(identity).unwrap();
        tls.clone()
    });
    let rpc = Rpc {
        services,
        authorization: super::Authorization::new(
            raft.clone(),
            Arc::new(test_cluster(cfg)),
            cfg.peer_identities.clone(),
            false,
            super::PeerCredentials::new(cfg).unwrap(),
        ),
        raft: raft.clone(),
        machine: state.clone(),
        rpc_timeout: Duration::from_millis(cfg.rpc_timeout_ms),
        max_command_bytes: cfg.max_command_bytes,
        staged: Arc::new(staged),
        protocol,
        lease_clock: Arc::default(),
        test_append_delay_ms: Arc::default(),
        admin: Arc::new(crate::raft::admin::Admin::new(
            Network::new(
                client_tls,
                cfg.node_id,
                WAIT,
                WAIT,
                cfg.max_rpc_message_bytes,
                test_cluster(cfg).digest,
            ),
            cfg.admin_identities.clone(),
        )),
    };
    let connections = Arc::new(Connections::new(cfg.max_connections));
    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    let incoming = duplex_incoming(server_io, server_tls, connections.clone());
    let (stop, stopped) = oneshot::channel();
    let config = cfg.clone();
    let state = state.clone();
    let server = tokio::spawn(async move {
        let _service = service;
        server::run(config, rpc, state, connections, incoming, stopped).await
    });
    (client_io, stop, server)
}

fn duplex_incoming(
    io: DuplexStream,
    config: Arc<rustls::ServerConfig>,
    connections: Arc<Connections<tokio_rustls::server::TlsStream<DuplexStream>>>,
) -> impl futures::Stream<
    Item = io::Result<super::Connection<tokio_rustls::server::TlsStream<DuplexStream>>>,
> {
    stream::once(async move {
        let io = TlsAcceptor::from(config).accept(io).await?;
        Ok(connections.wrap(io, connections.permit().unwrap()))
    })
    .chain(stream::pending())
}

async fn duplex_tls(
    io: DuplexStream,
    paths: &TlsPaths,
    expected: &str,
) -> tokio_rustls::client::TlsStream<DuplexStream> {
    let client = cv_fabric::ClientTls::new(
        cv_tls::load_roots(&paths.ca).unwrap(),
        cv_tls::load_cert_resolver(&paths.cert, &paths.key).unwrap(),
        vec![b"h2".to_vec()],
    );
    TlsConnector::from(
        client
            .for_peer(expected, cv_fabric::CredentialKind::MetaPeer)
            .unwrap(),
    )
    .connect(ServerName::try_from(LOOPBACK).unwrap(), io)
    .await
    .unwrap()
}

async fn connect_duplex(io: DuplexStream, cfg: &MetaConfig) -> Client {
    connect_duplex_as(io, cfg, &cfg.tls).await
}

async fn connect_duplex_as(io: DuplexStream, cfg: &MetaConfig, paths: &TlsPaths) -> Client {
    connect_duplex_in_cluster(io, cfg, paths, test_cluster(cfg).digest).await
}

async fn connect_duplex_in_cluster(
    io: DuplexStream,
    cfg: &MetaConfig,
    paths: &TlsPaths,
    digest: super::super::cluster_identity::ClusterDigest,
) -> Client {
    let channel = connect_duplex_channel(io, cfg, paths).await;
    rpc_client(channel, cfg.max_rpc_message_bytes, digest)
}

async fn connect_duplex_channel(io: DuplexStream, cfg: &MetaConfig, paths: &TlsPaths) -> Channel {
    let io = duplex_tls(io, paths, &format!("node-{}", cfg.node_id)).await;
    Endpoint::from_static("http://test.invalid")
        .connect_with_connector(DuplexConnector(Some(io)))
        .await
        .unwrap()
}

async fn finish_server(stop: oneshot::Sender<()>, server: ServerTask) {
    stop.send(()).unwrap();
    timeout(WAIT, server).await.unwrap().unwrap().unwrap();
}

async fn rpc_fixture() -> (TempDir, MetaConfig, MetaRaft, RedbStateMachine, Network) {
    let root = tempfile::tempdir().unwrap();
    let certs = Certificates::new(root.path(), "cluster-ca");
    let cfg = local_config(root.path(), &certs, 1);
    let (_, client_tls) = tls::configs(&cfg.tls).unwrap();
    let network = Network::new(
        client_tls,
        cfg.node_id,
        WAIT,
        WAIT,
        cfg.max_rpc_message_bytes,
        test_cluster(&cfg).digest,
    );
    let (raft, state) = raft_without_listener(&cfg.data_dir, cfg.node_id, network.clone()).await;
    (root, cfg, raft, state, network)
}

async fn bootstrap(raft: &MetaRaft, cfg: &MetaConfig) {
    raft.initialize(cfg.peers.clone()).await.unwrap();
    wait_for_initial_leader(raft, cfg.node_id).await;
}

async fn wait_for_initial_leader(raft: &MetaRaft, node_id: u64) {
    raft.wait(Some(WAIT))
        .metrics(
            |metrics| metrics.current_leader == Some(node_id) && applied_leader(metrics).is_some(),
            "single node has applied its first log",
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn oversized_rpc_frame_rejected_without_allocation() {
    let (_root, cfg, raft, state, _) = rpc_fixture().await;
    let (io, stop, server) = serve_duplex(&cfg, &raft, &state);
    let io = duplex_tls(io, &cfg.tls, "node-1").await;
    let (mut client, connection) = h2::client::handshake(io).await.unwrap();
    let cluster = tonic::metadata::MetadataValue::from_bytes(&test_cluster(&cfg).digest);
    let connection = tokio::spawn(connection);
    let request = || {
        http::Request::post("http://test.invalid/cloudverve.meta.v1.MetaRpc/AppendEntries")
            .header("content-type", "application/grpc")
            .header("target-node-id", cfg.node_id.to_string())
            .header("sender-node-id", cfg.node_id.to_string())
            .header(
                crate::raft::network::CLUSTER_DIGEST,
                cluster.as_encoded_bytes(),
            )
            .header("te", "trailers")
            .body(())
            .unwrap()
    };

    let (reply, mut send) = client.send_request(request(), false).unwrap();
    // Compression flag followed by a 4 GiB declaration and no message body.
    send.send_data(Bytes::from_static(&[0, 255, 255, 255, 255]), true)
        .unwrap();
    let response = timeout(WAIT, reply).await.unwrap().unwrap();
    let code = grpc_status(response).await;
    assert_eq!(code, "11", "expected OutOfRange from the decoder");

    let (reply, mut send) = client.send_request(request(), false).unwrap();
    send.send_data(Bytes::from_static(&[0, 0, 0, 0, 0]), true)
        .unwrap();
    let response = timeout(WAIT, reply).await.unwrap().unwrap();
    assert_eq!(
        grpc_status(response).await,
        "3",
        "healthy server should reject the empty command as InvalidArgument"
    );
    finish_server(stop, server).await;
    connection.abort();
}

async fn grpc_status(mut response: http::Response<h2::RecvStream>) -> String {
    if let Some(value) = response.headers().get("grpc-status") {
        return value.to_str().unwrap().to_owned();
    }
    while response.body_mut().data().await.is_some() {}
    response.body_mut().trailers().await.unwrap().unwrap()["grpc-status"]
        .to_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn oversized_command_rejected_before_append() {
    let (_root, cfg, raft, state, network) = rpc_fixture().await;
    bootstrap(&raft, &cfg).await;
    let (mut client, stop, server) =
        service_identity::serve(&cfg, &raft, &state, 1, "node-1").await;
    let (_, revision) = state.range(b"", 1).unwrap();
    let baseline = raft
        .with_raft_state(|state| state.log_ids.last().copied())
        .await
        .unwrap();
    let value = vec![1; 1024 * 1024];
    let ops = vec![put(b"a", &value, None), put(b"b", &value, None)];
    let store = RaftStore::from_node(super::Node {
        services: Arc::default(),
        assignment_id: raft_config::assignment("node-1"),
        cluster_digest: test_cluster(&cfg).digest,
        raft: raft.clone(),
        state: state.clone(),
        admin: Arc::new(crate::raft::admin::Admin::new(
            network.clone(),
            Default::default(),
        )),
        network,
        address: cfg.listen,
        rpc_timeout: WAIT,
        max_command_bytes: cfg.max_command_bytes,
        protocol: Arc::new(RwLock::new(())),
        lease_clock: Arc::default(),
        stop: None,
        worker: None,
        runtime: tokio::runtime::Handle::current(),
        log: None,
    });
    assert_eq!(
        store.txn(vec![], ops.clone(), vec![]).await,
        Err(MetaError::TooLarge)
    );
    let command = Command::Txn {
        compares: vec![],
        success: ops,
        failure: vec![],
    };
    let reply = client
        .forward(targeted(
            encode(&command).unwrap(),
            cfg.node_id,
            cfg.node_id,
        ))
        .await
        .unwrap()
        .into_inner();
    let result: WriteAttempt = crate::raft::decode(&reply.data).unwrap();
    assert!(matches!(result, Ok(Err(MetaError::TooLarge))));
    assert_eq!(
        raft.with_raft_state(|state| state.log_ids.last().copied())
            .await
            .unwrap(),
        baseline
    );
    assert_eq!(
        store.put(b"a".to_vec(), value, None).await.unwrap(),
        revision + 1
    );
    finish_server(stop, server).await;
}

#[tokio::test]
async fn malformed_snapshot_rejected_raft_keeps_running() {
    let (_root, cfg, raft, mut state, _) = rpc_fixture().await;
    let (io, stop, server) = serve_duplex(&cfg, &raft, &state);
    let mut client = connect_duplex(io, &cfg).await;
    bootstrap(&raft, &cfg).await;
    let snapshot = state
        .get_snapshot_builder()
        .await
        .build_snapshot()
        .await
        .unwrap();
    let vote = raft
        .with_raft_state(|state| *state.vote_ref())
        .await
        .unwrap();
    let mut meta = snapshot.meta.clone();
    meta.last_log_id.as_mut().unwrap().index += 10;
    let metadata = encode(&meta).unwrap().data;
    let good = fs::read(snapshot.snapshot.path()).unwrap();
    let mut wrong_checksum = good.clone();
    *wrong_checksum.last_mut().unwrap() ^= 1;
    let mut wrong_version = b"bad format".to_vec();
    wrong_version.extend(Sha256::digest(&wrong_version));
    // A correct transfer checksum is insufficient if the format, internal
    // checksum, or the supplied OpenRaft metadata do not match.
    for bytes in [wrong_version, wrong_checksum, good] {
        let header = crate::raft::rpc::SnapshotHeader {
            vote: encode(&vote).unwrap().data,
            snapshot_id: snapshot_id(&metadata).to_vec(),
            metadata: metadata.clone(),
            size: bytes.len() as u64,
            sha256: Sha256::digest(&bytes).to_vec(),
        };
        let frames = [
            Frame::Header(header),
            Frame::Chunk(SnapshotChunk {
                offset: 0,
                data: bytes,
            }),
        ];
        let mut reply = client
            .install_snapshot(targeted(
                stream::iter(frames.map(|frame| SnapshotFrame { frame: Some(frame) })),
                cfg.node_id,
                cfg.node_id,
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            reply.message().await.unwrap().unwrap().reply,
            Some(Reply::Offset(0))
        );
        assert_eq!(
            reply.message().await.unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            fs::read_dir(cfg.data_dir.join("snapshots-incoming"))
                .unwrap()
                .count(),
            0
        );
    }
    raft.client_write(Command::Put {
        key: b"healthy".to_vec(),
        value: vec![],
        lease: None,
    })
    .await
    .unwrap()
    .data
    .unwrap();
    assert!(state.get(b"healthy").unwrap().is_some());
    finish_server(stop, server).await;
}

#[tokio::test]
async fn shutdown_force_closes_after_grace() {
    let (_root, mut cfg, raft, state, _) = rpc_fixture().await;
    cfg.shutdown_grace_ms = 50;
    bootstrap(&raft, &cfg).await;
    let (io, stop, server) = serve_duplex(&cfg, &raft, &state);
    let mut client = connect_duplex(io, &cfg).await;
    let mut watch = state.watch(b"", 1).await.unwrap();
    let vote = openraft::type_config::alias::VoteOf::<crate::raft::TypeConfig>::new_committed(
        1,
        cfg.node_id,
    );
    let meta = openraft::type_config::alias::SnapshotMetaOf::<crate::raft::TypeConfig>::default();
    let metadata = encode(&meta).unwrap().data;
    let header = crate::raft::rpc::SnapshotHeader {
        vote: encode(&vote).unwrap().data,
        snapshot_id: snapshot_id(&metadata).to_vec(),
        metadata,
        size: 1,
        sha256: vec![0; 32],
    };
    let input = stream::iter([SnapshotFrame {
        frame: Some(Frame::Header(header)),
    }])
    .chain(stream::pending());
    let mut response = client
        .install_snapshot(targeted(input, 1, cfg.node_id))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        response.message().await.unwrap().unwrap().reply,
        Some(Reply::Offset(0))
    );

    let before = Instant::now();
    timeout(Duration::from_secs(2), finish_server(stop, server))
        .await
        .unwrap();
    assert!(before.elapsed() >= Duration::from_millis(cfg.shutdown_grace_ms));
    let next = timeout(WAIT, response.message()).await.unwrap();
    assert!(
        matches!(next, Err(_) | Ok(None)),
        "connection was not closed: {next:?}"
    );
    assert!(matches!(
        timeout(WAIT, watch.next()).await.unwrap(),
        Some(Err(MetaError::Unavailable(_)))
    ));
}

#[tokio::test]
async fn shutdown_releases_storage_for_reopen() {
    let root = tempfile::tempdir().unwrap();
    let certs = Certificates::new(root.path(), "reopen-ca");
    let cfg = local_config(root.path(), &certs, 1);
    let mut stopped_watch: Option<crate::WatchStream> = None;
    for round in 0..=20 {
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let node = check(
            1,
            &format!("open storage on round {round}"),
            super::Node::start_with_incoming(
                &cfg,
                cfg.listen,
                move |server_tls, connections, _| {
                    Ok(duplex_incoming(server_io, server_tls, connections))
                },
            )
            .await,
        );
        if let Some(mut watch) = stopped_watch.take() {
            // Keep the prior subscriber alive through reopening the database.
            loop {
                let item = watch.next().await.expect("watch sends a terminal error");
                if let Err(error) = item {
                    assert!(matches!(error, MetaError::Unavailable(_)));
                    assert!(watch.next().await.is_none());
                    break;
                }
            }
        }
        let store = RaftStore::from_node(node);
        let mut client = connect_duplex(client_io, &cfg).await;
        if round > 0 {
            store.node().raft.trigger().elect(true).await.unwrap();
        }
        store
            .node()
            .raft
            .wait(Some(WAIT))
            .metrics(
                |metrics| metrics.current_leader == Some(1) && applied_leader(metrics).is_some(),
                "single node ready after open",
            )
            .await
            .unwrap();
        client
            .probe(targeted(
                crate::raft::rpc::ProbeRequest {},
                cfg.node_id,
                cfg.node_id,
            ))
            .await
            .unwrap();
        if round > 0 {
            assert_eq!(
                store.get(b"key").await.unwrap().unwrap().value,
                vec![(round - 1) as u8]
            );
        }
        assert_eq!(
            store
                .put(b"key".to_vec(), vec![round as u8], None)
                .await
                .unwrap(),
            round + 1
        );
        let mut watch = store.watch(b"key", 1).await.unwrap();
        assert!(watch.next().await.unwrap().is_ok());
        store.node().raft.trigger().snapshot().await.unwrap();
        timeout(WAIT, store.shutdown()).await.unwrap().unwrap();
        stopped_watch = Some(watch);
    }
}

#[tokio::test]
async fn heartbeats_served_during_snapshot_staging() {
    use openraft::{entry::RaftEntry, type_config::alias::EntryOf};

    let root = tempfile::tempdir().unwrap();
    let certs = Certificates::new(root.path(), "cluster-ca");
    let source_cfg = local_config(root.path(), &certs, 1);
    let (_, client_tls) = tls::configs(&source_cfg.tls).unwrap();
    let network = Network::new(
        client_tls,
        1,
        WAIT,
        WAIT,
        source_cfg.max_rpc_message_bytes,
        test_cluster(&source_cfg).digest,
    );
    let (source, mut source_state) =
        raft_without_listener(&source_cfg.data_dir, 1, network.clone()).await;
    let mut cfg = source_cfg.clone();
    bootstrap(&source, &cfg).await;
    for index in 0..3 {
        source
            .client_write(Command::Put {
                key: vec![index],
                value: vec![index; crate::apply::MAX_VALUE_BYTES],
                lease: None,
            })
            .await
            .unwrap()
            .data
            .unwrap();
    }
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
    let heartbeat = encode(&AppendEntriesRequest::<TypeConfig> {
        vote,
        prev_log_id: None,
        entries: vec![],
        leader_commit: None,
    })
    .unwrap();
    // The property under test is that staging never delays a heartbeat long enough to
    // trigger an election; a blocked gate would deadlock the chunk/heartbeat lockstep below.
    let heartbeat_budget = Duration::from_millis(cfg.election_timeout_min_ms);

    cfg.node_id = 2;
    cfg.tls = certs.meta_peer(root.path(), "node-2");
    cfg.data_dir = root.path().join("follower");
    let (follower, follower_state) =
        raft_without_listener(&cfg.data_dir, cfg.node_id, network).await;
    let membership = &snapshot.meta.last_membership;
    let membership_log = membership.log_id().unwrap();
    follower
        .append_entries(AppendEntriesRequest {
            vote,
            prev_log_id: None,
            entries: vec![EntryOf::<TypeConfig>::new_membership(
                membership_log,
                membership.membership().clone(),
            )],
            leader_commit: Some(membership_log),
        })
        .await
        .unwrap()
        .unwrap();
    follower
        .wait(Some(WAIT))
        .metrics(
            |metrics| metrics.committed_membership_config.get_node(&1).is_some(),
            "bind snapshot sender before heartbeat checks",
        )
        .await
        .unwrap();
    let protocol = Arc::new(RwLock::new(()));
    let (io, stop, server) =
        serve_duplex_with_protocol(&cfg, &follower, &follower_state, Arc::clone(&protocol));
    let mut client = connect_duplex_as(io, &cfg, &source_cfg.tls).await;
    check_heartbeat(&mut client, &heartbeat, heartbeat_budget, "before staging").await;

    let (send, input) = mpsc::channel(1);
    send.send(SnapshotFrame {
        frame: Some(Frame::Header(snapshot_header(&vote, &snapshot).unwrap())),
    })
    .await
    .unwrap();
    let frames = stream::unfold(input, |mut input| async move {
        input.recv().await.map(|frame| (frame, input))
    });
    let mut response = timeout(
        WAIT,
        client.install_snapshot(targeted(frames, 1, cfg.node_id)),
    )
    .await
    .unwrap()
    .unwrap()
    .into_inner();
    let first = timeout(WAIT, response.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(first.reply, Some(Reply::Offset(0)));
    let path = fs::read_dir(cfg.data_dir.join("snapshots-incoming"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();

    let bytes = fs::read(snapshot.snapshot.path()).unwrap();
    assert!(bytes.len() > 4 * SNAPSHOT_CHUNK_BYTES);
    let mut offset = 0;
    for chunk in bytes.chunks(SNAPSHOT_CHUNK_BYTES) {
        send.send(SnapshotFrame {
            frame: Some(Frame::Chunk(SnapshotChunk {
                offset,
                data: chunk.to_vec(),
            })),
        })
        .await
        .unwrap();
        offset += chunk.len() as u64;
        timeout(WAIT, async {
            while tokio::fs::metadata(&path).await.unwrap().len() < offset {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("snapshot chunk reached staging");
        // The next chunk is held until this heartbeat is acknowledged.
        check_heartbeat(&mut client, &heartbeat, heartbeat_budget, "during staging").await;
    }

    // Keep the redb rewrite blocked after OpenRaft accepts the snapshot.
    let write = follower_state.begin_test_write().unwrap();
    drop(send);
    let last = snapshot.meta.last_log_id;
    timeout(WAIT, async {
        while follower
            .with_raft_state(|state| state.snapshot_meta.last_log_id)
            .await
            .unwrap()
            != last
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("OpenRaft accepted the staged snapshot");
    // OpenRaft queues PurgeLog behind snapshot durability, which also holds
    // later responses in its engine queue. Check our gate independently.
    drop(
        timeout(heartbeat_budget, protocol.read())
            .await
            .expect("protocol gate remained locked during the redb rewrite"),
    );
    assert!(
        follower_state.get(&[2]).unwrap().is_none(),
        "snapshot unexpectedly applied while the writer was held"
    );
    drop(write);

    let installed = timeout(WAIT, response.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(installed.reply, Some(Reply::Installed(_))));
    check_heartbeat(
        &mut client,
        &heartbeat,
        heartbeat_budget,
        "after installation",
    )
    .await;
    assert_eq!(
        follower_state.get(&[2]).unwrap().unwrap().value.len(),
        crate::apply::MAX_VALUE_BYTES
    );
    finish_server(stop, server).await;
    source.try_shutdown().await.unwrap();
}

async fn check_heartbeat(
    client: &mut Client,
    heartbeat: &crate::raft::rpc::Payload,
    budget: Duration,
    phase: &str,
) {
    let reply = timeout(
        budget,
        client.append_entries(targeted(heartbeat.clone(), 1, 2)),
    )
    .await
    .unwrap_or_else(|error| panic!("follower heartbeat {phase} exceeded {budget:?}: {error}"))
    .unwrap_or_else(|error| panic!("follower heartbeat {phase} failed: {error}"));
    let result: StreamAppendResult<TypeConfig> =
        crate::raft::decode(&reply.into_inner().data).unwrap();
    assert_eq!(result, Ok(None), "follower heartbeat {phase} was rejected");
}

#[tokio::test]
async fn interrupted_snapshot_resumes_at_received_offset() {
    timeout(WAIT, snapshot_resume_roundtrip()).await.unwrap();
}

async fn snapshot_resume_roundtrip() {
    let root = tempfile::tempdir().unwrap();
    let certs = Certificates::new(root.path(), "cluster-ca");
    let source_tls = certs.meta_peer(root.path(), "node-1");
    let (_, client_tls) = tls::configs(&source_tls).unwrap();
    let budget = Duration::from_millis(RPC_TIMEOUT_MS);
    let network = Network::new(
        client_tls,
        1,
        budget,
        budget,
        default_max_rpc_message_bytes(),
        [0; 32],
    );
    let (source, mut source_state) =
        raft_without_listener(&root.path().join("source"), 1, network.clone()).await;
    let (target, target_state) =
        raft_without_listener(&root.path().join("target"), 2, network).await;
    source
        .initialize(BTreeMap::from([(1, member(1, "localhost:1234"))]))
        .await
        .unwrap();
    source
        .wait(Some(WAIT))
        .current_leader(1, "source leader")
        .await
        .unwrap();

    let key = b"snapshotted";
    let value = vec![3; crate::apply::MAX_VALUE_BYTES];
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

    let mut cfg = local_config(root.path(), &certs, 2);
    cfg.peers = BTreeMap::from([(1, member(1, "localhost:1234"))]);
    cfg.initial_members = BTreeMap::from([(1, "node-1".into())]);
    cfg.peer_identities.insert("node-1".into());
    cfg.data_dir = root.path().join("target");
    let (client_io, stop, server) = serve_duplex(&cfg, &target, &target_state);
    let mut client = connect_duplex_as(client_io, &cfg, &source_tls).await;
    let mut watch = target_state.watch(key, 1).await.unwrap();
    let result = super::write(
        &target,
        &target_state,
        &RwLock::new(()),
        &Default::default(),
        Command::Delete { key: key.to_vec() },
        Instant::now() + WAIT,
    )
    .await;
    assert!(
        matches!(result, Err(super::WriteFailure::Rejected(forward)) if forward.leader_id.is_none())
    );

    let header = snapshot_header(&vote, &snapshot).unwrap();
    let bytes = fs::read(snapshot.snapshot.path()).unwrap();
    let chunk = SnapshotChunk {
        offset: 0,
        data: bytes[..SNAPSHOT_CHUNK_BYTES].to_vec(),
    };
    let input = stream::iter(
        [Frame::Header(header.clone()), Frame::Chunk(chunk)]
            .map(|frame| SnapshotFrame { frame: Some(frame) }),
    );
    let mut first = client
        .install_snapshot(targeted(input, 1, cfg.node_id))
        .await
        .unwrap()
        .into_inner();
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
    let mut resume = client
        .install_snapshot(targeted(input, 1, cfg.node_id))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        resume.message().await.unwrap().unwrap().reply,
        Some(Reply::Offset(super::SNAPSHOT_CHUNK_BYTES as u64))
    );
    assert_eq!(
        resume.message().await.unwrap_err().code(),
        tonic::Code::FailedPrecondition
    );

    send_snapshot(&mut client, 1, cfg.node_id, vote, snapshot, budget)
        .await
        .unwrap();
    assert_eq!(target_state.get(key).unwrap().unwrap().value, value);
    let batch = watch_batch(2, "deliver installed snapshot history", &mut watch).await;
    assert!(
        matches!(&batch.events[..], [WatchEvent::Put(entry)] if entry.key == key && entry.value == value)
    );
    drop(watch);
    source.shutdown().await.unwrap();
    assert_eq!(
        fs::read_dir(cfg.data_dir.join("snapshots-incoming"))
            .unwrap()
            .count(),
        0
    );
    finish_server(stop, server).await;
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

    let compact = check(
        leader_id,
        "compact first watch revision",
        leader
            .node()
            .raft
            .client_write(Command::Compact { floor: latest })
            .await,
    );
    check(leader_id, "apply compaction", compact.data);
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

#[tokio::test]
async fn raft_write_respects_the_rpc_deadline_while_waiting_to_submit() {
    let root = tempfile::tempdir().unwrap();
    let certs = Certificates::new(root.path(), "rpc-deadline-ca");
    let mut cfg = raft_config::config(
        &root.path().join("raft"),
        1,
        "node-1",
        "127.0.0.1:0".parse().unwrap(),
        certs.meta_peer(root.path(), "node-1"),
        &BTreeMap::from([(1, member(1, "localhost:1234"))]),
    );
    cfg.rpc_timeout_ms = RPC_TIMEOUT_MS;
    let node = super::Node::start_with_incoming(&cfg, cfg.listen, |_, _, _| {
        Ok(stream::pending::<
            Result<server::Connection<DuplexStream>, io::Error>,
        >())
    })
    .await
    .unwrap();
    let store = RaftStore::from_node(node);
    let key = b"rpc-deadline";
    assert!(store.get(key).await.unwrap().is_none());

    let gate = store.node().protocol.write().await;
    let local = store.leader_local();
    tokio::time::pause();
    {
        let deadline = Instant::now() + Duration::from_millis(cfg.rpc_timeout_ms);
        // Tokio's timer wheel resolves durations to milliseconds.
        let precision = Duration::from_millis(1);
        let write = local.put(key.to_vec(), vec![1], None);
        tokio::pin!(write);
        assert!(futures::poll!(&mut write).is_pending());
        tokio::time::sleep_until(deadline - precision).await;
        assert!(futures::poll!(&mut write).is_pending());
        let result = tokio::time::timeout_at(deadline + precision, &mut write)
            .await
            .expect("write still pending after the configured RPC deadline");
        assert!(matches!(
            result,
            Err(MetaError::Unavailable(message)) if message.contains("proposal deadline elapsed")
        ));
    }
    tokio::time::resume();
    drop(gate);

    assert!(store.get(key).await.unwrap().is_none());
    local.put(key.to_vec(), vec![1], None).await.unwrap();
    drop(local);
    store.shutdown().await.unwrap();
}

#[tokio::test]
async fn leader_local_metadata_requires_election_and_reads_applied_state() {
    let root = tempfile::tempdir().unwrap();
    let certs = Certificates::new(root.path(), "leader-local-ca");
    let cfg = local_config(root.path(), &certs, 1);
    let node = super::Node::start_with_incoming(&cfg, cfg.listen, |_, _, _| {
        Ok(stream::pending::<
            Result<server::Connection<DuplexStream>, io::Error>,
        >())
    })
    .await
    .unwrap();
    let store = RaftStore::from_node(node);
    let local = store.leader_local();
    let key = b"service-identity-bootstrap";
    assert!(store.get(key).await.unwrap().is_none());
    assert!(store.is_local_leader());
    local.put(key.to_vec(), vec![1], None).await.unwrap();
    let authoritative = local.get(key).await.unwrap().unwrap();
    let applied = store.applied_entry(key).unwrap().unwrap();
    assert_eq!(applied.mod_revision, authoritative.mod_revision);
    assert_eq!(applied.value, vec![1]);
    drop(local);
    store.shutdown().await.unwrap();
}
