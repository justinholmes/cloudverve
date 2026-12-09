#![cfg(unix)]

mod common;
#[path = "../../cv-meta/test-support/raft_config.rs"]
mod raft_config;

use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use cv_fabric::{CredentialKind, PeerIdentity};
use cv_meta::{MemberNode, MetaConfig, MetaStore, RaftStore, TlsPaths, WatchEvent};
use cv_node_inventory::MAX_INVENTORY_BYTES;
use cv_registry::{NodeAssignment, RegistryError, RegistryRepo, Role};
use futures::StreamExt;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use tokio::time::{timeout, Instant};
use uuid::Uuid;

use common::*;

const LEASE_TTL_S: u32 = 3;

fn config(root: &Path) -> MetaConfig {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_key = KeyPair::generate().unwrap();
    let ca_pem = ca_params.self_signed(&ca_key).unwrap().pem();
    let issuer = Issuer::new(ca_params, ca_key);
    let mut leaf =
        CertificateParams::new(vec![CredentialKind::MetaPeer.san().into(), NODE.into()]).unwrap();
    leaf.distinguished_name.push(DnType::CommonName, NODE);
    leaf.distinguished_name
        .push(DnType::OrganizationalUnitName, "meta-peer");
    leaf.distinguished_name.push(
        DnType::CustomDnType(vec![2, 5, 4, 5]),
        raft_config::assignment(NODE),
    );
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ClientAuth,
        ExtendedKeyUsagePurpose::ServerAuth,
    ];
    let key = KeyPair::generate().unwrap();
    let paths = TlsPaths {
        ca: root.join("ca.pem"),
        cert: root.join("meta-peer.pem"),
        key: root.join("meta-peer.key"),
    };
    fs::write(&paths.ca, ca_pem).unwrap();
    let leaf = leaf.signed_by(&key, &issuer).unwrap();
    let peer = PeerIdentity::from_leaf(leaf.der()).unwrap();
    assert_eq!(peer.kind(), CredentialKind::MetaPeer);
    assert_eq!(peer.node_id(), NODE);
    fs::write(&paths.cert, leaf.pem()).unwrap();
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&paths.key)
        .unwrap()
        .write_all(key.serialize_pem().as_bytes())
        .unwrap();
    let peers = BTreeMap::from([(
        1,
        MemberNode {
            addr: "localhost:1234".into(),
            node_id: NODE.into(),
        },
    )]);
    raft_config::config(
        &root.join("raft"),
        1,
        NODE,
        "127.0.0.1:0".parse().unwrap(),
        paths,
        &peers,
    )
}

async fn start(mut config: MetaConfig) -> (Arc<RaftStore>, Arc<AtomicU64>) {
    config.rpc_timeout_ms = 30_000;
    // Lease time advances only after the registration and watch are in place.
    // Raft runs on a separate runtime from the test, with real RPC timers.
    let time_ms = Arc::new(AtomicU64::new(0));
    let clock = time_ms.clone();
    let start = Instant::now();
    let store = RaftStore::start_with_lease_clock(config, move || {
        start + Duration::from_millis(clock.load(Ordering::SeqCst))
    })
    .await
    .unwrap();
    store
        .get(NODE_KEY)
        .await
        .expect("Raft did not become ready for a linearizable read");
    (Arc::new(store), time_ms)
}

#[tokio::test]
async fn raft_replacement_races_stale_publication_and_renewal() {
    let root = tempfile::tempdir().unwrap();
    let (store, _) = start(config(root.path())).await;
    let repo = RegistryRepo::new(store.clone(), REGION).unwrap();
    let node = assignment();
    repo.admit(&node, operator()).await.unwrap();
    let initial = request(0, 1);
    assert_eq!(repo.register(&node, &initial).await.unwrap(), 1);
    let old = store.get(ALIVE_KEY).await.unwrap().unwrap();
    let mut left = request(1, 2);
    left.inventory.kernel_version = "left".into();
    let mut right = request(1, 3);
    right.inventory.kernel_version = "right".into();
    let (a, b, publish, renew) = tokio::join!(
        repo.register(&node, &left),
        repo.register(&node, &right),
        repo.publish_inventory(&node, 1, &initial.inventory),
        repo.renew(&node, 1),
    );
    let winner = match (a, b) {
        (Ok(2), Err(RegistryError::StaleGeneration { current: 2 })) => left,
        (Err(RegistryError::StaleGeneration { current: 2 }), Ok(2)) => right,
        other => panic!("expected one takeover: {other:?}"),
    };
    assert!(matches!(
        publish,
        Ok(()) | Err(RegistryError::StaleGeneration { current: 2 })
    ));
    assert!(matches!(
        renew,
        Ok(15) | Err(RegistryError::StaleGeneration { current: 2 })
    ));
    let alive = store.get(ALIVE_KEY).await.unwrap().unwrap();
    let inventory = store.get(INVENTORY_KEY).await.unwrap().unwrap();
    assert_eq!(alive.create_revision, old.create_revision);
    assert_eq!(alive.mod_revision, inventory.mod_revision);
    assert_eq!(alive.lease, inventory.lease);
    assert_ne!(alive.lease, old.lease);
    assert!(matches!(
        repo.renew(&node, 1).await,
        Err(RegistryError::StaleGeneration { current: 2 })
    ));
    assert_eq!(repo.renew(&node, 2).await.unwrap(), 15);
    assert_eq!(repo.register(&node, &winner).await.unwrap(), 2);
    let live = repo.get(NODE).await.unwrap().unwrap();
    assert!(live.alive);
    assert_eq!(live.inventory, Some(winner.inventory));
    drop(repo);
    Arc::into_inner(store).unwrap().shutdown().await.unwrap();
}

#[tokio::test]
async fn raft_expiry_removes_both_keys_after_inventory_republish() {
    let root = tempfile::tempdir().unwrap();
    let (store, time_ms) = start(config(root.path())).await;
    let repo = RegistryRepo::new(store.clone(), REGION)
        .unwrap()
        .with_lease_ttl(LEASE_TTL_S)
        .unwrap();
    let node = assignment();
    repo.admit(&node, operator()).await.unwrap();
    let mut initial = request(0, 1);
    repo.register(&node, &initial).await.unwrap();
    initial.inventory.kernel_version = "latest".into();
    repo.publish_inventory(&node, 1, &initial.inventory)
        .await
        .unwrap();
    let record = store.get(NODE_KEY).await.unwrap().unwrap();
    let alive = store.get(ALIVE_KEY).await.unwrap().unwrap();
    let inventory = store.get(INVENTORY_KEY).await.unwrap().unwrap();
    assert_eq!(alive.lease, inventory.lease);
    assert!(inventory.mod_revision > alive.mod_revision);

    let mut watch = store
        .watch(b"nodes/", inventory.mod_revision + 1)
        .await
        .unwrap();
    time_ms.store(u64::from(LEASE_TTL_S) * 1_000, Ordering::SeqCst);
    let expiry = timeout(Duration::from_secs(30), watch.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        expiry.events,
        [ALIVE_KEY, INVENTORY_KEY].map(|key| WatchEvent::Delete {
            key: key.to_vec(),
            mod_revision: expiry.revision,
        })
    );
    assert_eq!(store.get(NODE_KEY).await.unwrap().unwrap(), record);
    let dead = repo.get(NODE).await.unwrap().unwrap();
    assert!(!dead.alive);
    assert!(dead.inventory.is_none());
    assert!(!dead.placement_eligible(Role::Compute));
    assert_eq!(repo.register(&node, &request(1, 2)).await.unwrap(), 2);
    let live = repo.get(NODE).await.unwrap().unwrap();
    assert!(live.placement_eligible(Role::Compute));
    assert!(store.get(ALIVE_KEY).await.unwrap().unwrap().create_revision > expiry.revision);
    drop(watch);
    drop(repo);
    Arc::into_inner(store).unwrap().shutdown().await.unwrap();
}

#[tokio::test]
async fn raft_takeover_at_expiry_has_consistent_liveness() {
    let root = tempfile::tempdir().unwrap();
    let (store, time_ms) = start(config(root.path())).await;
    let repo = RegistryRepo::new(store.clone(), REGION)
        .unwrap()
        .with_lease_ttl(LEASE_TTL_S)
        .unwrap();
    let node = assignment();
    repo.admit(&node, operator()).await.unwrap();
    assert_eq!(repo.register(&node, &request(0, 1)).await.unwrap(), 1);
    let old = store.get(ALIVE_KEY).await.unwrap().unwrap();
    let mut watch = store.watch(b"nodes/", old.mod_revision + 1).await.unwrap();

    time_ms.store(u64::from(LEASE_TTL_S) * 1_000, Ordering::SeqCst);
    assert_eq!(repo.register(&node, &request(1, 2)).await.unwrap(), 2);
    let alive = store.get(ALIVE_KEY).await.unwrap().unwrap();
    let inventory = store.get(INVENTORY_KEY).await.unwrap().unwrap();
    assert_eq!(alive.lease, inventory.lease);
    assert_ne!(alive.lease, old.lease);
    let first = timeout(Duration::from_secs(30), watch.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    if alive.create_revision == old.create_revision {
        assert_eq!(first.revision, alive.mod_revision);
        assert_eq!(first.events.len(), 3);
        assert!(first
            .events
            .iter()
            .all(|event| matches!(event, WatchEvent::Put(_))));
    } else {
        assert_eq!(
            first.events,
            [ALIVE_KEY, INVENTORY_KEY].map(|key| WatchEvent::Delete {
                key: key.to_vec(),
                mod_revision: first.revision,
            })
        );
        assert_eq!(alive.create_revision, inventory.create_revision);
        assert!(alive.create_revision > first.revision);
    }
    assert!(repo.get(NODE).await.unwrap().unwrap().alive);
    drop(watch);
    drop(repo);
    Arc::into_inner(store).unwrap().shutdown().await.unwrap();
}

#[tokio::test]
async fn raft_registration_uses_the_configured_command_budget() {
    let root = tempfile::tempdir().unwrap();
    let mut config = config(root.path());
    let limit = MAX_INVENTORY_BYTES + 4096 + 64;
    config.max_command_bytes = limit;
    let (store, _) = start(config).await;
    let repo = RegistryRepo::new(store.clone(), REGION).unwrap();
    let node = assignment();
    let mut fields = operator();
    fields.labels.insert("long".into(), "x".repeat(4096));
    repo.admit(&node, fields.clone()).await.unwrap();
    let before = store.range(b"", usize::MAX).await.unwrap();
    let mut initial = request(0, 1);
    initial.inventory.kernel_version.clear();
    let overhead = initial.inventory.serialized_size().unwrap();
    initial.inventory.kernel_version = "x".repeat(MAX_INVENTORY_BYTES - overhead);
    assert_eq!(
        initial.inventory.serialized_size().unwrap(),
        MAX_INVENTORY_BYTES
    );
    let overage = match repo.register(&node, &initial).await {
        Err(RegistryError::RegistrationTooLarge {
            bytes,
            limit: configured,
        }) if bytes > limit && configured == limit => bytes - limit,
        other => panic!("expected registration to exceed the configured budget: {other:?}"),
    };
    assert_eq!(store.range(b"", usize::MAX).await.unwrap(), before);

    // Adjust the JSON label by the preflight's actual overage. The other
    // assignments have the same encoded key lengths. Keeping the request
    // identical also keeps the serialized registration fingerprint the same.
    let label = fields.labels.get_mut("long").unwrap();
    let at_limit = label.len().checked_sub(overage).unwrap();
    label.truncate(at_limit + 1);
    let one_over = NodeAssignment::new(REGION, "node-b", Uuid::from_u128(101)).unwrap();
    repo.admit(&one_over, fields.clone()).await.unwrap();
    let before = store.range(b"", usize::MAX).await.unwrap();
    assert!(matches!(
        repo.register(&one_over, &initial).await,
        Err(RegistryError::RegistrationTooLarge { bytes, limit: configured })
            if bytes == limit + 1 && configured == limit
    ));
    assert_eq!(store.range(b"", usize::MAX).await.unwrap(), before);

    fields.labels.get_mut("long").unwrap().truncate(at_limit);
    let exact = NodeAssignment::new(REGION, "node-c", Uuid::from_u128(102)).unwrap();
    repo.admit(&exact, fields).await.unwrap();
    assert_eq!(repo.register(&exact, &initial).await.unwrap(), 1);
    drop(repo);
    Arc::into_inner(store).unwrap().shutdown().await.unwrap();
}
