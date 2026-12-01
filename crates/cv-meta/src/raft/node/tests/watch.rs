use std::{sync::Arc, time::Duration};

use futures::StreamExt;
use tempfile::TempDir;
use tokio::{sync::RwLock, time::timeout};

use crate::{MetaError, MetaStore, Op, RaftStore, Revision, WatchBatch, WatchEvent};

use super::{
    bootstrap, id, put, rpc_fixture, serve_duplex_with_protocol, watch_batch, Cluster, Command,
    MetaConfig, WAIT,
};

async fn single_node(configure: impl FnOnce(&mut MetaConfig)) -> (TempDir, RaftStore) {
    let (root, mut cfg, raft, state, network) = rpc_fixture().await;
    configure(&mut cfg);
    let protocol = Arc::new(RwLock::new(()));
    let (_client, stop, server) = serve_duplex_with_protocol(&cfg, &raft, &state, protocol.clone());
    bootstrap(&raft, &cfg).await;
    let store = RaftStore::from_node(
        super::super::Node {
            raft,
            state,
            network,
            address: cfg.listen,
            rpc_timeout: Duration::from_millis(cfg.rpc_timeout_ms),
            max_command_bytes: cfg.max_command_bytes,
            protocol,
            lease_clock: Arc::default(),
            stop: Some(stop),
            server: Some(server),
            lease_expiry: None,
        },
        Default::default(),
    );
    (root, store)
}

async fn write(store: &RaftStore, key: &[u8], value: &[u8]) -> Revision {
    store.put(key.to_vec(), value.to_vec(), None).await.unwrap()
}

fn assert_put(batch: WatchBatch, revision: Revision, key: &[u8], value: &[u8]) {
    assert_eq!(batch.revision, revision);
    assert!(
        matches!(batch.events.as_slice(), [WatchEvent::Put(entry)]
            if entry.key == key && entry.value == value && entry.mod_revision == revision),
        "expected a single put for {key:?} at {revision}, got {batch:?}",
    );
}

#[tokio::test]
async fn watch_prefix_receives_ordered_events() {
    let (_root, store) = single_node(|_| {}).await;
    let first = store
        .txn(
            vec![],
            vec![
                put(b"a/2", b"second", None),
                put(b"b/0", b"ignored", None),
                put(b"a/1", b"first", None),
            ],
            vec![],
        )
        .await
        .unwrap()
        .revision;
    let mut watch = store.watch(b"a/", first).await.unwrap();
    let replay = watch_batch(id(&store), "replay transaction", &mut watch).await;
    assert_eq!(replay.revision, first);
    assert!(matches!(
        replay.events.as_slice(),
        [WatchEvent::Put(second), WatchEvent::Put(first)]
            if second.key == b"a/2" && first.key == b"a/1"
    ));

    let skipped = write(&store, b"b/1", b"ignored").await;
    let deleted = store.delete(b"a/1".to_vec()).await.unwrap();
    let last = write(&store, b"a/3", b"live").await;
    assert_eq!([skipped, deleted, last], [first + 1, first + 2, first + 3]);
    assert_eq!(
        watch_batch(id(&store), "receive matching delete", &mut watch).await,
        WatchBatch {
            revision: deleted,
            events: vec![WatchEvent::Delete {
                key: b"a/1".to_vec(),
                mod_revision: deleted,
            }],
        }
    );
    assert_put(
        watch_batch(id(&store), "receive matching put", &mut watch).await,
        last,
        b"a/3",
        b"live",
    );
    store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn watch_survives_leader_change() {
    let mut cluster = Cluster::start(3).await;
    let leader_index = cluster.leader().await;
    let leader = &cluster.nodes[leader_index];
    let follower = &cluster.nodes[(leader_index + 1) % 3];
    let successor = &cluster.nodes[(leader_index + 2) % 3];
    let follower_id = id(follower);
    let old_leader_id = id(leader);
    let successor_id = id(successor);
    // Keep one watched node a follower so the other can become leader.
    follower.node().raft.runtime_config().elect(false);
    let mut watches = [
        (follower_id, follower.watch(b"a/", 1).await.unwrap()),
        (successor_id, successor.watch(b"a/", 1).await.unwrap()),
    ];
    let before = write(leader, b"a/1", b"before").await;
    for (node, watch) in &mut watches {
        assert_put(
            watch_batch(*node, "watch before election", watch).await,
            before,
            b"a/1",
            b"before",
        );
    }
    let queued = write(leader, b"a/2", b"queued").await;
    let replicated = successor.get(b"a/2").await.unwrap().unwrap();
    assert_eq!(replicated.mod_revision, queued);

    let old_leader = cluster.nodes.remove(leader_index);
    timeout(WAIT, old_leader.shutdown()).await.unwrap().unwrap();
    let leader = &cluster.nodes[cluster.leader().await];
    assert_ne!(id(leader), old_leader_id);
    assert_eq!(id(leader), successor_id);
    let after = write(leader, b"a/3", b"after").await;
    let last = write(leader, b"a/4", b"last").await;
    assert_eq!([queued, after, last], [before + 1, before + 2, before + 3]);

    for (node, watch) in &mut watches {
        for (revision, key, value) in [
            (queued, &b"a/2"[..], &b"queued"[..]),
            (after, b"a/3", b"after"),
            (last, b"a/4", b"last"),
        ] {
            assert_put(
                watch_batch(*node, "continue watch through election", watch).await,
                revision,
                key,
                value,
            );
        }
    }
    cluster.shutdown().await;
    for (_, mut watch) in watches {
        assert!(matches!(
            timeout(WAIT, watch.next()).await.unwrap(),
            Some(Err(MetaError::Unavailable(_)))
        ));
    }
}

#[tokio::test]
async fn compacted_watch_recovers_without_gap() {
    let (_root, store) = single_node(|_| {}).await;
    let old = write(&store, b"a/1", b"old").await;
    let mut stale = store.watch(b"a/", old).await.unwrap();
    let floor = write(&store, b"a/1", b"listed").await;
    let command = Command::Compact { floor };
    assert!(matches!(
        store.propose(command.clone()).await,
        Err(MetaError::InvalidArgument(_))
    ));
    store
        .node()
        .raft
        .client_write(command)
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(
        store.watch(b"a/", old).await.err(),
        Some(MetaError::Compacted { floor })
    );
    assert_eq!(
        timeout(WAIT, stale.next()).await.unwrap(),
        Some(Err(MetaError::Compacted { floor }))
    );
    assert_eq!(stale.next().await, None);

    let (entries, listed_at) = store.range(b"a/", usize::MAX).await.unwrap();
    assert_eq!(listed_at, floor);
    assert!(
        matches!(entries.as_slice(), [entry] if entry.key == b"a/1" && entry.value == b"listed")
    );
    let between = store
        .txn(
            vec![],
            vec![
                Op::Delete {
                    key: b"a/1".to_vec(),
                },
                put(b"a/2", b"between", None),
            ],
            vec![],
        )
        .await
        .unwrap()
        .revision;
    let mut watch = store.watch(b"a/", listed_at + 1).await.unwrap();
    let live = write(&store, b"a/3", b"live").await;
    let replay = watch_batch(id(&store), "replay changes made after listing", &mut watch).await;
    assert_eq!(replay.revision, listed_at + 1);
    assert!(matches!(
        replay.events.as_slice(),
        [WatchEvent::Delete { key, mod_revision }, WatchEvent::Put(entry)]
            if key == b"a/1" && *mod_revision == between && entry.key == b"a/2"
                && entry.value == b"between" && entry.mod_revision == between
    ));
    assert_put(
        watch_batch(
            id(&store),
            "continue from replay into live events",
            &mut watch,
        )
        .await,
        live,
        b"a/3",
        b"live",
    );
    store.shutdown().await.unwrap();
}

#[tokio::test]
async fn auto_compaction_keeps_watch_history_window() {
    const WINDOW: u64 = 3;
    let (_root, store) = single_node(|cfg| {
        cfg.watch_history = WINDOW;
        cfg.watch_compaction_interval_ms = 20;
    })
    .await;
    let mut latest = 0;
    for target in [WINDOW + 1, WINDOW + 6] {
        while latest < target {
            latest = write(&store, b"a/1", b"value").await;
        }
        let floor = latest - WINDOW + 1;
        let state = &store.node().state;
        store
            .node()
            .raft
            .wait(Some(WAIT))
            .metrics(
                |_| state.watch_start(floor - 1) == Err(MetaError::Compacted { floor }),
                format!("automatic compaction reaches floor {floor}"),
            )
            .await
            .unwrap();
        let mut watch = store.watch(b"a/", floor).await.unwrap();
        for revision in floor..=latest {
            assert_put(
                watch_batch(id(&store), "replay retained revision", &mut watch).await,
                revision,
                b"a/1",
                b"value",
            );
        }
    }
    store.shutdown().await.unwrap();
}
