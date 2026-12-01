use std::collections::BTreeSet;

use super::*;
use crate::{
    raft::{
        admin::{AdminRequest, AdminResponse},
        network::WriteAttempt,
    },
    ClusterMember,
};

#[tokio::test]
async fn rpc_to_wrong_node_id_rejected() {
    use crate::raft::rpc::{Payload, ProbeRequest, ReadIndexRequest};

    let (_root, cfg, raft, state, _) = rpc_fixture().await;
    let (io, stop, server) = serve_duplex(&cfg, &raft, &state);
    let mut client = connect_duplex(io, &cfg).await;
    let other = cfg.node_id + 1;
    let failures = [
        client
            .append_entries(targeted(Payload::default(), other))
            .await
            .unwrap_err(),
        client
            .vote(targeted(Payload::default(), other))
            .await
            .unwrap_err(),
        client
            .pre_vote(targeted(Payload::default(), other))
            .await
            .unwrap_err(),
        client
            .install_snapshot(targeted(stream::empty::<SnapshotFrame>(), other))
            .await
            .unwrap_err(),
        client
            .forward(targeted(Payload::default(), other))
            .await
            .unwrap_err(),
        client
            .admin(targeted(Payload::default(), other))
            .await
            .unwrap_err(),
        client
            .read_index(targeted(ReadIndexRequest {}, other))
            .await
            .unwrap_err(),
        client
            .probe(targeted(ProbeRequest {}, other))
            .await
            .unwrap_err(),
        client.forward(Payload::default()).await.unwrap_err(),
    ];
    assert!(failures
        .iter()
        .all(|status| status.code() == tonic::Code::FailedPrecondition));
    let reply = client
        .probe(targeted(ProbeRequest {}, cfg.node_id))
        .await
        .unwrap();
    assert_eq!(reply.into_inner().node_id, cfg.node_id);
    finish_server(stop, server).await;
}

#[tokio::test]
async fn duplicate_detected_across_case_and_root_dot() {
    let (_root, cfg, raft, state, _) = rpc_fixture().await;
    let (io, stop, server) = serve_duplex(&cfg, &raft, &state);
    let mut client = connect_duplex(io, &cfg).await;
    bootstrap(&raft, &cfg).await;
    let request = AdminRequest::AddLearner {
        id: 2,
        addr: "https://LOCALHOST.:01234".into(),
    };
    let result = send_admin(&mut client, cfg.node_id, &request).await;
    assert!(
        matches!(result, Ok(Err(MetaError::InvalidArgument(message))) if message.contains("duplicate Raft peer endpoint localhost:1234"))
    );
    finish_server(stop, server).await;
}

#[tokio::test]
async fn address_with_userinfo_rejected() {
    let (_root, mut cfg, raft, state, _) = rpc_fixture().await;
    cfg.peers.insert(1, "legacy:secret@LOCALHOST.:01234".into());
    let (io, stop, server) = serve_duplex(&cfg, &raft, &state);
    let mut client = connect_duplex(io, &cfg).await;
    // Bootstrap through OpenRaft directly to simulate membership persisted by an older release.
    bootstrap(&raft, &cfg).await;
    let address = "https://new:secret@peer.invalid:443";
    for request in [
        AdminRequest::AddLearner {
            id: 2,
            addr: address.into(),
        },
        AdminRequest::UpdateAddress {
            id: 1,
            addr: address.into(),
        },
    ] {
        let result = send_admin(&mut client, cfg.node_id, &request).await;
        assert!(
            matches!(result, Ok(Err(MetaError::InvalidArgument(message))) if message.contains("invalid Raft peer address") && !message.contains("secret"))
        );
    }
    let result = send_admin(&mut client, cfg.node_id, &AdminRequest::Status).await;
    let Ok(Ok(AdminResponse::Status(status))) = result else {
        panic!("expected cluster status");
    };
    assert_eq!(status.members[&1].addr, "localhost.:1234");
    finish_server(stop, server).await;
}

async fn send_admin(
    client: &mut MetaRpcClient<Channel>,
    id: u64,
    request: &AdminRequest,
) -> WriteAttempt<AdminResponse> {
    let reply = client
        .admin(targeted(encode(request).unwrap(), id))
        .await
        .unwrap();
    crate::raft::decode(&reply.into_inner().data).unwrap()
}

async fn new_nodes(voters: u64, count: u64) -> (TempDir, Vec<(MetaConfig, TcpListener)>) {
    let root = tempfile::tempdir().unwrap();
    let certs = Certificates::new(root.path(), "membership-ca");
    let mut listeners = Vec::new();
    let mut peers = BTreeMap::new();
    for node_id in 1..=count {
        let listener = TcpListener::bind((LOOPBACK, 0)).await.unwrap();
        if node_id <= voters {
            peers.insert(node_id, listener.local_addr().unwrap().to_string());
        }
        listeners.push(listener);
    }
    let nodes = (1..=count)
        .zip(listeners)
        .map(|(id, listener)| {
            let mut cfg = config(
                root.path(),
                &certs,
                id,
                listener.local_addr().unwrap(),
                peers.clone(),
            );
            cfg.promotion_max_lag = 0;
            (cfg, listener)
        })
        .collect();
    (root, nodes)
}

async fn start((cfg, listener): (MetaConfig, TcpListener)) -> RaftStore {
    RaftStore::start_with_listener(cfg, listener).await.unwrap()
}

async fn wait_matched(leader: &RaftStore, ids: &[u64]) {
    leader
        .node()
        .raft
        .wait(Some(WAIT))
        .metrics(
            |metrics| {
                ids.iter().all(|id| {
                    metrics
                        .replication
                        .as_ref()
                        .and_then(|peers| peers.get(id))
                        .and_then(Option::as_ref)
                        .is_some_and(|matched| Some(matched.index) == metrics.last_log_index)
                })
            },
            "learners match the leader log tip",
        )
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_membership_changes_serialized() {
    let (_root, configs) = new_nodes(1, 3).await;
    let mut nodes = Vec::new();
    for cfg in configs {
        nodes.push(start(cfg).await);
    }
    let leader = &nodes[0];
    leader.initialize().await.unwrap();
    for learner in &nodes[1..] {
        leader
            .add_learner(id(learner), learner.local_addr().to_string())
            .await
            .unwrap();
    }
    wait_matched(leader, &[2, 3]).await;

    let blocked = leader.node().state.begin_test_write().unwrap();
    let remove = async {
        leader
            .node()
            .raft
            .wait(Some(WAIT))
            .metrics(
                |metrics| {
                    metrics
                        .membership_config
                        .membership()
                        .get_joint_config()
                        .len()
                        == 2
                },
                "promotion entered joint consensus before removal",
            )
            .await
            .unwrap();
        let remove = leader.remove(3);
        tokio::pin!(remove);
        assert!(futures::poll!(&mut remove).is_pending());
        drop(blocked);
        remove.await
    };
    let (promote, remove) = timeout(WAIT, async { tokio::join!(leader.promote([2, 3]), remove) })
        .await
        .unwrap();
    promote.unwrap();
    remove.unwrap();
    let status = leader.status().await.unwrap();
    assert_eq!(status.members.keys().copied().collect::<Vec<_>>(), [1, 2]);
    assert!(status.members[&2].voter);
    for node in nodes {
        node.shutdown().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn update_address_requires_identity_match() {
    let (root, mut configs) = new_nodes(3, 4).await;
    let outsider = start(configs.pop().unwrap()).await;
    let restart: Vec<_> = configs.iter().map(|(cfg, _)| cfg.clone()).collect();
    let mut nodes = Vec::new();
    for cfg in configs {
        nodes.push(start(cfg).await);
    }
    let mut cluster = Cluster { nodes, _root: root };
    cluster.nodes[0].initialize().await.unwrap();
    let leader = cluster.leader().await;
    let moved = (leader + 1) % cluster.nodes.len();
    let target = id(&cluster.nodes[moved]);
    let old_address = cluster.nodes[moved].local_addr().to_string();
    let error = cluster.nodes[(leader + 2) % 3]
        .update_address(target, outsider.local_addr().to_string())
        .await
        .unwrap_err();
    assert!(
        matches!(error, MetaError::InvalidArgument(message) if message.contains("does not identify Raft node"))
    );
    assert_eq!(
        cluster.nodes[leader].status().await.unwrap().members[&target].addr,
        old_address
    );

    // Bind the new address before releasing the old listener so the test always moves ports.
    let listener = TcpListener::bind((LOOPBACK, 0)).await.unwrap();
    let mut cfg = restart[moved].clone();
    cfg.listen = listener.local_addr().unwrap();
    cfg.peers.clear();
    let new_address = cfg.listen.to_string();
    cluster.nodes.remove(moved).shutdown().await.unwrap();
    cluster.nodes.insert(moved, start((cfg, listener)).await);
    cluster.nodes[leader]
        .update_address(target, format!("https://{new_address}"))
        .await
        .unwrap();
    let revision = cluster.nodes[leader]
        .put(b"after migration".to_vec(), b"dialed".to_vec(), None)
        .await
        .unwrap();
    let entry = cluster.nodes[moved]
        .get(b"after migration")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(entry.mod_revision, revision);
    assert_eq!(entry.value, b"dialed");
    assert_eq!(
        cluster.nodes[moved].status().await.unwrap().members[&target].addr,
        new_address
    );
    outsider.shutdown().await.unwrap();
    cluster.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn add_learner_catch_up_then_promote_to_voter() {
    let (root, mut configs) = new_nodes(3, 4).await;
    let learner = configs.pop().unwrap();
    let learner_addr = learner.0.listen.to_string();
    let mut nodes = Vec::new();
    for cfg in configs {
        nodes.push(start(cfg).await);
    }
    let cluster = Cluster { nodes, _root: root };
    cluster.nodes[0].initialize().await.unwrap();
    let leader = cluster.leader().await;
    let follower = &cluster.nodes[(leader + 1) % cluster.nodes.len()];
    let leader = &cluster.nodes[leader];
    let before = follower.status().await.unwrap();
    assert_eq!(before.leader, Some(id(leader)));
    assert!(before.term > 0);

    let learner = start(learner).await;
    leader
        .put(b"membership".to_vec(), b"value".to_vec(), None)
        .await
        .unwrap();
    follower.add_learner(4, &learner_addr).await.unwrap();
    let added = follower.status().await.unwrap();
    assert_eq!(
        added.members[&4],
        ClusterMember {
            addr: learner_addr.clone(),
            voter: false
        }
    );
    assert!(added.applied > before.applied);
    wait_matched(leader, &[4]).await;
    follower.promote([4]).await.unwrap();
    assert_eq!(
        learner.get(b"membership").await.unwrap().unwrap().value,
        b"value"
    );
    let promoted = follower.status().await.unwrap();
    assert_eq!(
        promoted.members[&4],
        ClusterMember {
            addr: learner_addr,
            voter: true
        }
    );
    assert!(promoted.applied > added.applied);

    leader.node().raft.trigger().snapshot().await.unwrap();
    leader
        .node()
        .raft
        .wait(Some(WAIT))
        .metrics(
            |metrics| metrics.snapshot.map(|log| log.index) >= promoted.applied,
            "snapshot includes the promotion",
        )
        .await
        .unwrap();
    assert!(follower.status().await.unwrap().snapshot_index >= promoted.applied);
    learner.shutdown().await.unwrap();
    cluster.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn remove_voter_cluster_keeps_quorum() {
    let mut cluster = Cluster::start(3).await;
    let leader = cluster.leader().await;
    let requester = (leader + 1) % cluster.nodes.len();
    let removed = leader;
    let removed_id = id(&cluster.nodes[removed]);
    let term = cluster.nodes[requester].status().await.unwrap().term;
    cluster.nodes[requester].remove(removed_id).await.unwrap();
    cluster.nodes.remove(removed).shutdown().await.unwrap();
    let leader = cluster.leader().await;
    let survivor = &cluster.nodes[(leader + 1) % cluster.nodes.len()];
    let status = survivor.status().await.unwrap();
    assert_ne!(status.leader, Some(removed_id));
    assert!(status.term > term);
    assert_eq!(status.members.len(), 2);
    assert!(status.members.values().all(|member| member.voter));
    assert!(!status.members.contains_key(&removed_id));
    survivor
        .put(b"after removal".to_vec(), b"quorum".to_vec(), None)
        .await
        .unwrap();
    assert_eq!(
        cluster.nodes[leader]
            .get(b"after removal")
            .await
            .unwrap()
            .unwrap()
            .value,
        b"quorum"
    );
    cluster.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn restart_during_membership_change_recovers() {
    let (_root, configs) = new_nodes(1, 3).await;
    let mut restart = Vec::new();
    let mut nodes = Vec::new();
    for (mut cfg, listener) in configs {
        cfg.peers.clear();
        restart.push(cfg.clone());
        if cfg.node_id == 1 {
            cfg.peers.insert(1, cfg.listen.to_string());
        }
        nodes.push(start((cfg, listener)).await);
    }
    let leader = &nodes[0];
    leader.initialize().await.unwrap();
    for learner in &nodes[1..] {
        leader
            .add_learner(id(learner), learner.local_addr().to_string())
            .await
            .unwrap();
    }
    wait_matched(leader, &[2, 3]).await;

    // Block joint apply so OpenRaft cannot submit the uniform entry before the caller is interrupted.
    let blocked = leader.node().state.begin_test_write().unwrap();
    {
        let promote = leader.promote([2, 3]);
        tokio::pin!(promote);
        let waiter = leader.node().raft.wait(Some(WAIT));
        let wait = waiter.metrics(
            |metrics| {
                metrics
                    .membership_config
                    .membership()
                    .get_joint_config()
                    .len()
                    == 2
            },
            "joint configuration was appended",
        );
        tokio::select! {
            result = &mut promote => panic!("promotion completed before joint apply: {result:?}"),
            joint = wait => { joint.unwrap(); }
        }
    }
    drop(blocked);
    for node in &nodes {
        node.node()
            .raft
            .wait(Some(WAIT))
            .metrics(
                |metrics| {
                    let joint = &metrics.committed_membership_config;
                    joint.membership().get_joint_config().len() == 2
                        && metrics.last_applied.as_ref() >= joint.log_id().as_ref()
                },
                "joint configuration persisted and applied",
            )
            .await
            .unwrap();
    }
    for node in nodes {
        node.shutdown().await.unwrap();
    }

    let mut nodes = Vec::new();
    for cfg in restart {
        nodes.push(RaftStore::start(cfg).await.unwrap());
    }
    let cluster = Cluster { nodes, _root };
    let leader = cluster.leader().await;
    let follower = &cluster.nodes[(leader + 1) % cluster.nodes.len()];
    let status = follower.status().await.unwrap();
    for node in &cluster.nodes {
        assert_eq!(
            status.members[&id(node)].addr,
            node.local_addr().to_string()
        );
        assert!(status.members[&id(node)].voter);
    }
    follower.remove(99).await.unwrap();
    for node in &cluster.nodes {
        node.node()
            .raft
            .wait(Some(WAIT))
            .metrics(
                |metrics| {
                    metrics
                        .committed_membership_config
                        .membership()
                        .get_joint_config()
                        == &[BTreeSet::from([1, 2, 3])]
                },
                "promotion recovered to the uniform configuration",
            )
            .await
            .unwrap();
    }
    follower
        .put(b"after restart".to_vec(), b"recovered".to_vec(), None)
        .await
        .unwrap();
    assert_eq!(
        cluster.nodes[leader]
            .get(b"after restart")
            .await
            .unwrap()
            .unwrap()
            .value,
        b"recovered"
    );
    cluster.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn promote_lagging_learner_rejected() {
    let (_root, mut configs) = new_nodes(1, 2).await;
    let learner = start(configs.pop().unwrap()).await;
    let leader = start(configs.pop().unwrap()).await;
    leader.initialize().await.unwrap();
    leader
        .add_learner(2, learner.local_addr().to_string())
        .await
        .unwrap();
    wait_matched(&leader, &[2]).await;
    learner.shutdown().await.unwrap();
    leader
        .put(b"while learner is down".to_vec(), vec![], None)
        .await
        .unwrap();
    let before = leader.status().await.unwrap();
    let error = leader.promote([2]).await.unwrap_err();
    assert!(
        matches!(error, MetaError::InvalidArgument(message) if message.contains("learner 2 is not caught up"))
    );
    assert_eq!(leader.status().await.unwrap(), before);
    assert!(!before.members[&2].voter);
    leader.shutdown().await.unwrap();
}

#[tokio::test]
async fn admin_grpc_checks_membership_and_last_voter_without_tcp() {
    let (_root, cfg, raft, state, _) = rpc_fixture().await;
    let (io, stop, server) = serve_duplex(&cfg, &raft, &state);
    let mut client = connect_duplex(io, &cfg).await;
    bootstrap(&raft, &cfg).await;

    let reply = client
        .admin(targeted(
            encode(&AdminRequest::Remove(1)).unwrap(),
            cfg.node_id,
        ))
        .await
        .unwrap();
    let result: WriteAttempt<AdminResponse> =
        crate::raft::decode(&reply.into_inner().data).unwrap();
    assert!(
        matches!(result, Ok(Err(MetaError::InvalidArgument(message))) if message.contains("last Raft voter 1"))
    );

    let add = AdminRequest::AddLearner {
        id: 2,
        addr: "missing-port.invalid".into(),
    };
    let reply = client
        .admin(targeted(encode(&add).unwrap(), cfg.node_id))
        .await
        .unwrap();
    let result: WriteAttempt<AdminResponse> =
        crate::raft::decode(&reply.into_inner().data).unwrap();
    assert!(
        matches!(result, Ok(Err(MetaError::InvalidArgument(message))) if message.contains("invalid Raft peer address"))
    );

    let reply = client
        .admin(targeted(
            encode(&AdminRequest::Status).unwrap(),
            cfg.node_id,
        ))
        .await
        .unwrap();
    let result: WriteAttempt<AdminResponse> =
        crate::raft::decode(&reply.into_inner().data).unwrap();
    let Ok(Ok(AdminResponse::Status(status))) = result else {
        panic!("expected cluster status");
    };
    assert_eq!(status.leader, Some(1));
    assert_eq!(
        status.members,
        BTreeMap::from([(
            1,
            ClusterMember {
                addr: cfg.peers[&1].clone(),
                voter: true
            }
        )])
    );
    finish_server(stop, server).await;
}
