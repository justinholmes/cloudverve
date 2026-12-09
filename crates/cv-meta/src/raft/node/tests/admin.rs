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
            .append_entries(targeted(Payload::default(), cfg.node_id, other))
            .await
            .unwrap_err(),
        client
            .vote(targeted(Payload::default(), cfg.node_id, other))
            .await
            .unwrap_err(),
        client
            .pre_vote(targeted(Payload::default(), cfg.node_id, other))
            .await
            .unwrap_err(),
        client
            .install_snapshot(targeted(
                stream::empty::<SnapshotFrame>(),
                cfg.node_id,
                other,
            ))
            .await
            .unwrap_err(),
        client
            .forward(targeted(Payload::default(), cfg.node_id, other))
            .await
            .unwrap_err(),
        client
            .admin(targeted(Payload::default(), cfg.node_id, other))
            .await
            .unwrap_err(),
        client
            .read_index(targeted(ReadIndexRequest {}, cfg.node_id, other))
            .await
            .unwrap_err(),
        client
            .probe(targeted(ProbeRequest {}, cfg.node_id, other))
            .await
            .unwrap_err(),
        client.forward(Payload::default()).await.unwrap_err(),
    ];
    assert!(failures
        .iter()
        .all(|status| status.code() == tonic::Code::FailedPrecondition
            && status.message() == "RPC recipient mismatch"));
    let reply = client
        .probe(targeted(ProbeRequest {}, cfg.node_id, cfg.node_id))
        .await
        .unwrap();
    assert_eq!(reply.into_inner().raft_id, cfg.node_id);
    finish_server(stop, server).await;
}

#[tokio::test]
async fn promotion_wire_count_is_bounded_and_duplicates_are_collapsed() {
    use serde::Deserialize;

    let (_root, mut cfg, raft, state, _) = rpc_fixture().await;
    cfg.admin_identities.insert("node-1".into());
    bootstrap(&raft, &cfg).await;
    let (mut client, stop, server) =
        super::service_identity::serve(&cfg, &raft, &state, 1, "node-1").await;
    let before = raft.metrics().borrow_watched().clone();

    let promote_payload = |count: usize, body: &[u8]| {
        let mut payload = encode(&AdminRequest::Promote(BTreeSet::new())).unwrap();
        assert_eq!(payload.data.pop(), Some(0));
        payload.data.extend(postcard::to_stdvec(&count).unwrap());
        payload.data.extend_from_slice(body);
        payload
    };
    let too_many = AdminRequest::Promote((1..=11).collect());
    let huge = promote_payload(usize::MAX, &[1]);
    let mut decoder = postcard::Deserializer::from_bytes(&huge.data);
    assert!(matches!(
        AdminRequest::deserialize(&mut decoder),
        Err(postcard::Error::SerdeDeCustom)
    ));
    // The first ID stays unread, so the decoder never inserts into the set.
    assert_eq!(decoder.finalize().unwrap(), &[1]);

    for payload in [
        encode(&too_many).unwrap(),
        huge,
        promote_payload(11, &[1; 11]),
    ] {
        let error = client
            .admin(targeted(payload, cfg.node_id, cfg.node_id))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);

        let after = raft.metrics().borrow_watched().clone();
        assert_eq!(after.membership_config, before.membership_config);
        assert_eq!(
            after.committed_membership_config,
            before.committed_membership_config
        );
        assert_eq!(after.last_log_index, before.last_log_index);
        assert_eq!(after.last_applied, before.last_applied);
    }

    let reply = client
        .admin(targeted(
            promote_payload(10, &[1; 10]),
            cfg.node_id,
            cfg.node_id,
        ))
        .await
        .unwrap();
    let result: WriteAttempt<AdminResponse> =
        crate::raft::decode(&reply.into_inner().data).unwrap();
    assert!(matches!(result, Ok(Ok(AdminResponse::Changed))));
    finish_server(stop, server).await;
}

#[tokio::test]
async fn duplicate_detected_across_case_and_root_dot() {
    let (_root, mut cfg, raft, state, _) = rpc_fixture().await;
    cfg.admin_identities.insert("node-1".into());
    bootstrap(&raft, &cfg).await;
    let (mut client, stop, server) =
        super::service_identity::serve(&cfg, &raft, &state, 1, "node-1").await;
    let request = AdminRequest::AddLearner {
        id: 2,
        member: member(2, "https://LOCALHOST.:01234"),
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
    cfg.peers
        .insert(1, member(1, "legacy:secret@LOCALHOST.:01234"));
    cfg.admin_identities.insert("node-1".into());
    // Bootstrap through OpenRaft directly to simulate membership persisted by an older release.
    bootstrap(&raft, &cfg).await;
    let (mut client, stop, server) =
        super::service_identity::serve(&cfg, &raft, &state, 1, "node-1").await;
    let address = "https://new:secret@peer.invalid:443";
    for request in [
        AdminRequest::AddLearner {
            id: 2,
            member: member(2, address),
        },
        AdminRequest::UpdateAddress {
            id: 1,
            member: member(1, address),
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
    client: &mut crate::raft::network::ServiceClient,
    id: u64,
    request: &AdminRequest,
) -> WriteAttempt<AdminResponse> {
    let reply = client
        .admin(targeted(encode(request).unwrap(), id, id))
        .await
        .unwrap();
    crate::raft::decode(&reply.into_inner().data).unwrap()
}

async fn new_nodes(
    voters: u64,
    count: u64,
) -> (
    TempDir,
    Vec<(MetaConfig, TcpListener)>,
    super::service_identity::TcpClients,
) {
    let (root, mut nodes, service) = cluster_configs(voters, count).await;
    for (cfg, _) in &mut nodes {
        cfg.promotion_max_lag = 0;
    }
    (root, nodes, service)
}

async fn start((cfg, listener): (MetaConfig, TcpListener)) -> RaftStore {
    RaftStore::start_with_listener(cfg, listener, Default::default())
        .await
        .unwrap()
}

async fn wait_for_fixture_leader(leader: &RaftStore) {
    leader
        .node()
        .raft
        .wait(Some(WAIT))
        .metrics(
            |metrics| {
                metrics.current_leader == Some(id(leader))
                    && super::applied_leader(metrics).is_some()
            },
            "fixture leader applied",
        )
        .await
        .unwrap();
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
    let (_root, configs, service) = new_nodes(1, 3).await;
    let mut nodes = Vec::new();
    for cfg in configs {
        nodes.push(start(cfg).await);
    }
    wait_for_fixture_leader(&nodes[0]).await;
    service.enable_all(&mut nodes, 0).await;
    let leader = &nodes[0];
    for learner in &nodes[1..] {
        leader
            .add_learner(
                id(learner),
                learner.local_addr().to_string(),
                format!("node-{}", id(learner)),
            )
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
    let (root, mut configs, service) = new_nodes(3, 4).await;
    let outsider = start(configs.pop().unwrap()).await;
    let restart: Vec<_> = configs.iter().map(|(cfg, _)| cfg.clone()).collect();
    let mut nodes = Vec::new();
    for cfg in configs {
        nodes.push(start(cfg).await);
    }
    let mut cluster = Cluster { nodes, _root: root };
    let leader = cluster.leader().await;
    let managers = service.register(&cluster.nodes[leader]).await;
    for node in &mut cluster.nodes {
        let manager = managers[&id(node)].clone();
        service.enable(node, manager);
    }
    let moved = (leader + 1) % cluster.nodes.len();
    let target = id(&cluster.nodes[moved]);
    let old_address = cluster.nodes[moved].local_addr().to_string();
    for expected in [format!("node-{target}"), "node-4".into()] {
        let error = cluster.nodes[(leader + 2) % 3]
            .update_address(target, outsider.local_addr().to_string(), expected)
            .await
            .unwrap_err();
        assert!(
            matches!(error, MetaError::InvalidArgument(message) if message.contains("does not identify Raft node"))
        );
    }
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
    let mut moved_node = start((cfg, listener)).await;
    service.enable(&mut moved_node, managers[&target].clone());
    cluster.nodes.insert(moved, moved_node);
    cluster.nodes[leader]
        .update_address(
            target,
            format!("https://{new_address}"),
            format!("node-{target}"),
        )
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
    let (root, mut configs, service) = new_nodes(5, 6).await;
    let learner = configs.pop().unwrap();
    let learner_addr = learner.0.listen.to_string();
    let mut nodes = Vec::new();
    for cfg in configs {
        nodes.push(start(cfg).await);
    }
    let mut cluster = Cluster { nodes, _root: root };
    let leader = cluster.leader().await;
    let managers = service.register(&cluster.nodes[leader]).await;
    for node in &mut cluster.nodes {
        let manager = managers[&id(node)].clone();
        service.enable(node, manager);
    }
    let follower = &cluster.nodes[(leader + 1) % cluster.nodes.len()];
    let leader = &cluster.nodes[leader];
    let before = follower.status().await.unwrap();
    assert_eq!(before.leader, Some(id(leader)));
    assert!(before.term > 0);

    let mut learner = start(learner).await;
    let learner_manager = managers[&id(&learner)].clone();
    service.enable(&mut learner, learner_manager);
    leader
        .put(b"membership".to_vec(), b"value".to_vec(), None)
        .await
        .unwrap();
    follower
        .add_learner(6, &learner_addr, "node-6")
        .await
        .unwrap();
    let added = follower.status().await.unwrap();
    assert_eq!(
        added.members[&6],
        ClusterMember {
            addr: learner_addr.clone(),
            node_id: "node-6".into(),
            voter: false
        }
    );
    assert!(added.applied > before.applied);
    assert!(matches!(
        follower.promote(1..=11).await,
        Err(MetaError::InvalidArgument(message)) if message.contains("at most 10 distinct")
    ));
    assert_eq!(follower.status().await.unwrap(), added);

    wait_matched(leader, &[6]).await;
    follower.promote(std::iter::repeat_n(6, 11)).await.unwrap();
    assert_eq!(
        learner.get(b"membership").await.unwrap().unwrap().value,
        b"value"
    );
    let promoted = follower.status().await.unwrap();
    assert_eq!(
        promoted.members[&6],
        ClusterMember {
            addr: learner_addr,
            node_id: "node-6".into(),
            voter: true
        }
    );
    assert!(promoted.applied > added.applied);

    // Retrying before the old voter is removed may list all six voters.
    follower.promote(1..=6).await.unwrap();
    assert_eq!(follower.status().await.unwrap(), promoted);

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

#[tokio::test]
async fn restart_during_membership_change_recovers() {
    use openraft::RaftMetrics;

    let (_root, configs, service) = new_nodes(1, 3).await;
    let admin_identities: BTreeSet<_> = configs
        .iter()
        .map(|(cfg, _)| format!("node-{}", cfg.node_id))
        .collect();
    let mut restart = Vec::new();
    let mut nodes = Vec::new();
    for (mut cfg, listener) in configs {
        // All three control nodes can relay operator commands after promotion.
        cfg.admin_identities = admin_identities.clone();
        let mut reopened = cfg.clone();
        reopened.peers.clear();
        // OpenRaft derives the AppendEntries deadline from the heartbeat interval.
        reopened.heartbeat_interval_ms = 1_000;
        reopened.rpc_timeout_ms = u64::try_from(WAIT.as_millis()).unwrap();
        restart.push(reopened);
        nodes.push(start((cfg, listener)).await);
    }
    wait_for_fixture_leader(&nodes[0]).await;
    timeout(WAIT, service.enable_all(&mut nodes, 0))
        .await
        .expect("enable service identity before creating joint membership");
    let leader = &nodes[0];
    for learner in &nodes[1..] {
        leader
            .add_learner(
                id(learner),
                learner.local_addr().to_string(),
                format!("node-{}", id(learner)),
            )
            .await
            .unwrap();
    }
    wait_matched(leader, &[2, 3]).await;

    // Block joint apply so OpenRaft cannot submit the uniform entry before the caller is interrupted.
    let blocked = leader.node().state.begin_test_write().unwrap();
    let joint = {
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
            joint = wait => *joint.unwrap().membership_config.log_id(),
        }
    }
    .expect("appended joint membership has a log ID");
    drop(blocked);
    let joint_applied = |metrics: &RaftMetrics<TypeConfig>| {
        metrics.committed_membership_config.log_id() == &Some(joint)
            && metrics.last_applied >= Some(joint)
    };
    for node in &nodes {
        node.node()
            .raft
            .wait(Some(WAIT))
            .metrics(joint_applied, "joint configuration persisted and applied")
            .await
            .unwrap();
    }
    for node in nodes {
        timeout(WAIT, node.shutdown()).await.unwrap().unwrap();
    }

    // Reopen together so the previous leader's startup campaign can reach its peers.
    let nodes = timeout(
        WAIT,
        futures::future::try_join_all(restart.into_iter().map(RaftStore::start)),
    )
    .await
    .unwrap()
    .unwrap();
    let mut cluster = Cluster { nodes, _root };
    for node in &cluster.nodes {
        node.node()
            .raft
            .wait(Some(WAIT))
            .metrics(
                |metrics| {
                    metrics.committed_membership_config.log_id() >= &Some(joint)
                        && metrics.last_applied >= Some(joint)
                },
                "reopened node applied through the joint entry",
            )
            .await
            .unwrap();
    }
    let leader = cluster.leader().await;
    let followers: Vec<_> = cluster
        .nodes
        .iter()
        .map(id)
        .filter(|&peer| peer != id(&cluster.nodes[leader]))
        .collect();
    wait_matched(&cluster.nodes[leader], &followers).await;
    timeout(WAIT, service.enable_all(&mut cluster.nodes, leader))
        .await
        .expect("restore service identity before checking recovered membership");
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
    let (_root, mut configs, service) = new_nodes(1, 2).await;
    let learner = start(configs.pop().unwrap()).await;
    let mut leader = start(configs.pop().unwrap()).await;
    wait_for_fixture_leader(&leader).await;
    let managers = service.register(&leader).await;
    let manager = managers[&id(&leader)].clone();
    service.enable(&mut leader, manager);
    leader
        .add_learner(2, learner.local_addr().to_string(), "node-2")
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
    let (_root, mut cfg, raft, state, _) = rpc_fixture().await;
    cfg.admin_identities.insert("node-1".into());
    bootstrap(&raft, &cfg).await;
    let (mut client, stop, server) =
        super::service_identity::serve(&cfg, &raft, &state, 1, "node-1").await;

    let reply = client
        .admin(targeted(
            encode(&AdminRequest::Remove(1)).unwrap(),
            cfg.node_id,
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
        member: member(2, "missing-port.invalid"),
    };
    let reply = client
        .admin(targeted(encode(&add).unwrap(), cfg.node_id, cfg.node_id))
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
                addr: cfg.peers[&1].addr.clone(),
                node_id: "node-1".into(),
                voter: true
            }
        )])
    );
    finish_server(stop, server).await;
}

#[tokio::test]
async fn admin_commits_learner_removal_with_a_live_system_account() {
    use openraft::impls::ChangeMembers;

    let (_root, mut cfg, raft, state, _) = rpc_fixture().await;
    cfg.admin_identities.insert("node-1".into());
    bootstrap(&raft, &cfg).await;
    raft.change_membership(
        ChangeMembers::AddNodes(BTreeMap::from([(2, member(2, "learner.invalid:443"))])),
        false,
    )
    .await
    .unwrap();

    let (mut client, stop, server) =
        super::service_identity::serve(&cfg, &raft, &state, 1, "node-1").await;
    let result = send_admin(&mut client, cfg.node_id, &AdminRequest::Remove(2)).await;
    assert!(matches!(result.unwrap().unwrap(), AdminResponse::Changed));
    raft.wait(Some(WAIT))
        .metrics(
            |metrics| metrics.committed_membership_config.get_node(&2).is_none(),
            "commit the authorized learner removal",
        )
        .await
        .unwrap();

    finish_server(stop, server).await;
}

#[tokio::test]
async fn member_without_admin_identity_cannot_mutate_membership() {
    use openraft::impls::ChangeMembers;

    let root = tempfile::tempdir().unwrap();
    let certs = Certificates::new(root.path(), "cluster-ca");
    let cfg = local_config(root.path(), &certs, 1);
    assert!(cfg.admin_identities.is_empty());
    let (_, client_tls) = tls::configs(&cfg.tls).unwrap();
    let network = Network::new(
        client_tls,
        1,
        WAIT,
        WAIT,
        cfg.max_rpc_message_bytes,
        test_cluster(&cfg).digest,
    );
    let (raft, state) = raft_without_listener(&cfg.data_dir, 1, network).await;
    bootstrap(&raft, &cfg).await;
    raft.change_membership(
        ChangeMembers::AddNodes(BTreeMap::from([(2, member(2, "no-endpoint"))])),
        false,
    )
    .await
    .unwrap();
    let before = raft
        .wait(Some(WAIT))
        .metrics(
            |metrics| metrics.committed_membership_config.get_node(&2).is_some(),
            "commit test learner",
        )
        .await
        .unwrap();
    let (mut client, stop, server) =
        super::service_identity::serve(&cfg, &raft, &state, 2, "node-2").await;
    assert!(matches!(
        crate::raft::decode::<WriteAttempt<AdminResponse>>(
            &client
                .admin(targeted(encode(&AdminRequest::Status).unwrap(), 2, 1))
                .await
                .unwrap()
                .into_inner()
                .data
        )
        .unwrap(),
        Ok(Ok(AdminResponse::Status(_)))
    ));

    for request in [
        AdminRequest::AddLearner {
            id: 3,
            member: member(3, "peer.invalid:443"),
        },
        AdminRequest::Promote(BTreeSet::from([2])),
        AdminRequest::Remove(2),
        AdminRequest::UpdateAddress {
            id: 2,
            member: member(2, "peer.invalid:443"),
        },
    ] {
        let error = client
            .admin(targeted(encode(&request).unwrap(), 2, cfg.node_id))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::PermissionDenied);
        assert_eq!(
            error.message(),
            "membership mutation requires operator authorization"
        );
    }
    assert_eq!(
        raft.metrics().borrow_watched().committed_membership_config,
        before.committed_membership_config
    );
    finish_server(stop, server).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn configured_admin_identity_can_add_learner() {
    let (root, mut configs, service) = new_nodes(2, 3).await;
    let learner = start(configs.pop().unwrap()).await;
    let mut nodes = Vec::new();
    for cfg in configs {
        nodes.push(start(cfg).await);
    }
    let mut cluster = Cluster { nodes, _root: root };
    let leader = cluster.leader().await;
    let managers = service.register(&cluster.nodes[leader]).await;
    for node in &mut cluster.nodes {
        let manager = managers[&id(node)].clone();
        service.enable(node, manager);
    }
    let operator = &cluster.nodes[1 - leader];
    let addr = learner.local_addr().to_string();
    let learner_id = id(&learner);
    for (id, expected) in [(learner_id, "wrong-node"), (4, "node-3")] {
        let error = operator.add_learner(id, &addr, expected).await.unwrap_err();
        assert!(matches!(
            error,
            MetaError::InvalidArgument(message) if message.contains("does not identify Raft node")
        ));
        assert!(!operator.status().await.unwrap().members.contains_key(&id));
    }
    operator
        .add_learner(learner_id, &addr, "node-3")
        .await
        .unwrap();
    let member = &operator.status().await.unwrap().members[&learner_id];
    assert_eq!(member.node_id, "node-3");
    assert!(!member.voter);
    wait_matched(&cluster.nodes[leader], &[learner_id]).await;
    learner.shutdown().await.unwrap();
    cluster.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn forwarded_admin_from_unlisted_relay_rejected() {
    let cluster = Cluster::start_with(2, |cfg| cfg.admin_identities.clear()).await;
    let leader = cluster.leader().await;
    let relay = &cluster.nodes[1 - leader];
    let before = relay.status().await.unwrap();
    assert_eq!(before.leader, Some(id(&cluster.nodes[leader])));

    let error = relay.remove(id(relay)).await.unwrap_err();
    assert!(matches!(error, MetaError::PermissionDenied(_)));
    assert_eq!(relay.status().await.unwrap().members, before.members);
    cluster.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn new_learner_catches_up_from_leader() {
    use openraft::network::{RPCOption, RaftNetworkFactory, RaftNetworkV2};

    let (_root, mut configs, service) = new_nodes(1, 2).await;
    let (mut learner_cfg, listener) = configs.pop().unwrap();
    learner_cfg.peers.clear();
    let mut learner = start((learner_cfg, listener)).await;
    let mut leader = start(configs.pop().unwrap()).await;
    wait_for_initial_leader(&leader.node().raft, id(&leader)).await;
    let managers = service.register(&leader).await;
    service.enable(&mut learner, managers[&2].clone());
    service.enable(&mut leader, managers[&1].clone());
    for index in 0..8 {
        leader.put(vec![index], vec![index], None).await.unwrap();
    }
    assert!(leader
        .node()
        .raft
        .metrics()
        .borrow_watched()
        .purged
        .is_none());

    // Exercise the heartbeat-first ordering before the membership RPC starts
    // OpenRaft's replication and heartbeat workers.
    let learner_member = member(2, learner.local_addr());
    let node = leader.node();
    let mut network = node.network.clone();
    network
        .probe(2, &learner_member, Instant::now() + WAIT)
        .await
        .unwrap();
    let (vote, committed) = node
        .raft
        .with_raft_state(|state| (*state.vote_ref(), state.local_committed().copied().unwrap()))
        .await
        .unwrap();
    let mut peer = network.new_client(2, &learner_member).await;
    let heartbeat = peer
        .append_entries(
            AppendEntriesRequest {
                vote,
                prev_log_id: None,
                entries: vec![],
                leader_commit: Some(committed),
            },
            RPCOption::new(WAIT),
        )
        .await;
    assert!(
        !learner.node().raft.is_initialized().await.unwrap(),
        "heartbeat initialized the learner before it had a sender binding: {heartbeat:?}",
    );
    assert!(heartbeat.is_err());

    leader
        .add_learner(2, learner.local_addr().to_string(), "node-2")
        .await
        .unwrap();
    wait_matched(&leader, &[2]).await;
    learner
        .node()
        .raft
        .wait(Some(WAIT))
        .metrics(
            |metrics| metrics.snapshot.is_some(),
            "the leader answered the empty learner's snapshot request",
        )
        .await
        .unwrap();
    let entry = learner.get(&[7]).await.unwrap().unwrap();
    assert_eq!(entry.value, vec![7]);
    learner.shutdown().await.unwrap();
    leader.shutdown().await.unwrap();
}
