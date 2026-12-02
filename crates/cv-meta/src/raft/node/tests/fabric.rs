use openraft::{
    entry::RaftEntry,
    impls::ChangeMembers,
    raft::VoteRequest,
    type_config::alias::{CommittedLeaderIdOf, EntryOf, LogIdOf, VoteOf},
    vote::RaftLeaderId,
    Membership,
};
use tonic::Code;

use super::*;
use crate::raft::rpc::{Payload, ProbeRequest, ReadIndexRequest, SnapshotHeader};

#[tokio::test]
async fn forwarded_fabric_denials_return_a_terminal_generic_error() {
    use crate::raft::admin::AdminRequest;
    use tonic::Status;

    let (_root, cfg, raft, _, network) = rpc_fixture().await;
    for status in [
        Status::permission_denied("detailed remote authorization failure"),
        Status::unauthenticated("detailed remote identity failure"),
    ] {
        let result: WriteAttempt<()> = network
            .forward_request(
                1,
                &cfg.peers[&1],
                &AdminRequest::Status,
                Instant::now() + WAIT,
                async move |_, _| Err(status),
            )
            .await;
        assert!(matches!(
            result,
            Ok(Err(MetaError::PermissionDenied(message))) if message == "fabric request denied"
        ));
    }
    raft.try_shutdown().await.unwrap();
}

#[tokio::test]
async fn raft_append_from_wrong_certificate_rejected() {
    let (_root, cfg, raft, state, _) = rpc_fixture().await;
    bootstrap(&raft, &cfg).await;
    admit_learner(&raft).await;
    let (io, stop, server) = serve_duplex(&cfg, &raft, &state);
    let mut client = connect_duplex(io, &cfg).await;

    let before = raft
        .with_raft_state(|state| *state.vote_ref())
        .await
        .unwrap();
    let claimed = VoteOf::<TypeConfig>::new_committed(100, 2);
    let payload = encode(&AppendEntriesRequest::<TypeConfig> {
        vote: claimed,
        prev_log_id: None,
        entries: vec![],
        leader_commit: None,
    })
    .unwrap();

    // The first call lies in both the metadata and payload. The second
    // authenticates as node 1 in metadata but still claims node 2's vote.
    for sender in [2, 1] {
        let error = client
            .append_entries(targeted(payload.clone(), sender, 1))
            .await
            .unwrap_err();
        assert_eq!(error.code(), Code::PermissionDenied);
    }
    assert_eq!(
        raft.with_raft_state(|state| *state.vote_ref())
            .await
            .unwrap(),
        before
    );
    finish_server(stop, server).await;
}

#[tokio::test]
async fn forward_with_spoofed_sender_rejected() {
    let (_root, cfg, raft, state, _) = rpc_fixture().await;
    bootstrap(&raft, &cfg).await;
    admit_learner(&raft).await;
    let (io, stop, server) = serve_duplex(&cfg, &raft, &state);
    let mut client = connect_duplex(io, &cfg).await;

    let command = Command::Put {
        key: b"spoofed-key".to_vec(),
        value: b"value".to_vec(),
        lease: None,
    };
    let error = client
        .forward(targeted(encode(&command).unwrap(), 2, 1))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::PermissionDenied);
    assert!(state.get(b"spoofed-key").unwrap().is_none());
    finish_server(stop, server).await;
}

#[tokio::test]
async fn every_rpc_rejects_unmapped_peer_and_spoofed_sender() {
    let root = tempfile::tempdir().unwrap();
    let certs = Certificates::new(root.path(), "cluster-ca");
    let cfg = local_config(root.path(), &certs, 1);
    let outsider = certs.node(root.path(), "node-3");
    let (_, client_tls) = tls::configs(&cfg.tls).unwrap();
    let network = Network::new(client_tls, 1, WAIT, WAIT, cfg.max_rpc_message_bytes);
    let (raft, state) = raft_without_listener(&cfg.data_dir, cfg.node_id, network).await;
    bootstrap(&raft, &cfg).await;
    let (io, stop, server) = serve_duplex(&cfg, &raft, &state);
    let mut client = connect_duplex_as(io, &cfg, &outsider).await;
    for sender in [1, 3] {
        let failures = [
            client
                .append_entries(targeted(Payload::default(), sender, 1))
                .await
                .unwrap_err(),
            client
                .vote(targeted(Payload::default(), sender, 1))
                .await
                .unwrap_err(),
            client
                .pre_vote(targeted(Payload::default(), sender, 1))
                .await
                .unwrap_err(),
            client
                .install_snapshot(targeted(stream::empty::<SnapshotFrame>(), sender, 1))
                .await
                .unwrap_err(),
            client
                .forward(targeted(Payload::default(), sender, 1))
                .await
                .unwrap_err(),
            client
                .read_index(targeted(ReadIndexRequest {}, sender, 1))
                .await
                .unwrap_err(),
            client
                .admin(targeted(Payload::default(), sender, 1))
                .await
                .unwrap_err(),
            client
                .probe(targeted(ProbeRequest {}, sender, 1))
                .await
                .unwrap_err(),
        ];
        assert!(
            failures
                .iter()
                .all(|status| status.code() == Code::PermissionDenied),
            "{failures:?}"
        );
    }
    finish_server(stop, server).await;
}

#[tokio::test]
async fn vote_and_snapshot_payloads_must_name_the_authenticated_sender() {
    let (_root, cfg, raft, state, _) = rpc_fixture().await;
    bootstrap(&raft, &cfg).await;
    let (io, stop, server) = serve_duplex(&cfg, &raft, &state);
    let mut client = connect_duplex(io, &cfg).await;
    let vote = encode(&VoteRequest::<TypeConfig>::new(
        VoteOf::<TypeConfig>::new(100, 2),
        None,
    ))
    .unwrap();
    let header = SnapshotFrame {
        frame: Some(Frame::Header(SnapshotHeader {
            vote: encode(&VoteOf::<TypeConfig>::new_committed(100, 2))
                .unwrap()
                .data,
            ..SnapshotHeader::default()
        })),
    };
    for status in [
        client.vote(targeted(vote.clone(), 1, 1)).await.unwrap_err(),
        client.pre_vote(targeted(vote, 1, 1)).await.unwrap_err(),
        client
            .install_snapshot(targeted(stream::iter([header]), 1, 1))
            .await
            .unwrap_err(),
    ] {
        assert_eq!(status.code(), Code::PermissionDenied);
    }
    assert_eq!(
        fs::read_dir(cfg.data_dir.join("snapshots-incoming"))
            .unwrap()
            .count(),
        0
    );
    finish_server(stop, server).await;
}

#[tokio::test]
async fn removed_member_loses_access_on_an_open_connection() {
    let root = tempfile::tempdir().unwrap();
    let certs = Certificates::new(root.path(), "cluster-ca");
    let cfg = local_config(root.path(), &certs, 1);
    let learner = certs.node(root.path(), "node-2");
    let (_, client_tls) = tls::configs(&cfg.tls).unwrap();
    let network = Network::new(client_tls, 1, WAIT, WAIT, cfg.max_rpc_message_bytes);
    let (raft, state) = raft_without_listener(&cfg.data_dir, cfg.node_id, network).await;
    bootstrap(&raft, &cfg).await;
    admit_learner(&raft).await;
    let (io, stop, server) = serve_duplex(&cfg, &raft, &state);
    let mut client = connect_duplex_as(io, &cfg, &learner).await;
    client.probe(targeted(ProbeRequest {}, 2, 1)).await.unwrap();

    let vote = VoteRequest::<TypeConfig>::new(VoteOf::<TypeConfig>::new(100, 2), None);
    let error = client
        .pre_vote(targeted(encode(&vote).unwrap(), 2, 1))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::PermissionDenied);

    raft.change_membership(ChangeMembers::RemoveNodes([2].into()), false)
        .await
        .unwrap();
    raft.wait(Some(WAIT))
        .metrics(
            |metrics| metrics.committed_membership_config.get_node(&2).is_none(),
            "commit removal of learner",
        )
        .await
        .unwrap();
    let error = client
        .probe(targeted(ProbeRequest {}, 2, 1))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::PermissionDenied);
    finish_server(stop, server).await;
}

async fn admit_learner(raft: &MetaRaft) {
    raft.change_membership(
        ChangeMembers::AddNodes(BTreeMap::from([(2, member(2, "no-endpoint"))])),
        false,
    )
    .await
    .unwrap();
    raft.wait(Some(WAIT))
        .metrics(
            |metrics| metrics.committed_membership_config.get_node(&2).is_some(),
            "commit test learner binding",
        )
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn client_rejects_server_with_wrong_node_id_even_by_ip() {
    let cluster = Cluster::start(2).await;
    let leader = cluster.leader().await;
    let server = &cluster.nodes[leader];
    let client = &cluster.nodes[1 - leader];
    let address = server.local_addr();
    assert!(address.ip().is_loopback());
    let server_id = id(server);
    let network = &client.node().network;

    // Prime the channel cache for the exact same numeric ID and IP endpoint.
    let mut peer = member(server_id, address);
    network.read_index(server_id, &peer, WAIT).await.unwrap();
    peer.node_id = "wrong-node".into();
    assert!(matches!(
        network.read_index(server_id, &peer, WAIT).await,
        Err(MetaError::Unavailable(_))
    ));
    assert!(matches!(
        network.probe(server_id, &peer, Instant::now() + WAIT).await,
        Err(MetaError::InvalidArgument(message)) if message.contains("does not identify Raft node")
    ));
    cluster.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn valid_a_to_b_traffic_accepted() {
    let cluster = Cluster::start(2).await;
    let leader = cluster.leader().await;
    let server = &cluster.nodes[leader];
    let client = &cluster.nodes[1 - leader];
    let server_id = id(server);
    client
        .node()
        .network
        .probe(
            server_id,
            &member(server_id, server.local_addr()),
            Instant::now() + WAIT,
        )
        .await
        .unwrap();
    let revision = client
        .put(b"key".to_vec(), b"value".to_vec(), None)
        .await
        .unwrap();
    let entry = client.get(b"key").await.unwrap().unwrap();
    assert_eq!(entry.value, b"value");
    assert_eq!(entry.mod_revision, revision);
    assert_eq!(server.get(b"key").await.unwrap(), Some(entry));
    cluster.shutdown().await;
}

#[tokio::test]
async fn unknown_mapping_allowlisted_peer_catches_up_via_snapshot() {
    let root = tempfile::tempdir().unwrap();
    let certs = Certificates::new(root.path(), "cluster-ca");
    let source_cfg = local_config(root.path(), &certs, 2);
    let (_, client_tls) = tls::configs(&source_cfg.tls).unwrap();
    let network = Network::new(client_tls, 2, WAIT, WAIT, source_cfg.max_rpc_message_bytes);
    let (source, mut source_state) =
        raft_without_listener(&source_cfg.data_dir, 2, network.clone()).await;
    bootstrap(&source, &source_cfg).await;
    source
        .change_membership(
            ChangeMembers::AddNodes(BTreeMap::from([(3, member(3, "no-endpoint"))])),
            false,
        )
        .await
        .unwrap();
    source
        .client_write(Command::Put {
            key: b"key".to_vec(),
            value: b"from-snapshot".to_vec(),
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
    let sender_vote = VoteOf::<TypeConfig>::new_committed(100, 2);

    let mut cfg = local_config(root.path(), &certs, 3);
    cfg.peers.clear();
    cfg.peer_identities.insert("node-2".into());
    let (raft, state) = raft_without_listener(&cfg.data_dir, 3, network).await;
    let (io, stop, server) = serve_duplex(&cfg, &raft, &state);
    let mut client = connect_duplex_as(io, &cfg, &source_cfg.tls).await;
    let snapshot_tip = snapshot.meta.last_log_id;
    let probe = AppendEntriesRequest::<TypeConfig> {
        vote: sender_vote,
        prev_log_id: snapshot_tip,
        entries: vec![],
        leader_commit: snapshot_tip,
    };
    let error = client
        .append_entries(targeted(encode(&probe).unwrap(), 2, 3))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::FailedPrecondition);
    assert_eq!(
        error.metadata().get("raft-snapshot-required").unwrap(),
        "true"
    );

    let old_log = log_id(0);
    let history = AppendEntriesRequest::<TypeConfig> {
        vote: sender_vote,
        prev_log_id: None,
        entries: vec![membership_entry(old_log, "node-1")],
        leader_commit: Some(old_log),
    };
    let replay = client
        .append_entries(targeted(encode(&history).unwrap(), 2, 3))
        .await
        .unwrap();
    let result: StreamAppendResult<TypeConfig> =
        crate::raft::decode(&replay.into_inner().data).unwrap();
    assert_eq!(result, Ok(Some(old_log)));
    let historical = raft
        .wait(Some(WAIT))
        .metrics(
            |metrics| metrics.committed_membership_config.log_id() == &Some(old_log),
            "commit historical membership",
        )
        .await
        .unwrap();
    assert!(historical
        .committed_membership_config
        .get_node(&2)
        .is_none());
    assert!(historical.membership_config.get_node(&2).is_none());
    assert_eq!(
        client
            .probe(targeted(ProbeRequest {}, 2, 3))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    send_snapshot(&mut client, 2, 3, sender_vote, snapshot, WAIT)
        .await
        .unwrap();
    assert_eq!(state.get(b"key").unwrap().unwrap().value, b"from-snapshot");
    raft.wait(Some(WAIT))
        .metrics(
            |metrics| metrics.committed_membership_config.get_node(&2).is_some(),
            "commit the snapshot membership",
        )
        .await
        .unwrap();
    client.probe(targeted(ProbeRequest {}, 2, 3)).await.unwrap();
    finish_server(stop, server).await;
    source.try_shutdown().await.unwrap();
}

fn log_id(index: u64) -> LogIdOf<TypeConfig> {
    LogIdOf::<TypeConfig>::new(CommittedLeaderIdOf::<TypeConfig>::new(0, 1), index)
}

fn membership_entry(log: LogIdOf<TypeConfig>, identity: &str) -> EntryOf<TypeConfig> {
    let member = MemberNode {
        addr: "no-endpoint".into(),
        node_id: identity.into(),
    };
    let membership = Membership::new(vec![[1].into()], BTreeMap::from([(1, member)])).unwrap();
    EntryOf::<TypeConfig>::new_membership(log, membership)
}

#[tokio::test]
async fn append_snapshot_request_transfers_state_before_acknowledging() {
    use crate::raft::network::SnapshotSource;
    use openraft::network::{RPCOption, RaftNetworkFactory, RaftNetworkV2};

    let root = tempfile::tempdir().unwrap();
    let certs = Certificates::new(root.path(), "cluster-ca");
    let leader_cfg = local_config(root.path(), &certs, 1);
    let (_, client_tls) = tls::configs(&leader_cfg.tls).unwrap();
    let network = Network::new(client_tls, 1, WAIT, WAIT, leader_cfg.max_rpc_message_bytes);
    let (leader, state, log) =
        raft_without_listener_with_log(&leader_cfg.data_dir, 1, network.clone()).await;
    bootstrap(&leader, &leader_cfg).await;
    let mut marks = Vec::new();
    for value in [b"first".as_slice(), b"second"] {
        let response = leader
            .client_write(Command::Put {
                key: b"key".to_vec(),
                value: value.to_vec(),
                lease: None,
            })
            .await
            .unwrap();
        assert!(response.data.is_ok());
        marks.push(response.log_id);
    }
    let vote = leader
        .with_raft_state(|state| *state.vote_ref())
        .await
        .unwrap();

    let mut cfg = local_config(root.path(), &certs, 2);
    cfg.peers.clear();
    cfg.peer_identities.insert("node-1".into());
    let (learner, learner_state) = raft_without_listener(&cfg.data_dir, 2, network.clone()).await;
    let (io, stop, server) = serve_duplex(&cfg, &learner, &learner_state);
    let client = connect_duplex_as(io, &cfg, &leader_cfg.tls).await;
    let snapshots = Arc::new(SnapshotSource::new(state, log, WAIT));
    let mut peer = network
        .with_snapshots(&snapshots)
        .new_client(2, &member(2, "localhost:1234"))
        .await;
    peer.set_test_client(client);
    let ack = peer
        .append_entries(
            AppendEntriesRequest {
                vote,
                prev_log_id: Some(marks[0]),
                entries: vec![],
                leader_commit: Some(marks[1]),
            },
            RPCOption::new(WAIT),
        )
        .await
        .unwrap();
    assert_eq!(ack, Ok(Some(marks[0])));
    assert_eq!(learner_state.get(b"key").unwrap().unwrap().value, b"second");
    finish_server(stop, server).await;
    leader.try_shutdown().await.unwrap();
}

#[tokio::test]
async fn oversized_snapshot_falls_back_to_log_replay() {
    oversized_snapshot_catch_up(false).await;
}

#[tokio::test]
async fn oversized_snapshot_without_retained_logs_reports_cluster_status() {
    oversized_snapshot_catch_up(true).await;
}

async fn oversized_snapshot_catch_up(purge: bool) {
    use crate::raft::{admin::status_from, network::SnapshotSource};
    use openraft::{
        network::{RPCOption, RaftNetworkFactory, RaftNetworkV2},
        raft::AppendError,
        RaftLogReader,
    };

    let root = tempfile::tempdir().unwrap();
    let certs = Certificates::new(root.path(), "cluster-ca");
    let leader_cfg = local_config(root.path(), &certs, 1);
    let (_, client_tls) = tls::configs(&leader_cfg.tls).unwrap();
    let network = Network::new(client_tls, 1, WAIT, WAIT, leader_cfg.max_rpc_message_bytes);
    let (leader, state, mut log) =
        raft_without_listener_with_log(&leader_cfg.data_dir, 1, network.clone()).await;
    bootstrap(&leader, &leader_cfg).await;
    let learner_member = member(2, "no-endpoint");
    leader
        .change_membership(
            ChangeMembers::AddNodes(BTreeMap::from([(2, learner_member.clone())])),
            false,
        )
        .await
        .unwrap();
    let written = leader
        .client_write(Command::Put {
            key: b"key".to_vec(),
            value: b"from-retained-logs".to_vec(),
            lease: None,
        })
        .await
        .unwrap();
    assert!(written.data.is_ok());
    let tip = written.log_id;
    let vote = leader
        .with_raft_state(|state| *state.vote_ref())
        .await
        .unwrap();

    if purge {
        leader.trigger().snapshot().await.unwrap();
        leader
            .wait(Some(WAIT))
            .snapshot(tip, "build the leader snapshot")
            .await
            .unwrap();
        leader.trigger().purge_log(tip.index).await.unwrap();
        leader
            .wait(Some(WAIT))
            .purged(Some(tip), "purge logs covered by the snapshot")
            .await
            .unwrap();
    }

    let mut cfg = local_config(root.path(), &certs, 2);
    cfg.peers.clear();
    cfg.peer_identities.insert("node-1".into());
    cfg.max_snapshot_bytes = 1;
    let (learner, learner_state, mut learner_log) =
        raft_without_listener_with_log(&cfg.data_dir, 2, network.clone()).await;
    let (io, stop, server) = serve_duplex(&cfg, &learner, &learner_state);
    let client = connect_duplex_as(io, &cfg, &leader_cfg.tls).await;
    let snapshots = Arc::new(SnapshotSource::new(state, log.clone(), WAIT));
    let mut network = network.with_snapshots(&snapshots);
    let mut peer = network.new_client(2, &learner_member).await;
    peer.set_test_client(client);
    let result = peer
        .append_entries(
            AppendEntriesRequest {
                vote,
                prev_log_id: Some(tip),
                entries: vec![],
                leader_commit: Some(tip),
            },
            RPCOption::new(WAIT),
        )
        .await;
    let status = status_from(&leader.metrics().borrow_watched(), &network);

    if purge {
        let message = "learner 2 needs a snapshot larger than its max_snapshot_bytes";
        assert!(result.unwrap_err().to_string().contains(message));
        assert_eq!(
            status.replication_errors,
            BTreeMap::from([(2, message.into())])
        );
        let snapshot = leader.get_snapshot().await.unwrap().unwrap();
        let native_error = peer
            .full_snapshot(vote, snapshot, std::future::pending(), RPCOption::new(WAIT))
            .await
            .unwrap_err();
        assert!(native_error.to_string().contains(message));
        assert!(learner_state.get(b"key").unwrap().is_none());
    } else {
        assert!(status.replication_errors.is_empty());
        assert_eq!(
            result.unwrap(),
            Err(AppendError::Conflict {
                log_id: tip,
                hint: None
            })
        );
        let genesis = learner_log.try_get_log_entries(0..1).await.unwrap();
        let [first] = genesis.as_slice() else {
            panic!("expected the learner to retain the first entry");
        };
        assert_eq!(first.log_id.index, 0);
        assert_eq!(learner.metrics().borrow_watched().last_log_index, Some(0));
        let entries = log.try_get_log_entries(1..=tip.index).await.unwrap();
        let ack = peer
            .append_entries(
                AppendEntriesRequest {
                    vote,
                    prev_log_id: Some(first.log_id),
                    entries,
                    leader_commit: Some(tip),
                },
                RPCOption::new(WAIT),
            )
            .await
            .unwrap();
        assert_eq!(ack, Ok(Some(tip)));
        learner
            .wait(Some(WAIT))
            .applied_index_at_least(Some(tip.index), "apply replayed log")
            .await
            .unwrap();
        assert_eq!(
            learner_state.get(b"key").unwrap().unwrap().value,
            b"from-retained-logs"
        );
        assert!(learner.metrics().borrow_watched().snapshot.is_none());
    }
    finish_server(stop, server).await;
    leader.try_shutdown().await.unwrap();
}

#[tokio::test]
async fn mismatched_mapping_rejected() {
    let root = tempfile::tempdir().unwrap();
    let certs = Certificates::new(root.path(), "cluster-ca");
    let mut cfg = local_config(root.path(), &certs, 3);
    let paths = certs.node(root.path(), "node-2");
    cfg.peer_identities.insert("node-2".into());
    let (_, client_tls) = tls::configs(&cfg.tls).unwrap();
    let network = Network::new(client_tls, 3, WAIT, WAIT, cfg.max_rpc_message_bytes);
    let (raft, state) = raft_without_listener(&cfg.data_dir, 3, network).await;
    let vote = VoteOf::<TypeConfig>::new_committed(1, 1);
    raft.append_entries(AppendEntriesRequest {
        vote,
        prev_log_id: None,
        entries: vec![
            membership_entry(log_id(0), "node-1"),
            membership_entry(log_id(1), "node-2"),
        ],
        leader_commit: Some(log_id(0)),
    })
    .await
    .unwrap()
    .unwrap();
    raft.wait(Some(WAIT))
        .metrics(
            |metrics| {
                metrics.committed_membership_config.log_id() == &Some(log_id(0))
                    && metrics.membership_config.log_id() == &Some(log_id(1))
            },
            "observe committed and appended bindings",
        )
        .await
        .unwrap();
    let (io, stop, server) = serve_duplex(&cfg, &raft, &state);
    let mut client = connect_duplex_as(io, &cfg, &paths).await;
    let request = || {
        targeted(
            encode(&VoteRequest::<TypeConfig>::new(
                VoteOf::<TypeConfig>::new(100, 1),
                None,
            ))
            .unwrap(),
            1,
            3,
        )
    };
    assert_eq!(
        client.pre_vote(request()).await.unwrap_err().code(),
        Code::PermissionDenied
    );

    raft.append_entries(AppendEntriesRequest {
        vote,
        prev_log_id: Some(log_id(1)),
        entries: vec![],
        leader_commit: Some(log_id(1)),
    })
    .await
    .unwrap()
    .unwrap();
    raft.wait(Some(WAIT))
        .metrics(
            |metrics| metrics.committed_membership_config.log_id() == &Some(log_id(1)),
            "commit matching binding",
        )
        .await
        .unwrap();
    client.pre_vote(request()).await.unwrap();

    raft.append_entries(AppendEntriesRequest {
        vote,
        prev_log_id: Some(log_id(1)),
        entries: vec![membership_entry(log_id(2), "node-1")],
        leader_commit: Some(log_id(1)),
    })
    .await
    .unwrap()
    .unwrap();
    raft.wait(Some(WAIT))
        .metrics(
            |metrics| metrics.membership_config.log_id() == &Some(log_id(2)),
            "observe appended conflicting binding",
        )
        .await
        .unwrap();
    assert_eq!(
        client.pre_vote(request()).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    finish_server(stop, server).await;
}

#[tokio::test]
async fn removed_peer_not_in_allowlist_rejected() {
    let root = tempfile::tempdir().unwrap();
    let certs = Certificates::new(root.path(), "cluster-ca");
    let mut cfg = local_config(root.path(), &certs, 3);
    let former_member = certs.node(root.path(), "node-2");
    cfg.peers.insert(2, member(2, "localhost:1235"));
    let (_, client_tls) = tls::configs(&cfg.tls).unwrap();
    let network = Network::new(client_tls, 3, WAIT, WAIT, cfg.max_rpc_message_bytes);
    let (raft, state) = raft_without_listener(&cfg.data_dir, 3, network).await;
    let retired = Membership::new(
        vec![[2].into()],
        BTreeMap::from([(2, member(2, "no-endpoint"))]),
    )
    .unwrap();
    raft.append_entries(AppendEntriesRequest {
        vote: VoteOf::<TypeConfig>::new_committed(1, 1),
        prev_log_id: None,
        entries: vec![
            EntryOf::<TypeConfig>::new_membership(log_id(0), retired.clone()),
            membership_entry(log_id(1), "node-1"),
        ],
        leader_commit: Some(log_id(1)),
    })
    .await
    .unwrap()
    .unwrap();
    raft.wait(Some(WAIT))
        .metrics(
            |metrics| metrics.committed_membership_config.log_id() == &Some(log_id(1)),
            "commit removal of old voter",
        )
        .await
        .unwrap();
    let (io, stop, server) = serve_duplex(&cfg, &raft, &state);
    let mut client = connect_duplex_as(io, &cfg, &former_member).await;
    let vote = VoteOf::<TypeConfig>::new_committed(100, 2);
    let snapshot = openraft::type_config::alias::SnapshotMetaOf::<TypeConfig> {
        last_log_id: Some(log_id(2)),
        last_membership: openraft::type_config::alias::StoredMembershipOf::<TypeConfig>::new(
            Some(log_id(2)),
            retired,
        ),
    };
    let metadata = encode(&snapshot).unwrap().data;
    let header = SnapshotFrame {
        frame: Some(Frame::Header(SnapshotHeader {
            vote: encode(&vote).unwrap().data,
            snapshot_id: snapshot_id(&metadata).to_vec(),
            metadata,
            size: 1,
            sha256: vec![0; 32],
        })),
    };
    let request = encode(&VoteRequest::<TypeConfig>::new(vote, None)).unwrap();
    let append = encode(&AppendEntriesRequest::<TypeConfig> {
        vote,
        prev_log_id: None,
        entries: vec![],
        leader_commit: None,
    })
    .unwrap();
    let errors = [
        client
            .append_entries(targeted(append, 2, 3))
            .await
            .unwrap_err(),
        client
            .vote(targeted(request.clone(), 2, 3))
            .await
            .unwrap_err(),
        client.pre_vote(targeted(request, 2, 3)).await.unwrap_err(),
        client
            .install_snapshot(targeted(stream::iter([header]), 2, 3))
            .await
            .unwrap_err(),
    ];
    assert!(errors
        .iter()
        .all(|error| error.code() == Code::PermissionDenied));
    assert_eq!(
        fs::read_dir(cfg.data_dir.join("snapshots-incoming"))
            .unwrap()
            .count(),
        0
    );
    finish_server(stop, server).await;
}

#[test]
fn raft_and_snapshot_errors_hide_backend_details() {
    let detail = "backend location and internal failure";
    let error = super::super::raft_status(detail);
    assert_eq!(error.code(), Code::Unavailable);
    assert_eq!(error.message(), "metadata operation unavailable");
    let error = super::super::snapshot_status(io::Error::other(detail));
    assert_eq!(error.code(), Code::Unavailable);
    assert_eq!(error.message(), "metadata operation unavailable");
    let error = super::super::snapshot_status(io::Error::new(io::ErrorKind::InvalidData, detail));
    assert_eq!(error.code(), Code::InvalidArgument);
    assert_eq!(error.message(), "invalid snapshot data");
}
