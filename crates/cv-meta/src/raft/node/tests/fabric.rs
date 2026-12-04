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
async fn node_fabric_leaf_rejected_by_metastore() {
    let root = tempfile::tempdir().unwrap();
    let ca = Certificates::new(root.path(), "cluster-ca");
    let cfg = local_config(root.path(), &ca, 1);
    let ordinary = ca.credential(root.path(), "node-1", cv_fabric::CredentialKind::Node);
    let (_, client_tls) = tls::configs(&cfg.tls).unwrap();
    let network = Network::new(
        client_tls,
        1,
        WAIT,
        WAIT,
        cfg.max_rpc_message_bytes,
        test_cluster(&cfg).digest,
    );
    let (raft, state) = raft_without_listener(&cfg.data_dir, cfg.node_id, network).await;
    bootstrap(&raft, &cfg).await;
    let (io, stop, server) = serve_duplex(&cfg, &raft, &state);
    let mut client = connect_duplex_as(io, &cfg, &ordinary).await;
    let command = Command::Put {
        key: b"nodes/forged".to_vec(),
        value: b"forged".to_vec(),
        lease: None,
    };
    let errors = [
        client
            .append_entries(targeted(Payload::default(), 1, 1))
            .await
            .unwrap_err(),
        client
            .vote(targeted(Payload::default(), 1, 1))
            .await
            .unwrap_err(),
        client
            .pre_vote(targeted(Payload::default(), 1, 1))
            .await
            .unwrap_err(),
        client
            .install_snapshot(targeted(stream::empty::<SnapshotFrame>(), 1, 1))
            .await
            .unwrap_err(),
        client
            .forward(targeted(encode(&command).unwrap(), 1, 1))
            .await
            .unwrap_err(),
        client
            .read_index(targeted(ReadIndexRequest {}, 1, 1))
            .await
            .unwrap_err(),
        client
            .admin(targeted(Payload::default(), 1, 1))
            .await
            .unwrap_err(),
        client
            .probe(targeted(ProbeRequest {}, 1, 1))
            .await
            .unwrap_err(),
    ];
    assert!(
        errors
            .iter()
            .all(|error| error.code() == Code::PermissionDenied),
        "{errors:?}"
    );
    assert!(state.get(b"nodes/forged").unwrap().is_none());
    assert!(tls::configs(&ordinary).is_err());
    finish_server(stop, server).await;
}

#[tokio::test]
async fn meta_peer_leaf_accepted() {
    let (_root, cfg, raft, state, _) = rpc_fixture().await;
    bootstrap(&raft, &cfg).await;
    let (io, stop, server) = serve_duplex(&cfg, &raft, &state);
    let mut client = connect_duplex(io, &cfg).await;
    let reply = client
        .probe(targeted(ProbeRequest {}, 1, 1))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(reply.node_id, "node-1");
    assert_eq!(reply.raft_id, 1);
    assert_eq!(reply.credential_kind, "meta-peer");
    assert_eq!(reply.assignment_id, raft_config::assignment("node-1"));
    let denied = [
        client
            .forward(targeted(Payload::default(), 1, 1))
            .await
            .unwrap_err(),
        client
            .read_index(targeted(ReadIndexRequest {}, 1, 1))
            .await
            .unwrap_err(),
        client
            .admin(targeted(Payload::default(), 1, 1))
            .await
            .unwrap_err(),
    ];
    assert!(denied
        .iter()
        .all(|status| status.code() == Code::Unauthenticated));
    finish_server(stop, server).await;
}

#[tokio::test]
async fn client_leaf_and_cv_meta_token_accepted() {
    let (_root, cfg, raft, state, _) = rpc_fixture().await;
    bootstrap(&raft, &cfg).await;
    let (mut client, stop, server) =
        super::service_identity::serve(&cfg, &raft, &state, 1, "node-1").await;
    client
        .read_index(targeted(ReadIndexRequest {}, 1, 1))
        .await
        .unwrap();
    let command = Command::Put {
        key: b"peer-key".to_vec(),
        value: b"value".to_vec(),
        lease: None,
    };
    let reply = client
        .forward(targeted(encode(&command).unwrap(), 1, 1))
        .await
        .unwrap()
        .into_inner();
    let result: WriteAttempt = crate::raft::decode(&reply.data).unwrap();
    assert!(result.unwrap().is_ok());
    assert_eq!(state.get(b"peer-key").unwrap().unwrap().value, b"value");
    finish_server(stop, server).await;
}

#[tokio::test]
async fn vote_from_unbound_sender_not_persisted_on_learner() {
    use openraft::RaftLogReader;

    let root = tempfile::tempdir().unwrap();
    let certs = Certificates::new(root.path(), "cluster-ca");
    let mut cfg = local_config(root.path(), &certs, 2);
    cfg.peers = [(1, member(1, "no-endpoint"))].into();
    cfg.peer_identities.insert("node-1".into());
    let (_, tls) = tls::configs(&cfg.tls).unwrap();
    let network = Network::new(
        tls,
        2,
        WAIT,
        WAIT,
        cfg.max_rpc_message_bytes,
        test_cluster(&cfg).digest,
    );
    let (raft, state, mut log) = raft_without_listener_with_log(&cfg.data_dir, 2, network).await;
    let sender = certs.meta_peer(root.path(), "node-1");
    let (io, stop, server) = serve_duplex(&cfg, &raft, &state);
    let mut client = connect_duplex_as(io, &cfg, &sender).await;
    client.probe(targeted(ProbeRequest {}, 1, 2)).await.unwrap();

    let request = VoteRequest::<TypeConfig>::new(VoteOf::<TypeConfig>::new(1, 1), Some(log_id(0)));
    let result = client.vote(targeted(encode(&request).unwrap(), 1, 2)).await;
    assert!(
        log.read_vote().await.unwrap().is_none(),
        "learner persisted an unbound vote: {result:?}"
    );
    assert!(log.try_get_log_entries(..).await.unwrap().is_empty());
    assert!(!raft.is_initialized().await.unwrap());
    assert_eq!(result.unwrap_err().code(), Code::PermissionDenied);
    finish_server(stop, server).await;
}

struct DuplexNode {
    node: super::super::Node,
    incoming: mpsc::UnboundedSender<DuplexStream>,
}

impl DuplexNode {
    async fn start(cfg: &MetaConfig) -> Result<Self, MetaError> {
        let (incoming, receiver) = mpsc::unbounded_channel();
        let node =
            super::super::Node::start_with_incoming(cfg, cfg.listen, move |tls, connections, _| {
                let acceptor = TlsAcceptor::from(tls);
                let streams = stream::unfold(receiver, |mut receiver| async move {
                    receiver.recv().await.map(|io| (io, receiver))
                });
                Ok(streams.then(move |io| {
                    let acceptor = acceptor.clone();
                    let connections = Arc::clone(&connections);
                    async move {
                        let io = acceptor.accept(io).await?;
                        Ok(connections.wrap(io, connections.permit().unwrap()))
                    }
                }))
            })
            .await?;
        node.raft.runtime_config().elect(false);
        Ok(Self { node, incoming })
    }

    async fn channel(&self, cfg: &MetaConfig, caller: &TlsPaths) -> Channel {
        let (server, client) = tokio::io::duplex(64 * 1024);
        self.incoming.send(server).unwrap();
        connect_duplex_channel(client, cfg, caller).await
    }

    async fn client(&self, cfg: &MetaConfig, caller: &TlsPaths) -> Client {
        let channel = self.channel(cfg, caller).await;
        rpc_client(channel, cfg.max_rpc_message_bytes, test_cluster(cfg).digest)
    }
}

#[tokio::test]
async fn slow_first_append_commits_and_survivors_elect_after_leader_shutdown() {
    use std::sync::atomic::Ordering;

    let root = tempfile::tempdir().unwrap();
    let configs = bootstrap_configs(root.path(), 3);
    // Of the independently initialized logs, node 3's genesis has the highest
    // log ID and can win the first election.
    let (first_cfg, second_cfg, leader_cfg) = (&configs[0], &configs[1], &configs[2]);
    let (leader, first, second) = tokio::try_join!(
        DuplexNode::start(leader_cfg),
        DuplexNode::start(first_cfg),
        DuplexNode::start(second_cfg),
    )
    .unwrap();

    // Delay every append on both followers so retries cannot bypass the old
    // 187.5 ms transport deadline (with the default 250 ms heartbeat).
    for (peer, cfg) in [(&first, first_cfg), (&second, second_cfg)] {
        peer.node
            .network
            .test_append_delay_ms
            .store(400, Ordering::Relaxed);
        let channel = peer.channel(cfg, &leader_cfg.tls).await;
        leader
            .node
            .network
            .set_test_channel(cfg.peers[&cfg.node_id].node_id.clone(), channel);
    }
    for (from, from_cfg, to, to_cfg) in [
        (&first, first_cfg, &second, second_cfg),
        (&second, second_cfg, &first, first_cfg),
    ] {
        let channel = to.channel(to_cfg, &from_cfg.tls).await;
        from.node
            .network
            .set_test_channel(to_cfg.peers[&to_cfg.node_id].node_id.clone(), channel);
    }

    leader.node.raft.runtime_config().elect(true);
    leader.node.raft.trigger().elect(false).await.unwrap();
    let elected = leader
        .node
        .raft
        .wait(Some(WAIT))
        .metrics(
            |m| m.current_leader == Some(leader_cfg.node_id) && applied_leader(m).is_some(),
            "leader commits its first entry through delayed appends",
        )
        .await
        .unwrap();
    for peer in [&first, &second] {
        peer.node
            .raft
            .wait(Some(WAIT))
            .metrics(
                |m| {
                    m.current_leader == Some(leader_cfg.node_id)
                        && m.current_term == elected.current_term
                        && m.last_log_index.is_some_and(|index| index >= 1)
                },
                "follower learns the leader and receives its first entry",
            )
            .await
            .unwrap();
    }

    // Commit with node 1 while keeping node 2 behind. This forces the case
    // where letting only node 2 campaign would leave the cluster without a
    // leader because node 1 must reject its stale log.
    let first_delay = &first.node.network.test_append_delay_ms;
    let second_delay = &second.node.network.test_append_delay_ms;
    first_delay.store(0, Ordering::Relaxed);
    second_delay.store(2 * leader_cfg.rpc_timeout_ms, Ordering::Relaxed);
    let key = b"before-leader-shutdown";
    let written = timeout(
        WAIT,
        leader.node.raft.client_write(Command::Put {
            key: key.to_vec(),
            value: b"committed".to_vec(),
            lease: None,
        }),
    )
    .await
    .unwrap()
    .unwrap();
    written.data.unwrap();
    let written_index = written.log_id.index;

    leader.node.shutdown().await.unwrap();
    let second_log_index = second.node.raft.metrics().borrow_watched().last_log_index;
    assert!(
        second_log_index.is_some_and(|index| index < written_index),
        "node 2 must lag the committed write at {written_index}, last log {second_log_index:?}"
    );
    second_delay.store(0, Ordering::Relaxed);

    for peer in [&first, &second] {
        peer.node.raft.runtime_config().elect(true);
    }
    second
        .node
        .raft
        .wait(Some(WAIT))
        .metrics(
            |m| {
                m.current_term > elected.current_term
                    && m.current_leader == Some(first_cfg.node_id)
                    && applied_leader(m).is_some()
            },
            "survivor with the newest log wins and commits in a new term",
        )
        .await
        .unwrap();
    assert_eq!(
        second.node.state.get(key).unwrap().unwrap().value,
        b"committed"
    );

    first.node.shutdown().await.unwrap();
    second.node.shutdown().await.unwrap();
}

fn bootstrap_configs(root: &Path, voters: u64) -> Vec<MetaConfig> {
    let certs = Certificates::new(root, "bootstrap-ca");
    // Missing ports keep disconnected peers out of Tonic's TCP connector.
    let peers = (1..=voters)
        .map(|id| (id, member(id, "no-endpoint")))
        .collect();
    (1..=voters)
        .map(|id| config(root, &certs, id, "127.0.0.1:0".parse().unwrap(), &peers))
        .collect()
}

#[tokio::test]
async fn crash_after_vote_before_first_log_recovers() {
    use openraft::{storage::RaftLogStorage, RaftLogReader};

    let root = tempfile::tempdir().unwrap();
    let configs = bootstrap_configs(root.path(), 2);
    let (leader, cfg) = (&configs[0], &configs[1]);
    let genesis = log_id(0);
    let candidate = VoteOf::<TypeConfig>::new(1, 1);

    // Model the exact durable state from the old bootstrap's crash window.
    fs::create_dir(&cfg.data_dir).unwrap();
    let mut log = RedbLogStore::open(cfg.data_dir.join("log.redb")).unwrap();
    log.open_cluster(test_cluster(cfg), false).unwrap();
    log.save_vote(&candidate).await.unwrap();
    assert!(log.try_get_log_entries(..).await.unwrap().is_empty());
    drop(log);

    let mut changed = cfg.clone();
    changed.cluster_token.push_str("-different");
    assert!(matches!(
        DuplexNode::start(&changed).await,
        Err(MetaError::Storage(message)) if message.contains("differs from durable identity")
    ));

    let restarted = DuplexNode::start(cfg).await.unwrap();
    let mut client = restarted.client(cfg, &leader.tls).await;
    let mut log = restarted.node.log.clone().unwrap();
    assert_eq!(log.read_vote().await.unwrap(), Some(candidate));
    let recovered = log.try_get_log_entries(0..1).await.unwrap();
    let membership = Membership::from(cfg.peers.clone());
    assert_eq!(recovered[0].get_membership(), Some(membership.clone()));
    let append = |membership| AppendEntriesRequest::<TypeConfig> {
        vote: VoteOf::<TypeConfig>::new_committed(1, 1),
        prev_log_id: None,
        entries: vec![EntryOf::<TypeConfig>::new_membership(genesis, membership)],
        leader_commit: Some(genesis),
    };
    let mismatched = Membership::from(BTreeMap::from([(1, member(1, "no-endpoint"))]));
    assert_eq!(
        client
            .append_entries(targeted(encode(&append(mismatched)).unwrap(), 1, 2))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(log.try_get_log_entries(0..1).await.unwrap(), recovered);

    let payload = encode(&append(membership)).unwrap();
    assert_eq!(
        client
            .append_entries(targeted(payload.clone(), 2, 2))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    let reply = client
        .append_entries(targeted(payload, 1, 2))
        .await
        .unwrap();
    let result: StreamAppendResult<TypeConfig> =
        crate::raft::decode(&reply.into_inner().data).unwrap();
    assert_eq!(result, Ok(Some(genesis)));
    assert_eq!(
        log.try_get_log_entries(0..1).await.unwrap()[0].log_id,
        genesis
    );
    drop(log);
    drop(client);
    restarted.node.shutdown().await.unwrap();
}

#[tokio::test]
async fn initializer_crash_after_votes_majority_still_bootstraps() {
    use openraft::{raft::VoteResponse, RaftLogReader};

    let root = tempfile::tempdir().unwrap();
    let configs = bootstrap_configs(root.path(), 3);
    let (first_cfg, second_cfg, first_campaigner_cfg) = (&configs[0], &configs[1], &configs[2]);
    let campaigner = DuplexNode::start(first_campaigner_cfg).await.unwrap();
    let first = DuplexNode::start(first_cfg).await.unwrap();
    let second = DuplexNode::start(second_cfg).await.unwrap();

    let (vote, last_log) = campaigner
        .node
        .raft
        .with_raft_state(|state| (*state.vote_ref(), state.log_ids.last().copied()))
        .await
        .unwrap();
    assert_eq!(*vote.leader_id().node_id(), 3);
    assert!(!vote.is_committed());
    assert!(vote.leader_id().term() > 0);
    let request = VoteRequest::<TypeConfig>::new(vote, last_log);
    for (voter, cfg) in [(&first, first_cfg), (&second, second_cfg)] {
        let mut client = voter.client(cfg, &first_campaigner_cfg.tls).await;
        let reply = client
            .vote(targeted(encode(&request).unwrap(), 3, cfg.node_id))
            .await
            .unwrap();
        let result: VoteResponse<TypeConfig> =
            crate::raft::decode(&reply.into_inner().data).unwrap();
        assert!(result.vote_granted);
        assert_eq!(
            voter.node.log.clone().unwrap().read_vote().await.unwrap(),
            Some(vote)
        );
        assert!(voter
            .node
            .raft
            .with_raft_state(|state| state.local_committed().is_none())
            .await
            .unwrap());
    }

    // The voters persisted their grants. Drop the campaigner's responses in
    // flight so it disappears before it can replicate or commit any entry.
    campaigner.node.shutdown().await.unwrap();

    let channel = first.channel(first_cfg, &second_cfg.tls).await;
    second
        .node
        .network
        .set_test_channel("node-1".into(), channel);
    second.node.raft.trigger().elect(false).await.unwrap();
    let leader = second
        .node
        .raft
        .wait(Some(WAIT))
        .metrics(
            |metrics| metrics.current_leader == Some(2) && applied_leader(metrics).is_some(),
            "two surviving voters elect and commit",
        )
        .await
        .unwrap();
    assert_eq!(
        leader.committed_membership_config.membership(),
        &Membership::from(second_cfg.peers.clone())
    );
    first
        .node
        .raft
        .wait(Some(WAIT))
        .metrics(
            |metrics| {
                metrics.current_leader == Some(2)
                    && metrics.committed_membership_config.log_id().is_some()
            },
            "the other surviving voter commits genesis",
        )
        .await
        .unwrap();

    second.node.shutdown().await.unwrap();
    first.node.shutdown().await.unwrap();
}

#[tokio::test]
async fn all_nodes_initialize_idempotently() {
    use openraft::RaftLogReader;

    let root = tempfile::tempdir().unwrap();
    let configs = bootstrap_configs(root.path(), 3);
    for cfg in configs {
        let membership = Membership::from(cfg.peers.clone());
        let started = DuplexNode::start(&cfg).await.unwrap();
        let mut log = started.node.log.clone().unwrap();
        let genesis = log.try_get_log_entries(0..1).await.unwrap();
        assert_eq!(genesis[0].get_membership(), Some(membership.clone()));
        super::super::initialize(&started.node.raft, &log, membership.clone())
            .await
            .unwrap();

        let mut different = cfg.peers.clone();
        different.get_mut(&cfg.node_id).unwrap().addr = "different:1234".into();
        assert!(
            super::super::initialize(&started.node.raft, &log, Membership::from(different))
                .await
                .is_err()
        );
        drop(log);
        started.node.shutdown().await.unwrap();

        let restarted = DuplexNode::start(&cfg).await.unwrap();
        let mut log = restarted.node.log.clone().unwrap();
        super::super::initialize(&restarted.node.raft, &log, membership)
            .await
            .unwrap();
        assert_eq!(log.try_get_log_entries(0..1).await.unwrap(), genesis);
        drop(log);
        restarted.node.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn mismatched_initial_members_rejected() {
    assert_cluster_mismatch_rejected(|cfg| {
        cfg.initial_members.insert(2, "node-2".into());
    })
    .await;
}

#[tokio::test]
async fn mismatched_cluster_token_rejected() {
    assert_cluster_mismatch_rejected(|cfg| cfg.cluster_token.push_str("-different")).await;
}

async fn assert_cluster_mismatch_rejected(mutate: impl FnOnce(&mut MetaConfig)) {
    let (_root, receiver, raft, state, _) = rpc_fixture().await;
    let mut sender = receiver.clone();
    mutate(&mut sender);
    let (io, stop, server) = serve_duplex(&receiver, &raft, &state);
    let mut client =
        connect_duplex_in_cluster(io, &receiver, &sender.tls, test_cluster(&sender).digest).await;
    let errors = [
        client
            .append_entries(targeted(Payload::default(), 1, 1))
            .await
            .unwrap_err(),
        client
            .vote(targeted(Payload::default(), 1, 1))
            .await
            .unwrap_err(),
        client
            .pre_vote(targeted(Payload::default(), 1, 1))
            .await
            .unwrap_err(),
        client
            .install_snapshot(targeted(stream::empty::<SnapshotFrame>(), 1, 1))
            .await
            .unwrap_err(),
        client
            .probe(targeted(ProbeRequest {}, 1, 1))
            .await
            .unwrap_err(),
    ];
    for error in errors {
        assert_eq!(error.code(), Code::PermissionDenied);
        assert_eq!(error.message(), "Raft cluster digest mismatch");
    }
    assert!(!raft.is_initialized().await.unwrap());
    finish_server(stop, server).await;
}

#[tokio::test]
async fn learner_added_later_binds_via_log() {
    let root = tempfile::tempdir().unwrap();
    let certs = Certificates::new(root.path(), "cluster-ca");
    let mut cfg = local_config(root.path(), &certs, 1);
    cfg.peer_identities.insert("node-2".into());
    let learner = certs.meta_peer(root.path(), "node-2");
    let (_, tls) = tls::configs(&cfg.tls).unwrap();
    let network = Network::new(
        tls,
        1,
        WAIT,
        WAIT,
        cfg.max_rpc_message_bytes,
        test_cluster(&cfg).digest,
    );
    let (raft, state) = raft_without_listener(&cfg.data_dir, 1, network).await;
    bootstrap(&raft, &cfg).await;
    let (io, stop, server) = serve_duplex(&cfg, &raft, &state);
    let mut client = connect_duplex_as(io, &cfg, &learner).await;
    assert_eq!(
        client
            .probe(targeted(ProbeRequest {}, 2, 1))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied,
    );
    raft.change_membership(
        ChangeMembers::AddNodes(BTreeMap::from([(2, member(2, "no-endpoint"))])),
        false,
    )
    .await
    .unwrap();
    raft.wait(Some(WAIT))
        .metrics(
            |metrics| metrics.committed_membership_config.get_node(&2).is_some(),
            "commit the new learner binding",
        )
        .await
        .unwrap();
    client.probe(targeted(ProbeRequest {}, 2, 1)).await.unwrap();
    assert!(!cfg.initial_members.contains_key(&2));
    finish_server(stop, server).await;
}

#[tokio::test]
async fn persisted_vote_cannot_authorize_peer_from_endpoint_config() {
    use openraft::RaftLogReader;

    let root = tempfile::tempdir().unwrap();
    let certs = Certificates::new(root.path(), "cluster-ca");
    let mut cfg = local_config(root.path(), &certs, 2);
    cfg.peers.insert(1, member(1, "no-endpoint"));
    cfg.peer_identities.insert("node-1".into());
    let (_, tls) = tls::configs(&cfg.tls).unwrap();
    let network = Network::new(
        tls,
        2,
        WAIT,
        WAIT,
        cfg.max_rpc_message_bytes,
        test_cluster(&cfg).digest,
    );
    let (raft, state, mut log) = raft_without_listener_with_log(&cfg.data_dir, 2, network).await;
    let vote = VoteOf::<TypeConfig>::new(1, 1);
    raft.vote(VoteRequest::<TypeConfig>::new(vote, Some(log_id(0))))
        .await
        .unwrap();
    assert_eq!(log.read_vote().await.unwrap(), Some(vote));
    assert!(log.try_get_log_entries(..).await.unwrap().is_empty());

    let sender = certs.meta_peer(root.path(), "node-1");
    let (io, stop, server) = serve_duplex(&cfg, &raft, &state);
    let mut client = connect_duplex_as(io, &cfg, &sender).await;
    assert_eq!(
        client
            .probe(targeted(ProbeRequest {}, 1, 2))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied,
    );
    finish_server(stop, server).await;
}

#[test]
fn forwarded_fabric_denials_return_a_terminal_generic_error() {
    use tonic::Status;

    for status in [
        Status::permission_denied("detailed remote authorization failure"),
        Status::unauthenticated("detailed remote identity failure"),
    ] {
        let result: WriteAttempt<()> = crate::raft::network::forward_response(Err(status));
        assert!(matches!(
            result,
            Ok(Err(MetaError::PermissionDenied(message))) if message == "fabric request denied"
        ));
    }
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
    let (mut client, stop, server) =
        super::service_identity::serve(&cfg, &raft, &state, 1, "node-1").await;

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
    let outsider = certs.meta_peer(root.path(), "node-3");
    let (_, client_tls) = tls::configs(&cfg.tls).unwrap();
    let network = Network::new(
        client_tls,
        1,
        WAIT,
        WAIT,
        cfg.max_rpc_message_bytes,
        test_cluster(&cfg).digest,
    );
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
    let mut cfg = local_config(root.path(), &certs, 1);
    cfg.peer_identities.insert("node-2".into());
    let learner = certs.meta_peer(root.path(), "node-2");
    let (_, client_tls) = tls::configs(&cfg.tls).unwrap();
    let network = Network::new(
        client_tls,
        1,
        WAIT,
        WAIT,
        cfg.max_rpc_message_bytes,
        test_cluster(&cfg).digest,
    );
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

#[tokio::test]
async fn configured_probe_sender_can_check_an_initialized_member_before_joining() {
    let root = tempfile::tempdir().unwrap();
    let certs = Certificates::new(root.path(), "cluster-ca");
    let mut cfg = local_config(root.path(), &certs, 1);
    cfg.peer_identities.insert("node-2".into());
    cfg.peer_assignments
        .insert("node-2".into(), raft_config::assignment("node-2"));
    cfg.probe_members.insert(2, "node-2".into());
    let learner = certs.meta_peer(root.path(), "node-2");
    let (_, client_tls) = tls::configs(&cfg.tls).unwrap();
    let network = Network::new(
        client_tls,
        1,
        WAIT,
        WAIT,
        cfg.max_rpc_message_bytes,
        test_cluster(&cfg).digest,
    );
    let (raft, state) = raft_without_listener(&cfg.data_dir, cfg.node_id, network).await;
    bootstrap(&raft, &cfg).await;
    let (io, stop, server) = serve_duplex(&cfg, &raft, &state);
    let mut client = connect_duplex_as(io, &cfg, &learner).await;
    let result = client
        .probe(targeted(ProbeRequest {}, 2, 1))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(result.raft_id, 1);
    assert_eq!(result.node_id, "node-1");
    assert_eq!(result.credential_kind, "meta-peer");
    assert_eq!(result.assignment_id, raft_config::assignment("node-1"));
    assert!(raft
        .metrics()
        .borrow_watched()
        .committed_membership_config
        .get_node(&2)
        .is_none());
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
    let cluster = Cluster::start_with(2, |cfg| {
        cfg.peer_assignments
            .insert("wrong-node".into(), raft_config::assignment("wrong-node"));
    })
    .await;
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
    let mut source_cfg = local_config(root.path(), &certs, 2);
    source_cfg.initial_members = BTreeMap::from([(1, "node-1".into())]);
    let (_, client_tls) = tls::configs(&source_cfg.tls).unwrap();
    let network = Network::new(
        client_tls,
        2,
        WAIT,
        WAIT,
        source_cfg.max_rpc_message_bytes,
        test_cluster(&source_cfg).digest,
    );
    let (source, mut source_state) =
        raft_without_listener(&source_cfg.data_dir, 2, network.clone()).await;
    elect_later_leader(&source, &source_cfg).await;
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
    cfg.initial_members = source_cfg.initial_members.clone();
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

    let vote = encode(&VoteRequest::<TypeConfig>::new(sender_vote, None)).unwrap();
    let errors = [
        client
            .append_entries(targeted(encode(&probe).unwrap(), 2, 3))
            .await
            .unwrap_err(),
        client.vote(targeted(vote.clone(), 2, 3)).await.unwrap_err(),
        client.pre_vote(targeted(vote, 2, 3)).await.unwrap_err(),
        client
            .install_snapshot(targeted(stream::empty::<SnapshotFrame>(), 2, 3))
            .await
            .unwrap_err(),
    ];
    assert!(errors
        .iter()
        .all(|error| error.code() == Code::PermissionDenied));

    // The learner can resume catch-up once locally appended membership binds
    // the sender. Keep the historical committed membership for this check.
    let binding = Membership::new(
        vec![[2].into()],
        BTreeMap::from([(2, member(2, "no-endpoint"))]),
    )
    .unwrap();
    raft.append_entries(AppendEntriesRequest {
        vote: sender_vote,
        prev_log_id: Some(old_log),
        entries: vec![EntryOf::<TypeConfig>::new_membership(log_id(1), binding)],
        leader_commit: Some(old_log),
    })
    .await
    .unwrap()
    .unwrap();
    raft.wait(Some(WAIT))
        .metrics(
            |metrics| {
                metrics.membership_config.get_node(&2).is_some()
                    && metrics.committed_membership_config.get_node(&2).is_none()
            },
            "observe the explicit appended sender binding",
        )
        .await
        .unwrap();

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
    let network = Network::new(
        client_tls,
        1,
        WAIT,
        WAIT,
        leader_cfg.max_rpc_message_bytes,
        test_cluster(&leader_cfg).digest,
    );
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
    cfg.initial_members = leader_cfg.initial_members.clone();
    cfg.peer_identities.insert("node-1".into());
    let (learner, learner_state) = raft_without_listener(&cfg.data_dir, 2, network.clone()).await;
    let (io, stop, server) = serve_duplex(&cfg, &learner, &learner_state);
    let mut client = connect_duplex_as(io, &cfg, &leader_cfg.tls).await;
    // Heartbeats have no matching prefix yet and can race the initial log probe.
    let heartbeat = AppendEntriesRequest::<TypeConfig> {
        vote,
        prev_log_id: None,
        entries: vec![],
        leader_commit: Some(marks[1]),
    };
    let reply = client
        .append_entries(targeted(encode(&heartbeat).unwrap(), 1, 2))
        .await;
    assert!(
        !learner.is_initialized().await.unwrap(),
        "heartbeat initialized the learner before it had a sender binding: {reply:?}",
    );
    assert_eq!(reply.unwrap_err().code(), Code::FailedPrecondition);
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

async fn elect_later_leader(leader: &MetaRaft, leader_cfg: &MetaConfig) {
    let leader_id = leader_cfg.node_id;
    let changed = LogIdOf::<TypeConfig>::new(CommittedLeaderIdOf::<TypeConfig>::new(1, 1), 1);
    let membership = Membership::new(vec![[leader_id].into()], leader_cfg.peers.clone()).unwrap();
    leader
        .append_entries(AppendEntriesRequest {
            vote: VoteOf::<TypeConfig>::new_committed(1, 1),
            prev_log_id: None,
            entries: vec![
                membership_entry(log_id(0), "node-1"),
                EntryOf::<TypeConfig>::new_membership(changed, membership),
            ],
            leader_commit: Some(changed),
        })
        .await
        .unwrap()
        .unwrap();
    leader
        .wait(Some(WAIT))
        .applied_index_at_least(Some(changed.index), "apply the new voter set")
        .await
        .unwrap();
    leader.trigger().elect(true).await.unwrap();
    leader
        .wait(Some(WAIT))
        .metrics(
            |metrics| {
                metrics.current_leader == Some(leader_id) && applied_leader(metrics).is_some()
            },
            "elect a leader absent from genesis",
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn oversized_snapshot_falls_back_to_log_replay() {
    oversized_snapshot_catch_up(ReplayHistory::OriginalLeader).await;
}

#[tokio::test]
async fn oversized_snapshot_without_retained_logs_reports_cluster_status() {
    oversized_snapshot_catch_up(ReplayHistory::PurgedGenesis).await;
}

#[tokio::test]
async fn replay_fallback_starts_at_membership_including_leader() {
    oversized_snapshot_catch_up(ReplayHistory::NewLeader).await;
}

#[derive(Clone, Copy)]
enum ReplayHistory {
    OriginalLeader,
    PurgedGenesis,
    NewLeader,
}

async fn oversized_snapshot_catch_up(history: ReplayHistory) {
    use crate::raft::{admin::status_from, network::SnapshotSource};
    use openraft::{
        network::{RPCOption, RaftNetworkFactory, RaftNetworkV2},
        raft::AppendError,
        RaftLogReader,
    };

    let root = tempfile::tempdir().unwrap();
    let certs = Certificates::new(root.path(), "cluster-ca");
    let unbound_genesis = matches!(history, ReplayHistory::NewLeader);
    let leader_id = if unbound_genesis { 3 } else { 1 };
    let mut leader_cfg = local_config(root.path(), &certs, leader_id);
    leader_cfg.initial_members = BTreeMap::from([(1, "node-1".into())]);
    let (_, client_tls) = tls::configs(&leader_cfg.tls).unwrap();
    let network = Network::new(
        client_tls,
        leader_id,
        WAIT,
        WAIT,
        leader_cfg.max_rpc_message_bytes,
        test_cluster(&leader_cfg).digest,
    );
    let (leader, state, mut log) =
        raft_without_listener_with_log(&leader_cfg.data_dir, leader_id, network.clone()).await;
    if unbound_genesis {
        elect_later_leader(&leader, &leader_cfg).await;
    } else {
        bootstrap(&leader, &leader_cfg).await;
    }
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

    if matches!(history, ReplayHistory::PurgedGenesis) {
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
    cfg.initial_members = leader_cfg.initial_members.clone();
    cfg.peer_identities.insert(format!("node-{leader_id}"));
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

    if !matches!(history, ReplayHistory::OriginalLeader) {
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
        assert!(learner_log
            .try_get_log_entries(..)
            .await
            .unwrap()
            .is_empty());
        assert!(learner_log.read_vote().await.unwrap().is_none());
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
        assert_eq!(
            first
                .get_membership()
                .unwrap()
                .get_node(&leader_id)
                .unwrap()
                .node_id,
            format!("node-{leader_id}"),
        );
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
    let paths = certs.meta_peer(root.path(), "node-2");
    cfg.peer_identities.insert("node-2".into());
    let (_, client_tls) = tls::configs(&cfg.tls).unwrap();
    let network = Network::new(
        client_tls,
        3,
        WAIT,
        WAIT,
        cfg.max_rpc_message_bytes,
        test_cluster(&cfg).digest,
    );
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
    let former_member = certs.meta_peer(root.path(), "node-2");
    cfg.peers.insert(2, member(2, "localhost:1235"));
    cfg.initial_members.insert(2, "node-2".into());
    let (_, client_tls) = tls::configs(&cfg.tls).unwrap();
    let network = Network::new(
        client_tls,
        3,
        WAIT,
        WAIT,
        cfg.max_rpc_message_bytes,
        test_cluster(&cfg).digest,
    );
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
