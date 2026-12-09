use std::sync::atomic::{AtomicU64, Ordering};

use tokio::time::{interval, timeout};

use crate::{
    raft::{lease, Command, CommandResponse, Lease, RedbStateMachine},
    Compare, LeaseId, MetaError, MetaStore, WatchEvent,
};

use super::{
    bootstrap, id, put, rpc_fixture, watch_batch, Arc, Cluster, Duration, MetaRaft, RwLock, WAIT,
};

async fn wait_until<T>(step: &str, mut condition: impl FnMut() -> Option<T>) -> T {
    let mut tick = interval(Duration::from_millis(100));
    timeout(WAIT, async {
        loop {
            tick.tick().await;
            if let Some(result) = condition() {
                return result;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting to {step}"))
}

fn applied_lease(state: &RedbStateMachine, lease: LeaseId) -> Lease {
    state.lease(lease).unwrap().expect("lease is present")
}

async fn commit(raft: &MetaRaft, command: Command) -> CommandResponse {
    let name = command.to_string();
    timeout(WAIT, raft.client_write(command))
        .await
        .unwrap()
        .unwrap()
        .data
        .unwrap_or_else(|error| panic!("{name}: {error}"))
}

#[tokio::test]
async fn forward_rejects_scheduler_commands() {
    let (_root, config, raft, state, _network) = rpc_fixture().await;
    bootstrap(&raft, &config).await;
    let (mut client, stop, server) =
        super::service_identity::serve(&config, &raft, &state, 1, "node-1").await;
    let before = raft
        .with_raft_state(|state| state.log_ids.last().copied())
        .await
        .unwrap();
    for command in [
        Command::LeaseExpire {
            ids: vec![1],
            as_of_ms: u64::MAX,
        },
        Command::LeaseResetDeadlines {
            ids: vec![1],
            deadline: u64::MAX,
        },
        Command::Compact { floor: u64::MAX },
    ] {
        let payload = super::encode(&command).unwrap();
        let response = timeout(
            WAIT,
            client.forward(super::targeted(payload, config.node_id, config.node_id)),
        )
        .await
        .unwrap()
        .unwrap()
        .into_inner();
        let result: crate::raft::network::WriteAttempt =
            crate::raft::decode(&response.data).unwrap();
        assert!(
            matches!(result, Ok(Err(MetaError::InvalidArgument(_)))),
            "{command}: {result:?}"
        );
    }
    assert_eq!(
        raft.with_raft_state(|state| state.log_ids.last().copied())
            .await
            .unwrap(),
        before
    );
    super::finish_server(stop, server).await;
}

#[tokio::test]
async fn forward_stamps_grant_and_keepalive_deadlines() {
    let (_root, config, raft, state, _network) = rpc_fixture().await;
    bootstrap(&raft, &config).await;
    let (mut client, stop, server) =
        super::service_identity::serve(&config, &raft, &state, 1, "node-1").await;
    commit(
        &raft,
        Command::LeaseGrant {
            id: 2,
            ttl_s: 60,
            deadline: 0,
        },
    )
    .await;
    commit(
        &raft,
        Command::Put {
            key: b"/meta/lease-owners/d2db141e-95c2-42ba-9bc2-aca90970166b/2".to_vec(),
            value: vec![],
            lease: Some(2),
        },
    )
    .await;

    let earliest_deadline = lease::lease_deadline(60);
    for (id, command, expected) in [
        (
            1,
            Command::LeaseGrant {
                id: 1,
                ttl_s: 60,
                deadline: u64::MAX,
            },
            CommandResponse::LeaseGranted(1),
        ),
        (
            2,
            Command::LeaseKeepalive {
                id: 2,
                deadline: u64::MAX,
            },
            CommandResponse::LeaseKeptAlive(60),
        ),
    ] {
        let payload = super::encode(&command).unwrap();
        let response = timeout(
            WAIT,
            client.forward(super::targeted(payload, config.node_id, config.node_id)),
        )
        .await
        .unwrap()
        .unwrap()
        .into_inner();
        let result: crate::raft::network::WriteAttempt =
            crate::raft::decode(&response.data).unwrap();
        assert_eq!(result.unwrap().unwrap(), expected);
        assert!((earliest_deadline..u64::MAX).contains(&applied_lease(&state, id).deadline));
    }
    super::finish_server(stop, server).await;
}

#[tokio::test]
async fn forward_stamps_conditional_keepalive_and_checks_the_comparison() {
    let (_root, config, raft, state, _network) = rpc_fixture().await;
    bootstrap(&raft, &config).await;
    let (mut client, stop, server) =
        super::service_identity::serve(&config, &raft, &state, 1, "node-1").await;
    commit(
        &raft,
        Command::LeaseGrant {
            id: 1,
            ttl_s: 60,
            deadline: 0,
        },
    )
    .await;
    commit(
        &raft,
        Command::Put {
            key: b"/meta/lease-owners/d2db141e-95c2-42ba-9bc2-aca90970166b/1".to_vec(),
            value: vec![],
            lease: Some(1),
        },
    )
    .await;
    let key = b"generation".to_vec();
    commit(
        &raft,
        Command::Put {
            key: key.clone(),
            value: vec![1],
            lease: None,
        },
    )
    .await;
    let earliest_deadline = lease::lease_deadline(60);
    for (expected_generation, expected) in [(2, None), (1, Some(60))] {
        let payload = super::encode(&Command::LeaseKeepaliveIf {
            id: 1,
            compare: Compare::Value(key.clone(), vec![expected_generation]),
            renewed_at_ms: u64::MAX,
        })
        .unwrap();
        let response = timeout(
            WAIT,
            client.forward(super::targeted(payload, config.node_id, config.node_id)),
        )
        .await
        .unwrap()
        .unwrap()
        .into_inner();
        let result: crate::raft::network::WriteAttempt =
            crate::raft::decode(&response.data).unwrap();
        assert_eq!(
            result.unwrap().unwrap(),
            CommandResponse::ConditionalLeaseKeptAlive(expected)
        );
        let deadline = applied_lease(&state, 1).deadline;
        if expected.is_some() {
            assert!((earliest_deadline..u64::MAX).contains(&deadline));
        } else {
            assert_eq!(deadline, 0);
        }
    }
    super::finish_server(stop, server).await;
}

#[tokio::test]
async fn forward_rejects_attachment_to_another_assignments_lease() {
    let (_root, config, raft, state, _network) = rpc_fixture().await;
    bootstrap(&raft, &config).await;
    let (mut client, stop, server) =
        super::service_identity::serve(&config, &raft, &state, 1, "node-1").await;
    commit(
        &raft,
        Command::LeaseGrant {
            id: 1,
            ttl_s: 60,
            deadline: lease::lease_deadline(60),
        },
    )
    .await;
    let other_assignment = super::raft_config::assignment("another-client");
    commit(
        &raft,
        Command::Put {
            key: format!("/meta/lease-owners/{other_assignment}/1").into_bytes(),
            value: vec![],
            lease: Some(1),
        },
    )
    .await;

    let key = b"leased".to_vec();
    let request = super::encode(&Command::Put {
        key: key.clone(),
        value: vec![],
        lease: Some(1),
    })
    .unwrap();
    let reply = client
        .forward(super::targeted(request, config.node_id, config.node_id))
        .await
        .unwrap()
        .into_inner();
    let result: crate::raft::network::WriteAttempt = crate::raft::decode(&reply.data).unwrap();
    assert!(matches!(result, Ok(Err(MetaError::PermissionDenied(_)))));
    assert_eq!(state.get(&key), Ok(None));
    super::finish_server(stop, server).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn lease_expires_after_ttl_on_leader_commit() {
    let cluster = Cluster::start(3).await;
    let leader_index = cluster.leader().await;
    let leader = &cluster.nodes[leader_index];
    let follower = &cluster.nodes[(leader_index + 1) % 3];
    let lease = leader.lease_grant(20).await.unwrap();
    let deadline = applied_lease(&leader.node().state, lease).deadline;
    let revision = leader
        .put(b"leased".to_vec(), vec![], Some(lease))
        .await
        .unwrap();
    let mut watch = follower.watch(b"leased", revision + 1).await.unwrap();

    let expired = watch_batch(id(follower), "apply the committed expiry", &mut watch).await;
    assert!(lease::lease_deadline(0) >= deadline);
    assert_eq!(expired.revision, revision + 1);
    assert!(
        matches!(expired.events.as_slice(), [WatchEvent::Delete { key, .. }] if key == b"leased")
    );
    for node in &cluster.nodes {
        assert_eq!(node.get(b"leased").await, Ok(None));
        assert_eq!(node.node().state.lease(lease), Ok(None));
    }
    drop(watch);
    cluster.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn keepalive_extends() {
    const EPOCH_MS: u64 = 1_000_000;
    const TTL_MS: u64 = 20_000;
    const RENEW_AT_MS: u64 = 4_000;
    let start = tokio::time::Instant::now();
    let elapsed_ms = Arc::new(AtomicU64::new(0));
    let cluster = Cluster::start_with_clock(
        3,
        |_| {},
        || {
            let elapsed_ms = elapsed_ms.clone();
            lease::LeaderClock::new(|| EPOCH_MS).with_monotonic_clock(move || {
                start + Duration::from_millis(elapsed_ms.load(Ordering::Acquire))
            })
        },
    )
    .await;
    let leader_index = cluster.leader().await;
    let leader = &cluster.nodes[leader_index];
    let follower = &cluster.nodes[(leader_index + 1) % 3];
    let clock = &leader.node().lease_clock;
    timeout(WAIT, clock.initial_reset.notified()).await.unwrap();
    let lease = follower.lease_grant(20).await.unwrap();
    let original = applied_lease(&leader.node().state, lease).deadline;
    assert_eq!(original, EPOCH_MS + TTL_MS);

    elapsed_ms.store(RENEW_AT_MS, Ordering::Release);
    assert_eq!(follower.lease_keepalive(lease).await, Ok(20));
    let renewed = applied_lease(&leader.node().state, lease).deadline;
    assert_eq!(renewed, original + RENEW_AT_MS);

    let revision = follower
        .put(b"leased".to_vec(), vec![], Some(lease))
        .await
        .unwrap();
    let mut watch = follower.watch(b"leased", revision + 1).await.unwrap();

    let before_expiry = renewed - 1;
    let mut scan = clock.expiry_scan.subscribe();
    elapsed_ms.store(before_expiry - EPOCH_MS, Ordering::Release);
    timeout(WAIT, scan.wait_for(|&at| at == before_expiry))
        .await
        .unwrap()
        .unwrap();
    // Commit past any expiry the scheduler proposed during that scan.
    timeout(WAIT, leader.node().raft.write_blank())
        .await
        .unwrap()
        .unwrap();
    assert!(leader.node().state.get(b"leased").unwrap().is_some());

    elapsed_ms.store(renewed - EPOCH_MS, Ordering::Release);
    let expired = watch_batch(id(follower), "apply expiry after keepalive", &mut watch).await;
    assert_eq!(expired.revision, revision + 1);
    assert_eq!(follower.get(b"leased").await, Ok(None));
    drop(watch);
    cluster.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn leader_change_does_not_expire_live_leases() {
    let mut cluster = Cluster::start(3).await;
    let old_index = cluster.leader().await;
    let old = cluster.nodes.remove(old_index);
    let protocol = Arc::clone(&old.node().protocol);
    let gate = timeout(WAIT, protocol.write()).await.unwrap();
    let raft = &old.node().raft;
    // Seed times from a slow former leader's clock while holding its submission gate.
    let old_deadline = lease::lease_deadline(0) - 30_000;
    let later_deadline = lease::lease_deadline(3_600);
    for (lease, ttl_s, deadline) in [(1, 20, old_deadline), (2, 40, later_deadline)] {
        assert_eq!(
            commit(
                raft,
                Command::LeaseGrant {
                    id: lease,
                    ttl_s,
                    deadline
                }
            )
            .await,
            CommandResponse::LeaseGranted(lease)
        );
    }
    let CommandResponse::Txn(seeded) = commit(
        raft,
        Command::Txn {
            compares: vec![],
            success: vec![
                put(b"leased/1", b"first", Some(1)),
                put(b"leased/2", b"second", Some(2)),
            ],
            failure: vec![],
        },
    )
    .await
    else {
        panic!("expected the lease setup transaction result");
    };
    for delta in 1..=16 {
        assert_eq!(
            commit(
                raft,
                Command::LeaseKeepalive {
                    id: 1,
                    deadline: old_deadline + delta
                }
            )
            .await,
            CommandResponse::LeaseKeptAlive(20)
        );
    }
    let handoff = lease::lease_deadline(0);
    timeout(WAIT, old.shutdown()).await.unwrap().unwrap();
    drop(gate);

    let leader = &cluster.nodes[cluster.leader().await];
    let state = &leader.node().state;
    let renewed = wait_until("commit the successor's deadline reset", || {
        let lease = applied_lease(state, 1);
        (lease.deadline >= handoff + 20_000 && applied_lease(state, 2).deadline == later_deadline)
            .then_some(lease.deadline)
    })
    .await;
    assert_eq!(state.range(b"leased/", 10).unwrap().0.len(), 2);
    let mut watch = leader.watch(b"leased/", seeded.revision + 1).await.unwrap();
    let expired = watch_batch(id(leader), "expire the reset short lease", &mut watch).await;
    assert!(lease::lease_deadline(0) >= renewed);
    assert!(
        matches!(expired.events.as_slice(), [WatchEvent::Delete { key, .. }] if key == b"leased/1")
    );
    assert!(leader.get(b"leased/2").await.unwrap().is_some());
    drop(watch);
    cluster.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_deletes_attached_keys_atomically() {
    let cluster = Cluster::start(3).await;
    let leader_index = cluster.leader().await;
    let leader = &cluster.nodes[leader_index];
    let follower = &cluster.nodes[(leader_index + 1) % 3];
    let lease = follower.lease_grant(120).await.unwrap();
    let revision = follower
        .txn(
            vec![],
            vec![
                put(b"a", b"first", Some(lease)),
                put(b"b", b"second", Some(lease)),
                put(b"c", b"unleased", None),
            ],
            vec![],
        )
        .await
        .unwrap()
        .revision;
    let mut watch = follower.watch(b"", revision + 1).await.unwrap();

    follower.lease_revoke(lease).await.unwrap();
    let mut deleted = watch_batch(id(follower), "apply the committed revocation", &mut watch).await;
    deleted.events.retain(|event| {
        !matches!(event, WatchEvent::Delete { key, .. } if key.starts_with(b"/meta/lease-owners/"))
    });
    assert_eq!(deleted.revision, revision + 1);
    assert_eq!(
        deleted.events,
        [b"a", b"b"].map(|key| WatchEvent::Delete {
            key: key.to_vec(),
            mod_revision: revision + 1,
        })
    );
    let (mut keys, current) = follower.range(b"", usize::MAX).await.unwrap();
    keys.retain(|entry| !entry.key.starts_with(b"/iam/"));
    assert_eq!(current, revision + 1);
    assert!(matches!(keys.as_slice(), [entry] if entry.key == b"c"));
    assert_eq!(
        leader.lease_keepalive(lease).await,
        Err(MetaError::LeaseNotFound(lease))
    );
    drop(watch);
    cluster.shutdown().await;
}

#[tokio::test]
async fn scheduler_resets_and_rechecks_renewed_lease_before_expiry() {
    let (_root, config, raft, state, _network) = rpc_fixture().await;
    bootstrap(&raft, &config).await;
    commit(
        &raft,
        Command::LeaseGrant {
            id: 1,
            ttl_s: 3,
            deadline: 0,
        },
    )
    .await;
    commit(
        &raft,
        Command::Put {
            key: b"leased".to_vec(),
            value: vec![],
            lease: Some(1),
        },
    )
    .await;
    let mut watch = state.watch(b"leased", 2).await.unwrap();
    let started = lease::lease_deadline(0);
    let protocol = Arc::new(RwLock::new(()));
    // The reset only needs a read guard. Hold ours from startup so expiry
    // cannot submit a deletion before this test gets to the renewal.
    let pending_renewal = protocol.read().await;
    let worker = tokio::spawn(lease::run(
        raft.clone(),
        state.clone(),
        Arc::clone(&protocol),
        Arc::default(),
        WAIT,
    ));
    let deadline = wait_until("apply the scheduler reset", || {
        let deadline = applied_lease(&state, 1).deadline;
        (deadline != 0).then_some(deadline)
    })
    .await;
    assert!(deadline >= started + 3_000);
    wait_until("queue the due expiry behind the active proposal", || {
        protocol.try_read().is_err().then_some(())
    })
    .await;
    let renewed = lease::lease_deadline(3);
    assert_eq!(
        commit(
            &raft,
            Command::LeaseKeepalive {
                id: 1,
                deadline: renewed
            }
        )
        .await,
        CommandResponse::LeaseKeptAlive(3)
    );
    drop(pending_renewal);

    let expired = watch_batch(1, "apply the scheduled expiry", &mut watch).await;
    assert_eq!(expired.revision, 2);
    assert!(lease::lease_deadline(0) >= renewed);
    assert_eq!(state.get(b"leased"), Ok(None));
    raft.shutdown().await.unwrap();
    timeout(WAIT, worker).await.unwrap().unwrap();
}
