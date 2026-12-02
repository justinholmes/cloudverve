use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    sync::Arc,
};

use cv_meta::{
    raft::{sim::WriteError, Command, CommandResponse},
    Compare, KeyValue, LeaseId, MetaError, Op, Revision, WatchBatch, WatchEvent,
};
use rand::{rngs::SmallRng, RngExt, SeedableRng};
use tokio::time::{sleep, timeout};
use turmoil::{Result, Sim};

use crate::{
    check,
    cluster::{ms, now, others, Network, RequestFailure, CLIENT, NODES, TICK_MS},
    history::{self, Entry, Op as RegisterOp, Outcome, ServerHistory, KEYS},
    Context, Fault, Plan, Scenario, CALLS, CLIENTS,
};

pub const WATCH_HISTORY: u64 = 4;

pub async fn directed(ctx: Context, scenario: Scenario, seed: u64) -> Result {
    ctx.network.initialize().await?;
    let leader = ctx.network.leader(NODES).await?;
    ctx.record(format_args!(
        "initialized three voters; leader raft-{leader}"
    ));
    match scenario {
        Scenario::MinorityRead => minority(ctx, leader).await,
        Scenario::AcknowledgedWrites => acknowledged(ctx, leader, seed).await,
        Scenario::LiveLease => lease(ctx, leader, seed).await,
        Scenario::Watch => watch(ctx, leader).await,
        Scenario::Linearizability => unreachable!(),
    }
}

async fn put(
    net: &Network,
    id: u64,
    key: Vec<u8>,
    value: Vec<u8>,
    lease: Option<LeaseId>,
) -> Result<Revision> {
    let result = net
        .call(id, move |endpoint| async move {
            endpoint
                .node
                .write(Command::Put { key, value, lease })
                .await
        })
        .await??;
    match result {
        CommandResponse::Revision(rev) => Ok(rev),
        response => Err(format!("unexpected response to Put: {response:?}").into()),
    }
}

async fn get(net: &Network, id: u64, key: Vec<u8>) -> Result<Option<KeyValue>> {
    Ok(net
        .call(
            id,
            move |endpoint| async move { endpoint.node.get(&key).await },
        )
        .await??)
}

async fn minority(ctx: Context, old: u64) -> Result {
    let key = b"key".to_vec();
    let rev = put(&ctx.network, old, key.clone(), b"old".to_vec(), None).await?;
    ctx.record(format_args!(
        "raft-{old} acknowledged old at revision {rev}"
    ));
    ctx.partition(old);
    let new = ctx.network.leader(others(old)).await?;
    let rev = put(&ctx.network, new, key.clone(), b"new".to_vec(), None).await?;
    ctx.record(format_args!(
        "majority leader raft-{new} acknowledged new at revision {rev}"
    ));
    let (local, read) = ctx
        .network
        .call(old, move |endpoint| async move {
            (endpoint.node.state.get(&key), endpoint.node.get(&key).await)
        })
        .await?;
    let local = local?;
    ctx.record(format_args!(
        "raft-{old} local value {local:?}; linearizable get {read:?}"
    ));
    check(
        local.is_some_and(|kv| kv.value == b"old"),
        "minority has stale data",
        &read,
    )?;
    check(
        matches!(
            read,
            Err(MetaError::NotLeader { .. } | MetaError::Unavailable(_))
        ),
        "minority served a linearizable read",
        read,
    )
}

async fn acknowledged(ctx: Context, old: u64, seed: u64) -> Result {
    let mut expected = Vec::new();
    for n in 0_u8..4 {
        let key = vec![n];
        let value = vec![n, seed.to_le_bytes()[0]];
        let rev = put(&ctx.network, old, key.clone(), value.clone(), None).await?;
        ctx.record(format_args!(
            "raft-{old} acknowledged key {key:?} at revision {rev}"
        ));
        expected.push((key, value, rev));
    }
    ctx.partition(old);
    let new = ctx.network.leader(others(old)).await?;
    ctx.record(format_args!("raft-{new} took over in the majority"));
    for (key, value, rev) in &expected {
        let read = get(&ctx.network, new, key.clone()).await?;
        check(
            matches!(&read, Some(kv) if kv.value == *value && kv.mod_revision == *rev && kv.version == 1),
            "majority lost or reapplied an acknowledged write",
            (key, rev, read),
        )?;
    }
    let probe = ctx
        .network
        .call(old, |endpoint| async move {
            endpoint
                .node
                .write(Command::Put {
                    key: b"isolated".to_vec(),
                    value: vec![1],
                    lease: None,
                })
                .await
        })
        .await?;
    ctx.record(format_args!("write to isolated raft-{old}: {probe:?}"));
    check(
        matches!(
            probe,
            Err(MetaError::NotLeader { .. } | MetaError::Unavailable(_))
        ),
        "isolated leader acknowledged a write",
        probe,
    )?;

    let key = b"majority".to_vec();
    let value = vec![42];
    let rev = put(&ctx.network, new, key.clone(), value.clone(), None).await?;
    ctx.record(format_args!(
        "raft-{new} acknowledged key {key:?} at revision {rev}"
    ));
    expected.push((key, value, rev));
    let at = now();
    ctx.schedule(at, Fault::Crash(old));
    ctx.schedule(at + 55, Fault::Heal(old));
    ctx.schedule(at + 105, Fault::Restart(old));
    // A read of local redb data after restart checks replay on this node even if
    // the healthy majority leader has been serving requests the whole time.
    sleep(ms(125)).await;
    let recovered = timeout(ms(1_500), async {
        loop {
            let keys: Vec<_> = expected.iter().map(|(key, _, _)| key.clone()).collect();
            if let Ok(values) = ctx
                .network
                .call(old, move |endpoint| async move {
                    keys.iter()
                        .map(|key| endpoint.node.state.get(key))
                        .collect::<std::result::Result<Vec<_>, _>>()
                })
                .await
            {
                let values = values?;
                if values.last().is_some_and(Option::is_some) {
                    return Ok::<_, MetaError>(values);
                }
            }
            sleep(ms(35)).await;
        }
    })
    .await;
    check(recovered.is_ok(), "restarted redb failed to catch up", old)?;
    let recovered = recovered??;
    ctx.record(format_args!(
        "raft-{old} reopened redb and applied through revision {rev}"
    ));
    for ((key, value, rev), read) in expected.iter().zip(recovered) {
        check(
            matches!(&read, Some(kv) if kv.value == *value && kv.create_revision == *rev && kv.mod_revision == *rev && kv.version == 1),
            "restarted redb lost or reapplied an acknowledged write",
            (key, rev, read),
        )?;
    }
    Ok(())
}

async fn renew(ctx: &Context, node: u64, id: LeaseId, ttl_s: u32) -> Result<u64> {
    let invoked = now();
    let response = ctx
        .network
        .call(node, move |endpoint| async move {
            endpoint
                .node
                .write(Command::LeaseKeepalive { id, deadline: 0 })
                .await
        })
        .await?;
    ctx.record(format_args!("raft-{node} keepalive: {response:?}"));
    check(
        response == Ok(CommandResponse::LeaseKeptAlive(ttl_s)),
        "majority could not renew live lease",
        response,
    )?;
    Ok(invoked)
}

async fn lease(ctx: Context, old: u64, seed: u64) -> Result {
    let id = seed ^ 0x7f91_cbf4_5c7b_165a;
    let ttl_s = 1;
    let key = b"leased".to_vec();
    let grant = ctx
        .network
        .call(old, move |endpoint| async move {
            endpoint
                .node
                .write(Command::LeaseGrant {
                    id,
                    ttl_s,
                    deadline: 0,
                })
                .await
        })
        .await??;
    check(
        grant == CommandResponse::LeaseGranted(id),
        "lease grant",
        grant,
    )?;
    put(&ctx.network, old, key.clone(), b"live".to_vec(), Some(id)).await?;
    ctx.record(format_args!(
        "raft-{old} attached key to lease {id} with TTL {ttl_s}s"
    ));
    renew(&ctx, old, id, ttl_s).await?;
    // On the other voters' epoch clocks, the original deadline is already due.
    // The new leader has to commit its reset before it considers expiry.
    for id in others(old) {
        ctx.network.skew_epoch(id, 1_300);
    }
    ctx.record("advance majority epoch clocks by 1300ms");
    ctx.partition(old);
    let new = ctx.network.leader(others(old)).await?;
    ctx.record(format_args!("raft-{new} took over in the majority"));
    let mut last_invocation = 0;
    for round in 0..10 {
        if round == 7 {
            ctx.schedule(now(), Fault::Heal(old));
        }
        last_invocation = renew(&ctx, new, id, ttl_s).await?;
        let observed = get(&ctx.network, new, key.clone()).await?;
        check(
            matches!(&observed, Some(kv) if kv.lease == Some(id) && kv.value == b"live"),
            "live lease key disappeared",
            observed,
        )?;
        sleep(ms(175)).await;
    }

    // Positive control: after renewal stops, the same scheduler must actually
    // expire the lease. A scheduler that never runs would otherwise pass.
    ctx.record("stop renewing and await committed expiry");
    let expired = timeout(ms(1_700), async {
        loop {
            if get(&ctx.network, new, key.clone()).await?.is_none() {
                return Ok::<_, Box<dyn std::error::Error>>(now());
            }
            sleep(ms(40)).await;
        }
    })
    .await;
    check(
        expired.is_ok(),
        "lease scheduler never expired an unrenewed lease",
        id,
    )?;
    let expired = expired??;
    ctx.record(format_args!(
        "expiry observed {}ms after last keepalive invocation",
        expired - last_invocation
    ));
    check(
        expired >= last_invocation + u64::from(ttl_s) * 1_000,
        "lease expired before its renewed TTL",
        (last_invocation, expired),
    )
}

async fn open_watch(
    net: &Network,
    id: u64,
    from: Revision,
) -> Result<std::result::Result<(), MetaError>> {
    Ok(net
        .call(id, move |endpoint| async move {
            endpoint.open_watch(b"watch/", from).await
        })
        .await?)
}

async fn watch_batch(
    ctx: &Context,
    id: u64,
    revision: Revision,
    entries: &[(&[u8], &[u8])],
) -> Result {
    let result = ctx
        .network
        .call(id, |endpoint| async move { endpoint.next_watch().await })
        .await?;
    ctx.record(format_args!("watch raft-{id}: {result:?}"));
    let expected = |batch: &WatchBatch| {
        batch.revision == revision
            && batch.events.len() == entries.len()
            && batch.events.iter().zip(entries).all(|(ev, (key, value))| {
                matches!(ev, WatchEvent::Put(kv) if kv.key == *key && kv.value == *value && kv.mod_revision == revision)
            })
    };
    check(
        result.as_ref().is_ok_and(expected),
        "watch revision or batch mismatch",
        (revision, entries, result),
    )
}

async fn watch(ctx: Context, old: u64) -> Result {
    let net = &ctx.network;
    let first = put(net, old, b"watch/a".to_vec(), b"first".to_vec(), None).await?;
    open_watch(net, old, first).await??;
    watch_batch(&ctx, old, first, &[(b"watch/a", b"first")]).await?;
    ctx.partition(old);
    let new = net.leader(others(old)).await?;
    ctx.record(format_args!(
        "raft-{new} took over; resuming from revision {}",
        first + 1
    ));
    let response = net
        .call(new, |endpoint| async move {
            endpoint
                .node
                .write(Command::Txn {
                    compares: vec![Compare::Exists(b"watch/a".to_vec())],
                    success: [b"watch/a", b"watch/b"]
                        .into_iter()
                        .map(|key| Op::Put {
                            key: key.to_vec(),
                            value: b"second".to_vec(),
                            lease: None,
                        })
                        .collect(),
                    failure: Vec::new(),
                })
                .await
        })
        .await??;
    let CommandResponse::Txn(txn) = response else {
        return Err("unexpected txn response".into());
    };
    check(
        txn.succeeded && txn.revision == first + 1,
        "watch transaction revision",
        &txn,
    )?;
    open_watch(net, new, first + 1).await??;
    watch_batch(
        &ctx,
        new,
        txn.revision,
        &[(b"watch/a", b"second"), (b"watch/b", b"second")],
    )
    .await?;

    let live = {
        let write = async {
            sleep(ms(35)).await;
            put(net, new, b"watch/c".to_vec(), b"live".to_vec(), None).await
        };
        let read = watch_batch(&ctx, new, txn.revision + 1, &[(b"watch/c", b"live")]);
        let (rev, watch) = tokio::join!(write, read);
        watch?;
        rev?
    };
    let mut end = live;
    for i in 0..WATCH_HISTORY {
        end = put(
            net,
            new,
            b"watch/a".to_vec(),
            vec![i.try_into().unwrap()],
            None,
        )
        .await?;
    }
    ctx.record(format_args!(
        "advanced from revision {live} to {end}; wait for compaction"
    ));
    let floor = end - WATCH_HISTORY + 1;
    let compacted = timeout(ms(500), async {
        loop {
            match open_watch(net, new, floor - 1).await? {
                Ok(()) => sleep(ms(30)).await,
                Err(error) => return Ok::<_, Box<dyn std::error::Error>>(error),
            }
        }
    })
    .await;
    check(compacted.is_ok(), "history never compacted", (first, floor))?;
    let compacted = compacted??;
    ctx.record(format_args!("stale watch returned {compacted:?}"));
    check(
        compacted == (MetaError::Compacted { floor }),
        "unexpected compaction floor",
        (&compacted, floor),
    )?;
    let stale = open_watch(net, new, first).await?;
    check(
        stale == Err(MetaError::Compacted { floor }),
        "stale checkpoint did not report compaction",
        stale,
    )?;

    let (rows, listed) = net
        .call(new, |endpoint| async move {
            endpoint.node.range(b"watch/", 10).await
        })
        .await??;
    check(
        listed == end && rows.len() == 3,
        "re-list inventory",
        (&rows, listed, end),
    )?;
    let rev = put(net, new, b"watch/b".to_vec(), b"between".to_vec(), None).await?;
    ctx.record(format_args!(
        "listed revision {listed}; acknowledged intervening write at {rev}"
    ));
    open_watch(net, new, listed + 1).await??;
    check(rev == listed + 1, "post-list revision", (listed, rev))?;
    watch_batch(&ctx, new, rev, &[(b"watch/b", b"between")]).await
}

#[derive(Default)]
struct Workload {
    start: Cell<Option<u64>>,
    finished: Cell<usize>,
    server: Arc<ServerHistory>,
    history: RefCell<Vec<Entry>>,
}

fn decode_value(row: KeyValue) -> std::result::Result<u16, MetaError> {
    let bytes = row
        .value
        .try_into()
        .map_err(|_| MetaError::Storage("invalid register value size".into()))?;
    Ok(u16::from_le_bytes(bytes))
}

async fn perform(
    net: &Network,
    node: u64,
    key: u8,
    op: RegisterOp,
    history: Arc<ServerHistory>,
    invoked: u64,
) -> Result<Outcome> {
    let result = net
        .call_recorded(node, history, invoked, move |endpoint| async move {
            let key = vec![key];
            let node = &endpoint.node;
            let command = match op {
                RegisterOp::Get => {
                    return match node.get(&key).await {
                        Ok(value) => Ok(Outcome::Get(value.map(decode_value).transpose()?)),
                        Err(MetaError::NotLeader { .. } | MetaError::Unavailable(_)) => {
                            Ok(Outcome::Rejected)
                        }
                        Err(error) => Err(error),
                    };
                }
                RegisterOp::Put(value) => Command::Put {
                    key,
                    value: value.to_le_bytes().to_vec(),
                    lease: None,
                },
                RegisterOp::Cas {
                    expected,
                    success,
                    failure,
                } => {
                    let compare = expected.map_or_else(
                        || Compare::Missing(key.clone()),
                        |value| Compare::Value(key.clone(), value.to_le_bytes().to_vec()),
                    );
                    let put = |value: u16| Op::Put {
                        key: key.clone(),
                        value: value.to_le_bytes().to_vec(),
                        lease: None,
                    };
                    Command::Txn {
                        compares: vec![compare],
                        success: vec![put(success)],
                        failure: vec![put(failure)],
                    }
                }
            };
            let response = match node.write_attempt(command).await {
                Ok(response) => response?,
                Err(WriteError::Rejected(_)) => return Ok(Outcome::Rejected),
                Err(WriteError::Unknown(_)) => return Ok(Outcome::Unknown),
            };
            match (op, response) {
                (RegisterOp::Put(_), CommandResponse::Revision(_)) => Ok(Outcome::Put),
                (RegisterOp::Cas { .. }, CommandResponse::Txn(txn)) => {
                    Ok(Outcome::Cas(txn.succeeded))
                }
                _ => Err(MetaError::Storage(
                    "unexpected response to register operation".into(),
                )),
            }
        })
        .await;
    match result {
        Ok(outcome) => Ok(outcome?),
        Err(RequestFailure::NotDelivered(_)) => Ok(Outcome::Rejected),
        Err(RequestFailure::Unknown(_)) => Ok(Outcome::Unknown),
    }
}

#[test]
fn lost_ack_of_definitive_rejection_not_used_to_explain_read() -> Result {
    let seed = 42;
    crate::with_seed(seed, || {
        let dir = tempfile::tempdir()?;
        let mut sim = crate::simulator(seed);
        let net = Network::default();
        net.add_nodes(&mut sim, dir.path(), WATCH_HISTORY);
        sim.client(CLIENT, async move {
            net.initialize().await?;
            let leader = net.leader(NODES).await?;
            let follower = others(leader).next().unwrap();
            // Deliver the Put to a follower and drop its pre-append rejection ACK.
            turmoil::partition_oneway(crate::cluster::host(follower).as_str(), CLIENT);
            let server = Arc::new(ServerHistory::default());
            let key = b'a';
            let op = RegisterOp::Put(1);
            let invoked = server.event();
            let outcome = perform(&net, follower, key, op, Arc::clone(&server), invoked).await?;
            let put = Entry {
                key,
                op,
                outcome,
                invoked,
                returned: server.event(),
            };
            assert_eq!(put.outcome, Outcome::Unknown);
            let impossible_read = Entry {
                key,
                op: RegisterOp::Get,
                outcome: Outcome::Get(Some(1)),
                invoked: server.event(),
                returned: server.event(),
            };
            assert!(history::is_linearizable(&[put, impossible_read]));
            let rejected = server.resolve(put)?;
            assert_eq!(rejected.outcome, Outcome::Rejected);
            assert!(!history::is_linearizable(&[rejected, impossible_read]));
            Ok(())
        });
        sim.run()
    })
}

async fn register_client(
    ctx: Context,
    work: Rc<Workload>,
    seed: u64,
    id: usize,
    enabled: [bool; CALLS],
) -> Result {
    while work.start.get().is_none() {
        sleep(ms(TICK_MS)).await;
    }
    let mut rng = SmallRng::seed_from_u64(seed.wrapping_mul(31).wrapping_add(id as u64 + 1));
    let mut known = [None; KEYS.len()];
    for (index, enabled) in enabled.into_iter().enumerate() {
        sleep(ms(rng.random_range(25..65))).await;
        let key_index = rng.random_range(0..KEYS.len());
        let key = KEYS[key_index];
        let value = u16::try_from((id * CALLS + index + 1) * 2).unwrap();
        let operation = if index < 3 {
            (id + index) % 3
        } else {
            rng.random_range(0..3)
        };
        let op = match operation {
            0 => RegisterOp::Put(value),
            1 => RegisterOp::Get,
            _ => RegisterOp::Cas {
                expected: known[key_index],
                success: value,
                failure: value + 1,
            },
        };
        let preferred = rng.random_ratio(4, 5);
        let any = NODES[rng.random_range(0..NODES.len())];
        if !enabled {
            continue;
        }
        let node = if preferred || index < 3 {
            ctx.network.leader(NODES).await?
        } else {
            any
        };
        let invoked = work.server.event();
        let at = now();
        let outcome = perform(
            &ctx.network,
            node,
            key,
            op,
            Arc::clone(&work.server),
            invoked,
        )
        .await?;
        let returned = work.server.event();
        if let Outcome::Get(observed) = outcome {
            known[key_index] = observed;
        }
        let entry = Entry {
            key,
            op,
            outcome,
            invoked,
            returned,
        };
        ctx.record(format_args!("client-{id} -> raft-{node} at {at}ms {entry}"));
        work.history.borrow_mut().push(entry);
    }
    work.finished.set(work.finished.get() + 1);
    Ok(())
}

pub fn random(sim: &mut Sim<'_>, ctx: Context, seed: u64, plan: Plan) {
    let work = Rc::new(Workload::default());
    for (id, enabled) in plan.calls.into_iter().enumerate() {
        sim.client(
            format!("client-{id}").as_str(),
            register_client(ctx.clone(), Rc::clone(&work), seed, id, enabled),
        );
    }
    sim.client(CLIENT, async move {
        ctx.network.initialize().await?;
        let leader = ctx.network.leader(NODES).await?;
        ctx.record(format_args!(
            "initialized three voters; leader raft-{leader}"
        ));
        let start = now();
        let mut healed_at = start;
        for episode in plan.faults {
            ctx.schedule(start + episode.at, episode.start);
            healed_at = start + episode.at + episode.duration;
            ctx.schedule(healed_at, episode.end);
        }
        work.start.set(Some(start));
        while work.finished.get() < CLIENTS || now() < healed_at + 100 {
            sleep(ms(30)).await;
        }

        // Final reads run after the network has healed and all clients returned.
        let leader = ctx.network.leader(NODES).await?;
        ctx.record(format_args!("network healed; final reads on raft-{leader}"));
        for key in KEYS {
            let invoked = work.server.event();
            let op = RegisterOp::Get;
            let outcome = perform(
                &ctx.network,
                leader,
                key,
                op,
                Arc::clone(&work.server),
                invoked,
            )
            .await?;
            let entry = Entry {
                key,
                op,
                outcome,
                invoked,
                returned: work.server.event(),
            };
            ctx.record(entry);
            check(
                matches!(outcome, Outcome::Get(_)),
                "healed cluster could not serve a read",
                entry,
            )?;
            work.history.borrow_mut().push(entry);
        }

        // Reconcile after the final reads so decisions made after a client
        // timeout can still constrain the register history.
        let mut all = Vec::new();
        for &observed in work.history.borrow().iter() {
            let entry = work.server.resolve(observed)?;
            if entry.outcome != observed.outcome {
                ctx.record(format_args!(
                    "server outcome for {entry}, client observed {:?}",
                    observed.outcome
                ));
            }
            all.push(entry);
        }
        if plan.calls.iter().flatten().all(|&enabled| enabled) {
            check(
                all.iter().any(|e| matches!(e.outcome, Outcome::Put))
                    && all.iter().any(|e| matches!(e.outcome, Outcome::Cas(_))),
                "workload completed no put or no transaction",
                &all,
            )?;
        }
        for (key, invariant) in KEYS
            .into_iter()
            .zip(["register a", "register b", "register c"])
        {
            let entries: Vec<_> = all
                .iter()
                .copied()
                .filter(|entry| entry.key == key)
                .collect();
            check(
                history::is_linearizable(&entries),
                invariant,
                format_args!("no linearization for {} register operations", entries.len()),
            )?;
        }
        Ok(())
    });
}
