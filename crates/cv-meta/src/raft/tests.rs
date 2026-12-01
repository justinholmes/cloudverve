use std::{io, path::Path, time::Duration};

use futures::{stream, FutureExt, StreamExt};
use openraft::{
    entry::RaftEntry,
    storage::{EntryResponder, IOFlushed, RaftLogStorage, RaftStateMachine},
    testing::log::{StoreBuilder, Suite},
    type_config::{
        alias::{CommittedLeaderIdOf, EntryOf, LogIdOf, VoteOf},
        TypeConfigExt,
    },
    vote::RaftLeaderId,
    RaftSnapshotBuilder, StorageError, StorageHelper,
};
use tempfile::TempDir;

use super::{Command, CommandResponse, Lease, RedbLogStore, RedbStateMachine, TypeConfig};
use crate::{Clock, Compare, ManualClock, MemStore, MemStoreOptions, MetaError, MetaStore, Op};

const HISTORY_REVISIONS: u64 = 8;

fn open(dir: &Path) -> io::Result<(RedbLogStore, RedbStateMachine)> {
    Ok((
        RedbLogStore::open(dir.join("log.redb"))?,
        RedbStateMachine::open(dir.join("state.redb"), HISTORY_REVISIONS)?,
    ))
}

struct TestStores;

impl StoreBuilder<TypeConfig, RedbLogStore, RedbStateMachine, TempDir> for TestStores {
    async fn build(
        &self,
    ) -> Result<(TempDir, RedbLogStore, RedbStateMachine), StorageError<TypeConfig>> {
        let build = || -> io::Result<_> {
            let dir = TempDir::new()?;
            let (log, state) = open(dir.path())?;
            Ok((dir, log, state))
        };
        build().map_err(|err| StorageError::read(TypeConfig::err_from_error(&err)))
    }
}

#[tokio::test]
async fn storage_conformance_suite() {
    Suite::test_all(TestStores).await.unwrap();
}

fn log_id(index: u64) -> LogIdOf<TypeConfig> {
    LogIdOf::<TypeConfig>::new(CommittedLeaderIdOf::<TypeConfig>::new(1, 1), index)
}

fn entry(index: u64, command: Command) -> EntryOf<TypeConfig> {
    EntryOf::<TypeConfig>::new_normal(log_id(index), command)
}

fn put(key: &[u8], value: &[u8], lease: Option<u64>) -> Command {
    Command::Put {
        key: key.to_vec(),
        value: value.to_vec(),
        lease,
    }
}

async fn apply(
    state: &mut RedbStateMachine,
    entries: impl IntoIterator<Item = EntryOf<TypeConfig>>,
) {
    let entries: Vec<Result<EntryResponder<TypeConfig>, io::Error>> =
        entries.into_iter().map(|entry| Ok((entry, None))).collect();
    state.apply(stream::iter(entries)).await.unwrap();
}

#[tokio::test]
async fn crash_after_append_before_apply_recovers() {
    let dir = TempDir::new().unwrap();
    let (mut log, mut state) = open(dir.path()).unwrap();
    let entries = [
        EntryOf::<TypeConfig>::new_blank(log_id(0)),
        entry(1, put(b"key", b"first", None)),
        entry(2, put(b"key", b"second", None)),
    ];
    let (tx, rx) = TypeConfig::oneshot();
    log.save_vote(&VoteOf::<TypeConfig>::new_committed(1, 1))
        .await
        .unwrap();
    log.append(entries.clone(), IOFlushed::signal(tx))
        .await
        .unwrap();
    rx.await.unwrap().unwrap();
    log.save_committed(Some(log_id(2))).await.unwrap();
    assert_eq!(state.applied_state().await.unwrap().0, None);
    drop((log, state));

    let (mut log, mut state) = open(dir.path()).unwrap();
    StorageHelper::new(&mut log, &mut state)
        .with_id(1)
        .get_initial_state()
        .await
        .unwrap();
    assert_eq!(state.applied_state().await.unwrap().0, Some(log_id(2)));
    let expected = MemStore::new();
    expected
        .put(b"key".to_vec(), b"first".to_vec(), None)
        .await
        .unwrap();
    expected
        .put(b"key".to_vec(), b"second".to_vec(), None)
        .await
        .unwrap();
    let expected = expected.range(b"", usize::MAX).await.unwrap();
    assert_eq!(state.range(b"", usize::MAX).unwrap(), expected);
    drop((log, state));

    let (mut log, mut state) = open(dir.path()).unwrap();
    StorageHelper::new(&mut log, &mut state)
        .with_id(1)
        .get_initial_state()
        .await
        .unwrap();
    apply(&mut state, entries).await;
    assert_eq!(state.range(b"", usize::MAX).unwrap(), expected);
    assert_eq!(state.watch_history(1).unwrap().len(), 2);
}

#[tokio::test]
async fn snapshot_roundtrip_restores_kv_leases_revision() {
    let source = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let (_, mut source) = open(source.path()).unwrap();
    let (_, mut state) = open(target.path()).unwrap();
    apply(
        &mut source,
        [
            entry(
                1,
                Command::LeaseGrant {
                    id: 1,
                    ttl_s: 3,
                    deadline: 17,
                },
            ),
            entry(2, put(b"a", b"first", Some(1))),
            entry(3, put(b"a", b"second", Some(1))),
            entry(
                4,
                Command::LeaseKeepalive {
                    id: 1,
                    deadline: 20,
                },
            ),
            entry(5, Command::Compact { floor: 2 }),
        ],
    )
    .await;
    let mut builder = source.try_create_snapshot_builder(true).await.unwrap();
    let expected_range = source.range(b"", usize::MAX).unwrap();
    let expected_leases = source.leases().unwrap();
    let expected_history = source.watch_history(2).unwrap();
    let expected_applied = source.applied_state().await.unwrap();
    apply(
        &mut source,
        [entry(6, Command::LeaseExpire { ids: vec![1] })],
    )
    .await;
    let newest = source
        .try_create_snapshot_builder(true)
        .await
        .unwrap()
        .build_snapshot()
        .await
        .unwrap();
    let snapshot = builder.build_snapshot().await.unwrap();
    assert_eq!(
        source.get_current_snapshot().await.unwrap().unwrap().meta,
        newest.meta
    );

    apply(
        &mut state,
        [
            entry(
                1,
                Command::LeaseGrant {
                    id: 99,
                    ttl_s: 4,
                    deadline: 18,
                },
            ),
            entry(2, put(b"stale", b"remove me", Some(99))),
        ],
    )
    .await;
    let stale = state.range(b"", usize::MAX).unwrap();
    let mut corrupt = snapshot.snapshot.to_vec();
    corrupt.push(0);
    assert!(state
        .install_snapshot(&snapshot.meta, corrupt.into())
        .await
        .is_err());
    assert_eq!(state.range(b"", usize::MAX).unwrap(), stale);

    state
        .install_snapshot(&snapshot.meta, snapshot.snapshot)
        .await
        .unwrap();
    assert_eq!(
        state.get_current_snapshot().await.unwrap().unwrap().meta,
        snapshot.meta
    );
    drop(state);

    let (_, mut state) = open(target.path()).unwrap();
    assert_eq!(state.range(b"", usize::MAX).unwrap(), expected_range);
    assert_eq!(state.leases().unwrap(), expected_leases);
    assert_eq!(state.watch_history(2).unwrap(), expected_history);
    assert_eq!(
        state.watch_history(1),
        Err(MetaError::Compacted { floor: 2 })
    );
    assert_eq!(state.applied_state().await.unwrap(), expected_applied);
}

#[tokio::test]
async fn apply_batch_rolls_back_on_error() {
    let dir = TempDir::new().unwrap();
    let (_, mut state) = open(dir.path()).unwrap();
    let entries = [
        Ok((entry(1, put(b"a", b"value", None)), None)),
        Err(io::Error::other("log read failed")),
    ];
    assert!(state.apply(stream::iter(entries)).await.is_err());

    let conflict = LogIdOf::<TypeConfig>::new(CommittedLeaderIdOf::<TypeConfig>::new(2, 1), 1);
    let entries = [
        Ok((entry(1, put(b"a", b"value", None)), None)),
        Ok((EntryOf::<TypeConfig>::new_blank(conflict), None)),
    ];
    assert!(state.apply(stream::iter(entries)).await.is_err());
    assert_eq!(state.applied_state().await.unwrap().0, None);
    assert_eq!(state.range(b"", usize::MAX).unwrap(), (vec![], 0));
    assert!(state.watch_history(1).unwrap().is_empty());
}

struct Random(u64);

impl Random {
    fn next(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % limit
    }
}

#[tokio::test]
async fn apply_parity_with_memstore() {
    let dir = TempDir::new().unwrap();
    let (_, state) = open(dir.path()).unwrap();
    let clock = ManualClock::new();
    let start = clock.now();
    let mem = MemStore::with_clock_and_options(
        clock.clone(),
        MemStoreOptions {
            history_revisions: HISTORY_REVISIONS,
            ..Default::default()
        },
    );
    let mut rng = Random(0xc0ffee);
    let mut now = 0;
    let mut next_lease = 1;
    for index in 1..=320 {
        let key = vec![b'a' + rng.next(2) as u8, rng.next(4) as u8];
        let value = vec![rng.next(3) as u8];
        let leases = state.leases().unwrap();
        let id = leases.keys().next().copied().unwrap_or(next_lease);
        let (command, expected) = match rng.next(10) {
            0 => {
                let ttl_s = rng.next(5) as u32;
                let command = Command::LeaseGrant {
                    id: next_lease,
                    ttl_s,
                    deadline: now + u64::from(ttl_s) * 1000,
                };
                let result = mem.lease_grant(ttl_s).await;
                if result.is_ok() {
                    next_lease += 1;
                }
                (command, result.map(CommandResponse::LeaseGranted))
            }
            1 => {
                let deadline = now
                    + leases
                        .get(&id)
                        .map_or(0, |lease| u64::from(lease.ttl_s) * 1000);
                (
                    Command::LeaseKeepalive { id, deadline },
                    mem.lease_keepalive(id)
                        .await
                        .map(CommandResponse::LeaseKeptAlive),
                )
            }
            2 => (
                Command::LeaseRevoke { id },
                mem.lease_revoke(id).await.map(|()| CommandResponse::Done),
            ),
            3 => {
                let elapsed = rng.next(4);
                now += elapsed * 1000;
                clock.advance(Duration::from_secs(elapsed));
                let ids = leases
                    .iter()
                    .filter_map(|(&id, lease)| (lease.deadline <= now).then_some(id))
                    .collect();
                mem.tick();
                (Command::LeaseExpire { ids }, Ok(CommandResponse::Done))
            }
            4 => {
                let floor = rng.next(index + 1);
                mem.compact(floor);
                (Command::Compact { floor }, Ok(CommandResponse::Done))
            }
            5 => (
                Command::Delete { key: key.clone() },
                mem.delete(key).await.map(CommandResponse::Revision),
            ),
            6..=7 => {
                let op = |key, value, lease| Op::Put { key, value, lease };
                let compares = vec![match rng.next(4) {
                    0 => Compare::Exists(key.clone()),
                    1 => Compare::Missing(key.clone()),
                    2 => Compare::ModRevision(key.clone(), rng.next(index + 1)),
                    _ => Compare::Value(key.clone(), value.clone()),
                }];
                let success = vec![
                    Op::DeletePrefix {
                        prefix: vec![key[0]],
                    },
                    op(key.clone(), value.clone(), None),
                    op(key.clone(), value.clone(), Some(id)),
                ];
                let failure = vec![op(key, value, None)];
                (
                    Command::Txn {
                        compares: compares.clone(),
                        success: success.clone(),
                        failure: failure.clone(),
                    },
                    mem.txn(compares, success, failure)
                        .await
                        .map(CommandResponse::Txn),
                )
            }
            _ => {
                let lease = (rng.next(2) == 0).then_some(id);
                (
                    put(&key, &value, lease),
                    mem.put(key, value, lease)
                        .await
                        .map(CommandResponse::Revision),
                )
            }
        };

        let mut responses = state
            .apply_entries(vec![(entry(index, command), None)])
            .unwrap();
        assert_eq!(responses.pop().unwrap().1, expected, "log index {index}");
        for (prefix, limit) in [(&b""[..], usize::MAX), (&b"a"[..], 2), (&b"b"[..], 1)] {
            assert_eq!(state.range(prefix, limit), mem.range(prefix, limit).await);
        }
        let expected_leases = mem
            .lease_state()
            .into_iter()
            .map(|(id, ttl_s, deadline)| {
                (
                    id,
                    Lease {
                        ttl_s,
                        deadline: (deadline - start).as_millis() as u64,
                    },
                )
            })
            .collect();
        assert_eq!(state.leases().unwrap(), expected_leases);

        let (from, mut watch) = match mem.watch(b"", 0).await {
            Ok(watch) => (0, watch),
            Err(MetaError::Compacted { floor }) => {
                assert_eq!(
                    state.watch_history(floor - 1),
                    Err(MetaError::Compacted { floor })
                );
                (floor, mem.watch(b"", floor).await.unwrap())
            }
            Err(err) => panic!("watch failed at log index {index}: {err}"),
        };
        for batch in state.watch_history(from).unwrap() {
            assert_eq!(watch.next().now_or_never(), Some(Some(Ok(batch))));
        }
        assert!(watch.next().now_or_never().is_none());
    }
}
