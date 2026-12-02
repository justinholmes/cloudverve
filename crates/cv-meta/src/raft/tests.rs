use std::{env, io, path::Path, process, time::Duration};

#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;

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
    RaftLogReader, RaftSnapshotBuilder, StorageError, StorageHelper,
};
use tempfile::TempDir;

use super::{
    sync_parent, Command, CommandResponse, Lease, RedbLogStore, RedbStateMachine, TypeConfig,
};
use crate::{Clock, Compare, ManualClock, MemStore, MemStoreOptions, MetaError, MetaStore, Op};

const HISTORY_REVISIONS: u64 = 8;

#[test]
fn sync_redb_parent_directory() {
    let dir = TempDir::new().unwrap();
    sync_parent(&dir.path().join("store.redb")).unwrap();
}

#[test]
fn durable_directory_helper_creates_nested_redb_stores() {
    let root = TempDir::new().unwrap();
    let data_dir = root.path().join("new/levels/meta");
    super::create_dir_durable(&data_dir).unwrap();
    drop(open(&data_dir).unwrap());
    open(&data_dir).unwrap();
}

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
async fn abrupt_exit_recovers_vote_committed_purge() {
    const CHILD_DIR: &str = "CV_META_ABRUPT_EXIT_TEST_DIR";
    let vote = VoteOf::<TypeConfig>::new_committed(1, 1);
    let entries = [
        EntryOf::<TypeConfig>::new_blank(log_id(0)),
        entry(1, put(b"key", b"purged", None)),
        entry(2, put(b"key", b"committed", None)),
        entry(3, put(b"key", b"uncommitted", None)),
    ];
    if let Some(dir) = env::var_os(CHILD_DIR) {
        let mut log = RedbLogStore::open(Path::new(&dir).join("log.redb")).unwrap();
        log.save_vote(&vote).await.unwrap();
        let (tx, rx) = TypeConfig::oneshot();
        log.append(entries, IOFlushed::signal(tx)).await.unwrap();
        rx.await.unwrap().unwrap();
        log.save_committed(Some(log_id(2))).await.unwrap();
        log.purge(log_id(1)).await.unwrap();
        process::abort();
    }

    let dir = TempDir::new().unwrap();
    let output = process::Command::new(env::current_exe().unwrap())
        .args([
            "--exact",
            "raft::tests::abrupt_exit_recovers_vote_committed_purge",
        ])
        .env(CHILD_DIR, dir.path())
        .current_dir(dir.path())
        .output()
        .unwrap();
    #[cfg(unix)]
    assert_eq!(
        output.status.signal(),
        Some(6),
        "expected SIGABRT: {output:?}"
    );
    #[cfg(not(unix))]
    assert!(!output.status.success(), "{output:?}");

    let mut log = RedbLogStore::open(dir.path().join("log.redb")).unwrap();
    assert_eq!(log.read_vote().await.unwrap(), Some(vote));
    assert_eq!(log.read_committed().await.unwrap(), Some(log_id(2)));
    let log_state = log.get_log_state().await.unwrap();
    assert_eq!(log_state.last_purged_log_id, Some(log_id(1)));
    assert_eq!(log_state.last_log_id, Some(log_id(3)));
    assert_eq!(log.try_get_log_entries(..).await.unwrap(), entries[2..]);
}

#[tokio::test]
async fn identical_logs_identical_history_regardless_of_config() {
    let dir = TempDir::new().unwrap();
    let first = dir.path().join("first.redb");
    let second = dir.path().join("second.redb");
    let mut a = RedbStateMachine::open(&first, 1).unwrap();
    let mut b = RedbStateMachine::open(&second, 10).unwrap();
    let entries = [
        entry(1, put(b"a", b"first", None)),
        entry(2, put(b"a", b"second", None)),
        entry(3, put(b"a", b"third", None)),
    ];
    apply(&mut a, entries.clone()).await;
    apply(&mut b, entries).await;
    let history = a.watch_history(0).unwrap();
    assert_eq!(history.len(), 3);
    assert_eq!(b.watch_history(0).unwrap(), history);

    let compact = entry(4, Command::Compact { floor: 2 });
    apply(&mut a, [compact.clone()]).await;
    apply(&mut b, [compact]).await;
    drop((a, b));

    let a = RedbStateMachine::open(&first, 10).unwrap();
    let b = RedbStateMachine::open(&second, 1).unwrap();
    for state in [&a, &b] {
        assert_eq!(
            state.watch_history(1),
            Err(MetaError::Compacted { floor: 2 })
        );
        assert_eq!(state.watch_history(2).unwrap(), history[1..]);
    }
}

#[tokio::test]
async fn stale_keepalive_does_not_shorten_lease() {
    let dir = TempDir::new().unwrap();
    let (_, mut state) = open(dir.path()).unwrap();
    apply(
        &mut state,
        [
            entry(
                1,
                Command::LeaseGrant {
                    id: 1,
                    ttl_s: 3,
                    deadline: 3_000,
                },
            ),
            entry(
                2,
                Command::LeaseKeepalive {
                    id: 1,
                    deadline: 5_000,
                },
            ),
            entry(
                3,
                Command::LeaseKeepalive {
                    id: 1,
                    deadline: 4_000,
                },
            ),
        ],
    )
    .await;
    assert_eq!(
        state.leases().unwrap()[&1],
        Lease {
            ttl_s: 3,
            deadline: 5_000
        }
    );
}

#[tokio::test]
async fn conditional_keepalive_uses_committed_generation_and_original_ttl() {
    let dir = TempDir::new().unwrap();
    let (_, mut state) = open(dir.path()).unwrap();
    let generation = b"generation";
    let renew = |index, compare, renewed_at_ms| {
        entry(
            index,
            Command::LeaseKeepaliveIf {
                id: 1,
                compare,
                renewed_at_ms,
            },
        )
    };
    let current = Compare::Value(generation.to_vec(), vec![1]);
    apply(
        &mut state,
        [
            entry(
                1,
                Command::LeaseGrant {
                    id: 1,
                    ttl_s: 3,
                    deadline: 3_000,
                },
            ),
            entry(2, put(generation, &[1], None)),
            renew(3, current.clone(), 1_000),
            entry(4, put(generation, &[2], None)),
            renew(5, current, 1_500),
        ],
    )
    .await;
    assert_eq!(state.leases().unwrap()[&1].deadline, 4_000);

    apply(
        &mut state,
        [
            renew(6, Compare::BeforeDeadline(2_000), 1_999),
            renew(7, Compare::BeforeDeadline(2_000), 2_000),
        ],
    )
    .await;
    assert_eq!(
        state.leases().unwrap()[&1],
        Lease {
            ttl_s: 3,
            deadline: 4_999
        }
    );
}

#[tokio::test]
async fn inherited_expiry_after_reset_is_noop() {
    let dir = TempDir::new().unwrap();
    let (_, mut state) = open(dir.path()).unwrap();
    let inherited_expiry = Command::LeaseExpire {
        ids: vec![1],
        as_of_ms: 2_000,
    };
    apply(
        &mut state,
        [
            entry(
                1,
                Command::LeaseGrant {
                    id: 1,
                    ttl_s: 1,
                    deadline: 1_000,
                },
            ),
            entry(2, put(b"key", b"value", Some(1))),
            entry(
                3,
                Command::LeaseResetDeadlines {
                    ids: vec![1],
                    deadline: 3_000,
                },
            ),
            entry(4, inherited_expiry),
        ],
    )
    .await;
    assert_eq!(state.leases().unwrap()[&1].deadline, 3_000);
    assert_eq!(state.range(b"", 10).unwrap().1, 1);
    assert!(state.get(b"key").unwrap().is_some());
    assert!(state.watch_history(2).unwrap().is_empty());
    assert!(state.due_leases(2_000, 10).unwrap().is_empty());
    assert_eq!(state.due_leases(3_000, 10).unwrap(), vec![1]);
}

#[tokio::test]
async fn expiry_behind_keepalive_is_noop() {
    let dir = TempDir::new().unwrap();
    let (_, mut state) = open(dir.path()).unwrap();
    apply(
        &mut state,
        [
            entry(
                1,
                Command::LeaseGrant {
                    id: 1,
                    ttl_s: 1,
                    deadline: 1_000,
                },
            ),
            entry(
                2,
                Command::LeaseGrant {
                    id: 2,
                    ttl_s: 1,
                    deadline: 1_000,
                },
            ),
            entry(3, put(b"renewed", b"value", Some(1))),
            entry(4, put(b"due", b"value", Some(2))),
            entry(
                5,
                Command::LeaseKeepalive {
                    id: 1,
                    deadline: 2_000,
                },
            ),
            entry(
                6,
                Command::LeaseExpire {
                    ids: vec![1],
                    as_of_ms: 1_000,
                },
            ),
        ],
    )
    .await;
    assert!(state.get(b"renewed").unwrap().is_some());
    assert!(state.watch_history(3).unwrap().is_empty());
    assert_eq!(state.due_leases(1_000, 10).unwrap(), vec![2]);
    apply(
        &mut state,
        [entry(
            7,
            Command::LeaseExpire {
                ids: vec![1, 2],
                as_of_ms: 1_000,
            },
        )],
    )
    .await;
    assert!(state.get(b"renewed").unwrap().is_some());
    assert_eq!(state.leases().unwrap()[&1].deadline, 2_000);
    assert_eq!(state.get(b"due"), Ok(None));
    assert_eq!(state.watch_history(3).unwrap()[0].events.len(), 1);
}

#[tokio::test]
async fn lease_reset_deadlines_matches_memstore() {
    let dir = TempDir::new().unwrap();
    let (_, mut state) = open(dir.path()).unwrap();
    let clock = ManualClock::new();
    let start = clock.now();
    let mem = MemStore::with_clock(clock.clone());
    let short = mem.lease_grant(2).await.unwrap();
    let long = mem.lease_grant(8).await.unwrap();
    let revision = mem.put(b"key".to_vec(), vec![], Some(short)).await.unwrap();
    apply(
        &mut state,
        [
            entry(
                1,
                Command::LeaseGrant {
                    id: short,
                    ttl_s: 2,
                    deadline: 2_000,
                },
            ),
            entry(
                2,
                Command::LeaseGrant {
                    id: long,
                    ttl_s: 8,
                    deadline: 8_000,
                },
            ),
            entry(3, put(b"key", b"", Some(short))),
        ],
    )
    .await;

    clock.advance(Duration::from_secs(3));
    for (index, ids, deadline) in [(4, vec![short, long, 999], 5_000), (5, vec![short], 4_000)] {
        mem.reset_lease_deadlines(ids.clone(), start + Duration::from_millis(deadline));
        apply(
            &mut state,
            [entry(index, Command::LeaseResetDeadlines { ids, deadline })],
        )
        .await;
    }
    assert_eq!(
        mem.lease_state(),
        vec![
            (short, 2, start + Duration::from_secs(5)),
            (long, 8, start + Duration::from_secs(8)),
        ]
    );
    let leases = state.leases().unwrap();
    assert_eq!(leases.len(), 2);
    assert_eq!(
        leases[&short],
        Lease {
            ttl_s: 2,
            deadline: 5_000
        }
    );
    assert_eq!(
        leases[&long],
        Lease {
            ttl_s: 8,
            deadline: 8_000
        }
    );
    assert_eq!(state.range(b"", 10), mem.range(b"", 10).await);
    assert_eq!(state.range(b"", 10).unwrap().1, revision);
    assert!(state.watch_history(revision + 1).unwrap().is_empty());

    clock.advance(Duration::from_secs(2));
    mem.tick();
    apply(
        &mut state,
        [entry(
            6,
            Command::LeaseExpire {
                ids: vec![short],
                as_of_ms: 5_000,
            },
        )],
    )
    .await;
    assert_eq!(state.get(b"key"), Ok(None));
    assert_eq!(state.range(b"", 10), mem.range(b"", 10).await);
}

#[tokio::test]
async fn snapshot_roundtrip_restores_kv_leases_revision() {
    let source = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let (_, mut source) = open(source.path()).unwrap();
    let target_db = target.path().join("state.redb");
    let mut state = RedbStateMachine::open(&target_db, 1).unwrap();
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
            entry(4, put(b"b", b"third", None)),
            entry(
                5,
                Command::LeaseKeepalive {
                    id: 1,
                    deadline: 20,
                },
            ),
            entry(6, Command::Compact { floor: 2 }),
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
        [entry(
            7,
            Command::LeaseExpire {
                ids: vec![1],
                as_of_ms: 20,
            },
        )],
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
            entry(3, put(b"stale", b"second", Some(99))),
            entry(4, put(b"stale", b"third", Some(99))),
            entry(5, Command::Compact { floor: 3 }),
        ],
    )
    .await;
    assert_eq!(
        state.watch_history(2),
        Err(MetaError::Compacted { floor: 3 })
    );
    let stale = state.range(b"", usize::MAX).unwrap();
    let mut corrupt = super::snapshot::temp_file(target.path(), "corrupt-").unwrap();
    std::io::copy(
        &mut std::fs::File::open(snapshot.snapshot.path()).unwrap(),
        &mut corrupt,
    )
    .unwrap();
    std::io::Write::write_all(&mut corrupt, &[0]).unwrap();
    assert!(super::SnapshotData::received(
        corrupt,
        snapshot.snapshot.len() + 1,
        snapshot.snapshot.digest(),
        &snapshot.meta,
        target.path(),
    )
    .is_err());
    assert_eq!(state.range(b"", usize::MAX).unwrap(), stale);

    state
        .install_snapshot(&snapshot.meta, snapshot.snapshot.clone())
        .await
        .unwrap();
    let installed = state.get_current_snapshot().await.unwrap().unwrap();
    assert_eq!(installed.meta, snapshot.meta);
    assert_eq!(installed.snapshot.digest(), snapshot.snapshot.digest());
    drop(state);

    let mut state = RedbStateMachine::open(&target_db, 1).unwrap();
    assert_eq!(state.range(b"", usize::MAX).unwrap(), expected_range);
    assert_eq!(state.leases().unwrap(), expected_leases);
    assert_eq!(state.watch_history(2).unwrap(), expected_history);
    assert_eq!(
        state.watch_history(1),
        Err(MetaError::Compacted { floor: 2 })
    );
    assert_eq!(state.applied_state().await.unwrap(), expected_applied);
    assert!(state.due_leases(19, 10).unwrap().is_empty());
    let ids = state.due_leases(20, 10).unwrap();
    assert_eq!(ids, vec![1]);
    apply(
        &mut state,
        [entry(7, Command::LeaseExpire { ids, as_of_ms: 20 })],
    )
    .await;
    assert_eq!(state.get(b"a"), Ok(None));
    assert!(state.get(b"b").unwrap().is_some());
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
    let mut index = 1;
    let mut previous_revision = 0;
    for step in 1..=320 {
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
                (
                    Command::LeaseExpire { ids, as_of_ms: now },
                    Ok(CommandResponse::Done),
                )
            }
            4 => {
                let floor = rng.next(step + 1);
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
                    2 => Compare::ModRevision(key.clone(), rng.next(step + 1)),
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

        let mut entries = vec![(entry(index, command), None)];
        index += 1;
        let revision = mem.range(b"", 0).await.unwrap().1;
        // The leader commits the compaction that MemStore applies locally.
        if revision > previous_revision && revision > HISTORY_REVISIONS {
            let floor = revision - HISTORY_REVISIONS + 1;
            entries.push((entry(index, Command::Compact { floor }), None));
            index += 1;
        }
        previous_revision = revision;
        let mut responses = state.apply_entries(entries).unwrap().into_iter();
        assert_eq!(responses.next().unwrap().1, expected, "step {step}");
        for (_, response) in responses {
            assert_eq!(response, Ok(CommandResponse::Done));
        }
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
            Err(err) => panic!("watch failed at step {step}: {err}"),
        };
        for batch in state.watch_history(from).unwrap() {
            assert_eq!(watch.next().now_or_never(), Some(Some(Ok(batch))));
        }
        assert!(watch.next().now_or_never().is_none());
    }
}

#[tokio::test]
async fn persistent_watch_bounds_live_backlog_and_drains_replay() {
    let dir = TempDir::new().unwrap();
    let (_, mut state) = open(dir.path()).unwrap();
    apply(&mut state, [entry(1, put(b"watched/a", b"first", None))]).await;
    let mut slow = state.watch(b"watched/", 1).await.unwrap();
    let mut unrelated = state.watch(b"other/", 2).await.unwrap();
    let value = vec![0; 1024 * 1024];
    for index in 2..=17 {
        apply(&mut state, [entry(index, put(b"watched/a", &value, None))]).await;
    }
    let mut replay = state.watch(b"watched/", 16).await.unwrap();
    apply(
        &mut state,
        [
            entry(18, Command::Compact { floor: 16 }),
            entry(19, put(b"other/a", b"live", None)),
        ],
    )
    .await;
    state.close_watches();

    assert_eq!(
        slow.next().await,
        Some(Err(MetaError::Compacted { floor: 16 }))
    );
    assert_eq!(slow.next().await, None);
    assert_eq!(replay.next().await.unwrap().unwrap().revision, 16);
    assert_eq!(replay.next().await.unwrap().unwrap().revision, 17);
    assert!(matches!(
        replay.next().await,
        Some(Err(MetaError::Unavailable(_)))
    ));
    assert_eq!(unrelated.next().await.unwrap().unwrap().revision, 18);
}

#[tokio::test]
async fn timed_txn_applies_the_leader_stamp_with_an_exclusive_deadline() {
    let dir = TempDir::new().unwrap();
    let (_, mut state) = open(dir.path()).unwrap();
    let timed = |as_of_ms: u64| Command::TimedTxn {
        compares: vec![Compare::BeforeDeadline(10)],
        success: vec![Op::Put {
            key: b"restore".to_vec(),
            value: as_of_ms.to_string().into_bytes(),
            lease: None,
        }],
        failure: vec![Op::Put {
            key: b"expired".to_vec(),
            value: vec![],
            lease: None,
        }],
        as_of_ms,
    };
    apply(&mut state, [entry(1, timed(9_u64)), entry(2, timed(10))]).await;
    assert_eq!(state.get(b"restore").unwrap().unwrap().value, b"9");
    assert!(state.get(b"expired").unwrap().is_some());
}
