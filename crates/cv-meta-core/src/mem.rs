use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, mem,
    ops::Bound::{Included, Unbounded},
    sync::{Arc, Mutex, PoisonError},
    task::Poll,
    time::{Duration, Instant, SystemTime},
};

use async_trait::async_trait;
use futures::{stream, StreamExt};
use tokio::sync::watch;

use crate::{
    apply::{self, validate_key, validate_prefix, ApplyStorage, Lease},
    watch::{
        batch_size, matching_events, retention_floor, WatchCursor, DEFAULT_WATCH_BUFFER_BYTES,
    },
    Compare, KeyValue, LeaseId, MetaError, MetaStore, Op, Revision, TxnResult, WatchBatch,
    WatchEvent, WatchStream,
};

/// A monotonic time source for evaluating lease deadlines.
pub trait Clock: Send + Sync {
    /// Returns the current monotonic instant.
    fn now(&self) -> Instant;

    /// Wall-clock time used for absolute transaction deadlines.
    fn wall_time(&self) -> SystemTime {
        SystemTime::now()
    }
}

impl<C: Clock + ?Sized> Clock for Arc<C> {
    fn now(&self) -> Instant {
        (**self).now()
    }

    fn wall_time(&self) -> SystemTime {
        (**self).wall_time()
    }
}

/// A clock backed by the system's monotonic time source.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// A test clock whose instant advances only on request and is shared by clones.
#[derive(Debug, Clone)]
pub struct ManualClock {
    now: Arc<Mutex<(Instant, SystemTime)>>,
}

impl ManualClock {
    /// Starts a manual clock at the current system instant.
    pub fn new() -> Self {
        Self::at(SystemTime::now())
    }

    /// Starts at the supplied wall time and current monotonic instant.
    pub fn at(wall_time: SystemTime) -> Self {
        Self {
            now: Arc::new(Mutex::new((Instant::now(), wall_time))),
        }
    }

    /// Moves the clock forward by the supplied duration.
    pub fn advance(&self, duration: Duration) {
        let mut now = self.now.lock().expect("manual clock poisoned");
        now.0 += duration;
        now.1 += duration;
    }
}

impl Default for ManualClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Instant {
        self.now.lock().expect("manual clock poisoned").0
    }

    fn wall_time(&self) -> SystemTime {
        self.now.lock().expect("manual clock poisoned").1
    }
}

/// A single-node, in-memory metadata store whose watches drain retained batches on shutdown.
pub struct MemStore {
    clock: Box<dyn Clock>,
    state: Arc<Mutex<State>>,
}

/// Retention and delivery limits for in-memory watches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemStoreOptions {
    /// Maximum bytes of unread live batches or a single replay batch, including event metadata.
    pub watch_buffer_bytes: usize,
    /// Number of recent revisions to retain, with a minimum of one for live delivery.
    pub history_revisions: u64,
}

impl Default for MemStoreOptions {
    fn default() -> Self {
        Self {
            watch_buffer_bytes: DEFAULT_WATCH_BUFFER_BYTES,
            history_revisions: 100_000,
        }
    }
}

impl MemStore {
    /// Creates an empty store using the system clock.
    pub fn new() -> Self {
        Self::with_clock(SystemClock)
    }

    /// Creates an empty store using the supplied clock.
    pub fn with_clock(clock: impl Clock + 'static) -> Self {
        Self::with_clock_and_options(clock, MemStoreOptions::default())
    }

    /// Creates an empty store using the system clock and the supplied watch limits.
    pub fn with_options(options: MemStoreOptions) -> Self {
        Self::with_clock_and_options(SystemClock, options)
    }

    /// Creates an empty store using the supplied clock and watch limits.
    pub fn with_clock_and_options(clock: impl Clock + 'static, options: MemStoreOptions) -> Self {
        Self {
            clock: Box::new(clock),
            state: Arc::new(Mutex::new(State {
                options,
                ..State::default()
            })),
        }
    }

    /// Applies leases due for expiry at the current clock instant.
    pub fn tick(&self) {
        self.with_state(|_, _| {});
    }

    /// Advances the watch floor up to the current revision and drops history strictly earlier than the floor.
    pub fn compact(&self, floor: Revision) {
        self.with_state(|state, _| apply::compact(state, floor).expect("in-memory compaction"));
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn reset_lease_deadlines(&self, ids: Vec<LeaseId>, deadline: Instant) {
        // Replay a committed reset before the next local expiry sweep.
        let mut state = self.state.lock().expect("metadata store poisoned");
        apply::lease_reset_deadlines(&mut *state, ids, deadline).unwrap();
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn lease_state(&self) -> Vec<(LeaseId, u32, Instant)> {
        self.with_state(|state, _| {
            state
                .leases
                .iter()
                .map(|(&id, lease)| (id, lease.ttl_s, lease.deadline))
                .collect()
        })
    }

    fn with_state<T>(&self, op: impl FnOnce(&mut State, Instant) -> T) -> T {
        let (result, notifications) = {
            let mut state = self.state.lock().expect("metadata store poisoned");
            let now = self.clock.now();
            state.apply_locally(|state| state.expire(now));
            let result = state.apply_locally(|state| op(state, now));
            (result, mem::take(&mut state.notifications))
        };
        notify_watchers(notifications);
        result
    }
}

impl Drop for MemStore {
    fn drop(&mut self) {
        let notifications = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.closed = true;
            state
                .watchers
                .values()
                .map(|watcher| watcher.changed.clone())
                .collect()
        };
        notify_watchers(notifications);
    }
}

fn notify_watchers(notifications: Vec<watch::Sender<()>>) {
    // A waker can drop its stream synchronously, which needs the state lock.
    for changed in notifications {
        changed.send_replace(());
    }
}

impl Default for MemStore {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for MemStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemStore").finish_non_exhaustive()
    }
}

#[derive(Default)]
struct State {
    options: MemStoreOptions,
    entries: BTreeMap<Vec<u8>, KeyValue>,
    leases: BTreeMap<LeaseId, Lease<Instant>>,
    lease_keys: BTreeSet<(LeaseId, Vec<u8>)>,
    lease_deadlines: BTreeSet<(Instant, LeaseId)>,
    next_lease: LeaseId,
    revision: Revision,
    floor: Revision,
    history: BTreeMap<Revision, Vec<WatchEvent>>,
    watchers: BTreeMap<u64, Watcher>,
    next_watch: u64,
    notifications: Vec<watch::Sender<()>>,
    closed: bool,
}

struct Watcher {
    cursor: WatchCursor,
    changed: watch::Sender<()>,
}

struct HistoryWatch {
    state: Arc<Mutex<State>>,
    id: u64,
    changed: watch::Receiver<()>,
}

impl HistoryWatch {
    async fn next(&mut self) -> Result<WatchBatch, MetaError> {
        loop {
            {
                let mut state = self.state.lock().expect("metadata store poisoned");
                if let Poll::Ready(batch) = state.read_watch(self.id) {
                    return batch;
                }
            }
            self.changed
                .changed()
                .await
                .expect("registered watch has a sender");
        }
    }
}

impl Drop for HistoryWatch {
    fn drop(&mut self) {
        // Dropping the last sender can also wake the receiver.
        let watcher = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .watchers
            .remove(&self.id);
        drop(watcher);
    }
}

impl State {
    fn apply_locally<T>(&mut self, op: impl FnOnce(&mut Self) -> T) -> T {
        let previous = self.revision;
        let result = op(self);
        let revision = self.revision;
        if revision != previous {
            if let Some(floor) = retention_floor(revision, self.options.history_revisions) {
                apply::compact(self, floor).expect("in-memory compaction");
            }
            self.notify_revision(revision);
        }
        result
    }

    fn notify_revision(&mut self, revision: Revision) {
        let events = &self.history[&revision];
        // The live backlog is charged to each watcher, while shared history owns the events.
        for watcher in self.watchers.values_mut() {
            if watcher.cursor.next >= self.floor
                && watcher
                    .cursor
                    .observe(revision, events, self.options.watch_buffer_bytes)
            {
                self.notifications.push(watcher.changed.clone());
            }
        }
    }

    fn read_watch(&mut self, id: u64) -> Poll<Result<WatchBatch, MetaError>> {
        let watcher = &mut self.watchers.get_mut(&id).expect("watch registered").cursor;
        let compacted = MetaError::Compacted { floor: self.floor };
        if watcher.overflowed || watcher.next < self.floor {
            return Poll::Ready(Err(compacted));
        }
        for (&revision, events) in self.history.range(watcher.next..) {
            watcher.next = revision + 1;
            let matching = matching_events(events, &watcher.prefix);
            let (count, bytes) = batch_size(matching.clone());
            if count == 0 {
                continue;
            }
            if bytes > self.options.watch_buffer_bytes {
                return Poll::Ready(Err(compacted));
            }
            if revision > watcher.replay_through {
                watcher.pending_bytes -= bytes;
            }
            let mut events = Vec::with_capacity(count);
            events.extend(matching.cloned());
            return Poll::Ready(Ok(WatchBatch { revision, events }));
        }
        watcher.next = watcher.next.max(self.revision + 1);
        if self.closed {
            Poll::Ready(Err(MetaError::Unavailable("store closed".into())))
        } else {
            Poll::Pending
        }
    }

    fn expire(&mut self, now: Instant) {
        let expired = self
            .lease_deadlines
            .range(..=(now, LeaseId::MAX))
            .map(|&(_, id)| id)
            .collect();
        apply::lease_expire(self, expired, now).expect("in-memory lease expiry");
    }

    fn prefix_entries<'a>(&'a self, prefix: &'a [u8]) -> impl Iterator<Item = &'a KeyValue> {
        self.entries
            .range::<[u8], _>((Included(prefix), Unbounded))
            .map(|(_, entry)| entry)
            .take_while(move |entry| entry.key.starts_with(prefix))
    }
}

impl ApplyStorage for State {
    type Deadline = Instant;

    fn get(&self, key: &[u8]) -> Result<Option<KeyValue>, MetaError> {
        Ok(self.entries.get(key).cloned())
    }

    fn put(&mut self, entry: KeyValue, previous_lease: Option<LeaseId>) -> Result<(), MetaError> {
        if previous_lease != entry.lease {
            if let Some(id) = previous_lease {
                self.lease_keys.remove(&(id, entry.key.clone()));
            }
            if let Some(id) = entry.lease {
                self.lease_keys.insert((id, entry.key.clone()));
            }
        }
        self.entries.insert(entry.key.clone(), entry);
        Ok(())
    }

    fn delete(&mut self, key: &[u8]) -> Result<bool, MetaError> {
        let Some(entry) = self.entries.remove(key) else {
            return Ok(false);
        };
        if let Some(id) = entry.lease {
            self.lease_keys.remove(&(id, entry.key));
        }
        Ok(true)
    }

    fn prefix_keys(&self, prefix: &[u8]) -> Result<Vec<Vec<u8>>, MetaError> {
        Ok(self
            .prefix_entries(prefix)
            .map(|entry| entry.key.clone())
            .collect())
    }

    fn leased_keys(&self, ids: &BTreeSet<LeaseId>) -> Result<Vec<Vec<u8>>, MetaError> {
        let mut keys = Vec::new();
        for &id in ids {
            keys.extend(
                self.lease_keys
                    .range((id, Vec::new())..)
                    .take_while(|(lease, _)| *lease == id)
                    .map(|(_, key)| key.clone()),
            );
        }
        keys.sort_unstable();
        Ok(keys)
    }

    fn get_lease(&self, id: LeaseId) -> Result<Option<Lease<Instant>>, MetaError> {
        Ok(self.leases.get(&id).copied())
    }

    fn put_lease(&mut self, id: LeaseId, lease: Lease<Instant>) -> Result<(), MetaError> {
        if let Some(previous) = self.leases.insert(id, lease) {
            self.lease_deadlines.remove(&(previous.deadline, id));
        }
        self.lease_deadlines.insert((lease.deadline, id));
        Ok(())
    }

    fn delete_lease(&mut self, id: LeaseId) -> Result<bool, MetaError> {
        let Some(lease) = self.leases.remove(&id) else {
            return Ok(false);
        };
        self.lease_deadlines.remove(&(lease.deadline, id));
        Ok(true)
    }

    fn revision(&self) -> Revision {
        self.revision
    }

    fn set_revision(&mut self, revision: Revision) {
        self.revision = revision;
    }

    fn floor(&self) -> Revision {
        self.floor
    }

    fn compact_history(&mut self, floor: Revision) -> Result<(), MetaError> {
        self.floor = floor;
        while self
            .history
            .first_key_value()
            .is_some_and(|(&revision, _)| revision < floor)
        {
            self.history.pop_first();
        }
        for watcher in self.watchers.values() {
            if watcher.cursor.next < floor {
                self.notifications.push(watcher.changed.clone());
            }
        }
        Ok(())
    }

    fn write_history(
        &mut self,
        revision: Revision,
        events: Vec<WatchEvent>,
    ) -> Result<(), MetaError> {
        self.history.insert(revision, events);
        Ok(())
    }
}

#[async_trait]
impl MetaStore for MemStore {
    async fn get(&self, key: &[u8]) -> Result<Option<KeyValue>, MetaError> {
        self.with_state(|state, _| {
            validate_key(key)?;
            state.get(key)
        })
    }

    async fn range(
        &self,
        prefix: &[u8],
        limit: usize,
    ) -> Result<(Vec<KeyValue>, Revision), MetaError> {
        self.range_after(prefix, None, limit).await
    }

    async fn range_after(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<(Vec<KeyValue>, Revision), MetaError> {
        let start = crate::range_start(prefix, after)?;
        self.with_state(|state, _| {
            let entries = state
                .entries
                .range::<[u8], _>((start, Unbounded))
                .map(|(_, entry)| entry)
                .take_while(|entry| entry.key.starts_with(prefix))
                .take(limit)
                .cloned()
                .collect();
            Ok((entries, state.revision))
        })
    }

    async fn put(
        &self,
        key: Vec<u8>,
        value: Vec<u8>,
        lease: Option<LeaseId>,
    ) -> Result<Revision, MetaError> {
        let result = self
            .txn(vec![], vec![Op::Put { key, value, lease }], vec![])
            .await?;
        Ok(result.revision)
    }

    async fn delete(&self, key: Vec<u8>) -> Result<Revision, MetaError> {
        let result = self.txn(vec![], vec![Op::Delete { key }], vec![]).await?;
        Ok(result.revision)
    }

    async fn txn(
        &self,
        compares: Vec<Compare>,
        success: Vec<Op>,
        failure: Vec<Op>,
    ) -> Result<TxnResult, MetaError> {
        self.with_state(|state, _| {
            let as_of_ms = crate::epoch_millis(self.clock.wall_time());
            apply::txn(state, compares, success, failure, as_of_ms)
        })
    }

    async fn lease_grant(&self, ttl_s: u32) -> Result<LeaseId, MetaError> {
        self.with_state(|state, now| {
            let id = state.next_lease + 1;
            let id = apply::lease_grant(state, id, ttl_s, |ttl_s| {
                now + Duration::from_secs(ttl_s.into())
            })?;
            state.next_lease = id;
            Ok(id)
        })
    }

    async fn lease_keepalive(&self, id: LeaseId) -> Result<u32, MetaError> {
        self.with_state(|state, now| {
            apply::lease_keepalive(state, id, |ttl_s| now + Duration::from_secs(ttl_s.into()))
        })
    }

    async fn lease_keepalive_if(
        &self,
        id: LeaseId,
        compare: Compare,
    ) -> Result<Option<u32>, MetaError> {
        self.with_state(|state, now| {
            let as_of_ms = crate::epoch_millis(self.clock.wall_time());
            apply::lease_keepalive_if(state, id, compare, as_of_ms, |ttl_s| {
                now + Duration::from_secs(ttl_s.into())
            })
        })
    }

    async fn lease_revoke(&self, id: LeaseId) -> Result<(), MetaError> {
        self.with_state(|state, _| apply::lease_revoke(state, id))
    }

    async fn watch(&self, prefix: &[u8], from: Revision) -> Result<WatchStream, MetaError> {
        let subscription = self.with_state(|state, _| {
            validate_prefix(prefix)?;
            if from < state.floor {
                return Err(MetaError::Compacted { floor: state.floor });
            }

            // Assign the replay boundary and register for live writes under the same lock.
            let (changed, receiver) = watch::channel(());
            let id = state.next_watch;
            state.next_watch += 1;
            state.watchers.insert(
                id,
                Watcher {
                    cursor: WatchCursor::new(prefix, from, state.revision),
                    changed,
                },
            );
            Ok(HistoryWatch {
                state: Arc::clone(&self.state),
                id,
                changed: receiver,
            })
        })?;
        let batches = stream::unfold(Some(subscription), |subscription| async {
            let mut subscription = subscription?;
            let batch = subscription.next().await;
            let subscription = batch.is_ok().then_some(subscription);
            Some((batch, subscription))
        });
        Ok(Box::pin(batches.fuse()))
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use futures::{FutureExt, StreamExt};
    use tokio::{sync::Barrier, time::timeout};

    use crate::{
        Compare, ManualClock, MemStore, MemStoreOptions, MetaError, MetaStore, Op, WatchBatch,
        WatchEvent, WatchStream,
    };

    fn put_op(key: &[u8], value: &[u8], lease: Option<u64>) -> Op {
        Op::Put {
            key: key.to_vec(),
            value: value.to_vec(),
            lease,
        }
    }

    async fn next_event(watch: &mut WatchStream) -> WatchEvent {
        let batch = next_batch(watch).await;
        let [event] = <[_; 1]>::try_from(batch.events).expect("expected one event");
        event
    }

    async fn next_batch(watch: &mut WatchStream) -> WatchBatch {
        next_item(watch)
            .await
            .expect("watch closed")
            .expect("watch failed")
    }

    async fn next_item(watch: &mut WatchStream) -> Option<Result<WatchBatch, MetaError>> {
        timeout(Duration::from_secs(5), watch.next())
            .await
            .expect("watch event timed out")
    }

    #[tokio::test]
    async fn drop_store_drains_then_unavailable() {
        let store = MemStore::new();
        let replay = store.put(b"p/a".to_vec(), vec![], None).await.unwrap();
        let mut watch = store.watch(b"p/", replay).await.unwrap();
        let live = store.put(b"p/b".to_vec(), vec![], None).await.unwrap();
        let mut caught_up = store.watch(b"p/", live + 1).await.unwrap();
        assert!(caught_up.next().now_or_never().is_none());
        drop(store);

        assert_eq!(next_batch(&mut watch).await.revision, replay);
        assert_eq!(next_batch(&mut watch).await.revision, live);
        for watch in [&mut watch, &mut caught_up] {
            assert_eq!(
                next_item(watch).await,
                Some(Err(MetaError::Unavailable("store closed".into())))
            );
            assert_eq!(next_item(watch).await, None);
        }
    }

    #[tokio::test]
    async fn drop_store_delivers_pending_compacted() {
        let store = MemStore::new();
        let first = store.put(b"a".to_vec(), vec![], None).await.unwrap();
        let mut watch = store.watch(b"", first).await.unwrap();
        let floor = store.put(b"b".to_vec(), vec![], None).await.unwrap();
        store.compact(floor);
        drop(store);

        assert_eq!(
            next_item(&mut watch).await,
            Some(Err(MetaError::Compacted { floor }))
        );
        assert_eq!(next_item(&mut watch).await, None);
    }

    #[tokio::test]
    async fn waker_dropping_stream_does_not_deadlock() {
        use std::{
            sync::Mutex,
            task::{Context, Wake, Waker},
        };

        struct DropStream(Mutex<Option<WatchStream>>);

        impl Wake for DropStream {
            fn wake(self: Arc<Self>) {
                let stream = self.0.lock().unwrap().take();
                drop(stream);
            }
        }

        let store = MemStore::new();
        let mut watch = store.watch(b"p/", 1).await.unwrap();
        let drop_stream = Arc::new(DropStream(Mutex::new(None)));
        let waker = Waker::from(Arc::clone(&drop_stream));
        assert!(watch
            .as_mut()
            .poll_next(&mut Context::from_waker(&waker))
            .is_pending());
        *drop_stream.0.lock().unwrap() = Some(watch);

        // A dedicated thread keeps the timeout runnable even if the synchronous wake deadlocks.
        let (finished, done) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let result = futures::executor::block_on(store.put(b"p/a".to_vec(), vec![], None));
            let _ = finished.send(result);
        });
        assert_eq!(
            timeout(Duration::from_secs(5), done)
                .await
                .expect("write deadlocked")
                .unwrap(),
            Ok(1)
        );
        assert!(drop_stream.0.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn put_get_revisions_monotonic() {
        let store = MemStore::new();
        let first = store
            .put(b"key".to_vec(), b"one".to_vec(), None)
            .await
            .unwrap();
        let second = store
            .put(b"key".to_vec(), b"two".to_vec(), None)
            .await
            .unwrap();
        let entry = store.get(b"key").await.unwrap().unwrap();
        assert!(second > first);
        assert_eq!(entry.key, b"key");
        assert_eq!(entry.value, b"two");
        assert_eq!(entry.create_revision, first);
        assert_eq!(entry.mod_revision, second);
        assert_eq!(entry.version, 2);
        assert_eq!(entry.lease, None);

        let deleted = store.delete(b"key".to_vec()).await.unwrap();
        assert!(deleted > second);
        assert_eq!(store.get(b"key").await.unwrap(), None);
        let recreated = store.put(b"key".to_vec(), vec![], None).await.unwrap();
        let entry = store.get(b"key").await.unwrap().unwrap();
        assert!(recreated > deleted);
        assert_eq!(entry.create_revision, recreated);
        assert_eq!(entry.version, 1);
    }

    #[tokio::test]
    async fn range_prefix_and_limit_returns_revision() {
        let store = MemStore::new();
        for key in [b"p/c", b"p/a", b"p/b"] {
            store.put(key.to_vec(), vec![], None).await.unwrap();
        }
        let latest = store.put(b"q".to_vec(), vec![], None).await.unwrap();

        let (entries, revision) = store.range(b"p/", 2).await.unwrap();
        assert_eq!(revision, latest);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].key, b"p/a");
        assert_eq!(entries[1].key, b"p/b");
        assert_eq!(store.range(b"", 4).await.unwrap().0.len(), 4);
    }

    #[tokio::test]
    async fn txn_cas_success_and_failure_branches() {
        let store = MemStore::new();
        let first = store
            .put(b"a".to_vec(), b"original".to_vec(), None)
            .await
            .unwrap();
        let compares = vec![
            Compare::Exists(b"a".to_vec()),
            Compare::Missing(b"b".to_vec()),
            Compare::ModRevision(b"a".to_vec(), first),
            Compare::Value(b"a".to_vec(), b"original".to_vec()),
        ];
        let success = vec![put_op(b"a", b"updated", None), put_op(b"b", b"new", None)];
        let failure = vec![put_op(b"c", b"fallback", None)];
        let applied = store
            .txn(compares.clone(), success.clone(), failure.clone())
            .await
            .unwrap();
        assert!(applied.succeeded);
        assert!(applied.revision > first);
        for key in [b"a", b"b"] {
            assert_eq!(
                store.get(key).await.unwrap().unwrap().mod_revision,
                applied.revision
            );
        }
        assert_eq!(store.get(b"c").await.unwrap(), None);

        let fell_back = store.txn(compares, success, failure).await.unwrap();
        assert!(!fell_back.succeeded);
        assert!(fell_back.revision > applied.revision);
        assert_eq!(
            store.get(b"a").await.unwrap().unwrap().mod_revision,
            applied.revision
        );
        assert_eq!(
            store.get(b"c").await.unwrap().unwrap().mod_revision,
            fell_back.revision
        );
    }

    #[tokio::test]
    async fn lease_expiry_deletes_attached_keys() {
        let clock = ManualClock::new();
        let store = MemStore::with_clock(clock.clone());
        let lease = store.lease_grant(2).await.unwrap();
        store.put(b"a".to_vec(), vec![], Some(lease)).await.unwrap();
        let last = store.put(b"b".to_vec(), vec![], Some(lease)).await.unwrap();
        let mut watch = store.watch(b"", last + 1).await.unwrap();

        clock.advance(Duration::from_secs(1));
        store.tick();
        assert!(store.get(b"a").await.unwrap().is_some());
        clock.advance(Duration::from_secs(1));
        store.tick();
        assert_eq!(store.get(b"a").await.unwrap(), None);
        assert_eq!(store.get(b"b").await.unwrap(), None);
        assert_eq!(
            store.lease_keepalive(lease).await,
            Err(MetaError::LeaseNotFound(lease))
        );
        assert_eq!(
            next_batch(&mut watch).await,
            WatchBatch {
                revision: last + 1,
                events: [b"a", b"b"]
                    .map(|key| WatchEvent::Delete {
                        key: key.to_vec(),
                        mod_revision: last + 1,
                    })
                    .to_vec(),
            }
        );
        assert!(watch.next().now_or_never().is_none());
    }

    #[tokio::test]
    async fn watch_from_revision_replays_then_streams() {
        let store = MemStore::new();
        store.put(b"p/old".to_vec(), vec![], None).await.unwrap();
        let from = store.put(b"p/a".to_vec(), vec![], None).await.unwrap();
        store.put(b"other".to_vec(), vec![], None).await.unwrap();
        let mut watch = store.watch(b"p/", from).await.unwrap();
        let deleted = store.delete(b"p/a".to_vec()).await.unwrap();

        assert!(
            matches!(next_event(&mut watch).await, WatchEvent::Put(entry)
            if entry.key == b"p/a" && entry.mod_revision == from)
        );
        assert_eq!(
            next_event(&mut watch).await,
            WatchEvent::Delete {
                key: b"p/a".to_vec(),
                mod_revision: deleted,
            }
        );
        assert!(watch.next().now_or_never().is_none());
    }

    #[tokio::test]
    async fn compacted_watch_errors() {
        let store = MemStore::new();
        let old = store.put(b"a".to_vec(), vec![], None).await.unwrap();
        let floor = store.put(b"b".to_vec(), vec![], None).await.unwrap();
        store.compact(floor);
        store.compact(old);

        assert!(
            matches!(store.watch(b"", old).await, Err(MetaError::Compacted { floor: actual }) if actual == floor)
        );
        let (_, listed_at) = store.range(b"", 10).await.unwrap();
        let intervening = store.put(b"c".to_vec(), vec![], None).await.unwrap();
        let mut watch = store.watch(b"", listed_at + 1).await.unwrap();
        let live = store.put(b"d".to_vec(), vec![], None).await.unwrap();
        for revision in [intervening, live] {
            assert!(
                matches!(next_event(&mut watch).await, WatchEvent::Put(entry)
                if entry.mod_revision == revision)
            );
        }
    }

    #[tokio::test]
    async fn compact_future_floor_clamped_relist_recovers() {
        let store = MemStore::new();
        let old = store.put(b"a".to_vec(), vec![], None).await.unwrap();
        let latest = store.put(b"b".to_vec(), vec![], None).await.unwrap();
        let mut stale = store.watch(b"", old).await.unwrap();
        store.compact(u64::MAX);
        assert!(matches!(
            store.watch(b"", old).await,
            Err(MetaError::Compacted { floor }) if floor == latest
        ));
        assert_eq!(
            next_item(&mut stale).await,
            Some(Err(MetaError::Compacted { floor: latest }))
        );
        assert_eq!(next_item(&mut stale).await, None);
        let (_, listed_at) = store.range(b"", 10).await.unwrap();
        let written = store.put(b"c".to_vec(), vec![], None).await.unwrap();
        let mut watch = store.watch(b"", listed_at + 1).await.unwrap();
        assert!(matches!(
            next_event(&mut watch).await,
            WatchEvent::Put(entry) if entry.mod_revision == written
        ));
    }

    #[tokio::test]
    async fn stalled_watcher_terminated_with_compacted() {
        let store = MemStore::with_options(MemStoreOptions {
            watch_buffer_bytes: 1536,
            ..MemStoreOptions::default()
        });
        let mut stalled = store.watch(b"p/", 1).await.unwrap();
        let mut caught_up = store.watch(b"p/", 1).await.unwrap();
        store
            .put(b"other".to_vec(), vec![0; 2048], None)
            .await
            .unwrap();
        for n in 0..3 {
            let revision = store
                .put(b"p/a".to_vec(), vec![n; 1024], None)
                .await
                .unwrap();
            assert_eq!(next_batch(&mut caught_up).await.revision, revision);
        }
        assert_eq!(
            next_item(&mut stalled).await,
            Some(Err(MetaError::Compacted { floor: 0 }))
        );
        assert_eq!(next_item(&mut stalled).await, None);
        assert_eq!(next_item(&mut stalled).await, None);

        // Historical bytes are shared and streamed one complete batch at a time.
        let mut replay = store.watch(b"p/", 1).await.unwrap();
        for revision in 2..=4 {
            assert_eq!(next_batch(&mut replay).await.revision, revision);
        }
        assert!(replay.next().now_or_never().is_none());
    }

    #[tokio::test]
    async fn history_window_auto_compacts() {
        let store = MemStore::with_options(MemStoreOptions {
            history_revisions: 2,
            ..MemStoreOptions::default()
        });
        let first = store.put(b"a".to_vec(), vec![], None).await.unwrap();
        let mut old_watch = store.watch(b"", first).await.unwrap();
        let floor = store.put(b"b".to_vec(), vec![], None).await.unwrap();
        assert!(store.watch(b"", 0).await.is_ok());
        let latest = store.put(b"c".to_vec(), vec![], None).await.unwrap();
        assert_eq!(
            next_item(&mut old_watch).await,
            Some(Err(MetaError::Compacted { floor }))
        );
        assert_eq!(next_item(&mut old_watch).await, None);
        assert!(
            matches!(store.watch(b"", first).await, Err(MetaError::Compacted { floor: actual }) if actual == floor)
        );
        let mut retained = store.watch(b"", floor).await.unwrap();
        assert_eq!(next_batch(&mut retained).await.revision, floor);
        assert_eq!(next_batch(&mut retained).await.revision, latest);
        assert!(retained.next().now_or_never().is_none());
    }

    #[tokio::test]
    async fn oversized_watch_batch_terminates_without_splitting() {
        let store = MemStore::with_options(MemStoreOptions {
            watch_buffer_bytes: 1536,
            ..MemStoreOptions::default()
        });
        let mut live = store.watch(b"p/", 1).await.unwrap();
        let value = vec![0; 1024];
        let ops = vec![put_op(b"p/a", &value, None), put_op(b"p/b", &value, None)];
        let revision = store.txn(vec![], ops, vec![]).await.unwrap().revision;
        let mut replay = store.watch(b"p/", revision).await.unwrap();
        for watch in [&mut live, &mut replay] {
            assert_eq!(
                next_item(watch).await,
                Some(Err(MetaError::Compacted { floor: 0 }))
            );
            assert_eq!(next_item(watch).await, None);
        }
    }

    #[tokio::test]
    async fn watch_batches_include_only_matching_events_and_can_resume() {
        let store = MemStore::new();
        let mut watch = store.watch(b"p/", 1).await.unwrap();
        let written = store
            .txn(
                vec![],
                vec![
                    put_op(b"p/a", b"", None),
                    put_op(b"other", b"", None),
                    put_op(b"p/b", b"", None),
                ],
                vec![],
            )
            .await
            .unwrap()
            .revision;
        let batch = next_batch(&mut watch).await;
        assert_eq!(batch.revision, written);
        assert!(
            matches!(batch.events.as_slice(), [WatchEvent::Put(a), WatchEvent::Put(b)]
            if a.key == b"p/a" && b.key == b"p/b")
        );
        drop(watch);
        let later = store.put(b"p/c".to_vec(), vec![], None).await.unwrap();
        let mut resumed = store.watch(b"p/", batch.revision + 1).await.unwrap();
        assert_eq!(next_batch(&mut resumed).await.revision, later);
        assert!(resumed.next().now_or_never().is_none());
    }

    #[tokio::test]
    async fn live_write_wakes_a_pending_watch() {
        let store = MemStore::new();
        let mut watch = store.watch(b"p/", 1).await.unwrap();
        let (waiting, reader_ready) = tokio::sync::oneshot::channel();
        let reader = tokio::spawn(async move {
            let mut next = std::pin::pin!(watch.next());
            assert!(futures::poll!(&mut next).is_pending());
            waiting.send(()).unwrap();
            next.await
        });
        reader_ready.await.unwrap();
        let revision = store.put(b"p/a".to_vec(), vec![], None).await.unwrap();
        let batch = timeout(Duration::from_secs(5), reader)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(batch.revision, revision);
    }

    #[tokio::test]
    async fn empty_transaction_branches_preserve_revision() {
        let store = MemStore::new();
        let revision = store.put(b"seed".to_vec(), vec![], None).await.unwrap();
        let write = vec![put_op(b"a", b"", None)];
        let empty_success = store.txn(vec![], vec![], write.clone()).await.unwrap();
        let empty_failure = store
            .txn(vec![Compare::Exists(b"a".to_vec())], write, vec![])
            .await
            .unwrap();
        assert!(empty_success.succeeded);
        assert!(!empty_failure.succeeded);
        assert_eq!(empty_success.revision, revision);
        assert_eq!(empty_failure.revision, revision);
        assert_eq!(store.get(b"a").await.unwrap(), None);
    }

    #[tokio::test]
    async fn absent_deletes_return_current_revision() {
        let store = MemStore::new();
        let revision = store.put(b"seed".to_vec(), vec![], None).await.unwrap();
        let mut watch = store.watch(b"", revision + 1).await.unwrap();
        assert_eq!(store.delete(b"absent".to_vec()).await.unwrap(), revision);
        let txn = store
            .txn(
                vec![],
                vec![Op::DeletePrefix {
                    prefix: b"absent/".to_vec(),
                }],
                vec![],
            )
            .await
            .unwrap();
        assert_eq!(txn.revision, revision);
        assert!(watch.next().now_or_never().is_none());
    }

    #[tokio::test]
    async fn unattached_lease_expiry_preserves_revision() {
        let clock = ManualClock::new();
        let store = MemStore::with_clock(clock.clone());
        let revision = store.put(b"seed".to_vec(), vec![], None).await.unwrap();
        let lease = store.lease_grant(1).await.unwrap();
        clock.advance(Duration::from_secs(1));
        store.tick();
        assert_eq!(
            store.lease_keepalive(lease).await,
            Err(MetaError::LeaseNotFound(lease))
        );
        assert_eq!(store.range(b"", 10).await.unwrap().1, revision);
    }

    #[tokio::test]
    async fn absent_key_has_zero_mod_revision_and_no_value() {
        let store = MemStore::new();
        let key = b"absent".to_vec();
        let zero = store
            .txn(vec![Compare::ModRevision(key.clone(), 0)], vec![], vec![])
            .await
            .unwrap();
        let empty = store
            .txn(vec![Compare::Value(key.clone(), vec![])], vec![], vec![])
            .await
            .unwrap();
        assert!(zero.succeeded);
        assert!(!empty.succeeded);
        store.put(key.clone(), vec![], None).await.unwrap();
        let present = store
            .txn(vec![Compare::Value(key, vec![])], vec![], vec![])
            .await
            .unwrap();
        assert!(present.succeeded);
    }

    #[tokio::test]
    async fn too_large_value_rejected() {
        let store = MemStore::new();
        store
            .put(vec![0; 4096], vec![0; 1024 * 1024], None)
            .await
            .unwrap();
        assert_eq!(
            store
                .put(b"a".to_vec(), vec![0; 1024 * 1024 + 1], None)
                .await,
            Err(MetaError::TooLarge)
        );
        assert_eq!(store.get(&[0; 4097]).await, Err(MetaError::TooLarge));
    }

    #[tokio::test]
    async fn lease_ttl_out_of_range_rejected() {
        let store = MemStore::new();
        for ttl in [0, 3601, u32::MAX] {
            assert!(matches!(
                store.lease_grant(ttl).await,
                Err(MetaError::InvalidArgument(_))
            ));
        }
        assert!(store.lease_grant(1).await.is_ok());
        assert!(store.lease_grant(3600).await.is_ok());
    }

    #[tokio::test]
    async fn empty_key_rejected() {
        let store = MemStore::new();
        assert!(matches!(
            store.get(b"").await,
            Err(MetaError::InvalidArgument(_))
        ));
        assert!(matches!(
            store.put(vec![], vec![], None).await,
            Err(MetaError::InvalidArgument(_))
        ));
        assert!(matches!(
            store.delete(vec![]).await,
            Err(MetaError::InvalidArgument(_))
        ));
        assert!(matches!(
            store
                .txn(vec![Compare::Missing(vec![])], vec![], vec![])
                .await,
            Err(MetaError::InvalidArgument(_))
        ));
    }

    #[tokio::test]
    async fn delete_prefix_single_revision() {
        let store = MemStore::new();
        for key in [b"p/b", b"p/a", b"q/a"] {
            store.put(key.to_vec(), vec![], None).await.unwrap();
        }
        let previous = store.range(b"", 3).await.unwrap().1;
        let mut watch = store.watch(b"", previous + 1).await.unwrap();
        let result = store
            .txn(
                vec![],
                vec![Op::DeletePrefix {
                    prefix: b"p/".to_vec(),
                }],
                vec![],
            )
            .await
            .unwrap();
        assert_eq!(result.revision, previous + 1);
        assert_eq!(
            store.range(b"p/", 3).await.unwrap(),
            (vec![], result.revision)
        );
        assert!(store.get(b"q/a").await.unwrap().is_some());
        let batch = WatchBatch {
            revision: result.revision,
            events: [b"p/a", b"p/b"]
                .map(|key| WatchEvent::Delete {
                    key: key.to_vec(),
                    mod_revision: result.revision,
                })
                .to_vec(),
        };
        assert_eq!(next_batch(&mut watch).await, batch);
        assert!(watch.next().now_or_never().is_none());
        let mut replay = store.watch(b"p/", result.revision).await.unwrap();
        assert_eq!(next_batch(&mut replay).await, batch);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn watch_no_gap_between_replay_and_live() {
        let store = Arc::new(MemStore::new());
        let first = store.put(b"p/seed".to_vec(), vec![], None).await.unwrap();
        let start = Arc::new(Barrier::new(2));
        let writer = tokio::spawn({
            let store = Arc::clone(&store);
            let start = Arc::clone(&start);
            async move {
                start.wait().await;
                for n in 0..64 {
                    store.put(b"p/key".to_vec(), vec![n], None).await.unwrap();
                    tokio::task::yield_now().await;
                }
            }
        });

        start.wait().await;
        let mut watch = store.watch(b"p/", first).await.unwrap();
        writer.await.unwrap();
        let last = store.put(b"p/end".to_vec(), vec![], None).await.unwrap();
        for revision in first..=last {
            assert!(
                matches!(next_event(&mut watch).await, WatchEvent::Put(entry)
                if entry.mod_revision == revision)
            );
        }
        assert!(watch.next().now_or_never().is_none());
    }

    #[tokio::test]
    async fn rejected_transaction_leaves_no_partial_write() {
        let store = MemStore::new();
        let previous = store.range(b"", 10).await.unwrap().1;
        let mut watch = store.watch(b"", previous + 1).await.unwrap();
        let ops = vec![
            put_op(b"a", b"first", None),
            put_op(b"b", b"second", Some(99)),
        ];
        assert_eq!(
            store.txn(vec![], ops, vec![]).await,
            Err(MetaError::LeaseNotFound(99))
        );
        assert_eq!(store.range(b"", 10).await.unwrap(), (vec![], previous));
        assert!(watch.next().now_or_never().is_none());
    }

    #[tokio::test]
    async fn keepalive_renews_lease_and_expiry_precedes_compares() {
        let clock = ManualClock::new();
        let store = MemStore::with_clock(clock.clone());
        let lease = store.lease_grant(2).await.unwrap();
        store.put(b"a".to_vec(), vec![], Some(lease)).await.unwrap();
        clock.advance(Duration::from_secs(1));
        assert_eq!(store.lease_keepalive(lease).await.unwrap(), 2);
        clock.advance(Duration::from_secs(1));
        assert!(store.get(b"a").await.unwrap().is_some());
        clock.advance(Duration::from_secs(1));
        let txn = store
            .txn(vec![Compare::Exists(b"a".to_vec())], vec![], vec![])
            .await
            .unwrap();
        assert!(!txn.succeeded);
    }

    #[tokio::test]
    async fn conditional_keepalive_does_not_extend_a_lease_on_comparison_failure() {
        let clock = ManualClock::new();
        let store = MemStore::with_clock(clock.clone());
        let lease = store.lease_grant(5).await.unwrap();
        let key = b"generation".to_vec();
        store.put(key.clone(), vec![1], None).await.unwrap();
        store
            .put(b"alive".to_vec(), vec![], Some(lease))
            .await
            .unwrap();

        clock.advance(Duration::from_secs(1));
        let current = Compare::Value(key.clone(), vec![1]);
        assert_eq!(
            store
                .lease_keepalive_if(lease, current.clone())
                .await
                .unwrap(),
            Some(5)
        );
        store.put(key, vec![2], None).await.unwrap();

        clock.advance(Duration::from_secs(4));
        assert!(store.get(b"alive").await.unwrap().is_some());
        assert_eq!(
            store
                .lease_keepalive_if(lease, current.clone())
                .await
                .unwrap(),
            None
        );
        clock.advance(Duration::from_secs(1));
        assert!(store.get(b"alive").await.unwrap().is_none());
        assert_eq!(
            store.lease_keepalive_if(lease, current).await.unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn revoke_only_deletes_keys_still_attached() {
        let store = MemStore::new();
        let first = store.lease_grant(10).await.unwrap();
        let second = store.lease_grant(10).await.unwrap();
        for key in [b"a", b"b", b"c"] {
            store.put(key.to_vec(), vec![], Some(first)).await.unwrap();
        }
        store
            .put(b"a".to_vec(), vec![], Some(second))
            .await
            .unwrap();
        store.put(b"b".to_vec(), vec![], None).await.unwrap();
        store.lease_revoke(first).await.unwrap();
        assert_eq!(store.get(b"a").await.unwrap().unwrap().lease, Some(second));
        assert_eq!(store.get(b"b").await.unwrap().unwrap().lease, None);
        assert_eq!(store.get(b"c").await.unwrap(), None);
        assert_eq!(
            store.lease_revoke(first).await,
            Err(MetaError::LeaseNotFound(first))
        );
    }

    #[tokio::test]
    async fn watch_from_future_revision_filters_live_events() {
        let store = MemStore::new();
        let previous = store.range(b"", 10).await.unwrap().1;
        let from = previous + 2;
        let mut watch = store.watch(b"", from).await.unwrap();
        store.put(b"early".to_vec(), vec![], None).await.unwrap();
        assert_eq!(
            store.put(b"on-time".to_vec(), vec![], None).await.unwrap(),
            from
        );
        assert!(
            matches!(next_event(&mut watch).await, WatchEvent::Put(entry)
            if entry.key == b"on-time" && entry.mod_revision == from)
        );
        assert!(watch.next().now_or_never().is_none());
    }
}
