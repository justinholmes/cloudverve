use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    mem::{self, size_of},
    ops::Bound::{Included, Unbounded},
    sync::{Arc, Mutex, PoisonError},
    task::Poll,
    time::{Duration, Instant},
};

use async_trait::async_trait;
use futures::{stream, StreamExt};
use tokio::sync::watch;

use crate::{
    Compare, KeyValue, LeaseId, MetaError, MetaStore, Op, Revision, TxnResult, WatchBatch,
    WatchEvent, WatchStream,
};

const MAX_KEY_BYTES: usize = 4096;
const MAX_VALUE_BYTES: usize = 1024 * 1024;

/// A monotonic time source for evaluating lease deadlines.
pub trait Clock: Send + Sync {
    /// Returns the current monotonic instant.
    fn now(&self) -> Instant;
}

impl<C: Clock + ?Sized> Clock for Arc<C> {
    fn now(&self) -> Instant {
        (**self).now()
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
    now: Arc<Mutex<Instant>>,
}

impl ManualClock {
    /// Starts a manual clock at the current system instant.
    pub fn new() -> Self {
        Self {
            now: Arc::new(Mutex::new(Instant::now())),
        }
    }

    /// Moves the clock forward by the supplied duration.
    pub fn advance(&self, duration: Duration) {
        *self.now.lock().expect("manual clock poisoned") += duration;
    }
}

impl Default for ManualClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Instant {
        *self.now.lock().expect("manual clock poisoned")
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
            watch_buffer_bytes: 16 * 1024 * 1024,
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
        self.with_state(|state, _| state.compact(floor));
    }

    fn with_state<T>(&self, op: impl FnOnce(&mut State, Instant) -> T) -> T {
        let (result, notifications) = {
            let mut state = self.state.lock().expect("metadata store poisoned");
            let now = self.clock.now();
            state.expire(now);
            let result = op(&mut state, now);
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
    leases: BTreeMap<LeaseId, Lease>,
    next_lease: LeaseId,
    revision: Revision,
    floor: Revision,
    history: BTreeMap<Revision, Vec<WatchEvent>>,
    watchers: BTreeMap<u64, Watcher>,
    next_watch: u64,
    notifications: Vec<watch::Sender<()>>,
    closed: bool,
}

struct Lease {
    ttl_s: u32,
    deadline: Instant,
}

struct Watcher {
    prefix: Vec<u8>,
    next: Revision,
    replay_through: Revision,
    pending_bytes: usize,
    overflowed: bool,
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
    fn compact(&mut self, floor: Revision) {
        let floor = floor.min(self.revision);
        if floor <= self.floor {
            return;
        }
        self.floor = floor;
        while self
            .history
            .first_key_value()
            .is_some_and(|(&revision, _)| revision < floor)
        {
            self.history.pop_first();
        }
        for watcher in self.watchers.values() {
            if watcher.next < floor {
                self.notifications.push(watcher.changed.clone());
            }
        }
    }

    fn publish(&mut self, revision: Revision, events: Vec<WatchEvent>) -> Revision {
        if events.is_empty() {
            return self.revision;
        }
        self.revision = revision;
        let retained = self.options.history_revisions.max(1);
        if revision > retained {
            self.compact(revision - retained + 1);
        }

        // The live backlog is charged to each watcher, while shared history owns the events.
        for watcher in self.watchers.values_mut() {
            if watcher.overflowed || watcher.next < self.floor || watcher.next > revision {
                continue;
            }
            let matching = matching_events(&events, &watcher.prefix);
            let (_, bytes) = batch_size(matching);
            if bytes == 0 {
                if watcher.next == revision {
                    watcher.next += 1;
                }
                continue;
            }
            watcher.pending_bytes = watcher.pending_bytes.saturating_add(bytes);
            watcher.overflowed = watcher.pending_bytes > self.options.watch_buffer_bytes;
            self.notifications.push(watcher.changed.clone());
        }
        self.history.insert(revision, events);
        revision
    }

    fn read_watch(&mut self, id: u64) -> Poll<Result<WatchBatch, MetaError>> {
        let watcher = self.watchers.get_mut(&id).expect("watch registered");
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
            .leases
            .iter()
            .filter_map(|(&id, lease)| (lease.deadline <= now).then_some(id))
            .collect::<BTreeSet<_>>();
        if !expired.is_empty() {
            self.remove_leases(&expired);
        }
    }

    fn remove_leases(&mut self, ids: &BTreeSet<LeaseId>) {
        for id in ids {
            self.leases.remove(id);
        }

        let revision = self.revision + 1;
        let mut events = Vec::new();
        self.entries.retain(|key, entry| {
            if entry.lease.is_some_and(|id| ids.contains(&id)) {
                events.push(WatchEvent::Delete {
                    key: key.clone(),
                    mod_revision: revision,
                });
                false
            } else {
                true
            }
        });
        self.publish(revision, events);
    }

    fn prefix_entries<'a>(&'a self, prefix: &'a [u8]) -> impl Iterator<Item = &'a KeyValue> {
        self.entries
            .range::<[u8], _>((Included(prefix), Unbounded))
            .map(|(_, entry)| entry)
            .take_while(move |entry| entry.key.starts_with(prefix))
    }

    fn matches(&self, compare: &Compare) -> bool {
        match compare {
            Compare::Exists(key) => self.entries.contains_key(key),
            Compare::Missing(key) => !self.entries.contains_key(key),
            Compare::ModRevision(key, revision) => {
                self.entries.get(key).map_or(0, |entry| entry.mod_revision) == *revision
            }
            Compare::Value(key, value) => self
                .entries
                .get(key)
                .is_some_and(|entry| entry.value == *value),
        }
    }

    fn apply(&mut self, ops: Vec<Op>) -> Result<Revision, MetaError> {
        for op in &ops {
            if let Op::Put {
                lease: Some(id), ..
            } = op
            {
                if !self.leases.contains_key(id) {
                    return Err(MetaError::LeaseNotFound(*id));
                }
            }
        }

        let revision = self.revision + 1;
        let mut events = Vec::new();
        for op in ops {
            match op {
                Op::Put { key, value, lease } => {
                    let (create_revision, version) =
                        self.entries.get(&key).map_or((revision, 1), |entry| {
                            (entry.create_revision, entry.version + 1)
                        });
                    let entry = KeyValue {
                        key: key.clone(),
                        value,
                        create_revision,
                        mod_revision: revision,
                        version,
                        lease,
                    };
                    events.push(WatchEvent::Put(entry.clone()));
                    self.entries.insert(key, entry);
                }
                Op::Delete { key } => events.extend(self.delete(&key, revision)),
                Op::DeletePrefix { prefix } => {
                    let keys: Vec<_> = self
                        .prefix_entries(&prefix)
                        .map(|entry| entry.key.clone())
                        .collect();
                    for key in keys {
                        events.extend(self.delete(&key, revision));
                    }
                }
            }
        }
        Ok(self.publish(revision, events))
    }

    fn delete(&mut self, key: &[u8], revision: Revision) -> Option<WatchEvent> {
        self.entries
            .remove_entry(key)
            .map(|(key, _)| WatchEvent::Delete {
                key,
                mod_revision: revision,
            })
    }
}

fn matching_events<'a>(
    events: &'a [WatchEvent],
    prefix: &'a [u8],
) -> impl Iterator<Item = &'a WatchEvent> + Clone {
    events
        .iter()
        .filter(move |event| event_key(event).starts_with(prefix))
}

fn batch_size<'a>(events: impl Iterator<Item = &'a WatchEvent>) -> (usize, usize) {
    let mut count = 0;
    let mut bytes = size_of::<WatchBatch>();
    for event in events {
        count += 1;
        let value_bytes = match event {
            WatchEvent::Put(entry) => entry.value.len(),
            WatchEvent::Delete { .. } => 0,
        };
        bytes =
            bytes.saturating_add(size_of::<WatchEvent>() + event_key(event).len() + value_bytes);
    }
    if count == 0 {
        return (0, 0);
    }
    (count, bytes)
}

fn event_key(event: &WatchEvent) -> &[u8] {
    match event {
        WatchEvent::Put(entry) => &entry.key,
        WatchEvent::Delete { key, .. } => key,
    }
}

fn validate_prefix(prefix: &[u8]) -> Result<(), MetaError> {
    if prefix.len() > MAX_KEY_BYTES {
        return Err(MetaError::TooLarge);
    }
    Ok(())
}

fn validate_key(key: &[u8]) -> Result<(), MetaError> {
    if key.is_empty() {
        return Err(MetaError::InvalidArgument(
            "key must contain at least one byte".into(),
        ));
    }
    validate_prefix(key)
}

fn validate_value(value: &[u8]) -> Result<(), MetaError> {
    if value.len() > MAX_VALUE_BYTES {
        return Err(MetaError::TooLarge);
    }
    Ok(())
}

fn validate_compare(compare: &Compare) -> Result<(), MetaError> {
    match compare {
        Compare::Exists(key) | Compare::Missing(key) | Compare::ModRevision(key, _) => {
            validate_key(key)
        }
        Compare::Value(key, value) => {
            validate_key(key)?;
            validate_value(value)
        }
    }
}

fn validate_op(op: &Op) -> Result<(), MetaError> {
    match op {
        Op::Put { key, value, .. } => {
            validate_key(key)?;
            validate_value(value)
        }
        Op::Delete { key } => validate_key(key),
        Op::DeletePrefix { prefix } => validate_prefix(prefix),
    }
}

#[async_trait]
impl MetaStore for MemStore {
    async fn get(&self, key: &[u8]) -> Result<Option<KeyValue>, MetaError> {
        self.with_state(|state, _| {
            validate_key(key)?;
            Ok(state.entries.get(key).cloned())
        })
    }

    async fn range(
        &self,
        prefix: &[u8],
        limit: usize,
    ) -> Result<(Vec<KeyValue>, Revision), MetaError> {
        self.with_state(|state, _| {
            validate_prefix(prefix)?;
            Ok((
                state.prefix_entries(prefix).take(limit).cloned().collect(),
                state.revision,
            ))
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
            compares.iter().try_for_each(validate_compare)?;
            success.iter().chain(&failure).try_for_each(validate_op)?;
            let succeeded = compares.iter().all(|compare| state.matches(compare));
            let revision = state.apply(if succeeded { success } else { failure })?;
            Ok(TxnResult {
                succeeded,
                revision,
            })
        })
    }

    async fn lease_grant(&self, ttl_s: u32) -> Result<LeaseId, MetaError> {
        self.with_state(|state, now| {
            if !(1..=3600).contains(&ttl_s) {
                return Err(MetaError::InvalidArgument(
                    "lease TTL must be within 1..=3600 seconds".into(),
                ));
            }
            state.next_lease += 1;
            let id = state.next_lease;
            state.leases.insert(
                id,
                Lease {
                    ttl_s,
                    deadline: now + Duration::from_secs(ttl_s.into()),
                },
            );
            Ok(id)
        })
    }

    async fn lease_keepalive(&self, id: LeaseId) -> Result<u32, MetaError> {
        self.with_state(|state, now| {
            let lease = state
                .leases
                .get_mut(&id)
                .ok_or(MetaError::LeaseNotFound(id))?;
            lease.deadline = now + Duration::from_secs(lease.ttl_s.into());
            Ok(lease.ttl_s)
        })
    }

    async fn lease_revoke(&self, id: LeaseId) -> Result<(), MetaError> {
        self.with_state(|state, _| {
            if !state.leases.contains_key(&id) {
                return Err(MetaError::LeaseNotFound(id));
            }
            state.remove_leases(&BTreeSet::from([id]));
            Ok(())
        })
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
                    prefix: prefix.to_vec(),
                    next: from.max(1),
                    replay_through: state.revision,
                    pending_bytes: 0,
                    overflowed: false,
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
