use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fmt,
    ops::Bound::{Included, Unbounded},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use futures::{stream, StreamExt};
use tokio::sync::mpsc;
use tokio_stream::wrappers::UnboundedReceiverStream;

use crate::{
    Compare, KeyValue, LeaseId, MetaError, MetaStore, Op, Revision, TxnResult, WatchEvent,
    WatchStream,
};

const MAX_KEY_BYTES: usize = 4096;
const MAX_VALUE_BYTES: usize = 1024 * 1024;
const WATCH_HISTORY: Revision = 100_000;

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

/// A single-node, in-memory metadata store with revisioned watch history.
pub struct MemStore {
    clock: Box<dyn Clock>,
    state: Mutex<State>,
}

impl MemStore {
    /// Creates an empty store using the system clock.
    pub fn new() -> Self {
        Self::with_clock(SystemClock)
    }

    /// Creates an empty store using the supplied clock.
    pub fn with_clock(clock: impl Clock + 'static) -> Self {
        Self {
            clock: Box::new(clock),
            state: Mutex::new(State::default()),
        }
    }

    /// Applies leases due for expiry at the current clock instant.
    pub fn tick(&self) {
        self.with_state(|_, _| {});
    }

    /// Advances the watch floor and drops history strictly earlier than it.
    pub fn compact(&self, floor: Revision) {
        self.with_state(|state, _| state.compact(floor));
    }

    fn with_state<T>(&self, op: impl FnOnce(&mut State, Instant) -> T) -> T {
        let mut state = self.state.lock().expect("metadata store poisoned");
        let now = self.clock.now();
        state.expire(now);
        op(&mut state, now)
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
    entries: BTreeMap<Vec<u8>, KeyValue>,
    leases: BTreeMap<LeaseId, Lease>,
    next_lease: LeaseId,
    revision: Revision,
    floor: Revision,
    history: VecDeque<WatchEvent>,
    watchers: Vec<Watcher>,
}

struct Lease {
    ttl_s: u32,
    deadline: Instant,
}

struct Watcher {
    prefix: Vec<u8>,
    from: Revision,
    sender: mpsc::UnboundedSender<WatchEvent>,
}

impl State {
    fn compact(&mut self, floor: Revision) {
        self.floor = self.floor.max(floor);
        while self
            .history
            .front()
            .is_some_and(|event| event_revision(event) < self.floor)
        {
            self.history.pop_front();
        }
    }

    fn next_revision(&mut self) -> Revision {
        self.revision += 1;
        if self.revision > WATCH_HISTORY {
            self.compact(self.revision - WATCH_HISTORY + 1);
        }
        self.revision
    }

    fn publish(&mut self, events: Vec<WatchEvent>) {
        self.watchers.retain(|watcher| !watcher.sender.is_closed());
        for event in events {
            let revision = event_revision(&event);
            for watcher in &self.watchers {
                if revision >= watcher.from && event_key(&event).starts_with(&watcher.prefix) {
                    // A dropped receiver no longer needs its queued events.
                    let _ = watcher.sender.send(event.clone());
                }
            }
            if revision >= self.floor {
                self.history.push_back(event);
            }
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

        let revision = self.next_revision();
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
        self.publish(events);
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
            Compare::ModRevision(key, revision) => self
                .entries
                .get(key)
                .is_some_and(|entry| entry.mod_revision == *revision),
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

        let revision = self.next_revision();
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
        self.publish(events);
        Ok(revision)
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

fn event_revision(event: &WatchEvent) -> Revision {
    match event {
        WatchEvent::Put(entry) => entry.mod_revision,
        WatchEvent::Delete { mod_revision, .. } => *mod_revision,
    }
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
        self.with_state(|state, _| {
            validate_prefix(prefix)?;
            if from < state.floor {
                return Err(MetaError::Compacted { floor: state.floor });
            }

            // Snapshot and register under the same lock used by publishers.
            let replay: Vec<_> = state
                .history
                .iter()
                .filter(|event| {
                    event_revision(event) >= from && event_key(event).starts_with(prefix)
                })
                .cloned()
                .collect();
            // Queue live events during replay and let slow consumers catch up without dropping events.
            let (sender, receiver) = mpsc::unbounded_channel();
            state.watchers.retain(|watcher| !watcher.sender.is_closed());
            state.watchers.push(Watcher {
                prefix: prefix.to_vec(),
                from,
                sender,
            });
            let events = stream::iter(replay).chain(UnboundedReceiverStream::new(receiver));
            Ok(Box::pin(events.map(Ok)) as WatchStream)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use futures::{FutureExt, StreamExt};
    use tokio::{sync::Barrier, time::timeout};

    use crate::{
        Compare, ManualClock, MemStore, MetaError, MetaStore, Op, WatchEvent, WatchStream,
    };

    fn put_op(key: &[u8], value: &[u8], lease: Option<u64>) -> Op {
        Op::Put {
            key: key.to_vec(),
            value: value.to_vec(),
            lease,
        }
    }

    async fn next_event(watch: &mut WatchStream) -> WatchEvent {
        timeout(Duration::from_secs(5), watch.next())
            .await
            .expect("watch event timed out")
            .expect("watch closed")
            .expect("watch failed")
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
        for key in [b"a", b"b"] {
            assert_eq!(
                next_event(&mut watch).await,
                WatchEvent::Delete {
                    key: key.to_vec(),
                    mod_revision: last + 1,
                }
            );
        }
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
        let mut watch = store.watch(b"", listed_at).await.unwrap();
        let live = store.put(b"c".to_vec(), vec![], None).await.unwrap();
        for revision in [floor, live] {
            assert!(
                matches!(next_event(&mut watch).await, WatchEvent::Put(entry)
                if entry.mod_revision == revision)
            );
        }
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
        for key in [b"p/a", b"p/b"] {
            assert_eq!(
                next_event(&mut watch).await,
                WatchEvent::Delete {
                    key: key.to_vec(),
                    mod_revision: result.revision,
                }
            );
        }
        assert!(watch.next().now_or_never().is_none());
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
