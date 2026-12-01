use std::{
    collections::BTreeMap,
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, MutexGuard, PoisonError,
    },
    time::Duration,
};

use futures::{stream, StreamExt};
use openraft::async_runtime::watch::WatchReceiver;
use tokio::{
    runtime::Handle,
    sync::{mpsc, oneshot, watch, RwLock},
    time::{timeout, Instant},
};

use crate::{
    apply::validate_prefix,
    watch::{event_key, event_size, retention_floor, WatchCursor, DEFAULT_WATCH_BUFFER_BYTES},
    MetaConfig, MetaError, Revision, WatchBatch, WatchEvent, WatchStream,
};

use super::{
    blocking,
    node::{self, MetaRaft},
    state_machine::RedbStateMachine,
    Command,
};

pub(super) async fn compact_history(
    raft: &MetaRaft,
    machine: &RedbStateMachine,
    protocol: &RwLock<()>,
    config: &MetaConfig,
) {
    let interval = Duration::from_millis(config.watch_compaction_interval_ms);
    let rpc_timeout = Duration::from_millis(config.rpc_timeout_ms);
    let mut metrics = raft.metrics();
    let node_id = *raft.node_id();
    loop {
        let leader = {
            let current = metrics.borrow_and_update();
            node::applied_leader(&current).filter(|_| current.current_leader == Some(node_id))
        };
        let Some(leader) = leader else {
            if metrics.changed().await.is_err() {
                return;
            }
            continue;
        };

        // Wait a full interval under the same leadership, even for the first attempt.
        let changed = metrics.wait_until(|current| {
            current.current_leader != Some(node_id) || node::applied_leader(current) != Some(leader)
        });
        match timeout(interval, changed).await {
            Ok(Ok(_)) => continue,
            Ok(Err(_)) => return,
            Err(_) => {}
        }

        let local = machine.clone();
        let Ok((floor, revision)) = blocking(move || local.watch_bounds()).await else {
            continue;
        };
        if let Some(target) = retention_floor(revision, config.watch_history).filter(|&r| r > floor)
        {
            // Keep the same term through submission, including time spent reading redb.
            let _ =
                node::write_as_leader(raft, protocol, leader, Instant::now() + rpc_timeout, || {
                    Ok(Command::Compact { floor: target })
                })
                .await;
        }
    }
}

/// Keep storage access on the node's runtime, including while the caller holds an idle stream.
pub(super) async fn on_runtime(
    runtime: &Handle,
    machine: &RedbStateMachine,
    prefix: &[u8],
    from: Revision,
) -> Result<WatchStream, MetaError> {
    let (ready, started) = oneshot::channel();
    let (request, mut requests) = mpsc::channel::<oneshot::Sender<_>>(1);
    let machine = machine.clone();
    let prefix = prefix.to_vec();
    runtime.spawn(async move {
        let mut watch = match machine.watch(&prefix, from).await {
            Ok(watch) => watch,
            Err(error) => {
                let _ = ready.send(Err(error));
                return;
            }
        };
        drop(machine);
        if ready.send(Ok(())).is_err() {
            return;
        }
        // Advance the cursor only when the caller polls for the next batch. An idle
        // watch must still report compaction of revisions it has yet to read.
        while let Some(mut reply) = requests.recv().await {
            let item = tokio::select! {
                _ = reply.closed() => return,
                item = watch.next() => item,
            };
            let Some(item) = item else { return };
            let finished = item.is_err();
            if reply.send(item).is_err() || finished {
                return;
            }
        }
    });
    started.await.map_err(super::network::unavailable)??;
    let batches = stream::unfold(Some(request), |request| async {
        let request = request?;
        let (reply, item) = oneshot::channel();
        let _ = request.send(reply).await;
        let item = item
            .await
            .unwrap_or_else(|_| Err(MetaError::Unavailable("store closed".into())));
        let request = item.is_ok().then_some(request);
        Some((item, request))
    });
    Ok(Box::pin(batches.fuse()))
}

pub(super) struct Watches {
    subscriptions: Mutex<Subscriptions>,
    changed: watch::Sender<()>,
    closed: AtomicBool,
}

impl Default for Watches {
    fn default() -> Self {
        Self {
            subscriptions: Mutex::default(),
            changed: watch::channel(()).0,
            closed: AtomicBool::new(false),
        }
    }
}

#[derive(Default)]
pub(super) struct Subscriptions {
    next_id: u64,
    cursors: BTreeMap<u64, WatchCursor>,
}

impl Subscriptions {
    pub(super) fn is_empty(&self) -> bool {
        self.cursors.is_empty()
    }

    pub(super) fn observe(&mut self, batches: &[WatchBatch], previous: Revision) {
        for batch in batches.iter().filter(|batch| batch.revision > previous) {
            for cursor in self.cursors.values_mut() {
                cursor.observe(batch.revision, &batch.events, DEFAULT_WATCH_BUFFER_BYTES);
            }
        }
    }
    pub(super) fn observe_rows(
        &mut self,
        rows: impl Iterator<Item = io::Result<(Revision, WatchEvent)>>,
    ) -> io::Result<()> {
        let mut sizes = vec![0; self.cursors.len()];
        let mut current = None;
        for row in rows {
            let (revision, event) = row?;
            if let Some(previous) = current.filter(|&previous| previous != revision) {
                self.observe_sizes(previous, &mut sizes);
            }
            current = Some(revision);
            let key = event_key(&event);
            for (cursor, bytes) in self.cursors.values().zip(&mut sizes) {
                if key.starts_with(&cursor.prefix) {
                    if *bytes == 0 {
                        *bytes = size_of::<WatchBatch>();
                    }
                    *bytes = bytes.saturating_add(event_size(&event));
                }
            }
        }
        if let Some(revision) = current {
            self.observe_sizes(revision, &mut sizes);
        }
        Ok(())
    }

    fn observe_sizes(&mut self, revision: Revision, sizes: &mut [usize]) {
        for (cursor, size) in self.cursors.values_mut().zip(sizes) {
            cursor.observe_size(revision, std::mem::take(size), DEFAULT_WATCH_BUFFER_BYTES);
        }
    }
}

impl Watches {
    pub(super) fn lock(&self) -> MutexGuard<'_, Subscriptions> {
        self.subscriptions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn notify(&self) {
        self.changed.send_replace(());
    }

    pub(super) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.notify();
    }

    pub(super) async fn subscribe(
        machine: &RedbStateMachine,
        watches: &Arc<Self>,
        prefix: &[u8],
        from: Revision,
    ) -> Result<WatchStream, MetaError> {
        validate_prefix(prefix)?;
        let prefix = prefix.to_vec();
        let changed = watches.changed.subscribe();
        let watches = Arc::clone(watches);
        let machine = machine.clone();
        let subscription = tokio::task::spawn_blocking(move || {
            let mut subscriptions = watches.lock();
            let revision = machine.watch_start(from)?;
            let id = subscriptions.next_id;
            subscriptions.next_id += 1;
            subscriptions
                .cursors
                .insert(id, WatchCursor::new(&prefix, from, revision));
            drop(subscriptions);
            Ok(Subscription {
                id,
                changed,
                watches,
                machine,
            })
        })
        .await
        .map_err(super::network::unavailable)??;

        let batches = stream::unfold(Some(subscription), |subscription| async {
            let mut subscription = subscription?;
            let batch = subscription.next().await;
            let subscription = batch.is_ok().then_some(subscription);
            Some((batch, subscription))
        });
        Ok(Box::pin(batches.fuse()))
    }
}

struct Subscription {
    id: u64,
    changed: watch::Receiver<()>,
    watches: Arc<Watches>,
    machine: RedbStateMachine,
}

impl Subscription {
    async fn next(&mut self) -> Result<WatchBatch, MetaError> {
        loop {
            let machine = self.machine.clone();
            let watches = Arc::clone(&self.watches);
            let id = self.id;
            if let Some(batch) = tokio::task::spawn_blocking(move || {
                let mut subscriptions = watches.lock();
                let closed = watches.closed.load(Ordering::Acquire);
                let Some(cursor) = subscriptions.cursors.get_mut(&id) else {
                    return Ok(None);
                };
                let batch = machine.watch_next(cursor)?;
                if batch.is_none() && closed {
                    return Err(MetaError::Unavailable("store closed".into()));
                }
                Ok(batch)
            })
            .await
            .map_err(super::network::unavailable)??
            {
                return Ok(batch);
            }
            self.changed
                .changed()
                .await
                .map_err(super::network::unavailable)?;
        }
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.watches.lock().cursors.remove(&self.id);
    }
}
