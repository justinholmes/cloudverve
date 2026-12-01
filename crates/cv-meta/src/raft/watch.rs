use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use futures::{stream, StreamExt};
use tokio::sync::watch;

use crate::{
    apply::validate_prefix,
    watch::{WatchCursor, DEFAULT_WATCH_BUFFER_BYTES},
    MetaError, Revision, WatchBatch, WatchStream,
};

use super::state_machine::RedbStateMachine;

pub(super) struct Watches {
    subscriptions: Mutex<Subscriptions>,
    changed: watch::Sender<()>,
}

impl Default for Watches {
    fn default() -> Self {
        Self {
            subscriptions: Mutex::default(),
            changed: watch::channel(()).0,
        }
    }
}

#[derive(Default)]
pub(super) struct Subscriptions {
    next_id: u64,
    cursors: BTreeMap<u64, WatchCursor>,
    closed: bool,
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
        self.lock().closed = true;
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
                let closed = subscriptions.closed;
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
