use crate::{Revision, WatchBatch, WatchEvent};

pub(crate) const DEFAULT_WATCH_BUFFER_BYTES: usize = 16 * 1024 * 1024;

/// The oldest inclusive revision to retain once the history window overflows.
pub(crate) fn retention_floor(revision: Revision, history_revisions: u64) -> Option<Revision> {
    let retained = history_revisions.max(1);
    (revision > retained).then(|| revision - retained + 1)
}

pub(crate) struct WatchCursor {
    pub(crate) prefix: Vec<u8>,
    pub(crate) next: Revision,
    pub(crate) replay_through: Revision,
    pub(crate) pending_bytes: usize,
    pub(crate) overflowed: bool,
}

impl WatchCursor {
    pub(crate) fn new(prefix: &[u8], from: Revision, replay_through: Revision) -> Self {
        Self {
            prefix: prefix.to_vec(),
            next: from.max(1),
            replay_through,
            pending_bytes: 0,
            overflowed: false,
        }
    }

    pub(crate) fn observe(
        &mut self,
        revision: Revision,
        events: &[WatchEvent],
        limit: usize,
    ) -> bool {
        if self.overflowed || self.next > revision {
            return false;
        }
        let (_, bytes) = batch_size(matching_events(events, &self.prefix));
        self.observe_size(revision, bytes, limit)
    }

    pub(crate) fn observe_size(&mut self, revision: Revision, bytes: usize, limit: usize) -> bool {
        if self.overflowed || self.next > revision {
            return false;
        }
        if bytes == 0 {
            if self.next == revision {
                self.next = revision + 1;
            }
            return false;
        }
        self.pending_bytes = self.pending_bytes.saturating_add(bytes);
        self.overflowed = self.pending_bytes > limit;
        true
    }
}

pub(crate) fn matching_events<'a>(
    events: &'a [WatchEvent],
    prefix: &'a [u8],
) -> impl Iterator<Item = &'a WatchEvent> + Clone {
    events
        .iter()
        .filter(move |event| event_key(event).starts_with(prefix))
}

pub(crate) fn batch_size<'a>(events: impl Iterator<Item = &'a WatchEvent>) -> (usize, usize) {
    let mut count = 0;
    let mut bytes = size_of::<WatchBatch>();
    for event in events {
        count += 1;
        bytes = bytes.saturating_add(event_size(event));
    }
    (count, if count == 0 { 0 } else { bytes })
}

pub(crate) fn event_key(event: &WatchEvent) -> &[u8] {
    match event {
        WatchEvent::Put(entry) => &entry.key,
        WatchEvent::Delete { key, .. } => key,
    }
}

pub(crate) fn event_size(event: &WatchEvent) -> usize {
    let value_bytes = match event {
        WatchEvent::Put(entry) => entry.value.len(),
        WatchEvent::Delete { .. } => 0,
    };
    size_of::<WatchEvent>() + event_key(event).len() + value_bytes
}
