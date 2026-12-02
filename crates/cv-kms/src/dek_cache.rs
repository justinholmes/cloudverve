//! In-memory DEKs with fixed, monotonic deadlines.

use std::{
    collections::{BTreeSet, HashMap},
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};

use cv_meta::Clock;
use tokio::sync::Notify;

use crate::DekHandle;

pub const DEK_CACHE_TTL: Duration = Duration::from_secs(15 * 60);
const CAPACITY: usize = 4096;

pub(super) type Digest = [u8; 32];

#[derive(Default)]
struct State {
    entries: HashMap<Digest, Entry>,
    deadlines: BTreeSet<(Instant, Digest)>,
    reaping: bool,
}

struct Entry {
    binding: Digest,
    dek: DekHandle,
}

pub(super) struct DekCache {
    state: Mutex<State>,
    clock: Arc<dyn Clock>,
    wake: Arc<Notify>,
}

impl DekCache {
    pub fn new(clock: Arc<dyn Clock>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::default(),
            clock,
            wake: Arc::default(),
        })
    }

    pub fn get(&self, digest: Digest, binding: Digest) -> Option<DekHandle> {
        let mut state = self.state.lock().expect("DEK cache lock");
        state.expire(self.clock.now());
        state
            .entries
            .get(&digest)
            .filter(|entry| entry.binding == binding)
            .map(|entry| entry.dek.clone())
    }

    pub fn insert(
        self: &Arc<Self>,
        digest: Digest,
        binding: Digest,
        dek: DekHandle,
        started: Instant,
    ) {
        let mut state = self.state.lock().expect("DEK cache lock");
        let now = self.clock.now();
        state.expire(now);
        let deadline = started + DEK_CACHE_TTL;
        if deadline <= now || state.entries.len() >= CAPACITY || state.entries.contains_key(&digest)
        {
            return;
        }
        state.entries.insert(digest, Entry { binding, dek });
        state.deadlines.insert((deadline, digest));
        if state.reaping {
            if state.deadlines.first() == Some(&(deadline, digest)) {
                self.wake.notify_one();
            }
        } else {
            state.reaping = true;
            tokio::spawn(Self::reap(Arc::downgrade(self), self.wake.clone()));
        }
    }

    async fn reap(cache: Weak<Self>, wake: Arc<Notify>) {
        while let Some(cache) = cache.upgrade() {
            let delay = {
                let mut state = cache.state.lock().expect("DEK cache lock");
                let now = cache.clock.now();
                state.expire(now);
                let Some(&(deadline, _)) = state.deadlines.first() else {
                    state.reaping = false;
                    return;
                };
                deadline.saturating_duration_since(now)
            };
            drop(cache);
            let _ = tokio::time::timeout(delay, wake.notified()).await;
        }
    }
}

impl State {
    fn expire(&mut self, now: Instant) {
        while let Some(&(deadline, digest)) = self.deadlines.first() {
            if deadline > now {
                break;
            }
            self.deadlines.pop_first();
            self.entries.remove(&digest);
        }
    }
}

impl Drop for DekCache {
    fn drop(&mut self) {
        self.wake.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use cv_meta::ManualClock;
    use zeroize::Zeroizing;

    use super::*;

    #[tokio::test]
    async fn dek_zeroized_on_evict() {
        let clock = Arc::new(ManualClock::new());
        let cache = DekCache::new(clock.clone());
        let zeroized = Arc::new(AtomicBool::new(false));
        let dek = DekHandle::with_drop_hook(Zeroizing::new([7; 32]), zeroized.clone());
        cache.insert([0; 32], [1; 32], dek, clock.now());
        clock.advance(DEK_CACHE_TTL - Duration::from_secs(1));
        assert!(cache.get([0; 32], [1; 32]).is_some());
        assert!(!zeroized.load(Ordering::SeqCst));
        clock.advance(Duration::from_secs(1));
        assert!(cache.get([0; 32], [1; 32]).is_none());
        assert!(zeroized.load(Ordering::SeqCst));
    }
}
