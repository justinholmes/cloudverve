use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::{fnv1a, Backend, BackendState, MaglevTable, FNV_OFFSET_BASIS};

pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// A directional L4 flow identified by its five-tuple.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FlowKey {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub sport: u16,
    pub dport: u16,
    pub proto: u8,
}

impl FlowKey {
    /// FNV-1a 64 over the source address, destination address, source port,
    /// destination port, and protocol. Each address begins with a family byte
    /// (4 or 6), and addresses and ports use network byte order.
    pub fn hash(&self) -> u64 {
        fn hash_ip(hash: u64, address: IpAddr) -> u64 {
            match address {
                IpAddr::V4(ip) => fnv1a(fnv1a(hash, &[4]), &ip.octets()),
                IpAddr::V6(ip) => fnv1a(fnv1a(hash, &[6]), &ip.octets()),
            }
        }

        let hash = hash_ip(FNV_OFFSET_BASIS, self.src);
        let hash = hash_ip(hash, self.dst);
        let hash = fnv1a(hash, &self.sport.to_be_bytes());
        let hash = fnv1a(hash, &self.dport.to_be_bytes());
        fnv1a(hash, &[self.proto])
    }
}

type Activity = (Instant, u128);

struct Pin {
    id: Box<str>,
    index: usize,
    activity: Activity,
}

/// Tracks flow affinity until close, idle expiry, capacity eviction, or backend
/// failure. Timestamps earlier than the latest observed time are clamped to it.
pub struct FlowTable {
    idle_timeout: Duration,
    max_entries: usize,
    last_observed: Option<Instant>,
    flows: BTreeMap<FlowKey, Pin>,
    // The sequence orders activity when multiple packets share an instant.
    lru: BTreeMap<Activity, FlowKey>,
    sequence: u128,
}

impl FlowTable {
    pub fn new(idle_timeout: Duration, max_entries: usize) -> Self {
        Self {
            idle_timeout,
            max_entries,
            last_observed: None,
            flows: BTreeMap::new(),
            lru: BTreeMap::new(),
            sequence: 0,
        }
    }

    pub fn with_capacity(max_entries: usize) -> Self {
        Self::new(DEFAULT_IDLE_TIMEOUT, max_entries)
    }

    /// Returns the chosen ID from the current backend slice and records
    /// activity for the flow. Build the lookup table from the current backend
    /// configuration. A slot from a stale table is usable only if its backend
    /// is still present, active and has positive weight.
    ///
    /// With zero capacity the table selects backends without storing pins.
    pub fn assign<'a>(
        &mut self,
        key: FlowKey,
        now: Instant,
        table: &MaglevTable,
        backends: &'a [Backend],
    ) -> Option<&'a str> {
        let now = self.observe_time(now);
        self.expire_at(now);

        if let Some(pin) = self.take_pin(&key) {
            if let Some((index, backend)) = find_backend(backends, pin.index, &pin.id) {
                if backend.state != BackendState::Down {
                    self.insert_pin(key, pin.id, index, now);
                    return Some(&backend.id);
                }
            }
        }

        let index = table.lookup(key.hash())?;
        let (index, backend) = find_backend(backends, index, table.backend_id(index))?;
        if backend.state != BackendState::Active || backend.weight == 0 {
            return None;
        }
        if self.max_entries > 0 {
            if self.flows.len() == self.max_entries {
                self.evict_oldest();
            }
            self.insert_pin(key, backend.id.as_str().into(), index, now);
        }
        Some(&backend.id)
    }

    /// Clears a pin after a FIN or RST.
    pub fn observe_close(&mut self, key: &FlowKey) {
        self.take_pin(key);
    }

    /// Removes pins idle for at least the configured timeout and returns their count.
    pub fn expire(&mut self, now: Instant) -> usize {
        let now = self.observe_time(now);
        self.expire_at(now)
    }

    fn observe_time(&mut self, now: Instant) -> Instant {
        let now = now.max(self.last_observed.unwrap_or(now));
        self.last_observed = Some(now);
        now
    }

    fn expire_at(&mut self, now: Instant) -> usize {
        let mut count = 0;
        while let Some((&(last_seen, _), _)) = self.lru.first_key_value() {
            if now.saturating_duration_since(last_seen) < self.idle_timeout {
                break;
            }
            self.evict_oldest();
            count += 1;
        }
        count
    }

    fn insert_pin(&mut self, key: FlowKey, id: Box<str>, index: usize, now: Instant) {
        let activity = (now, self.sequence);
        self.sequence += 1;
        self.flows.insert(
            key,
            Pin {
                id,
                index,
                activity,
            },
        );
        self.lru.insert(activity, key);
    }

    fn take_pin(&mut self, key: &FlowKey) -> Option<Pin> {
        let pin = self.flows.remove(key)?;
        self.lru.remove(&pin.activity);
        Some(pin)
    }

    fn evict_oldest(&mut self) {
        if let Some((_, key)) = self.lru.pop_first() {
            self.flows.remove(&key);
        }
    }
}

// Check the previous index first, then resolve by ID if the slice changed.
fn find_backend<'a>(
    backends: &'a [Backend],
    index: usize,
    id: &str,
) -> Option<(usize, &'a Backend)> {
    if let Some(backend) = backends.get(index).filter(|backend| backend.id == id) {
        return Some((index, backend));
    }
    backends
        .iter()
        .enumerate()
        .find(|(_, backend)| backend.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BackendState;
    use std::net::Ipv4Addr;

    fn backends() -> [Backend; 2] {
        ["a.example.internal", "b.example.internal"].map(|id| Backend {
            id: id.into(),
            weight: 1,
            state: BackendState::Active,
        })
    }

    fn flow(sport: u16) -> FlowKey {
        FlowKey {
            src: Ipv4Addr::new(192, 0, 2, 1).into(),
            dst: Ipv4Addr::new(192, 0, 2, 2).into(),
            sport,
            dport: 443,
            proto: 6,
        }
    }

    #[test]
    fn stable_flow_hash() {
        let mut key = flow(1000);
        assert_eq!(key.hash(), 0x304f_1ad0_153f_4b45);
        if let IpAddr::V4(src) = key.src {
            key.src = src.to_ipv6_mapped().into();
        }
        assert_eq!(key.hash(), 0x1b3d_5470_6a4f_c501);
    }

    #[test]
    fn drain_keeps_pinned_flows() {
        let mut backends = backends();
        let before = MaglevTable::build(&backends, 101).unwrap();
        let now = Instant::now();
        let mut flows = FlowTable::with_capacity(8);
        let key = flow(1000);
        let original = before.lookup(key.hash()).unwrap();
        let other = 1 - original;
        assert_eq!(
            flows.assign(key, now, &before, &backends),
            Some(backends[original].id.as_str())
        );

        backends[original].state = BackendState::Draining;
        backends[original].weight = 0;
        let after = MaglevTable::build(&backends, 101).unwrap();
        assert_eq!(
            flows.assign(key, now, &after, &backends),
            Some(backends[original].id.as_str())
        );
        assert_eq!(
            flows.assign(flow(1001), now, &after, &backends),
            Some(backends[other].id.as_str())
        );
        assert_eq!(flows.expire(now + Duration::from_secs(299)), 0);
        assert_eq!(flows.expire(now + Duration::from_secs(300)), 2);
        assert_eq!(
            flows.assign(key, now + Duration::from_secs(300), &after, &backends),
            Some(backends[other].id.as_str())
        );
    }

    #[test]
    fn down_backend_flows_reassigned() {
        let mut backends = backends();
        let before = MaglevTable::build(&backends, 101).unwrap();
        let now = Instant::now();
        let mut flows = FlowTable::with_capacity(8);
        let key = flow(1000);
        let original = before.lookup(key.hash()).unwrap();
        let other = 1 - original;
        assert_eq!(
            flows.assign(key, now, &before, &backends),
            Some(backends[original].id.as_str())
        );

        backends[original].state = BackendState::Down;
        let after = MaglevTable::build(&backends, 101).unwrap();
        assert_eq!(
            flows.assign(key, now, &after, &backends),
            Some(backends[other].id.as_str())
        );
        backends[original].state = BackendState::Active;
        assert_eq!(
            flows.assign(key, now, &before, &backends),
            Some(backends[other].id.as_str())
        );
    }

    #[test]
    fn idle_timeout_expires() {
        let mut backends = backends();
        let before = MaglevTable::build(&backends, 101).unwrap();
        let now = Instant::now();
        let mut flows = FlowTable::new(Duration::from_secs(5), 8);
        let key = flow(1000);
        let original = before.lookup(key.hash()).unwrap();
        let other = 1 - original;
        flows.assign(key, now, &before, &backends);

        backends[original].state = BackendState::Draining;
        let after = MaglevTable::build(&backends, 101).unwrap();
        let refreshed = now + Duration::from_secs(4);
        assert_eq!(
            flows.assign(key, refreshed, &after, &backends),
            Some(backends[original].id.as_str())
        );
        assert_eq!(flows.expire(refreshed + Duration::from_secs(4)), 0);
        assert_eq!(
            flows.assign(key, refreshed + Duration::from_secs(5), &after, &backends),
            Some(backends[other].id.as_str())
        );
    }

    #[test]
    fn backward_time_does_not_expire_or_evict_fresh_pin() {
        let mut backends = backends();
        backends[1].state = BackendState::Down;
        let before = MaglevTable::build(&backends, 101).unwrap();
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let mut flows = FlowTable::new(Duration::from_secs(20), 2);
        let older = flow(1000);
        let fresh = flow(1001);

        flows.assign(older, at(5), &before, &backends);
        assert_eq!(flows.expire(at(10)), 0);
        flows.assign(fresh, at(1), &before, &backends);
        assert_eq!(flows.expire(at(21)), 0);

        backends[0].state = BackendState::Draining;
        backends[1].state = BackendState::Active;
        let after = MaglevTable::build(&backends, 101).unwrap();
        flows.assign(flow(1002), at(22), &after, &backends);
        assert_eq!(flows.expire(at(29)), 0);
        assert_eq!(
            flows.assign(fresh, at(2), &after, &backends),
            Some(backends[0].id.as_str())
        );
        assert_eq!(flows.expire(at(30)), 0);
        assert_eq!(flows.expire(at(48)), 1);
        assert_eq!(flows.expire(at(49)), 1);
    }

    #[test]
    fn close_and_lru_evict_at_same_timestamp() {
        let mut backends = backends();
        let key = flow(1000);
        let idle = flow(1001);
        let now = Instant::now();
        let mut flows = FlowTable::with_capacity(2);
        backends[1].state = BackendState::Down;
        let before = MaglevTable::build(&backends, 101).unwrap();
        flows.assign(key, now, &before, &backends);
        flows.assign(idle, now, &before, &backends);
        flows.assign(key, now, &before, &backends);
        flows.assign(flow(1002), now, &before, &backends);

        backends[0].state = BackendState::Draining;
        backends[1].state = BackendState::Active;
        let after = MaglevTable::build(&backends, 101).unwrap();
        assert_eq!(
            flows.assign(key, now, &after, &backends),
            Some(backends[0].id.as_str())
        );
        assert_eq!(
            flows.assign(idle, now, &after, &backends),
            Some(backends[1].id.as_str())
        );
        flows.observe_close(&key);
        assert_eq!(
            flows.assign(key, now, &after, &backends),
            Some(backends[1].id.as_str())
        );
    }

    #[test]
    fn pin_follows_backend_id_across_slice_changes() {
        let mut backends = backends().to_vec();
        let key = flow(1000);
        let now = Instant::now();
        let mut flows = FlowTable::with_capacity(8);
        let before = MaglevTable::build(&backends, 101).unwrap();
        let original = before.lookup(key.hash()).unwrap();
        let original_id = backends[original].id.clone();
        flows.assign(key, now, &before, &backends);

        backends[original].state = BackendState::Draining;
        backends.reverse();
        let after = MaglevTable::build(&backends, 101).unwrap();
        assert_eq!(
            flows.assign(key, now, &after, &backends),
            Some(original_id.as_str())
        );

        backends.remove(1 - original);
        let after = MaglevTable::build(&backends, 101).unwrap();
        assert_eq!(
            flows.assign(key, now, &after, &backends),
            Some(backends[0].id.as_str())
        );
    }
}
