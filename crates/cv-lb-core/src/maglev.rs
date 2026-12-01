use std::cmp::Ordering;
use std::collections::BinaryHeap;

use crate::{fnv1a, Backend, BackendState, LbError, FNV_OFFSET_BASIS};

pub const DEFAULT_TABLE_SIZE: usize = 65_537;

const EMPTY: u32 = u32::MAX;
const SKIP_HASH_SEED: u64 = 0x9e37_79b9_7f4a_7c15;

/// A weighted Maglev lookup table. Entries index the backend slice given to
/// [Self::build], with backends ordered by ID when building their permutations
/// and breaking scheduling ties.
///
/// Reusing slots from a prior table would make ownership depend on which
/// updates each node saw. Deriving ownership from the current backend set
/// lets nodes agree after independent updates or a restart. The
/// [flow table](crate::FlowTable) protects established flows by pinning their
/// backend IDs while those pins are valid and the backend remains available.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaglevTable {
    size: usize,
    entries: Vec<u32>,
    backend_ids: Vec<String>,
}

impl MaglevTable {
    pub fn with_default_size(backends: &[Backend]) -> Result<Self, LbError> {
        Self::build(backends, DEFAULT_TABLE_SIZE)
    }

    /// Builds a table using the prime-sized permutations from the
    /// [Maglev paper](https://www.usenix.org/conference/nsdi16/technical-sessions/presentation/eisenbud).
    /// Offset and skip use FNV-1a 64 with fixed, distinct initial seeds.
    pub fn build(backends: &[Backend], size: usize) -> Result<Self, LbError> {
        if size > u32::MAX as usize {
            return Err(LbError::TableSizeTooLarge { size });
        }
        if !is_prime(size) {
            return Err(LbError::NonPrimeTableSize { size });
        }
        if backends.len() > u32::MAX as usize {
            return Err(LbError::TooManyBackends);
        }

        let mut by_id: Vec<_> = backends.iter().enumerate().collect();
        by_id.sort_unstable_by_key(|&(_, backend)| backend.id.as_str());
        for pair in by_id.windows(2) {
            if pair[0].1.id == pair[1].1.id {
                return Err(LbError::DuplicateBackendId {
                    id: pair[0].1.id.clone(),
                });
            }
        }
        by_id.retain(|&(_, backend)| backend.state == BackendState::Active && backend.weight > 0);

        let mut entries = Vec::new();
        if !by_id.is_empty() {
            entries
                .try_reserve_exact(size)
                .map_err(|_| LbError::TableAllocation { size })?;
            entries.resize(size, EMPTY);
            populate(&mut entries, by_id);
        }
        Ok(Self {
            size,
            entries,
            backend_ids: backends.iter().map(|backend| backend.id.clone()).collect(),
        })
    }

    /// Returns the original backend index for this hash.
    pub fn lookup(&self, flow_hash: u64) -> Option<usize> {
        self.entries
            .get((flow_hash % self.size as u64) as usize)
            .map(|&index| index as usize)
    }

    pub fn size(&self) -> usize {
        self.size
    }

    /// Returns an empty slice when there are no eligible backends.
    pub fn entries(&self) -> &[u32] {
        &self.entries
    }

    pub(crate) fn backend_id(&self, index: usize) -> &str {
        &self.backend_ids[index]
    }
}

struct Turn {
    backend_index: u32,
    id_order: usize,
    weight: u32,
    assigned: usize,
    remaining: usize,
    slot: u64,
    skip: u64,
}

impl Turn {
    fn new(
        backend_index: usize,
        id_order: usize,
        backend: &Backend,
        remaining: usize,
        size: u64,
    ) -> Self {
        let name = backend.id.as_bytes();
        Self {
            backend_index: backend_index as u32,
            id_order,
            weight: backend.weight,
            assigned: 0,
            remaining,
            slot: fnv1a(FNV_OFFSET_BASIS, name) % size,
            skip: fnv1a(SKIP_HASH_SEED, name) % (size - 1) + 1,
        }
    }

    fn advance(&mut self, size: u64) {
        // Both terms are below size, so at most one subtraction is needed.
        let next = self.slot + self.skip;
        self.slot = if next >= size { next - size } else { next };
    }
}

impl Ord for Turn {
    fn cmp(&self, other: &Self) -> Ordering {
        // Schedule at (assigned + 0.5) / weight. Compare the fractions exactly
        // and reverse the order for BinaryHeap so the earliest turn wins.
        let left = (2 * self.assigned as u128 + 1) * u128::from(other.weight);
        let right = (2 * other.assigned as u128 + 1) * u128::from(self.weight);
        right
            .cmp(&left)
            .then_with(|| other.id_order.cmp(&self.id_order))
    }
}

impl PartialOrd for Turn {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Turn {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Turn {}

fn populate(entries: &mut [u32], by_id: Vec<(usize, &Backend)>) {
    let size = entries.len() as u64;
    let total_weight: u64 = by_id.iter().map(|&(_, b)| u64::from(b.weight)).sum();
    let mut unallocated = entries.len();
    let mut quotas: Vec<_> = by_id
        .into_iter()
        .enumerate()
        .map(|(id_order, (index, backend))| {
            let share = size * u64::from(backend.weight);
            let remaining = (share / total_weight) as usize;
            unallocated -= remaining;
            let turn = Turn::new(index, id_order, backend, remaining, size);
            (share % total_weight, turn)
        })
        .collect();

    // Give leftover slots to the largest fractional shares, so each backend
    // receives either the floor or the ceiling of its exact share.
    quotas.sort_unstable_by(|(a, left), (b, right)| {
        b.cmp(a).then_with(|| left.id_order.cmp(&right.id_order))
    });
    for (_, turn) in &mut quotas[..unallocated] {
        turn.remaining += 1;
    }

    let mut turns: BinaryHeap<_> = quotas
        .into_iter()
        .map(|(_, turn)| turn)
        .filter(|turn| turn.remaining > 0)
        .collect();
    while let Some(mut turn) = turns.pop() {
        while entries[turn.slot as usize] != EMPTY {
            turn.advance(size);
        }
        entries[turn.slot as usize] = turn.backend_index;
        turn.remaining -= 1;
        if turn.remaining > 0 {
            turn.advance(size);
            turn.assigned += 1;
            turns.push(turn);
        }
    }
}

fn is_prime(size: usize) -> bool {
    if size < 2 || size.is_multiple_of(2) {
        return size == 2;
    }
    let mut divisor = 3;
    while divisor <= size / divisor {
        if size.is_multiple_of(divisor) {
            return false;
        }
        divisor += 2;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const BACKEND_COUNTS: [usize; 7] = [1, 2, 3, 7, 10, 64, 257];
    const TABLE_SIZES: [usize; 2] = [251, 65_537];

    fn backends(weights: impl IntoIterator<Item = u32>) -> Vec<Backend> {
        weights
            .into_iter()
            .enumerate()
            .map(|(i, weight)| Backend {
                id: format!("backend-{i}.example.internal"),
                weight,
                state: BackendState::Active,
            })
            .collect()
    }

    fn shuffle(backends: &mut [Backend]) {
        // Seeded Fisher–Yates keeps the input order reproducible.
        let mut state = 42_u64;
        for i in (1..backends.len()).rev() {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let j = ((state >> 32) % (i as u64 + 1)) as usize;
            backends.swap(i, j);
        }
    }

    /// Populates equal-weight backends using Algorithm 1 from Maglev §3.4.
    fn populate_algorithm1(backends: &[Backend], size: usize) -> Vec<u32> {
        let mut order: Vec<_> = (0..backends.len()).collect();
        order.sort_unstable_by_key(|&i| &backends[i].id);

        let m = size as u64;
        let permutations: Vec<Vec<u32>> = order
            .iter()
            .map(|&i| {
                let name = backends[i].id.as_bytes();
                let offset = fnv1a(FNV_OFFSET_BASIS, name) % m;
                let skip = fnv1a(SKIP_HASH_SEED, name) % (m - 1) + 1;
                (0..m).map(|j| ((offset + j * skip) % m) as u32).collect()
            })
            .collect();

        let mut next = vec![0; order.len()];
        let mut entries = vec![u32::MAX; size];
        let mut filled = 0;
        loop {
            for (i, &backend_index) in order.iter().enumerate() {
                let mut slot = permutations[i][next[i]] as usize;
                while entries[slot] != u32::MAX {
                    next[i] += 1;
                    slot = permutations[i][next[i]] as usize;
                }
                entries[slot] = backend_index as u32;
                next[i] += 1;
                filled += 1;
                if filled == size {
                    return entries;
                }
            }
        }
    }

    #[test]
    fn reference_algorithm1_equal_weights() {
        for count in BACKEND_COUNTS {
            let mut backends = backends(std::iter::repeat_n(3, count));
            shuffle(&mut backends);
            for size in TABLE_SIZES {
                let expected = populate_algorithm1(&backends, size);
                let actual = MaglevTable::build(&backends, size).unwrap();
                assert_eq!(actual.entries().len(), size, "N={count}, M={size}");
                for (slot, (&actual, expected)) in actual.entries().iter().zip(expected).enumerate()
                {
                    assert_eq!(actual, expected, "N={count}, M={size}, slot={slot}");
                }
            }
        }
    }

    fn slot_counts(table: &MaglevTable, backend_count: usize) -> Vec<usize> {
        let mut counts = vec![0; backend_count];
        for &index in table.entries() {
            counts[index as usize] += 1;
        }
        counts
    }

    fn slot_owners<'a>(
        table: &'a MaglevTable,
        backends: &'a [Backend],
    ) -> impl Iterator<Item = &'a str> {
        table
            .entries()
            .iter()
            .map(|&index| backends[index as usize].id.as_str())
    }

    #[test]
    fn table_size_prime_required() {
        for size in [0, 1, 4, 9, 65_535] {
            assert_eq!(
                MaglevTable::build(&[], size),
                Err(LbError::NonPrimeTableSize { size })
            );
        }
        assert!(MaglevTable::build(&backends([1]), 2).is_ok());
    }

    #[test]
    fn equal_weight_balance_exact() {
        for count in BACKEND_COUNTS {
            let mut backends = backends(std::iter::repeat_n(1, count));
            shuffle(&mut backends);
            for size in TABLE_SIZES {
                let table = MaglevTable::build(&backends, size).unwrap();
                let counts = slot_counts(&table, count);
                let floor = size / count;
                let ceil = size.div_ceil(count);
                assert!(
                    counts.iter().all(|&slots| slots == floor || slots == ceil),
                    "N={count}, M={size}, slots per backend={counts:?}"
                );
                assert_eq!(
                    counts.iter().filter(|&&slots| slots > floor).count(),
                    size % count,
                    "N={count}, M={size}"
                );
            }
        }
    }

    /// Each backend receives the floor of its exact weighted share. Remaining
    /// slots go by descending fractional remainder, with ties resolved by
    /// ascending lexicographic backend ID.
    #[test]
    fn weighted_quota_exact() {
        let max = u32::MAX;
        let cases: [(usize, &[u32], &[usize]); 5] = [
            (251, &[1, 2, 3], &[42, 84, 125]),
            (
                65_537,
                &[2, 3, 5, 7, 11],
                &[4681, 7022, 11_703, 16_384, 25_747],
            ),
            (
                65_537,
                &[max, max - 2, max - 4, 1],
                &[21_846, 21_846, 21_845, 0],
            ),
            (7, &[max, 1, max], &[4, 0, 3]),
            (2, &[1, 3], &[1, 1]),
        ];
        for (size, weights, quotas) in cases {
            let mut backends = backends(weights.iter().copied());
            backends.reverse();
            let table = MaglevTable::build(&backends, size).unwrap();
            let mut counts = slot_counts(&table, backends.len());
            counts.reverse();
            assert_eq!(counts, quotas, "M={size}, weights={weights:?}");
        }
    }

    /// A prime M and a skip in 1..M make the skip coprime to M, so a turn
    /// can always reach a free slot while one exists.
    #[test]
    fn permutation_is_full_cycle() {
        let backends = backends([1; 257]);
        for size in [2, 251, 65_537] {
            for (index, backend) in backends.iter().enumerate() {
                let mut turn = Turn::new(index, index, backend, 1, size as u64);
                let start = turn.slot;
                let mut visited = vec![false; size];
                for _ in 0..size {
                    let slot = turn.slot as usize;
                    assert!(
                        !visited[slot],
                        "{} revisited slot {slot} at M={size}",
                        backend.id
                    );
                    visited[slot] = true;
                    turn.advance(size as u64);
                }
                assert_eq!(turn.slot, start, "{} at M={size}", backend.id);
            }
        }
    }

    #[test]
    fn table_independent_of_input_order_and_history() {
        let a = backends([1, 3, 3]);
        let first = MaglevTable::with_default_size(&a).unwrap();
        let b = backends([2, 4, 8, 16]);
        MaglevTable::with_default_size(&b).unwrap();
        let rebuilt = MaglevTable::with_default_size(&a).unwrap();
        assert!(first == rebuilt, "building B changed the next build of A");

        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let reordered = order.map(|i| a[i].clone());
            let table = MaglevTable::with_default_size(&reordered).unwrap();
            assert!(
                slot_owners(&first, &a).eq(slot_owners(&table, &reordered)),
                "input order {order:?}"
            );
        }
    }

    /// Hashes the fixed table's u32 entries in little-endian byte order.
    /// Changing this digest breaks slot compatibility for mixed-version fleets.
    #[test]
    fn golden_table_digest() {
        let backends = backends([1, 2, 3, 5, 7]);
        let table = MaglevTable::build(&backends, 65_537).unwrap();
        let bytes: Vec<u8> = table
            .entries()
            .iter()
            .flat_map(|index| index.to_le_bytes())
            .collect();
        assert_eq!(fnv1a(FNV_OFFSET_BASIS, &bytes), 0xcdfd_4b59_e157_1bf4);
    }

    /// Measures the fraction of slots whose owner changes, as in Maglev §5.3.
    /// The fraction depends on the backend set and update.
    #[test]
    fn measure_disruption() {
        let original = backends([1; 10]);
        let before = MaglevTable::with_default_size(&original).unwrap();
        let added = backends([1; 11]);
        let mut removed = original.clone();
        removed.remove(4);
        let mut reweighted = original.clone();
        reweighted[4].weight = 2;

        for (label, updated) in [
            ("add", added),
            ("remove", removed),
            ("reweight", reweighted),
        ] {
            let after = MaglevTable::with_default_size(&updated).unwrap();
            let changed = slot_owners(&before, &original)
                .zip(slot_owners(&after, &updated))
                .filter(|(old, new)| old != new)
                .count();
            let size = before.size();
            println!(
                "{label}: {changed}/{size} slots ({:.4}%) remapped",
                100.0 * changed as f64 / size as f64
            );
            assert!(changed < size, "{label} remapped every slot");
        }
    }

    #[test]
    fn fixed_permutation_and_population() {
        let table = MaglevTable::build(&backends([1, 1]), 7).unwrap();
        assert_eq!(table.entries(), &[0, 1, 1, 1, 0, 0, 0]);
    }

    #[test]
    fn duplicate_backend_ids_are_rejected() {
        let duplicate = backends([1]).pop().unwrap();
        assert_eq!(
            MaglevTable::build(&[duplicate.clone(), duplicate.clone()], 7),
            Err(LbError::DuplicateBackendId { id: duplicate.id })
        );
    }

    #[test]
    fn empty_backends_lookup_none() {
        let mut ineligible = backends([0, 1, 1]);
        ineligible[1].state = BackendState::Draining;
        ineligible[2].state = BackendState::Down;
        for backends in [&[][..], &ineligible] {
            let table = MaglevTable::with_default_size(backends).unwrap();
            assert_eq!(table.lookup(u64::MAX), None);
            assert!(table.entries().is_empty());
        }
    }

    #[test]
    fn excludes_ineligible_backends_from_a_populated_table() {
        let mut mixed = backends([0, 1, 1, 1]);
        mixed[1].state = BackendState::Draining;
        mixed[2].state = BackendState::Down;
        let table = MaglevTable::build(&mixed, 7).unwrap();
        assert_eq!(table.entries(), &[3; 7]);
        assert_eq!(table.lookup(u64::MAX), Some(3));
    }
}
