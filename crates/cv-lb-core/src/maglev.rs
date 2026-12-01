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
/// The disruption bound checked by the regression tests is
/// `remapped slots ≤ max(1.5 × theoretical minimum, 0.1% of M)`, where `M` is
/// the table size and the minimum is the sum of net slot gains across backends.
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
            let name = backend.id.as_bytes();
            let turn = Turn {
                backend_index: index as u32,
                id_order,
                weight: backend.weight,
                assigned: 0,
                remaining,
                slot: fnv1a(FNV_OFFSET_BASIS, name) % size,
                skip: fnv1a(SKIP_HASH_SEED, name) % (size - 1) + 1,
            };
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
    use std::collections::BTreeMap;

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
    fn distribution_proportional_to_weight() {
        let backends = backends(1..=10);
        let table = MaglevTable::with_default_size(&backends).unwrap();
        assert_eq!(table.size(), 65_537);
        let mut counts = [0; 10];
        for &index in table.entries() {
            counts[index as usize] += 1;
        }
        for (backend, count) in backends.iter().zip(counts) {
            let ideal = table.size() as f64 * f64::from(backend.weight) / 55.0;
            assert!((f64::from(count) - ideal).abs() <= 0.02 * ideal);
        }
    }

    #[test]
    fn disruption_within_bound() {
        let original = backends([1; 10]);
        let added = backends([1; 11]);
        let mut removed = original.clone();
        removed.remove(4);
        let mut reweighted = original.clone();
        reweighted[4].weight = 2;

        for (label, updated) in [
            ("add", added),
            ("remove", removed),
            ("weight change", reweighted),
        ] {
            assert_disruption_within_bound(label, &original, &updated);
        }
    }

    #[test]
    fn small_weight_change_disruption_within_bound() {
        let original = backends([1000; 10]);
        let mut updated = original.clone();
        updated[4].weight = 1001;
        assert_disruption_within_bound("small weight change", &original, &updated);
    }

    fn assert_disruption_within_bound(label: &str, original: &[Backend], updated: &[Backend]) {
        let before = MaglevTable::with_default_size(original).unwrap();
        let after = MaglevTable::with_default_size(updated).unwrap();
        let mut delta_by_id = BTreeMap::<&str, i64>::new();
        let mut changed = 0;
        for (&old, &new) in before.entries().iter().zip(after.entries()) {
            let old_id = original[old as usize].id.as_str();
            let new_id = updated[new as usize].id.as_str();
            if old_id != new_id {
                changed += 1;
                *delta_by_id.entry(old_id).or_default() -= 1;
                *delta_by_id.entry(new_id).or_default() += 1;
            }
        }

        // Each slot can satisfy at most one backend's net gain.
        let minimum = delta_by_id
            .values()
            .filter(|&&delta| delta > 0)
            .sum::<i64>();
        let size = before.size() as i64;
        // Scale both terms by 1,000 so 0.1% of M is compared without rounding.
        let limit = (1500 * minimum).max(size);
        println!(
            "{label}: {changed} slots ({:.4}%) remapped, minimum {minimum} ({:.4}%), limit {} slots",
            100.0 * changed as f64 / size as f64,
            100.0 * minimum as f64 / size as f64,
            limit / 1000,
        );
        assert!(minimum > 0);
        assert!(changed >= minimum);
        assert!(
            1000 * changed <= limit,
            "{label} exceeded the disruption bound"
        );
    }

    #[test]
    fn deterministic_across_builds() {
        let backends = backends(1..=10);
        let table = MaglevTable::with_default_size(&backends).unwrap();
        assert_eq!(table, MaglevTable::with_default_size(&backends).unwrap());

        let reordered: Vec<_> = backends.iter().rev().cloned().collect();
        let reversed = MaglevTable::with_default_size(&reordered).unwrap();
        for (&a, &b) in table.entries().iter().zip(reversed.entries()) {
            assert_eq!(backends[a as usize].id, reordered[b as usize].id);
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

    #[test]
    fn extreme_weights_are_apportioned_at_small_sizes() {
        let backends = backends([u32::MAX, 1, u32::MAX]);
        let table = MaglevTable::build(&backends, 7).unwrap();
        assert_eq!(
            table.entries().iter().filter(|&&index| index == 0).count(),
            4
        );
        assert_eq!(
            table.entries().iter().filter(|&&index| index == 2).count(),
            3
        );
    }
}
