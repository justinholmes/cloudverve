//! Leader-driven lease expiry.
//!
//! An expiry proposed by a previous leader may commit in a later term. Apply expires
//! only leases whose committed deadline is at or before the entry's `as_of_ms`, meaning
//! that no renewal in time under the proposing leader's clock extended the deadline
//! past that cutoff. This matches etcd lease semantics. Correctness of inherited expiry
//! does not require the successor's reset to apply first.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use openraft::{
    async_runtime::watch::WatchReceiver, impls::ProgressResponder, raft::WriteOption,
    type_config::alias::CommittedLeaderIdOf, vote::RaftLeaderId, RaftMetrics, ServerState,
};
use tokio::{
    sync::RwLock,
    time::{interval, timeout, Instant, MissedTickBehavior},
};

use crate::{LeaseId, MetaError};

use super::{
    network::unavailable,
    node::{applied_leader, MetaRaft},
    Command, CommandResponse, RedbStateMachine, TypeConfig,
};

const TICK: Duration = Duration::from_millis(100);
// Even with the largest postcard-encoded IDs, this fits the minimum command limit.
const BATCH: usize = 1_024;

fn epoch_ms() -> u64 {
    crate::epoch_millis(SystemTime::now())
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
pub(super) fn lease_deadline(ttl_s: u32) -> u64 {
    epoch_ms().saturating_add(u64::from(ttl_s) * 1_000)
}

type Leader = CommittedLeaderIdOf<TypeConfig>;

/// Grants, renewals, resets and expiry share one epoch anchor per leadership term.
/// Wall-clock steps within the term have no effect. On a new term, reset apply preserves
/// any existing deadline later than the deadline computed from the new anchor.
pub(crate) struct LeaderClock {
    current: Mutex<Option<(Leader, Anchor)>>,
    epoch_ms: Box<dyn Fn() -> u64 + Send + Sync>,
    now: Box<dyn Fn() -> Instant + Send + Sync>,
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) initial_reset: tokio::sync::Notify,
    #[cfg(test)]
    pub(super) expiry_scan: tokio::sync::watch::Sender<u64>,
}

impl Default for LeaderClock {
    fn default() -> Self {
        Self::new(epoch_ms)
    }
}

#[derive(Clone, Copy)]
struct Anchor {
    base_ms: u64,
    started: Instant,
}

impl Anchor {
    fn at(self, now: Instant) -> u64 {
        self.base_ms
            .saturating_add(millis(now.saturating_duration_since(self.started)))
    }
}

impl LeaderClock {
    pub(super) fn new(epoch_ms: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        Self {
            current: Mutex::default(),
            epoch_ms: Box::new(epoch_ms),
            now: Box::new(Instant::now),
            #[cfg(any(test, feature = "test-support"))]
            initial_reset: tokio::sync::Notify::new(),
            #[cfg(test)]
            expiry_scan: tokio::sync::watch::Sender::new(0),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn with_monotonic_clock(
        self,
        now: impl Fn() -> Instant + Send + Sync + 'static,
    ) -> Self {
        Self {
            now: Box::new(now),
            ..self
        }
    }

    fn now_ms(&self, anchor: Anchor) -> u64 {
        anchor.at((self.now)())
    }

    fn anchor(&self, leader: Leader) -> Option<Anchor> {
        self.anchor_with(leader, || Anchor {
            base_ms: (self.epoch_ms)(),
            started: (self.now)(),
        })
    }

    fn anchor_with(&self, leader: Leader, sample: impl FnOnce() -> Anchor) -> Option<Anchor> {
        let mut current = self.current.lock().expect("leader clock lock poisoned");
        if let Some((previous, anchor)) = *current {
            if previous >= leader {
                return (previous == leader).then_some(anchor);
            }
        }
        let anchor = sample();
        *current = Some((leader, anchor));
        Some(anchor)
    }
}

pub(super) fn stamp_time(
    state: &RedbStateMachine,
    clock: &LeaderClock,
    leader: Leader,
    command: &mut Command,
) -> Result<(), MetaError> {
    if let Command::Authorized {
        command, as_of_ms, ..
    } = command
    {
        let anchor = clock
            .anchor(leader)
            .ok_or_else(|| unavailable("leadership changed"))?;
        *as_of_ms = clock.now_ms(anchor);
        return stamp_time(state, clock, leader, command);
    }
    if let Command::TimedTxn { as_of_ms, .. } = command {
        let anchor = clock
            .anchor(leader)
            .ok_or_else(|| unavailable("leadership changed"))?;
        *as_of_ms = clock.now_ms(anchor);
        return Ok(());
    }
    let (ttl_s, deadline) = match command {
        Command::LeaseGrant {
            ttl_s, deadline, ..
        } => (*ttl_s, deadline),
        Command::LeaseKeepalive { id, deadline } => {
            let lease = state.lease(*id)?.ok_or(MetaError::LeaseNotFound(*id))?;
            (lease.ttl_s, deadline)
        }
        // Apply adds the TTL after checking the comparison against committed state.
        Command::LeaseKeepaliveIf { renewed_at_ms, .. } => (0, renewed_at_ms),
        _ => return Ok(()),
    };
    let anchor = clock
        .anchor(leader)
        .ok_or_else(|| unavailable("lease leadership changed"))?;
    *deadline = clock
        .now_ms(anchor)
        .saturating_add(u64::from(ttl_s) * 1_000);
    Ok(())
}

pub(super) async fn run(
    raft: MetaRaft,
    state: RedbStateMachine,
    protocol: Arc<RwLock<()>>,
    clock: Arc<LeaderClock>,
    rpc_timeout: Duration,
) {
    let local_leader = |metrics: &RaftMetrics<TypeConfig>| {
        (metrics.state == ServerState::Leader
            && metrics.vote.is_committed()
            && metrics.current_leader == Some(*raft.node_id()))
        .then(|| metrics.vote.leader_id().to_committed())
    };
    let mut metrics = raft.metrics();
    loop {
        let ready = {
            let metrics = metrics.borrow_and_update();
            local_leader(&metrics).and_then(|leader| {
                let anchor = clock.anchor(leader)?;
                (applied_leader(&metrics) == Some(leader)).then_some((leader, anchor))
            })
        };
        if let Some((leader, anchor)) = ready {
            let lost = async {
                loop {
                    if metrics.changed().await.is_err() {
                        return false;
                    }
                    if local_leader(&metrics.borrow_and_update()) != Some(leader) {
                        return true;
                    }
                }
            };
            // Cancel in-flight work as soon as this term loses leadership. The write option
            // also guards against metrics lag at submission.
            let still_running = tokio::select! {
                biased;
                result = lost => result,
                () = run_term(&raft, &state, &protocol, rpc_timeout, leader, &clock, anchor) => unreachable!(),
            };
            if !still_running {
                return;
            }
        } else if metrics.changed().await.is_err() {
            return;
        }
    }
}

async fn run_term(
    raft: &MetaRaft,
    state: &RedbStateMachine,
    protocol: &RwLock<()>,
    rpc_timeout: Duration,
    leader: Leader,
    clock: &LeaderClock,
    anchor: Anchor,
) {
    let mut tick = interval(TICK);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let propose = |command, option| propose(raft, protocol, rpc_timeout, command, option);
    let term = WriteOption::expect_leader(leader);
    let now_ms = || clock.now_ms(anchor);
    loop {
        tick.tick().await;
        let machine = state.clone();
        let Ok(Ok(leases)) = super::blocking_task(move || machine.leases()).await else {
            continue;
        };
        let now = now_ms();
        let mut by_ttl = BTreeMap::<u32, Vec<LeaseId>>::new();
        for (id, lease) in leases {
            by_ttl.entry(lease.ttl_s).or_default().push(id);
        }
        // Even an empty table gets a committed reset for this leadership term.
        if by_ttl.is_empty() {
            by_ttl.insert(0, Vec::new());
        }
        let resets = by_ttl.iter().flat_map(|(&ttl_s, ids)| {
            let deadline = now.saturating_add(u64::from(ttl_s) * 1_000);
            (0..ids.len().max(1))
                .step_by(BATCH)
                .map(move |start| Command::LeaseResetDeadlines {
                    ids: ids[start..(start + BATCH).min(ids.len())].to_vec(),
                    deadline,
                })
        });
        let mut reset = true;
        for command in resets {
            if !propose(command, term.clone()).await {
                reset = false;
                break;
            }
        }
        if reset {
            #[cfg(any(test, feature = "test-support"))]
            clock.initial_reset.notify_one();
            break;
        }
    }

    loop {
        tick.tick().await;
        let machine = state.clone();
        let now = now_ms();
        let Ok(ids) = super::blocking(move || machine.due_leases(now, BATCH)).await else {
            continue;
        };
        if !ids.is_empty() {
            expire(
                raft,
                state,
                protocol,
                rpc_timeout,
                ids,
                term.clone(),
                &now_ms,
            )
            .await;
        }
        #[cfg(test)]
        clock.expiry_scan.send_replace(now);
    }
}

async fn expire(
    raft: &MetaRaft,
    state: &RedbStateMachine,
    protocol: &RwLock<()>,
    budget: Duration,
    ids: Vec<LeaseId>,
    term: WriteOption<TypeConfig>,
    now_ms: impl FnOnce() -> u64,
) {
    let state = state.clone();
    let _ = timeout(budget, async {
        // Drain in-flight proposals and exclude new ones until expiry is submitted. This gives
        // expiry a chance to proceed under sustained writes. Release the gate before commit.
        let _protocol = protocol.write().await;
        let now = now_ms();
        let Ok((Some(applied), ids)) =
            super::blocking(move || state.check_due_leases(ids, now)).await
        else {
            return;
        };
        if !ids.is_empty() {
            // A timed-out renewal may still be unapplied. Raft compares the log tip to the
            // exact applied log ID from the lease read, so such an entry forces a fresh attempt.
            let _ = raft
                .write(Command::LeaseExpire { ids, as_of_ms: now })
                .with_option(term.with_last_log_id(applied))
                .await;
        }
    })
    .await;
}

async fn propose(
    raft: &MetaRaft,
    protocol: &RwLock<()>,
    budget: Duration,
    command: Command,
    option: WriteOption<TypeConfig>,
) -> bool {
    timeout(budget, async {
        let _protocol = protocol.read().await;
        let (responder, response) = ProgressResponder::complete_only();
        if raft
            .write(command)
            .with_option(option)
            .responder(responder)
            .await
            .is_err()
        {
            return false;
        }
        matches!(response.await, Ok(Ok(result)) if result.data == Ok(CommandResponse::Done))
    })
    .await
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timed_transaction_replaces_the_forwarded_time_with_the_leader_clock() {
        let dir = tempfile::tempdir().unwrap();
        let state = RedbStateMachine::open(dir.path().join("state.redb"), 8).unwrap();
        let clock = LeaderClock::new(|| 500);
        let mut command = Command::TimedTxn {
            compares: vec![crate::Compare::BeforeDeadline(501)],
            success: vec![],
            failure: vec![],
            as_of_ms: u64::MAX,
        };
        stamp_time(&state, &clock, Leader::new(1, 1), &mut command).unwrap();
        assert!(
            matches!(command, Command::TimedTxn { as_of_ms, .. } if (500..u64::MAX).contains(&as_of_ms))
        );
    }

    #[test]
    fn leader_clock_step_after_acquisition_has_no_effect() {
        let clock = LeaderClock::default();
        let leader = Leader::new(1, 1);
        let start = Instant::now();
        let sample = |base_ms, elapsed| Anchor {
            base_ms,
            started: start + Duration::from_millis(elapsed),
        };
        let anchor = clock.anchor_with(leader, || sample(100_000, 0)).unwrap();
        let five_seconds = start + Duration::from_secs(5);
        for stepped_wall_ms in [10_000, 1_000_000] {
            let same_term = clock
                .anchor_with(leader, || sample(stepped_wall_ms, 5_000))
                .unwrap();
            assert_eq!(same_term.at(five_seconds), 105_000);
            assert_eq!(same_term.at(five_seconds), anchor.at(five_seconds));
        }
        let new_term = clock
            .anchor_with(Leader::new(2, 1), || sample(1_000_000, 5_000))
            .unwrap();
        assert_eq!(new_term.at(five_seconds), 1_000_000);
        assert!(clock.anchor_with(leader, || unreachable!()).is_none());
    }
}
