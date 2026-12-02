#![cfg(tokio_unstable)]

#[path = "sim/cluster.rs"]
mod cluster;
#[path = "sim/history.rs"]
mod history;
#[path = "sim/scenarios.rs"]
mod scenarios;

use std::{
    cell::RefCell,
    fmt,
    panic::{catch_unwind, AssertUnwindSafe},
    rc::Rc,
    time::{Instant, UNIX_EPOCH},
};

use cluster::{host, ms, now, others, Network, CLIENT, TICK_MS};
use cv_meta::raft::sim::with_seed;
use rand::{rngs::SmallRng, RngExt, SeedableRng};
use turmoil::Sim;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scenario {
    MinorityRead,
    Linearizability,
    AcknowledgedWrites,
    LiveLease,
    Watch,
}

#[derive(Clone, Copy, Debug)]
enum Fault {
    Isolate(u64),
    Heal(u64),
    Hold(u64, u64),
    Release(u64, u64),
    Crash(u64),
    Restart(u64),
}

#[derive(Clone, Copy)]
struct Episode {
    at: u64,
    duration: u64,
    start: Fault,
    end: Fault,
}

const CLIENTS: usize = 3;
const CALLS: usize = 18;

#[derive(Clone)]
struct Plan {
    faults: Vec<Episode>,
    calls: [[bool; CALLS]; CLIENTS],
}

impl Plan {
    fn new(seed: u64, scenario: Scenario) -> Self {
        let mut rng = SmallRng::seed_from_u64(seed);
        let mut faults = Vec::new();
        if scenario == Scenario::Linearizability {
            let held = rng.random_range(1..=3);
            let peer = others(held).nth(rng.random_range(0..2)).unwrap();
            let isolated = rng.random_range(1..=3);
            let crashed = rng.random_range(1..=3);
            let isolated_again = rng.random_range(1..=3);
            let mut episode = |at, duration, start, end| {
                faults.push(Episode {
                    at,
                    duration,
                    start,
                    end,
                })
            };
            episode(
                140,
                rng.random_range(45..85),
                Fault::Hold(held, peer),
                Fault::Release(held, peer),
            );
            episode(
                rng.random_range(245..290),
                rng.random_range(295..370),
                Fault::Isolate(isolated),
                Fault::Heal(isolated),
            );
            episode(
                rng.random_range(710..750),
                rng.random_range(265..350),
                Fault::Crash(crashed),
                Fault::Restart(crashed),
            );
            episode(
                rng.random_range(1_130..1_200),
                rng.random_range(240..320),
                Fault::Isolate(isolated_again),
                Fault::Heal(isolated_again),
            );
        }
        Self {
            faults,
            calls: [[true; CALLS]; CLIENTS],
        }
    }
}

#[derive(Debug)]
struct Violation(&'static str, String);

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.0, self.1)
    }
}

impl std::error::Error for Violation {}

fn check(condition: bool, name: &'static str, detail: impl fmt::Debug) -> turmoil::Result {
    if condition {
        Ok(())
    } else {
        Err(Violation(name, format!("{detail:?}")).into())
    }
}

#[derive(Default)]
struct Events {
    trace: Vec<String>,
    scheduled: Vec<(u64, Fault)>,
}

#[derive(Clone)]
struct Context {
    network: Network,
    events: Rc<RefCell<Events>>,
}

impl Context {
    fn record(&self, event: impl fmt::Display) {
        self.events
            .borrow_mut()
            .trace
            .push(format!("{:>5}ms {event}", now()));
    }

    fn schedule(&self, at: u64, fault: Fault) {
        self.events.borrow_mut().scheduled.push((at, fault));
    }

    fn partition(&self, id: u64) {
        for peer in others(id) {
            turmoil::partition(host(id).as_str(), host(peer).as_str());
        }
        self.record(format_args!("isolate raft-{id} from its peers"));
    }
}

fn apply_fault(sim: &mut Sim<'_>, fault: Fault) {
    match fault {
        Fault::Isolate(id) => {
            for peer in others(id) {
                sim.partition(host(id).as_str(), host(peer).as_str());
            }
        }
        Fault::Heal(id) => {
            for peer in others(id) {
                sim.repair(host(id).as_str(), host(peer).as_str());
            }
        }
        Fault::Hold(a, b) => sim.hold(host(a).as_str(), host(b).as_str()),
        Fault::Release(a, b) => sim.release(host(a).as_str(), host(b).as_str()),
        Fault::Crash(id) => sim.crash(host(id).as_str()),
        Fault::Restart(id) => sim.bounce(host(id).as_str()),
    }
}

#[derive(Debug)]
struct Failure {
    invariant: Option<&'static str>,
    detail: String,
    events: Vec<String>,
}

fn simulator(seed: u64) -> Sim<'static> {
    turmoil::Builder::new()
        .rng_seed(seed)
        .epoch(UNIX_EPOCH + ms(1_000_000))
        .tick_duration(ms(TICK_MS))
        .simulation_duration(ms(9_000))
        .min_message_latency(ms(1))
        .max_message_latency(ms(12))
        .enable_random_order()
        .build()
}

fn execute(seed: u64, scenario: Scenario, plan: &Plan) -> Result<Vec<String>, Failure> {
    let ctx = Context {
        network: Network::default(),
        events: Rc::default(),
    };
    let result: turmoil::Result = match catch_unwind(AssertUnwindSafe(|| {
        with_seed(seed, || {
            let dir = tempfile::tempdir()?;
            let mut sim = simulator(seed);
            ctx.network
                .add_nodes(&mut sim, dir.path(), scenarios::WATCH_HISTORY);
            if scenario == Scenario::Linearizability {
                scenarios::random(&mut sim, ctx.clone(), seed, plan.clone());
            } else {
                let ctx = ctx.clone();
                sim.client(CLIENT, scenarios::directed(ctx, scenario, seed));
            }

            loop {
                let at = sim.elapsed().as_millis().try_into().unwrap();
                {
                    let Events { trace, scheduled } = &mut *ctx.events.borrow_mut();
                    scheduled.retain(|&(when, fault)| {
                        if when > at {
                            return true;
                        }
                        trace.push(format!("{at:>5}ms {fault:?}"));
                        apply_fault(&mut sim, fault);
                        false
                    });
                }
                if sim.step()? {
                    return Ok(());
                }
            }
        })
    })) {
        Ok(result) => result,
        Err(panic) => Err(panic
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| panic.downcast_ref::<&str>().map(|s| (*s).to_owned()))
            .unwrap_or_else(|| "non-string simulation panic".into())
            .into()),
    };
    let events = std::mem::take(&mut ctx.events.borrow_mut().trace);
    match result {
        Ok(()) => Ok(events),
        Err(error) => Err(Failure {
            invariant: error.downcast_ref::<Violation>().map(|v| v.0),
            detail: error.to_string(),
            events,
        }),
    }
}

// Remove complete fault episodes and client actions by rerunning the same seed.
// Keep a deletion only when the same invariant fails on replay.
fn minimize(
    seed: u64,
    scenario: Scenario,
    mut plan: Plan,
    mut failure: Failure,
) -> (Failure, bool) {
    let Some(invariant) = failure.invariant else {
        return (failure, false);
    };
    let mut reproduces = |candidate: &Plan| {
        if let Err(replay) = execute(seed, scenario, candidate) {
            if replay.invariant == Some(invariant) {
                failure = replay;
                return true;
            }
        }
        false
    };

    let mut reduced = false;
    loop {
        let mut changed = false;
        for index in (0..plan.faults.len()).rev() {
            let mut candidate = plan.clone();
            candidate.faults.remove(index);
            if reproduces(&candidate) {
                plan = candidate;
                changed = true;
            }
        }
        if scenario == Scenario::Linearizability && invariant.starts_with("register ") {
            for client in 0..CLIENTS {
                for index in (0..CALLS).rev() {
                    if plan.calls[client][index] {
                        let mut candidate = plan.clone();
                        candidate.calls[client][index] = false;
                        if reproduces(&candidate) {
                            plan = candidate;
                            changed = true;
                        }
                    }
                }
            }
        }
        if !changed {
            return (failure, reduced);
        }
        reduced = true;
    }
}

fn run(scenario: Scenario, default_count: u64) {
    let first: u64 = std::env::var("SIM_SEED").ok().map_or(0, |value| {
        value.parse().expect("SIM_SEED must be an integer")
    });
    let count = std::env::var("SIM_SEEDS")
        .ok()
        .map_or(default_count, |value| {
            value.parse().expect("SIM_SEEDS must be a positive integer")
        });
    assert!(count > 0, "SIM_SEEDS must be a positive integer");
    let end = first
        .checked_add(count)
        .expect("invalid simulation seed range");
    let started = Instant::now();
    for seed in first..end {
        let plan = Plan::new(seed, scenario);
        if let Err(failure) = execute(seed, scenario, &plan) {
            let (failure, reduced) = minimize(seed, scenario, plan, failure);
            let title = if reduced {
                "Minimized event trace"
            } else {
                "Event trace (not minimized)"
            };
            panic!("{scenario:?} failed at seed {seed}: {}\n{title}:\n{}\nReplay with RUSTFLAGS='--cfg tokio_unstable' SIM_SEED={seed} SIM_SEEDS=1 cargo test -p cv-meta --features sim --test sim",
                failure.detail, failure.events.join("\n"));
        }
    }
    eprintln!(
        "{scenario:?}: {count} seeds ({first}..{end}) in {:.2?}",
        started.elapsed()
    );
}

#[test]
fn minority_partition_refuses_linearizable_read() {
    run(Scenario::MinorityRead, 100);
}

#[test]
fn random_partitions_preserve_linearizability() {
    run(Scenario::Linearizability, 100);
}

#[test]
fn seeded_fault_trace_replays() {
    let seed = 42;
    let scenario = Scenario::Linearizability;
    let plan = Plan::new(seed, scenario);
    let replay = || {
        execute(seed, scenario, &plan).unwrap_or_else(|failure| panic!("seed {seed}: {failure:?}"))
    };
    assert_eq!(replay(), replay(), "seed {seed} produced different traces");
}

#[test]
#[ignore = "10,000-seed nightly simulation"]
fn random_partitions_preserve_linearizability_nightly() {
    run(Scenario::Linearizability, 10_000);
}

#[test]
fn leader_isolation_no_lost_acked_writes() {
    run(Scenario::AcknowledgedWrites, 100);
}

#[test]
fn lease_expiry_never_early_under_partitions() {
    run(Scenario::LiveLease, 100);
}

#[test]
fn watch_no_gap_under_failover() {
    run(Scenario::Watch, 100);
}
