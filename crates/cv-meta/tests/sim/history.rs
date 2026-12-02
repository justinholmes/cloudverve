use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
};

use cv_meta::MetaError;

pub const KEYS: [u8; 3] = [b'a', b'b', b'c'];

#[derive(Clone, Copy, Debug)]
pub enum Op {
    Put(u16),
    Get,
    Cas {
        expected: Option<u16>,
        success: u16,
        failure: u16,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Put,
    Get(Option<u16>),
    Cas(bool),
    Unknown,
    Rejected,
}

#[derive(Clone, Copy, Debug)]
pub struct Entry {
    pub key: u8,
    pub op: Op,
    pub outcome: Outcome,
    pub invoked: u64,
    pub returned: u64,
}

pub type OperationResult = Result<Outcome, MetaError>;

#[derive(Default)]
pub struct ServerHistory {
    next_event: AtomicU64,
    decisions: Mutex<BTreeMap<u64, (u64, OperationResult)>>,
}

impl ServerHistory {
    pub fn event(&self) -> u64 {
        self.next_event.fetch_add(1, Ordering::Relaxed)
    }

    pub fn record(&self, invoked: u64, result: &OperationResult) {
        if !matches!(result, Ok(Outcome::Unknown)) {
            let previous = self
                .decisions
                .lock()
                .unwrap()
                .insert(invoked, (self.event(), result.clone()));
            assert!(previous.is_none(), "operation {invoked} already decided");
        }
    }

    pub fn resolve(&self, entry: Entry) -> Result<Entry, MetaError> {
        let decisions = self.decisions.lock().unwrap();
        let Some((decided, result)) = decisions.get(&entry.invoked) else {
            return Ok(entry);
        };
        let outcome = result.clone()?;
        // A timed-out call can complete on the server after the client returns.
        // Its deadline for linearization is the server decision, not the timeout.
        let returned = if entry.outcome == Outcome::Unknown {
            *decided
        } else {
            entry.returned
        };
        Ok(Entry {
            outcome,
            returned,
            ..entry
        })
    }
}

impl Entry {
    fn step(self, value: Option<u16>) -> Option<Option<u16>> {
        match (self.op, self.outcome) {
            (Op::Get, Outcome::Get(observed)) if observed == value => Some(value),
            (Op::Put(next), Outcome::Put | Outcome::Unknown) => Some(Some(next)),
            (
                Op::Cas {
                    expected,
                    success,
                    failure,
                },
                outcome,
            ) => {
                let matched = expected == value;
                match outcome {
                    Outcome::Cas(observed) if observed == matched => {}
                    Outcome::Unknown => {}
                    _ => return None,
                }
                Some(Some(if matched { success } else { failure }))
            }
            _ => None,
        }
    }

    fn required(self) -> bool {
        !matches!(self.outcome, Outcome::Unknown | Outcome::Rejected)
    }
}

/// WGL search over one register. Each edge linearizes an eligible operation.
/// A mutation with an unknown outcome can be dropped or linearized after invocation.
/// Rejected mutations and reads with unknown outcomes have no effect on the model.
pub fn is_linearizable(entries: &[Entry]) -> bool {
    let entries: Vec<_> = entries
        .iter()
        .copied()
        .filter(|entry| {
            entry.required()
                || (matches!(entry.outcome, Outcome::Unknown) && !matches!(entry.op, Op::Get))
        })
        .collect();
    assert!(
        entries.len() <= 128,
        "per-key history exceeds the checker bound"
    );
    let bit = |idx| 1_u128 << idx;
    let mut prec = Vec::with_capacity(entries.len());
    let mut required = 0;
    for (idx, entry) in entries.iter().enumerate() {
        if entry.required() {
            required |= bit(idx);
        }
        let mut predecessors = 0;
        for (previous, other) in entries.iter().enumerate() {
            if other.required() && other.returned < entry.invoked {
                predecessors |= bit(previous);
            }
        }
        prec.push(predecessors);
    }

    fn search(
        entries: &[Entry],
        prec: &[u128],
        required: u128,
        placed: u128,
        value: Option<u16>,
        visited: &mut BTreeSet<(u128, Option<u16>)>,
    ) -> bool {
        if required & !placed == 0 {
            return true;
        }
        if !visited.insert((placed, value)) {
            return false;
        }
        for (idx, op) in entries.iter().enumerate() {
            let bit = 1_u128 << idx;
            if placed & bit != 0 || prec[idx] & !placed != 0 {
                continue;
            }
            if let Some(next) = op.step(value) {
                if (op.required() || next != value)
                    && search(entries, prec, required, placed | bit, next, visited)
                {
                    return true;
                }
            }
        }
        false
    }
    search(&entries, &prec, required, 0, None, &mut BTreeSet::new())
}

#[test]
fn register_checker_checks_real_time_and_unknown_writes() {
    let entry = |op, outcome, invoked, returned| Entry {
        key: b'a',
        op,
        outcome,
        invoked,
        returned,
    };
    let put = entry(Op::Put(1), Outcome::Put, 0, 2);
    let old_read = entry(Op::Get, Outcome::Get(None), 1, 3);
    assert!(is_linearizable(&[put, old_read]));
    assert!(!is_linearizable(&[
        put,
        Entry {
            invoked: 4,
            returned: 5,
            ..old_read
        }
    ]));

    let cas = entry(
        Op::Cas {
            expected: Some(1),
            success: 2,
            failure: 3,
        },
        Outcome::Cas(true),
        6,
        7,
    );
    let unknown = entry(Op::Put(1), Outcome::Unknown, 0, 1);
    assert!(is_linearizable(&[unknown, cas]));
    assert!(is_linearizable(&[unknown, old_read, cas]));
    assert!(!is_linearizable(&[
        Entry {
            invoked: 8,
            returned: 9,
            ..unknown
        },
        cas
    ]));
    assert!(!is_linearizable(&[
        put,
        Entry {
            outcome: Outcome::Cas(false),
            ..cas
        }
    ]));
}

#[test]
fn register_checker_cannot_explain_read_with_unsent_write() {
    let put = Entry {
        key: b'a',
        op: Op::Put(1),
        outcome: Outcome::Rejected,
        invoked: 0,
        returned: 1,
    };
    let read = Entry {
        key: b'a',
        op: Op::Get,
        outcome: Outcome::Get(Some(1)),
        invoked: 2,
        returned: 3,
    };
    assert!(!is_linearizable(&[put, read]));
    assert!(is_linearizable(&[
        Entry {
            outcome: Outcome::Unknown,
            ..put
        },
        read,
    ]));
}

#[test]
fn server_commit_after_client_timeout_extends_write_interval() {
    let server = ServerHistory::default();
    let put = Entry {
        key: b'a',
        op: Op::Put(1),
        outcome: Outcome::Unknown,
        invoked: server.event(),
        returned: server.event(),
    };
    let read = Entry {
        key: b'a',
        op: Op::Get,
        outcome: Outcome::Get(None),
        invoked: server.event(),
        returned: server.event(),
    };
    server.record(put.invoked, &Ok(Outcome::Put));

    let committed = server.resolve(put).unwrap();
    assert_eq!(committed.outcome, Outcome::Put);
    assert!(committed.returned > read.returned);
    assert!(is_linearizable(&[committed, read]));
    assert!(!is_linearizable(&[
        Entry {
            returned: put.returned,
            ..committed
        },
        read
    ]));
}

impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "#{:02}..#{:02} {} {:?} => {:?}",
            self.invoked,
            self.returned,
            char::from(self.key),
            self.op,
            self.outcome
        )
    }
}
