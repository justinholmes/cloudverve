//! Deterministic weighted Maglev lookup and drain-aware L4 flow tracking.

mod flow;
mod maglev;

pub use flow::{FlowKey, FlowTable, DEFAULT_IDLE_TIMEOUT};
pub use maglev::{MaglevTable, DEFAULT_TABLE_SIZE};

/// A backend identified by a unique, stable name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Backend {
    pub id: String,
    pub weight: u32,
    pub state: BackendState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendState {
    Active,
    Draining,
    Down,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum LbError {
    #[error("Maglev table size {size} must be prime")]
    NonPrimeTableSize { size: usize },
    #[error("Maglev table size {size} exceeds the 32-bit size limit")]
    TableSizeTooLarge { size: usize },
    #[error("too many backends for 32-bit Maglev entries")]
    TooManyBackends,
    #[error("duplicate backend ID {id:?}")]
    DuplicateBackendId { id: String },
    #[error("unable to allocate {size} Maglev table entries")]
    TableAllocation { size: usize },
}

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

fn fnv1a(seed: u64, bytes: &[u8]) -> u64 {
    const FNV_PRIME: u64 = 0x0100_0000_01b3;

    bytes.iter().fold(seed, |hash, &byte| {
        (hash ^ u64::from(byte)).wrapping_mul(FNV_PRIME)
    })
}
