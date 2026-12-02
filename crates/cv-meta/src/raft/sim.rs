//! In-process entry points for exercising a production Raft core inside a simulated host.

use std::{path::Path, sync::Arc, time::Duration};

use openraft::{
    errors::RaftError,
    network::{NetSnapshot, RaftNetworkFactory},
    raft::{AppendEntriesRequest, AppendResult, SnapshotResponse, VoteRequest, VoteResponse},
    type_config::alias::{SnapshotOf, VoteOf},
    Config, Raft,
};
use tokio::{runtime::Handle, sync::RwLock, time::Instant};

use super::{
    create_dir_durable, lease,
    network::{unavailable, WriteFailure},
    node::{self, MetaRaft},
    watch, Command, CommandResult, RedbLogStore, RedbStateMachine, SnapshotData, TypeConfig,
};
use crate::{KeyValue, MetaError, Revision, WatchStream};

pub use super::sim_runtime::Runtime;

/// Run the simulator on this thread with deterministic election randomness and disk scheduling.
pub fn with_seed<T>(seed: u64, run: impl FnOnce() -> T) -> T {
    super::sim_runtime::seeded(seed, run)
}

pub struct SimNode {
    pub raft: MetaRaft,
    pub state: RedbStateMachine,
    protocol: Arc<RwLock<()>>,
    clock: Arc<lease::LeaderClock>,
    rpc_timeout: Duration,
}

pub struct Maintenance<C> {
    pub rpc_timeout: Duration,
    pub watch_history: u64,
    pub compaction_interval: Duration,
    pub epoch_ms: C,
}

/// Whether a failed write could have applied.
pub enum WriteError {
    Rejected(MetaError),
    Unknown(MetaError),
}

impl SimNode {
    /// Start on the current host runtime, which also owns all tasks on crash.
    pub async fn start<N>(
        id: u64,
        dir: &Path,
        config: Config,
        network: N,
        maintenance: Maintenance<impl Fn() -> u64 + Send + Sync + 'static>,
    ) -> Result<Self, MetaError>
    where
        N: RaftNetworkFactory<TypeConfig>,
        N::Network: NetSnapshot<TypeConfig, SnapshotData = super::SnapshotData>,
    {
        let storage_error = |error: std::io::Error| MetaError::Storage(error.to_string());
        create_dir_durable(dir).map_err(storage_error)?;
        let log = RedbLogStore::open(dir.join("log.redb")).map_err(storage_error)?;
        let state = RedbStateMachine::open(dir.join("state.redb"), maintenance.watch_history)
            .map_err(storage_error)?;
        let raft = Raft::new(id, Arc::new(config), network, log, state.clone())
            .await
            .map_err(unavailable)?;
        let protocol = Arc::new(RwLock::new(()));
        let clock = Arc::new(lease::LeaderClock::new(maintenance.epoch_ms));
        let rpc_timeout = maintenance.rpc_timeout;
        tokio::spawn(lease::run(
            raft.clone(),
            state.clone(),
            Arc::clone(&protocol),
            Arc::clone(&clock),
            rpc_timeout,
        ));
        tokio::spawn({
            let (raft, state, protocol) = (raft.clone(), state.clone(), Arc::clone(&protocol));
            async move {
                watch::compact_history(
                    &raft,
                    &state,
                    &protocol,
                    maintenance.watch_history,
                    maintenance.compaction_interval,
                    rpc_timeout,
                )
                .await
            }
        });
        Ok(Self {
            raft,
            state,
            protocol,
            clock,
            rpc_timeout,
        })
    }

    pub async fn write(&self, command: Command) -> CommandResult {
        self.write_attempt(command)
            .await
            .map_err(|error| match error {
                WriteError::Rejected(error) | WriteError::Unknown(error) => error,
            })?
    }

    pub async fn write_attempt(&self, command: Command) -> Result<CommandResult, WriteError> {
        node::write(
            &self.raft,
            &self.state,
            &self.protocol,
            &self.clock,
            command,
            Instant::now() + self.rpc_timeout,
        )
        .await
        .map_err(|failure| match failure {
            WriteFailure::Rejected(_) | WriteFailure::NotSent(_) => {
                WriteError::Rejected(failure.into_meta_error())
            }
            WriteFailure::Unknown(_) => WriteError::Unknown(failure.into_meta_error()),
        })
    }

    pub async fn append_entries(
        &self,
        append: AppendEntriesRequest<TypeConfig>,
    ) -> Result<AppendResult<TypeConfig>, RaftError<TypeConfig>> {
        node::handle_append_entries(&self.raft, &self.protocol, append).await
    }

    pub async fn vote(
        &self,
        vote: VoteRequest<TypeConfig>,
    ) -> Result<VoteResponse<TypeConfig>, RaftError<TypeConfig>> {
        node::handle_vote(&self.raft, vote).await
    }

    pub async fn pre_vote(
        &self,
        vote: VoteRequest<TypeConfig>,
    ) -> Result<VoteResponse<TypeConfig>, RaftError<TypeConfig>> {
        node::handle_pre_vote(&self.raft, vote).await
    }

    pub async fn install_snapshot(
        &self,
        vote: VoteOf<TypeConfig>,
        snapshot: SnapshotOf<TypeConfig, SnapshotData>,
    ) -> Result<SnapshotResponse<TypeConfig>, MetaError> {
        let metadata = snapshot
            .snapshot
            .read(&snapshot.meta, |_| Ok(()))
            .map_err(unavailable)?;
        node::handle_install_snapshot(
            &self.raft,
            &self.state,
            &self.protocol,
            vote,
            snapshot,
            metadata,
            self.rpc_timeout,
        )
        .await
        .map_err(unavailable)
    }

    pub async fn get(&self, key: &[u8]) -> Result<Option<KeyValue>, MetaError> {
        node::read_index(&self.raft, self.rpc_timeout)
            .await
            .map_err(WriteFailure::into_meta_error)?;
        self.state.get(key)
    }

    pub async fn range(
        &self,
        prefix: &[u8],
        limit: usize,
    ) -> Result<(Vec<KeyValue>, Revision), MetaError> {
        node::read_index(&self.raft, self.rpc_timeout)
            .await
            .map_err(WriteFailure::into_meta_error)?;
        self.state.range(prefix, limit)
    }

    pub async fn watch(&self, prefix: &[u8], from: Revision) -> Result<WatchStream, MetaError> {
        watch::on_runtime(&Handle::current(), &self.state, prefix, from).await
    }
}
