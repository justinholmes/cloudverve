use std::{
    fmt::Debug,
    io,
    ops::{Bound, RangeBounds},
    path::Path,
    sync::Arc,
};

use openraft::{
    storage::{IOFlushed, LogState, RaftLogStorage},
    type_config::alias::{EntryOf, LogIdOf, VoteOf},
    RaftLogReader,
};
use redb::{
    Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition,
    WriteTransaction,
};
use serde::{de::DeserializeOwned, Serialize};

use super::{
    blocking, cluster_identity::ClusterIdentity, decode, durable_write, read_value, sync_parent,
    write_value, TypeConfig,
};

const ENTRIES: TableDefinition<u64, &[u8]> = TableDefinition::new("entries");
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("log_meta");
const VOTE: &str = "vote";
const COMMITTED: &str = "committed";
const LAST_PURGED: &str = "last_purged";
const CLUSTER_IDENTITY: &str = "cluster_identity";

/// A durable OpenRaft log and vote store backed by a dedicated redb database.
#[derive(Clone)]
pub struct RedbLogStore {
    db: Arc<Database>,
}

impl RedbLogStore {
    pub(super) fn open_cluster(
        &self,
        configured: ClusterIdentity,
        has_applied_state: bool,
    ) -> io::Result<ClusterIdentity> {
        let txn = durable_write(&self.db)?;
        let mut meta = txn.open_table(META).map_err(io::Error::other)?;
        if let Some(persisted) = read_value::<_, ClusterIdentity>(&meta, CLUSTER_IDENTITY)? {
            return if persisted == configured {
                Ok(persisted)
            } else {
                Err(io::Error::other(
                    "configured Raft cluster identity differs from durable identity",
                ))
            };
        }
        let entries = txn.open_table(ENTRIES).map_err(io::Error::other)?;
        if has_applied_state
            || !entries.is_empty().map_err(io::Error::other)?
            || read_value::<_, VoteOf<TypeConfig>>(&meta, VOTE)?.is_some()
            || read_value::<_, LogIdOf<TypeConfig>>(&meta, LAST_PURGED)?.is_some()
            || read_value::<_, Option<LogIdOf<TypeConfig>>>(&meta, COMMITTED)?
                .flatten()
                .is_some()
        {
            return Err(io::Error::other(
                "nonempty Raft storage is missing its cluster identity",
            ));
        }
        drop(entries);
        write_value(&mut meta, CLUSTER_IDENTITY, &configured)?;
        drop(meta);
        txn.commit().map_err(io::Error::other)?;
        Ok(configured)
    }

    #[cfg(debug_assertions)]
    pub(super) fn assert_database_unique(&self) {
        debug_assert_eq!(
            Arc::strong_count(&self.db),
            1,
            "log database still shared after shutdown"
        );
    }

    /// Opens or creates the log database at the given file path.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        let db = Database::create(path).map_err(io::Error::other)?;
        let txn = durable_write(&db)?;
        txn.open_table(ENTRIES).map_err(io::Error::other)?;
        txn.open_table(META).map_err(io::Error::other)?;
        txn.commit().map_err(io::Error::other)?;
        sync_parent(path)?;
        Ok(Self { db: Arc::new(db) })
    }

    fn read_meta<T: DeserializeOwned>(&self, key: &str) -> io::Result<Option<T>> {
        let txn = self.db.begin_read().map_err(io::Error::other)?;
        let meta = txn.open_table(META).map_err(io::Error::other)?;
        read_value(&meta, key)
    }

    async fn save_meta<T: Serialize + Send + 'static>(
        &self,
        key: &'static str,
        value: T,
    ) -> io::Result<()> {
        self.write(move |txn| {
            let mut meta = txn.open_table(META).map_err(io::Error::other)?;
            write_value(&mut meta, key, &value)
        })
        .await
    }

    async fn write(
        &self,
        op: impl FnOnce(&WriteTransaction) -> io::Result<()> + Send + 'static,
    ) -> io::Result<()> {
        let db = Arc::clone(&self.db);
        blocking(move || {
            let txn = durable_write(&db)?;
            op(&txn)?;
            txn.commit().map_err(io::Error::other)
        })
        .await
    }
}

impl RaftLogReader<TypeConfig> for RedbLogStore {
    async fn try_get_log_entries<R>(&mut self, range: R) -> io::Result<Vec<EntryOf<TypeConfig>>>
    where
        R: RangeBounds<u64> + Clone + Debug + Send,
    {
        let db = Arc::clone(&self.db);
        let bounds = (range.start_bound().cloned(), range.end_bound().cloned());
        blocking(move || {
            let txn = db.begin_read().map_err(io::Error::other)?;
            let entries = txn.open_table(ENTRIES).map_err(io::Error::other)?;
            let rows = entries.range(bounds).map_err(io::Error::other)?;
            rows.map(|entry| decode(entry.map_err(io::Error::other)?.1.value()))
                .collect()
        })
        .await
    }

    async fn read_vote(&mut self) -> io::Result<Option<VoteOf<TypeConfig>>> {
        self.read_meta(VOTE)
    }
}

impl RaftLogStorage<TypeConfig> for RedbLogStore {
    type LogReader = Self;

    async fn get_log_state(&mut self) -> io::Result<LogState<TypeConfig>> {
        let txn = self.db.begin_read().map_err(io::Error::other)?;
        let meta = txn.open_table(META).map_err(io::Error::other)?;
        let entries = txn.open_table(ENTRIES).map_err(io::Error::other)?;
        let last_purged_log_id = read_value(&meta, LAST_PURGED)?;
        let last_log_id = match entries.last().map_err(io::Error::other)? {
            Some((_, encoded)) => Some(decode::<EntryOf<TypeConfig>>(encoded.value())?.log_id),
            None => last_purged_log_id,
        };
        Ok(LogState {
            last_purged_log_id,
            last_log_id,
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &VoteOf<TypeConfig>) -> io::Result<()> {
        self.save_meta(VOTE, *vote).await
    }

    async fn save_committed(&mut self, committed: Option<LogIdOf<TypeConfig>>) -> io::Result<()> {
        self.save_meta(COMMITTED, committed).await
    }

    async fn read_committed(&mut self) -> io::Result<Option<LogIdOf<TypeConfig>>> {
        Ok(self.read_meta(COMMITTED)?.flatten())
    }

    async fn append<I>(&mut self, entries: I, callback: IOFlushed<TypeConfig>) -> io::Result<()>
    where
        I: IntoIterator<Item = EntryOf<TypeConfig>> + Send,
        I::IntoIter: Send,
    {
        let entries: Vec<_> = entries.into_iter().collect();
        let result = self
            .write(move |txn| {
                let mut table = txn.open_table(ENTRIES).map_err(io::Error::other)?;
                for entry in entries {
                    write_value(&mut table, entry.log_id.index, &entry)?;
                }
                Ok(())
            })
            .await;
        callback.io_completed(
            result
                .as_ref()
                .map(|_| ())
                .map_err(|err| io::Error::new(err.kind(), err.to_string())),
        );
        result
    }

    async fn truncate_after(&mut self, last_log_id: Option<LogIdOf<TypeConfig>>) -> io::Result<()> {
        self.write(move |txn| {
            let mut entries = txn.open_table(ENTRIES).map_err(io::Error::other)?;
            let start = last_log_id.map_or(Bound::Unbounded, |id| Bound::Excluded(id.index));
            entries
                .retain_in((start, Bound::Unbounded), |_, _| false)
                .map_err(io::Error::other)?;
            Ok(())
        })
        .await
    }

    async fn purge(&mut self, log_id: LogIdOf<TypeConfig>) -> io::Result<()> {
        self.write(move |txn| {
            let mut meta = txn.open_table(META).map_err(io::Error::other)?;
            if read_value::<_, LogIdOf<TypeConfig>>(&meta, LAST_PURGED)?
                .is_some_and(|purged| purged.index >= log_id.index)
            {
                return Ok(());
            }
            let mut entries = txn.open_table(ENTRIES).map_err(io::Error::other)?;
            entries
                .retain_in(..=log_id.index, |_, _| false)
                .map_err(io::Error::other)?;
            write_value(&mut meta, LAST_PURGED, &log_id)
        })
        .await
    }
}
