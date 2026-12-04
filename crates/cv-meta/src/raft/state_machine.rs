use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    io::{self, Write},
    ops::Bound::{self, Excluded, Included, Unbounded},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use futures::{Stream, TryStreamExt};
use openraft::{
    entry::EntryPayload,
    storage::{ApplyResponder, EntryResponder, RaftStateMachine},
    type_config::alias::{LogIdOf, SnapshotMetaOf, SnapshotOf, StoredMembershipOf},
    RaftSnapshotBuilder,
};
use redb::{
    Database, MultimapTable, MultimapTableDefinition, ReadTransaction, ReadableDatabase,
    ReadableMultimapTable, ReadableTable, ReadableTableMetadata, Table, TableDefinition,
    WriteTransaction,
};
use serde::{Deserialize, Serialize};

use crate::{
    apply::{self, ApplyStorage},
    watch::{event_key, event_size, WatchCursor, DEFAULT_WATCH_BUFFER_BYTES},
    KeyValue, LeaseId, MetaError, Op, Revision, WatchBatch, WatchEvent, WatchStream,
};

use super::{
    blocking, create_dir_durable, decode, durable_write, invalid_data, read_value,
    snapshot::{self, Record, SnapshotData},
    sync_parent,
    watch::Watches,
    write_value, Command, CommandResponse, CommandResult, Lease, TypeConfig,
};

const KV: TableDefinition<&[u8], &[u8]> = TableDefinition::new("kv");
const LEASES: TableDefinition<LeaseId, &[u8]> = TableDefinition::new("leases");
const LEASE_KEYS: MultimapTableDefinition<LeaseId, &[u8]> =
    MultimapTableDefinition::new("lease_keys");
const LEASE_DEADLINES: TableDefinition<(u64, LeaseId), ()> =
    TableDefinition::new("lease_deadlines");
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
// Keying by revision and position lets a revision span any number of values.
const HISTORY: TableDefinition<(Revision, u64), &[u8]> = TableDefinition::new("watch_history");
const STATE: &str = "state";
const LEASE_INDEXES_BUILT: &str = "lease_indexes_built";
type Snapshot = SnapshotOf<TypeConfig, SnapshotData>;
type PendingResponse = (Option<ApplyResponder<TypeConfig>>, CommandResult);

#[derive(Default, Serialize, Deserialize)]
pub(super) struct StateMeta {
    pub(super) revision: Revision,
    pub(super) floor: Revision,
    last_applied: Option<LogIdOf<TypeConfig>>,
    last_membership: StoredMembershipOf<TypeConfig>,
}

impl StateMeta {
    fn read(table: &impl ReadableTable<&'static str, &'static [u8]>) -> io::Result<Self> {
        Ok(read_value(table, STATE)?.unwrap_or_default())
    }

    fn has_member(&self, id: u64, identity: &str) -> bool {
        self.last_membership
            .membership()
            .get_node(&id)
            .is_some_and(|node| node.node_id == identity)
    }

    pub(super) fn snapshot_meta(&self) -> SnapshotMetaOf<TypeConfig> {
        SnapshotMetaOf::<TypeConfig> {
            last_log_id: self.last_applied,
            last_membership: self.last_membership.clone(),
        }
    }
}

/// A persistent state machine for committed metadata commands.
#[derive(Clone)]
pub struct RedbStateMachine {
    db: Arc<Database>,
    watches: Arc<Watches>,
    snapshot_dir: PathBuf,
    // The durable tables can rebuild a snapshot when OpenRaft recovers purged logs.
    current_snapshot: Arc<Mutex<Option<Snapshot>>>,
}

impl RedbStateMachine {
    #[cfg(debug_assertions)]
    pub(super) fn assert_database_unique(&self) {
        debug_assert_eq!(
            Arc::strong_count(&self.db),
            1,
            "state database still shared after shutdown"
        );
    }

    /// Opens or creates the state database at the given file path.
    ///
    /// The retention setting is accepted for caller compatibility. The committed log sets
    /// the compaction floor through `Command::Compact`.
    pub fn open(path: impl AsRef<Path>, _history_revisions: u64) -> io::Result<Self> {
        let path = path.as_ref();
        let db = Database::create(path).map_err(io::Error::other)?;
        let txn = durable_write(&db)?;
        txn.open_table(KV).map_err(io::Error::other)?;
        txn.open_table(LEASES).map_err(io::Error::other)?;
        txn.open_table(META).map_err(io::Error::other)?;
        txn.open_table(HISTORY).map_err(io::Error::other)?;
        ensure_lease_indexes(&txn)?;
        txn.commit().map_err(io::Error::other)?;
        sync_parent(path)?;
        let snapshot_dir = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(snapshot::OUTGOING_DIR);
        create_dir_durable(&snapshot_dir)?;
        Ok(Self {
            db: Arc::new(db),
            watches: Arc::default(),
            snapshot_dir,
            current_snapshot: Arc::default(),
        })
    }

    /// Reads one applied key. The caller is responsible for any Raft read barrier.
    pub fn get(&self, key: &[u8]) -> Result<Option<KeyValue>, MetaError> {
        apply::validate_key(key)?;
        let txn = self.db.begin_read().map_err(storage_error)?;
        read_value(&txn.open_table(KV).map_err(storage_error)?, key).map_err(storage_error)
    }

    /// Reads matching applied keys and their snapshot revision from a single transaction.
    pub fn range(
        &self,
        prefix: &[u8],
        limit: usize,
    ) -> Result<(Vec<KeyValue>, Revision), MetaError> {
        let start = crate::range_start(prefix, None)?;
        self.range_from(prefix, start, limit)
    }

    pub(crate) fn range_from(
        &self,
        prefix: &[u8],
        start: Bound<&[u8]>,
        limit: usize,
    ) -> Result<(Vec<KeyValue>, Revision), MetaError> {
        let txn = self.db.begin_read().map_err(storage_error)?;
        let state = StateMeta::read(&txn.open_table(META).map_err(storage_error)?)
            .map_err(storage_error)?;
        let entries = kv_rows(
            &txn.open_table(KV).map_err(storage_error)?,
            prefix,
            start,
            limit,
        )
        .map_err(storage_error)?;
        Ok((entries, state.revision))
    }

    /// Lists the applied leases and their proposer-assigned deadlines.
    pub fn leases(&self) -> Result<BTreeMap<LeaseId, Lease>, MetaError> {
        let txn = self.db.begin_read().map_err(storage_error)?;
        lease_rows(&txn.open_table(LEASES).map_err(storage_error)?).map_err(storage_error)
    }

    pub(super) fn due_leases(&self, now: u64, limit: usize) -> io::Result<Vec<LeaseId>> {
        let txn = self.db.begin_read().map_err(io::Error::other)?;
        let deadlines = txn.open_table(LEASE_DEADLINES).map_err(io::Error::other)?;
        let due = deadlines
            .range(..=(now, LeaseId::MAX))
            .map_err(io::Error::other)?;
        due.take(limit)
            .map(|row| row.map(|(key, _)| key.value().1).map_err(io::Error::other))
            .collect()
    }

    pub(super) fn check_due_leases(
        &self,
        ids: Vec<LeaseId>,
        now: u64,
    ) -> io::Result<(Option<LogIdOf<TypeConfig>>, Vec<LeaseId>)> {
        let txn = self.db.begin_read().map_err(io::Error::other)?;
        let state = StateMeta::read(&txn.open_table(META).map_err(io::Error::other)?)?;
        let leases = txn.open_table(LEASES).map_err(io::Error::other)?;
        let mut due = Vec::new();
        for id in ids {
            if read_value::<_, Lease>(&leases, id)?.is_some_and(|lease| lease.deadline <= now) {
                due.push(id);
            }
        }
        Ok((state.last_applied, due))
    }

    pub(super) fn authorization_tip(
        &self,
        compares: &[crate::Compare],
        member: (u64, &str),
    ) -> Result<Option<LogIdOf<TypeConfig>>, MetaError> {
        use crate::Compare;

        let txn = self.db.begin_read().map_err(storage_error)?;
        let kv = txn.open_table(KV).map_err(storage_error)?;
        let state = StateMeta::read(&txn.open_table(META).map_err(storage_error)?)
            .map_err(storage_error)?;
        if !state.has_member(member.0, member.1) {
            return Ok(None);
        }
        for compare in compares {
            let matches = match compare {
                Compare::Exists(key) => read_value::<_, KeyValue>(&kv, key.as_slice())
                    .map_err(storage_error)?
                    .is_some(),
                Compare::Missing(key) => read_value::<_, KeyValue>(&kv, key.as_slice())
                    .map_err(storage_error)?
                    .is_none(),
                Compare::ModRevision(key, revision) => {
                    read_value::<_, KeyValue>(&kv, key.as_slice())
                        .map_err(storage_error)?
                        .map_or(0, |value| value.mod_revision)
                        == *revision
                }
                Compare::Value(key, expected) => read_value::<_, KeyValue>(&kv, key.as_slice())
                    .map_err(storage_error)?
                    .is_some_and(|value| value.value == *expected),
                _ => false,
            };
            if !matches {
                return Ok(None);
            }
        }
        Ok(state.last_applied)
    }

    pub(crate) fn lease(&self, id: LeaseId) -> Result<Option<Lease>, MetaError> {
        let txn = self.db.begin_read().map_err(storage_error)?;
        read_value(&txn.open_table(LEASES).map_err(storage_error)?, id).map_err(storage_error)
    }

    pub(crate) async fn watch(
        &self,
        prefix: &[u8],
        from: Revision,
    ) -> Result<WatchStream, MetaError> {
        Watches::subscribe(self, &self.watches, prefix, from).await
    }

    pub(super) fn watch_bounds(&self) -> io::Result<(Revision, Revision)> {
        let txn = self.db.begin_read().map_err(io::Error::other)?;
        let state = StateMeta::read(&txn.open_table(META).map_err(io::Error::other)?)?;
        Ok((state.floor, state.revision))
    }

    pub(super) fn watch_start(&self, from: Revision) -> Result<Revision, MetaError> {
        let (floor, revision) = self.watch_bounds().map_err(storage_error)?;
        if from < floor {
            return Err(MetaError::Compacted { floor });
        }
        Ok(revision)
    }

    pub(super) fn watch_next(
        &self,
        cursor: &mut WatchCursor,
    ) -> Result<Option<WatchBatch>, MetaError> {
        let txn = self.db.begin_read().map_err(storage_error)?;
        let state = StateMeta::read(&txn.open_table(META).map_err(storage_error)?)
            .map_err(storage_error)?;
        let compacted = MetaError::Compacted { floor: state.floor };
        if cursor.overflowed || cursor.next < state.floor {
            return Err(compacted);
        }

        let table = txn.open_table(HISTORY).map_err(storage_error)?;
        let mut batch: Option<WatchBatch> = None;
        let mut bytes = size_of::<WatchBatch>();
        for row in table.range((cursor.next, 0)..).map_err(storage_error)? {
            let (key, value) = row.map_err(storage_error)?;
            let (revision, _) = key.value();
            if batch
                .as_ref()
                .is_some_and(|batch| batch.revision != revision)
            {
                break;
            }
            let event: WatchEvent = decode(value.value()).map_err(storage_error)?;
            if !event_key(&event).starts_with(&cursor.prefix) {
                continue;
            }
            bytes = bytes.saturating_add(event_size(&event));
            if bytes > DEFAULT_WATCH_BUFFER_BYTES {
                return Err(compacted);
            }
            batch
                .get_or_insert_with(|| WatchBatch {
                    revision,
                    events: Vec::new(),
                })
                .events
                .push(event);
        }
        if let Some(batch) = &batch {
            cursor.next = batch.revision + 1;
            if batch.revision > cursor.replay_through {
                cursor.pending_bytes -= bytes;
            }
        } else {
            cursor.next = cursor.next.max(state.revision + 1);
        }
        Ok(batch)
    }

    pub(crate) fn close_watches(&self) {
        self.watches.close();
    }

    /// Reads complete retained watch batches from the inclusive revision.
    pub fn watch_history(&self, from: Revision) -> Result<Vec<WatchBatch>, MetaError> {
        let txn = self.db.begin_read().map_err(storage_error)?;
        let state = StateMeta::read(&txn.open_table(META).map_err(storage_error)?)
            .map_err(storage_error)?;
        if from < state.floor {
            return Err(MetaError::Compacted { floor: state.floor });
        }
        history_rows(&txn.open_table(HISTORY).map_err(storage_error)?, from).map_err(storage_error)
    }

    pub(super) fn check_snapshot_state(&self, incoming: &StateMeta) -> io::Result<()> {
        let txn = self.db.begin_read().map_err(io::Error::other)?;
        let previous = StateMeta::read(&txn.open_table(META).map_err(io::Error::other)?)?;
        // OpenRaft may acknowledge an already covered snapshot without installing it.
        if incoming.last_applied.map(|log| log.index) > previous.last_applied.map(|log| log.index)
            && incoming.revision < previous.revision
        {
            return Err(invalid_data(
                "snapshot would move the metadata revision backwards",
            ));
        }
        Ok(())
    }

    fn builder(&self) -> RedbSnapshotBuilder {
        RedbSnapshotBuilder {
            read: Arc::new(self.db.begin_read().map_err(io::Error::other)),
            dir: self.snapshot_dir.clone(),
            current_snapshot: Arc::clone(&self.current_snapshot),
        }
    }

    #[cfg(test)]
    pub(super) fn begin_test_write(&self) -> io::Result<redb::WriteTransaction> {
        durable_write(&self.db)
    }

    #[cfg(test)]
    pub(super) fn apply_entries(
        &self,
        entries: Vec<EntryResponder<TypeConfig>>,
    ) -> io::Result<Vec<PendingResponse>> {
        apply_batch(&self.db, &self.watches, entries)
    }
}

impl RaftStateMachine<TypeConfig> for RedbStateMachine {
    type SnapshotData = SnapshotData;
    type SnapshotBuilder = RedbSnapshotBuilder;

    async fn applied_state(
        &mut self,
    ) -> io::Result<(Option<LogIdOf<TypeConfig>>, StoredMembershipOf<TypeConfig>)> {
        let txn = self.db.begin_read().map_err(io::Error::other)?;
        let state = StateMeta::read(&txn.open_table(META).map_err(io::Error::other)?)?;
        Ok((state.last_applied, state.last_membership))
    }

    async fn apply<S>(&mut self, entries: S) -> io::Result<()>
    where
        S: Stream<Item = io::Result<EntryResponder<TypeConfig>>> + Unpin + Send,
    {
        let entries: Vec<_> = entries.try_collect().await?;
        if entries.is_empty() {
            return Ok(());
        }
        let db = Arc::clone(&self.db);
        let watches = Arc::clone(&self.watches);
        let responses = blocking(move || apply_batch(&db, &watches, entries)).await?;
        for (responder, response) in responses {
            if let Some(responder) = responder {
                responder.send(response);
            }
        }
        Ok(())
    }

    async fn try_create_snapshot_builder(&mut self, _force: bool) -> Option<Self::SnapshotBuilder> {
        Some(self.builder())
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.builder()
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMetaOf<TypeConfig>,
        mut snapshot: SnapshotData,
    ) -> io::Result<()> {
        // RaftCore has accepted the snapshot and queued this worker command.
        // Release the RPC handoff gate before touching the state database.
        // OpenRaft 0.10.2 orders the log purge after this durable transaction.
        // Its engine may hold later heartbeat replies behind that purge.
        snapshot.finish_handoff();
        let db = Arc::clone(&self.db);
        let current_snapshot = Arc::clone(&self.current_snapshot);
        let meta = meta.clone();
        let watches = Arc::clone(&self.watches);
        blocking(move || {
            let mut current = current_snapshot
                .lock()
                .map_err(|_| io::Error::other("snapshot lock poisoned"))?;
            let txn = durable_write(&db)?;
            let previous = StateMeta::read(&txn.open_table(META).map_err(io::Error::other)?)?;
            if let Some(previous) = previous.last_applied {
                if meta.last_log_id.is_none_or(|next| {
                    next.index < previous.index
                        || (next.index == previous.index && next != previous)
                }) {
                    return Err(invalid_data(
                        "snapshot would replace a newer or conflicting applied log",
                    ));
                }
            }
            txn.delete_table(KV).map_err(io::Error::other)?;
            txn.delete_table(LEASES).map_err(io::Error::other)?;
            txn.delete_multimap_table(LEASE_KEYS)
                .map_err(io::Error::other)?;
            txn.delete_table(LEASE_DEADLINES)
                .map_err(io::Error::other)?;
            txn.delete_table(HISTORY).map_err(io::Error::other)?;
            {
                let mut kv = txn.open_table(KV).map_err(io::Error::other)?;
                let mut leases = txn.open_table(LEASES).map_err(io::Error::other)?;
                let mut lease_keys = txn
                    .open_multimap_table(LEASE_KEYS)
                    .map_err(io::Error::other)?;
                let mut deadlines = txn.open_table(LEASE_DEADLINES).map_err(io::Error::other)?;
                let mut history = txn.open_table(HISTORY).map_err(io::Error::other)?;
                let incoming = snapshot.read(&meta, |record| match record {
                    Record::Key(entry) => {
                        index_lease_key(&mut lease_keys, &entry)?;
                        write_value(&mut kv, entry.key.as_slice(), &entry)
                    }
                    Record::Lease(id, lease) => {
                        deadlines
                            .insert((lease.deadline, id), ())
                            .map_err(io::Error::other)?;
                        write_value(&mut leases, id, &lease)
                    }
                    Record::Event(revision, position, event) => {
                        write_value(&mut history, (revision, position), &event)
                    }
                })?;
                if incoming.revision < previous.revision {
                    return Err(invalid_data(
                        "snapshot would move the metadata revision backwards",
                    ));
                }
                let mut table = txn.open_table(META).map_err(io::Error::other)?;
                write_value(&mut table, STATE, &incoming)?;
            }
            let mut subscriptions = watches.lock();
            txn.commit().map_err(io::Error::other)?;
            if !subscriptions.is_empty() {
                let read = db.begin_read().map_err(io::Error::other)?;
                let table = read.open_table(HISTORY).map_err(io::Error::other)?;
                let rows = table
                    .range((Excluded((previous.revision, u64::MAX)), Unbounded))
                    .map_err(io::Error::other)?;
                subscriptions.observe_rows(rows.map(|row| {
                    let (key, value) = row.map_err(io::Error::other)?;
                    Ok((key.value().0, decode(value.value())?))
                }))?;
            }
            *current = Some(Snapshot { meta, snapshot });
            drop(current);
            drop(subscriptions);
            watches.notify();
            Ok(())
        })
        .await
    }

    async fn get_current_snapshot(&mut self) -> io::Result<Option<Snapshot>> {
        let snapshot = self
            .current_snapshot
            .lock()
            .map_err(|_| io::Error::other("snapshot lock poisoned"))?;
        Ok(snapshot.clone())
    }
}

/// Builds a snapshot of the state at the time the builder was created.
pub struct RedbSnapshotBuilder {
    dir: PathBuf,
    read: Arc<io::Result<ReadTransaction>>,
    current_snapshot: Arc<Mutex<Option<Snapshot>>>,
}

impl RaftSnapshotBuilder<TypeConfig> for RedbSnapshotBuilder {
    type SnapshotData = SnapshotData;

    async fn build_snapshot(&mut self) -> io::Result<Snapshot> {
        let read = Arc::clone(&self.read);
        let dir = self.dir.clone();
        let current_snapshot = Arc::clone(&self.current_snapshot);
        blocking(move || {
            let read = read
                .as_ref()
                .as_ref()
                .map_err(|err| io::Error::new(err.kind(), err.to_string()))?;
            let state = StateMeta::read(&read.open_table(META).map_err(io::Error::other)?)?;
            let snapshot = Snapshot {
                meta: state.snapshot_meta(),
                snapshot: snapshot::build(&dir, &state, |output| {
                    write_snapshot_tables(read, output)
                })?,
            };
            let mut current = current_snapshot
                .lock()
                .map_err(|_| io::Error::other("snapshot lock poisoned"))?;
            let index = |snapshot: &Snapshot| snapshot.meta.last_log_id.map(|id| id.index);
            if current
                .as_ref()
                .is_none_or(|previous| index(previous) < index(&snapshot))
            {
                *current = Some(snapshot.clone());
            }
            Ok(snapshot)
        })
        .await
    }
}

fn write_snapshot_tables(read: &ReadTransaction, output: &mut impl Write) -> io::Result<()> {
    let leases = read.open_table(LEASES).map_err(io::Error::other)?;
    output.write_all(&leases.len().map_err(io::Error::other)?.to_le_bytes())?;
    for row in leases.iter().map_err(io::Error::other)? {
        let (id, lease) = row.map_err(io::Error::other)?;
        snapshot::lease(output, id.value(), decode(lease.value())?)?;
    }
    let keys = read.open_table(KV).map_err(io::Error::other)?;
    output.write_all(&keys.len().map_err(io::Error::other)?.to_le_bytes())?;
    for row in keys.iter().map_err(io::Error::other)? {
        snapshot::frame(output, row.map_err(io::Error::other)?.1.value())?;
    }
    let history = read.open_table(HISTORY).map_err(io::Error::other)?;
    output.write_all(&history.len().map_err(io::Error::other)?.to_le_bytes())?;
    for row in history.iter().map_err(io::Error::other)? {
        let (key, event) = row.map_err(io::Error::other)?;
        let (revision, position) = key.value();
        output.write_all(&revision.to_le_bytes())?;
        output.write_all(&position.to_le_bytes())?;
        snapshot::frame(output, event.value())?;
    }
    Ok(())
}

fn ensure_lease_indexes(txn: &WriteTransaction) -> io::Result<()> {
    let mut meta = txn.open_table(META).map_err(io::Error::other)?;
    if meta
        .get(LEASE_INDEXES_BUILT)
        .map_err(io::Error::other)?
        .is_some()
    {
        return Ok(());
    }
    let mut keys = txn
        .open_multimap_table(LEASE_KEYS)
        .map_err(io::Error::other)?;
    let kv = txn.open_table(KV).map_err(io::Error::other)?;
    for row in kv.iter().map_err(io::Error::other)? {
        let (_, value) = row.map_err(io::Error::other)?;
        index_lease_key(&mut keys, &decode(value.value())?)?;
    }
    let mut deadlines = txn.open_table(LEASE_DEADLINES).map_err(io::Error::other)?;
    let leases = txn.open_table(LEASES).map_err(io::Error::other)?;
    for row in leases.iter().map_err(io::Error::other)? {
        let (id, value) = row.map_err(io::Error::other)?;
        let lease: Lease = decode(value.value())?;
        deadlines
            .insert((lease.deadline, id.value()), ())
            .map_err(io::Error::other)?;
    }
    meta.insert(LEASE_INDEXES_BUILT, &[][..])
        .map_err(io::Error::other)?;
    Ok(())
}

fn index_lease_key(
    keys: &mut MultimapTable<'_, LeaseId, &'static [u8]>,
    entry: &KeyValue,
) -> io::Result<()> {
    if let Some(id) = entry.lease {
        keys.insert(id, entry.key.as_slice())
            .map_err(io::Error::other)?;
    }
    Ok(())
}

fn apply_batch(
    db: &Database,
    watches: &Watches,
    entries: Vec<EntryResponder<TypeConfig>>,
) -> io::Result<Vec<PendingResponse>> {
    let txn = durable_write(db)?;
    let mut responses = Vec::with_capacity(entries.len());
    // Serialize registration and cursor reads with commit and the live backlog update.
    let mut subscriptions = watches.lock();
    let mut batches = Vec::new();
    let watch_batches = (!subscriptions.is_empty()).then_some(&mut batches);
    let previous;
    let changed;
    {
        let mut table = txn.open_table(META).map_err(io::Error::other)?;
        let state = StateMeta::read(&table)?;
        previous = state.revision;
        let previous_floor = state.floor;
        let mut storage = ApplyTables {
            kv: txn.open_table(KV).map_err(io::Error::other)?,
            leases: txn.open_table(LEASES).map_err(io::Error::other)?,
            lease_keys: txn
                .open_multimap_table(LEASE_KEYS)
                .map_err(io::Error::other)?,
            deadlines: txn.open_table(LEASE_DEADLINES).map_err(io::Error::other)?,
            history: txn.open_table(HISTORY).map_err(io::Error::other)?,
            state,
            watch_batches,
        };

        for (entry, responder) in entries {
            // Recovery can resubmit a prefix whose effects already committed with last_applied.
            if let Some(last) = storage.state.last_applied {
                if entry.log_id.index <= last.index {
                    if responder.is_some()
                        || (entry.log_id.index == last.index && entry.log_id != last)
                    {
                        return Err(invalid_data("conflicting replay of an applied log entry"));
                    }
                    continue;
                }
            }
            let response = match entry.payload {
                EntryPayload::Blank => Ok(CommandResponse::Done),
                EntryPayload::Membership(membership) => {
                    storage.state.last_membership =
                        StoredMembershipOf::<TypeConfig>::new(Some(entry.log_id), membership);
                    Ok(CommandResponse::Done)
                }
                EntryPayload::Normal(command) => storage.apply(command),
            };
            // Request rejections are applied entries. Storage failures roll back the batch.
            if let Err(MetaError::Storage(message)) = response {
                return Err(io::Error::other(message));
            }
            storage.state.last_applied = Some(entry.log_id);
            responses.push((responder, response));
        }
        write_value(&mut table, STATE, &storage.state)?;
        changed = storage.state.revision != previous || storage.state.floor != previous_floor;
    }
    txn.commit().map_err(io::Error::other)?;
    subscriptions.observe(&batches, previous);
    drop(subscriptions);
    if changed {
        watches.notify();
    }
    Ok(responses)
}

struct ApplyTables<'a> {
    kv: Table<'a, &'static [u8], &'static [u8]>,
    leases: Table<'a, LeaseId, &'static [u8]>,
    lease_keys: MultimapTable<'a, LeaseId, &'static [u8]>,
    deadlines: Table<'a, (u64, LeaseId), ()>,
    history: Table<'a, (Revision, u64), &'static [u8]>,
    state: StateMeta,
    watch_batches: Option<&'a mut Vec<WatchBatch>>,
}

impl ApplyTables<'_> {
    fn apply(&mut self, command: Command) -> CommandResult {
        match command {
            Command::Authorized {
                command,
                compares,
                members,
                expires_ms,
                as_of_ms,
                lease_scopes,
                lease_owner,
            } => {
                let fence = apply::txn(self, compares, vec![], vec![], as_of_ms)?;
                if as_of_ms >= expires_ms
                    || !fence.succeeded
                    || members
                        .iter()
                        .any(|(id, node)| !self.state.has_member(*id, node))
                {
                    return Err(MetaError::PermissionDenied("authorization changed".into()));
                }
                for scope in lease_scopes {
                    if self.get_lease(scope.id)?.is_none() {
                        return Err(MetaError::LeaseNotFound(scope.id));
                    }
                    if self
                        .get(&scope.owner)?
                        .is_none_or(|entry| entry.lease != Some(scope.id))
                        || self
                            .leased_keys(&[scope.id].into())?
                            .iter()
                            .any(|key| !scope.covers_key(key))
                    {
                        return Err(MetaError::PermissionDenied(
                            "lease is outside the authorized scope".into(),
                        ));
                    }
                }
                if let Some((id, key)) = lease_owner {
                    if !matches!(*command, Command::LeaseGrant { id: grant, .. } if grant == id) {
                        return Err(MetaError::InvalidArgument("invalid lease owner".into()));
                    }
                    // The owner marker expires with the lease and is part of its committed scope.
                    apply::validate_key(&key)?;
                    let result = self.apply(*command)?;
                    apply::txn(
                        self,
                        vec![],
                        vec![crate::Op::Put {
                            key,
                            value: vec![],
                            lease: Some(id),
                        }],
                        vec![],
                        0,
                    )?;
                    return Ok(result);
                }
                self.apply(*command)
            }
            Command::Txn {
                compares,
                success,
                failure,
            } => {
                if compares
                    .iter()
                    .any(|compare| matches!(compare, crate::Compare::BeforeDeadline(_)))
                {
                    return Err(MetaError::InvalidArgument(
                        "missing transaction time".into(),
                    ));
                }
                apply::txn(self, compares, success, failure, 0).map(CommandResponse::Txn)
            }
            Command::TimedTxn {
                compares,
                success,
                failure,
                as_of_ms,
            } => apply::txn(self, compares, success, failure, as_of_ms).map(CommandResponse::Txn),
            Command::Put { key, value, lease } => {
                apply::txn(self, vec![], vec![Op::Put { key, value, lease }], vec![], 0)
                    .map(|result| CommandResponse::Revision(result.revision))
            }
            Command::Delete { key } => {
                apply::txn(self, vec![], vec![Op::Delete { key }], vec![], 0)
                    .map(|result| CommandResponse::Revision(result.revision))
            }
            Command::LeaseGrant {
                id,
                ttl_s,
                deadline,
            } => {
                apply::lease_grant(self, id, ttl_s, |_| deadline).map(CommandResponse::LeaseGranted)
            }
            Command::LeaseKeepalive { id, deadline } => {
                apply::lease_keepalive(self, id, |_| deadline).map(CommandResponse::LeaseKeptAlive)
            }
            Command::LeaseKeepaliveIf {
                id,
                compare,
                renewed_at_ms,
            } => apply::lease_keepalive_if(self, id, compare, renewed_at_ms, |ttl_s| {
                renewed_at_ms.saturating_add(u64::from(ttl_s) * 1_000)
            })
            .map(CommandResponse::ConditionalLeaseKeptAlive),
            Command::LeaseRevoke { id } => {
                apply::lease_revoke(self, id).map(|()| CommandResponse::Done)
            }
            Command::LeaseExpire { ids, as_of_ms } => {
                apply::lease_expire(self, ids.into_iter().collect(), as_of_ms)
                    .map(|()| CommandResponse::Done)
            }
            Command::LeaseResetDeadlines { ids, deadline } => {
                apply::lease_reset_deadlines(self, ids, deadline).map(|()| CommandResponse::Done)
            }
            Command::Compact { floor } => {
                apply::compact(self, floor).map(|()| CommandResponse::Done)
            }
        }
    }
}

impl ApplyStorage for ApplyTables<'_> {
    type Deadline = u64;

    fn get(&self, key: &[u8]) -> Result<Option<KeyValue>, MetaError> {
        read_value(&self.kv, key).map_err(storage_error)
    }

    fn put(&mut self, entry: KeyValue, previous_lease: Option<LeaseId>) -> Result<(), MetaError> {
        if previous_lease != entry.lease {
            if let Some(id) = previous_lease {
                self.lease_keys
                    .remove(id, entry.key.as_slice())
                    .map_err(storage_error)?;
            }
            index_lease_key(&mut self.lease_keys, &entry).map_err(storage_error)?;
        }
        write_value(&mut self.kv, entry.key.as_slice(), &entry).map_err(storage_error)
    }

    fn delete(&mut self, key: &[u8]) -> Result<bool, MetaError> {
        let Some(value) = self.kv.remove(key).map_err(storage_error)? else {
            return Ok(false);
        };
        if let Some(id) = decode::<KeyValue>(value.value())
            .map_err(storage_error)?
            .lease
        {
            self.lease_keys.remove(id, key).map_err(storage_error)?;
        }
        Ok(true)
    }

    fn prefix_keys(&self, prefix: &[u8]) -> Result<Vec<Vec<u8>>, MetaError> {
        let mut keys = Vec::new();
        for row in self
            .kv
            .range((Included(prefix), Unbounded))
            .map_err(storage_error)?
        {
            let (key, _) = row.map_err(storage_error)?;
            if !key.value().starts_with(prefix) {
                break;
            }
            keys.push(key.value().to_vec());
        }
        Ok(keys)
    }

    fn leased_keys(&self, ids: &BTreeSet<LeaseId>) -> Result<Vec<Vec<u8>>, MetaError> {
        let mut keys = Vec::new();
        for &id in ids {
            for key in self.lease_keys.get(id).map_err(storage_error)? {
                keys.push(key.map_err(storage_error)?.value().to_vec());
            }
        }
        keys.sort_unstable();
        Ok(keys)
    }

    fn get_lease(&self, id: LeaseId) -> Result<Option<Lease>, MetaError> {
        read_value(&self.leases, id).map_err(storage_error)
    }

    fn put_lease(&mut self, id: LeaseId, lease: Lease) -> Result<(), MetaError> {
        if let Some(previous) = self.get_lease(id)? {
            if previous == lease {
                return Ok(());
            }
            self.deadlines
                .remove((previous.deadline, id))
                .map_err(storage_error)?;
        }
        self.deadlines
            .insert((lease.deadline, id), ())
            .map_err(storage_error)?;
        write_value(&mut self.leases, id, &lease).map_err(storage_error)
    }

    fn delete_lease(&mut self, id: LeaseId) -> Result<bool, MetaError> {
        let Some(value) = self.leases.remove(id).map_err(storage_error)? else {
            return Ok(false);
        };
        let lease: Lease = decode(value.value()).map_err(storage_error)?;
        self.deadlines
            .remove((lease.deadline, id))
            .map_err(storage_error)?;
        Ok(true)
    }

    fn revision(&self) -> Revision {
        self.state.revision
    }

    fn set_revision(&mut self, revision: Revision) {
        self.state.revision = revision;
    }

    fn floor(&self) -> Revision {
        self.state.floor
    }

    fn compact_history(&mut self, floor: Revision) -> Result<(), MetaError> {
        trim_history(&mut self.history, floor).map_err(storage_error)?;
        self.state.floor = floor;
        Ok(())
    }

    fn write_history(
        &mut self,
        revision: Revision,
        events: Vec<WatchEvent>,
    ) -> Result<(), MetaError> {
        write_history(&mut self.history, revision, &events).map_err(storage_error)?;
        if let Some(batches) = &mut self.watch_batches {
            batches.push(WatchBatch { revision, events });
        }
        Ok(())
    }
}

fn kv_rows(
    table: &impl ReadableTable<&'static [u8], &'static [u8]>,
    prefix: &[u8],
    start: Bound<&[u8]>,
    limit: usize,
) -> io::Result<Vec<KeyValue>> {
    let mut entries = Vec::new();
    for row in table
        .range((start, Unbounded))
        .map_err(io::Error::other)?
        .take(limit)
    {
        let (key, value) = row.map_err(io::Error::other)?;
        if !key.value().starts_with(prefix) {
            break;
        }
        entries.push(decode(value.value())?);
    }
    Ok(entries)
}

fn lease_rows(
    table: &impl ReadableTable<LeaseId, &'static [u8]>,
) -> io::Result<BTreeMap<LeaseId, Lease>> {
    table
        .iter()
        .map_err(io::Error::other)?
        .map(|row| {
            let (id, value) = row.map_err(io::Error::other)?;
            Ok((id.value(), decode(value.value())?))
        })
        .collect()
}

fn history_rows(
    table: &impl ReadableTable<(Revision, u64), &'static [u8]>,
    from: Revision,
) -> io::Result<Vec<WatchBatch>> {
    let mut batches: Vec<WatchBatch> = Vec::new();
    for row in table.range((from, 0)..).map_err(io::Error::other)? {
        let (key, value) = row.map_err(io::Error::other)?;
        let (revision, _) = key.value();
        let event = decode(value.value())?;
        if let Some(batch) = batches
            .last_mut()
            .filter(|batch| batch.revision == revision)
        {
            batch.events.push(event);
        } else {
            batches.push(WatchBatch {
                revision,
                events: vec![event],
            });
        }
    }
    Ok(batches)
}

fn write_history(
    table: &mut Table<'_, (Revision, u64), &'static [u8]>,
    revision: Revision,
    events: &[WatchEvent],
) -> io::Result<()> {
    for (position, event) in events.iter().enumerate() {
        write_value(table, (revision, position as u64), event)?;
    }
    Ok(())
}

fn trim_history(
    table: &mut Table<'_, (Revision, u64), &'static [u8]>,
    floor: Revision,
) -> io::Result<()> {
    table
        .retain_in(..(floor, 0), |_, _| false)
        .map_err(io::Error::other)
}

fn storage_error(err: impl fmt::Display) -> MetaError {
    MetaError::Storage(err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn older_redb_state_backfills_lease_indexes_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.redb");
        let old = Database::create(&path).unwrap();
        let txn = durable_write(&old).unwrap();
        write_value(
            &mut txn.open_table(LEASES).unwrap(),
            1,
            &Lease {
                ttl_s: 1,
                deadline: 1_000,
            },
        )
        .unwrap();
        write_value(
            &mut txn.open_table(KV).unwrap(),
            b"leased".as_slice(),
            &KeyValue {
                key: b"leased".to_vec(),
                value: vec![],
                create_revision: 1,
                mod_revision: 1,
                version: 1,
                lease: Some(1),
            },
        )
        .unwrap();
        txn.commit().unwrap();
        drop(old);

        let state = RedbStateMachine::open(&path, 100).unwrap();
        assert_eq!(state.due_leases(1_000, 10).unwrap(), vec![1]);
        let txn = state.db.begin_read().unwrap();
        let table = txn.open_multimap_table(LEASE_KEYS).unwrap();
        let mut keys = table.get(1).unwrap();
        assert_eq!(keys.next().unwrap().unwrap().value(), b"leased");
        assert!(keys.next().is_none());
    }
}
