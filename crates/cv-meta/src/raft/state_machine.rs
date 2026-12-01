use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, io,
    ops::Bound::{Included, Unbounded},
    path::Path,
    sync::{Arc, Mutex},
};

use futures::{Stream, TryStreamExt};
use openraft::{
    entry::EntryPayload,
    storage::{ApplyResponder, EntryResponder, RaftStateMachine},
    type_config::alias::{LogIdOf, SnapshotMetaOf, SnapshotOf, StoredMembershipOf},
    RaftSnapshotBuilder,
};
use redb::{Database, ReadTransaction, ReadableDatabase, ReadableTable, Table, TableDefinition};
use serde::{Deserialize, Serialize};

use crate::{
    apply::{self, ApplyStorage},
    KeyValue, LeaseId, MetaError, Op, Revision, WatchBatch, WatchEvent,
};

use super::{
    blocking, decode, durable_write, invalid_data, read_value, write_value, Command,
    CommandResponse, CommandResult, Lease, TypeConfig,
};

const KV: TableDefinition<&[u8], &[u8]> = TableDefinition::new("kv");
const LEASES: TableDefinition<LeaseId, &[u8]> = TableDefinition::new("leases");
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
// Keying by revision and position lets a revision span any number of values.
const HISTORY: TableDefinition<(Revision, u64), &[u8]> = TableDefinition::new("watch_history");
const STATE: &str = "state";
const SNAPSHOT_HEADER: &[u8] = b"CVMETA\x01";

/// The versioned snapshot bytes shared by outgoing transfers.
pub type SnapshotData = Arc<[u8]>;

type Snapshot = SnapshotOf<TypeConfig, SnapshotData>;
type PendingResponse = (Option<ApplyResponder<TypeConfig>>, CommandResult);

#[derive(Default, Serialize, Deserialize)]
struct StateMeta {
    revision: Revision,
    floor: Revision,
    last_applied: Option<LogIdOf<TypeConfig>>,
    last_membership: StoredMembershipOf<TypeConfig>,
}

impl StateMeta {
    fn read(table: &impl ReadableTable<&'static str, &'static [u8]>) -> io::Result<Self> {
        Ok(read_value(table, STATE)?.unwrap_or_default())
    }

    fn snapshot_meta(&self) -> SnapshotMetaOf<TypeConfig> {
        SnapshotMetaOf::<TypeConfig> {
            last_log_id: self.last_applied,
            last_membership: self.last_membership.clone(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct SnapshotPayload {
    state: StateMeta,
    kv: Vec<KeyValue>,
    leases: BTreeMap<LeaseId, Lease>,
    history: Vec<WatchBatch>,
}

impl SnapshotPayload {
    fn from_read(txn: &ReadTransaction) -> io::Result<Self> {
        let state = StateMeta::read(&txn.open_table(META).map_err(io::Error::other)?)?;
        Ok(Self {
            kv: kv_rows(
                &txn.open_table(KV).map_err(io::Error::other)?,
                b"",
                usize::MAX,
            )?,
            leases: lease_rows(&txn.open_table(LEASES).map_err(io::Error::other)?)?,
            history: history_rows(
                &txn.open_table(HISTORY).map_err(io::Error::other)?,
                state.floor,
            )?,
            state,
        })
    }

    fn encode(&self) -> io::Result<SnapshotData> {
        let bytes =
            postcard::to_extend(self, SNAPSHOT_HEADER.to_vec()).map_err(io::Error::other)?;
        Ok(bytes.into())
    }

    fn validate(&self, meta: &SnapshotMetaOf<TypeConfig>) -> io::Result<()> {
        if self.state.snapshot_meta() != *meta {
            return Err(invalid_data("snapshot metadata does not match the payload"));
        }
        let StateMeta {
            revision, floor, ..
        } = self.state;
        let first = floor.max(1);
        let count = revision.saturating_sub(first - 1);
        if floor > revision || self.history.len() as u64 != count {
            return Err(invalid_data("snapshot has an invalid watch history window"));
        }
        for (index, batch) in self.history.iter().enumerate() {
            if batch.revision != first + index as u64
                || batch.events.is_empty()
                || batch.events.iter().any(|event| match event {
                    WatchEvent::Put(entry) => entry.mod_revision != batch.revision,
                    WatchEvent::Delete { mod_revision, .. } => *mod_revision != batch.revision,
                })
            {
                return Err(invalid_data("snapshot has an invalid watch batch"));
            }
        }
        if self
            .leases
            .values()
            .any(|lease| !(1..=3600).contains(&lease.ttl_s))
            || self.kv.windows(2).any(|pair| pair[0].key >= pair[1].key)
            || self.kv.iter().any(|entry| {
                apply::validate_key(&entry.key).is_err()
                    || apply::validate_value(&entry.value).is_err()
                    || entry.create_revision == 0
                    || entry.create_revision > entry.mod_revision
                    || entry.mod_revision > revision
                    || entry.version == 0
                    || entry.lease.is_some_and(|id| !self.leases.contains_key(&id))
            })
        {
            return Err(invalid_data("snapshot has invalid key or lease data"));
        }
        Ok(())
    }
}

/// A persistent state machine for committed metadata commands.
pub struct RedbStateMachine {
    db: Arc<Database>,
    history_revisions: u64,
    // The durable tables can rebuild a snapshot when OpenRaft recovers purged logs.
    current_snapshot: Arc<Mutex<Option<Snapshot>>>,
}

impl RedbStateMachine {
    /// Opens or creates the state database at the given file path.
    ///
    /// Watch history retains up to `history_revisions` revisions, with a minimum window of one.
    pub fn open(path: impl AsRef<Path>, history_revisions: u64) -> io::Result<Self> {
        let db = Database::create(path).map_err(io::Error::other)?;
        let txn = durable_write(&db)?;
        txn.open_table(KV).map_err(io::Error::other)?;
        txn.open_table(LEASES).map_err(io::Error::other)?;
        {
            let mut table = txn.open_table(META).map_err(io::Error::other)?;
            let mut state = StateMeta::read(&table)?;
            let mut history = txn.open_table(HISTORY).map_err(io::Error::other)?;
            let floor = apply::retention_floor(state.revision, history_revisions);
            if floor > state.floor {
                trim_history(&mut history, floor)?;
                state.floor = floor;
                write_value(&mut table, STATE, &state)?;
            }
        }
        txn.commit().map_err(io::Error::other)?;
        Ok(Self {
            db: Arc::new(db),
            history_revisions,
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
        apply::validate_prefix(prefix)?;
        let txn = self.db.begin_read().map_err(storage_error)?;
        let state = StateMeta::read(&txn.open_table(META).map_err(storage_error)?)
            .map_err(storage_error)?;
        let entries = kv_rows(&txn.open_table(KV).map_err(storage_error)?, prefix, limit)
            .map_err(storage_error)?;
        Ok((entries, state.revision))
    }

    /// Lists the applied leases and their proposer-assigned deadlines.
    pub fn leases(&self) -> Result<BTreeMap<LeaseId, Lease>, MetaError> {
        let txn = self.db.begin_read().map_err(storage_error)?;
        lease_rows(&txn.open_table(LEASES).map_err(storage_error)?).map_err(storage_error)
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

    fn builder(&self) -> RedbSnapshotBuilder {
        RedbSnapshotBuilder {
            read: Arc::new(self.db.begin_read().map_err(io::Error::other)),
            current_snapshot: Arc::clone(&self.current_snapshot),
        }
    }

    #[cfg(test)]
    pub(super) fn apply_entries(
        &self,
        entries: Vec<EntryResponder<TypeConfig>>,
    ) -> io::Result<Vec<PendingResponse>> {
        apply_batch(&self.db, self.history_revisions, entries)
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
        let history_revisions = self.history_revisions;
        let responses = blocking(move || apply_batch(&db, history_revisions, entries)).await?;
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
        snapshot: SnapshotData,
    ) -> io::Result<()> {
        let db = Arc::clone(&self.db);
        let current_snapshot = Arc::clone(&self.current_snapshot);
        let meta = meta.clone();
        let history_revisions = self.history_revisions;
        blocking(move || {
            let bytes = snapshot
                .strip_prefix(SNAPSHOT_HEADER)
                .ok_or_else(|| invalid_data("unsupported metadata snapshot header"))?;
            let mut payload: SnapshotPayload = decode(bytes)?;
            payload.validate(&meta)?;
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
            if payload.state.revision < previous.revision {
                return Err(invalid_data(
                    "snapshot would move the metadata revision backwards",
                ));
            }
            let floor = apply::retention_floor(payload.state.revision, history_revisions)
                .max(previous.floor);
            let snapshot = if floor > payload.state.floor {
                payload.state.floor = floor;
                payload.history.retain(|batch| batch.revision >= floor);
                payload.encode()?
            } else {
                snapshot
            };

            txn.delete_table(KV).map_err(io::Error::other)?;
            txn.delete_table(LEASES).map_err(io::Error::other)?;
            txn.delete_table(HISTORY).map_err(io::Error::other)?;
            {
                let mut kv = txn.open_table(KV).map_err(io::Error::other)?;
                for entry in payload.kv {
                    write_value(&mut kv, entry.key.as_slice(), &entry)?;
                }
                let mut leases = txn.open_table(LEASES).map_err(io::Error::other)?;
                for (id, lease) in payload.leases {
                    write_value(&mut leases, id, &lease)?;
                }
                let mut history = txn.open_table(HISTORY).map_err(io::Error::other)?;
                for batch in payload.history {
                    write_history(&mut history, batch.revision, batch.events)?;
                }
                let mut table = txn.open_table(META).map_err(io::Error::other)?;
                write_value(&mut table, STATE, &payload.state)?;
            }
            txn.commit().map_err(io::Error::other)?;
            *current = Some(Snapshot { meta, snapshot });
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
    read: Arc<io::Result<ReadTransaction>>,
    current_snapshot: Arc<Mutex<Option<Snapshot>>>,
}

impl RaftSnapshotBuilder<TypeConfig> for RedbSnapshotBuilder {
    type SnapshotData = SnapshotData;

    async fn build_snapshot(&mut self) -> io::Result<Snapshot> {
        let read = Arc::clone(&self.read);
        let current_snapshot = Arc::clone(&self.current_snapshot);
        blocking(move || {
            let read = read
                .as_ref()
                .as_ref()
                .map_err(|err| io::Error::new(err.kind(), err.to_string()))?;
            let payload = SnapshotPayload::from_read(read)?;
            let snapshot = Snapshot {
                meta: payload.state.snapshot_meta(),
                snapshot: payload.encode()?,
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

fn apply_batch(
    db: &Database,
    history_revisions: u64,
    entries: Vec<EntryResponder<TypeConfig>>,
) -> io::Result<Vec<PendingResponse>> {
    let txn = durable_write(db)?;
    let mut responses = Vec::with_capacity(entries.len());
    {
        let mut table = txn.open_table(META).map_err(io::Error::other)?;
        let mut storage = ApplyTables {
            kv: txn.open_table(KV).map_err(io::Error::other)?,
            leases: txn.open_table(LEASES).map_err(io::Error::other)?,
            history: txn.open_table(HISTORY).map_err(io::Error::other)?,
            state: StateMeta::read(&table)?,
            history_revisions,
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
    }
    txn.commit().map_err(io::Error::other)?;
    Ok(responses)
}

struct ApplyTables<'a> {
    kv: Table<'a, &'static [u8], &'static [u8]>,
    leases: Table<'a, LeaseId, &'static [u8]>,
    history: Table<'a, (Revision, u64), &'static [u8]>,
    state: StateMeta,
    history_revisions: u64,
}

impl ApplyTables<'_> {
    fn apply(&mut self, command: Command) -> CommandResult {
        match command {
            Command::Txn {
                compares,
                success,
                failure,
            } => apply::txn(self, compares, success, failure).map(CommandResponse::Txn),
            Command::Put { key, value, lease } => {
                apply::txn(self, vec![], vec![Op::Put { key, value, lease }], vec![])
                    .map(|result| CommandResponse::Revision(result.revision))
            }
            Command::Delete { key } => apply::txn(self, vec![], vec![Op::Delete { key }], vec![])
                .map(|result| CommandResponse::Revision(result.revision)),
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
            Command::LeaseRevoke { id } => {
                apply::lease_revoke(self, id).map(|()| CommandResponse::Done)
            }
            Command::LeaseExpire { ids } => {
                apply::lease_expire(self, ids.into_iter().collect()).map(|()| CommandResponse::Done)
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

    fn put(&mut self, entry: KeyValue) -> Result<(), MetaError> {
        write_value(&mut self.kv, entry.key.as_slice(), &entry).map_err(storage_error)
    }

    fn delete(&mut self, key: &[u8]) -> Result<bool, MetaError> {
        Ok(self.kv.remove(key).map_err(storage_error)?.is_some())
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
        for row in self.kv.iter().map_err(storage_error)? {
            let (key, encoded) = row.map_err(storage_error)?;
            let entry: KeyValue = decode(encoded.value()).map_err(storage_error)?;
            if entry.lease.is_some_and(|id| ids.contains(&id)) {
                keys.push(key.value().to_vec());
            }
        }
        Ok(keys)
    }

    fn get_lease(&self, id: LeaseId) -> Result<Option<Lease>, MetaError> {
        read_value(&self.leases, id).map_err(storage_error)
    }

    fn put_lease(&mut self, id: LeaseId, lease: Lease) -> Result<(), MetaError> {
        write_value(&mut self.leases, id, &lease).map_err(storage_error)
    }

    fn delete_lease(&mut self, id: LeaseId) -> Result<bool, MetaError> {
        Ok(self.leases.remove(id).map_err(storage_error)?.is_some())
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

    fn history_revisions(&self) -> u64 {
        self.history_revisions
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
        write_history(&mut self.history, revision, events).map_err(storage_error)
    }
}

fn kv_rows(
    table: &impl ReadableTable<&'static [u8], &'static [u8]>,
    prefix: &[u8],
    limit: usize,
) -> io::Result<Vec<KeyValue>> {
    let mut entries = Vec::new();
    for row in table
        .range((Included(prefix), Unbounded))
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
    events: Vec<WatchEvent>,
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
