use std::{
    fs::{self, File},
    io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use openraft::type_config::alias::SnapshotMetaOf;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use tempfile::{NamedTempFile, TempPath};
use tokio::sync::OwnedRwLockWriteGuard;

use crate::{apply, KeyValue, LeaseId, Revision, WatchEvent};

use super::{
    create_dir_durable, decode, invalid_data, state_machine::StateMeta, sync_parent, Lease,
    TypeConfig,
};

pub(super) const OUTGOING_DIR: &str = "snapshots";
const VERSION: &[u8] = b"CVMETA\x02";
const HASH_BYTES: usize = 32;
const LEASE_BYTES: u64 = 20;
const RECORD_LIMIT: usize = super::network::SNAPSHOT_CHUNK_BYTES;

/// An immutable, checksummed snapshot file, shared by active outgoing transfers.
#[derive(Clone)]
pub struct SnapshotData {
    file: Arc<SnapshotFile>,
    handoff: Option<Arc<SnapshotHandoff>>,
}

struct SnapshotHandoff {
    protocol: Mutex<Option<OwnedRwLockWriteGuard<()>>>,
}

struct SnapshotFile {
    path: TempPath,
    len: u64,
    digest: [u8; HASH_BYTES],
}

impl SnapshotData {
    /// The encoded snapshot length, including its internal checksum.
    pub fn len(&self) -> u64 {
        self.file.len
    }

    /// Whether the encoded snapshot is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// SHA-256 of the entire encoded snapshot.
    pub fn digest(&self) -> [u8; HASH_BYTES] {
        self.file.digest
    }

    pub(super) fn path(&self) -> PathBuf {
        self.file.path.to_path_buf()
    }

    pub(super) fn with_handoff(mut self, protocol: OwnedRwLockWriteGuard<()>) -> Self {
        self.handoff = Some(Arc::new(SnapshotHandoff {
            protocol: Mutex::new(Some(protocol)),
        }));
        self
    }

    pub(super) fn finish_handoff(&mut self) {
        if let Some(handoff) = self.handoff.take() {
            handoff
                .protocol
                .lock()
                .expect("snapshot handoff lock poisoned")
                .take();
        }
    }

    pub(super) fn read(
        &self,
        meta: &SnapshotMetaOf<TypeConfig>,
        visit: impl FnMut(Record) -> io::Result<()>,
    ) -> io::Result<StateMeta> {
        read_records(&self.file.path, self.len(), meta, visit)
    }

    pub(super) fn received(
        temp: NamedTempFile,
        len: u64,
        digest: [u8; HASH_BYTES],
        meta: &SnapshotMetaOf<TypeConfig>,
        data_dir: &Path,
    ) -> io::Result<(Self, StateMeta)> {
        let (actual, _) = checksums(temp.path(), len, true)?;
        if actual != digest {
            return Err(invalid_data("snapshot transfer digest mismatch"));
        }
        let state = read_records(temp.path(), len, meta, |_| Ok(()))?;
        temp.as_file().sync_all()?;
        let dir = data_dir.join(OUTGOING_DIR);
        create_dir_durable(&dir)?;
        let retained = temp_file(&dir, "cv-meta-snapshot-")?;
        fs::rename(temp.path(), retained.path())?;
        sync_parent(retained.path())?;
        sync_parent(temp.path())?;
        Ok((Self::new(retained, len, digest), state))
    }

    fn new(temp: NamedTempFile, len: u64, digest: [u8; HASH_BYTES]) -> Self {
        Self {
            file: Arc::new(SnapshotFile {
                path: temp.into_temp_path(),
                len,
                digest,
            }),
            handoff: None,
        }
    }
}

pub(super) fn temp_file(dir: &Path, prefix: &str) -> io::Result<NamedTempFile> {
    let file = tempfile::Builder::new().prefix(prefix).tempfile_in(dir)?;
    sync_parent(file.path())?;
    Ok(file)
}

pub(super) fn build(
    dir: &Path,
    state: &StateMeta,
    write_tables: impl FnOnce(&mut BufWriter<&mut File>) -> io::Result<()>,
) -> io::Result<SnapshotData> {
    let mut temp = temp_file(dir, "cv-meta-snapshot-")?;
    {
        let mut output = BufWriter::new(temp.as_file_mut());
        output.write_all(VERSION)?;
        frame(
            &mut output,
            &postcard::to_stdvec(state).map_err(io::Error::other)?,
        )?;
        write_tables(&mut output)?;
        output.flush()?;
    }
    let len = temp.as_file().metadata()?.len();
    let (digest, checksum) = checksums(temp.path(), len, false)?;
    temp.as_file_mut().write_all(&checksum)?;
    temp.as_file().sync_all()?;
    Ok(SnapshotData::new(temp, len + HASH_BYTES as u64, digest))
}

pub(super) fn frame(output: &mut impl Write, data: &[u8]) -> io::Result<()> {
    if data.len() > RECORD_LIMIT {
        return Err(invalid_data("snapshot record exceeds its size limit"));
    }
    output.write_all(&(data.len() as u32).to_le_bytes())?;
    output.write_all(data)
}

pub(super) fn lease(output: &mut impl Write, id: LeaseId, lease: Lease) -> io::Result<()> {
    output.write_all(&id.to_le_bytes())?;
    output.write_all(&lease.ttl_s.to_le_bytes())?;
    output.write_all(&lease.deadline.to_le_bytes())
}

pub(super) enum Record {
    Lease(LeaseId, Lease),
    Key(KeyValue),
    Event(Revision, u64, WatchEvent),
}

fn read_records(
    path: &Path,
    len: u64,
    meta: &SnapshotMetaOf<TypeConfig>,
    mut visit: impl FnMut(Record) -> io::Result<()>,
) -> io::Result<StateMeta> {
    let mut input = BufReader::new(File::open(path)?);
    if read_bytes::<{ VERSION.len() }>(&mut input)? != VERSION {
        return Err(invalid_data("unsupported metadata snapshot version"));
    }
    let mut scratch = Vec::new();
    let state: StateMeta = read_frame(&mut input, &mut scratch)?;
    if &state.snapshot_meta() != meta
        || state.floor > state.revision
        || state.revision > meta.last_log_id.map_or(0, |log| log.index)
        || meta
            .last_membership
            .log_id()
            .as_ref()
            .is_some_and(|membership| {
                meta.last_log_id
                    .as_ref()
                    .is_none_or(|last| membership > last || membership.index > last.index)
            })
    {
        return Err(invalid_data(
            "snapshot metadata does not match its state or log",
        ));
    }

    let membership = meta.last_membership.membership();
    let configurations = membership.get_joint_config();
    if meta.last_membership.log_id().is_some() {
        if configurations.is_empty()
            || configurations.iter().any(|voters| {
                voters.is_empty() || voters.iter().any(|id| membership.get_node(id).is_none())
            })
        {
            return Err(invalid_data("invalid snapshot membership configuration"));
        }
    } else if !configurations.is_empty() || membership.nodes().next().is_some() {
        return Err(invalid_data("snapshot membership is missing its log id"));
    }

    let count = read_u64(&mut input)?;
    let lease_start = input.stream_position()?;
    if count > len.saturating_sub(lease_start) / LEASE_BYTES {
        return Err(invalid_data("invalid snapshot lease count"));
    }
    let mut previous_id = None;
    for _ in 0..count {
        let id = read_u64(&mut input)?;
        let ttl_s = u32::from_le_bytes(read_bytes(&mut input)?);
        let deadline = read_u64(&mut input)?;
        if previous_id.is_some_and(|previous| previous >= id) || apply::validate_ttl(ttl_s).is_err()
        {
            return Err(invalid_data("invalid snapshot lease"));
        }
        previous_id = Some(id);
        visit(Record::Lease(id, Lease { ttl_s, deadline }))?;
    }

    let mut leases = BufReader::new(File::open(path)?);
    let mut previous_key: Option<Vec<u8>> = None;
    for _ in 0..read_u64(&mut input)? {
        let key: KeyValue = read_frame(&mut input, &mut scratch)?;
        if !valid_key(&key, state.revision)
            || previous_key
                .as_ref()
                .is_some_and(|previous| previous >= &key.key)
        {
            return Err(invalid_data("invalid snapshot key"));
        }
        if let Some(id) = key.lease {
            if !contains_lease(&mut leases, lease_start, count, id)? {
                return Err(invalid_data("snapshot key refers to a missing lease"));
            }
        }
        previous_key = Some(key.key.clone());
        visit(Record::Key(key))?;
    }

    let first = state.floor.max(1);
    let mut previous = None;
    for _ in 0..read_u64(&mut input)? {
        let revision = read_u64(&mut input)?;
        let position = read_u64(&mut input)?;
        let event: WatchEvent = read_frame(&mut input, &mut scratch)?;
        let sequential = match previous {
            None => revision == first && position == 0,
            Some((prior_rev, prior_pos)) if revision == prior_rev => {
                Some(position) == u64::checked_add(prior_pos, 1)
            }
            Some((prior_rev, _)) => {
                Some(revision) == u64::checked_add(prior_rev, 1) && position == 0
            }
        };
        let valid = match &event {
            WatchEvent::Put(entry) => entry.mod_revision == revision && valid_key(entry, revision),
            WatchEvent::Delete { key, mod_revision } => {
                *mod_revision == revision && apply::validate_key(key).is_ok()
            }
        };
        if !sequential || !valid || revision > state.revision {
            return Err(invalid_data("invalid snapshot watch history"));
        }
        previous = Some((revision, position));
        visit(Record::Event(revision, position, event))?;
    }
    if previous.map(|(revision, _)| revision) != (state.revision != 0).then_some(state.revision)
        || input.stream_position()? != len.saturating_sub(HASH_BYTES as u64)
    {
        return Err(invalid_data(
            "invalid snapshot history window or trailing bytes",
        ));
    }
    Ok(state)
}

fn valid_key(entry: &KeyValue, latest: Revision) -> bool {
    apply::validate_key(&entry.key).is_ok()
        && apply::validate_value(&entry.value).is_ok()
        && entry.create_revision != 0
        && entry.create_revision <= entry.mod_revision
        && entry.mod_revision <= latest
        && entry.version != 0
}

fn contains_lease(
    input: &mut (impl Read + Seek),
    start: u64,
    count: u64,
    id: u64,
) -> io::Result<bool> {
    let (mut low, mut high) = (0, count);
    while low < high {
        let midpoint = low + (high - low) / 2;
        input.seek(SeekFrom::Start(start + midpoint * LEASE_BYTES))?;
        match read_u64(input)?.cmp(&id) {
            std::cmp::Ordering::Equal => return Ok(true),
            std::cmp::Ordering::Less => low = midpoint + 1,
            std::cmp::Ordering::Greater => high = midpoint,
        }
    }
    Ok(false)
}

fn read_frame<T: DeserializeOwned>(input: &mut impl Read, scratch: &mut Vec<u8>) -> io::Result<T> {
    let len = u32::from_le_bytes(read_bytes(input)?) as usize;
    if len > RECORD_LIMIT {
        return Err(invalid_data("snapshot record exceeds its size limit"));
    }
    scratch.resize(len, 0);
    input.read_exact(scratch)?;
    decode(scratch)
}

fn read_bytes<const N: usize>(input: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn read_u64(input: &mut impl Read) -> io::Result<u64> {
    read_bytes(input).map(u64::from_le_bytes)
}

fn checksums(
    path: &Path,
    len: u64,
    verify: bool,
) -> io::Result<([u8; HASH_BYTES], [u8; HASH_BYTES])> {
    let mut input = File::open(path)?;
    if input.metadata()?.len() != len || verify && len < HASH_BYTES as u64 {
        return Err(invalid_data("snapshot length mismatch"));
    }
    let mut remaining = if verify { len - HASH_BYTES as u64 } else { len };
    let mut hasher = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    while remaining != 0 {
        let count = remaining.min(buffer.len() as u64) as usize;
        input.read_exact(&mut buffer[..count])?;
        hasher.update(&buffer[..count]);
        remaining -= count as u64;
    }
    let checksum: [u8; HASH_BYTES] = hasher.clone().finalize().into();
    if verify && read_bytes::<HASH_BYTES>(&mut input)? != checksum {
        return Err(invalid_data("snapshot internal checksum mismatch"));
    }
    hasher.update(checksum);
    Ok((hasher.finalize().into(), checksum))
}
