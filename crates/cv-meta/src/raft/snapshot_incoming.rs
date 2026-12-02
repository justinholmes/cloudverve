use std::{
    collections::HashMap,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use tempfile::NamedTempFile;
use tokio::{sync::OwnedMutexGuard, time::Instant};

use super::{
    create_dir_durable,
    snapshot::{temp_file, OUTGOING_DIR},
    sync_parent,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct TransferKey {
    pub(super) leader: u64,
    pub(super) snapshot: [u8; 32],
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct TransferHeader {
    pub(super) len: u64,
    pub(super) digest: [u8; 32],
}

pub(super) struct IncomingSnapshots {
    dir: PathBuf,
    quota: u64,
    max_transfers: usize,
    ttl: Duration,
    records: Mutex<HashMap<TransferKey, Slot>>,
}

struct Slot {
    len: u64,
    pending: Arc<tokio::sync::Mutex<Partial>>,
}

struct Partial {
    file: Option<NamedTempFile>,
    header: TransferHeader,
    offset: u64,
    updated: Instant,
}

#[derive(Debug)]
pub(super) enum StageError {
    Busy,
    TooLarge,
    Quota,
    Io(io::Error),
}

impl From<io::Error> for StageError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl IncomingSnapshots {
    pub(super) fn open(
        data_dir: &Path,
        quota: u64,
        max_transfers: usize,
        ttl: Duration,
    ) -> io::Result<Self> {
        let dir = data_dir.join("snapshots-incoming");
        create_dir_durable(&dir)?;
        // The database files are locked by this node before opening the staging area.
        remove_abandoned(&dir, "partial-")?;
        let outgoing = data_dir.join(OUTGOING_DIR);
        create_dir_durable(&outgoing)?;
        remove_abandoned(&outgoing, "cv-meta-snapshot-")?;
        Ok(Self {
            dir,
            quota,
            max_transfers,
            ttl,
            records: Mutex::default(),
        })
    }

    pub(super) fn prepare(
        self: &Arc<Self>,
        key: TransferKey,
        header: TransferHeader,
    ) -> Result<Transfer, StageError> {
        if header.len > self.quota {
            return Err(StageError::TooLarge);
        }
        let now = Instant::now();
        let mut records = self.records.lock().expect("snapshot staging lock poisoned");
        self.expire_records(&mut records, now);
        if let Some(slot) = records.get(&key) {
            let mut pending = Arc::clone(&slot.pending)
                .try_lock_owned()
                .map_err(|_| StageError::Busy)?;
            if pending.header == header && pending.file.is_some() {
                pending.updated = now;
                return Ok(self.transfer(key, pending));
            }
            // A different length or digest cannot resume the previous bytes.
            records.remove(&key);
        }
        let reserved: u64 = records.values().map(|slot| slot.len).sum();
        if header.len == 0
            || header.len > self.quota - reserved
            || records.len() >= self.max_transfers
        {
            return Err(StageError::Quota);
        }
        let file = temp_file(&self.dir, "partial-")?;
        let entry = Arc::new(tokio::sync::Mutex::new(Partial {
            file: Some(file),
            header,
            offset: 0,
            updated: now,
        }));
        let pending = Arc::clone(&entry)
            .try_lock_owned()
            .expect("new transfer is unlocked");
        records.insert(
            key,
            Slot {
                len: header.len,
                pending: entry,
            },
        );
        Ok(self.transfer(key, pending))
    }

    fn transfer(self: &Arc<Self>, key: TransferKey, pending: OwnedMutexGuard<Partial>) -> Transfer {
        Transfer {
            key,
            staging: Arc::clone(self),
            pending,
        }
    }

    fn expire_records(&self, records: &mut HashMap<TransferKey, Slot>, now: Instant) {
        records.retain(|_, slot| {
            slot.pending.try_lock().map_or(true, |pending| {
                pending.file.is_some() && now.saturating_duration_since(pending.updated) < self.ttl
            })
        });
    }

    pub(super) fn transfer_ttl(&self) -> Duration {
        self.ttl
    }

    pub(super) async fn expire_idle(self: &Arc<Self>) {
        let interval = (self.ttl / 2).clamp(Duration::from_millis(1), Duration::from_secs(30));
        loop {
            tokio::time::sleep(interval).await;
            let staging = Arc::clone(self);
            let _ = tokio::task::spawn_blocking(move || {
                let mut records = staging
                    .records
                    .lock()
                    .expect("snapshot staging lock poisoned");
                staging.expire_records(&mut records, Instant::now());
            })
            .await;
        }
    }
}

pub(super) struct Transfer {
    key: TransferKey,
    staging: Arc<IncomingSnapshots>,
    pending: OwnedMutexGuard<Partial>,
}

impl Transfer {
    pub(super) fn offset(&self) -> u64 {
        self.pending.offset
    }

    pub(super) fn header(&self) -> TransferHeader {
        self.pending.header
    }

    pub(super) fn push(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        if data.is_empty()
            || data.len() > super::network::SNAPSHOT_CHUNK_BYTES
            || offset != self.offset()
            || data.len() as u64 > self.header().len - self.offset()
        {
            self.discard();
            return Err(super::invalid_data("invalid snapshot chunk"));
        }
        let result = self
            .pending
            .file
            .as_mut()
            .expect("snapshot transfer file")
            .write_all(data);
        if result.is_ok() {
            self.pending.offset += data.len() as u64;
            self.pending.updated = Instant::now();
        } else {
            self.discard();
        }
        result
    }

    pub(super) fn discard(&mut self) {
        self.pending.file.take();
    }

    pub(super) fn take_file(&mut self) -> NamedTempFile {
        self.pending
            .file
            .take()
            .expect("completed snapshot transfer file")
    }

    pub(super) fn data_dir(&self) -> &Path {
        self.staging
            .dir
            .parent()
            .expect("staging directory has a parent")
    }
}

impl Drop for Transfer {
    fn drop(&mut self) {
        if self.pending.file.is_none() {
            // Cleanup also sweeps empty slots if a different request owns the registry lock.
            if let Ok(mut records) = self.staging.records.try_lock() {
                records.remove(&self.key);
            }
        }
    }
}

fn remove_abandoned(dir: &Path, prefix: &str) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(prefix))
            && entry.file_type()?.is_file()
        {
            fs::remove_file(entry.path())?;
            sync_parent(&entry.path())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_enforces_quota_digest_and_expiry() {
        let root = tempfile::tempdir().unwrap();
        let ttl = Duration::from_secs(10);
        let staging = Arc::new(IncomingSnapshots::open(root.path(), 10, 2, ttl).unwrap());
        let key = TransferKey {
            leader: 1,
            snapshot: [1; 32],
        };
        let other = TransferKey {
            leader: 2,
            snapshot: [1; 32],
        };
        let header = TransferHeader {
            len: 6,
            digest: [3; 32],
        };
        let mut first = staging.prepare(key, header).unwrap();
        first.push(0, b"abc").unwrap();
        assert!(matches!(
            staging.prepare(key, header),
            Err(StageError::Busy)
        ));
        assert!(matches!(
            staging.prepare(other, header),
            Err(StageError::Quota)
        ));
        drop(first);
        let resumed = staging.prepare(key, header).unwrap();
        assert_eq!(resumed.offset(), 3);
        drop(resumed);
        let reset = staging
            .prepare(
                key,
                TransferHeader {
                    digest: [4; 32],
                    ..header
                },
            )
            .unwrap();
        assert_eq!(reset.offset(), 0);
        drop(reset);
        staging.expire_records(&mut staging.records.lock().unwrap(), Instant::now() + ttl);
        assert_eq!(
            fs::read_dir(root.path().join("snapshots-incoming"))
                .unwrap()
                .count(),
            0
        );
        assert_eq!(staging.prepare(other, header).unwrap().offset(), 0);
    }
}
