//! Persistent OpenRaft storage for the metadata service.

mod log_store;
mod state_machine;
mod types;

use std::{fs::File, io, path::Path};

use redb::{Database, Durability, Key, ReadableTable, Table, WriteTransaction};
use serde::{de::DeserializeOwned, Serialize};

pub use log_store::RedbLogStore;
pub use state_machine::{RedbSnapshotBuilder, RedbStateMachine, SnapshotData};
pub use types::{Command, CommandResponse, CommandResult, Lease, TypeConfig};

#[cfg(test)]
mod tests;

fn sync_parent(path: &Path) -> io::Result<()> {
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    File::open(dir)?.sync_all()
}

fn durable_write(db: &Database) -> io::Result<WriteTransaction> {
    let mut txn = db.begin_write().map_err(io::Error::other)?;
    txn.set_durability(Durability::Immediate)
        .map_err(io::Error::other)?;
    Ok(txn)
}

async fn blocking<T: Send + 'static>(
    op: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    tokio::task::spawn_blocking(op)
        .await
        .map_err(io::Error::other)?
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> io::Result<T> {
    let (value, remainder) = postcard::take_from_bytes(bytes).map_err(invalid_data)?;
    if !remainder.is_empty() {
        return Err(invalid_data("unexpected bytes after postcard value"));
    }
    Ok(value)
}

fn invalid_data(reason: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn read_value<K: Key + 'static, T: DeserializeOwned>(
    table: &impl ReadableTable<K, &'static [u8]>,
    key: K::SelfType<'_>,
) -> io::Result<Option<T>> {
    table
        .get(key)
        .map_err(io::Error::other)?
        .map(|value| decode(value.value()))
        .transpose()
}

fn write_value<K: Key + 'static, T: Serialize>(
    table: &mut Table<'_, K, &'static [u8]>,
    key: K::SelfType<'_>,
    value: &T,
) -> io::Result<()> {
    let bytes = postcard::to_stdvec(value).map_err(io::Error::other)?;
    table
        .insert(key, bytes.as_slice())
        .map_err(io::Error::other)?;
    Ok(())
}
