//! Persistent OpenRaft storage for the metadata service.

pub(crate) mod admin;
mod cluster_identity;
pub(crate) mod lease;
mod log_store;
pub(crate) mod network;
pub(crate) mod node;
mod origin_scope;
mod registry_scope;
mod server;
pub(crate) mod service_identity;
#[cfg(all(feature = "sim", tokio_unstable))]
#[doc(hidden)]
pub mod sim;
#[cfg(all(feature = "sim", tokio_unstable))]
mod sim_runtime;
mod snapshot;
mod snapshot_incoming;
mod state_machine;
mod types;
mod watch;

mod rpc {
    tonic::include_proto!("cloudverve.meta.v1");
}

use std::{
    fs::{self, File},
    io,
    path::Path,
};

use redb::{Database, Durability, Key, ReadableTable, Table, WriteTransaction};
use serde::{de::DeserializeOwned, Serialize};

pub use crate::command::Command;
pub use admin::{ClusterMember, ClusterStatus};
pub use log_store::RedbLogStore;
pub use snapshot::SnapshotData;
pub use state_machine::{RedbSnapshotBuilder, RedbStateMachine};
pub use types::{CommandResponse, CommandResult, Lease, MemberNode, TypeConfig};

#[cfg(test)]
mod tests;

fn create_dir_durable(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_dir() => return Ok(()),
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                path.display().to_string(),
            ))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    if let Some(parent) = path.parent() {
        create_dir_durable(parent)?;
    }
    match fs::create_dir(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists && path.is_dir() => {}
        Err(error) => return Err(error),
    }
    sync_parent(path)
}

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
    blocking_task(op).await?
}

async fn blocking_task<T: Send + 'static>(
    op: impl FnOnce() -> T + Send + 'static,
) -> io::Result<T> {
    // The simulator runs real redb I/O inline so its completion is ordered by
    // the simulated scheduler instead of a wall-clock worker thread.
    #[cfg(all(feature = "sim", tokio_unstable))]
    if sim_runtime::active() {
        return Ok(op());
    }
    tokio::task::spawn_blocking(op)
        .await
        .map_err(io::Error::other)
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
