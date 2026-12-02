use std::{io, path::Path};

use rustls::{pki_types::CertificateDer, RootCertStore};

use crate::{
    certificate::{Identity, Scope},
    Result,
};

#[cfg(unix)]
pub(crate) use unix::{load_scoped, store};

#[cfg(all(test, unix))]
pub(crate) fn load(
    path: &Path,
    node_id: &str,
    roots: &RootCertStore,
    now: u64,
) -> Result<Identity> {
    load_scoped(path, node_id, Scope::Node, roots, now)
}

#[cfg(not(unix))]
pub(crate) fn load_scoped(
    _path: &Path,
    _node_id: &str,
    _scope: Scope,
    _roots: &RootCertStore,
    _now: u64,
) -> Result<Identity> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "a Unix node cache is required").into())
}

#[cfg(not(unix))]
pub(crate) fn store(_path: &Path, _key: &[u8], _chain: &[CertificateDer<'_>]) -> Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "a Unix node cache is required").into())
}

#[cfg(unix)]
mod unix {
    use super::*;
    use crate::Error;
    use rustix::fs::{open, Mode, OFlags};
    use std::{
        fs::{File, Permissions},
        io::{Read, Write},
        os::unix::fs::PermissionsExt,
    };
    use zeroize::Zeroizing;

    // The tag is followed by length-prefixed DER records: PKCS#8 key, then the leaf
    // and its CA chain in TLS order. Binary DER avoids extra plaintext key copies.
    const FORMAT: &[u8] = b"CVPKI\x01";
    const MAX_CACHE_BYTES: usize = 1024 * 1024;
    const PRIVATE_MODE: u32 = 0o600;

    pub(crate) fn load_scoped(
        path: &Path,
        node_id: &str,
        scope: Scope,
        roots: &RootCertStore,
        now: u64,
    ) -> Result<Identity> {
        let fd = open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)?;
        let mut file = File::from(fd);
        let metadata = file.metadata()?;
        let len = usize::try_from(metadata.len()).map_err(|_| Error::InvalidIdentity)?;
        if !metadata.is_file()
            || metadata.permissions().mode() & 0o7777 != PRIVATE_MODE
            || len > MAX_CACHE_BYTES
        {
            return Err(Error::InvalidIdentity);
        }

        let mut buffer = Zeroizing::new(vec![0; len]);
        file.read_exact(&mut buffer).map_err(|error| {
            if error.kind() == io::ErrorKind::UnexpectedEof {
                Error::InvalidIdentity
            } else {
                Error::Cache(error)
            }
        })?;
        let mut trailing = Zeroizing::new([0]);
        if file.read(&mut *trailing)? != 0 {
            return Err(Error::InvalidIdentity);
        }
        let records = buffer.strip_prefix(FORMAT).ok_or(Error::InvalidIdentity)?;
        let (key, mut records) = take_record(records)?;
        let mut chain = Vec::new();
        while !records.is_empty() {
            let (cert, rest) = take_record(records)?;
            chain.push(CertificateDer::from(cert.to_vec()));
            records = rest;
        }
        Identity::new_scoped(chain, key, node_id, scope, roots, now)
    }

    fn take_record(bytes: &[u8]) -> Result<(&[u8], &[u8])> {
        let (len, bytes) = bytes
            .split_first_chunk::<4>()
            .ok_or(Error::InvalidIdentity)?;
        let len = u32::from_be_bytes(*len) as usize;
        if len == 0 {
            return Err(Error::InvalidIdentity);
        }
        bytes.split_at_checked(len).ok_or(Error::InvalidIdentity)
    }

    pub(crate) fn store(path: &Path, key: &[u8], chain: &[CertificateDer<'_>]) -> Result<()> {
        store_and_sync(path, key, chain, File::sync_all)
    }

    pub(crate) fn store_and_sync(
        path: &Path,
        key: &[u8],
        chain: &[CertificateDer<'_>],
        sync_parent: impl FnOnce(&File) -> io::Result<()>,
    ) -> Result<()> {
        let records = std::iter::once(key).chain(chain.iter().map(AsRef::as_ref));
        let mut available = MAX_CACHE_BYTES - FORMAT.len();
        for record in records.clone() {
            available = available
                .checked_sub(record.len())
                .and_then(|left| left.checked_sub(4))
                .ok_or(Error::InvalidIdentity)?;
        }

        let parent = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let dir = File::open(parent)?;
        let mode = Permissions::from_mode(PRIVATE_MODE);
        let mut staged = tempfile::Builder::new()
            .permissions(mode.clone())
            .tempfile_in(parent)?;
        staged.as_file().set_permissions(mode)?;
        staged.write_all(FORMAT)?;
        for record in records {
            staged.write_all(&(record.len() as u32).to_be_bytes())?;
            staged.write_all(record)?;
        }
        staged.as_file().sync_all()?;
        staged.persist(path).map_err(|error| error.error)?;
        sync_parent(&dir)?;
        Ok(())
    }
}

#[cfg(all(test, unix))]
pub(crate) use unix::store_and_sync;
