//! Shared hybrid TLS 1.3 configuration for cloudverve endpoints.
//!
//! Session resumption is disabled for clients and servers so each new connection
//! performs a full handshake and revalidates the certificates it requires.
//!
//! Place private keys in trusted directory trees. The loader checks and pins the
//! immediate parent, and operators must ensure that untrusted users cannot
//! redirect path lookup through higher ancestors.

use std::{io, path::Path, sync::Arc};

use rustls::{
    client::{ResolvesClientCert, Resumption},
    crypto::{aws_lc_rs, CryptoProvider},
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    server::{
        NoServerSessionStorage, ResolvesServerCert, VerifierBuilderError, WebPkiClientVerifier,
    },
    sign::{CertifiedKey, SingleCertAndKey},
    version::TLS13,
    ClientConfig, RootCertStore, ServerConfig,
};
use zeroize::Zeroizing;

/// The server's policy for authenticating clients.
pub enum ClientAuth {
    /// Require a client certificate that chains to these trust anchors.
    Required(RootCertStore),
    /// Serve clients without requesting a certificate.
    None,
}

/// Builds a server configuration using the shared TLS policy.
/// Required client authentication fails to configure if the trust store is empty.
pub fn server_config(
    cert_resolver: Arc<dyn ResolvesServerCert>,
    client_auth: ClientAuth,
) -> Result<Arc<ServerConfig>, VerifierBuilderError> {
    let provider = provider();
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&TLS13])
        .expect("the shared provider supports TLS 1.3");
    let builder = match client_auth {
        ClientAuth::Required(roots) => builder.with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider).build()?,
        ),
        ClientAuth::None => builder.with_no_client_auth(),
    };
    let mut config = builder.with_cert_resolver(cert_resolver);
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}

/// Builds a client configuration using the shared TLS policy and supplied trust anchors.
pub fn client_config(
    roots: RootCertStore,
    client_cert: Option<Arc<dyn ResolvesClientCert>>,
) -> Arc<ClientConfig> {
    let builder = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])
        .expect("the shared provider supports TLS 1.3")
        .with_root_certificates(roots);
    let mut config = match client_cert {
        Some(resolver) => builder.with_client_cert_resolver(resolver),
        None => builder.with_no_client_auth(),
    };
    config.resumption = Resumption::disabled();
    Arc::new(config)
}

fn provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::X25519,
    ];
    Arc::new(provider)
}

/// Loads a nonempty PEM certificate chain in file order.
pub fn load_cert_chain(path: &Path) -> io::Result<Vec<CertificateDer<'static>>> {
    let chain = CertificateDer::pem_file_iter(path)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|err| io::Error::other(format!("{}: {err}", path.display())))?;
    if chain.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: no certificates found", path.display()),
        ));
    }
    Ok(chain)
}

/// Loads all certificates in a PEM file as trust anchors.
pub fn load_roots(path: &Path) -> io::Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for cert in load_cert_chain(path)? {
        roots.add(cert).map_err(io::Error::other)?;
    }
    Ok(roots)
}

/// Loads a PEM identity for use by a server or client and checks that its key matches.
pub fn load_cert_resolver(cert: &Path, key: &Path) -> io::Result<Arc<SingleCertAndKey>> {
    let chain = load_cert_chain(cert)?;
    let key = load_private_key(key)?;
    let signing_key = aws_lc_rs::sign::any_supported_type(&key).map_err(io::Error::other)?;
    let identity = CertifiedKey::new(chain, signing_key);
    identity.keys_match().map_err(io::Error::other)?;
    Ok(Arc::new(SingleCertAndKey::from(identity)))
}

/// Loads exactly one PEM private key from an owner-only regular file.
/// The key and its immediate directory must be owned by root or the effective user.
/// The directory must disallow group and other writes. Higher ancestors must be trusted.
/// The returned DER is zeroized on drop.
#[cfg(unix)]
pub fn load_private_key(path: &Path) -> io::Result<Zeroizing<PrivateKeyDer<'static>>> {
    use rustix::{
        fs::{open, openat, Mode, OFlags},
        process::geteuid,
    };
    use std::{fs::File, io::Read, os::unix::fs::MetadataExt, path::PathBuf};

    let name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "TLS key path requires a file name",
        )
    })?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    // Drop trailing separators and dot components so O_NOFOLLOW checks the directory itself.
    let directory_path: PathBuf = parent.components().collect();
    let directory = File::from(open(
        &directory_path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let euid = geteuid().as_raw();
    let trusted_owner = |uid| uid == 0 || uid == euid;
    let metadata = directory.metadata()?;
    if !trusted_owner(metadata.uid()) || metadata.mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TLS key directory must have a trusted owner and disallow group and other writes",
        ));
    }

    let mut file = File::from(openat(
        &directory,
        name,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )?);
    let metadata = file.metadata()?;
    if !metadata.is_file() || !trusted_owner(metadata.uid()) || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TLS key must be an owner-only regular file",
        ));
    }
    let mut pem = Zeroizing::new(Vec::new());
    file.read_to_end(&mut pem)?;
    parse_private_key(&pem)
}

#[cfg(unix)]
fn parse_private_key(pem: &[u8]) -> io::Result<Zeroizing<PrivateKeyDer<'static>>> {
    let invalid_key = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "expected one TLS private key PEM block",
        )
    };
    let pem = pem.trim_ascii();
    let mut lines = pem.split(|byte| matches!(byte, b'\n' | b'\r'));
    let begin = lines
        .next()
        .and_then(|line| line.trim_ascii_end().strip_prefix(b"-----BEGIN "));
    let end = lines
        .next_back()
        .and_then(|line| line.strip_prefix(b"-----END "));
    // The rustls parser scans for a key. Check the envelope so it cannot skip other data.
    if begin.is_none() || begin != end || lines.any(|line| line.contains(&b'-')) {
        return Err(invalid_key());
    }
    let key = PrivateKeyDer::from_pem_slice(pem)
        .map(Zeroizing::new)
        .map_err(|_| invalid_key())?;
    if key.secret_der().is_empty() {
        return Err(invalid_key());
    }
    Ok(key)
}

/// Returns an error when owner-only file permissions cannot be checked on this platform.
#[cfg(not(unix))]
pub fn load_private_key(_path: &Path) -> io::Result<Zeroizing<PrivateKeyDer<'static>>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TLS key permission checks require Unix",
    ))
}

#[cfg(test)]
mod tests;
