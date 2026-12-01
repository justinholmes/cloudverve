use std::{io, path::PathBuf, sync::Arc};

use rustls::{
    crypto::{aws_lc_rs, CryptoProvider},
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    server::WebPkiClientVerifier,
    version::TLS13,
    ClientConfig, RootCertStore, ServerConfig,
};
use serde::{Deserialize, Serialize};

/// PEM files containing the cluster CA, this node's certificate chain, and its private key.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsPaths {
    /// Trust anchors used to authenticate peers on both sides of the connection.
    pub ca: PathBuf,
    /// Node certificate followed by any intermediate certificates.
    pub cert: PathBuf,
    /// Private key for the node certificate.
    pub key: PathBuf,
}

pub(crate) fn configs(paths: &TlsPaths) -> io::Result<(Arc<ServerConfig>, Arc<ClientConfig>)> {
    let mut roots = RootCertStore::empty();
    for cert in certificates(&paths.ca)? {
        roots.add(cert).map_err(io::Error::other)?;
    }
    let chain = certificates(&paths.cert)?;
    let key =
        PrivateKeyDer::from_pem_file(&paths.key).map_err(|err| file_error(&paths.key, err))?;
    let provider = provider();

    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots.clone()), Arc::clone(&provider))
            .build()
            .map_err(io::Error::other)?;
    let mut server = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&TLS13])
        .map_err(io::Error::other)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain.clone(), key.clone_key())
        .map_err(io::Error::other)?;
    let mut client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
        .map_err(io::Error::other)?;
    server.alpn_protocols = vec![b"h2".to_vec()];
    client.alpn_protocols = vec![b"h2".to_vec()];
    Ok((Arc::new(server), Arc::new(client)))
}

fn provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::X25519,
    ];
    Arc::new(provider)
}

fn certificates(path: &std::path::Path) -> io::Result<Vec<CertificateDer<'static>>> {
    let chain = CertificateDer::pem_file_iter(path)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|err| file_error(path, err))?;
    if chain.is_empty() {
        return Err(file_error(path, "no certificates found"));
    }
    Ok(chain)
}

fn file_error(path: &std::path::Path, error: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("{}: {error}", path.display()))
}
