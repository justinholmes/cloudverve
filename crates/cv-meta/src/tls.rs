use std::{io, path::PathBuf, sync::Arc};

use cv_fabric::{ClientTls, CredentialKind, PeerIdentity};
use cv_tls::{load_cert_chain, load_cert_resolver, load_roots, server_config, ClientAuth};
use rustls::ServerConfig;
use serde::{Deserialize, Serialize};

/// PEM files containing the cluster CA, this node's certificate chain, and its private key.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsPaths {
    /// Trust anchors used to authenticate peers on both sides of the connection.
    pub ca: PathBuf,
    /// MetaStore peer certificate followed by any intermediate certificates.
    pub cert: PathBuf,
    /// Service-private key for the MetaStore peer certificate.
    pub key: PathBuf,
}

pub(crate) fn configs(paths: &TlsPaths) -> io::Result<(Arc<ServerConfig>, ClientTls)> {
    let roots = load_roots(&paths.ca)?;
    let leaf = load_cert_chain(&paths.cert)?;
    if PeerIdentity::from_leaf(&leaf[0]).is_none_or(|peer| peer.kind() != CredentialKind::MetaPeer)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "MetaStore requires a meta-peer certificate",
        ));
    }
    let resolver = load_cert_resolver(&paths.cert, &paths.key)?;
    let mut server = server_config(resolver.clone(), ClientAuth::Required(roots.clone()))
        .map_err(io::Error::other)?;
    let client = ClientTls::new(roots, resolver, vec![b"h2".to_vec()]);
    Arc::make_mut(&mut server).alpn_protocols = vec![b"h2".to_vec()];
    Ok((server, client))
}
