use std::{io, path::PathBuf, sync::Arc};

use cv_tls::{client_config, load_cert_resolver, load_roots, server_config, ClientAuth};
use rustls::{ClientConfig, ServerConfig};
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
    let roots = load_roots(&paths.ca)?;
    let resolver = load_cert_resolver(&paths.cert, &paths.key)?;
    let mut server = server_config(resolver.clone(), ClientAuth::Required(roots.clone()))
        .map_err(io::Error::other)?;
    let mut client = client_config(roots, Some(resolver));
    Arc::make_mut(&mut server).alpn_protocols = vec![b"h2".to_vec()];
    Arc::make_mut(&mut client).alpn_protocols = vec![b"h2".to_vec()];
    Ok((server, client))
}
