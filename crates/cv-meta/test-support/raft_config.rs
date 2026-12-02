use std::{collections::BTreeMap, net::SocketAddr, path::Path};

use super::{MemberNode, MetaConfig, TlsPaths};

pub(crate) fn config(
    data_dir: &Path,
    node_id: u64,
    certificate_id: &str,
    listen: SocketAddr,
    tls: TlsPaths,
    peers: &BTreeMap<u64, MemberNode>,
) -> MetaConfig {
    assert!(!peers.is_empty(), "a test cluster must have initial voters");
    let initial_members: BTreeMap<_, _> = peers
        .iter()
        .map(|(&id, peer)| (id, peer.node_id.as_str()))
        .collect();
    let peer_identities: std::collections::BTreeSet<_> = initial_members
        .values()
        .copied()
        .chain([certificate_id])
        .collect();
    // All nodes in a test cluster share a CA file in the fixture's temp directory.
    let cluster_token = format!("test-cluster:{}", tls.ca.display());
    serde_json::from_value(serde_json::json!({
        "node_id": node_id,
        "listen": listen,
        "data_dir": data_dir,
        "initial_members": initial_members,
        "cluster_token": cluster_token,
        "peers": peers,
        "peer_identities": peer_identities,
        "tls": tls,
    }))
    .expect("valid Raft test configuration")
}
