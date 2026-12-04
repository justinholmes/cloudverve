use std::{collections::BTreeMap, net::SocketAddr, path::Path};

use super::{MemberNode, MetaConfig, TlsPaths};

pub(crate) fn assignment(node: &str) -> String {
    use std::hash::{Hash, Hasher};
    let mut hash = std::collections::hash_map::DefaultHasher::new();
    node.hash(&mut hash);
    format!(
        "00000000-0000-4000-8000-{:012x}",
        hash.finish() & 0xffff_ffff_ffff
    )
}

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
    let peer_assignments: BTreeMap<_, _> = peer_identities
        .iter()
        .map(|node| (*node).to_owned())
        .chain((0..=32).map(|id| format!("node-{id}")))
        .map(|node| {
            let id = assignment(&node);
            (node, id)
        })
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
        "peer_assignments": peer_assignments,
        "tls": tls,
    }))
    .expect("valid Raft test configuration")
}
