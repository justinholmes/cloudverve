use std::collections::{BTreeMap, BTreeSet};

use openraft::Membership;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{MetaConfig, MetaError};

use super::MemberNode;

pub(super) type ClusterDigest = [u8; 32];

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct ClusterIdentity {
    pub(super) initial_members: BTreeMap<u64, String>,
    pub(super) digest: ClusterDigest,
}

impl ClusterIdentity {
    pub(super) fn from_config(config: &MetaConfig) -> Result<Self, MetaError> {
        let mut identities = BTreeSet::new();
        if config.cluster_token.is_empty()
            || config.initial_members.is_empty()
            || !config
                .initial_members
                .values()
                .all(|id| cv_fabric::valid_node_id(id) && identities.insert(id))
        {
            return Err(MetaError::InvalidArgument(
                "Raft requires a cluster_token and unique, valid initial_members".into(),
            ));
        }
        Ok(Self {
            digest: digest(&config.cluster_token, &config.initial_members),
            initial_members: config.initial_members.clone(),
        })
    }

    pub(super) fn matches(&self, membership: &Membership<u64, MemberNode>) -> bool {
        membership.get_joint_config().len() == 1
            && membership
                .voter_ids()
                .eq(self.initial_members.keys().copied())
            && membership
                .nodes()
                .map(|(id, member)| (id, &member.node_id))
                .eq(&self.initial_members)
    }
}

fn digest(token: &str, initial_members: &BTreeMap<u64, String>) -> ClusterDigest {
    let mut hash = Sha256::new();
    hash.update(token.as_bytes());
    // Raft IDs are decimal, sorted numerically. Valid node IDs contain none of
    // the delimiters, so the braces also distinguish the map from the token.
    hash.update(b"{");
    for (id, node) in initial_members {
        hash.update(id.to_string().as_bytes());
        hash.update(b":");
        hash.update(node.as_bytes());
        hash.update(b";");
    }
    hash.update(b"}");
    hash.finalize().into()
}
