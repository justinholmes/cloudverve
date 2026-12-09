//! Permanent uplink identifier ownership shared by allocation, recovery and gateway programming.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    ops::RangeInclusive,
};

use serde::{Deserialize, Serialize};

use crate::{
    kernel::NetError,
    model::{GatewaySnapshot, NatBlock, NatSpace},
};

pub const NAT_BLOCK_SIZE: u16 = 1024;
pub const NAT_BLOCK_COUNT: u16 = 64;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NatBlockState {
    Owned { project: String },
    Retiring { project: String },
    Retired,
}

impl NatBlockState {
    /// Retirement is irreversible. Old snapshots may skip intermediate phases.
    pub fn permits_successor(&self, successor: &Self) -> bool {
        if self == successor {
            return true;
        }
        match (self, successor) {
            (Self::Owned { project: old }, Self::Retiring { project }) => old == project,
            (Self::Owned { .. } | Self::Retiring { .. }, Self::Retired) => true,
            _ => false,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NatLedger {
    pub spaces: BTreeMap<NatSpace, BTreeMap<u16, NatBlockState>>,
}

impl NatLedger {
    pub fn validate(&self) -> Result<(), NetError> {
        for blocks in self.spaces.values() {
            for (&index, state) in blocks {
                let valid_owner = match state {
                    NatBlockState::Owned { project } | NatBlockState::Retiring { project } => {
                        cv_iam::resource::valid_project_id(project)
                    }
                    NatBlockState::Retired => true,
                };
                if index >= NAT_BLOCK_COUNT || !valid_owner {
                    return Err(NetError::InvalidArgument(
                        "Invalid NAT ownership ledger".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn validate_successor(&self, successor: &Self) -> Result<(), NetError> {
        self.validate()?;
        successor.validate()?;
        for (space, blocks) in &self.spaces {
            for (index, state) in blocks {
                if !successor
                    .spaces
                    .get(space)
                    .and_then(|blocks| blocks.get(index))
                    .is_some_and(|next| state.permits_successor(next))
                {
                    return Err(NetError::InvalidArgument(
                        "NAT ownership or retirement regressed".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

pub fn gateway_ledger_key(gateway: Ipv4Addr) -> Vec<u8> {
    format!("/compute/nat/gateways/{gateway}/ownership").into_bytes()
}

/// TCP and UDP port zero is reserved. ICMP Echo identifier zero is usable.
pub fn identifiers(space: NatSpace, index: u16) -> Option<RangeInclusive<u16>> {
    if index >= NAT_BLOCK_COUNT {
        return None;
    }
    let start = index * NAT_BLOCK_SIZE;
    let end = start + (NAT_BLOCK_SIZE - 1);
    Some(
        if space == NatSpace::IcmpEcho {
            start
        } else {
            start.max(1)
        }..=end,
    )
}

pub fn unicast(address: Ipv4Addr) -> bool {
    let first = address.octets()[0];
    first != 0 && first != 127 && first < 224
}

pub(crate) fn validate_snapshot(gateway: &GatewaySnapshot) -> Result<(), NetError> {
    if !cv_iam::resource::valid_project_id(&gateway.project)
        || gateway.revision == 0
        || !unicast(gateway.transit)
        || !unicast(gateway.uplink)
        || gateway.transit == gateway.uplink
        || canonical_blocks(gateway.uplink, &gateway.blocks).is_none()
    {
        return Err(NetError::InvalidArgument("Invalid gateway snapshot".into()));
    }
    Ok(())
}

/// Compare wire block lists as sets while rejecting malformed or duplicate entries.
pub fn canonical_blocks(gateway: Ipv4Addr, blocks: &[NatBlock]) -> Option<BTreeSet<NatBlock>> {
    let mut set = BTreeSet::new();
    for &block in blocks {
        if block.gateway != gateway || block.index >= NAT_BLOCK_COUNT || !set.insert(block) {
            return None;
        }
    }
    Some(set)
}

pub(crate) fn ranges(space: NatSpace, blocks: &[NatBlock]) -> Vec<RangeInclusive<u16>> {
    let mut indices: Vec<_> = blocks
        .iter()
        .filter(|block| block.space == space)
        .map(|block| block.index)
        .collect();
    indices.sort_unstable();
    let mut ranges: Vec<RangeInclusive<u16>> = Vec::new();
    for index in indices {
        let range = identifiers(space, index).expect("validated block index");
        if let Some(previous) = ranges.last_mut() {
            if previous.end().checked_add(1) == Some(*range.start()) {
                *previous = *previous.start()..=*range.end();
                continue;
            }
        }
        ranges.push(range);
    }
    ranges
}
