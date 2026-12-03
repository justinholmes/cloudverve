//! Permanent uplink identifier ownership shared by allocation and recovery.

use std::{collections::BTreeMap, net::Ipv4Addr};

use serde::{Deserialize, Serialize};

use crate::{kernel::NetError, model::NatSpace};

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

pub fn unicast(address: Ipv4Addr) -> bool {
    let first = address.octets()[0];
    first != 0 && first != 127 && first < 224
}
