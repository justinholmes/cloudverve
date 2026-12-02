use std::collections::BTreeSet;

use cv_iam::{ResourceKind, ResourceName};
use serde_json::{json, Map};
use zeroize::Zeroize;

use crate::{kernel::NetError, model::GuestSnapshot};

pub struct NoCloudSeed {
    pub meta_data: Vec<u8>,
    pub network_config: Vec<u8>,
    pub user_data: Vec<u8>,
}

impl Drop for NoCloudSeed {
    fn drop(&mut self) {
        self.user_data.zeroize();
    }
}

pub(crate) fn validate_snapshot(snapshot: &GuestSnapshot) -> Result<(), NetError> {
    let vm = ResourceName::parse(&snapshot.vm).ok();
    let mut macs = BTreeSet::new();
    let mut attachments = BTreeSet::new();
    if vm.is_none_or(|vm| vm.kind() != ResourceKind::Vm)
        || snapshot.instance_id.is_nil()
        || snapshot.nics.iter().filter(|nic| nic.primary).count() != 1
        || snapshot.nics.iter().any(|nic| {
            nic.prefix_len > 32
                || nic.mtu < 68
                || nic.ip == snapshot.metadata_ip
                || nic.attachment.id.is_nil()
                || nic.attachment.generation == 0
                || !attachments.insert(nic.attachment.id)
                || !macs.insert(nic.mac)
        })
    {
        return Err(NetError::InvalidArgument("Invalid guest snapshot".into()));
    }
    Ok(())
}

/// JSON is a YAML subset. Use structured serialization for both NoCloud inputs.
pub fn render_seed(
    snapshot: &GuestSnapshot,
    user_data: Option<&[u8]>,
) -> Result<NoCloudSeed, NetError> {
    validate_snapshot(snapshot)?;
    let instance = snapshot.instance_metadata();
    let mut metadata = json!(instance);
    metadata["instance-id"] = json!(instance.instance_id);
    let mut ethernets = Map::new();
    for (index, nic) in instance.nics.iter().enumerate() {
        let mac = nic.mac.map(|byte| format!("{byte:02x}")).join(":");
        let mut config = json!({
            "match": {"macaddress": mac},
            "addresses": [format!("{}/{}", nic.ip, nic.prefix_len)],
            "mtu": nic.mtu,
            "dhcp4": false,
            "dhcp6": false,
        });
        if nic.primary {
            config["routes"] = json!([
                {"to": "0.0.0.0/0", "via": nic.gateway},
                {"to": format!("{}/32", snapshot.metadata_ip), "scope": "link", "on-link": true},
            ]);
            config["nameservers"] = json!({"addresses": [snapshot.metadata_ip]});
        }
        ethernets.insert(format!("nic{index}"), config);
    }
    Ok(NoCloudSeed {
        meta_data: serde_json::to_vec_pretty(&metadata).map_err(serialization_error)?,
        network_config: serde_json::to_vec_pretty(&json!({"version": 2, "ethernets": ethernets}))
            .map_err(serialization_error)?,
        user_data: user_data.unwrap_or_default().to_vec(),
    })
}

fn serialization_error(error: serde_json::Error) -> NetError {
    NetError::InvalidArgument(error.to_string())
}
