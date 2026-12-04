//! Scope compiled policy to the project's protected bridge gate.

use serde_json::json;

use super::ADMITTED;
use crate::{
    conntrack::{matches, meta},
    firewall::{compile_firewall, firewall_table, BRIDGE_PVID},
    kernel::{KernelBatch, NetError},
    model::{FirewallSnapshot, ProjectSnapshot},
};

pub(super) fn compile(
    topology: &ProjectSnapshot,
    policy: &FirewallSnapshot,
    zone: u16,
) -> Result<KernelBatch, NetError> {
    let mut batch = compile_firewall(topology, policy, zone)?;
    let bridge = super::bridge_name(topology.vni);
    let table = firewall_table(&topology.project);
    // The protected overlay gate verifies names, device groups, ifindices
    // and attachment admissions before setting the packet's admission bit.
    // The gate also owns pre-lookup zoning and denies host input and output.
    batch.commands.retain(|command| {
        !["prerouting", "input", "output"].iter().any(|&chain| {
            command["add"]["chain"]["name"] == chain || command["add"]["rule"]["chain"] == chain
        })
    });
    for command in &mut batch.commands {
        if command["add"]["chain"]["name"] == "forward" {
            command["add"]["chain"]["policy"] = json!("accept");
        }
    }
    let inbound = || matches(meta("ibrname"), "==", &bridge);
    let outbound = || matches(meta("obrname"), "==", &bridge);
    for expr in [
        vec![
            inbound(),
            outbound(),
            matches(meta("ibrpvid"), "==", BRIDGE_PVID),
            matches(json!({"&": [meta("priority"), ADMITTED]}), "==", ADMITTED),
            json!({"jump": {"target": "policy-forward"}}),
        ],
        vec![inbound(), json!({"drop": null})],
        vec![outbound(), json!({"drop": null})],
    ] {
        batch.commands.push(json!({"add": {"rule": {
            "family": "bridge", "table": table, "chain": "forward", "expr": expr
        }}}));
    }
    Ok(batch)
}
