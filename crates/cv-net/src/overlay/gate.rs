//! Canonical nftables read-back for atomic owner policy transactions.

use std::{collections::BTreeMap, fmt::Write as _};

use serde_json::{json, Value};

use super::{hex, kernel, policy_entries, table, Transaction};
use crate::{journal::digest, kernel::NetError};

pub(super) fn reference_policy(
    vni: u32,
    firewall: &str,
    underlay: &str,
    has_vtep: bool,
    objects: &[Value],
    transact: &impl Fn(Transaction) -> Result<(), NetError>,
) -> Result<String, NetError> {
    let name = format!("cv-policy-check-{vni:06x}");
    let mut script = String::new();
    let families = [Some("bridge"), has_vtep.then_some("inet")];
    let mut cleanup = Vec::new();
    for family in families.into_iter().flatten() {
        let selector = json!({"family": family, "name": name});
        if table(family, &name)?.is_some() {
            writeln!(script, "delete table {family} {name}").expect("string write");
        }
        writeln!(
            script,
            "add table {family} {name} {{ flags owner,dormant; }}"
        )
        .expect("string write");
        cleanup.push(json!({"delete": {"table": selector}}));
    }
    transact(Transaction::Text(script))?;
    let result = (|| {
        let mut reference = objects.to_vec();
        for command in &mut reference {
            let object = command["add"]
                .as_object_mut()
                .and_then(|add| add.values_mut().next())
                .ok_or_else(|| kernel("invalid firewall reference command"))?;
            if object["table"] != firewall && object["table"] != underlay {
                return Err(kernel("unexpected firewall reference table"));
            }
            object["table"] = json!(name);
        }
        transact(Transaction::Json(reference))?;
        let policy =
            table("bridge", &name)?.ok_or_else(|| kernel("missing dormant firewall reference"))?;
        let vtep = if has_vtep {
            Some(table("inet", &name)?.ok_or_else(|| kernel("missing dormant VTEP reference"))?)
        } else {
            None
        };
        policy_fingerprint(&policy, vtep.as_ref())
    })();
    let cleaned = transact(Transaction::Json(cleanup));
    let fingerprint = result?;
    cleaned?;
    Ok(fingerprint)
}

pub(super) fn policy_fingerprint(policy: &Value, vtep: Option<&Value>) -> Result<String, NetError> {
    let normalize = |table: &Value| {
        let mut groups = BTreeMap::<(String, String), Vec<Value>>::new();
        for entry in policy_entries(table) {
            let (kind, object) = entry
                .as_object()
                .filter(|entry| entry.len() == 1)
                .and_then(|entry| entry.iter().next())
                .ok_or_else(|| kernel("invalid firewall readback object"))?;
            if kind == "metainfo" || kind == "table" {
                continue;
            }
            let mut attrs = object
                .as_object()
                .ok_or_else(|| kernel("invalid firewall readback fields"))?
                .clone();
            attrs.remove("handle");
            attrs.remove("table");
            let name = object[if kind == "rule" { "chain" } else { "name" }]
                .as_str()
                .ok_or_else(|| kernel("unnamed firewall object"))?;
            groups
                .entry((kind.clone(), name.into()))
                .or_default()
                .push(Value::Object(attrs));
        }
        Ok::<_, NetError>(groups.into_iter().collect::<Vec<_>>())
    };
    let entries = (normalize(policy)?, vtep.map(normalize).transpose()?);
    Ok(hex(&digest(&entries)?))
}
