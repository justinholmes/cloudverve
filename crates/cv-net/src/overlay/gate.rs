//! Canonical nftables read-back for atomic owner policy transactions.

use std::{collections::BTreeMap, fmt::Write as _};

use serde_json::{json, Value};

use super::{hex, kernel, nft, policy_entries, table, table_definition, Transaction};
use crate::{journal::digest, kernel::NetError};

pub(super) enum Verifier {
    Owner,
    Host,
}

impl Verifier {
    fn reference_name(&self) -> &'static str {
        match self {
            Self::Owner => "cv-gate-check-owner",
            Self::Host => "cv-gate-check-host",
        }
    }
}

pub(super) fn reference_gate(verifier: Verifier, rules: &str) -> Result<String, NetError> {
    read_reference_gate(
        verifier,
        rules,
        |script| nft("", script),
        |name| table("bridge", name),
    )
}

fn read_reference_gate(
    verifier: Verifier,
    rules: &str,
    transact: impl Fn(&str) -> Result<(), NetError>,
    read: impl FnOnce(&str) -> Result<Option<Value>, NetError>,
) -> Result<String, NetError> {
    // The host and firewall owner serialize their own requests. Each gets a
    // separate slot, replaced atomically if a previous run died.
    let name = verifier.reference_name();
    let definition = table_definition("bridge", name, rules, "dormant");
    transact(&format!(
        "add table bridge {name}\ndelete table bridge {name}\ncreate {definition}"
    ))?;
    let reference = read(name).and_then(|snapshot| {
        let snapshot = snapshot.ok_or_else(|| kernel("missing dormant gate reference"))?;
        policy_fingerprint(&snapshot, None)
    });
    let cleaned = transact(&format!("delete table bridge {name}\n"));
    let reference = reference?;
    cleaned?;
    Ok(reference)
}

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

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    #[test]
    fn retry_replaces_the_same_dormant_reference_after_failed_cleanup() {
        let tables = RefCell::new(std::collections::BTreeSet::new());
        let run = |verifier, fail_cleanup| {
            read_reference_gate(
                verifier,
                "",
                |script| {
                    let table_name =
                        |line: &str| line.split_whitespace().nth(3).unwrap().to_owned();
                    let mut tables = tables.borrow_mut();
                    let mut lines = script.lines();
                    let first = lines.next().unwrap();
                    let name = table_name(first);
                    if first.starts_with("add table ") {
                        assert_eq!(lines.next().unwrap(), format!("delete table bridge {name}"));
                        let create = lines.next().unwrap();
                        assert!(create.contains("flags dormant;"));
                        assert_eq!(table_name(create), name);
                        tables.replace(name);
                    } else if fail_cleanup {
                        return Err(kernel("reference cleanup failed"));
                    } else {
                        assert!(tables.remove(&name));
                    }
                    Ok(())
                },
                |name| {
                    assert!(tables.borrow().contains(name));
                    Ok(Some(json!({"nftables": [{"table": {"name": name}}]})))
                },
            )
        };
        assert!(run(Verifier::Host, true).is_err());
        assert!(run(Verifier::Host, true).is_err());
        assert_eq!(tables.borrow().len(), 1);
        assert!(run(Verifier::Owner, false).is_ok());
        assert_eq!(tables.borrow().len(), 1);
        assert!(run(Verifier::Host, false).is_ok());
        assert!(tables.borrow().is_empty());
    }
}
