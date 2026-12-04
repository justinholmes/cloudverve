//! Reserve a connection table only after removing and verifying stale entries.

use std::{collections::BTreeSet, fs, io};

use serde_json::{json, Value};

use super::{
    bridge_floor_digest, bridge_name, command_error, json_command, kernel, output, run,
    TENANT_BRIDGE_PREFIX,
};
use crate::{
    conntrack::{flush_conntrack_zone, routing_output_zone_rule, routing_zone_rule, ZonePath},
    kernel::NetError,
};

const ROUTING_TABLE: &str = "cv_tenant_zone";

fn routing_objects(zone: u16) -> Result<Vec<Value>, NetError> {
    let table = json!({"family": "inet", "name": ROUTING_TABLE});
    let mut objects = vec![json!({"table": table})];
    let path = ZonePath {
        interface: "tenant",
        destination: None,
    };
    for (hook, expr) in [
        ("prerouting", routing_zone_rule(path, zone)?),
        ("output", routing_output_zone_rule(path, zone)?),
    ] {
        objects.push(json!({"chain": {"family": "inet", "table": ROUTING_TABLE,
            "name": hook, "type": "filter", "hook": hook, "prio": -300, "policy": "accept"}}));
        objects.push(json!({"rule": {"family": "inet", "table": ROUTING_TABLE,
            "chain": hook, "expr": expr}}));
    }
    Ok(objects)
}

fn namespace_table(namespace: &str) -> Result<Option<Value>, NetError> {
    let listed = output(
        "ip",
        &[
            "netns",
            "exec",
            namespace,
            "/usr/sbin/nft",
            "-jsn",
            "list",
            "table",
            "inet",
            ROUTING_TABLE,
        ],
    )?;
    if listed.status.success() {
        return serde_json::from_slice(&listed.stdout)
            .map(Some)
            .map_err(kernel);
    }
    if String::from_utf8_lossy(&listed.stderr).contains("No such file or directory") {
        return Ok(None);
    }
    Err(command_error("nft", &listed))
}

pub(super) fn namespace_matches(namespace: &str, zone: u16) -> Result<bool, NetError> {
    let Some(table) = namespace_table(namespace)? else {
        return Ok(false);
    };
    let objects = table["nftables"]
        .as_array()
        .ok_or_else(|| kernel("invalid namespace zone readback"))?;
    if bridge_floor_digest(objects)? != bridge_floor_digest(&routing_objects(zone)?)? {
        return Ok(false);
    }
    // Older JSON printers omit dormant flags.
    let text = run(
        "ip",
        &[
            "netns",
            "exec",
            namespace,
            "/usr/sbin/nft",
            "-s",
            "list",
            "table",
            "inet",
            ROUTING_TABLE,
        ],
    )?;
    Ok(!String::from_utf8_lossy(&text)
        .lines()
        .any(|line| line.trim().starts_with("flags ")))
}

pub(super) fn install_namespace(namespace: &str, zone: u16) -> Result<(), NetError> {
    if namespace_matches(namespace, zone)? {
        return Ok(());
    }
    let selector = json!({"table": {"family": "inet", "name": ROUTING_TABLE}});
    let mut commands = vec![json!({"add": selector}), json!({"delete": selector})];
    commands.extend(
        routing_objects(zone)?
            .into_iter()
            .map(|object| json!({"add": object})),
    );
    let file = tempfile::NamedTempFile::new().map_err(kernel)?;
    fs::write(file.path(), json!({"nftables": commands}).to_string()).map_err(kernel)?;
    let file_path = file
        .path()
        .to_str()
        .ok_or_else(|| kernel("invalid nftables script path"))?;
    run(
        "ip",
        &[
            "netns",
            "exec",
            namespace,
            "/usr/sbin/nft",
            "-j",
            "-f",
            file_path,
        ],
    )?;
    if !namespace_matches(namespace, zone)? {
        return Err(kernel(
            "namespace conntrack zone hooks could not be verified",
        ));
    }
    Ok(())
}

pub(super) fn prepare(reserved: &BTreeSet<u16>) -> Result<u16, NetError> {
    prepare_in(reserved, &project_namespaces()?)
}

fn prepare_in(reserved: &BTreeSet<u16>, namespaces: &[String]) -> Result<u16, NetError> {
    let mut selectors = BTreeSet::new();
    for namespace in std::iter::once(None).chain(namespaces.iter().map(|name| Some(name.as_str())))
    {
        let (binary, args) = namespace.map_or_else(
            || ("nft", vec!["-j", "-s", "list", "ruleset"]),
            |name| {
                (
                    "ip",
                    vec![
                        "netns",
                        "exec",
                        name,
                        "/usr/sbin/nft",
                        "-j",
                        "-s",
                        "list",
                        "ruleset",
                    ],
                )
            },
        );
        collect_selectors(&json_command(binary, &args)?, &mut selectors)?;
    }
    let zone = (1..=u16::MAX)
        .find(|zone| !reserved.contains(zone) && !selectors.contains(zone))
        .ok_or_else(|| kernel("no free, unselected conntrack zones"))?;
    flush_in(namespaces, zone)?;
    Ok(zone)
}

pub(super) fn flush(zone: u16) -> Result<(), NetError> {
    flush_in(&project_namespaces()?, zone)
}

fn project_namespaces() -> Result<Vec<String>, NetError> {
    let entries = match fs::read_dir("/run/netns") {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(kernel(error)),
    };
    let mut namespaces = Vec::new();
    for entry in entries {
        let entry = entry.map_err(kernel)?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(vni) = name
            .strip_prefix(TENANT_BRIDGE_PREFIX)
            .and_then(|hex| u32::from_str_radix(hex, 16).ok())
        else {
            continue;
        };
        if (1..=0xff_ffff).contains(&vni) && name == bridge_name(vni) {
            if entry.file_type().map_err(kernel)?.is_symlink() {
                return Err(kernel("cannot verify symlinked project network namespace"));
            }
            namespaces.push(name.to_owned());
        }
    }
    Ok(namespaces)
}

fn flush_in(namespaces: &[String], zone: u16) -> Result<(), NetError> {
    flush_conntrack_zone(None, zone)?;
    for namespace in namespaces {
        flush_conntrack_zone(Some(namespace), zone)?;
    }
    Ok(())
}

fn collect_selectors(listed: &Value, zones: &mut BTreeSet<u16>) -> Result<(), NetError> {
    let objects = listed["nftables"]
        .as_array()
        .ok_or_else(|| kernel("cannot verify conntrack zone selectors"))?;
    for object in objects {
        let Some(rule) = object.get("rule") else {
            continue;
        };
        let expressions = rule["expr"]
            .as_array()
            .ok_or_else(|| kernel("cannot verify nftables zone selector rule"))?;
        for expression in expressions {
            let assignment = &expression["mangle"];
            if assignment["key"]["ct"]["key"] == "zone" {
                let zone = assignment["value"]
                    .as_u64()
                    .and_then(|number| u16::try_from(number).ok())
                    .ok_or_else(|| {
                        kernel("cannot prove dynamic conntrack zone selector is unused")
                    })?;
                zones.insert(zone);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    #[ignore = "requires Linux network namespaces, nftables and conntrack"]
    fn linux_zone_allocation_flushes_stale_tuple() {
        use crate::overlay::{nft, run};
        use std::process::Command;

        const NAMESPACE: &str = "CV_TEST_ZONE_ALLOCATION_NETNS";
        if std::env::var_os(NAMESPACE).is_none() {
            let status = Command::new("unshare")
                .arg("--net")
                .arg(std::env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "overlay::zone::tests::linux_zone_allocation_flushes_stale_tuple",
                ])
                .env(NAMESPACE, "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }

        nft("", "table inet tracking { chain input { type filter hook input priority 0; ct state established accept; } }").unwrap();
        run(
            "conntrack",
            &[
                "-I",
                "-f",
                "ipv4",
                "--zone",
                "1",
                "-p",
                "udp",
                "--orig-src",
                "192.0.2.1",
                "--orig-dst",
                "192.0.2.2",
                "--reply-src",
                "192.0.2.2",
                "--reply-dst",
                "192.0.2.1",
                "--sport",
                "12000",
                "--dport",
                "22000",
                "--reply-port-src",
                "22000",
                "--reply-port-dst",
                "12000",
                "--timeout",
                "60",
                "--status",
                "ASSURED",
                "--mark",
                "7",
            ],
        )
        .unwrap();
        let list = || run("conntrack", &["-L", "-f", "ipv4", "--zone", "1"]).unwrap();
        assert!(!list().is_empty());
        assert_eq!(prepare_in(&BTreeSet::new(), &[]).unwrap(), 1);
        assert!(list().is_empty());
    }

    #[test]
    fn stale_zone_selectors_remain_reserved_without_a_journal() {
        let listed = json!({"nftables": [{"rule": {"expr": [
            {"mangle": {"key": {"ct": {"key": "zone"}}, "value": 1}},
            {"mangle": {"key": {"ct": {"key": "mark"}}, "value": 2}}
        ]}}]});
        let mut reserved = BTreeSet::new();
        collect_selectors(&listed, &mut reserved).unwrap();
        assert_eq!(reserved, [1].into());
        let mut dynamic = listed;
        dynamic["nftables"][0]["rule"]["expr"][0]["mangle"]["value"] =
            json!({"meta": {"key": "mark"}});
        assert!(collect_selectors(&dynamic, &mut reserved).is_err());
    }
}
