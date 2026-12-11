//! The link layer is the independent safety path when nftables cannot be verified.

use cv_hostcmd::{args, Tool};
use serde_json::Value;

use super::{
    bridge_name, floor::fence_by_index, has_flag, has_tenant_group, json_command, kernel, nft,
    number, owner, table_script, tap_name, tap_owner, verify_link, verify_table, PathHealth,
    PORT_GROUP_MAX, PORT_GROUP_MIN,
};
use crate::{kernel::NetError, model::AttachmentKey};

pub(super) fn quarantine_or_fence(
    install: impl FnOnce() -> Result<(), NetError>,
    fence: impl FnOnce() -> Result<(), NetError>,
) -> Result<(), NetError> {
    let Err(error) = install() else {
        return Ok(());
    };
    match fence() {
        // A link fence prevents forwarding, but the current reconcile must
        // stop. A later reconcile must install a verified gate before link-up.
        Ok(()) => Err(kernel(format!("{error}; project links fenced"))),
        Err(fence_error) => Err(kernel(format!(
            "{error}; project link fence unverified: {fence_error}"
        ))),
    }
}

pub(super) fn links() -> Result<Vec<Value>, NetError> {
    serde_json::from_value(json_command(
        Tool::Ip,
        &args!["-j", "-d", "-N", "link", "show"],
    )?)
    .map_err(kernel)
}

pub(super) fn project(project: &str, vni: u32) -> Result<(), NetError> {
    fence_project(project, Some(vni), &links()?, down)
}

fn fence_project(
    project: &str,
    vni: Option<u32>,
    links: &[Value],
    mut lower: impl FnMut(&Value, &str, &str) -> Result<(), NetError>,
) -> Result<(), NetError> {
    let owner = owner(project);
    let mut first_error = None;
    let mut lower = |link, kind, alias| {
        if let Err(error) = lower(link, kind, alias) {
            first_error.get_or_insert(error);
        }
    };
    // Start with the bridge, then close its sources and destinations even if
    // one link-down operation fails.
    for kind in ["bridge", "vxlan", "veth"] {
        for link in links {
            if verify_link(link, kind, &owner).is_ok() {
                lower(link, kind, &owner);
            }
        }
    }
    for link in links {
        if let Some((alias, key)) = owned_tap(link, &owner) {
            if link["master"].is_string()
                || has_flag(link, "UP")
                || vni.is_some_and(|id| link["ifname"] == tap_name(id, key))
            {
                lower(link, "tun", alias);
            }
        }
    }
    first_error.map_or(Ok(()), Err)
}

fn owned_tap<'a>(link: &'a Value, project_owner: &str) -> Option<(&'a str, AttachmentKey)> {
    let alias = link["ifalias"].as_str()?;
    let key = alias
        .strip_prefix(project_owner)?
        .strip_prefix("/attachments/")?;
    let (id, generation) = key.split_once('/')?;
    let key = AttachmentKey {
        id: id.parse().ok()?,
        generation: generation.parse().ok()?,
    };
    (key.generation != 0
        && link["linkinfo"]["info_kind"] == "tun"
        && link["linkinfo"]["info_data"]["type"] == "tap"
        && tap_owner(project_owner, key) == alias)
        .then_some((alias, key))
}

pub(super) fn fence_projects(links: &[Value]) -> Result<(), NetError> {
    let projects: std::collections::BTreeSet<_> = links.iter().filter_map(project_owner).collect();
    let mut first_error = None;
    for project in projects {
        if let Err(error) = fence_project(project, None, links, down) {
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

const STARTUP_GATE: &str = "cv_startup_fence";

fn startup_gate_rules() -> [(&'static str, String); 2] {
    let drop_rules = |hooks: &[&str]| {
        hooks
            .iter()
            .map(|hook| {
                format!(
                    "chain {hook} {{ type filter hook {hook} priority -450; policy drop; \n}}\n"
                )
            })
            .collect()
    };
    [
        ("inet", drop_rules(&["forward"])),
        ("bridge", drop_rules(&["forward", "input", "output"])),
    ]
}

fn install_startup_gate() -> Result<(), NetError> {
    // nftables cannot match link aliases. Until inventory is reliable, close
    // the host's bridged and routed forwarding hooks regardless of interface.
    install_startup_gate_with(
        |family, body| nft("", &table_script(family, STARTUP_GATE, body, false)?),
        |family, body| verify_table(family, STARTUP_GATE, body),
    )
}

fn install_startup_gate_with(
    mut transaction: impl FnMut(&str, &str) -> Result<(), NetError>,
    mut verify: impl FnMut(&str, &str) -> Result<bool, NetError>,
) -> Result<(), NetError> {
    for (family, body) in startup_gate_rules() {
        transaction(family, &body)?;
        if !verify(family, &body)? {
            return Err(kernel("startup forwarding fence could not be verified"));
        }
    }
    Ok(())
}

pub(super) fn remove_startup_gate() -> Result<(), NetError> {
    // List installed tables without querying a bridge family the host may lack.
    let inventory = json_command(Tool::Nft, &args!["-j", "list", "tables"])?;
    let tables = inventory["nftables"]
        .as_array()
        .ok_or_else(|| kernel("invalid startup forwarding fence inventory"))?;
    let mut script = String::new();
    for family in ["bridge", "inet"] {
        if tables.iter().any(|entry| {
            entry["table"]["family"] == family && entry["table"]["name"] == STARTUP_GATE
        }) {
            use std::fmt::Write;
            writeln!(script, "delete table {family} {STARTUP_GATE}").expect("string write");
        }
    }
    if !script.is_empty() {
        nft("", &script)?;
    }
    Ok(())
}

pub(super) fn startup_links(health: &PathHealth) -> Result<Vec<Value>, NetError> {
    retry_inventory(health, links, install_startup_gate)
}

fn retry_inventory(
    health: &PathHealth,
    mut inventory: impl FnMut() -> Result<Vec<Value>, NetError>,
    gate: impl FnOnce() -> Result<(), NetError>,
) -> Result<Vec<Value>, NetError> {
    match inventory() {
        Ok(links) => Ok(links),
        Err(error) => {
            health.set_inventory_ready(false);
            gate().map_err(|failure| {
                kernel(format!(
                    "{error}; installing startup forwarding fence failed: {failure}"
                ))
            })?;
            inventory().map_err(|retry| kernel(format!("{error}; inventory retry failed: {retry}")))
        }
    }
}

pub(super) fn unjournaled(health: &PathHealth) -> Result<bool, NetError> {
    let links = startup_links(health)?;
    fence_unjournaled_links(
        &links,
        |link| {
            down_matching(link, |current| {
                if current["ifalias"] == link["ifalias"]
                    && current["linkinfo"]["info_kind"] == link["linkinfo"]["info_kind"]
                    && tenant_path(current)
                {
                    Ok(())
                } else {
                    Err(kernel("unjournaled path identity changed during fencing"))
                }
            })
        },
        remove_startup_gate,
    )
}

fn fence_unjournaled_links(
    links: &[Value],
    mut lower: impl FnMut(&Value) -> Result<(), NetError>,
    remove_gate: impl FnOnce() -> Result<(), NetError>,
) -> Result<bool, NetError> {
    let owned = links.iter().filter(|link| tenant_path(link));
    let switches = |link: &&Value| link["linkinfo"]["info_kind"] == "bridge";
    let mut found = false;
    let mut result = Ok(());
    for link in owned
        .clone()
        .filter(switches)
        .chain(owned.filter(|link| !switches(link)))
    {
        found = true;
        result = result.and(lower(link));
    }
    result.and_then(|()| remove_gate()).map(|()| found)
}

fn tenant_path(link: &Value) -> bool {
    let alias = link["ifalias"].as_str().unwrap_or_default();
    let group = link["group"]
        .as_u64()
        .and_then(|group| u32::try_from(group).ok())
        .or_else(|| link["group"].as_str()?.parse().ok());
    alias.starts_with("cloudverve:projects/")
        || has_tenant_group(link)
        || group.is_some_and(|group| (PORT_GROUP_MIN..=PORT_GROUP_MAX).contains(&group))
}

pub(super) fn project_bridge(link: &Value) -> Option<&str> {
    (link["linkinfo"]["info_kind"] == "bridge")
        .then(|| project_owner(link))
        .flatten()
}

fn project_owner(link: &Value) -> Option<&str> {
    let project = link["ifalias"]
        .as_str()?
        .strip_prefix("cloudverve:projects/")?;
    cv_iam::resource::valid_project_id(project).then_some(project)
}

pub(super) fn verify_startup_inventory(
    health: &PathHealth,
    fence_orphans: impl FnOnce() -> Result<bool, NetError>,
    fence_all: impl FnOnce() -> Result<(), NetError>,
) -> Result<(), NetError> {
    match fence_orphans() {
        Ok(false) => (),
        Ok(true) => fence_all()?,
        Err(error) => {
            fence_all()?;
            return Err(error);
        }
    }
    // Inspection can now assess each project without the inventory flag.
    // The host-wide drop stays installed until known projects are checked.
    health.set_inventory_ready(true);
    Ok(())
}

pub(super) fn fence_orphans(known: &[(String, u32)], links: &[Value]) -> Result<bool, NetError> {
    let mut first_error = None;
    let mut found = false;
    for bridge in links {
        let Some(project) = project_bridge(bridge) else {
            if bridge["linkinfo"]["info_kind"] == "bridge"
                && bridge["ifalias"]
                    .as_str()
                    .is_some_and(|alias| alias.starts_with("cloudverve:projects/"))
            {
                first_error.get_or_insert_with(|| kernel("invalid owned bridge identity"));
            }
            continue;
        };
        if !known
            .iter()
            .any(|(id, vni)| id == project && bridge["ifname"] == bridge_name(*vni))
        {
            found = true;
            if let Err(error) = fence_project(project, None, links, down) {
                first_error.get_or_insert(error);
            }
        }
    }
    first_error.map_or(Ok(found), Err)
}

pub(super) fn verify_bridge_name(project: &str, vni: u32) -> Result<(), NetError> {
    bridge_inventory(project, vni).map(drop)
}

fn bridge_inventory(project: &str, vni: u32) -> Result<Vec<Value>, NetError> {
    let links = links()?;
    if bridge_drifted(project, vni, &links) {
        return Err(kernel(
            "owned project bridge has drifted from its canonical name",
        ));
    }
    let expected = bridge_name(vni);
    let master = links.iter().find(|link| link["ifname"] == expected);
    if master.is_some_and(|link| project_bridge(link) != Some(project)) {
        return Err(kernel(
            "project bridge name is occupied by an unverified link",
        ));
    }
    let project_owner = owner(project);
    for link in &links {
        let kind = link["linkinfo"]["info_kind"].as_str();
        let project_port = (matches!(kind, Some("vxlan" | "veth"))
            && link["ifalias"] == project_owner)
            || owned_tap(link, &project_owner).is_some();
        if project_port
            && (link["master"].is_string() || has_flag(link, "UP"))
            && (master.is_none() || link["master"] != expected)
        {
            return Err(kernel(
                "owned project port has drifted from its verified bridge",
            ));
        }
    }
    Ok(links)
}

fn bridge_drifted(project: &str, vni: u32, links: &[Value]) -> bool {
    let expected = bridge_name(vni);
    links
        .iter()
        .any(|link| project_bridge(link) == Some(project) && link["ifname"] != expected)
}

pub(super) fn down(link: &Value, kind: &str, owner: &str) -> Result<(), NetError> {
    down_matching(link, |current| verify_link(current, kind, owner))
}

fn down_matching(
    link: &Value,
    verify: impl Fn(&Value) -> Result<(), NetError>,
) -> Result<(), NetError> {
    verify(link)?;
    let index = number(&link["ifindex"])?;
    let current = || -> Result<Option<Value>, NetError> {
        Ok(links()?.into_iter().find(|link| link["ifindex"] == index))
    };
    let Some(before) = current()? else {
        return Ok(());
    };
    verify(&before)?;
    if before["flags"].is_array() && !has_flag(&before, "UP") {
        return Ok(());
    }
    let requested = fence_by_index(index, false);
    if let Some(after) = current()? {
        verify(&after)?;
        if !after["flags"].is_array() || has_flag(&after, "UP") {
            requested?;
            return Err(kernel(format!(
                "could not verify link fence for ifindex {index}"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overlay::{run, TENANT_DEVICE_GROUP};
    use crate::overlay::{service_name, vxlan_name};
    use serde_json::json;

    #[test]
    fn renamed_bridge_is_identified_by_alias_and_ifindex() {
        let project = "test-project";
        let vni = 17;
        let links = [
            json!({"ifname": "drifted", "ifindex": 200, "ifalias": owner(project),
                "linkinfo": {"info_kind": "bridge"}}),
            json!({"ifname": bridge_name(vni), "ifindex": 201, "ifalias": owner("other-project"),
                "linkinfo": {"info_kind": "bridge"}}),
        ];
        assert!(bridge_drifted(project, vni, &links));
        let mut lowered = Vec::new();
        fence_project(project, Some(vni), &links, |link, _, _| {
            lowered.push(number(&link["ifindex"])?);
            Ok(())
        })
        .unwrap();
        assert_eq!(lowered, [200]);
    }

    #[test]
    #[ignore = "requires Linux network namespaces and link control"]
    fn linux_quarantine_fences_renamed_bridge_by_ifindex() {
        use std::process::Command;

        const NAMESPACE: &str = "CV_TEST_RENAMED_BRIDGE_NETNS";
        if std::env::var_os(NAMESPACE).is_none() {
            let status = Command::new("unshare")
                .arg("--net")
                .arg(std::env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "overlay::fence::tests::linux_quarantine_fences_renamed_bridge_by_ifindex",
                ])
                .env(NAMESPACE, "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }

        let project = "test-project";
        let vni = 17;
        let canonical = bridge_name(vni);
        run(
            Tool::Ip,
            &args![
                "link",
                "add",
                &canonical,
                "alias",
                &owner(project),
                "type",
                "bridge",
            ],
        )
        .unwrap();
        let index = number(
            &links()
                .unwrap()
                .iter()
                .find(|link| project_bridge(link) == Some(project))
                .unwrap()["ifindex"],
        )
        .unwrap();
        run(
            Tool::Ip,
            &args!["link", "set", &canonical, "name", "drifted"],
        )
        .unwrap();
        run(Tool::Ip, &args!["link", "set", "drifted", "up"]).unwrap();
        run(
            Tool::Ip,
            &args!["link", "add", &canonical, "type", "bridge"],
        )
        .unwrap();
        run(Tool::Ip, &args!["link", "set", &canonical, "up"]).unwrap();

        assert!(quarantine_or_fence(
            || verify_bridge_name(project, vni),
            || super::project(project, vni),
        )
        .is_err());
        let current = links().unwrap();
        let owned = current
            .iter()
            .find(|link| link["ifindex"] == index)
            .unwrap();
        assert_eq!(owned["ifname"], "drifted");
        assert!(!has_flag(owned, "UP"));
        let foreign = current
            .iter()
            .find(|link| link["ifname"] == canonical)
            .unwrap();
        assert!(has_flag(foreign, "UP"));
    }

    #[test]
    fn unjournaled_fence_uses_link_markers_and_tries_every_candidate() {
        let links = [
            json!({"ifindex": 1, "ifname": "unattached-tap", "ifalias": "cloudverve:projects/test-project/attachments/00000000-0000-0000-0000-000000000007/1", "linkinfo": {"info_kind": "tun"}}),
            json!({"ifindex": 2, "ifname": "renamed-bridge", "ifalias": owner("test-project"), "linkinfo": {"info_kind": "bridge"}}),
            json!({"ifindex": 3, "ifname": "transit", "ifalias": "cloudverve:projects/other-project/transit/00000000-0000-0000-0000-000000000017/1", "linkinfo": {"info_kind": "veth"}}),
            json!({"ifindex": 4, "ifname": "lost-alias", "group": TENANT_DEVICE_GROUP}),
            json!({"ifindex": 5, "ifname": "cvb-000017", "flags": ["UP"], "linkinfo": {"info_kind": "bridge"}}),
            json!({"ifindex": 6, "ifname": "fabric0", "ifalias": "deployment:underlay"}),
            json!({"ifindex": 7, "ifname": "renamed-port", "group": PORT_GROUP_MIN + 17}),
        ];
        let mut lowered = Vec::new();
        let result = fence_unjournaled_links(
            &links,
            |link| {
                let index = number(&link["ifindex"])?;
                lowered.push(index);
                if index == 2 {
                    return Err(kernel("bridge link-down failed"));
                }
                Ok(())
            },
            || panic!("a failed link fence must keep the startup drop"),
        );
        assert!(result.is_err());
        assert_eq!(lowered, [2, 1, 3, 4, 7]);
    }

    #[test]
    fn inventory_fallback_keeps_the_routed_drop_when_the_bridge_transaction_fails() {
        use std::cell::RefCell;

        let health = PathHealth::default();
        let committed = RefCell::new(Vec::new());
        let result = retry_inventory(
            &health,
            || Err(kernel("inventory unavailable")),
            || {
                install_startup_gate_with(
                    |family, body| {
                        assert!(body.contains("hook forward priority -450; policy drop;"));
                        if family == "bridge" {
                            return Err(kernel("bridge transaction rejected"));
                        }
                        committed.borrow_mut().push(family.to_owned());
                        Ok(())
                    },
                    |family, _| Ok(committed.borrow().iter().any(|item| item == family)),
                )
            },
        );
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("bridge transaction rejected"));
        assert_eq!(*committed.borrow(), ["inet"]);
        assert!(!health.ready());
    }

    #[test]
    fn inventory_failure_closes_all_forwarding_before_retry_and_link_fencing() {
        use std::cell::{Cell, RefCell};

        let health = PathHealth::default();
        let calls = Cell::new(0);
        let events = RefCell::new(Vec::new());
        let inventory = || {
            calls.set(calls.get() + 1);
            events.borrow_mut().push("inventory");
            if calls.get() <= 2 {
                return Err(kernel("link dump failed"));
            }
            Ok(vec![
                json!({"ifindex": 1, "ifalias": owner("test-project")}),
            ])
        };
        let gate = || {
            assert!(!health.ready());
            events.borrow_mut().push("drop");
            let [("inet", inet), ("bridge", bridge)] = startup_gate_rules() else {
                panic!("startup must fence both bridged and routed traffic");
            };
            for (body, hooks) in [
                (&bridge, &["forward", "input", "output"][..]),
                (&inet, &["forward"][..]),
            ] {
                assert_eq!(body.matches("policy drop;").count(), hooks.len());
                for hook in hooks {
                    assert!(body.contains(&format!("hook {hook} priority -450; policy drop;")));
                }
            }
            Ok(())
        };
        assert!(retry_inventory(&health, inventory, gate).is_err());
        assert_eq!(*events.borrow(), ["inventory", "drop", "inventory"]);
        assert!(!health.ready());

        let links = retry_inventory(&health, inventory, gate).unwrap();
        assert!(fence_unjournaled_links(
            &links,
            |_| {
                events.borrow_mut().push("lower");
                Ok(())
            },
            || {
                events.borrow_mut().push("remove drop");
                Ok(())
            },
        )
        .unwrap());
        assert_eq!(
            *events.borrow(),
            [
                "inventory",
                "drop",
                "inventory",
                "inventory",
                "lower",
                "remove drop"
            ]
        );
        assert!(!health.ready());
    }

    #[test]
    fn verified_inventory_clears_temporary_unreadiness_before_project_inspection() {
        let health = PathHealth::default();
        let inventory = || {
            if health.ready() {
                Err(kernel("first inventory failed"))
            } else {
                Ok(Vec::new())
            }
        };
        let links = retry_inventory(&health, inventory, || Ok(())).unwrap();
        assert!(!health.project_ready("test-project"));

        verify_startup_inventory(
            &health,
            || fence_orphans(&[("test-project".into(), 17)], &links),
            || panic!("no orphan links"),
        )
        .unwrap();

        assert!(health.project_ready("test-project"));
        assert!(health.ready());
    }

    #[test]
    fn failed_quarantine_fences_verified_bridge_and_ports_and_aborts() {
        let project = "test-project";
        let vni = 17;
        let good_owner = owner(project);
        let key = AttachmentKey {
            id: uuid::Uuid::from_u128(7),
            generation: 1,
        };
        let tap = tap_name(vni, key);
        let links = json!([
            {"ifname": bridge_name(vni), "ifalias": good_owner, "linkinfo": {"info_kind": "bridge"}},
            {"ifname": vxlan_name(vni), "ifalias": good_owner, "linkinfo": {"info_kind": "vxlan"}},
            {"ifname": service_name(vni), "ifalias": good_owner, "linkinfo": {"info_kind": "veth"}},
            {"ifname": tap, "ifalias": tap_owner(&good_owner, key), "linkinfo": {"info_kind": "tun", "info_data": {"type": "tap"}}},
            {"ifname": "foreign", "ifalias": tap_owner(&owner("other-project"), key), "linkinfo": {"info_kind": "tun", "info_data": {"type": "tap"}}},
            {"ifname": "renamed", "ifalias": tap_owner(&good_owner, key), "linkinfo": {"info_kind": "tun", "info_data": {"type": "tap"}}}
        ]);
        let mut lowered = Vec::new();
        let result = quarantine_or_fence(
            || Err(kernel("nft write failed")),
            || {
                fence_project(
                    project,
                    Some(vni),
                    links.as_array().unwrap(),
                    |link, kind, alias| {
                        lowered.push((
                            link["ifname"].as_str().unwrap().to_owned(),
                            kind.to_owned(),
                            alias.to_owned(),
                        ));
                        if kind == "vxlan" {
                            return Err(kernel("VXLAN link-down failed"));
                        }
                        Ok(())
                    },
                )
            },
        );
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("link fence unverified"));
        assert_eq!(
            lowered,
            [
                (bridge_name(vni), "bridge".into(), good_owner.clone()),
                (vxlan_name(vni), "vxlan".into(), good_owner.clone()),
                (service_name(vni), "veth".into(), good_owner.clone()),
                (tap, "tun".into(), tap_owner(&good_owner, key)),
            ]
        );
        assert!(
            quarantine_or_fence(|| Err(kernel("nft write failed")), || Ok(()))
                .unwrap_err()
                .to_string()
                .contains("project links fenced")
        );
    }
}
