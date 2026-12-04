//! The link layer is the independent safety path when nftables cannot be verified.

use serde_json::Value;

use super::{
    bridge_name, floor::fence_by_index, has_flag, json_command, kernel, number, owner, tap_name,
    tap_owner, verify_link,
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
    serde_json::from_value(json_command("ip", &["-j", "-d", "-N", "link", "show"])?).map_err(kernel)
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

pub(super) fn projects() -> Result<(), NetError> {
    let links = links()?;
    let projects: std::collections::BTreeSet<_> = links.iter().filter_map(project_owner).collect();
    let mut first_error = None;
    for project in projects {
        if let Err(error) = fence_project(project, None, &links, down) {
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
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

pub(super) fn fence_orphans(known: &[(String, u32)]) -> Result<bool, NetError> {
    let links = links()?;
    let mut first_error = None;
    let mut found = false;
    for bridge in &links {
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
            if let Err(error) = fence_project(project, None, &links, down) {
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
    verify_link(link, kind, owner)?;
    let index = number(&link["ifindex"])?;
    let current = || -> Result<Option<Value>, NetError> {
        Ok(links()?.into_iter().find(|link| link["ifindex"] == index))
    };
    let Some(before) = current()? else {
        return Ok(());
    };
    verify_link(&before, kind, owner)?;
    if before["flags"].is_array() && !has_flag(&before, "UP") {
        return Ok(());
    }
    let requested = fence_by_index(index, false);
    if let Some(after) = current()? {
        verify_link(&after, kind, owner)?;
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
        use crate::overlay::run;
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
            "ip",
            &[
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
        run("ip", &["link", "set", &canonical, "name", "drifted"]).unwrap();
        run("ip", &["link", "set", "drifted", "up"]).unwrap();
        run("ip", &["link", "add", &canonical, "type", "bridge"]).unwrap();
        run("ip", &["link", "set", &canonical, "up"]).unwrap();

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
