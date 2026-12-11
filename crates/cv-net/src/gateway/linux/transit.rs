use std::{fs, fs::File, os::fd::AsFd, os::unix::fs::MetadataExt, path::Path, time::Duration};

use rustix::{
    net::{
        connect, netlink::SocketAddrNetlink, recv, send, socket_with, sockopt, AddressFamily,
        RecvFlags, SendFlags, SocketFlags, SocketType,
    },
    thread::{gettid, move_into_link_name_space, unshare_unsafe, LinkNameSpaceType, UnshareFlags},
};
use serde_json::Value;

use cv_hostcmd::{args, Argument, HostCommand, Tool};

use super::{checked, kernel_error, LinuxGateway, LinuxGatewayConfig, NetError, COMMAND_TIMEOUT};

// Cloudverve's reserved rtnetlink device group.
const CLOUDVERVE_DEVICE_GROUP: u32 = 0x4356;

impl LinuxGatewayConfig {
    /// Provision both veth ends and publish the host end marked and down.
    /// Retain the path key when reopening the gateway.
    pub fn create_transit_veth(&self) -> Result<(), NetError> {
        self.validate()?;
        let _writer = self
            .path_key()?
            .writer_lock()
            .try_lock_owned()
            .map_err(|_| NetError::Pending("NAT path already has a writer".into()))?;
        let alias = self
            .transit_alias()
            .ok_or_else(|| NetError::InvalidArgument("Missing gateway transit path key".into()))?;
        if marked_link(&host_links()?, &alias)?.is_some() {
            return Err(kernel_error("gateway transit path key is already in use"));
        }
        let root_namespace = format!("/proc/{}/ns/net", gettid().as_raw_nonzero());
        std::thread::scope(|scope| {
            std::thread::Builder::new()
                .spawn_scoped(scope, || self.stage_transit_veth(&alias, &root_namespace))
                .map_err(kernel_error)?
                .join()
                .expect("transit creation thread")
        })?;
        self.verify_created_transit(&alias)
    }

    fn stage_transit_veth(&self, alias: &str, root_namespace: &str) -> Result<(), NetError> {
        // SAFETY: Only the network namespace of this dedicated thread changes.
        // Its file descriptor table remains shared.
        unsafe { unshare_unsafe(UnshareFlags::NEWNET) }.map_err(kernel_error)?;
        let host = &self.host_transit_link;
        let group = CLOUDVERVE_DEVICE_GROUP.to_string();
        run_ip(&args![
            "link",
            "add",
            "name",
            host,
            "alias",
            alias,
            "group",
            &group,
            "type",
            "veth",
            "peer",
            "name",
            &self.project_transit_link,
            "netns",
            &format!("/run/netns/{}", self.namespace),
        ])?;
        // Some kernels ignore the alias on RTM_NEWLINK creation. Set both
        // attributes on the freshly created link in the private namespace.
        run_ip(&args![
            "link", "set", "dev", host, "alias", alias, "group", &group
        ])?;
        self.verify_created_transit(alias)?;
        run_ip(&args!["link", "set", "dev", host, "netns", root_namespace])?;
        Ok(())
    }

    fn verify_created_transit(&self, alias: &str) -> Result<(), NetError> {
        let links = host_links()?;
        let link = marked_link(&links, alias)?.ok_or_else(missing_host_transit)?;
        if link["ifname"] != self.host_transit_link || !link_down(link) {
            return Err(kernel_error(
                "created gateway transit veth could not be verified",
            ));
        }
        Ok(())
    }

    fn transit_alias(&self) -> Option<String> {
        let key = self.transit_path?;
        Some(format!(
            "cloudverve:projects/{}/transit/{}/{}",
            self.project, key.id, key.generation
        ))
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct TransitIdentity {
    pub(super) namespace: (u64, u64),
    pub(super) host: u32,
    pub(super) project: u32,
}

pub(super) struct VerifiedTransit {
    pub(super) identity: TransitIdentity,
    namespace: File,
    configured_names: bool,
    pub(super) project_up: bool,
    down: bool,
}

pub(super) struct HostTransit {
    index: u32,
    pub(super) name: String,
    pub(super) up: bool,
    peer: u32,
    alias: String,
}

impl HostTransit {
    pub(super) fn fence<T>(
        &self,
        namespace_work: impl FnOnce() -> Result<T, NetError>,
    ) -> Result<Option<T>, NetError> {
        fence_host_before_namespace(self, change_link, host_links, namespace_work)
    }

    pub(super) fn verify_pair(&self, transit: &VerifiedTransit) -> Result<(), NetError> {
        if self.index != transit.identity.host || self.peer != transit.identity.project {
            return Err(kernel_error(
                "gateway transit interfaces changed during fencing",
            ));
        }
        Ok(())
    }

    pub(super) fn bring_up(&self) -> Result<(), NetError> {
        if self.current_link(&host_links()?)?.is_none() {
            return Err(missing_host_transit());
        }
        change_link(self.index, LinkChange::Up)
    }

    fn current_link<'a>(&self, links: &'a [Value]) -> Result<Option<&'a Value>, NetError> {
        let link = marked_link(links, &self.alias)?;
        if link.is_some_and(|link| link["ifindex"] != self.index || link["link_index"] != self.peer)
        {
            return Err(kernel_error("gateway host transit veth identity changed"));
        }
        Ok(link)
    }
}

impl VerifiedTransit {
    pub(super) fn bring_project_up(&self) -> Result<(), NetError> {
        self.change_project_link(LinkChange::Up)
    }

    fn change_project_link(&self, change: LinkChange) -> Result<(), NetError> {
        // setns affects only the calling thread.
        std::thread::scope(|scope| {
            std::thread::Builder::new()
                .spawn_scoped(scope, || {
                    move_into_link_name_space(
                        self.namespace.as_fd(),
                        Some(LinkNameSpaceType::Network),
                    )
                    .map_err(kernel_error)?;
                    change_link(self.identity.project, change)
                })
                .map_err(kernel_error)?
                .join()
                .expect("transit link worker")
        })
    }

    pub(super) fn require_configured_names(&self) -> Result<(), NetError> {
        if !self.configured_names {
            return Err(kernel_error("gateway transit veth names changed"));
        }
        Ok(())
    }
}

impl LinuxGateway {
    fn expected_transit(&self) -> Option<((u64, u64), u64, u64)> {
        self.gated_transit
            .map(|identity| {
                (
                    identity.namespace,
                    u64::from(identity.host),
                    u64::from(identity.project),
                )
            })
            .or_else(|| {
                let path = self.record.as_ref()?.path_identity.as_ref()?;
                Some((path.namespace, path.interfaces[0], path.interfaces[2]))
            })
    }

    pub(super) fn host_transit(&self) -> Result<Option<HostTransit>, NetError> {
        let Some(alias) = self.config.transit_alias() else {
            return Ok(None);
        };
        identify_host_transit(&host_links()?, alias, &self.config.uplink_link)
    }

    pub(super) fn verified_transit(&self) -> Result<VerifiedTransit, NetError> {
        let namespace_path = Path::new("/run/netns").join(&self.config.namespace);
        let namespace = File::open(&namespace_path).map_err(kernel_error)?;
        let metadata = namespace.metadata().map_err(kernel_error)?;
        let namespace_id = (metadata.dev(), metadata.ino());
        let expected = self.expected_transit();

        if expected.is_some_and(|(id, _, _)| id != namespace_id) {
            return Err(kernel_error("gateway transit namespace identity changed"));
        }
        let alias = self
            .config
            .transit_alias()
            .ok_or_else(missing_host_transit)?;
        let host_links = host_links()?;
        let host = marked_link(&host_links, &alias)?.ok_or_else(missing_host_transit)?;
        let project_links = self.ip_json(true, &args!["-d", "link", "show"])?;
        let current = fs::metadata(namespace_path).map_err(kernel_error)?;
        if (current.dev(), current.ino()) != namespace_id {
            return Err(kernel_error("gateway transit namespace identity changed"));
        }

        let host_name = &self.config.host_transit_link;
        let project_name = &self.config.project_transit_link;
        // The marker selects the host end. The journal still constrains the
        // pair and the namespace before any operations on the project side.
        if host["ifname"] == self.config.uplink_link
            || expected.is_some_and(|(_, index, _)| host["ifindex"] != index)
        {
            return Err(kernel_error("gateway host transit veth identity changed"));
        }
        let project = find_link(
            &project_links,
            expected.map(|(_, _, project)| project),
            project_name,
        )?;
        let host_index = veth_index(host, project)?;
        let project_index = veth_index(project, host)?;

        Ok(VerifiedTransit {
            identity: TransitIdentity {
                namespace: namespace_id,
                host: host_index,
                project: project_index,
            },
            namespace,
            configured_names: host["ifname"] == *host_name && project["ifname"] == *project_name,
            project_up: !link_down(project),
            down: link_down(host) && link_down(project),
        })
    }

    pub(super) fn fence_transit_links(&self) -> Result<bool, NetError> {
        let Some(host) = self.host_transit()? else {
            return Ok(false);
        };
        Ok(host.fence(|| self.fence_project_transit(&host))?.is_some())
    }

    fn fence_project_transit(&self, host: &HostTransit) -> Result<(), NetError> {
        let transit = self.verified_transit()?;
        host.verify_pair(&transit)?;
        if transit.down {
            return Ok(());
        }
        let project = transit.change_project_link(LinkChange::Down);
        let after = self.verified_transit()?;
        if after.identity != transit.identity || !after.down {
            return Err(kernel_error(format!(
                "gateway project transit link fence unverified: {project:?}"
            )));
        }
        Ok(())
    }
}

pub(super) fn missing_host_transit() -> NetError {
    kernel_error("marked gateway host transit veth is absent")
}

fn host_links() -> Result<Vec<Value>, NetError> {
    serde_json::from_slice(&run_ip(&args!["-j", "-d", "-N", "link", "show"])?).map_err(kernel_error)
}

fn run_ip(args: &[Argument]) -> Result<Vec<u8>, NetError> {
    checked(
        Tool::Ip,
        HostCommand::new(Tool::Ip)
            .args(args.iter().cloned())
            .output(COMMAND_TIMEOUT)
            .map_err(kernel_error)?,
    )
}

fn marked_link<'a>(links: &'a [Value], alias: &str) -> Result<Option<&'a Value>, NetError> {
    let mut matching = links.iter().filter(|link| has_markers(link, alias));
    let link = matching.next();
    if matching.next().is_some() || link.is_some_and(|link| link["linkinfo"]["info_kind"] != "veth")
    {
        return Err(kernel_error(
            "invalid gateway host transit ownership marker",
        ));
    }
    Ok(link)
}

fn has_markers(link: &Value, alias: &str) -> bool {
    link["ifalias"] == alias && in_cloudverve_group(&link["group"])
}

fn in_cloudverve_group(group: &Value) -> bool {
    *group == CLOUDVERVE_DEVICE_GROUP
        || group.as_str().and_then(|group| group.parse().ok()) == Some(CLOUDVERVE_DEVICE_GROUP)
}

fn identify_host_transit(
    links: &[Value],
    alias: String,
    uplink: &str,
) -> Result<Option<HostTransit>, NetError> {
    let Some(link) = marked_link(links, &alias)? else {
        return Ok(None);
    };
    let name = link["ifname"]
        .as_str()
        .filter(|name| *name != uplink)
        .ok_or_else(|| kernel_error("invalid gateway host transit name"))?;
    Ok(Some(HostTransit {
        index: ifindex(&link["ifindex"])?,
        name: name.to_owned(),
        up: link["flags"]
            .as_array()
            .is_some_and(|flags| flags.iter().any(|flag| flag == "UP")),
        peer: ifindex(&link["link_index"])?,
        alias,
    }))
}

/// Linux allocates ifindices cyclically per namespace in [`dev_index_reserve`].
/// Automatic reuse requires wraparound. Recovery may act by ifindex immediately
/// after rechecking both ownership markers, including after link-down.
///
/// [`dev_index_reserve`]: https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/core/dev.c?id=5d144c294ae21c1bfb275ba06ec73c2d1ab7cf92
fn fence_host_before_namespace<T>(
    host: &HostTransit,
    change: impl Fn(u32, LinkChange) -> Result<(), NetError>,
    mut read: impl FnMut() -> Result<Vec<Value>, NetError>,
    namespace_work: impl FnOnce() -> Result<T, NetError>,
) -> Result<Option<T>, NetError> {
    if host.current_link(&read()?)?.is_none() {
        return Ok(None);
    }
    let down = change(host.index, LinkChange::Down);
    // A failed readback cannot authorize deletion. Recheck ownership before
    // sending a new request for the same ifindex.
    let links = read().or_else(|_| read())?;
    let Some(link) = host.current_link(&links)? else {
        return Ok(None);
    };
    if link_down(link) {
        return namespace_work().map(Some);
    }

    // Refresh both markers on the index the delete request will use.
    let links = read()?;
    if !links
        .iter()
        .any(|link| link["ifindex"] == host.index && has_markers(link, &host.alias))
        || host.current_link(&links)?.is_none()
    {
        return Ok(None);
    }
    // Deleting the verified host veth also removes its peer, without setns.
    change(host.index, LinkChange::Delete).map_err(|delete| {
        kernel_error(format!(
            "gateway host transit link fence unverified: down {down:?}, delete {delete}"
        ))
    })?;
    Err(kernel_error(
        "gateway host transit veth deleted after link-down could not be verified",
    ))
}

fn link_down(link: &Value) -> bool {
    link["flags"]
        .as_array()
        .is_some_and(|flags| !flags.iter().any(|flag| flag == "UP"))
}

fn find_link<'a>(
    links: &'a [Value],
    index: Option<u64>,
    name: &str,
) -> Result<&'a Value, NetError> {
    links
        .iter()
        .find(|link| match index {
            Some(index) => link["ifindex"] == index,
            None => link["ifname"] == name,
        })
        .ok_or_else(|| kernel_error("gateway transit interface identity is unavailable"))
}

fn veth_index(link: &Value, peer: &Value) -> Result<u32, NetError> {
    if link["linkinfo"]["info_kind"] != "veth" || peer["link_index"] != link["ifindex"] {
        return Err(kernel_error(
            "gateway transit interfaces are not a veth pair",
        ));
    }
    ifindex(&link["ifindex"])
}

fn ifindex(value: &Value) -> Result<u32, NetError> {
    value
        .as_u64()
        .and_then(|index| i32::try_from(index).ok())
        .filter(|index| *index > 0)
        .map(|index| index as u32)
        .ok_or_else(|| kernel_error("invalid gateway transit ifindex"))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LinkChange {
    Down,
    Up,
    Delete,
}

fn change_link(index: u32, change: LinkChange) -> Result<(), NetError> {
    let socket = socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(kernel_error)?;
    for timeout in [sockopt::Timeout::Recv, sockopt::Timeout::Send] {
        sockopt::set_socket_timeout(&socket, timeout, Some(Duration::from_secs(5)))
            .map_err(kernel_error)?;
    }
    connect(&socket, &SocketAddrNetlink::new(0, 0)).map_err(kernel_error)?;

    // Both requests select the link by ifi_index. RTM_NEWLINK changes only IFF_UP.
    const RTM_NEWLINK: u16 = 16;
    const RTM_DELLINK: u16 = 17;
    const NLM_F_REQUEST_ACK: u16 = 1 | 4;
    const NLMSG_ERROR: u16 = 2;
    let mut request = [0_u8; 32];
    request[..4].copy_from_slice(&32_u32.to_ne_bytes());
    let message_type = match change {
        LinkChange::Down | LinkChange::Up => RTM_NEWLINK,
        LinkChange::Delete => RTM_DELLINK,
    };
    request[4..6].copy_from_slice(&message_type.to_ne_bytes());
    request[6..8].copy_from_slice(&NLM_F_REQUEST_ACK.to_ne_bytes());
    request[8..12].copy_from_slice(&1_u32.to_ne_bytes());
    request[20..24].copy_from_slice(&index.to_ne_bytes());
    if change != LinkChange::Delete {
        const IFF_UP: u32 = 1;
        if change == LinkChange::Up {
            request[24..28].copy_from_slice(&IFF_UP.to_ne_bytes());
        }
        request[28..32].copy_from_slice(&IFF_UP.to_ne_bytes());
    }
    if send(&socket, &request, SendFlags::empty()).map_err(kernel_error)? != request.len() {
        return Err(kernel_error("incomplete transit link fence request"));
    }

    let mut response = [0_u8; 128];
    let (_, len) = recv(&socket, &mut response, RecvFlags::TRUNC).map_err(kernel_error)?;
    if !(36..=response.len()).contains(&len)
        || u32::from_ne_bytes(response[..4].try_into().expect("message length")) as usize != len
        || u16::from_ne_bytes(response[4..6].try_into().expect("message type")) != NLMSG_ERROR
        || response[8..12] != request[8..12]
        || response[20..28] != request[..8]
    {
        return Err(kernel_error("invalid transit link fence acknowledgement"));
    }
    let error = i32::from_ne_bytes(response[16..20].try_into().expect("netlink error"));
    if error != 0 {
        return Err(kernel_error(std::io::Error::from_raw_os_error(
            error.saturating_neg(),
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use serde_json::json;

    use super::*;

    const ALIAS: &str = "cloudverve:projects/project-one/transit/123/1";
    const OTHER_ALIAS: &str = "cloudverve:projects/project-two/transit/456/1";

    fn link(index: u32, name: &str, alias: &str, group: u32, up: bool) -> Value {
        json!({
            "ifindex": index,
            "ifname": name,
            "link_index": 34,
            "linkinfo": {"info_kind": "veth"},
            "ifalias": alias,
            "group": group.to_string(),
            "flags": if up { vec!["UP"] } else { vec![] },
        })
    }

    fn marked_host() -> HostTransit {
        identify_host_transit(
            &[link(12, "transit1", ALIAS, CLOUDVERVE_DEVICE_GROUP, true)],
            ALIAS.into(),
            "uplink",
        )
        .unwrap()
        .unwrap()
    }

    #[test]
    fn host_fence_precedes_namespace_lookup_and_survives_lookup_failure() {
        let host = marked_host();
        let up = Cell::new(true);
        let verified_down = Cell::new(false);
        let result = fence_host_before_namespace(
            &host,
            |index, change| {
                assert_eq!(index, host.index);
                assert_eq!(change, LinkChange::Down);
                up.set(false);
                Ok(())
            },
            || {
                verified_down.set(!up.get());
                Ok(vec![link(
                    host.index,
                    &host.name,
                    ALIAS,
                    CLOUDVERVE_DEVICE_GROUP,
                    up.get(),
                )])
            },
            || {
                assert!(verified_down.get());
                assert!(!up.get());
                Err::<(), _>(kernel_error("namespace handle unavailable"))
            },
        );
        assert!(
            matches!(result, Err(NetError::Kernel(error)) if error == "namespace handle unavailable")
        );
        assert!(!up.get());
    }

    #[test]
    fn unverified_host_link_down_deletes_veth_without_namespace_lookup() {
        let host = marked_host();
        let last_change = Cell::new(None);
        let reads = Cell::new(0);
        let result = fence_host_before_namespace(
            &host,
            |index, change| {
                assert_eq!(index, host.index);
                match change {
                    LinkChange::Down => assert_eq!(last_change.replace(Some(change)), None),
                    LinkChange::Delete => {
                        assert_eq!(last_change.replace(Some(change)), Some(LinkChange::Down));
                    }
                    LinkChange::Up => panic!("host fence must not raise the veth"),
                }
                Ok(())
            },
            || {
                match reads.replace(reads.get() + 1) {
                    0 => assert_eq!(last_change.get(), None),
                    1 => {
                        assert_eq!(last_change.get(), Some(LinkChange::Down));
                        return Err(kernel_error("host link readback unavailable"));
                    }
                    _ => assert_eq!(last_change.get(), Some(LinkChange::Down)),
                }
                Ok(vec![link(
                    12,
                    "transit1",
                    ALIAS,
                    CLOUDVERVE_DEVICE_GROUP,
                    true,
                )])
            },
            || -> Result<(), NetError> { panic!("recovery cannot proceed after veth deletion") },
        );
        assert!(matches!(result, Err(NetError::Kernel(error)) if error.contains("veth deleted")));
        assert_eq!(last_change.get(), Some(LinkChange::Delete));
    }

    #[test]
    fn replacement_at_configured_name_is_never_selected() {
        let replacement = link(13, "transit1", "", 0, true);
        assert!(
            identify_host_transit(&[replacement], ALIAS.into(), "uplink")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn another_projects_veth_at_reused_ifindex_is_never_lowered() {
        let host = marked_host();
        let fenced = fence_host_before_namespace(
            &host,
            |_, _| panic!("another project's link cannot be changed"),
            || {
                Ok(vec![link(
                    12,
                    "transit1",
                    OTHER_ALIAS,
                    CLOUDVERVE_DEVICE_GROUP,
                    true,
                )])
            },
            || -> Result<(), NetError> { panic!("a reused ifindex cannot authorize recovery") },
        )
        .unwrap();
        assert!(fenced.is_none());
    }

    #[test]
    fn another_projects_veth_at_reused_ifindex_is_never_deleted() {
        let host = marked_host();
        let last_change = Cell::new(None);
        let fenced = fence_host_before_namespace(
            &host,
            |index, change| {
                assert_eq!(index, host.index);
                assert_eq!(change, LinkChange::Down);
                assert_eq!(last_change.replace(Some(change)), None);
                Ok(())
            },
            || {
                let alias = if last_change.get().is_some() {
                    OTHER_ALIAS
                } else {
                    ALIAS
                };
                Ok(vec![link(
                    12,
                    "transit1",
                    alias,
                    CLOUDVERVE_DEVICE_GROUP,
                    true,
                )])
            },
            || -> Result<(), NetError> { panic!("a reused ifindex cannot authorize recovery") },
        )
        .unwrap();
        assert!(fenced.is_none());
        assert_eq!(last_change.get(), Some(LinkChange::Down));
    }

    #[test]
    fn marker_change_after_down_readback_stops_deletion_and_recovery() {
        let host = marked_host();
        let fenced = Cell::new(false);
        let reads = Cell::new(0);
        let result = fence_host_before_namespace(
            &host,
            |index, change| {
                assert_eq!(index, host.index);
                assert_eq!(change, LinkChange::Down);
                assert!(!fenced.replace(true));
                Ok(())
            },
            || {
                let read = reads.replace(reads.get() + 1);
                assert_eq!(fenced.get(), read != 0);
                let (alias, group) = if read < 2 {
                    (ALIAS, CLOUDVERVE_DEVICE_GROUP)
                } else {
                    (OTHER_ALIAS, 0)
                };
                // Link-down is not confirmed by the first readback, so the
                // delete fallback must check the changed markers again.
                Ok(vec![link(host.index, &host.name, alias, group, true)])
            },
            || -> Result<(), NetError> { panic!("marker drift must stop recovery") },
        );
        assert!(result.unwrap().is_none());
        assert!(fenced.get());
        assert_eq!(reads.get(), 3);
    }

    #[test]
    fn renamed_marked_veth_is_fenced() {
        let up = Cell::new(true);
        let links = || {
            vec![
                link(12, "renamed", ALIAS, CLOUDVERVE_DEVICE_GROUP, up.get()),
                link(13, "transit1", "", 0, true),
            ]
        };
        let host = identify_host_transit(&links(), ALIAS.into(), "uplink")
            .unwrap()
            .unwrap();
        assert_eq!(host.name, "renamed");
        let fenced = fence_host_before_namespace(
            &host,
            |index, change| {
                assert_eq!(index, 12);
                assert_eq!(change, LinkChange::Down);
                up.set(false);
                Ok(())
            },
            || Ok(links()),
            || Ok(()),
        )
        .unwrap();
        assert_eq!(fenced, Some(()));
        assert!(!up.get());
    }

    #[test]
    fn missing_group_or_alias_leaves_path_unready_without_mutation() {
        let host = marked_host();
        for replacement in [
            link(12, "transit1", ALIAS, 0, true),
            link(12, "transit1", "", CLOUDVERVE_DEVICE_GROUP, true),
        ] {
            let fenced = fence_host_before_namespace(
                &host,
                |_, _| panic!("an incompletely marked link cannot be changed"),
                || Ok(vec![replacement.clone()]),
                || -> Result<(), NetError> { panic!("missing marker must leave recovery pending") },
            )
            .unwrap();
            assert!(fenced.is_none());
        }
    }
}
