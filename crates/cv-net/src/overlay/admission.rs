//! Revoke protected bridge admissions when verified link identities drift.

use std::{
    collections::{BTreeMap, BTreeSet},
    os::fd::OwnedFd,
    sync::{mpsc, Arc, Mutex},
    thread::{self, JoinHandle},
    time::Duration,
};

use rustix::net::{
    bind, netlink::SocketAddrNetlink, recv, socket_with, AddressFamily, RecvFlags, SocketFlags,
    SocketType,
};
use serde_json::Value;

use super::{
    closed_gate, fence, has_tenant_group, install_table, kernel, number, owner, quarantine_table,
    tap_owner, FirewallPorts, PathHealth,
};
use crate::kernel::NetError;

/// Reserved skb priority bit carried from the protected gate to the policy.
pub(super) const ADMITTED: u32 = 1 << 31;
const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;

#[derive(Clone, Eq, PartialEq)]
struct Binding {
    name: String,
    index: u32,
    alias: String,
    kind: String,
    master: Option<String>,
}

impl Binding {
    fn read(link: &Value) -> Result<Self, NetError> {
        let field = |value: &Value| {
            value
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| kernel("missing bridge link identity"))
        };
        Ok(Self {
            name: field(&link["ifname"])?,
            index: number(&link["ifindex"])?,
            alias: field(&link["ifalias"])?,
            kind: field(&link["linkinfo"]["info_kind"])?,
            master: link["master"].as_str().map(str::to_owned),
        })
    }
}

struct Admission {
    project: String,
    bridge: String,
    links: Vec<Binding>,
}

impl Admission {
    fn read(project: &str, ports: &FirewallPorts) -> Result<Self, NetError> {
        let links = fence::links()?;
        let project_owner = owner(project);
        let taps: BTreeMap<_, _> = ports
            .taps
            .iter()
            .map(|(&key, name)| (name, tap_owner(&project_owner, key)))
            .collect();
        let bindings = ports
            .ifindices
            .iter()
            .map(|(name, &index)| {
                let (kind, alias, master) = if name == &ports.bridge {
                    ("bridge", &project_owner, None)
                } else if name == &ports.vxlan {
                    ("vxlan", &project_owner, Some(ports.bridge.as_str()))
                } else if name == &ports.service {
                    ("veth", &project_owner, Some(ports.bridge.as_str()))
                } else {
                    let alias = taps.get(name).ok_or_else(|| kernel("unbound TAP"))?;
                    ("tun", alias, Some(ports.bridge.as_str()))
                };
                let link = links
                    .iter()
                    .find(|link| {
                        link["ifname"] == *name
                            && link["ifindex"] == index
                            && link["ifalias"] == *alias
                            && link["linkinfo"]["info_kind"] == kind
                            && link["master"].as_str() == master
                            && has_tenant_group(link)
                    })
                    .ok_or_else(|| kernel("missing verified bridge port"))?;
                Binding::read(link)
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            project: project.into(),
            bridge: ports.bridge.clone(),
            links: bindings,
        })
    }

    fn valid(&self, inventory: &[Value], deleted: &BTreeSet<u32>) -> bool {
        self.links.iter().all(|binding| {
            !deleted.contains(&binding.index)
                && inventory.iter().any(|link| {
                    link["ifindex"] == binding.index
                        && has_tenant_group(link)
                        && Binding::read(link).is_ok_and(|observed| observed == *binding)
                })
        })
    }

    fn close(&self, vni: u32, health: &PathHealth) -> Result<(), NetError> {
        health.set(&self.project, false);
        let drop_gate =
            || install_table("bridge", &quarantine_table(vni), &closed_gate(&self.bridge));
        fence::quarantine_or_fence(drop_gate, || fence::project(&self.project, vni))
    }
}

struct State {
    socket: OwnedFd,
    health: PathHealth,
    entries: BTreeMap<u32, Admission>,
    failure: Option<String>,
}

impl State {
    fn sync(&mut self) -> Result<(), NetError> {
        if let Some(error) = &self.failure {
            return Err(NetError::Quarantined(error.clone()));
        }
        let mut changed = BTreeSet::new();
        let mut deleted = BTreeSet::new();
        let inventory = collect_changes(&self.socket, &mut changed, &mut deleted).and_then(|()| {
            if changed.is_empty() {
                Ok(Vec::new())
            } else {
                fence::links()
            }
        });
        self.entries.retain(|&vni, entry| {
            let keep = inventory.as_ref().is_ok_and(|links| {
                !entry.links.iter().any(|link| changed.contains(&link.index))
                    || entry.valid(links, &deleted)
            });
            if !keep {
                if let Err(error) = entry.close(vni, &self.health) {
                    self.failure = Some(error.to_string());
                }
            }
            keep
        });
        if let Err(error) = inventory {
            self.failure = Some(error.to_string());
        }
        self.failure
            .as_ref()
            .map_or(Ok(()), |error| Err(NetError::Quarantined(error.clone())))
    }
}

pub(super) struct LinkWatch {
    state: Arc<Mutex<State>>,
    stop: mpsc::Sender<()>,
    worker: Option<JoinHandle<()>>,
}

impl LinkWatch {
    pub(super) fn start(health: PathHealth) -> Result<Self, NetError> {
        let socket = socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC,
            None,
        )
        .map_err(kernel)?;
        // NETLINK_ROUTE protocol zero, RTMGRP_LINK multicast group one.
        bind(&socket, &SocketAddrNetlink::new(0, 1)).map_err(kernel)?;
        let state = Arc::new(Mutex::new(State {
            socket,
            health,
            entries: BTreeMap::new(),
            failure: None,
        }));
        let (stop, stopped) = mpsc::channel();
        let worker = {
            let state = Arc::clone(&state);
            thread::Builder::new()
                .name("cv-bridge-links".into())
                .spawn(move || {
                    while stopped.recv_timeout(Duration::from_millis(10)).is_err() {
                        let Ok(mut state) = state.lock() else { break };
                        if let Err(error) = state.sync() {
                            tracing::warn!(%error, "Bridge admission monitor failed");
                            break;
                        }
                    }
                })
                .map_err(kernel)?
        };
        Ok(Self {
            state,
            stop,
            worker: Some(worker),
        })
    }

    pub(super) fn sync(&self) -> Result<(), NetError> {
        self.state.lock().map_err(kernel)?.sync()
    }

    pub(super) fn observe(
        &self,
        project: &str,
        vni: u32,
        ports: &FirewallPorts,
    ) -> Result<(), NetError> {
        let mut state = self.state.lock().map_err(kernel)?;
        state.sync()?;
        state.entries.insert(vni, Admission::read(project, ports)?);
        state.sync()
    }

    pub(super) fn while_observed(
        &self,
        vni: u32,
        update: impl FnOnce() -> Result<(), NetError>,
    ) -> Result<(), NetError> {
        let mut state = self.state.lock().map_err(kernel)?;
        state.sync()?;
        if !state.entries.contains_key(&vni) {
            return Err(kernel("bridge link bindings were revoked"));
        }
        update()
    }

    pub(super) fn forget(&self, vni: u32, tap: Option<&str>) -> Result<(), NetError> {
        let mut state = self.state.lock().map_err(kernel)?;
        if let Some(tap) = tap {
            if let Some(entry) = state.entries.get_mut(&vni) {
                entry.links.retain(|link| link.name != tap);
            }
        } else {
            state.entries.remove(&vni);
        }
        Ok(())
    }
}

impl Drop for LinkWatch {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn collect_changes(
    socket: &OwnedFd,
    changed: &mut BTreeSet<u32>,
    deleted: &mut BTreeSet<u32>,
) -> Result<(), NetError> {
    let mut buffer = [0_u8; 65536];
    for _ in 0..128 {
        match recv(socket, &mut buffer, RecvFlags::DONTWAIT | RecvFlags::TRUNC) {
            Ok((_, length)) if length <= buffer.len() => {
                link_changes(&buffer[..length], changed, deleted)?;
            }
            Err(rustix::io::Errno::AGAIN) => return Ok(()),
            Err(rustix::io::Errno::INTR) => continue,
            Err(error) => return Err(kernel(error)),
            Ok(_) => return Err(kernel("truncated bridge link notification")),
        }
    }
    Err(kernel("bridge link notification backlog exceeded"))
}

fn link_changes(
    mut bytes: &[u8],
    changed: &mut BTreeSet<u32>,
    deleted: &mut BTreeSet<u32>,
) -> Result<(), NetError> {
    while !bytes.is_empty() {
        if bytes.len() < 16 {
            return Err(kernel("partial netlink link notification"));
        }
        let length = u32::from_ne_bytes(bytes[..4].try_into().expect("message length")) as usize;
        let aligned = length.next_multiple_of(4);
        if length < 16 || aligned > bytes.len() {
            return Err(kernel("invalid netlink link notification length"));
        }
        let kind = u16::from_ne_bytes(bytes[4..6].try_into().expect("message type"));
        match kind {
            RTM_NEWLINK | RTM_DELLINK if length >= 32 => {
                let index = u32::from_ne_bytes(bytes[20..24].try_into().expect("ifindex"));
                changed.insert(index);
                if kind == RTM_DELLINK {
                    deleted.insert(index);
                }
            }
            // NLMSG_ERROR and NLMSG_OVERRUN make the inventory uncertain.
            2 | 4 | RTM_NEWLINK | RTM_DELLINK => return Err(kernel("invalid netlink link event")),
            _ => (),
        }
        bytes = &bytes[aligned..];
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deletion_is_retained_when_the_same_index_is_announced_again() {
        let event = |kind: u16| {
            let mut bytes = [0_u8; 32];
            bytes[..4].copy_from_slice(&32_u32.to_ne_bytes());
            bytes[4..6].copy_from_slice(&kind.to_ne_bytes());
            bytes[20..24].copy_from_slice(&100_u32.to_ne_bytes());
            bytes
        };
        let mut changed = BTreeSet::new();
        let mut deleted = BTreeSet::new();
        let bytes = [event(RTM_DELLINK), event(RTM_NEWLINK)].concat();
        link_changes(&bytes, &mut changed, &mut deleted).unwrap();
        assert_eq!(changed, BTreeSet::from([100]));
        assert_eq!(deleted, changed);
    }
}
