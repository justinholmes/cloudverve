use std::{
    io, mem,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    sync::{mpsc, Arc, Mutex},
    thread::{self, JoinHandle},
    time::Duration,
};

use serde_json::Value;

use cv_hostcmd::{args, Tool};

use super::{
    bridge_floor, has_flag, has_tenant_group, install_table, json_command, kernel, number,
    replace_bridge_floor, valid_project_id, verify_table, NetError, PathHealth,
    TENANT_DEVICE_GROUP, UNDERLAY_TABLE,
};

#[derive(Default)]
struct FloorState {
    generation: u64,
    recovering: bool,
}

impl FloorState {
    fn refresh(
        &mut self,
        verify: impl Fn() -> Result<(), NetError>,
        fence: impl FnOnce() -> Result<(), NetError>,
        repair: impl FnOnce() -> Result<(), NetError>,
    ) -> Result<bool, NetError> {
        let loss = if self.recovering {
            None
        } else {
            let Err(error) = verify() else {
                return Ok(false);
            };
            self.recovering = true;
            self.generation += 1;
            Some(error)
        };
        let fenced = fence();
        if let Some(error) = loss {
            tracing::warn!(%error, "Bridge floor verification failed");
        }
        fenced?;
        repair()?;
        verify()?;
        self.recovering = false;
        Ok(true)
    }
}

pub(super) struct FloorWatch {
    state: Mutex<FloorState>,
    health: PathHealth,
    underlay_rules: String,
}

impl FloorWatch {
    pub(super) fn new(health: PathHealth, underlay_rules: String) -> Self {
        Self {
            state: Mutex::default(),
            health,
            underlay_rules,
        }
    }

    pub(super) fn refresh(&self) -> Result<(), NetError> {
        self.refresh_locked(&mut self.state.lock().expect("bridge floor lock"), links)
    }

    pub(super) fn refresh_startup(&self) -> Result<(), NetError> {
        self.refresh_locked(&mut self.state.lock().expect("bridge floor lock"), || {
            super::fence::startup_links(&self.health)
        })
    }

    pub(super) fn require(&self) -> Result<FloorGuard<'_>, NetError> {
        let mut state = self.state.lock().expect("bridge floor lock");
        let guard = FloorGuard {
            watch: self,
            generation: state.generation,
        };
        guard.check(&mut state)?;
        Ok(guard)
    }

    fn refresh_locked(
        &self,
        state: &mut FloorState,
        inventory: impl Fn() -> Result<Vec<Value>, NetError>,
    ) -> Result<(), NetError> {
        let repaired = state.refresh(
            || {
                bridge_floor()?;
                if !verify_table("inet", UNDERLAY_TABLE, &self.underlay_rules)? {
                    return Err(kernel("host underlay gate could not be verified"));
                }
                Ok(())
            },
            || {
                self.health
                    .0
                    .lock()
                    .expect("path health lock")
                    .floor_unready = true;
                fence_owned_links(&self.health, inventory)
            },
            || {
                replace_bridge_floor()?;
                install_table("inet", UNDERLAY_TABLE, &self.underlay_rules)
            },
        )?;
        if repaired {
            self.health
                .0
                .lock()
                .expect("path health lock")
                .floor_unready = false;
        }
        Ok(())
    }
}

pub(super) struct FloorGuard<'a> {
    watch: &'a FloorWatch,
    generation: u64,
}

impl FloorGuard<'_> {
    fn check(&self, state: &mut FloorState) -> Result<(), NetError> {
        self.watch
            .refresh_locked(state, links)
            .map_err(|error| NetError::Quarantined(error.to_string()))?;
        if state.generation != self.generation {
            return Err(NetError::Quarantined(
                "bridge floor was lost while reconciling".into(),
            ));
        }
        Ok(())
    }

    // Serialize the actual link-up with fencing, leaving probes and authority
    // calls outside the lock so a blocked RPC cannot delay floor recovery.
    pub(super) fn while_verified<T>(
        &self,
        update: impl FnOnce() -> Result<T, NetError>,
    ) -> Result<T, NetError> {
        let mut state = self.watch.state.lock().expect("bridge floor lock");
        self.check(&mut state)?;
        update()
    }
}

pub(super) struct FloorWorker {
    stop: mpsc::Sender<()>,
    worker: Option<JoinHandle<()>>,
}

impl FloorWorker {
    pub(super) fn start(watch: Arc<FloorWatch>) -> Result<Self, NetError> {
        let (stop, stopped) = mpsc::channel();
        let worker = thread::Builder::new()
            .name("cv-bridge-floor".into())
            .spawn(move || {
                let mut had_error = false;
                while stopped.recv_timeout(Duration::from_millis(100))
                    == Err(mpsc::RecvTimeoutError::Timeout)
                {
                    let result = watch.refresh();
                    if let Err(error) = &result {
                        if !had_error {
                            tracing::error!(%error, "Bridge floor recovery will retry");
                        }
                    }
                    had_error = result.is_err();
                }
            })
            .map_err(kernel)?;
        Ok(Self {
            stop,
            worker: Some(worker),
        })
    }
}

impl Drop for FloorWorker {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn link_project(link: &Value) -> Option<&str> {
    let alias = link["ifalias"]
        .as_str()?
        .strip_prefix("cloudverve:projects/")?;
    let project = match link["linkinfo"]["info_kind"].as_str()? {
        "bridge" | "vxlan" | "veth" => alias,
        "tun" if link["linkinfo"]["info_data"]["type"] == "tap" => {
            let (project, attachment) = alias.split_once("/attachments/")?;
            let (id, generation) = attachment.split_once('/')?;
            id.parse::<uuid::Uuid>().ok()?;
            generation.parse::<u64>().ok()?;
            project
        }
        _ => return None,
    };
    valid_project_id(project).then_some(project)
}

fn links() -> Result<Vec<Value>, NetError> {
    let mut links = json_command(Tool::Ip, &args!["-j", "-d", "-N", "link", "show"])?;
    let links = links
        .as_array_mut()
        .ok_or_else(|| kernel("invalid Linux link dump"))?;
    Ok(mem::take(links))
}

fn needs_fence(link: &Value) -> bool {
    !link["flags"].is_array() || has_flag(link, "UP")
}

fn fence_owned_links(
    health: &PathHealth,
    inventory: impl Fn() -> Result<Vec<Value>, NetError>,
) -> Result<(), NetError> {
    let mut owned = inventory()?;
    // Lower the switches first, then all ports, including orphaned TAPs.
    owned.sort_by_key(|link| link["linkinfo"]["info_kind"] != "bridge");
    let mut result = Ok(());
    for link in &owned {
        let Some(project) = link_project(link) else {
            continue;
        };
        health.set(project, false);
        // A predecessor may have created this link before groups were assigned.
        let assign_group = !has_tenant_group(link);
        if needs_fence(link) || assign_group {
            let down =
                number(&link["ifindex"]).and_then(|index| fence_by_index(index, assign_group));
            result = result.and(down);
        }
    }
    result?;
    for link in inventory()? {
        if link_project(&link).is_some() && (needs_fence(&link) || !has_tenant_group(&link)) {
            return Err(kernel(
                "owned link is not verified down and grouped after bridge floor loss",
            ));
        }
    }
    Ok(())
}

// RTM_NEWLINK takes the ifindex from the verified link dump. A name lookup at
// the mutation boundary could lower a replacement device after a rename.
pub(super) fn fence_by_index(index: u32, assign_group: bool) -> Result<(), NetError> {
    #[repr(C)]
    struct Request {
        header: libc::nlmsghdr,
        link: libc::ifinfomsg,
        group_attr: libc::rtattr,
        group: u32,
    }

    const IFLA_GROUP: u16 = 27;
    let length = if assign_group {
        mem::size_of::<Request>()
    } else {
        mem::offset_of!(Request, group_attr)
    };

    let index = i32::try_from(index)
        .ok()
        .filter(|index| *index > 0)
        .ok_or_else(|| kernel("invalid Linux ifindex"))?;
    // SAFETY: These are integer-only Linux UAPI structures. The socket and
    // message buffers below are valid for the specified lengths.
    unsafe {
        let mut request: Request = mem::zeroed();
        request.header.nlmsg_len = length as u32;
        request.header.nlmsg_type = libc::RTM_NEWLINK;
        request.header.nlmsg_flags = (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16;
        request.header.nlmsg_seq = 1;
        request.link.ifi_index = index;
        request.link.ifi_change = libc::IFF_UP as u32;
        request.group_attr.rta_type = IFLA_GROUP;
        request.group_attr.rta_len =
            (mem::size_of::<libc::rtattr>() + mem::size_of::<u32>()) as u16;
        request.group = TENANT_DEVICE_GROUP;

        let mut kernel_address: libc::sockaddr_nl = mem::zeroed();
        kernel_address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let fd = libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            libc::NETLINK_ROUTE,
        );
        if fd < 0 {
            return Err(kernel(io::Error::last_os_error()));
        }
        let socket = OwnedFd::from_raw_fd(fd);
        let fd = socket.as_raw_fd();
        if libc::connect(
            fd,
            (&raw const kernel_address).cast(),
            mem::size_of_val(&kernel_address) as libc::socklen_t,
        ) < 0
            || libc::send(fd, (&raw const request).cast(), length, 0) < 0
        {
            return Err(kernel(io::Error::last_os_error()));
        }
        let mut poll = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        match libc::poll(&mut poll, 1, 1000) {
            -1 => return Err(kernel(io::Error::last_os_error())),
            0 => return Err(kernel("timed out waiting for link-down acknowledgement")),
            _ => (),
        }
        let mut reply = [0u8; 256];
        let length = libc::recv(fd, reply.as_mut_ptr().cast(), reply.len(), 0);
        if length < 0 {
            return Err(kernel(io::Error::last_os_error()));
        }
        if (length as usize) < mem::size_of::<libc::nlmsghdr>() + mem::size_of::<libc::nlmsgerr>() {
            return Err(kernel("short link-down acknowledgement"));
        }
        let header = reply.as_ptr().cast::<libc::nlmsghdr>().read_unaligned();
        if header.nlmsg_type != libc::NLMSG_ERROR as u16 || header.nlmsg_seq != 1 {
            return Err(kernel("unexpected link-down acknowledgement"));
        }
        let ack = reply
            .as_ptr()
            .add(mem::size_of::<libc::nlmsghdr>())
            .cast::<libc::nlmsgerr>()
            .read_unaligned();
        if ack.error == 0 || ack.error == -libc::ENODEV {
            Ok(())
        } else {
            Err(kernel(io::Error::from_raw_os_error(-ack.error)))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use super::*;

    #[test]
    fn floor_loss_fences_before_repair_and_verification() {
        let mut state = FloorState::default();
        let steps = RefCell::new(Vec::new());
        let verified = Cell::new(false);
        let verify = || {
            steps.borrow_mut().push("verify");
            if verified.get() {
                Ok(())
            } else {
                Err(kernel("missing or altered bridge floor"))
            }
        };
        let repair = || {
            steps.borrow_mut().push("repair");
            verified.set(true);
            Ok(())
        };
        let failed_fence = || {
            steps.borrow_mut().push("fence");
            Err(kernel("some links are still up"))
        };
        assert!(state.refresh(verify, failed_fence, repair).is_err());
        assert_eq!(*steps.borrow(), ["verify", "fence"]);
        assert!(state.recovering);

        steps.borrow_mut().clear();
        let fence = || {
            steps.borrow_mut().push("fence");
            Ok(())
        };
        assert!(state.refresh(verify, fence, || Ok(())).is_err());
        assert_eq!(*steps.borrow(), ["fence", "verify"]);
        assert!(state.recovering);

        steps.borrow_mut().clear();
        assert!(state.refresh(verify, fence, repair).unwrap());
        assert_eq!(*steps.borrow(), ["fence", "repair", "verify"]);
        assert!(!state.recovering);
        assert_eq!(state.generation, 1);
    }
}
