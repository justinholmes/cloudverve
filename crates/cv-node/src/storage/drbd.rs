//! Authenticated DRBD configuration and kernel observations.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{Read, Write},
    net::{IpAddr, SocketAddr},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
};

use cv_storage::{
    fabric::{DrbdObservation, DrbdPeerObservation},
    model::DiskUid,
};
use cv_storage_model::{DrbdNode, DrbdResource, DrbdRole};
use rustix::fs::{memfd_create, MemfdFlags};
use tonic::Status;
use zeroize::Zeroizing;

use super::{
    before_mutation, bounded_command, check_exit, host_command, load_json, lvm::ThinVolumes,
    persist_json,
};

/// Confirms the storage network is isolated from guests and admits only the
/// assigned per-resource peer endpoints. Implementations inspect live policy.
pub trait StorageNetwork: Send + Sync {
    #[allow(clippy::result_large_err)]
    fn verify_drbd(&self, local: SocketAddr, peers: &[SocketAddr]) -> Result<(), Status>;

    #[allow(clippy::result_large_err)]
    fn verify_nvmet(&self, local: SocketAddr) -> Result<(), Status>;
}

pub struct AssignedDrbdHost {
    pub storage_address: IpAddr,
    pub storage: bool,
    pub diskless_compute: bool,
}

pub struct Drbd {
    hostname: String,
    assignments: BTreeMap<String, AssignedDrbdHost>,
    pub(super) state_dir: PathBuf,
    network: Arc<dyn StorageNetwork>,
}

#[allow(clippy::result_large_err)]
impl Drbd {
    pub fn new(
        state_dir: PathBuf,
        assignments: BTreeMap<String, AssignedDrbdHost>,
        network: Arc<dyn StorageNetwork>,
    ) -> Result<Self, Status> {
        let hostname = fs::read_to_string("/proc/sys/kernel/hostname")
            .map_err(|_| Status::unavailable("could not read local host selector"))?
            .trim()
            .to_owned();
        if !assignments.contains_key(&hostname) {
            return Err(Status::failed_precondition(
                "local storage endpoint is unassigned",
            ));
        }
        Ok(Self {
            hostname,
            assignments,
            state_dir,
            network,
        })
    }

    pub fn name(uid: DiskUid) -> String {
        format!("cv-{}", uid.simple())
    }

    pub fn validate(&self, resource: &DrbdResource) -> Result<(), Status> {
        resource
            .validate()
            .map_err(|_| Status::invalid_argument("invalid DRBD candidate"))?;
        if resource.volumes.len() != 1
            || resource.volumes[0].number != 0
            || resource.nodes.iter().any(|node| {
                self.assignments.get(&node.host).is_none_or(|assigned| {
                    assigned.storage_address != node.address.ip()
                        || match node.role {
                            DrbdRole::Diskful | DrbdRole::Tiebreaker => !assigned.storage,
                            DrbdRole::Consumer => !assigned.diskless_compute,
                        }
                })
            })
        {
            return Err(Status::permission_denied(
                "DRBD peers differ from assigned storage endpoints",
            ));
        }
        let local = self.local(resource)?;
        let version = fs::read_to_string("/sys/module/drbd/version")
            .map_err(|_| Status::failed_precondition("DRBD kernel support is missing"))?;
        if !version
            .split_whitespace()
            .next()
            .is_some_and(|version| version.starts_with("9."))
        {
            return Err(Status::failed_precondition(
                "DRBD 9 kernel support is required",
            ));
        }
        let peers: Vec<_> = resource
            .nodes
            .iter()
            .filter(|node| node.node_id != local.node_id)
            .map(|node| node.address)
            .collect();
        self.network.verify_drbd(local.address, &peers)?;
        check_child_arguments(resource, &Self::adm(resource, &["-d", "up"])?)?;
        Ok(())
    }

    pub fn local<'a>(&self, resource: &'a DrbdResource) -> Result<&'a DrbdNode, Status> {
        resource
            .nodes
            .iter()
            .find(|node| node.host == self.hostname)
            .ok_or_else(|| Status::permission_denied("DRBD candidate does not select this host"))
    }

    pub fn device(&self, resource: &DrbdResource, uid: DiskUid) -> Result<PathBuf, Status> {
        self.owned(resource, uid)?;
        Ok(PathBuf::from(format!(
            "/dev/drbd{}",
            resource.volumes[0].minor
        )))
    }

    fn owned(&self, resource: &DrbdResource, uid: DiskUid) -> Result<(), Status> {
        if resource.name != Self::name(uid) {
            return Err(Status::failed_precondition(
                "DRBD resource ownership is unverified",
            ));
        }
        resource
            .validate()
            .map_err(|_| Status::invalid_argument("invalid DRBD resource"))?;
        if resource.volumes.len() != 1 || resource.volumes[0].number != 0 {
            return Err(Status::invalid_argument("invalid DRBD volume assignment"));
        }
        self.local(resource)?;
        Ok(())
    }

    pub fn inspect(
        &self,
        resource: &DrbdResource,
        uid: DiskUid,
    ) -> Result<Option<DrbdObservation>, Status> {
        self.owned(resource, uid)?;
        let output = host_command(
            Command::new("drbdsetup").args(["events2", "--now", "--full", "all"]),
            "could not inspect DRBD state",
        )?;
        let text = std::str::from_utf8(&output.stdout).map_err(|_| invalid_observation())?;
        let Some(mut observation) = parse_status(text, resource)? else {
            return Ok(None);
        };
        observation.local_node_id = Some(self.local(resource)?.node_id);
        if observation.local_disk_state != "Diskless" {
            for peer in &mut observation.peers {
                if !peer.connected {
                    continue;
                }
                let id = peer.node_id.to_string();
                let output = host_command(
                    Command::new("drbdsetup").args(["get-gi", &resource.name, &id, "0"]),
                    "could not inspect DRBD data generation",
                )?;
                let generation = std::str::from_utf8(&output.stdout)
                    .map_err(|_| invalid_observation())?
                    .trim();
                if generation.is_empty()
                    || !generation
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() || byte == b':')
                {
                    return Err(invalid_observation());
                }
                peer.generation = Some(generation.to_owned());
            }
        }
        Ok(Some(observation))
    }

    pub fn configured(
        &self,
        resource: &DrbdResource,
        uid: DiskUid,
    ) -> Result<Option<DrbdObservation>, Status> {
        let Some(status) = self.inspect(resource, uid)? else {
            return Ok(None);
        };
        let output = Self::adm(resource, &["-d", "adjust"])?;
        Ok(output.iter().all(u8::is_ascii_whitespace).then_some(status))
    }

    pub fn adjust(
        &self,
        resource: &DrbdResource,
        uid: DiskUid,
        volumes: &ThinVolumes,
        initialize: bool,
    ) -> Result<(), Status> {
        self.adjust_inner(resource, uid, volumes, initialize, false)
    }

    pub(super) fn replacement_observed(
        &self,
        resource: &DrbdResource,
        uid: DiskUid,
        retired: u8,
        replacement: u8,
    ) -> Result<Option<DrbdObservation>, Status> {
        let local = self.local(resource)?;
        if local.node_id != replacement
            && (!super::access::has_excluded_peer(self, uid, retired)?
                || local.role == DrbdRole::Diskful
                    && load_json::<bool>(&self.forgot_peer_path(uid, retired))? != Some(true))
        {
            return Ok(None);
        }
        self.configured(resource, uid)
    }

    fn forgot_peer_path(&self, uid: DiskUid, peer: u8) -> PathBuf {
        self.state_dir
            .join(format!("drbd-forgot-{uid}-{peer}.json"))
    }

    pub(super) fn replace(
        &self,
        resource: &DrbdResource,
        previous: &DrbdResource,
        uid: DiskUid,
        volumes: &ThinVolumes,
        (retired, replacement): (u8, u8),
    ) -> Result<(), Status> {
        self.owned(resource, uid)?;
        let local = self.local(resource)?;
        if previous.name != resource.name
            || previous.volumes != resource.volumes
            || retired == replacement
            || resource.nodes.iter().any(|node| node.node_id == retired)
            || previous
                .nodes
                .iter()
                .any(|node| node.node_id == replacement)
            || !previous.nodes.iter().any(|node| node.node_id == retired)
            || resource.nodes.len() != previous.nodes.len()
            || previous
                .nodes
                .iter()
                .filter(|node| node.node_id != retired)
                .any(|node| !resource.nodes.contains(node))
            || previous
                .peers
                .iter()
                .filter(|peer| !peer.node_ids.contains(&retired))
                .any(|peer| !resource.peers.contains(peer))
        {
            return Err(invalid_observation());
        }
        if local.node_id != replacement {
            self.owned(previous, uid)?;
            let state = self.inspect(resource, uid)?;
            if state.is_none() {
                // Only restore existing metadata after host reboot. The
                // durable exclusion and the new topology keep the retired
                // peer absent, and adjust does not promote the local device.
                if !super::access::has_excluded_peer(self, uid, retired)? {
                    super::access::rebind_exclusion(self, previous, uid, retired, None)?;
                }
                self.adjust_inner(resource, uid, volumes, false, true)?;
            }
            if !super::access::has_excluded_peer(self, uid, retired)? {
                super::access::rebind_exclusion(self, previous, uid, retired, state.as_ref())?;
            }
            let verified = self
                .inspect(resource, uid)?
                .ok_or_else(invalid_observation)?;
            // Reconnecting the replacement can take time after a reboot.
            // Only the controller can certify quorum and current data.
            if verified.io_suspended
                || state.is_some() && !verified.quorum
                || verified.peers.iter().any(|peer| peer.node_id == retired)
            {
                return Err(Status::failed_precondition(
                    "Retiring member exclusion is unverified",
                ));
            }
            if local.role == DrbdRole::Diskful {
                // The old peer is durably excluded and disconnected. Free
                // its on-disk bitmap before assigning a different peer ID.
                let marker = self.forgot_peer_path(uid, retired);
                if load_json::<bool>(&marker)?.is_none() {
                    let backing = volumes.pin_owned(&local.backing[&0].data, uid)?;
                    backing.verify_path()?;
                    host_command(
                        Command::new("drbdsetup").args([
                            "forget-peer",
                            &resource.name,
                            &retired.to_string(),
                        ]),
                        "could not retire the excluded DRBD bitmap",
                    )?;
                    persist_json(&marker, &true)?;
                }
            }
        }
        self.adjust_inner(resource, uid, volumes, local.node_id == replacement, true)
    }

    fn adjust_inner(
        &self,
        resource: &DrbdResource,
        uid: DiskUid,
        volumes: &ThinVolumes,
        initialize: bool,
        repair: bool,
    ) -> Result<(), Status> {
        self.owned(resource, uid)?;
        self.validate(resource)?;
        let local = self.local(resource)?;
        for backing in local.backing.values() {
            volumes.verify_device(&backing.data, uid)?;
            if backing.metadata.is_some() {
                // The M6 node owns a thin LV per disk. External metadata
                // requires its own reserved and positively identified volume.
                return Err(Status::failed_precondition(
                    "external DRBD metadata device is unverified",
                ));
            }
        }
        let previous = self.inspect(resource, uid)?;
        let changes_peers = previous.as_ref().is_some_and(|status| {
            let wanted: BTreeSet<_> = resource
                .nodes
                .iter()
                .filter(|node| node.node_id != local.node_id)
                .map(|node| node.node_id)
                .collect();
            wanted != status.peers.iter().map(|peer| peer.node_id).collect()
        });
        if changes_peers
            && !previous
                .as_ref()
                .is_some_and(|status| status.quorum && (!status.primary || repair))
        {
            return Err(Status::failed_precondition(
                "DRBD peer changes require Secondary with quorum",
            ));
        }
        if initialize && previous.is_none() && local.role == DrbdRole::Diskful {
            let marker = self.state_dir.join(format!("drbd-md-{uid}.json"));
            if load_json::<bool>(&marker)?.is_none() {
                let backing = &local.backing[&0].data;
                let pinned = volumes.pin_owned(backing, uid)?;
                require_blank(backing)?;
                pinned.verify_path()?;
                // Once an attempt has started, accept only a readable metadata
                // dump. Never reinitialize an ambiguous or torn superblock.
                persist_json(&marker, &true)?;
                Self::adm(resource, &["create-md"])?;
            }
            Self::adm(resource, &["dump-md"])?;
        }
        Self::adm(resource, &["adjust"])?;
        if changes_peers
            && !self
                .inspect(resource, uid)?
                .is_some_and(|status| status.quorum)
        {
            return Err(Status::failed_precondition("DRBD peer change lost quorum"));
        }
        Ok(())
    }

    pub fn can_serve(
        &self,
        resource: &DrbdResource,
        uid: DiskUid,
        primary: bool,
    ) -> Result<bool, Status> {
        let status = match self.configured(resource, uid)? {
            Some(status) => Some(status),
            None => super::access::after_peer_fence(self, resource, uid)?,
        };
        let Some(status) = status else {
            return Ok(false);
        };
        Ok((!primary || status.primary) && status.can_serve(resource))
    }

    pub fn promote(&self, resource: &DrbdResource, uid: DiskUid) -> Result<(), Status> {
        if !self.can_serve(resource, uid, false)? {
            return Err(Status::failed_precondition(
                "DRBD has no verified quorate data path",
            ));
        }
        if !self.can_serve(resource, uid, true)? {
            Self::adm(resource, &["primary"])?;
        }
        Ok(())
    }

    pub fn demote(&self, resource: &DrbdResource, uid: DiskUid) -> Result<(), Status> {
        if self
            .inspect(resource, uid)?
            .is_some_and(|status| status.primary)
        {
            Self::adm(resource, &["secondary"])?;
        }
        Ok(())
    }

    pub fn remove(&self, resource: &DrbdResource, uid: DiskUid) -> Result<(), Status> {
        if let Some(status) = self.inspect(resource, uid)? {
            if status.primary {
                return Err(Status::failed_precondition("DRBD is still Primary"));
            }
            Self::adm(resource, &["down"])?;
        }
        Ok(())
    }

    fn adm(resource: &DrbdResource, args: &[&str]) -> Result<Zeroizing<Vec<u8>>, Status> {
        if args == ["adjust"] {
            check_child_arguments(resource, &Self::adm(resource, &["-d", "adjust"])?)?;
        }
        before_mutation()?;
        let mut file = File::from(
            memfd_create("cv-drbd", MemfdFlags::CLOEXEC)
                .map_err(|_| Status::unavailable("could not stage DRBD data in memory"))?,
        );
        let config = Zeroizing::new(resource.render());
        before_mutation()?;
        file.write_all(config.as_bytes())
            .map_err(|_| Status::unavailable("could not stage DRBD data in memory"))?;
        let path = format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd());
        let mut command = Command::new("drbdadm");
        command.args(["-c", &path]).args(args).arg(&resource.name);
        let output = bounded_command(&command)?
            .output()
            .map_err(|_| Status::unavailable("could not run DRBD operation"))?;
        let stdout = Zeroizing::new(output.stdout);
        let _stderr = Zeroizing::new(output.stderr);
        check_exit(output.status)?;
        if !output.status.success() {
            return Err(Status::failed_precondition("DRBD operation failed"));
        }
        Ok(stdout)
    }
}

#[allow(clippy::result_large_err)]
fn check_child_arguments(resource: &DrbdResource, proposed: &[u8]) -> Result<(), Status> {
    // Refuse tool builds that would expose peer credentials through a child
    // process's arguments. The dry-run output stays in zeroizing memory.
    if resource.peers.iter().any(|peer| {
        let secret = peer.secret.0.as_bytes();
        !secret.is_empty()
            && proposed
                .windows(secret.len())
                .any(|window| window == secret)
    }) {
        return Err(Status::failed_precondition(
            "DRBD tool would expose a peer credential in process arguments",
        ));
    }
    Ok(())
}

#[allow(clippy::result_large_err)]
fn require_blank(path: &Path) -> Result<(), Status> {
    use std::io::{Seek, SeekFrom};
    let mut device = File::open(path).map_err(|_| invalid_observation())?;
    let mut bytes = [0; 4096];
    for offset in [SeekFrom::Start(0), SeekFrom::End(-4096)] {
        device
            .seek(offset)
            .and_then(|_| device.read_exact(&mut bytes))
            .map_err(|_| invalid_observation())?;
        if bytes.iter().any(|&byte| byte != 0) {
            return Err(Status::failed_precondition(
                "DRBD backing was already initialized",
            ));
        }
    }
    Ok(())
}

#[allow(clippy::result_large_err)]
fn parse_status(text: &str, resource: &DrbdResource) -> Result<Option<DrbdObservation>, Status> {
    let mut role = None;
    let mut disk = None;
    let mut peers = BTreeMap::new();
    let mut peer_disks = BTreeMap::new();
    let mut complete = false;
    for line in text.lines() {
        if matches!(line.trim_end(), "exists -" | "exists") {
            complete = true;
            break;
        }
        let mut fields = line.split_ascii_whitespace();
        if fields.next() != Some("exists") {
            continue;
        }
        let kind = fields.next().ok_or_else(invalid_observation)?;
        let fields: BTreeMap<_, _> = fields.filter_map(|part| part.split_once(':')).collect();
        if fields.get("name") != Some(&resource.name.as_str()) {
            continue;
        }
        let get = |key| fields.get(key).copied().ok_or_else(invalid_observation);
        match kind {
            "resource" => {
                if role.is_some() {
                    return Err(invalid_observation());
                }
                let suspended = get("suspended")? != "no";
                role = Some((role_is_primary(get("role")?)?, suspended));
            }
            "device" => {
                if get("volume")? != "0"
                    || get("minor")?.parse::<u32>().ok() != Some(resource.volumes[0].minor)
                    || disk.is_some()
                {
                    return Err(invalid_observation());
                }
                let quorum = matches!(get("quorum")?, "yes" | "1");
                disk = Some((get("disk")?.to_string(), quorum));
            }
            "connection" => {
                let id = get("peer-node-id")?
                    .parse::<u8>()
                    .map_err(|_| invalid_observation())?;
                let connected = get("connection")? == "Connected";
                let primary = connected && role_is_primary(get("role")?)?;
                if peers.insert(id, (connected, primary)).is_some() {
                    return Err(invalid_observation());
                }
            }
            "peer-device" => {
                if get("volume")? != "0" {
                    return Err(invalid_observation());
                }
                let id = get("peer-node-id")?
                    .parse::<u8>()
                    .map_err(|_| invalid_observation())?;
                if peer_disks.insert(id, get("peer-disk")?).is_some() {
                    return Err(invalid_observation());
                }
            }
            _ => {}
        }
    }
    if !complete {
        return Err(invalid_observation());
    }
    let Some((primary, io_suspended)) = role else {
        return Ok(None);
    };
    let (local_disk_state, quorum) = disk.ok_or_else(invalid_observation)?;
    let peers = peers
        .into_iter()
        .map(|(node_id, (connected, primary))| DrbdPeerObservation {
            node_id,
            connected,
            primary,
            disk_state: peer_disks.remove(&node_id).unwrap_or("Unknown").into(),
            generation: None,
        })
        .collect();
    Ok(Some(DrbdObservation {
        local_node_id: None,
        primary,
        quorum,
        io_suspended,
        local_disk_state,
        peers,
    }))
}

#[allow(clippy::result_large_err)]
fn role_is_primary(role: &str) -> Result<bool, Status> {
    match role {
        "Primary" => Ok(true),
        "Secondary" => Ok(false),
        _ => Err(invalid_observation()),
    }
}

fn invalid_observation() -> Status {
    Status::failed_precondition("incomplete DRBD kernel observation")
}
