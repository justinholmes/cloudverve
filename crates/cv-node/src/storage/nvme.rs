//! Native NVMe multipath and owned nvmet reconciliation.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    net::SocketAddr,
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use cv_hostcmd::{args, HostCommand, Tool};
use cv_storage::{
    fabric::{
        wire::StorageFailureReason, CommandBinding, NvmePaths, NvmeTarget, StorageObservation,
        TargetChange,
    },
    model::DiskUid,
};
use cv_storage_model::{
    apply_node,
    nvmet::{valid_dhchap_value, valid_nqn},
    verify_export_until, verify_fence_until, DeletionFence, Geometry, NamespaceBacking, NodeApply,
    NvmetConfig, SecretRef, SecretSource, StorageError,
};
use serde::{Deserialize, Serialize};
use tonic::Status;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{
    before_mutation,
    crypt::{block_bytes, block_number},
    drbd::StorageNetwork,
    host_command, host_path, load_json, persist_json, sync_deadline,
};

pub fn subsystem_nqn(uid: DiskUid) -> String {
    format!("nqn.2014-08.org.nvmexpress:uuid:{uid}")
}

pub trait Credentials: SecretSource + Send + Sync {
    /// Returns the in-kernel retained PSK serial assigned to this path.
    fn tls_psk(&self, reference: &SecretRef, paths: &NvmePaths, target: &NvmeTarget)
        -> Option<u32>;

    /// Requires positive per-controller mutual authentication evidence for
    /// this connection. Configured sysfs secrets alone are insufficient.
    fn mutually_authenticated(
        &self,
        controller: &Path,
        paths: &NvmePaths,
        target: &NvmeTarget,
    ) -> bool;
}

pub struct Initiator {
    credentials: Arc<dyn Credentials>,
}

struct Controller {
    sys: PathBuf,
    endpoint: SocketAddr,
}

#[allow(clippy::result_large_err)]
impl Initiator {
    pub fn new(credentials: Arc<dyn Credentials>) -> Self {
        Self { credentials }
    }

    fn validate(paths: &NvmePaths, disk_uid: DiskUid) -> Result<(), Status> {
        if paths.subsystem_nqn != subsystem_nqn(disk_uid)
            || paths.namespace_uuid != disk_uid
            || paths.nsid != 1
            || paths.host_id.is_nil()
            || !valid_nqn(&paths.subsystem_nqn)
            || !valid_nqn(&paths.host_nqn)
            || !(1..=3).contains(&paths.targets.len())
            || !matches!(paths.geometry.logical_block_size, 512 | 4096)
            || paths.geometry.size_bytes == 0
            || !paths
                .geometry
                .size_bytes
                .is_multiple_of(u64::from(paths.geometry.logical_block_size))
        {
            return Err(unverified());
        }
        let mut endpoints = BTreeSet::new();
        let mut refs = BTreeSet::from([&paths.host_secret]);
        for target in &paths.targets {
            if target.endpoint.port() == 0
                || target.endpoint.ip().is_unspecified()
                || target.endpoint.ip().is_multicast()
                || !endpoints.insert(target.endpoint)
                || !refs.insert(&target.controller_secret)
                || paths.tls_required != target.tls_psk.is_some()
                || target.tls_psk.as_ref().is_some_and(|psk| !refs.insert(psk))
            {
                return Err(unverified());
            }
        }
        Ok(())
    }

    pub fn connect(&self, paths: &NvmePaths, uid: DiskUid) -> Result<PathBuf, Status> {
        self.connect_checked(paths, uid, |_| Ok(()))
    }

    pub(super) fn connect_checked(
        &self,
        paths: &NvmePaths,
        uid: DiskUid,
        verify: impl FnOnce(&Path) -> Result<(), Status>,
    ) -> Result<PathBuf, Status> {
        Self::validate(paths, uid)?;
        self.connect_scoped(paths, paths, false, verify)
    }

    pub(super) fn connect_preserving(
        &self,
        paths: &NvmePaths,
        uid: DiskUid,
        verify: impl FnOnce(&Path) -> Result<(), Status>,
    ) -> Result<PathBuf, Status> {
        Self::validate(paths, uid)?;
        self.connect_scoped(paths, paths, true, verify)
    }

    fn connect_scoped(
        &self,
        paths: &NvmePaths,
        scope: &NvmePaths,
        preserve: bool,
        verify: impl FnOnce(&Path) -> Result<(), Status>,
    ) -> Result<PathBuf, Status> {
        if read(&host_path("/sys/module/nvme_core/parameters/multipath"))? != "Y" {
            return Err(Status::failed_precondition(
                "native NVMe multipath is required",
            ));
        }
        self.connect_paths(
            paths,
            preserve,
            || {
                let scan_until = Instant::now() + Duration::from_secs(1);
                loop {
                    let controllers = self.controllers(scope)?;
                    if let Some(device) = self.inspect_paths(paths, &controllers, paths != scope)? {
                        verify(&device)?;
                        return Ok(device);
                    }
                    if !preserve || Instant::now() >= scan_until {
                        return Err(unverified());
                    }
                    before_mutation()?;
                    thread::sleep(Duration::from_millis(20));
                }
            },
            |options| {
                let fabrics = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(host_path("/dev/nvme-fabrics"))
                    .map_err(|_| Status::unavailable("NVMe fabric device is unavailable"))?;
                Self::create_controller(options, fabrics, &host_path("/sys/class/nvme"))
            },
            || self.controllers(scope),
        )
    }

    fn connect_paths<F>(
        &self,
        paths: &NvmePaths,
        preserve: bool,
        verify: impl FnOnce() -> Result<PathBuf, Status>,
        connect: impl FnMut(&str) -> Result<(PathBuf, F), Status>,
        scan: impl FnMut() -> Result<BTreeMap<SocketAddr, Controller>, Status>,
    ) -> Result<PathBuf, Status> {
        let mut installed = Vec::new();
        let result = self
            .connect_all(paths, preserve, &mut installed, connect, scan)
            .and_then(|()| verify());
        if result.is_err() {
            // Each descriptor names a controller installed by this attempt.
            // It cannot be redirected by controller-number reuse, and cleanup
            // only withdraws the new sessions even if the request has expired.
            for mut delete in installed {
                let _ = delete.write_all(b"1");
            }
        }
        result
    }

    fn connect_all<F>(
        &self,
        paths: &NvmePaths,
        preserve: bool,
        installed: &mut Vec<fs::File>,
        mut connect: impl FnMut(&str) -> Result<(PathBuf, F), Status>,
        mut scan: impl FnMut() -> Result<BTreeMap<SocketAddr, Controller>, Status>,
    ) -> Result<(), Status> {
        let host_secret = self.secret(&paths.host_secret)?;
        let known = scan()?;
        for path in &paths.targets {
            if let Some(existing) = known.get(&path.endpoint) {
                if self.reuse_controller(paths, path, existing, preserve)? {
                    continue;
                }
            }
            let controller_secret = self.secret(&path.controller_secret)?;
            if host_secret == controller_secret {
                return Err(unverified());
            }
            let mut options = Zeroizing::new(format!(
                "transport=tcp,nqn={},traddr={},trsvcid={},hostnqn={},hostid={},ctrl_loss_tmo=0,reconnect_delay=1,dhchap_secret={},dhchap_ctrl_secret={}",
                paths.subsystem_nqn, path.endpoint.ip(), path.endpoint.port(), paths.host_nqn,
                paths.host_id, host_secret.as_str(), controller_secret.as_str(),
            ));
            if let Some(reference) = &path.tls_psk {
                let serial = self
                    .credentials
                    .tls_psk(reference, paths, path)
                    .filter(|&serial| serial > 0)
                    .ok_or_else(unverified)?;
                options.push_str(&format!(",tls,tls_key={serial}"));
            }
            let (sys, fabrics) = connect(&options)?;
            // The fabrics file holds a controller reference, preventing reuse
            // of its instance until the verified delete handle is pinned.
            let delete = OpenOptions::new()
                .write(true)
                .open(sys.join("delete_controller"))
                .map_err(|_| unverified())?;
            Self::verify_controller_identity(paths, path, &sys).map_err(|_| {
                Status::failed_precondition("new NVMe controller identity could not be verified")
            })?;
            installed.push(delete);
            drop(fabrics);
            let candidate = scan()?.remove(&path.endpoint).ok_or_else(unverified)?;
            if candidate.sys != sys {
                return Err(unverified());
            }
            self.verify_controller(
                paths,
                path,
                &Controller {
                    sys,
                    endpoint: path.endpoint,
                },
            )?;
        }
        Ok(())
    }

    fn create_controller<F: Read + Write>(
        options: &str,
        mut fabrics: F,
        sys: &Path,
    ) -> Result<(PathBuf, F), Status> {
        before_mutation()?;
        if fabrics
            .write(options.as_bytes())
            .map_err(|_| unverified())?
            != options.len()
        {
            return Err(unverified());
        }
        let mut response = String::new();
        (&mut fabrics)
            .take(1024)
            .read_to_string(&mut response)
            .map_err(|_| unverified())?;
        let instance = response
            .trim()
            .split(',')
            .find_map(|field| field.strip_prefix("instance="))
            .and_then(|instance| instance.parse::<u32>().ok())
            .ok_or_else(unverified)?;
        Ok((sys.join(format!("nvme{instance}")), fabrics))
    }

    fn secret(&self, reference: &SecretRef) -> Result<Zeroizing<String>, Status> {
        self.credentials
            .resolve(reference)
            .map(Zeroizing::new)
            .filter(|value| valid_dhchap_value(value))
            .ok_or_else(unverified)
    }

    fn controllers(&self, paths: &NvmePaths) -> Result<BTreeMap<SocketAddr, Controller>, Status> {
        let mut controllers = BTreeMap::new();
        for entry in list(&host_path("/sys/class/nvme"))? {
            if read(&entry.join("subsysnqn"))? != paths.subsystem_nqn {
                continue;
            }
            if read(&entry.join("transport"))? != "tcp"
                || read(&entry.join("hostnqn"))? != paths.host_nqn
                || Uuid::parse_str(&read(&entry.join("hostid"))?).ok() != Some(paths.host_id)
            {
                return Err(unverified());
            }
            let endpoint = controller_endpoint(&entry)?;
            if !paths
                .targets
                .iter()
                .any(|target| target.endpoint == endpoint)
                || controllers
                    .insert(
                        endpoint,
                        Controller {
                            sys: entry,
                            endpoint,
                        },
                    )
                    .is_some()
            {
                return Err(unverified());
            }
        }
        Ok(controllers)
    }

    /// Only a positively absent namespace is reconnectable on a live
    /// controller. Identity, authentication and geometry errors fail closed.
    fn reuse_controller(
        &self,
        paths: &NvmePaths,
        target: &NvmeTarget,
        controller: &Controller,
        preserve: bool,
    ) -> Result<bool, Status> {
        if read(&controller.sys.join("state"))? == "live" {
            if self.verify_controller(paths, target, controller)?.is_some() {
                return Ok(true);
            }
            if preserve {
                before_mutation()?;
                fs::write(controller.sys.join("rescan_controller"), b"1")
                    .map_err(|_| unverified())?;
                return Ok(true);
            }
        }
        if preserve {
            return Err(unverified());
        }
        let mut delete = Self::pin_controller_delete(paths, target, controller)?;
        before_mutation()?;
        delete.write_all(b"1").map_err(|_| unverified())?;
        Ok(false)
    }

    fn verify_controller_identity(
        expected: &NvmePaths,
        target: &NvmeTarget,
        sys: &Path,
    ) -> Result<(), Status> {
        if controller_endpoint(sys)? != target.endpoint
            || read(&sys.join("subsysnqn"))? != expected.subsystem_nqn
            || read(&sys.join("transport"))? != "tcp"
            || read(&sys.join("hostnqn"))? != expected.host_nqn
            || Uuid::parse_str(&read(&sys.join("hostid"))?).ok() != Some(expected.host_id)
        {
            return Err(unverified());
        }
        Ok(())
    }

    fn verify_controller(
        &self,
        expected: &NvmePaths,
        target: &NvmeTarget,
        controller: &Controller,
    ) -> Result<Option<PathBuf>, Status> {
        let sys = &controller.sys;
        if controller.endpoint != target.endpoint {
            return Err(unverified());
        }
        Self::verify_controller_identity(expected, target, sys)?;
        if read(&sys.join("state"))? != "live" || read(&sys.join("ctrl_loss_tmo"))? != "0" {
            return Err(unverified());
        }
        let host = self.secret(&expected.host_secret)?;
        let controller = self.secret(&target.controller_secret)?;
        let actual_host = Zeroizing::new(read(&sys.join("dhchap_secret"))?);
        let actual_controller = Zeroizing::new(read(&sys.join("dhchap_ctrl_secret"))?);
        if *actual_host != *host
            || *actual_controller != *controller
            || !self
                .credentials
                .mutually_authenticated(sys, expected, target)
        {
            return Err(unverified());
        }
        if let Some(reference) = &target.tls_psk {
            let expected_key = self.credentials.tls_psk(reference, expected, target);
            let actual = read(&sys.join("tls_key"))?;
            if expected_key.is_none()
                || u32::from_str_radix(actual.trim_start_matches("0x"), 16).ok() != expected_key
            {
                return Err(unverified());
            }
        } else if read_optional(&sys.join("tls_key"))?.is_some_and(|value| !value.is_empty()) {
            return Err(unverified());
        }
        let mut namespace = None;
        for path in list(sys)? {
            if !namespace_entry(&path) {
                continue;
            }
            self.verify_namespace(expected, &path)?;
            if namespace.replace(path).is_some() {
                return Err(unverified());
            }
        }
        Ok(namespace)
    }

    fn verify_namespace(&self, paths: &NvmePaths, path: &Path) -> Result<(), Status> {
        if read(&path.join("nsid"))?.parse::<u32>().ok() != Some(paths.nsid)
            || Uuid::parse_str(&read(&path.join("uuid"))?).ok() != Some(paths.namespace_uuid)
        {
            return Err(unverified());
        }
        let size = read(&path.join("size"))?
            .parse::<u64>()
            .ok()
            .and_then(|sectors| sectors.checked_mul(512));
        let block = read(&path.join("queue/logical_block_size"))?
            .parse::<u32>()
            .ok();
        if size != Some(paths.geometry.size_bytes)
            || block != Some(paths.geometry.logical_block_size)
        {
            return Err(unverified());
        }
        Ok(())
    }

    pub fn inspect(&self, paths: &NvmePaths, uid: DiskUid) -> Result<Option<PathBuf>, Status> {
        Self::validate(paths, uid)?;
        let controllers = self.controllers(paths)?;
        self.inspect_paths(paths, &controllers, false)
    }

    fn inspect_paths(
        &self,
        paths: &NvmePaths,
        controllers: &BTreeMap<SocketAddr, Controller>,
        require_live_path: bool,
    ) -> Result<Option<PathBuf>, Status> {
        let mut namespaces = Vec::new();
        for target in &paths.targets {
            let Some(controller) = controllers.get(&target.endpoint) else {
                return Ok(None);
            };
            if read(&controller.sys.join("state"))? != "live" {
                return Ok(None);
            }
            let Some(namespace) = self.verify_controller(paths, target, controller)? else {
                return Ok(None);
            };
            namespaces.push(namespace);
        }
        let mut found = None;
        for subsystem in list(&host_path("/sys/class/nvme-subsystem"))? {
            if read(&subsystem.join("subsysnqn"))? != paths.subsystem_nqn {
                continue;
            }
            // All controllers, including shared namespaces, must belong to the
            // committed path set before a native multipath head is usable.
            let actual: BTreeSet<_> = list(&subsystem)?
                .into_iter()
                .filter_map(|path| {
                    path.file_name()?
                        .to_str()?
                        .strip_prefix("nvme")?
                        .parse::<u32>()
                        .ok()
                })
                .collect();
            let wanted: BTreeSet<_> = controllers
                .values()
                .filter_map(|ctrl| {
                    ctrl.sys
                        .file_name()?
                        .to_str()?
                        .strip_prefix("nvme")?
                        .parse::<u32>()
                        .ok()
                })
                .collect();
            if actual != wanted {
                return Err(unverified());
            }
            for path in list(&subsystem)? {
                if !namespace_entry(&path) {
                    continue;
                }
                self.verify_namespace(paths, &path)?;
                if found
                    .replace(host_path("/dev").join(path.file_name().ok_or_else(unverified)?))
                    .is_some()
                {
                    return Err(unverified());
                }
            }
        }
        if let Some(device) = &found {
            if require_live_path && !live_namespace_path(device, &namespaces)? {
                return Ok(None);
            }
            verify_geometry(device, paths.geometry)?;
        }
        Ok(found)
    }

    pub fn disconnect(&self, paths: &NvmePaths, uid: DiskUid) -> Result<(), Status> {
        Self::validate(paths, uid)?;
        for (_, controller) in self.controllers(paths)? {
            before_mutation()?;
            fs::write(controller.sys.join("delete_controller"), b"1").map_err(|_| unverified())?;
        }
        Ok(())
    }

    pub fn disconnected(&self, paths: &NvmePaths, uid: DiskUid) -> Result<bool, Status> {
        Self::validate(paths, uid)?;
        Ok(self.controllers(paths)?.is_empty())
    }

    pub(super) fn disconnect_endpoints(
        &self,
        paths: &NvmePaths,
        uid: DiskUid,
        endpoints: &[SocketAddr],
        verify: impl Fn(&Path) -> Result<(), Status>,
    ) -> Result<(), Status> {
        let retained = Self::retained_paths(paths, uid, endpoints)?;
        self.connect_scoped(&retained, paths, true, &verify)
            .map_err(|_| survivor_unverified())?;
        // Keep the survivor installed once deletion can begin, including on
        // partial failure. Every retry checks the current kernel topology.
        for (target, controller) in self.selected_controllers(paths, uid, endpoints)? {
            let mut delete = Self::pin_controller_delete(paths, target, &controller)?;
            let controllers = self.controllers(paths).map_err(|_| survivor_unverified())?;
            if !self.survivor_ready(&retained, &controllers, &verify)? {
                return Err(survivor_unverified());
            }
            before_mutation()?;
            delete.write_all(b"1").map_err(|_| unverified())?;
        }
        Ok(())
    }

    pub(super) fn endpoints_disconnected(
        &self,
        paths: &NvmePaths,
        uid: DiskUid,
        endpoints: &[SocketAddr],
        verify: impl FnOnce(&Path) -> Result<(), Status>,
    ) -> Result<bool, Status> {
        let retained = Self::retained_paths(paths, uid, endpoints)?;
        let controllers = self.controllers(paths).map_err(|_| survivor_unverified())?;
        if endpoints
            .iter()
            .any(|endpoint| controllers.contains_key(endpoint))
        {
            return Ok(false);
        }
        self.survivor_ready(&retained, &controllers, verify)
    }

    fn retained_paths(
        paths: &NvmePaths,
        uid: DiskUid,
        endpoints: &[SocketAddr],
    ) -> Result<NvmePaths, Status> {
        Self::validate(paths, uid)?;
        let mut retained = paths.clone();
        retained
            .targets
            .retain(|target| !endpoints.contains(&target.endpoint));
        if endpoints.is_empty() || retained.targets.len() + endpoints.len() != paths.targets.len() {
            return Err(unverified());
        }
        Self::validate(&retained, uid)?;
        Ok(retained)
    }

    fn survivor_ready(
        &self,
        retained: &NvmePaths,
        controllers: &BTreeMap<SocketAddr, Controller>,
        verify: impl FnOnce(&Path) -> Result<(), Status>,
    ) -> Result<bool, Status> {
        let Some(device) = self
            .inspect_paths(retained, controllers, true)
            .map_err(|_| survivor_unverified())?
        else {
            return Ok(false);
        };
        verify(&device).map_err(|_| survivor_unverified())?;
        Ok(true)
    }

    fn selected_controllers<'a>(
        &self,
        paths: &'a NvmePaths,
        uid: DiskUid,
        endpoints: &[SocketAddr],
    ) -> Result<Vec<(&'a NvmeTarget, Controller)>, Status> {
        Self::validate(paths, uid)?;
        let mut controllers = self.controllers(paths)?;
        let mut selected = Vec::new();
        for endpoint in endpoints {
            let target = paths
                .targets
                .iter()
                .find(|target| target.endpoint == *endpoint)
                .ok_or_else(unverified)?;
            if let Some(controller) = controllers.remove(endpoint) {
                selected.push((target, controller));
            }
        }
        Ok(selected)
    }

    fn pin_controller_delete(
        paths: &NvmePaths,
        target: &NvmeTarget,
        controller: &Controller,
    ) -> Result<fs::File, Status> {
        // Resolve both identity and deletion relative to the same open sysfs
        // directory so a recycled controller number cannot redirect deletion.
        let directory = fs::File::open(&controller.sys).map_err(|_| unverified())?;
        let pinned = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
        Self::verify_controller_identity(paths, target, &pinned)?;
        OpenOptions::new()
            .write(true)
            .open(pinned.join("delete_controller"))
            .map_err(|_| unverified())
    }
}

#[derive(Deserialize, Serialize)]
struct TargetManifest {
    boot_id: Uuid,
    config: NvmetConfig,
    pending_subsystem: Option<String>,
}

pub struct Target {
    root: PathBuf,
    state: PathBuf,
    addresses: BTreeSet<SocketAddr>,
    credentials: Arc<dyn Credentials>,
    network: Arc<dyn StorageNetwork>,
}

#[allow(clippy::result_large_err)]
impl Target {
    pub fn new(
        root: PathBuf,
        state: PathBuf,
        addresses: BTreeSet<SocketAddr>,
        credentials: Arc<dyn Credentials>,
        network: Arc<dyn StorageNetwork>,
    ) -> Self {
        Self {
            root,
            state,
            addresses,
            credentials,
            network,
        }
    }

    fn validate(
        &self,
        change: &TargetChange,
        binding: &CommandBinding,
        fence: bool,
    ) -> Result<TargetManifest, Status> {
        change
            .config
            .validate_node_exports()
            .map_err(|_| unverified())?;
        if change.subsystem_nqn != subsystem_nqn(binding.disk_uid) {
            return Err(unverified());
        }
        let current = self
            .current(binding.recipient.boot_id)?
            .unwrap_or_else(|| TargetManifest {
                boot_id: binding.recipient.boot_id,
                config: NvmetConfig::default(),
                pending_subsystem: None,
            });
        if current
            .pending_subsystem
            .as_ref()
            .is_some_and(|pending| pending != &change.subsystem_nqn)
        {
            return Err(Status::failed_precondition(
                "another NVMe target change is pending",
            ));
        }
        if other_exports(&current.config, &change.subsystem_nqn)
            != other_exports(&change.config, &change.subsystem_nqn)
        {
            return Err(Status::failed_precondition(
                "target change includes another disk's export",
            ));
        }
        let sub = change
            .config
            .subsystems
            .iter()
            .find(|sub| sub.nqn == change.subsystem_nqn);
        let mapper = mapper_path(binding.disk_uid);
        if sub.is_some_and(|sub| {
            sub.fence_generation != binding.attachment_generation
                || sub
                    .namespaces
                    .iter()
                    .any(|ns| ns.disk_uid != binding.disk_uid || ns.device_path != mapper)
                || sub.hosts.is_empty() != fence
                || sub.hosts.len() > 1
        }) || !fence && sub.is_none()
        {
            return Err(unverified());
        }
        let serving = !fence
            && target_namespace(change)
                .is_some_and(|ns| ns.enabled && ns.backing == NamespaceBacking::Serving);
        if serving != change.serving_device.is_some() {
            return Err(unverified());
        }
        if !fence
            && !change
                .config
                .ports
                .iter()
                .any(|port| port.subsystems.contains(&change.subsystem_nqn))
        {
            return Err(Status::failed_precondition(
                "NVMe export has no assigned port",
            ));
        }
        for port in &change.config.ports {
            if port.subsystems.contains(&change.subsystem_nqn) {
                let endpoint = SocketAddr::new(port.traddr, port.trsvcid);
                if !self.addresses.contains(&endpoint) {
                    return Err(Status::permission_denied("unassigned NVMe target endpoint"));
                }
                self.network.verify_nvmet(endpoint)?;
            }
        }
        Ok(current)
    }

    /// Online growth preserves the complete export, including ANA and ACL.
    pub(super) fn verify_resize(
        &self,
        change: &TargetChange,
        binding: &CommandBinding,
    ) -> Result<(), Status> {
        let current = self.validate(change, binding, false)?;
        let mut expected = current.config;
        let previous = expected
            .subsystems
            .iter_mut()
            .find(|sub| sub.nqn == change.subsystem_nqn)
            .and_then(|sub| sub.namespaces.first_mut())
            .ok_or_else(unverified)?;
        let next = target_namespace(change).ok_or_else(unverified)?;
        if !previous.enabled || next.geometry.size_bytes < previous.geometry.size_bytes {
            return Err(unverified());
        }
        previous.geometry.size_bytes = next.geometry.size_bytes;
        let enable = self
            .root
            .join("subsystems")
            .join(&change.subsystem_nqn)
            .join("namespaces")
            .join(next.nsid.to_string())
            .join("enable");
        if expected != change.config || read(&enable)? != "1" || !owned_mapper(binding.disk_uid)? {
            return Err(unverified());
        }
        Ok(())
    }

    pub fn apply(
        &self,
        change: &TargetChange,
        binding: &CommandBinding,
        fence: bool,
        verify_source: impl Fn() -> Result<(), Status>,
    ) -> Result<(), Status> {
        let mut current = self.validate(change, binding, fence)?;
        current.pending_subsystem = Some(change.subsystem_nqn.clone());
        let manifest = self.state.join("node-targets.json");
        persist_json(&manifest, &current)?;
        let namespace = target_namespace(change);
        let uid = binding.disk_uid;
        let deletion = (fence
            && !change
                .config
                .subsystems
                .iter()
                .any(|sub| sub.nqn == change.subsystem_nqn))
        .then_some(DeletionFence {
            nqn: &change.subsystem_nqn,
            disk_uid: uid,
            generation: binding.attachment_generation,
        });
        let deadline = sync_deadline()
            .unwrap_or_else(|| std::time::Instant::now() + std::time::Duration::from_secs(120));
        let mut prepare = |ns: &cv_storage_model::Namespace| {
            verify_source()
                .and_then(|()| {
                    configure_mapper(
                        uid,
                        ns.geometry.size_bytes,
                        change.serving_device.as_deref(),
                    )
                })
                .map_err(|status| {
                    if status.code() == tonic::Code::DeadlineExceeded {
                        StorageError::Deadline
                    } else {
                        StorageError::Invalid("could not prepare NVMe backing")
                    }
                })
        };
        apply_node(
            &self.root,
            &self.state,
            &change.config,
            self.credentials.as_ref(),
            NodeApply {
                nqn: &change.subsystem_nqn,
                deletion,
                deadline,
                prepare_namespace: &mut prepare,
            },
        )
        .map_err(apply_error)?;
        if fence {
            verify_fence_until(
                &self.root,
                &self.state,
                &change.subsystem_nqn,
                binding.attachment_generation,
                Some(deadline),
            )
            .map_err(apply_error)?;
            self.remove_revoked_host_credentials(
                &current.config,
                &change.config,
                &change.subsystem_nqn,
            )?;
            if owned_mapper(uid)? {
                configure_mapper(uid, block_bytes(&mapper_path(uid))?, None)?;
                if namespace.is_none() {
                    host_command(
                        HostCommand::new(Tool::Dmsetup).args(args!["remove", &mapper_name(uid)]),
                        "could not remove drained NVMe backing",
                    )?;
                }
            }
        }
        current.config = change.config.clone();
        current.pending_subsystem = None;
        persist_json(&manifest, &current)?;
        Ok(())
    }

    fn remove_revoked_host_credentials(
        &self,
        previous: &NvmetConfig,
        desired: &NvmetConfig,
        nqn: &str,
    ) -> Result<(), Status> {
        let old_hosts = previous
            .subsystems
            .iter()
            .filter(|sub| sub.nqn == nqn)
            .flat_map(|sub| &sub.hosts);
        for host in old_hosts {
            if desired
                .subsystems
                .iter()
                .any(|sub| sub.hosts.iter().any(|keep| keep.nqn == host.nqn))
            {
                continue;
            }
            // The manifest owns this host identity. Leave any configfs object
            // still shared by another subsystem in place.
            for subsystem in list(&self.root.join("subsystems"))? {
                if list(&subsystem.join("allowed_hosts"))?.iter().any(|link| {
                    fs::read_link(link).ok().is_some_and(|target| {
                        target.file_name() == Some(std::ffi::OsStr::new(&host.nqn))
                    })
                }) {
                    return Err(unverified());
                }
            }
            before_mutation()?;
            match fs::remove_dir(self.root.join("hosts").join(&host.nqn)) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(unverified()),
            }
        }
        Ok(())
    }

    pub fn verify_inaccessible(&self, uid: DiskUid) -> Result<(), Status> {
        if !self.root.is_dir() {
            if self.addresses.is_empty() && !Path::new("/sys/module/nvmet").exists() {
                return Ok(());
            }
            return Err(unverified());
        }
        let nqn = subsystem_nqn(uid);
        let mut names = BTreeSet::from([nqn.clone()]);
        for subsystem in list(&self.root.join("subsystems"))? {
            let name = subsystem
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(unverified)?;
            for namespace in list(&subsystem.join("namespaces"))? {
                if !namespace.is_dir() {
                    continue;
                }
                if name == nqn
                    || Uuid::parse_str(&read(&namespace.join("device_uuid"))?).ok() == Some(uid)
                {
                    if read(&namespace.join("enable"))? != "0" {
                        return Err(unverified());
                    }
                    names.insert(name.into());
                }
            }
        }
        for port in list(&self.root.join("ports"))? {
            for link in list(&port.join("subsystems"))? {
                let target = fs::read_link(&link).map_err(|_| unverified())?;
                if [link, target].iter().any(|path| {
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| names.contains(name))
                }) {
                    return Err(unverified());
                }
            }
        }
        Ok(())
    }

    fn current(&self, boot_id: Uuid) -> Result<Option<TargetManifest>, Status> {
        Ok(
            load_json::<TargetManifest>(&self.state.join("node-targets.json"))?
                .filter(|manifest| manifest.boot_id == boot_id),
        )
    }

    pub fn observed(
        &self,
        change: &TargetChange,
        binding: &CommandBinding,
        fence: bool,
    ) -> Result<Option<StorageObservation>, Status> {
        let manifest = self.validate(change, binding, fence)?;
        if manifest.pending_subsystem.is_some() || manifest.config != change.config {
            return Ok(None);
        }
        let generation = binding.attachment_generation;
        if fence {
            let proof = match verify_fence_until(
                &self.root,
                &self.state,
                &change.subsystem_nqn,
                generation,
                sync_deadline(),
            ) {
                Ok(proof) => proof,
                Err(StorageError::Deadline) => return Err(super::expired()),
                Err(_) => return Ok(None),
            };
            return Ok(
                mapper_is_closed(binding.disk_uid)?.then_some(StorageObservation::Fenced {
                    subsystem_nqn: proof.nqn,
                    generation: proof.generation,
                }),
            );
        }
        let evidence = match verify_export_until(
            &self.root,
            &self.state,
            &change.config,
            &change.subsystem_nqn,
            self.credentials.as_ref(),
            sync_deadline(),
        ) {
            Ok(evidence) => evidence,
            Err(StorageError::Deadline) => return Err(apply_error(StorageError::Deadline)),
            Err(_) => return Ok(None),
        };
        Ok(
            mapper_matches(binding.disk_uid, change)?.then_some(StorageObservation::Exported {
                subsystem_nqn: change.subsystem_nqn.clone(),
                generation,
                evidence: Some(evidence),
            }),
        )
    }
}

fn other_exports(config: &NvmetConfig, nqn: &str) -> NvmetConfig {
    let removed = config
        .subsystems
        .iter()
        .find(|subsystem| subsystem.nqn == nqn);
    let mut config = config.clone();
    config.subsystems.retain(|subsystem| subsystem.nqn != nqn);
    for port in &mut config.ports {
        if port.subsystems.contains(&nqn.to_owned()) {
            for namespace in removed
                .into_iter()
                .flat_map(|subsystem| &subsystem.namespaces)
            {
                port.ana_groups.remove(&namespace.ana_group);
            }
            port.subsystems.retain(|subsystem| subsystem != nqn);
        }
    }
    config.ports.retain(|port| !port.subsystems.is_empty());
    config
}

fn target_namespace(change: &TargetChange) -> Option<&cv_storage_model::Namespace> {
    change
        .config
        .subsystems
        .iter()
        .find(|sub| sub.nqn == change.subsystem_nqn)
        .and_then(|sub| sub.namespaces.first())
}

pub(super) fn mapper_name(uid: DiskUid) -> String {
    format!("cv-nvme-{}", uid.simple())
}

pub fn mapper_path(uid: DiskUid) -> PathBuf {
    Path::new("/dev/mapper").join(mapper_name(uid))
}

#[allow(clippy::result_large_err)]
pub(super) fn mapping_table(bytes: u64, source: Option<&Path>) -> Result<String, Status> {
    if bytes == 0 || !bytes.is_multiple_of(512) {
        return Err(unverified());
    }
    let sectors = bytes / 512;
    if let Some(source) = source {
        if block_bytes(source)? != bytes {
            return Err(unverified());
        }
        Ok(format!("0 {sectors} linear {} 0", block_number(source)?))
    } else {
        Ok(format!("0 {sectors} error"))
    }
}

#[allow(clippy::result_large_err)]
fn owned_mapper(uid: DiskUid) -> Result<bool, Status> {
    let path = mapper_path(uid);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(unverified()),
        Ok(_) => {}
    }
    let sys = Path::new("/sys/dev/block")
        .join(block_number(&path)?)
        .join("dm");
    if read(&sys.join("uuid"))? != mapper_name(uid) {
        return Err(unverified());
    }
    Ok(true)
}

#[allow(clippy::result_large_err)]
pub(super) fn mapper_table(uid: DiskUid) -> Result<String, Status> {
    if !owned_mapper(uid)? {
        return Err(unverified());
    }
    let output = host_command(
        HostCommand::new(Tool::Dmsetup).args(args!["table", &mapper_name(uid)]),
        "could not verify NVMe backing",
    )?;
    std::str::from_utf8(&output.stdout)
        .map(|value| value.trim().to_owned())
        .map_err(|_| unverified())
}

#[allow(clippy::result_large_err)]
fn mapper_suspended(uid: DiskUid) -> Result<bool, Status> {
    let sys = Path::new("/sys/dev/block")
        .join(block_number(&mapper_path(uid))?)
        .join("dm");
    match read(&sys.join("suspended"))?.as_str() {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(unverified()),
    }
}

#[allow(clippy::result_large_err)]
fn configure_mapper(uid: DiskUid, bytes: u64, source: Option<&Path>) -> Result<(), Status> {
    let table = mapping_table(bytes, source)?;
    let name = mapper_name(uid);
    if !owned_mapper(uid)? {
        host_command(
            HostCommand::new(Tool::Dmsetup)
                .args(args!["create", &name, "--uuid", &name, "--table", &table]),
            "could not create NVMe backing",
        )?;
    } else if mapper_suspended(uid)? || mapper_table(uid)? != table {
        if block_bytes(&mapper_path(uid))? > bytes {
            return Err(Status::failed_precondition(
                "NVMe target shrink is forbidden",
            ));
        }
        host_command(
            HostCommand::new(Tool::Dmsetup).args(args!["reload", &name, "--table", &table]),
            "could not stage NVMe backing",
        )?;
        if !mapper_suspended(uid)? {
            host_command(
                HostCommand::new(Tool::Dmsetup).args(args!["suspend", &name]),
                "could not drain NVMe backing",
            )?;
        }
    }
    if mapper_suspended(uid)? {
        host_command(
            HostCommand::new(Tool::Dmsetup).args(args!["resume", &name]),
            "could not activate NVMe backing",
        )?;
    }
    if mapper_suspended(uid)? || mapper_table(uid)? != table {
        return Err(unverified());
    }
    Ok(())
}

#[allow(clippy::result_large_err)]
fn mapper_is_closed(uid: DiskUid) -> Result<bool, Status> {
    Ok(!owned_mapper(uid)?
        || !mapper_suspended(uid)?
            && mapper_table(uid)? == mapping_table(block_bytes(&mapper_path(uid))?, None)?)
}

#[allow(clippy::result_large_err)]
fn mapper_matches(uid: DiskUid, change: &TargetChange) -> Result<bool, Status> {
    let Some(ns) = target_namespace(change) else {
        return Ok(false);
    };
    Ok(!mapper_suspended(uid)?
        && mapper_table(uid)?
            == mapping_table(ns.geometry.size_bytes, change.serving_device.as_deref())?)
}

#[allow(clippy::result_large_err)]
fn verify_geometry(path: &Path, geometry: Geometry) -> Result<(), Status> {
    let sys = host_path("/sys/dev/block").join(block_number(path)?);
    let logical = read(&sys.join("queue/logical_block_size"))?
        .parse::<u32>()
        .ok();
    if logical != Some(geometry.logical_block_size) || block_bytes(path)? != geometry.size_bytes {
        return Err(unverified());
    }
    Ok(())
}

#[allow(clippy::result_large_err)]
fn controller_endpoint(path: &Path) -> Result<SocketAddr, Status> {
    let address = read(&path.join("address"))?;
    let fields: BTreeMap<_, _> = address
        .split(',')
        .filter_map(|field| field.split_once('='))
        .collect();
    let ip = fields
        .get("traddr")
        .and_then(|value| value.parse().ok())
        .ok_or_else(unverified)?;
    let port = fields
        .get("trsvcid")
        .and_then(|value| value.parse().ok())
        .ok_or_else(unverified)?;
    Ok(SocketAddr::new(ip, port))
}

fn namespace_entry(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let Some((controller, namespace)) = name
        .strip_prefix("nvme")
        .and_then(|name| name.split_once('n'))
    else {
        return false;
    };
    let numeric =
        |value: &str| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit());
    numeric(namespace)
        && controller.split_once('c').map_or_else(
            || numeric(controller),
            |(instance, path)| numeric(instance) && numeric(path),
        )
}

fn live_namespace_path(head: &Path, namespaces: &[PathBuf]) -> Result<bool, Status> {
    let (subsystem, instance) = head
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix("nvme"))
        .and_then(|name| name.split_once('n'))
        .ok_or_else(unverified)?;
    let mut live = false;
    for namespace in namespaces {
        let controller = namespace
            .parent()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix("nvme"))
            .ok_or_else(unverified)?;
        // The kernel names a native path with its subsystem, controller and
        // head instance numbers. NSID and UUID alone cannot identify a head.
        let expected = format!("nvme{subsystem}c{controller}n{instance}");
        if namespace.file_name().and_then(|name| name.to_str()) != Some(expected.as_str()) {
            return Err(unverified());
        }
        live |= matches!(
            read(&namespace.join("ana_state"))?.as_str(),
            "optimized" | "non-optimized"
        );
    }
    Ok(live)
}

fn survivor_unverified() -> Status {
    StorageFailureReason::NvmeSurvivorUnverified
        .status("Live survivor NVMe path could not be verified")
}

#[allow(clippy::result_large_err)]
fn list(dir: &Path) -> Result<Vec<PathBuf>, Status> {
    match fs::read_dir(dir) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(_) => Err(unverified()),
        Ok(list) => list
            .map(|entry| entry.map(|entry| entry.path()).map_err(|_| unverified()))
            .collect(),
    }
}

#[allow(clippy::result_large_err)]
fn read_optional(path: &Path) -> Result<Option<String>, Status> {
    match fs::read_to_string(path) {
        Ok(mut value) => {
            while value.ends_with(['\n', '\r']) {
                value.pop();
            }
            Ok(Some(value))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(unverified()),
    }
}

#[allow(clippy::result_large_err)]
fn read(path: &Path) -> Result<String, Status> {
    read_optional(path)?.ok_or_else(unverified)
}

fn apply_error(error: StorageError) -> Status {
    match error {
        StorageError::Deadline => super::expired(),
        _ => Status::failed_precondition("NVMe target reconciliation failed"),
    }
}

fn unverified() -> Status {
    Status::failed_precondition("NVMe transport or namespace is unverified")
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestCredentials;

    impl SecretSource for TestCredentials {
        fn resolve(&self, reference: &SecretRef) -> Option<String> {
            let byte = match reference.0.as_str() {
                "host" => "A",
                "controller" => "B",
                _ => return None,
            };
            Some(format!("DHHC-1:01:{}:", byte.repeat(48)))
        }
    }

    impl Credentials for TestCredentials {
        fn tls_psk(&self, _: &SecretRef, _: &NvmePaths, _: &NvmeTarget) -> Option<u32> {
            None
        }

        fn mutually_authenticated(&self, _: &Path, _: &NvmePaths, _: &NvmeTarget) -> bool {
            true
        }
    }

    fn test_paths(uid: DiskUid) -> NvmePaths {
        NvmePaths {
            subsystem_nqn: subsystem_nqn(uid),
            namespace_uuid: uid,
            nsid: 1,
            geometry: Geometry {
                size_bytes: 4096,
                logical_block_size: 512,
            },
            host_nqn: "nqn.2026-01.example.internal:compute-a".into(),
            host_id: Uuid::new_v4(),
            host_secret: SecretRef("host".into()),
            tls_required: false,
            targets: vec![NvmeTarget {
                endpoint: "192.0.2.10:4420".parse().unwrap(),
                controller_secret: SecretRef("controller".into()),
                tls_psk: None,
            }],
        }
    }

    fn write_controller_identity(sys: &Path, paths: &NvmePaths) {
        fs::write(sys.join("subsysnqn"), &paths.subsystem_nqn).unwrap();
        fs::write(sys.join("transport"), "tcp").unwrap();
        fs::write(sys.join("hostnqn"), &paths.host_nqn).unwrap();
        fs::write(sys.join("hostid"), paths.host_id.to_string()).unwrap();
        let endpoint = paths.targets[0].endpoint;
        fs::write(
            sys.join("address"),
            format!("traddr={},trsvcid={}", endpoint.ip(), endpoint.port()),
        )
        .unwrap();
    }

    #[test]
    fn survivor_namespace_must_be_usable_and_belong_to_the_same_head() {
        let sys = tempfile::tempdir().unwrap();
        let path = sys.path().join("nvme7/nvme2c7n1");
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("ana_state"), "inaccessible\n").unwrap();
        let head = Path::new("/dev/nvme2n1");
        assert!(!live_namespace_path(head, std::slice::from_ref(&path)).unwrap());

        fs::write(path.join("ana_state"), "optimized\n").unwrap();
        assert!(live_namespace_path(head, std::slice::from_ref(&path)).unwrap());
        assert!(live_namespace_path(Path::new("/dev/nvme2n3"), &[path]).is_err());
    }

    #[test]
    fn excluded_controller_deletion_is_pinned_to_the_verified_session() {
        let sys = tempfile::tempdir().unwrap();
        let instance = sys.path().join("nvme7");
        let original = sys.path().join("original");
        let paths = test_paths(Uuid::new_v4());
        let target = &paths.targets[0];
        fs::create_dir(&instance).unwrap();
        write_controller_identity(&instance, &paths);
        fs::write(instance.join("delete_controller"), b"0").unwrap();
        let controller = Controller {
            sys: instance.clone(),
            endpoint: target.endpoint,
        };
        let mut delete = Initiator::pin_controller_delete(&paths, target, &controller).unwrap();

        fs::rename(&instance, &original).unwrap();
        fs::create_dir(&instance).unwrap();
        write_controller_identity(&instance, &test_paths(Uuid::new_v4()));
        fs::write(instance.join("delete_controller"), b"0").unwrap();
        assert!(Initiator::pin_controller_delete(&paths, target, &controller).is_err());
        delete.write_all(b"1").unwrap();
        assert_eq!(fs::read(original.join("delete_controller")).unwrap(), b"1");
        assert_eq!(fs::read(instance.join("delete_controller")).unwrap(), b"0");
    }

    #[test]
    fn reconnect_rolls_back_new_controller_when_the_post_connect_scan_fails() {
        let sys = tempfile::tempdir().unwrap();
        let delete = sys.path().join("delete_controller");
        let uid = Uuid::new_v4();
        let paths = test_paths(uid);
        let initiator = Initiator::new(Arc::new(TestCredentials));
        let error = initiator
            .connect_paths(
                &paths,
                false,
                || panic!("a failed scan must prevent mapping verification"),
                |_| {
                    write_controller_identity(sys.path(), &paths);
                    fs::write(&delete, b"0").unwrap();
                    Ok((sys.path().into(), ()))
                },
                || {
                    if delete.exists() {
                        Err(Status::failed_precondition(
                            "injected controller scan failure",
                        ))
                    } else {
                        Ok(BTreeMap::new())
                    }
                },
            )
            .unwrap_err();
        assert_eq!(error.message(), "injected controller scan failure");
        assert_eq!(fs::read(&delete).unwrap(), b"1");
    }

    struct FakeFabrics<F: FnMut()> {
        response: &'static [u8],
        on_close: F,
    }

    impl<F: FnMut()> Read for FakeFabrics<F> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.response.read(buf)
        }
    }

    impl<F: FnMut()> Write for FakeFabrics<F> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<F: FnMut()> Drop for FakeFabrics<F> {
        fn drop(&mut self) {
            (self.on_close)();
        }
    }

    #[test]
    fn reconnect_pins_verified_delete_handle_before_instance_can_be_reused() {
        let sys = tempfile::tempdir().unwrap();
        let instance = sys.path().join("nvme7");
        let original = sys.path().join("original");
        let replacement = sys.path().join("replacement");
        let uid = Uuid::new_v4();
        let paths = test_paths(uid);
        fs::create_dir(&replacement).unwrap();
        write_controller_identity(&replacement, &test_paths(Uuid::new_v4()));
        fs::write(replacement.join("delete_controller"), b"0").unwrap();

        let initiator = Initiator::new(Arc::new(TestCredentials));
        let error = initiator
            .connect_paths(
                &paths,
                false,
                || panic!("a failed scan must prevent mapping verification"),
                |options| {
                    fs::create_dir(&instance).unwrap();
                    write_controller_identity(&instance, &paths);
                    fs::write(instance.join("delete_controller"), b"0").unwrap();
                    let fabrics = FakeFabrics {
                        response: b"instance=7,cntlid=1\n",
                        on_close: || {
                            fs::rename(&instance, &original).unwrap();
                            fs::rename(&replacement, &instance).unwrap();
                        },
                    };
                    Initiator::create_controller(options, fabrics, sys.path())
                },
                || {
                    if instance.exists() {
                        assert!(original.exists(), "fabrics must close before the scan");
                        Err(Status::failed_precondition("instance was recycled"))
                    } else {
                        Ok(BTreeMap::new())
                    }
                },
            )
            .unwrap_err();
        assert_eq!(error.message(), "instance was recycled");
        assert_eq!(fs::read(original.join("delete_controller")).unwrap(), b"1");
        assert_eq!(fs::read(instance.join("delete_controller")).unwrap(), b"0");
    }

    #[test]
    fn reconnect_does_not_register_a_delete_handle_for_a_mismatched_controller() {
        let sys = tempfile::tempdir().unwrap();
        let instance = sys.path().join("nvme7");
        let uid = Uuid::new_v4();
        let paths = test_paths(uid);

        let initiator = Initiator::new(Arc::new(TestCredentials));
        let error = initiator
            .connect_paths(
                &paths,
                false,
                || panic!("an identity mismatch must prevent mapping verification"),
                |options| {
                    fs::create_dir(&instance).unwrap();
                    write_controller_identity(&instance, &paths);
                    fs::write(instance.join("address"), "traddr=192.0.2.11,trsvcid=4420").unwrap();
                    fs::write(instance.join("delete_controller"), b"0").unwrap();
                    let fabrics = FakeFabrics {
                        response: b"instance=7,cntlid=1\n",
                        on_close: || {},
                    };
                    Initiator::create_controller(options, fabrics, sys.path())
                },
                || {
                    assert!(
                        !instance.exists(),
                        "an identity mismatch must prevent scanning"
                    );
                    Ok(BTreeMap::new())
                },
            )
            .unwrap_err();
        assert_eq!(
            error.message(),
            "new NVMe controller identity could not be verified"
        );
        assert_eq!(fs::read(instance.join("delete_controller")).unwrap(), b"0");
    }

    #[test]
    fn reconnect_deletes_a_live_controller_only_after_verifying_identity_and_namespace_absence() {
        let sys = tempfile::tempdir().unwrap();
        let uid = Uuid::new_v4();
        let endpoint = "192.0.2.10:4420".parse::<SocketAddr>().unwrap();
        let target = NvmeTarget {
            endpoint,
            controller_secret: SecretRef("controller".into()),
            tls_psk: None,
        };
        let paths = NvmePaths {
            subsystem_nqn: subsystem_nqn(uid),
            namespace_uuid: uid,
            nsid: 1,
            geometry: Geometry {
                size_bytes: 4096,
                logical_block_size: 512,
            },
            host_nqn: "nqn.2026-01.internal.example:compute-a".into(),
            host_id: Uuid::new_v4(),
            host_secret: SecretRef("host".into()),
            tls_required: false,
            targets: vec![target],
        };
        let controller = Controller {
            sys: sys.path().into(),
            endpoint,
        };
        let write = |name: &str, value: &str| fs::write(sys.path().join(name), value).unwrap();
        write("subsysnqn", &paths.subsystem_nqn);
        write("hostnqn", &paths.host_nqn);
        write("hostid", &paths.host_id.to_string());
        write("address", "traddr=192.0.2.10,trsvcid=4420");
        write("state", "live");
        write("transport", "tcp");
        write("ctrl_loss_tmo", "0");
        write(
            "dhchap_secret",
            &TestCredentials.resolve(&paths.host_secret).unwrap(),
        );
        write(
            "dhchap_ctrl_secret",
            &TestCredentials
                .resolve(&paths.targets[0].controller_secret)
                .unwrap(),
        );
        write("delete_controller", "0");

        let initiator = Initiator::new(Arc::new(TestCredentials));
        let target = &paths.targets[0];
        let namespace = sys.path().join("nvme0c0n1");
        fs::create_dir_all(namespace.join("queue")).unwrap();
        write("nvme0c0n1/nsid", "1");
        write("nvme0c0n1/uuid", &uid.to_string());
        write("nvme0c0n1/size", "8");
        write("nvme0c0n1/queue/logical_block_size", "512");
        assert!(initiator
            .reuse_controller(&paths, target, &controller, false)
            .unwrap());

        write("nvme0c0n1/size", "16");
        assert!(initiator
            .reuse_controller(&paths, target, &controller, false)
            .is_err());
        fs::remove_file(namespace.join("nsid")).unwrap();
        assert!(initiator
            .reuse_controller(&paths, target, &controller, false)
            .is_err());
        assert_eq!(read(&sys.path().join("delete_controller")).unwrap(), "0");

        fs::remove_dir_all(namespace).unwrap();
        write("dhchap_ctrl_secret", "DHHC-1:wrong");
        assert!(initiator
            .reuse_controller(&paths, target, &controller, false)
            .is_err());
        assert_eq!(read(&sys.path().join("delete_controller")).unwrap(), "0");

        write(
            "dhchap_ctrl_secret",
            &TestCredentials
                .resolve(&paths.targets[0].controller_secret)
                .unwrap(),
        );
        write("rescan_controller", "0");
        assert!(initiator
            .reuse_controller(&paths, target, &controller, true)
            .unwrap());
        assert_eq!(read(&sys.path().join("rescan_controller")).unwrap(), "1");
        write("state", "connecting");
        assert!(initiator
            .reuse_controller(&paths, target, &controller, true)
            .is_err());
        assert_eq!(read(&sys.path().join("delete_controller")).unwrap(), "0");
        write("state", "live");
        assert!(!initiator
            .reuse_controller(&paths, target, &controller, false)
            .unwrap());
        assert_eq!(read(&sys.path().join("delete_controller")).unwrap(), "1");
    }
}
