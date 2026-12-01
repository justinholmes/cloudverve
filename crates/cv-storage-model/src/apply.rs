//! Ordered reconciliation of an nvmet configfs tree.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Write},
    os::unix::fs::{symlink, DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};

use sha2::{Digest, Sha256};

use crate::{
    nvmet::{Namespace, NvmetConfig, Port, SecretRef, Subsystem},
    state::{AclDigest, Lifecycle, State, SubsystemRecord},
    StorageError,
};

/// Retrieves a DH-HMAC-CHAP key value for the duration of an apply.
pub trait SecretSource {
    fn resolve(&self, reference: &SecretRef) -> Option<String>;
}

impl<F: Fn(&SecretRef) -> Option<String>> SecretSource for F {
    fn resolve(&self, reference: &SecretRef) -> Option<String> {
        self(reference)
    }
}

/// A successful mutation. Paths are relative to the nvmet root.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApplyOperation {
    Mkdir(PathBuf),
    WriteAttr(PathBuf),
    ProtectAttr(PathBuf),
    ProtectDir(PathBuf),
    Link(PathBuf),
    Unlink(PathBuf),
    Rmdir(PathBuf),
}

/// A fence whose completion was made durable during this apply.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppliedFence {
    pub nqn: String,
    pub generation: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ApplyReport {
    pub operations: Vec<ApplyOperation>,
    pub fences: Vec<AppliedFence>,
}

impl ApplyReport {
    pub fn is_empty(&self) -> bool {
        self.operations.is_empty() && self.fences.is_empty()
    }
}

/// Reconciles nvmet using ownership and fence records in a trusted local
/// directory. One applier per node owns the nvmet tree. All of its invocations,
/// including restarts, must use the same state directory and its advisory
/// `.lock`. This reservation relies on exclusive management of the tree.
/// An error may leave completed mutations for a retry.
///
/// ACL revocation comes first. Every export of a fenced subsystem is detached
/// to shut down its controllers, then its namespaces are disabled to drain
/// I/O. The fence is recorded durably before access can be restored. All
/// outgoing exports are detached before any replacement paths are promoted.
///
/// Creation and removal intents are durable before changing a subsystem.
/// On retry, a creation intent authorizes recovery of its directory. Global
/// ports and hosts can be shared.
/// Their configuration cannot be changed while foreign exports depend on it.
pub fn apply(
    root: &Path,
    state_dir: &Path,
    desired: &NvmetConfig,
    secrets: &dyn SecretSource,
) -> Result<ApplyReport, StorageError> {
    desired.validate()?;
    let root = io_at("resolve root", root, root.canonicalize())?;
    let mut applier = Applier {
        root,
        fs: &RealConfigFs,
        report: ApplyReport::default(),
    };
    let mut state = State::open(state_dir)?;

    let desired_subsystems: BTreeMap<_, _> = desired
        .subsystems
        .iter()
        .map(|sub| (sub.nqn.as_str(), sub))
        .collect();
    let acl_digests: BTreeMap<_, _> = desired_subsystems
        .iter()
        .map(|(&nqn, subsystem)| (nqn, acl_digest(subsystem)))
        .collect();
    let desired_hosts: BTreeMap<_, _> = desired
        .subsystems
        .iter()
        .flat_map(|sub| &sub.hosts)
        .map(|host| (host.nqn.as_str(), host.dhchap_key.as_ref()))
        .collect();
    let desired_ports: BTreeMap<_, _> = desired
        .ports
        .iter()
        .map(|port| (port.id.to_string(), port))
        .collect();

    let current = applier.list(Path::new("subsystems"))?;
    let mut owned = BTreeSet::new();
    let mut removing = BTreeSet::new();
    let mut foreign = Vec::new();
    let mut records_changed = false;
    for (nqn, entry) in current {
        if let Entry::Directory = entry {
            if let Some(record) = state.subsystems.get_mut(&nqn) {
                let meta = applier.subsystem_metadata(&nqn)?;
                if record.lifecycle.owns(&meta) {
                    if matches!(record.lifecycle, Lifecycle::Removing { .. })
                        || !desired_subsystems.contains_key(nqn.as_str())
                    {
                        if !matches!(record.lifecycle, Lifecycle::Removing { .. }) {
                            record.lifecycle = Lifecycle::removing(&meta);
                            records_changed = true;
                        }
                        removing.insert(nqn.clone());
                    } else if matches!(record.lifecycle, Lifecycle::Creating) {
                        record.lifecycle = Lifecycle::owned(&meta);
                        records_changed = true;
                    }
                    owned.insert(nqn);
                    continue;
                }
            }
            foreign.push(nqn.clone());
        }
        if desired_subsystems.contains_key(nqn.as_str()) {
            return Err(StorageError::UnownedSubsystem(nqn));
        }
    }
    for (&nqn, subsystem) in &desired_subsystems {
        if let Some(record) = state.subsystems.get(nqn) {
            let minimum = record.pending_generation.unwrap_or(record.generation);
            if subsystem.fence_generation < minimum {
                return Err(StorageError::StaleGeneration(nqn.into()));
            }
            if subsystem.fence_generation == minimum && record.acl_digest != Some(acl_digests[nqn])
            {
                return Err(StorageError::FencingGenerationReuse(nqn.into()));
            }
        }
    }
    applier.protect_hosts()?;
    let recorded_count = state.subsystems.len();
    // Configfs is rebuilt after reboot. Keep the generation floor for a
    // desired subsystem while its directory is absent, until it is recreated.
    state
        .subsystems
        .retain(|nqn, _| owned.contains(nqn) || desired_subsystems.contains_key(nqn.as_str()));
    records_changed |= state.subsystems.len() != recorded_count;
    let foreign_hosts = applier.foreign_hosts(&foreign)?;
    let reset_hosts = applier.hosts_to_reset(&desired_hosts, &foreign_hosts)?;

    let mut fences = Vec::new();
    let mut revoked_links = Vec::new();
    let mut open_acls = Vec::new();
    for nqn in &owned {
        let record = state.subsystems.get_mut(nqn).unwrap();
        let wanted = desired_subsystems.get(nqn.as_str()).copied();
        let minimum_generation = record.pending_generation.unwrap_or(record.generation);
        let generation = wanted.map_or(minimum_generation, |sub| sub.fence_generation);
        let retiring = removing.contains(nqn);
        let mut revoked = applier.revoked_hosts(nqn, wanted.filter(|_| !retiring), &reset_hosts)?;
        let attr = Path::new("subsystems")
            .join(nqn)
            .join("attr_allow_any_host");
        let open = applier.read(&attr)?.as_deref() == Some("1");
        if record.pending_generation.is_some()
            || generation > record.generation
            || open
            || !revoked.is_empty()
            || retiring
        {
            record.pending_generation = Some(generation);
            // Retirement invalidates the previous ACL. A newer request to
            // recreate the subsystem binds its own generation for recovery.
            record.acl_digest = acl_digests.get(nqn.as_str()).copied();
            fences.push(AppliedFence {
                nqn: nqn.clone(),
                generation,
            });
        }
        revoked_links.append(&mut revoked);
        if open {
            open_acls.push(attr);
        }
    }
    if records_changed || !fences.is_empty() {
        // Record removal and fence intent before any ACL unlink. A removed
        // link can already be absent when the next run starts.
        state.save()?;
    }
    for link in revoked_links {
        applier.unlink(&link)?;
    }
    for attr in open_acls {
        applier.write(&attr, "0")?;
    }

    let fenced: BTreeSet<_> = fences.iter().map(|fence| fence.nqn.as_str()).collect();
    applier.detach_fenced_ports(&fenced)?;
    let ports = applier.plan_ports(&desired_ports, &owned)?;
    for path in ports.unlinks {
        applier.unlink(&path)?;
    }
    let obsolete_namespaces =
        applier.disable_namespaces(&owned, &desired_subsystems, &fenced, &removing)?;
    for path in obsolete_namespaces.into_iter().chain(ports.obsolete_ana) {
        applier.rmdir(&path)?;
    }
    for nqn in &removing {
        applier.rmdir(&Path::new("subsystems").join(nqn))?;
        owned.remove(nqn);
        state.subsystems.remove(nqn);
        if let Some(subsystem) = desired_subsystems.get(nqn.as_str()) {
            // A newer desired configuration wants the same NQN again.
            // Replace the retired ownership record with a fresh reservation.
            state.subsystems.insert(
                nqn.clone(),
                SubsystemRecord::creating(subsystem.fence_generation, acl_digests[nqn.as_str()]),
            );
        }
    }
    if !fences.is_empty() {
        for fence in &fences {
            if let Some(record) = state.subsystems.get_mut(&fence.nqn) {
                record.generation = fence.generation;
                record.pending_generation = None;
            }
        }
        state.save()?;
        applier.report.fences = fences;
    }
    for name in reset_hosts {
        applier.rmdir(&Path::new("hosts").join(name))?;
    }

    applier.configure_hosts(desired_hosts, &foreign_hosts, secrets)?;
    // All outgoing links are gone. Demote retained paths before promoting
    // any other existing ANA group.
    for (_, attr, value) in ports.ana_updates {
        applier.write(&attr, value)?;
    }
    applier.configure_ports(&desired_ports)?;
    if !desired_subsystems.is_empty() {
        applier.mkdir(Path::new("subsystems"))?;
    }
    for subsystem in desired_subsystems.values() {
        applier.configure_subsystem(
            subsystem,
            acl_digests[subsystem.nqn.as_str()],
            owned.contains(&subsystem.nqn),
            &mut state,
        )?;
    }
    for (id, port) in desired_ports {
        let links = Path::new("ports").join(id).join("subsystems");
        for nqn in &port.subsystems {
            applier.link(&Path::new("subsystems").join(nqn), &links.join(nqn))?;
        }
    }
    Ok(applier.report)
}

fn acl_digest(subsystem: &Subsystem) -> AclDigest {
    let mut hosts: Vec<_> = subsystem.hosts.iter().map(|host| &host.nqn).collect();
    hosts.sort_unstable();
    let mut hash = Sha256::new();
    for nqn in hosts {
        hash.update(nqn.as_bytes());
        // NQNs cannot contain NUL, so boundaries between hosts are unambiguous.
        hash.update([0]);
    }
    hash.finalize().into()
}

#[derive(Default)]
struct PortChanges {
    unlinks: Vec<PathBuf>,
    obsolete_ana: Vec<PathBuf>,
    ana_updates: Vec<(bool, PathBuf, &'static str)>,
}

struct Applier<'a> {
    root: PathBuf,
    fs: &'a dyn ConfigFs,
    report: ApplyReport,
}

impl Applier<'_> {
    fn subsystem_metadata(&self, nqn: &str) -> Result<fs::Metadata, StorageError> {
        let path = Path::new("subsystems").join(nqn);
        io_at(
            "inspect subsystem",
            &path,
            fs::symlink_metadata(self.root.join(&path)),
        )
    }

    fn revoked_hosts(
        &self,
        nqn: &str,
        desired: Option<&Subsystem>,
        reset_hosts: &BTreeSet<&str>,
    ) -> Result<Vec<PathBuf>, StorageError> {
        let dir = Path::new("subsystems").join(nqn).join("allowed_hosts");
        let mut revoked = Vec::new();
        for (name, target) in self.links(&dir)? {
            if self.link_name(&dir, &target, "hosts").as_deref() != Some(&name)
                || !desired.is_some_and(|sub| sub.hosts.iter().any(|host| host.nqn == name))
                || reset_hosts.contains(name.as_str())
            {
                revoked.push(dir.join(name));
            }
        }
        Ok(revoked)
    }

    fn foreign_hosts(&self, subsystems: &[String]) -> Result<BTreeSet<String>, StorageError> {
        let mut hosts = BTreeSet::new();
        for nqn in subsystems {
            let dir = Path::new("subsystems").join(nqn).join("allowed_hosts");
            for (name, target) in self.links(&dir)? {
                hosts.insert(self.link_name(&dir, &target, "hosts").unwrap_or(name));
            }
        }
        Ok(hosts)
    }

    fn hosts_to_reset<'a>(
        &self,
        desired_hosts: &BTreeMap<&'a str, Option<&SecretRef>>,
        foreign_hosts: &BTreeSet<String>,
    ) -> Result<BTreeSet<&'a str>, StorageError> {
        let mut reset_hosts = BTreeSet::new();
        if desired_hosts.is_empty() {
            return Ok(reset_hosts);
        }
        let existing: BTreeSet<_> = self.directories(Path::new("hosts"))?.into_iter().collect();
        for (&name, key) in desired_hosts {
            let path = Path::new("hosts").join(name);
            if key.is_none()
                && existing.contains(name)
                && self
                    .read(&path.join("dhchap_key"))?
                    .is_some_and(|key| !key.is_empty() && key != "(null)")
            {
                if foreign_hosts.contains(name) {
                    return Err(StorageError::Shared(path));
                }
                reset_hosts.insert(name);
            }
        }
        Ok(reset_hosts)
    }

    fn plan_ports(
        &self,
        desired_ports: &BTreeMap<String, &Port>,
        owned: &BTreeSet<String>,
    ) -> Result<PortChanges, StorageError> {
        let mut changes = PortChanges::default();
        for id in self.directories(Path::new("ports"))? {
            let dir = Path::new("ports").join(&id);
            let links = dir.join("subsystems");
            let linked = self.links(&links)?;
            let foreign = linked.values().any(|target| {
                !self
                    .link_name(&links, target, "subsystems")
                    .is_some_and(|nqn| owned.contains(&nqn))
            });
            let port = desired_ports.get(&id);
            let mut address_changed = false;
            if let Some(port) = port {
                for (name, value) in port.address_attrs() {
                    address_changed |= self.read(&dir.join(name))?.as_deref() != Some(&value);
                }
                if foreign && address_changed {
                    return Err(StorageError::Shared(dir));
                }
                let groups_dir = dir.join("ana_groups");
                let groups: BTreeSet<_> = self.directories(&groups_dir)?.into_iter().collect();
                for (id, state) in &port.ana_groups {
                    let id = id.to_string();
                    let attr = groups_dir.join(&id).join("ana_state");
                    if self.read(&attr)?.as_deref() != Some(state.as_str()) {
                        if foreign {
                            return Err(StorageError::Shared(attr));
                        }
                        if groups.contains(&id) {
                            changes
                                .ana_updates
                                .push((state.accessible(), attr, state.as_str()));
                        }
                    }
                }
                if !foreign {
                    for group in groups {
                        // Group 1 is a kernel-created default group.
                        if group
                            .parse::<u32>()
                            .is_ok_and(|num| num != 1 && !port.ana_groups.contains_key(&num))
                        {
                            changes.obsolete_ana.push(groups_dir.join(group));
                        }
                    }
                }
            }
            for (name, target) in linked {
                let Some(nqn) = self.link_name(&links, &target, "subsystems") else {
                    continue;
                };
                if owned.contains(&nqn)
                    && (name != nqn
                        || address_changed
                        || !port.is_some_and(|port| port.subsystems.contains(&nqn)))
                {
                    changes.unlinks.push(links.join(name));
                }
            }
        }
        changes
            .ana_updates
            .sort_by_key(|(accessible, _, _)| *accessible);
        Ok(changes)
    }

    fn detach_fenced_ports(&mut self, fenced: &BTreeSet<&str>) -> Result<(), StorageError> {
        if fenced.is_empty() {
            return Ok(());
        }
        for id in self.directories(Path::new("ports"))? {
            let dir = Path::new("ports").join(id).join("subsystems");
            for (name, target) in self.links(&dir)? {
                if self
                    .link_name(&dir, &target, "subsystems")
                    .is_some_and(|nqn| fenced.contains(nqn.as_str()))
                {
                    self.unlink(&dir.join(name))?;
                }
            }
        }
        Ok(())
    }

    fn disable_namespaces(
        &mut self,
        owned_subsystems: &BTreeSet<String>,
        desired_subsystems: &BTreeMap<&str, &Subsystem>,
        fenced: &BTreeSet<&str>,
        removing: &BTreeSet<String>,
    ) -> Result<Vec<PathBuf>, StorageError> {
        let mut obsolete = Vec::new();
        for nqn in owned_subsystems {
            let ns_dir = Path::new("subsystems").join(nqn).join("namespaces");
            let subsystem = desired_subsystems
                .get(nqn.as_str())
                .filter(|_| !removing.contains(nqn));
            for id in self.directories(&ns_dir)? {
                let path = ns_dir.join(&id);
                let ns = subsystem
                    .and_then(|sub| sub.namespaces.iter().find(|ns| ns.nsid.to_string() == id));
                let disable = fenced.contains(nqn.as_str())
                    || match ns {
                        Some(ns) if ns.enabled => {
                            self.read(&path.join("device_path"))?.as_deref()
                                != ns.device_path.to_str()
                        }
                        _ => true,
                    };
                if disable && self.read(&path.join("enable"))?.as_deref() == Some("1") {
                    self.write(&path.join("enable"), "0")?;
                }
                if ns.is_none() {
                    obsolete.push(path);
                }
            }
        }
        Ok(obsolete)
    }

    fn configure_hosts(
        &mut self,
        desired_hosts: BTreeMap<&str, Option<&SecretRef>>,
        foreign_hosts: &BTreeSet<String>,
        secrets: &dyn SecretSource,
    ) -> Result<(), StorageError> {
        for (name, reference) in desired_hosts {
            let dir = Path::new("hosts").join(name);
            self.mkdir(&dir)?;
            if let Some(reference) = reference {
                let secret = secrets.resolve(reference).ok_or(StorageError::Secret)?;
                if secret.is_empty()
                    || secret
                        .chars()
                        .any(|ch| ch.is_whitespace() || ch.is_control())
                {
                    return Err(StorageError::Secret);
                }
                let attr = dir.join("dhchap_key");
                if foreign_hosts.contains(name) {
                    if self.read(&attr)?.as_deref() != Some(secret.as_str()) {
                        return Err(StorageError::Shared(attr));
                    }
                    continue;
                }
                if io_at(
                    "restrict secret attribute",
                    &attr,
                    self.fs.protect_attr(&self.root.join(&attr)),
                )? {
                    self.report
                        .operations
                        .push(ApplyOperation::ProtectAttr(attr.clone()));
                }
                self.set(&attr, &secret)?;
            }
        }

        Ok(())
    }

    fn protect_hosts(&mut self) -> Result<(), StorageError> {
        let path = Path::new("hosts");
        let (created, changed) = io_at(
            "restrict hosts directory",
            path,
            self.fs.protect_dir(&self.root.join(path)),
        )?;
        if created {
            self.report
                .operations
                .push(ApplyOperation::Mkdir(path.into()));
        }
        if changed {
            self.report
                .operations
                .push(ApplyOperation::ProtectDir(path.into()));
        }
        Ok(())
    }

    fn configure_ports(
        &mut self,
        desired_ports: &BTreeMap<String, &Port>,
    ) -> Result<(), StorageError> {
        if !desired_ports.is_empty() {
            self.mkdir(Path::new("ports"))?;
        }
        for (id, port) in desired_ports {
            let dir = Path::new("ports").join(id);
            self.mkdir(&dir)?;
            for (attr, value) in port.address_attrs() {
                self.set(&dir.join(attr), &value)?;
            }
            let groups = dir.join("ana_groups");
            self.mkdir(&groups)?;
            for (id, state) in &port.ana_groups {
                let group = groups.join(id.to_string());
                self.mkdir(&group)?;
                self.set(&group.join("ana_state"), state.as_str())?;
            }
            self.mkdir(&dir.join("subsystems"))?;
        }

        Ok(())
    }

    fn configure_subsystem(
        &mut self,
        subsystem: &Subsystem,
        acl_digest: AclDigest,
        already_owned: bool,
        state: &mut State,
    ) -> Result<(), StorageError> {
        let dir = Path::new("subsystems").join(&subsystem.nqn);
        if !already_owned {
            state.subsystems.insert(
                subsystem.nqn.clone(),
                SubsystemRecord::creating(subsystem.fence_generation, acl_digest),
            );
            state.save()?;
            if !self.mkdir(&dir)? {
                return Err(StorageError::UnownedSubsystem(subsystem.nqn.clone()));
            }
            let meta = self.subsystem_metadata(&subsystem.nqn)?;
            state.subsystems.get_mut(&subsystem.nqn).unwrap().lifecycle = Lifecycle::owned(&meta);
            state.save()?;
        }
        self.set(&dir.join("attr_allow_any_host"), "0")?;
        let hosts = dir.join("allowed_hosts");
        self.mkdir(&hosts)?;
        for host in &subsystem.hosts {
            self.link(&Path::new("hosts").join(&host.nqn), &hosts.join(&host.nqn))?;
        }
        let namespaces = dir.join("namespaces");
        self.mkdir(&namespaces)?;
        for ns in &subsystem.namespaces {
            self.configure_namespace(&namespaces.join(ns.nsid.to_string()), ns)?;
        }
        Ok(())
    }

    fn configure_namespace(&mut self, dir: &Path, ns: &Namespace) -> Result<(), StorageError> {
        self.mkdir(dir)?;
        // The validated model guarantees a UTF-8 path.
        self.set(&dir.join("device_path"), ns.device_path.to_str().unwrap())?;
        self.set(&dir.join("ana_grpid"), &ns.ana_group.to_string())?;
        self.set(&dir.join("enable"), if ns.enabled { "1" } else { "0" })
    }

    fn directories(&self, dir: &Path) -> Result<Vec<String>, StorageError> {
        Ok(self
            .list(dir)?
            .into_iter()
            .filter_map(|(name, entry)| matches!(entry, Entry::Directory).then_some(name))
            .collect())
    }

    fn links(&self, dir: &Path) -> Result<BTreeMap<String, PathBuf>, StorageError> {
        Ok(self
            .list(dir)?
            .into_iter()
            .filter_map(|(name, entry)| match entry {
                Entry::Link(target) => Some((name, target)),
                _ => None,
            })
            .collect())
    }

    fn link_name(&self, dir: &Path, target: &Path, group: &str) -> Option<String> {
        let absolute = self.root.join(dir).join(target);
        let mut normalized = PathBuf::new();
        for part in absolute.components() {
            match part {
                Component::ParentDir => {
                    normalized.pop();
                }
                _ => normalized.push(part),
            }
        }
        let name = normalized.strip_prefix(self.root.join(group)).ok()?;
        if name.components().count() == 1 {
            Some(name.to_str()?.to_owned())
        } else {
            None
        }
    }

    fn list(&self, dir: &Path) -> Result<Vec<(String, Entry)>, StorageError> {
        io_at("list directory", dir, self.fs.list(&self.root.join(dir)))
    }

    fn mkdir(&mut self, path: &Path) -> Result<bool, StorageError> {
        let created = io_at(
            "create directory",
            path,
            self.fs.mkdir(&self.root.join(path)),
        )?;
        if created {
            self.report
                .operations
                .push(ApplyOperation::Mkdir(path.into()));
        }
        Ok(created)
    }

    fn read(&self, path: &Path) -> Result<Option<String>, StorageError> {
        io_at(
            "read attribute",
            path,
            self.fs.read_attr(&self.root.join(path)),
        )
    }

    fn set(&mut self, path: &Path, value: &str) -> Result<(), StorageError> {
        if self.read(path)?.as_deref() != Some(value) {
            self.write(path, value)?;
        }
        Ok(())
    }

    fn write(&mut self, path: &Path, value: &str) -> Result<(), StorageError> {
        io_at(
            "write attribute",
            path,
            self.fs.write_attr(&self.root.join(path), value),
        )?;
        self.report
            .operations
            .push(ApplyOperation::WriteAttr(path.into()));
        Ok(())
    }

    fn link(&mut self, target: &Path, link: &Path) -> Result<(), StorageError> {
        let dir = link.parent().unwrap();
        let name = link.file_name().unwrap().to_str().unwrap();
        if let Some(existing) = self.links(dir)?.get(name) {
            let group = target.parent().unwrap().to_str().unwrap();
            if self.link_name(dir, existing, group).as_deref() == Some(name) {
                return Ok(());
            }
            return Err(StorageError::Shared(link.into()));
        }
        io_at(
            "create link",
            link,
            self.fs
                .symlink(&self.root.join(target), &self.root.join(link)),
        )?;
        self.report
            .operations
            .push(ApplyOperation::Link(link.into()));
        Ok(())
    }

    fn unlink(&mut self, path: &Path) -> Result<(), StorageError> {
        io_at("remove link", path, self.fs.unlink(&self.root.join(path)))?;
        self.report
            .operations
            .push(ApplyOperation::Unlink(path.into()));
        Ok(())
    }

    fn rmdir(&mut self, path: &Path) -> Result<(), StorageError> {
        io_at(
            "remove directory",
            path,
            self.fs.rmdir(&self.root.join(path)),
        )?;
        self.report
            .operations
            .push(ApplyOperation::Rmdir(path.into()));
        Ok(())
    }
}

fn io_at<T>(action: &'static str, path: &Path, result: io::Result<T>) -> Result<T, StorageError> {
    result.map_err(|source| StorageError::ConfigFs {
        action,
        path: path.into(),
        source,
    })
}

enum Entry {
    Directory,
    Link(PathBuf),
    Attribute,
    Other,
}

trait ConfigFs {
    fn mkdir(&self, path: &Path) -> io::Result<bool>;
    fn protect_dir(&self, path: &Path) -> io::Result<(bool, bool)>;
    fn write_attr(&self, path: &Path, value: &str) -> io::Result<()>;
    fn protect_attr(&self, path: &Path) -> io::Result<bool>;
    fn read_attr(&self, path: &Path) -> io::Result<Option<String>>;
    fn symlink(&self, target: &Path, link: &Path) -> io::Result<()>;
    fn unlink(&self, path: &Path) -> io::Result<()>;
    fn rmdir(&self, path: &Path) -> io::Result<()>;
    fn list(&self, path: &Path) -> io::Result<Vec<(String, Entry)>>;
}

struct RealConfigFs;

impl ConfigFs for RealConfigFs {
    fn mkdir(&self, path: &Path) -> io::Result<bool> {
        match fs::create_dir(path) {
            Ok(()) => Ok(true),
            Err(err)
                if err.kind() == io::ErrorKind::AlreadyExists
                    && fs::symlink_metadata(path)?.is_dir() =>
            {
                Ok(false)
            }
            Err(err) => Err(err),
        }
    }

    fn protect_dir(&self, path: &Path) -> io::Result<(bool, bool)> {
        // Configfs already has the hosts group. A fake needs to create it.
        let created = match DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => true,
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => false,
            Err(err) => return Err(err),
        };
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_dir() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let changed = meta.permissions().mode() & 0o7777 != 0o700;
        if changed {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        }
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_dir() || meta.permissions().mode() & 0o7777 != 0o700 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok((created, changed))
    }

    fn write_attr(&self, path: &Path, value: &str) -> io::Result<()> {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if !meta.is_file() {
                return Err(io::ErrorKind::InvalidInput.into());
            }
        }
        // Kernel attributes are pre-created. A regular-file stand-in may
        // need creation or truncation. Keep fake DH-HMAC-CHAP files private.
        let mut file = OpenOptions::new()
            .write(true)
            .truncate(true)
            .create(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(value.as_bytes())
    }

    fn protect_attr(&self, path: &Path) -> io::Result<bool> {
        let (meta, created) = match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_file() => (meta, false),
            Ok(_) => return Err(io::ErrorKind::InvalidInput.into()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                // A regular-file fake may need the attribute created.
                let file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)?;
                (file.metadata()?, true)
            }
            Err(err) => return Err(err),
        };
        let changed = meta.permissions().mode() & 0o7777 != 0o600;
        if changed {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_file() || meta.permissions().mode() & 0o7777 != 0o600 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(created || changed)
    }

    fn read_attr(&self, path: &Path) -> io::Result<Option<String>> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_file() => {
                let mut value = fs::read_to_string(path)?;
                if value.ends_with('\n') {
                    value.pop();
                }
                Ok(Some(value))
            }
            Ok(_) => Err(io::ErrorKind::InvalidInput.into()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn symlink(&self, target: &Path, link: &Path) -> io::Result<()> {
        // Use an absolute target for kernel lookup. Configfs renders its own
        // relative link on readback.
        symlink(target, link)
    }

    fn unlink(&self, path: &Path) -> io::Result<()> {
        fs::remove_file(path)
    }

    fn rmdir(&self, path: &Path) -> io::Result<()> {
        let err = match fs::remove_dir(path) {
            Err(err) if err.kind() == io::ErrorKind::DirectoryNotEmpty => err,
            result => return result,
        };
        // On configfs the kernel removes default groups and attributes with
        // their object. For an ordinary directory, remove only those entries.
        let entries = self.list(path)?;
        for (name, entry) in &entries {
            match entry {
                Entry::Attribute => {}
                Entry::Directory
                    if matches!(name.as_str(), "allowed_hosts" | "namespaces")
                        && self.list(&path.join(name))?.is_empty() => {}
                _ => return Err(err),
            }
        }
        for (name, entry) in entries {
            let child = path.join(name);
            match entry {
                Entry::Directory => fs::remove_dir(child)?,
                _ => fs::remove_file(child)?,
            }
        }
        fs::remove_dir(path)
    }

    fn list(&self, path: &Path) -> io::Result<Vec<(String, Entry)>> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => return Err(io::ErrorKind::InvalidInput.into()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err),
        }
        let mut entries = Vec::new();
        for item in fs::read_dir(path)? {
            let item = item?;
            let kind = item.file_type()?;
            let entry = if kind.is_symlink() {
                Entry::Link(fs::read_link(item.path())?)
            } else if kind.is_dir() {
                Entry::Directory
            } else if kind.is_file() {
                Entry::Attribute
            } else {
                Entry::Other
            };
            let name = item
                .file_name()
                .into_string()
                .map_err(|_| io::ErrorKind::InvalidData)?;
            entries.push((name, entry));
        }
        entries.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
        Ok(entries)
    }
}
