//! Ordered reconciliation of an nvmet configfs tree.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{self, Write},
    os::unix::fs::{symlink, OpenOptionsExt},
    path::{Component, Path, PathBuf},
};

use crate::{
    nvmet::{owned, Namespace, NvmetConfig, Port, SecretRef, Subsystem},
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
    Link(PathBuf),
    Unlink(PathBuf),
    Rmdir(PathBuf),
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ApplyReport {
    pub operations: Vec<ApplyOperation>,
}

impl ApplyReport {
    pub fn is_empty(&self) -> bool {
        self.operations.is_empty()
    }
}

/// Reconciles one owner's subsystems. Serialize configfs writers that share
/// this root. An error may leave completed mutations in place for the next run.
///
/// All stale host links are revoked first, followed by ANA changes on existing
/// groups, port detaches, namespace disables, and removals. Creation configures
/// dependencies before enabling namespaces and publishing exports on ports.
///
/// Desired ports and hosts are global objects. Shared settings can be reused
/// when they agree with the desired configuration. Unreferenced global hosts
/// and ports are retained because their ownership cannot be inferred from the
/// tree. The first colon-delimited segment in the NQN suffix identifies the owner.
pub fn apply(
    root: &Path,
    desired: &NvmetConfig,
    owner_tag: &str,
    secrets: &dyn SecretSource,
) -> Result<ApplyReport, StorageError> {
    desired.validate(owner_tag)?;
    let root = io_at("resolve root", root, root.canonicalize())?;
    let mut applier = Applier {
        root,
        fs: &RealConfigFs,
        report: ApplyReport::default(),
    };

    let subsystems = applier.directories(Path::new("subsystems"))?;
    let owned_subsystems: Vec<_> = subsystems
        .iter()
        .map(String::as_str)
        .filter(|nqn| owned(nqn, owner_tag))
        .collect();
    let desired_subsystems: BTreeMap<_, _> = desired
        .subsystems
        .iter()
        .map(|sub| (sub.nqn.as_str(), sub))
        .collect();
    let desired_hosts: BTreeMap<_, _> = desired
        .subsystems
        .iter()
        .flat_map(|sub| &sub.hosts)
        .map(|host| (host.nqn.as_str(), host.dhchap_key.as_ref()))
        .collect();

    for &nqn in &owned_subsystems {
        applier.revoke_hosts(nqn, desired_subsystems.get(nqn).copied())?;
    }
    let foreign_hosts = applier.foreign_hosts(&subsystems, owner_tag)?;
    let reset_hosts =
        applier.revoke_keyed_hosts(&owned_subsystems, &desired_hosts, &foreign_hosts)?;
    // A pre-existing allow-any-host setting is also a grant to revoke.
    for nqn in &owned_subsystems {
        let attr = Path::new("subsystems")
            .join(nqn)
            .join("attr_allow_any_host");
        if applier.read(&attr)?.is_some_and(|value| value == "1") {
            applier.write(&attr, "0")?;
        }
    }

    let desired_ports: BTreeMap<_, _> = desired
        .ports
        .iter()
        .map(|port| (port.id.to_string(), port))
        .collect();
    let obsolete_ana = applier.update_existing_ports(&desired_ports, owner_tag)?;
    let obsolete_exports = applier.disable_namespaces(owned_subsystems, &desired_subsystems)?;
    for path in obsolete_exports.into_iter().chain(obsolete_ana) {
        applier.rmdir(&path)?;
    }
    for name in reset_hosts {
        applier.rmdir(&Path::new("hosts").join(name))?;
    }

    applier.configure_hosts(desired_hosts, &foreign_hosts, secrets)?;
    applier.configure_ports(&desired_ports)?;
    if !desired_subsystems.is_empty() {
        applier.mkdir(Path::new("subsystems"))?;
    }
    for subsystem in desired_subsystems.values() {
        applier.configure_subsystem(subsystem)?;
    }
    for (id, port) in desired_ports {
        let links = Path::new("ports").join(id).join("subsystems");
        for nqn in &port.subsystems {
            applier.link(&Path::new("subsystems").join(nqn), &links.join(nqn))?;
        }
    }
    Ok(applier.report)
}

struct Applier<'a> {
    root: PathBuf,
    fs: &'a dyn ConfigFs,
    report: ApplyReport,
}

impl Applier<'_> {
    fn revoke_hosts(&mut self, nqn: &str, desired: Option<&Subsystem>) -> Result<(), StorageError> {
        let dir = Path::new("subsystems").join(nqn).join("allowed_hosts");
        for (name, target) in self.links(&dir)? {
            if self.link_name(&dir, &target, "hosts").as_deref() != Some(&name)
                || !desired.is_some_and(|sub| sub.hosts.iter().any(|host| host.nqn == name))
            {
                self.unlink(&dir.join(name))?;
            }
        }
        Ok(())
    }

    fn foreign_hosts(
        &self,
        subsystems: &[String],
        owner_tag: &str,
    ) -> Result<BTreeSet<String>, StorageError> {
        let mut hosts = BTreeSet::new();
        for nqn in subsystems.iter().filter(|nqn| !owned(nqn, owner_tag)) {
            let dir = Path::new("subsystems").join(nqn).join("allowed_hosts");
            for (name, target) in self.links(&dir)? {
                hosts.insert(self.link_name(&dir, &target, "hosts").unwrap_or(name));
            }
        }
        Ok(hosts)
    }

    fn revoke_keyed_hosts<'a>(
        &mut self,
        owned_subsystems: &[&str],
        desired_hosts: &BTreeMap<&'a str, Option<&SecretRef>>,
        foreign_hosts: &BTreeSet<String>,
    ) -> Result<Vec<&'a str>, StorageError> {
        let mut reset_hosts = Vec::new();
        if desired_hosts.is_empty() {
            return Ok(reset_hosts);
        }
        let existing_hosts: BTreeSet<_> =
            self.directories(Path::new("hosts"))?.into_iter().collect();
        for (&name, key) in desired_hosts {
            if key.is_none() && existing_hosts.contains(name) {
                let path = Path::new("hosts").join(name);
                if self
                    .read(&path.join("dhchap_key"))?
                    .is_some_and(|key| !key.is_empty() && key != "(null)")
                {
                    if foreign_hosts.contains(name) {
                        return Err(StorageError::Shared(path));
                    }
                    reset_hosts.push(name);
                    // Removing and recreating the host clears the configfs key.
                    // First drop every owned link to it, including retained grants.
                    for nqn in owned_subsystems {
                        let links = Path::new("subsystems").join(nqn).join("allowed_hosts");
                        if self.links(&links)?.contains_key(name) {
                            self.unlink(&links.join(name))?;
                        }
                    }
                }
            }
        }

        Ok(reset_hosts)
    }

    fn update_existing_ports(
        &mut self,
        desired_ports: &BTreeMap<String, &Port>,
        owner_tag: &str,
    ) -> Result<Vec<PathBuf>, StorageError> {
        let mut obsolete_ana = Vec::new();
        let mut ana_updates = Vec::new();
        let mut port_unlinks = Vec::new();
        for id in self.directories(Path::new("ports"))? {
            let dir = Path::new("ports").join(&id);
            let links = dir.join("subsystems");
            let linked = self.links(&links)?;
            let foreign = linked.values().any(|target| {
                !self
                    .link_name(&links, target, "subsystems")
                    .is_some_and(|nqn| owned(&nqn, owner_tag))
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
                            ana_updates.push((state.accessible(), attr, state.as_str()));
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
                            obsolete_ana.push(groups_dir.join(group));
                        }
                    }
                }
            }
            for (name, target) in linked {
                let Some(nqn) = self.link_name(&links, &target, "subsystems") else {
                    continue;
                };
                if owned(&nqn, owner_tag)
                    && (name != nqn
                        || address_changed
                        || !port.is_some_and(|port| port.subsystems.contains(&nqn)))
                {
                    port_unlinks.push(links.join(name));
                }
            }
        }
        // Fence old paths before making other existing paths accessible.
        ana_updates.sort_by_key(|(accessible, _, _)| *accessible);
        for (_, attr, state) in ana_updates {
            self.write(&attr, state)?;
        }
        for path in port_unlinks {
            self.unlink(&path)?;
        }

        Ok(obsolete_ana)
    }

    fn disable_namespaces(
        &mut self,
        owned_subsystems: Vec<&str>,
        desired_subsystems: &BTreeMap<&str, &Subsystem>,
    ) -> Result<Vec<PathBuf>, StorageError> {
        let mut obsolete_namespaces = Vec::new();
        let mut obsolete_subsystems = Vec::new();
        for nqn in owned_subsystems {
            let dir = Path::new("subsystems").join(nqn);
            let subsystem = desired_subsystems.get(nqn);
            let ns_dir = dir.join("namespaces");
            for id in self.directories(&ns_dir)? {
                let path = ns_dir.join(&id);
                let ns = subsystem
                    .and_then(|sub| sub.namespaces.iter().find(|ns| ns.nsid.to_string() == id));
                let disable = match ns {
                    Some(ns) if ns.enabled => {
                        self.read(&path.join("device_path"))?.as_deref() != ns.device_path.to_str()
                    }
                    _ => true,
                };
                if disable && self.read(&path.join("enable"))?.as_deref() == Some("1") {
                    self.write(&path.join("enable"), "0")?;
                }
                if ns.is_none() {
                    obsolete_namespaces.push(path);
                }
            }
            if subsystem.is_none() {
                obsolete_subsystems.push(dir);
            }
        }

        obsolete_namespaces.extend(obsolete_subsystems);
        Ok(obsolete_namespaces)
    }

    fn configure_hosts(
        &mut self,
        desired_hosts: BTreeMap<&str, Option<&SecretRef>>,
        foreign_hosts: &BTreeSet<String>,
        secrets: &dyn SecretSource,
    ) -> Result<(), StorageError> {
        if !desired_hosts.is_empty() {
            self.mkdir(Path::new("hosts"))?;
        }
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
                if self.read(&attr)?.as_deref() != Some(secret.as_str()) {
                    if foreign_hosts.contains(name) {
                        return Err(StorageError::Shared(attr));
                    }
                    self.write(&attr, &secret)?;
                }
            }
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

    fn configure_subsystem(&mut self, subsystem: &Subsystem) -> Result<(), StorageError> {
        let dir = Path::new("subsystems").join(&subsystem.nqn);
        self.mkdir(&dir)?;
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

    fn mkdir(&mut self, path: &Path) -> Result<(), StorageError> {
        if io_at(
            "create directory",
            path,
            self.fs.mkdir(&self.root.join(path)),
        )? {
            self.report
                .operations
                .push(ApplyOperation::Mkdir(path.into()));
        }
        Ok(())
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
    fn write_attr(&self, path: &Path, value: &str) -> io::Result<()>;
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
