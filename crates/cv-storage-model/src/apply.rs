//! Ordered reconciliation of an nvmet configfs tree.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Write},
    os::unix::fs::{
        symlink, DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt,
    },
    path::{Component, Path, PathBuf},
    process::Command,
    time::Instant,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    nvmet::{
        valid_dhchap_value, valid_nqn, Geometry, HostNqn, Namespace, NamespaceBacking, NvmetConfig,
        Port, SecretRef, Subsystem,
    },
    state::{AclDigest, Lifecycle, State, SubsystemRecord},
    StorageError,
};

/// Retrieves a DH-HMAC-CHAP key value for the duration of an apply.
pub trait SecretSource {
    fn resolve(&self, reference: &SecretRef) -> Option<String>;

    /// Stage the assigned PSKs for this port and confirm kernel TLS readiness.
    /// The provider binds the PSK set to every assigned host/target pair on the
    /// port and makes it available in the kernel target keyring. A provider
    /// that only resolves DH-HMAC-CHAP keys has no TLS provisioning capability.
    fn prepare_tls(&self, _reference: &SecretRef, _port: &Port, _hosts: &[&HostNqn]) -> bool {
        false
    }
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

/// A drained generation. Only [verify_fence] attests a currently closed,
/// empty-ACL export. Apply may drain a target and then restore authorized access.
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

/// A fenced deletion is bound even when the subsystem has no live directory.
pub struct DeletionFence<'a> {
    pub nqn: &'a str,
    pub disk_uid: uuid::Uuid,
    pub generation: u64,
}

/// Node commands address one export and preserve dormant siblings.
pub struct NodeApply<'a> {
    pub nqn: &'a str,
    pub deletion: Option<DeletionFence<'a>>,
    pub deadline: Instant,
    /// Invoked under the nvmet ownership lock after fencing and credential
    /// staging, but before any desired namespace is enabled or relinked.
    pub prepare_namespace: &'a mut dyn FnMut(&Namespace) -> Result<(), StorageError>,
}

pub fn apply_node(
    root: &Path,
    state_dir: &Path,
    desired: &NvmetConfig,
    secrets: &dyn SecretSource,
    node: NodeApply<'_>,
) -> Result<ApplyReport, StorageError> {
    let deadline = node.deadline;
    apply_checked(
        root,
        state_dir,
        desired,
        secrets,
        &|ns| verify_device(ns, Some(deadline)).map(|_| ()),
        true,
        Some(node),
    )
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
    apply_checked(
        root,
        state_dir,
        desired,
        secrets,
        &|ns| verify_device(ns, None).map(|_| ()),
        true,
        None,
    )
}

#[cfg(test)]
pub(crate) fn apply_fixture(
    root: &Path,
    state_dir: &Path,
    desired: &NvmetConfig,
    secrets: &dyn SecretSource,
) -> Result<ApplyReport, StorageError> {
    desired.validate_structure()?;
    apply_checked(root, state_dir, desired, secrets, &|_| Ok(()), false, None)
}

#[cfg(test)]
pub(crate) fn apply_fixture_authenticated(
    root: &Path,
    state_dir: &Path,
    desired: &NvmetConfig,
    secrets: &dyn SecretSource,
    probe_device: fn(&Namespace) -> Result<(), StorageError>,
) -> Result<ApplyReport, StorageError> {
    desired.validate()?;
    apply_checked(root, state_dir, desired, secrets, &probe_device, true, None)
}

#[cfg(test)]
pub(crate) fn apply_node_fixture(
    root: &Path,
    state_dir: &Path,
    desired: &NvmetConfig,
    secrets: &dyn SecretSource,
    nqn: &str,
    deletion: Option<DeletionFence<'_>>,
    prepare_namespace: &mut dyn FnMut(&Namespace) -> Result<(), StorageError>,
) -> Result<ApplyReport, StorageError> {
    let now = Instant::now();
    crate::state::with_fixed_deadline_time(now, || {
        apply_checked(
            root,
            state_dir,
            desired,
            secrets,
            &|_| Ok(()),
            true,
            Some(NodeApply {
                nqn,
                deletion,
                deadline: now + std::time::Duration::from_secs(5),
                prepare_namespace,
            }),
        )
    })
}

fn apply_checked(
    root: &Path,
    state_dir: &Path,
    desired: &NvmetConfig,
    secrets: &dyn SecretSource,
    probe_device: &dyn Fn(&Namespace) -> Result<(), StorageError>,
    authenticated: bool,
    mut node: Option<NodeApply<'_>>,
) -> Result<ApplyReport, StorageError> {
    if node.is_some() {
        desired.validate_node_exports()?;
    }
    let mut applier = Applier::new(root)?;
    applier.deadline = node.as_ref().map(|node| node.deadline);
    applier.checkpoint()?;
    let mut state = State::open(state_dir, applier.deadline)?;
    let empty_acl = empty_acl_digest();

    let desired_subsystems: BTreeMap<_, _> = desired
        .subsystems
        .iter()
        .map(|sub| (sub.nqn.as_str(), sub))
        .collect();
    let deletion = node.as_ref().and_then(|node| node.deletion.as_ref());
    if let Some(deletion) = deletion {
        if !valid_nqn(deletion.nqn)
            || deletion.disk_uid.is_nil()
            || desired_subsystems.contains_key(deletion.nqn)
            || node.as_ref().is_none_or(|node| node.nqn != deletion.nqn)
        {
            return Err(StorageError::Invalid("invalid storage deletion fence"));
        }
        if state.subsystems.iter().any(|(nqn, record)| {
            record
                .disk_uid
                .is_some_and(|uid| (nqn == deletion.nqn) != (uid == deletion.disk_uid))
        }) {
            return Err(StorageError::Invalid("disk namespace identity changed"));
        }
        if let Some(record) = state.subsystems.get(deletion.nqn) {
            let minimum = record.pending_generation.unwrap_or(record.generation);
            if deletion.generation < minimum {
                return Err(StorageError::StaleGeneration(deletion.nqn.into()));
            }
            if deletion.generation == minimum && record.acl_digest != Some(empty_acl) {
                return Err(StorageError::FencingGenerationReuse(deletion.nqn.into()));
            }
        }
    }
    if let Some(node) = &node {
        if let Some(sub) = desired_subsystems
            .get(node.nqn)
            .filter(|sub| !sub.hosts.is_empty())
        {
            let record = state
                .subsystems
                .get(node.nqn)
                .ok_or_else(|| StorageError::FenceRequired(node.nqn.into()))?;
            let accepted = record.pending_generation.unwrap_or(record.generation);
            let retry =
                sub.fence_generation == accepted && record.acl_digest == Some(acl_digest(sub));
            let from_fence =
                record.pending_generation.is_none() && record.acl_digest == Some(empty_acl);
            if !retry && !from_fence {
                return Err(StorageError::FenceRequired(node.nqn.into()));
            }
        }
    }
    let acl_digests: BTreeMap<_, _> = desired_subsystems
        .iter()
        .map(|(&nqn, subsystem)| (nqn, acl_digest(subsystem)))
        .collect();
    let desired_hosts: BTreeMap<_, _> = desired
        .subsystems
        .iter()
        .flat_map(|sub| &sub.hosts)
        .map(|host| (host.nqn.as_str(), host))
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
                    if node.as_ref().is_some_and(|node| node.nqn != nqn)
                        && !desired_subsystems.contains_key(nqn.as_str())
                    {
                        foreign.push(nqn);
                        continue;
                    }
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
        if desired_subsystems.contains_key(nqn.as_str())
            || deletion.is_some_and(|delete| delete.nqn == nqn)
        {
            return Err(StorageError::UnownedSubsystem(nqn));
        }
    }
    for (&nqn, subsystem) in &desired_subsystems {
        if let Some(record) = state.subsystems.get(nqn) {
            let minimum = record.pending_generation.unwrap_or(record.generation);
            if subsystem.fence_generation < minimum {
                return Err(StorageError::StaleGeneration(nqn.into()));
            }
            if subsystem.fence_generation == minimum
                && (matches!(record.lifecycle, Lifecycle::Retired)
                    || record.acl_digest != Some(acl_digests[nqn]))
            {
                return Err(StorageError::FencingGenerationReuse(nqn.into()));
            }
            if authenticated
                && !subsystem.hosts.is_empty()
                && (matches!(record.lifecycle, Lifecycle::Retired)
                    || record.acl_digest != Some(acl_digests[nqn]))
            {
                if record.pending_generation.is_some() || record.acl_digest != Some(empty_acl) {
                    return Err(StorageError::FenceRequired(nqn.into()));
                }
                applier.check_closed(nqn)?;
            }
        }
        for ns in subsystem
            .namespaces
            .iter()
            .filter(|ns| !ns.disk_uid.is_nil())
        {
            if state.subsystems.iter().any(|(record_nqn, record)| {
                record
                    .disk_uid
                    .is_some_and(|uid| (record_nqn == nqn) != (uid == ns.disk_uid))
            }) {
                return Err(StorageError::Invalid("disk namespace identity changed"));
            }
            if ns.enabled && !subsystem.hosts.is_empty() {
                if let Some(previous) = state.subsystems.get(nqn).and_then(|rec| rec.geometry) {
                    applier.validate_geometry_change(nqn, ns, previous, owned.contains(nqn))?;
                }
            }
        }
    }
    if let Some(deletion) = deletion {
        let nqn = deletion.nqn;
        if !owned.contains(nqn) {
            applier.check_closed(nqn)?;
            let record = state
                .subsystems
                .entry(nqn.into())
                .or_insert_with(|| SubsystemRecord::creating(deletion.generation, empty_acl));
            record.disk_uid = Some(deletion.disk_uid);
            record.pending_generation = Some(deletion.generation);
            record.acl_digest = Some(empty_acl);
            retire(record, empty_acl);
            records_changed = true;
            applier.report.fences.push(AppliedFence {
                nqn: nqn.into(),
                generation: deletion.generation,
            });
        }
    }
    for (nqn, record) in &mut state.subsystems {
        if !owned.contains(nqn)
            && !desired_subsystems.contains_key(nqn.as_str())
            && !matches!(record.lifecycle, Lifecycle::Retired | Lifecycle::Dormant)
            && !foreign.contains(nqn)
        {
            applier.check_closed(nqn)?;
            if node.is_some() && !matches!(record.lifecycle, Lifecycle::Removing { .. }) {
                record.lifecycle = Lifecycle::Dormant;
            } else {
                retire(record, empty_acl);
            }
            records_changed = true;
        }
    }
    applier.protect_hosts()?;
    let foreign_hosts = applier.foreign_hosts(&foreign)?;
    let mut staged_hosts = BTreeMap::new();
    let reset_hosts = applier.hosts_to_reset(
        &desired_hosts,
        &foreign_hosts,
        secrets,
        authenticated,
        &mut staged_hosts,
    )?;

    let mut fences = Vec::new();
    let mut revoked_links = Vec::new();
    let mut open_acls = Vec::new();
    for nqn in &owned {
        let record = state.subsystems.get_mut(nqn).unwrap();
        let wanted = desired_subsystems.get(nqn.as_str()).copied();
        let minimum_generation = record.pending_generation.unwrap_or(record.generation);
        let deletion = deletion.filter(|delete| delete.nqn == nqn);
        let generation = deletion.map_or_else(
            || wanted.map_or(minimum_generation, |sub| sub.fence_generation),
            |delete| delete.generation,
        );
        let retiring = removing.contains(nqn);
        let mut revoked = applier.revoked_hosts(nqn, wanted.filter(|_| !retiring), &reset_hosts)?;
        let attr = Path::new("subsystems")
            .join(nqn)
            .join("attr_allow_any_host");
        let open = applier.read(&attr)?.as_deref() == Some("1");
        let force_closed = wanted.is_some_and(|sub| sub.hosts.is_empty())
            && record.pending_generation.is_none()
            && generation == record.generation
            && !applier.closed(nqn)?;

        if record.pending_generation.is_some()
            || generation > record.generation
            || open
            || force_closed
            || !revoked.is_empty()
            || retiring
        {
            record.pending_generation = Some(generation);
            // Retirement invalidates the previous ACL. A newer request to
            // recreate the subsystem binds its own generation for recovery.
            if let Some(deletion) = deletion {
                record.disk_uid = Some(deletion.disk_uid);
                record.acl_digest = Some(empty_acl);
            } else if let Some(digest) = acl_digests.get(nqn.as_str()) {
                record.acl_digest = Some(*digest);
            } else if record.acl_digest != Some(empty_acl) {
                record.acl_digest = None;
            }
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
        applier.checkpoint()?;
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
    let tls_unavailable: BTreeSet<_> = desired_ports
        .iter()
        .filter_map(|(id, port)| {
            let reference = port.tls_psks.as_ref()?;
            let hosts: Vec<_> = port
                .subsystems
                .iter()
                .flat_map(|nqn| &desired_subsystems[nqn.as_str()].hosts)
                .collect();
            (!hosts.is_empty()
                && (applier.checkpoint().is_err() || !secrets.prepare_tls(reference, port, &hosts)))
            .then_some(id.as_str())
        })
        .collect();
    let ports = applier.plan_ports(
        &desired_ports,
        &owned,
        &desired_subsystems,
        &tls_unavailable,
    )?;
    for path in ports.unlinks {
        applier.unlink(&path)?;
    }
    let obsolete_namespaces =
        applier.disable_namespaces(&owned, &desired_subsystems, &fenced, &removing, &state)?;
    for path in obsolete_namespaces.into_iter().chain(ports.obsolete_ana) {
        applier.rmdir(&path)?;
    }
    for fence in &fences {
        if desired_subsystems
            .get(fence.nqn.as_str())
            .is_none_or(|sub| sub.hosts.is_empty())
        {
            applier.check_closed(&fence.nqn)?;
        }
    }
    for nqn in &removing {
        applier.rmdir(&Path::new("subsystems").join(nqn))?;
        owned.remove(nqn);
    }
    if !fences.is_empty() {
        for fence in &fences {
            let record = state.subsystems.get_mut(&fence.nqn).unwrap();
            record.generation = fence.generation;
            record.pending_generation = None;
            if removing.contains(&fence.nqn) {
                if desired_subsystems.contains_key(fence.nqn.as_str()) {
                    record.lifecycle = Lifecycle::Creating;
                } else {
                    retire(record, empty_acl);
                }
            }
        }
        applier.checkpoint()?;
        state.save()?;
        applier.report.fences.extend(fences);
    }
    applier.checkpoint()?;
    if !tls_unavailable.is_empty() {
        return Err(StorageError::Secret);
    }
    if let Some(node) = &mut node {
        for name in &reset_hosts {
            applier.rmdir(&Path::new("hosts").join(name))?;
        }
        applier.configure_hosts(
            desired_hosts.clone(),
            &foreign_hosts,
            secrets,
            authenticated,
            std::mem::take(&mut staged_hosts),
        )?;
        if let Some(sub) = desired_subsystems
            .get(node.nqn)
            .filter(|sub| !sub.hosts.is_empty())
        {
            // The ownership lock still covers the durable fence, drained links
            // and staged authentication. The mapper callback cannot run earlier.
            for ns in sub.namespaces.iter().filter(|ns| ns.enabled) {
                applier.checkpoint()?;
                (node.prepare_namespace)(ns)?;
            }
        }
    }
    for subsystem in desired_subsystems
        .values()
        .filter(|sub| !sub.hosts.is_empty())
    {
        for namespace in subsystem.namespaces.iter().filter(|ns| ns.enabled) {
            if let Err(error) = probe_device(namespace) {
                if owned.contains(&subsystem.nqn) {
                    applier.detach_fenced_ports(&[subsystem.nqn.as_str()].into())?;
                    let ns_dir = Path::new("subsystems")
                        .join(&subsystem.nqn)
                        .join("namespaces");
                    for id in applier.directories(&ns_dir)? {
                        applier.set(&ns_dir.join(id).join("enable"), "0")?;
                    }
                }
                return Err(error);
            }
        }
    }
    if node.is_none() {
        for name in reset_hosts {
            applier.rmdir(&Path::new("hosts").join(name))?;
        }
        applier.configure_hosts(
            desired_hosts,
            &foreign_hosts,
            secrets,
            authenticated,
            staged_hosts,
        )?;
    }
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
            if desired_subsystems[nqn.as_str()].hosts.is_empty() {
                continue;
            }
            applier.link(&Path::new("subsystems").join(nqn), &links.join(nqn))?;
        }
    }
    Ok(applier.report)
}

/// Confirms that an exact, completed empty-ACL generation still agrees
/// with configfs. The same state lock excludes concurrent reconciles.
pub fn verify_fence(
    root: &Path,
    state_dir: &Path,
    nqn: &str,
    generation: u64,
) -> Result<AppliedFence, StorageError> {
    verify_fence_until(root, state_dir, nqn, generation, None)
}

pub fn verify_fence_until(
    root: &Path,
    state_dir: &Path,
    nqn: &str,
    generation: u64,
    deadline: Option<Instant>,
) -> Result<AppliedFence, StorageError> {
    if !valid_nqn(nqn) {
        return Err(StorageError::Invalid("invalid subsystem NQN"));
    }
    let applier = Applier::new(root)?;
    let state = State::open(state_dir, deadline)?;
    let record = state
        .subsystems
        .get(nqn)
        .filter(|record| {
            record.generation == generation
                && record.pending_generation.is_none()
                && record.acl_digest == Some(empty_acl_digest())
        })
        .ok_or(StorageError::UnverifiedFence)?;
    if let Some(meta) = applier.subsystem_metadata_if_present(nqn)? {
        if !matches!(record.lifecycle, Lifecycle::Owned { .. }) || !record.lifecycle.owns(&meta) {
            return Err(StorageError::UnverifiedFence);
        }
    }
    applier.check_closed(nqn)?;
    time_left(deadline)?;
    Ok(AppliedFence {
        nqn: nqn.into(),
        generation,
    })
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NamespaceEvidence {
    pub disk_uid: uuid::Uuid,
    pub nsid: u32,
    pub geometry: Geometry,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExportEvidence {
    pub allowed_hosts: Vec<String>,
    pub namespace: NamespaceEvidence,
}

/// Verifies the durable generation and live access gate for a single export.
pub fn verify_export(
    root: &Path,
    state_dir: &Path,
    desired: &NvmetConfig,
    nqn: &str,
    secrets: &dyn SecretSource,
) -> Result<ExportEvidence, StorageError> {
    verify_export_until(root, state_dir, desired, nqn, secrets, None)
}

pub fn verify_export_until(
    root: &Path,
    state_dir: &Path,
    desired: &NvmetConfig,
    nqn: &str,
    secrets: &dyn SecretSource,
    deadline: Option<Instant>,
) -> Result<ExportEvidence, StorageError> {
    desired.validate()?;
    let subsystem = desired
        .subsystems
        .iter()
        .find(|sub| sub.nqn == nqn && !sub.hosts.is_empty())
        .ok_or(StorageError::Invalid("authorized export is absent"))?;
    let applier = Applier::new(root)?;
    let state = State::open(state_dir, deadline)?;
    let metadata = applier.subsystem_metadata(nqn)?;
    let valid = state.subsystems.get(nqn).is_some_and(|record| {
        matches!(record.lifecycle, Lifecycle::Owned { .. })
            && record.lifecycle.owns(&metadata)
            && record.pending_generation.is_none()
            && record.generation == subsystem.fence_generation
            && record.acl_digest == Some(acl_digest(subsystem))
    });
    let verified = || StorageError::Invalid("live nvmet export is unverified");
    let dir = Path::new("subsystems").join(nqn);
    if !valid || applier.read(&dir.join("attr_allow_any_host"))?.as_deref() != Some("0") {
        return Err(verified());
    }

    let host_dir = dir.join("allowed_hosts");
    let links = applier.links(&host_dir)?;
    if links.len() != subsystem.hosts.len() {
        return Err(verified());
    }
    for host in &subsystem.hosts {
        if !links.iter().any(|(name, target)| {
            name == &host.nqn
                && applier.link_name(&host_dir, target, "hosts").as_deref() == Some(name)
        }) {
            return Err(verified());
        }
        for (attribute, secret) in host_keys(host, secrets, true)? {
            let path = Path::new("hosts").join(&host.nqn).join(attribute);
            if applier.read(&path)?.map(Zeroizing::new) != secret {
                return Err(verified());
            }
        }
    }

    let namespace_dir = dir.join("namespaces");
    if applier.directories(&namespace_dir)?.len() != subsystem.namespaces.len() {
        return Err(verified());
    }
    let ns = subsystem
        .namespaces
        .first()
        .filter(|ns| ns.enabled)
        .ok_or_else(verified)?;
    let geometry = verify_device(ns, deadline)?;
    let path = namespace_dir.join(ns.nsid.to_string());
    let disk_uid = applier
        .read(&path.join("device_uuid"))?
        .and_then(|value| value.parse().ok())
        .ok_or_else(verified)?;
    if applier.read(&path.join("enable"))?.as_deref() != Some("1")
        || disk_uid != ns.disk_uid
        || applier.read(&path.join("device_path"))?.as_deref() != ns.device_path.to_str()
        || applier.read(&path.join("ana_grpid"))?.as_deref() != Some(&ns.ana_group.to_string())
    {
        return Err(verified());
    }
    let mut actual_links: BTreeSet<_> = applier.port_links(nqn)?.into_iter().collect();
    for port in desired
        .ports
        .iter()
        .filter(|port| port.subsystems.iter().any(|name| name == nqn))
    {
        let path = Path::new("ports").join(port.id.to_string());
        let dirs = path.join("subsystems");
        if !actual_links.remove(&dirs.join(nqn))
            || !applier.links(&dirs)?.iter().any(|(name, target)| {
                name == nqn
                    && applier.link_name(&dirs, target, "subsystems").as_deref() == Some(nqn)
            })
        {
            return Err(verified());
        }
        for (attribute, expected) in port.address_attrs() {
            if applier.read(&path.join(attribute))?.as_deref() != Some(&expected) {
                return Err(verified());
            }
        }
        if !applier
            .port_security(&path)?
            .matches(port.tls_psks.is_some())
        {
            return Err(verified());
        }
        for ns in &subsystem.namespaces {
            let ana = path
                .join("ana_groups")
                .join(ns.ana_group.to_string())
                .join("ana_state");
            if applier.read(&ana)?.as_deref() != Some(port.ana_groups[&ns.ana_group].as_str()) {
                return Err(verified());
            }
        }
    }
    if !actual_links.is_empty() {
        return Err(verified());
    }
    time_left(deadline)?;
    Ok(ExportEvidence {
        allowed_hosts: links.into_keys().collect(),
        namespace: NamespaceEvidence {
            disk_uid,
            nsid: ns.nsid,
            geometry,
        },
    })
}

fn empty_acl_digest() -> AclDigest {
    Sha256::digest([]).into()
}

fn retire(record: &mut SubsystemRecord, empty_acl: AclDigest) {
    let completed_empty = record.acl_digest == Some(empty_acl);
    record.lifecycle = Lifecycle::Retired;
    record.generation = record
        .pending_generation
        .take()
        .unwrap_or(record.generation);
    record.acl_digest = completed_empty.then_some(empty_acl);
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
    deadline: Option<Instant>,
}

impl Applier<'_> {
    fn new(root: &Path) -> Result<Self, StorageError> {
        let root = io_at("resolve root", root, root.canonicalize())?;
        if !root.is_dir() {
            return Err(StorageError::Invalid("nvmet root must be a directory"));
        }
        Ok(Self {
            root,
            fs: &RealConfigFs,
            report: ApplyReport::default(),
            deadline: None,
        })
    }

    fn checkpoint(&self) -> Result<(), StorageError> {
        time_left(self.deadline).map(|_| ())
    }

    fn subsystem_metadata_if_present(
        &self,
        nqn: &str,
    ) -> Result<Option<fs::Metadata>, StorageError> {
        let path = Path::new("subsystems").join(nqn);
        match fs::symlink_metadata(self.root.join(&path)) {
            Ok(meta) => Ok(Some(meta)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => io_at("inspect subsystem", &path, Err(error)),
        }
    }

    fn check_closed(&self, nqn: &str) -> Result<(), StorageError> {
        if !self.closed(nqn)? {
            return Err(StorageError::UnverifiedFence);
        }
        Ok(())
    }

    fn closed(&self, nqn: &str) -> Result<bool, StorageError> {
        let dir = Path::new("subsystems").join(nqn);
        if self.subsystem_metadata_if_present(nqn)?.is_some()
            && (self.read(&dir.join("attr_allow_any_host"))?.as_deref() != Some("0")
                || !self.links(&dir.join("allowed_hosts"))?.is_empty())
        {
            return Ok(false);
        }
        if !self.port_links(nqn)?.is_empty() {
            return Ok(false);
        }
        let namespaces = dir.join("namespaces");
        for ns in self.directories(&namespaces)? {
            if self.read(&namespaces.join(ns).join("enable"))?.as_deref() != Some("0") {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn port_links(&self, nqn: &str) -> Result<Vec<PathBuf>, StorageError> {
        let mut links = Vec::new();
        for id in self.directories(Path::new("ports"))? {
            let dir = Path::new("ports").join(id).join("subsystems");
            for (name, target) in self.links(&dir)? {
                if name == nqn
                    || self.link_name(&dir, &target, "subsystems").as_deref() == Some(nqn)
                {
                    links.push(dir.join(name));
                }
            }
        }
        Ok(links)
    }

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
        desired_hosts: &BTreeMap<&'a str, &HostNqn>,
        foreign_hosts: &BTreeSet<String>,
        secrets: &dyn SecretSource,
        authenticated: bool,
        staged: &mut BTreeMap<&'a str, Result<HostKeys, StorageError>>,
    ) -> Result<BTreeSet<&'a str>, StorageError> {
        let mut reset_hosts = BTreeSet::new();
        let existing: BTreeSet<_> = self.directories(Path::new("hosts"))?.into_iter().collect();
        for (&name, host) in desired_hosts {
            if !existing.contains(name) {
                continue;
            }
            let dir = Path::new("hosts").join(name);
            let reset = if authenticated {
                let keys = host_keys(host, secrets, true);
                let changed = match &keys {
                    Ok(keys) => !self.host_keys_match(&dir, keys)?,
                    Err(_) => true,
                };
                staged.insert(name, keys);
                changed
            } else {
                host.dhchap_key.is_none()
                    && self
                        .read(&dir.join("dhchap_key"))?
                        .is_some_and(|key| !key.is_empty() && key != "(null)")
            };
            if reset {
                if foreign_hosts.contains(name) {
                    return Err(StorageError::Shared(dir));
                }
                reset_hosts.insert(name);
            }
        }
        Ok(reset_hosts)
    }

    fn host_keys_match(&self, dir: &Path, keys: &HostKeys) -> Result<bool, StorageError> {
        for (name, key) in keys
            .iter()
            .filter_map(|(name, key)| Some((name, key.as_ref()?)))
        {
            if self.read(&dir.join(name))?.as_deref() != Some(key) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn plan_ports(
        &self,
        desired_ports: &BTreeMap<String, &Port>,
        owned: &BTreeSet<String>,
        subsystems: &BTreeMap<&str, &Subsystem>,
        tls_unavailable: &BTreeSet<&str>,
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
                let security = self.port_security(&dir)?;
                address_changed |= !security.matches(port.tls_psks.is_some());
                if tls_unavailable.contains(id.as_str()) {
                    address_changed = true;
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
                        || subsystems
                            .get(nqn.as_str())
                            .is_none_or(|sub| sub.hosts.is_empty())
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
        for nqn in fenced {
            for link in self.port_links(nqn)? {
                self.unlink(&link)?;
            }
        }
        Ok(())
    }

    fn validate_geometry_change(
        &self,
        nqn: &str,
        ns: &Namespace,
        previous: Geometry,
        owned: bool,
    ) -> Result<(), StorageError> {
        if ns.geometry.size_bytes < previous.size_bytes {
            return Err(StorageError::Invalid("NVMe namespace size cannot shrink"));
        }
        if ns.geometry.logical_block_size != previous.logical_block_size && owned {
            let enable = Path::new("subsystems")
                .join(nqn)
                .join("namespaces")
                .join(ns.nsid.to_string())
                .join("enable");
            if self.read(&enable)?.as_deref() == Some("1") {
                return Err(StorageError::Invalid(
                    "disable the NVMe namespace before changing its logical block size",
                ));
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
        state: &State,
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
                        Some(ns)
                            if ns.enabled && subsystem.is_some_and(|sub| !sub.hosts.is_empty()) =>
                        {
                            self.read(&path.join("device_path"))?.as_deref()
                                != ns.device_path.to_str()
                                || (!ns.disk_uid.is_nil()
                                    && (state.subsystems[nqn].geometry.is_none()
                                        || self.read(&path.join("device_uuid"))?.as_deref()
                                            != Some(&ns.disk_uid.to_string())))
                        }
                        _ => true,
                    };
                if disable && self.read(&path.join("enable"))?.as_deref() == Some("1") {
                    let enable = path.join("enable");
                    self.write(&enable, "0")?;
                    if self.read(&enable)?.as_deref() != Some("0") {
                        return Err(StorageError::Invalid("NVMe namespace did not disable"));
                    }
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
        desired_hosts: BTreeMap<&str, &HostNqn>,
        foreign_hosts: &BTreeSet<String>,
        secrets: &dyn SecretSource,
        authenticated: bool,
        mut staged: BTreeMap<&str, Result<HostKeys, StorageError>>,
    ) -> Result<(), StorageError> {
        for (name, host) in desired_hosts {
            let dir = Path::new("hosts").join(name);
            self.mkdir(&dir)?;
            let keys = staged
                .remove(name)
                .unwrap_or_else(|| host_keys(host, secrets, authenticated))?;
            for (name_attr, secret) in keys {
                let Some(secret) = secret else { continue };
                let attr = dir.join(name_attr);
                if foreign_hosts.contains(name) {
                    if self.read(&attr)?.map(Zeroizing::new).as_ref() != Some(&secret) {
                        return Err(StorageError::Shared(attr));
                    }
                    continue;
                }
                self.checkpoint()?;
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
                if authenticated && self.read(&attr)?.map(Zeroizing::new).as_ref() != Some(&secret)
                {
                    return Err(StorageError::Secret);
                }
            }
        }
        Ok(())
    }

    fn protect_hosts(&mut self) -> Result<(), StorageError> {
        self.checkpoint()?;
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

    fn port_security(&self, dir: &Path) -> Result<PortSecurity, StorageError> {
        Ok(PortSecurity {
            tsas: self.read(&dir.join("addr_tsas"))?,
            treq: self.read(&dir.join("addr_treq"))?,
        })
    }

    fn configure_port_security(&mut self, dir: &Path, required: bool) -> Result<(), StorageError> {
        if self.port_security(dir)?.matches(required) {
            return Ok(());
        }
        self.set(
            &dir.join("addr_tsas"),
            if required { "tls1.3" } else { "none" },
        )?;
        self.set(
            &dir.join("addr_treq"),
            if required { "required" } else { "not required" },
        )?;
        if !self.port_security(dir)?.matches(required) {
            return Err(StorageError::Invalid(
                "kernel port did not accept the requested TLS policy",
            ));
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
            self.configure_port_security(&dir, port.tls_psks.is_some())?;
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
        let identity = subsystem
            .namespaces
            .first()
            .filter(|ns| !ns.disk_uid.is_nil());
        let record = state
            .subsystems
            .entry(subsystem.nqn.clone())
            .or_insert_with(|| SubsystemRecord::creating(subsystem.fence_generation, acl_digest));
        if !already_owned {
            record.lifecycle = Lifecycle::Creating;
            record.generation = subsystem.fence_generation;
            record.pending_generation = None;
            record.acl_digest = Some(acl_digest);
        }
        let identity_changed = identity.is_some() && record.disk_uid.is_none();
        if let Some(ns) = identity {
            record.disk_uid = Some(ns.disk_uid);
        }
        if !already_owned || identity_changed {
            self.checkpoint()?;
            state.save()?;
        }
        if !already_owned {
            if !self.mkdir(&dir)? {
                return Err(StorageError::UnownedSubsystem(subsystem.nqn.clone()));
            }
            let meta = self.subsystem_metadata(&subsystem.nqn)?;
            state.subsystems.get_mut(&subsystem.nqn).unwrap().lifecycle = Lifecycle::owned(&meta);
            self.checkpoint()?;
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
            self.configure_namespace(&namespaces.join(ns.nsid.to_string()), ns, subsystem, state)?;
        }
        Ok(())
    }

    fn configure_namespace(
        &mut self,
        dir: &Path,
        ns: &Namespace,
        subsystem: &Subsystem,
        state: &mut State,
    ) -> Result<(), StorageError> {
        self.mkdir(dir)?;
        // The validated model guarantees a UTF-8 path.
        self.set(&dir.join("device_path"), ns.device_path.to_str().unwrap())?;
        self.set(&dir.join("ana_grpid"), &ns.ana_group.to_string())?;
        if !ns.disk_uid.is_nil() {
            self.set(&dir.join("device_uuid"), &ns.disk_uid.to_string())?;
        }
        let enable = dir.join("enable");
        if !ns.enabled || subsystem.hosts.is_empty() {
            return self.set(&enable, "0");
        }

        let was_enabled = self.read(&enable)?.as_deref() == Some("1");
        let geometry_changed =
            !ns.disk_uid.is_nil() && state.subsystems[&subsystem.nqn].geometry != Some(ns.geometry);
        if geometry_changed {
            if was_enabled {
                // The preflight permits only growth with the same block format.
                self.write(&dir.join("revalidate_size"), "1")?;
            }
            // Persist the verified geometry before enabling an offline namespace
            // so a retry can identify the live block format.
            state.subsystems.get_mut(&subsystem.nqn).unwrap().geometry = Some(ns.geometry);
            self.checkpoint()?;
            state.save()?;
        }
        self.set(&enable, "1")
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
        self.checkpoint()?;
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
        self.checkpoint()?;
        #[cfg(test)]
        io_at("write attribute", path, failpoints::check("write", path))?;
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
        self.checkpoint()?;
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
        self.checkpoint()?;
        #[cfg(test)]
        io_at("remove link", path, failpoints::check("unlink", path))?;
        io_at("remove link", path, self.fs.unlink(&self.root.join(path)))?;
        self.report
            .operations
            .push(ApplyOperation::Unlink(path.into()));
        Ok(())
    }

    fn rmdir(&mut self, path: &Path) -> Result<(), StorageError> {
        self.checkpoint()?;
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

type HostKeys = [(&'static str, Option<Zeroizing<String>>); 2];

fn host_keys(
    host: &HostNqn,
    secrets: &dyn SecretSource,
    authenticated: bool,
) -> Result<HostKeys, StorageError> {
    let resolve = |reference: Option<&SecretRef>| {
        reference
            .map(|reference| {
                let value = Zeroizing::new(secrets.resolve(reference).ok_or(StorageError::Secret)?);
                if value.is_empty()
                    || value
                        .chars()
                        .any(|ch| ch.is_whitespace() || ch.is_control())
                    || (authenticated && !valid_dhchap_value(&value))
                {
                    return Err(StorageError::Secret);
                }
                Ok(value)
            })
            .transpose()
    };
    let initiator = resolve(host.dhchap_key.as_ref())?;
    let controller = resolve(host.dhchap_ctrl_key.as_ref())?;
    if authenticated && (initiator.is_none() || controller.is_none() || initiator == controller) {
        return Err(StorageError::Secret);
    }
    Ok([("dhchap_key", initiator), ("dhchap_ctrl_key", controller)])
}

struct PortSecurity {
    tsas: Option<String>,
    treq: Option<String>,
}

impl PortSecurity {
    fn matches(&self, required: bool) -> bool {
        if required {
            self.tsas.as_deref() == Some("tls1.3") && self.treq.as_deref() == Some("required")
        } else {
            matches!(self.tsas.as_deref(), None | Some("none"))
                && matches!(
                    self.treq.as_deref(),
                    None | Some("not specified" | "not required")
                )
        }
    }
}

fn verify_device(ns: &Namespace, deadline: Option<Instant>) -> Result<Geometry, StorageError> {
    let path = &ns.device_path;
    let meta = io_at("inspect namespace block device", path, fs::metadata(path))?;
    if !meta.file_type().is_block_device() {
        return Err(StorageError::Invalid(
            "namespace backing must be a block device",
        ));
    }
    let device = Path::new("/sys/dev/block").join(format!(
        "{}:{}",
        libc::major(meta.rdev()),
        libc::minor(meta.rdev())
    ));
    let size = read_block_value(&device.join("size"))?.checked_mul(512);
    let block = read_block_value(&device.join("queue/logical_block_size"))?;
    if size != Some(ns.geometry.size_bytes) || block != u64::from(ns.geometry.logical_block_size) {
        return Err(StorageError::Invalid(
            "namespace backing geometry differs from the assigned geometry",
        ));
    }
    if ns.backing == NamespaceBacking::Passive {
        let mut command = if let Some(budget) = time_left(deadline)? {
            let mut command = Command::new("timeout");
            let budget = format!("{}.{:09}", budget.as_secs(), budget.subsec_nanos());
            command.args(["--signal=KILL", "--", &budget, "dmsetup"]);
            command
        } else {
            Command::new("dmsetup")
        };
        let result = io_at(
            "inspect passive mapping",
            path,
            command
                .args([
                    "table",
                    "-j",
                    &libc::major(meta.rdev()).to_string(),
                    "-m",
                    &libc::minor(meta.rdev()).to_string(),
                ])
                .output(),
        )?;
        time_left(deadline)?;
        let expected = format!("0 {} error", ns.geometry.size_bytes / 512);
        if !result.status.success()
            || !std::str::from_utf8(&result.stdout).is_ok_and(|table| table.trim() == expected)
        {
            return Err(StorageError::Invalid(
                "passive namespace requires a full-size device-mapper error table",
            ));
        }
    }
    Ok(Geometry {
        size_bytes: size.ok_or(StorageError::Invalid("invalid block size"))?,
        logical_block_size: u32::try_from(block)
            .map_err(|_| StorageError::Invalid("invalid logical block size"))?,
    })
}

fn time_left(deadline: Option<Instant>) -> Result<Option<std::time::Duration>, StorageError> {
    deadline
        .map(|deadline| {
            #[cfg(test)]
            let now = crate::state::deadline_now();
            #[cfg(not(test))]
            let now = Instant::now();
            deadline
                .checked_duration_since(now)
                .filter(|d| !d.is_zero())
                .ok_or(StorageError::Deadline)
        })
        .transpose()
}

fn read_block_value(path: &Path) -> Result<u64, StorageError> {
    let value = io_at("read block geometry", path, fs::read_to_string(path))?;
    value
        .trim()
        .parse()
        .map_err(|_| StorageError::Invalid("invalid block device geometry"))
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

#[cfg(test)]
pub(crate) mod failpoints {
    use std::{
        cell::RefCell,
        io,
        path::{Path, PathBuf},
    };

    struct Fault {
        operation: &'static str,
        path: PathBuf,
        skip: usize,
    }

    thread_local! {
        static NEXT: RefCell<Option<Fault>> = const { RefCell::new(None) };
    }

    pub(crate) fn fail(operation: &'static str, path: impl Into<PathBuf>, skip: usize) {
        NEXT.set(Some(Fault {
            operation,
            path: path.into(),
            skip,
        }));
    }

    pub(crate) fn check(operation: &str, path: &Path) -> io::Result<()> {
        NEXT.with_borrow_mut(|next| {
            if let Some(fault) = next
                .as_mut()
                .filter(|fault| fault.operation == operation && fault.path == path)
            {
                if fault.skip == 0 {
                    *next = None;
                    return Err(io::Error::other("injected interruption"));
                }
                fault.skip -= 1;
            }
            Ok(())
        })
    }
}
