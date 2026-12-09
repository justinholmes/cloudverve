//! Authenticated DRBD configuration and kernel observations.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    net::{IpAddr, SocketAddr},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::Arc,
};

use aws_lc_rs::{hmac, rand};
use cv_storage::{
    fabric::{CommandBinding, DrbdObservation, DrbdPeerObservation, StorageFailure},
    model::{DiskUid, NodeBoot},
    StorageRepo,
};
use cv_storage_model::{
    drbd::ResolvedDrbd, DrbdNode, DrbdPeer, DrbdResource, DrbdRole, StorageError,
};
use rustix::fs::{memfd_create, MemfdFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tonic::Status;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{
    before_mutation, bounded_command, check_exit, drbd_netlink, host_command, load_json,
    lvm::ThinVolumes, persist_json,
};

mod kernel;

/// Confirms the storage network is isolated from guests and admits only the
/// assigned per-resource peer endpoints. Implementations inspect live policy.
pub trait StorageNetwork: Send + Sync {
    #[allow(clippy::result_large_err)]
    fn verify_drbd(&self, local: SocketAddr, peers: &[SocketAddr]) -> Result<(), Status>;

    #[allow(clippy::result_large_err)]
    fn verify_nvmet(&self, local: SocketAddr) -> Result<(), Status>;
}

pub struct AssignedDrbdHost {
    pub node_id: String,
    pub storage_address: IpAddr,
    pub storage: bool,
    pub diskless_compute: bool,
}

/// A single local link in an authorized DRBD resource.
pub struct DrbdRelease<'a> {
    pub binding: &'a CommandBinding,
    pub resource: &'a DrbdResource,
    pub local: u8,
    pub peer: &'a DrbdPeer,
}

pub trait DrbdCredentials: Send + Sync {
    #[allow(clippy::result_large_err)]
    fn release(&self, request: DrbdRelease<'_>) -> Result<Zeroizing<String>, Status>;
}

pub struct SecretsDrbdCredentials {
    pub repo: Arc<StorageRepo>,
    pub secrets: cv_secrets::Secrets,
    pub caller: cv_iam::Principal,
    pub local: NodeBoot,
    pub runtime: tokio::runtime::Handle,
}

impl DrbdCredentials for SecretsDrbdCredentials {
    fn release(&self, request: DrbdRelease<'_>) -> Result<Zeroizing<String>, Status> {
        if request.binding.recipient != self.local
            || super::access::boot_id()? != self.local.boot_id
        {
            return Err(membership_denied());
        }
        let unavailable = || StorageFailure::DrbdCredentialUnavailable.status();
        let operation = async {
            self.repo
                .authorize_drbd_peer(
                    request.binding,
                    request.resource,
                    request.local,
                    request.peer,
                )
                .await
                .map_err(|_| membership_denied())?;
            let pin = request.peer.credential;
            let bytes = self
                .secrets
                .access_pinned(&self.caller, pin.id, pin.version)
                .await
                .map_err(|_| unavailable())?
                .into_bytes()
                .map_err(|_| unavailable())?;
            let secret = std::str::from_utf8(&bytes).map_err(|_| unavailable())?;
            Ok(Zeroizing::new(secret.to_owned()))
        };
        self.runtime.block_on(async {
            match super::sync_deadline() {
                Some(deadline) => tokio::time::timeout_at(deadline.into(), operation)
                    .await
                    .map_err(|_| unavailable())?,
                None => operation.await,
            }
        })
    }
}

fn membership_denied() -> Status {
    Status::permission_denied("DRBD credential is outside this disk, node or boot assignment")
}

struct ResolveError(Status);

impl From<StorageError> for ResolveError {
    fn from(error: StorageError) -> Self {
        let message = match error {
            StorageError::Invalid(reason) => reason,
            _ => "invalid DRBD resource or peer credential",
        };
        Self(Status::invalid_argument(message))
    }
}

#[derive(Deserialize, Serialize)]
struct Configured {
    boot: Uuid,
    topology: [u8; 32],
    #[serde(default)]
    keyed_credentials: BTreeMap<u8, CredentialFingerprint>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(untagged)]
pub enum CredentialFingerprint {
    Keyed { key_id: [u8; 32], digest: [u8; 32] },
    // Keep older records readable so their fences still apply, but do not
    // use these fingerprints to prove credential rotation.
    Legacy([u8; 32]),
}

impl CredentialFingerprint {
    pub(super) fn key_id(self) -> Option<[u8; 32]> {
        match self {
            Self::Keyed { key_id, .. } => Some(key_id),
            Self::Legacy(_) => None,
        }
    }
}

struct FingerprintKey {
    key: hmac::Key,
    id: [u8; 32],
}

impl FingerprintKey {
    fn sign(&self, credential: &str) -> CredentialFingerprint {
        CredentialFingerprint::Keyed {
            key_id: self.id,
            digest: credential_hmac(&self.key, credential.as_bytes()),
        }
    }
}

fn credential_hmac(key: &hmac::Key, bytes: &[u8]) -> [u8; 32] {
    hmac::sign(key, bytes)
        .as_ref()
        .try_into()
        .expect("SHA-256 HMAC is 32 bytes")
}

pub struct Drbd {
    hostname: String,
    assignments: BTreeMap<String, AssignedDrbdHost>,
    pub(super) state_dir: PathBuf,
    network: Arc<dyn StorageNetwork>,
    credentials: Arc<dyn DrbdCredentials>,
    #[cfg(test)]
    pub(super) kernel_version_fixture: Option<PathBuf>,
}

#[allow(clippy::result_large_err)]
impl Drbd {
    pub fn new(
        state_dir: PathBuf,
        assignments: BTreeMap<String, AssignedDrbdHost>,
        network: Arc<dyn StorageNetwork>,
        credentials: Arc<dyn DrbdCredentials>,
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
            credentials,
            #[cfg(test)]
            kernel_version_fixture: None,
        })
    }

    pub fn name(uid: DiskUid) -> String {
        format!("cv-{}", uid.simple())
    }

    pub fn validate(&self, resource: &DrbdResource) -> Result<(), Status> {
        self.validate_environment(resource)?;
        let local = self.local(resource)?.node_id;
        let resolved = resource
            .resolve(Some(local), |peer| {
                Ok::<_, ResolveError>(Zeroizing::new(format!(
                    "cv-validation-{}-{}",
                    peer.node_ids[0], peer.node_ids[1]
                )))
            })
            .map_err(|error| error.0)?;
        Self::validate_up(&resource.name, local, &resolved)
    }

    fn validate_up(name: &str, local_id: u8, resolved: &ResolvedDrbd<'_>) -> Result<(), Status> {
        let output = Self::adm(name, resolved, &["-d", "up"])?;
        plan(name, local_id, resolved, &output)?;
        Ok(())
    }

    fn validate_environment(&self, resource: &DrbdResource) -> Result<(), Status> {
        self.validate_endpoints(resource)?;
        let local = self.local(resource)?;
        let version_path = Path::new("/sys/module/drbd/version");
        #[cfg(test)]
        let version_path = self
            .kernel_version_fixture
            .as_deref()
            .unwrap_or(version_path);
        let version = fs::read_to_string(version_path)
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
        self.network.verify_drbd(local.address, &peers)
    }

    fn validate_endpoints(&self, resource: &DrbdResource) -> Result<(), Status> {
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
        Ok(())
    }

    fn resolve<'a>(
        &self,
        resource: &'a DrbdResource,
        binding: &CommandBinding,
    ) -> Result<ResolvedDrbd<'a>, Status> {
        self.owned(resource, binding.disk_uid)?;
        self.validate_endpoints(resource)?;
        let local = self.local(resource)?.node_id;
        if self.assignments[&self.hostname].node_id != binding.recipient.node_id
            || super::access::boot_id()? != binding.recipient.boot_id
        {
            return Err(membership_denied());
        }
        resource
            .resolve(Some(local), |peer| {
                self.credentials
                    .release(DrbdRelease {
                        binding,
                        resource,
                        local,
                        peer,
                    })
                    .map_err(ResolveError)
            })
            .map_err(|error| error.0)
    }

    pub fn local<'a>(&self, resource: &'a DrbdResource) -> Result<&'a DrbdNode, Status> {
        resource
            .nodes
            .iter()
            .find(|node| node.host == self.hostname)
            .ok_or_else(|| Status::permission_denied("DRBD candidate does not select this host"))
    }

    pub(super) fn assigned_node(&self, node: &DrbdNode, identity: &NodeBoot) -> bool {
        self.assignments.get(&node.host).is_some_and(|assignment| {
            assignment.node_id == identity.node_id
                && assignment.storage_address == node.address.ip()
        })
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
            .validate_layout()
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
        self.inspect_inner(resource, uid, false)
    }

    fn inspect_inner(
        &self,
        resource: &DrbdResource,
        uid: DiskUid,
        allow_missing_minor: bool,
    ) -> Result<Option<DrbdObservation>, Status> {
        self.owned(resource, uid)?;
        let output = setup(
            &["events2", "--now", "--full", "all"],
            "could not inspect DRBD state",
        )?;
        let text = std::str::from_utf8(&output.stdout).map_err(|_| invalid_observation())?;
        let Some(mut observation) = parse_status(text, resource, allow_missing_minor)? else {
            return Ok(None);
        };
        observation.local_node_id = Some(self.local(resource)?.node_id);
        if observation.local_disk_state != "Diskless" {
            for peer in &mut observation.peers {
                if !peer.connected {
                    continue;
                }
                let id = peer.node_id.to_string();
                let output = setup(
                    &["get-gi", &resource.name, &id, "0"],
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
        let topology = Self::topology_digest(resource)?;
        Ok((self
            .configuration(resource, uid)?
            .is_some_and(|record| record.topology == topology)
            && self.has_peer_set(resource, &status)?
            && self
                .live_configuration(resource, uid, &BTreeSet::new(), None)?
                .is_some())
        .then_some(status))
    }

    pub(super) fn has_peer_set(
        &self,
        resource: &DrbdResource,
        status: &DrbdObservation,
    ) -> Result<bool, Status> {
        let local = self.local(resource)?.node_id;
        let expected: BTreeSet<_> = resource
            .nodes
            .iter()
            .map(|node| node.node_id)
            .filter(|id| *id != local)
            .collect();
        let actual: BTreeSet<_> = status.peers.iter().map(|peer| peer.node_id).collect();
        Ok(actual == expected && actual.len() == status.peers.len())
    }

    fn configuration_path(&self, uid: DiskUid) -> PathBuf {
        self.state_dir.join(format!("drbd-configured-{uid}.json"))
    }

    pub(super) fn topology_digest(resource: &DrbdResource) -> Result<[u8; 32], Status> {
        Ok(Sha256::digest(cv_storage::fabric::encode(resource)?).into())
    }

    pub(super) fn fence_topology_digest(resource: &DrbdResource) -> Result<[u8; 32], Status> {
        let mut layout = resource.clone();
        layout.peers.clear();
        Self::topology_digest(&layout)
    }

    fn configuration(
        &self,
        resource: &DrbdResource,
        uid: DiskUid,
    ) -> Result<Option<Configured>, Status> {
        self.owned(resource, uid)?;
        let boot = super::access::boot_id()?;
        // The owned resource name is derived from this disk UID. Its installed
        // fingerprints are independent of the pins in a candidate command.
        Ok(load_json::<Configured>(&self.configuration_path(uid))?
            .filter(|record| record.boot == boot))
    }

    pub(super) fn live_peer_credential(
        &self,
        resource: &DrbdResource,
        uid: DiskUid,
        peer: u8,
        absent: &BTreeSet<u8>,
    ) -> Result<CredentialFingerprint, Status> {
        self.live_configuration(resource, uid, absent, Some(peer))?
            .ok_or_else(invalid_observation)?
            .fingerprint
            .ok_or_else(|| StorageFailure::DrbdFingerprintUnavailable.status())
    }

    pub(super) fn candidate_peer_credentials(
        &self,
        resource: &DrbdResource,
        binding: &CommandBinding,
        peer: u8,
    ) -> Result<BTreeSet<CredentialFingerprint>, Status> {
        let resolved = self.resolve(resource, binding)?;
        let key = self.fingerprint_key(true)?;
        Ok(resolved
            .peer_secrets()
            .filter(|(pair, _)| pair.contains(&peer))
            .map(|(_, value)| key.sign(value))
            .collect())
    }

    fn record_configuration(
        &self,
        resource: &DrbdResource,
        binding: &CommandBinding,
        resolved: &ResolvedDrbd<'_>,
    ) -> Result<(), Status> {
        let local = self.local(resource)?.node_id;
        let key = self.fingerprint_key(true)?;
        let keyed_credentials = resolved
            .peer_secrets()
            .map(|([left, right], value)| {
                (if left == local { right } else { left }, key.sign(value))
            })
            .collect();
        persist_json(
            &self.configuration_path(binding.disk_uid),
            &Configured {
                boot: binding.recipient.boot_id,
                topology: Self::topology_digest(resource)?,
                keyed_credentials,
            },
        )
    }

    fn fingerprint_key(&self, create: bool) -> Result<FingerprintKey, Status> {
        let path = self.state_dir.join("drbd-fingerprint.key");
        let unavailable = || StorageFailure::DrbdFingerprintUnavailable.status();
        let read = || {
            fs::OpenOptions::new()
                .read(true)
                .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
                .open(&path)
        };
        let file = match read() {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && create => {
                before_mutation()?;
                let mut key = Zeroizing::new([0; 32]);
                rand::fill(key.as_mut()).map_err(|_| unavailable())?;
                let mut staged = tempfile::Builder::new()
                    .permissions(fs::Permissions::from_mode(0o600))
                    .tempfile_in(&self.state_dir)
                    .map_err(|_| unavailable())?;
                staged.write_all(key.as_ref()).map_err(|_| unavailable())?;
                staged.as_file().sync_all().map_err(|_| unavailable())?;
                before_mutation()?;
                match staged.persist_noclobber(&path) {
                    Ok(_) => File::open(&self.state_dir)
                        .and_then(|dir| dir.sync_all())
                        .map_err(|_| unavailable())?,
                    Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(_) => return Err(unavailable()),
                }
                read().map_err(|_| unavailable())?
            }
            Err(_) => return Err(unavailable()),
        };
        let metadata = file.metadata().map_err(|_| unavailable())?;
        if !metadata.is_file()
            || metadata.mode() & 0o777 != 0o600
            || (!cfg!(test) && metadata.uid() != 0)
            || metadata.len() != 32
        {
            return Err(unavailable());
        }
        let mut key = Zeroizing::new([0; 32]);
        (&file)
            .read_exact(key.as_mut())
            .map_err(|_| unavailable())?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, key.as_ref());
        let id = credential_hmac(&key, b"cloudverve/drbd-fingerprint-key/v1");
        Ok(FingerprintKey { key, id })
    }

    pub fn adjust(
        &self,
        resource: &DrbdResource,
        binding: &CommandBinding,
        volumes: &ThinVolumes,
        initialize: bool,
    ) -> Result<(), Status> {
        self.adjust_inner(resource, binding, volumes, initialize, false)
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
        binding: &CommandBinding,
        volumes: &ThinVolumes,
        (retired, replacement): (u8, u8),
    ) -> Result<(), Status> {
        let uid = binding.disk_uid;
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
                self.adjust_inner(resource, binding, volumes, false, true)?;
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
        self.adjust_inner(
            resource,
            binding,
            volumes,
            local.node_id == replacement,
            true,
        )
    }

    fn adjust_inner(
        &self,
        resource: &DrbdResource,
        binding: &CommandBinding,
        volumes: &ThinVolumes,
        initialize: bool,
        repair: bool,
    ) -> Result<(), Status> {
        let uid = binding.disk_uid;
        self.owned(resource, uid)?;
        self.validate_environment(resource)?;
        let resolved = self.resolve(resource, binding)?;
        let local = self.local(resource)?;
        Self::validate_up(&resource.name, local.node_id, &resolved)?;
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
        // If only new-resource completed, resume by planning the missing
        // minor. Access checks still require a complete kernel observation.
        let previous = self.inspect_inner(resource, uid, true)?;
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
                Self::adm(&resource.name, &resolved, &["create-md"])?;
            }
            Self::adm(&resource.name, &resolved, &["dump-md"])?;
        }
        Self::apply(&resource.name, local.node_id, &resolved)?;
        self.record_configuration(resource, binding, &resolved)?;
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

    pub fn promote(&self, resource: &DrbdResource, binding: &CommandBinding) -> Result<(), Status> {
        self.verify_promotion_pin(resource, binding)?;
        let uid = binding.disk_uid;
        if !self.can_serve(resource, uid, false)? {
            return Err(Status::failed_precondition(
                "DRBD has no verified quorate data path",
            ));
        }
        if !self.can_serve(resource, uid, true)? {
            setup(
                &["primary", &resource.name],
                "could not promote DRBD resource",
            )?;
        }
        Ok(())
    }

    pub(super) fn verify_promotion_pin(
        &self,
        resource: &DrbdResource,
        binding: &CommandBinding,
    ) -> Result<(), Status> {
        let resolved = self.resolve(resource, binding)?;
        let uid = binding.disk_uid;
        let Some(state) = self.inspect(resource, uid)? else {
            return Ok(());
        };
        if super::access::after_peer_fence(self, resource, uid)?.is_some() {
            return Ok(());
        }
        if !self.has_peer_set(resource, &state)? {
            return Err(invalid_observation());
        }
        let output = Self::adm(&resource.name, &resolved, &["-d", "adjust"])?;
        if !plan(
            &resource.name,
            self.local(resource)?.node_id,
            &resolved,
            &output,
        )?
        .is_empty()
        {
            return Err(Status::failed_precondition(
                "DRBD configuration has not converged",
            ));
        }
        self.record_configuration(resource, binding, &resolved)
    }

    pub fn demote(&self, resource: &DrbdResource, uid: DiskUid) -> Result<(), Status> {
        if self
            .inspect(resource, uid)?
            .is_some_and(|status| status.primary)
        {
            setup(
                &["secondary", &resource.name],
                "could not demote DRBD resource",
            )?;
        }
        Ok(())
    }

    pub(super) fn disconnect_retired_writer(
        &self,
        resource: &DrbdResource,
        uid: DiskUid,
    ) -> Result<(), Status> {
        let status = self
            .inspect(resource, uid)?
            .ok_or_else(invalid_observation)?;
        if status.primary {
            return Err(Status::failed_precondition("DRBD is still Primary"));
        }
        for peer in status.peers.iter().filter(|peer| peer.connected) {
            host_command(
                Command::new("drbdsetup").args([
                    "disconnect",
                    &resource.name,
                    &peer.node_id.to_string(),
                ]),
                "could not disconnect the retired DRBD writer",
            )?;
        }
        Ok(())
    }

    pub fn remove(&self, resource: &DrbdResource, uid: DiskUid) -> Result<(), Status> {
        if let Some(status) = self.inspect(resource, uid)? {
            if status.primary {
                return Err(Status::failed_precondition("DRBD is still Primary"));
            }
            setup(&["down", &resource.name], "could not remove DRBD resource")?;
        }
        Ok(())
    }

    fn adm(
        name: &str,
        resolved: &ResolvedDrbd<'_>,
        args: &[&str],
    ) -> Result<Zeroizing<Vec<u8>>, Status> {
        before_mutation()?;
        let memfd = || {
            memfd_create("cv-drbd", MemfdFlags::CLOEXEC)
                .map(File::from)
                .map_err(|_| Status::unavailable("could not stage DRBD data in memory"))
        };
        let mut file = memfd()?;
        let dry_run = args.first() == Some(&"-d");
        // The read-only planner needs the complete candidate to detect drift.
        // Mutating drbdadm calls only need the resource or disk definition.
        let config = if dry_run {
            resolved.render()
        } else {
            resolved.render_without_peer_auth()
        };
        before_mutation()?;
        file.write_all(config.as_bytes())
            .map_err(|_| Status::unavailable("could not stage DRBD data in memory"))?;
        let path = format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd());
        let mut command = Command::new("drbdadm");
        command.args(["-c", &path]).args(args).arg(name);
        check_command(&command, Some(resolved))?;
        let mut output = dry_run.then(memfd).transpose()?;
        let read_error = |_| Status::unavailable("could not read DRBD dry-run plan");
        let stdout = output.as_ref().map_or_else(
            || Ok(Stdio::null()),
            |file| file.try_clone().map(Stdio::from).map_err(read_error),
        )?;
        let status = bounded_command(&command)?
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(Stdio::null())
            .status()
            .map_err(|_| Status::unavailable("could not run DRBD operation"))?;
        check_exit(status)?;
        if !status.success() {
            return Err(Status::failed_precondition("DRBD operation failed"));
        }
        let Some(output) = output.as_mut() else {
            return Ok(Zeroizing::default());
        };
        let len = output.metadata().map_err(read_error)?.len();
        if len > 1024 * 1024 {
            return Err(invalid_plan());
        }
        let mut bytes = Zeroizing::new(vec![0; len as usize]);
        output.rewind().map_err(read_error)?;
        output.read_exact(&mut bytes).map_err(read_error)?;
        Ok(bytes)
    }

    fn apply(name: &str, local_id: u8, resolved: &ResolvedDrbd<'_>) -> Result<(), Status> {
        let output = Self::adm(name, resolved, &["-d", "adjust"])?;
        let plan = plan(name, local_id, resolved, &output)?;
        let mut netlink = plan
            .iter()
            .any(|step| matches!(step, ApplyStep::Peer { .. }))
            .then(drbd_netlink::Client::open)
            .transpose()?;
        // Keep drbdadm's ordering of peer, path, disk and connect operations.
        // A retry obtains a new plan from live kernel state.
        for step in plan {
            match step {
                ApplyStep::Peer {
                    operation,
                    id,
                    peer_name,
                    secret,
                } => {
                    netlink.as_mut().unwrap().configure_peer(
                        operation,
                        name,
                        id,
                        peer_name,
                        secret.as_bytes(),
                    )?;
                }
                ApplyStep::Tool(mut command) => {
                    check_command(&command, Some(resolved))?;
                    host_command(&mut command, "could not apply DRBD resource")?;
                }
            }
        }
        Ok(())
    }
}

enum ApplyStep<'a> {
    Peer {
        operation: drbd_netlink::PeerCommand,
        id: u8,
        peer_name: Option<&'a str>,
        secret: &'a str,
    },
    Tool(Command),
}

fn invalid_plan() -> Status {
    Status::failed_precondition("unrecognized DRBD command in dry-run plan")
}

#[allow(clippy::result_large_err)]
fn plan<'a>(
    name: &str,
    local_id: u8,
    resolved: &'a ResolvedDrbd<'_>,
    output: &'a [u8],
) -> Result<Vec<ApplyStep<'a>>, Status> {
    let output = std::str::from_utf8(output).map_err(|_| invalid_plan())?;
    output
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            // Peer command tokens use the model's ASCII names and options.
            // Borrow them directly so the shared secret never enters argv storage.
            let mut words = line.split_ascii_whitespace();
            let program = words.next().and_then(|word| Path::new(word).file_name());
            if program.is_some_and(|name| name == "drbdsetup") {
                let op = match words.next() {
                    Some("new-peer") => Some(drbd_netlink::PeerCommand::New),
                    Some("net-options") => Some(drbd_netlink::PeerCommand::Update),
                    _ => None,
                };
                if let Some(op) = op {
                    return peer_step(name, local_id, resolved, op, words);
                }
            }

            check_child_arguments(resolved, line.as_bytes())?;
            let mut words = shlex::Shlex::new(line);
            let program = words.next().ok_or_else(invalid_plan)?;
            let args: Vec<_> = words.by_ref().collect();
            let kind = Path::new(&program)
                .file_name()
                .and_then(|name| name.to_str());
            match (kind, args.first().map(String::as_str)) {
                (
                    Some("drbdsetup"),
                    Some(
                        "new-resource"
                        | "resource-options"
                        | "new-minor"
                        | "del-minor"
                        | "attach"
                        | "detach"
                        | "disk-options"
                        | "resize"
                        | "peer-device-options"
                        | "disconnect"
                        | "del-peer"
                        | "del-path"
                        | "new-path"
                        | "connect"
                        | "check-resize",
                    ),
                ) => {}
                (Some("drbdmeta"), Some(_))
                    if matches!(
                        args.last().map(String::as_str),
                        Some("apply-al" | "check-resize")
                    ) => {}
                _ => return Err(invalid_plan()),
            }
            if words.had_error {
                return Err(invalid_plan());
            }
            let mut command = Command::new(program);
            command.args(args);
            check_command(&command, Some(resolved))?;
            Ok(ApplyStep::Tool(command))
        })
        .collect()
}

#[allow(clippy::result_large_err)]
fn peer_step<'a>(
    name: &str,
    local_id: u8,
    resolved: &'a ResolvedDrbd<'_>,
    operation: drbd_netlink::PeerCommand,
    mut words: impl Iterator<Item = &'a str>,
) -> Result<ApplyStep<'a>, Status> {
    if words.next() != Some(name) {
        return Err(invalid_plan());
    }
    let id = words
        .next()
        .and_then(|word| word.parse::<u8>().ok())
        .ok_or_else(invalid_plan)?;
    let secret = resolved
        .peer_secrets()
        .find_map(|(pair, secret)| {
            (id != local_id && pair.contains(&local_id) && pair.contains(&id)).then_some(secret)
        })
        .ok_or_else(invalid_plan)?;
    let mut peer_name = None;
    for option in words {
        match option {
            "--set-defaults"
            | "--protocol=C"
            | "--allow-two-primaries=no"
            | "--cram-hmac-alg=sha256"
            | "--transport=tcp" => {}
            _ if option.strip_prefix("--shared-secret=") == Some(secret) => {}
            _ => {
                let value = option
                    .strip_prefix("--_name=")
                    .filter(|value| {
                        !value.is_empty()
                            && value.len() <= 63
                            && value
                                .bytes()
                                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
                    })
                    .ok_or_else(invalid_plan)?;
                peer_name = Some(value);
            }
        }
    }
    Ok(ApplyStep::Peer {
        operation,
        id,
        peer_name,
        secret,
    })
}

#[allow(clippy::result_large_err)]
pub(super) fn setup(args: &[&str], operation: &'static str) -> Result<Output, Status> {
    let mut command = Command::new("drbdsetup");
    command.args(args);
    check_command(&command, None)?;
    host_command(&mut command, operation)
}

#[allow(clippy::result_large_err)]
fn check_command(command: &Command, resolved: Option<&ResolvedDrbd<'_>>) -> Result<(), Status> {
    for arg in std::iter::once(command.get_program()).chain(command.get_args()) {
        let arg = arg.as_encoded_bytes();
        if arg == b"--shared-secret" || arg.starts_with(b"--shared-secret=") {
            return Err(credential_in_arguments());
        }
        if let Some(resolved) = resolved {
            check_child_arguments(resolved, arg)?;
        }
    }
    Ok(())
}

#[allow(clippy::result_large_err)]
fn check_child_arguments(resource: &ResolvedDrbd<'_>, proposed: &[u8]) -> Result<(), Status> {
    // Refuse tool builds that would expose peer credentials through a child
    // process's arguments. The dry-run output stays in zeroizing memory.
    if resource.peer_secrets().any(|(_, secret)| {
        let secret = secret.as_bytes();
        proposed
            .windows(secret.len())
            .any(|window| window == secret)
    }) {
        return Err(credential_in_arguments());
    }
    Ok(())
}

fn credential_in_arguments() -> Status {
    Status::failed_precondition("DRBD tool would expose a peer credential in process arguments")
}

#[allow(clippy::result_large_err)]
fn require_blank(path: &Path) -> Result<(), Status> {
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
fn parse_status(
    text: &str,
    resource: &DrbdResource,
    allow_missing_minor: bool,
) -> Result<Option<DrbdObservation>, Status> {
    let mut role = None;
    let mut disk = None;
    let mut peers = BTreeMap::new();
    let mut peer_disks = BTreeMap::new();
    let mut complete = false;
    let mut seen_resource = false;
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
        seen_resource = true;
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
                let quorum = match get("quorum")? {
                    "yes" | "1" => true,
                    "no" | "0" => false,
                    _ => return Err(invalid_observation()),
                };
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
        return if seen_resource {
            Err(invalid_observation())
        } else {
            Ok(None)
        };
    };
    if allow_missing_minor
        && disk.is_none()
        && !primary
        && !io_suspended
        && peers.is_empty()
        && peer_disks.is_empty()
    {
        return Ok(None);
    }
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

#[cfg(test)]
mod tests {
    use std::{env, os::unix::fs::PermissionsExt};

    use cv_storage_model::{
        DrbdBacking, DrbdCredentialRef, DrbdPeer, DrbdVolume, OnNoQuorum, Protocol, Quorum,
    };
    use uuid::Uuid;

    use super::*;

    fn test_resource(name: String, hostname: String, minor: u32) -> DrbdResource {
        let port = 40_000 + (minor % 20_000) as u16;
        let nodes = [hostname, "cv-test-peer-b".into(), "cv-test-peer-c".into()]
            .into_iter()
            .enumerate()
            .map(|(index, host)| {
                let node_id = index as u8;
                let (role, backing) = if node_id == 0 {
                    (DrbdRole::Tiebreaker, BTreeMap::new())
                } else {
                    (
                        DrbdRole::Diskful,
                        BTreeMap::from([(
                            0,
                            DrbdBacking {
                                data: format!("/dev/cv-netlink-test-{node_id}").into(),
                                metadata: None,
                            },
                        )]),
                    )
                };
                DrbdNode {
                    host,
                    node_id,
                    address: SocketAddr::from(([127, 0, 0, node_id + 1], port)),
                    role,
                    backing,
                }
            })
            .collect();
        let peers = [[0, 1], [0, 2], [1, 2]]
            .into_iter()
            .map(|node_ids| DrbdPeer {
                node_ids,
                credential: DrbdCredentialRef {
                    id: Uuid::new_v4(),
                    version: 1.try_into().unwrap(),
                },
            })
            .collect();
        DrbdResource {
            name,
            port,
            protocol: Protocol::C,
            quorum: Quorum::Majority,
            on_no_quorum: OnNoQuorum::IoError,
            nodes,
            volumes: vec![DrbdVolume { minor, number: 0 }],
            peers,
        }
    }

    fn test_credential(peer: &DrbdPeer) -> Zeroizing<String> {
        Zeroizing::new(peer.credential.id.simple().to_string())
    }

    #[test]
    fn only_recognized_peer_steps_can_carry_credentials() {
        let resource = test_resource("cv-test".into(), "cv-test-local".into(), 1);
        let secret = test_credential(&resource.peers[0]);
        let secret = secret.as_str();
        let resolved = resource
            .resolve(Some(0), |peer| Ok::<_, StorageError>(test_credential(peer)))
            .unwrap();
        let parse = |output| plan(&resource.name, 0, &resolved, output);
        let output = Zeroizing::new(format!(
            "/sbin/drbdsetup new-peer cv-test 1 --_name=cv-test-peer-b --cram-hmac-alg=sha256 --shared-secret={secret}\n\
            drbdsetup net-options cv-test 2 --set-defaults\n\
            drbdsetup connect cv-test 1\n"
        ));
        let steps = parse(output.as_bytes()).unwrap();
        assert!(matches!(&steps[..], [
            ApplyStep::Peer { operation: drbd_netlink::PeerCommand::New, id: 1, secret: credential, .. },
            ApplyStep::Peer { operation: drbd_netlink::PeerCommand::Update, id: 2, .. },
            ApplyStep::Tool(_),
        ] if *credential == secret));

        let leak = Zeroizing::new(format!("drbdsetup connect cv-test 1 --extra={secret}"));
        assert!(check_child_arguments(&resolved, leak.as_bytes()).is_err());
        assert!(parse(leak.as_bytes()).is_err());
        assert!(parse(b"drbdsetup connect cv-test 1 --shared-secret=old").is_err());
        assert!(parse(b"drbdsetup new-peer cv-test 0").is_err());
        assert!(parse(b"drbdsetup net-options cv-test 1 --shared-secret=wrong").is_err());
        assert!(parse(b"drbdsetup net-options cv-test 1 --allow-two-primaries=yes").is_err());
        assert!(!resolved.render_without_peer_auth().contains(secret));
    }

    #[test]
    fn resolution_checks_peer_credential_length_before_planning() {
        let resource = test_resource("cv-test".into(), "cv-test-local".into(), 1);
        let resolve = |len| {
            resource.resolve(Some(0), |peer| {
                Ok::<_, ResolveError>(if peer.node_ids == [0, 1] {
                    Zeroizing::new("a".repeat(len))
                } else {
                    test_credential(peer)
                })
            })
        };
        let output = b"drbdsetup new-peer cv-test 1";
        let resolved = resolve(63).map_err(|error| error.0).unwrap();
        assert!(plan(&resource.name, 0, &resolved, output).is_ok());

        let error = resolve(64).err().unwrap().0;
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        assert_eq!(error.message(), "invalid DRBD peer credential length");
    }

    struct LabCredentials;

    impl DrbdCredentials for LabCredentials {
        fn release(&self, request: DrbdRelease<'_>) -> Result<Zeroizing<String>, Status> {
            Ok(test_credential(request.peer))
        }
    }

    #[test]
    fn a_resource_without_a_minor_can_resume_apply_but_cannot_serve() {
        let resource = test_resource("cv-test".into(), "cv-test-local".into(), 1);
        let events = "exists resource name:cv-test role:Secondary suspended:no\nexists -\n";
        assert!(parse_status(events, &resource, false).is_err());
        assert!(parse_status(events, &resource, true).unwrap().is_none());
    }

    struct LabNetwork;
    impl StorageNetwork for LabNetwork {
        fn verify_drbd(&self, local: SocketAddr, peers: &[SocketAddr]) -> Result<(), Status> {
            assert!(local.ip().is_loopback());
            assert_eq!(peers.len(), 2);
            assert!(peers.iter().all(|peer| peer.ip().is_loopback()));
            Ok(())
        }

        fn verify_nvmet(&self, _: SocketAddr) -> Result<(), Status> {
            unreachable!("this test uses DRBD only")
        }
    }

    const DRBD_SHIM_DIR: &str = "CV_DRBD_TEST_SHIM_DIR";

    fn run_with_drbd_shims(test: &str) {
        let dir = tempfile::tempdir().unwrap();
        // The shim logs capture the privileged test's argv and environment:
        // keep them readable by the owner only, whatever the caller's umask.
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let path = env::var_os("PATH").expect("DRBD kernel test requires PATH");
        let entries: Vec<_> = env::split_paths(&path).collect();
        let cwd = env::current_dir().unwrap();
        // drbdadm may locate drbdsetup beside itself. Pass the shim explicitly
        // so both its internal calls and the dry-run plan go through it.
        let shim = r#"#!/bin/sh
set -eu
umask 077
tool=${0##*/}
{
    printf '%s\0' "$0" "$@"
    cat "/proc/$$/environ"
} >> "$CV_DRBD_TEST_SHIM_DIR/$tool.log"
case "$tool" in
    drbdadm)
        exec "$CV_DRBD_TEST_REAL_ADM" -s "$CV_DRBD_TEST_SHIM_DIR/drbdsetup" "$@"
        ;;
    drbdsetup)
        exec "$CV_DRBD_TEST_REAL_SETUP" "$@"
        ;;
esac
"#;
        let mut child = Command::new(env::current_exe().unwrap());
        for (tool, var) in [
            ("drbdadm", "CV_DRBD_TEST_REAL_ADM"),
            ("drbdsetup", "CV_DRBD_TEST_REAL_SETUP"),
        ] {
            let real = entries
                .iter()
                .map(|entry| cwd.join(entry).join(tool))
                .find(|path| {
                    fs::metadata(path).is_ok_and(|metadata| {
                        metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
                    })
                })
                .unwrap_or_else(|| panic!("could not find {tool} on PATH"));
            child.env(var, real);
            let script = dir.path().join(tool);
            fs::write(&script, shim).unwrap();
            fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
        }
        // Give only the isolated test process the modified PATH.
        let path = env::join_paths(
            std::iter::once(dir.path()).chain(entries.iter().map(PathBuf::as_path)),
        )
        .unwrap();
        assert!(child
            .args(["--ignored", "--exact", test])
            .env("PATH", path)
            .env(DRBD_SHIM_DIR, dir.path())
            .status()
            .unwrap()
            .success());
    }

    #[test]
    #[ignore = "requires root, a loaded DRBD 9 module, and DRBD utilities on a disposable Linux host"]
    fn kernel_drbd_netlink_applies_authenticated_two_peer_resource() {
        let Some(shim_dir) = env::var_os(DRBD_SHIM_DIR).map(PathBuf::from) else {
            run_with_drbd_shims(
                "storage::drbd::tests::kernel_drbd_netlink_applies_authenticated_two_peer_resource",
            );
            return;
        };
        let uid = Uuid::new_v4();
        let name = Drbd::name(uid);
        let hostname = fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
        let minor = (64_000..65_000)
            .find(|minor| !Path::new(&format!("/sys/dev/block/147:{minor}")).exists())
            .expect("no free test minor");
        let resource = test_resource(name.clone(), hostname.trim().into(), minor);
        let mut changed = resource.clone();
        changed.peers[0].credential.id = Uuid::new_v4();
        let state = tempfile::tempdir().unwrap();
        let drbd = Drbd::new(
            state.path().into(),
            resource
                .nodes
                .iter()
                .map(|node| {
                    (
                        node.host.clone(),
                        AssignedDrbdHost {
                            node_id: node.host.clone(),
                            storage_address: node.address.ip(),
                            storage: true,
                            diskless_compute: false,
                        },
                    )
                })
                .collect(),
            Arc::new(LabNetwork),
            Arc::new(LabCredentials),
        )
        .unwrap();
        let binding = CommandBinding {
            disk_uid: uid,
            membership_revision: 1,
            attachment_generation: 0,
            primary_epoch: 0,
            recipient: NodeBoot {
                node_id: hostname.trim().into(),
                boot_id: super::super::access::boot_id().unwrap(),
            },
        };
        let volumes = ThinVolumes::new(BTreeSet::new()).unwrap();
        assert!(drbd.inspect(&resource, uid).unwrap().is_none());

        struct Cleanup<'a>(Option<&'a DrbdResource>);
        impl Drop for Cleanup<'_> {
            fn drop(&mut self) {
                if let Some(resource) = self.0 {
                    let _ = setup(
                        &["down", &resource.name],
                        "could not clean up test DRBD resource",
                    );
                }
            }
        }
        let mut cleanup = Cleanup(Some(&resource));
        drbd.adjust(&resource, &binding, &volumes, false).unwrap();
        let observed = drbd
            .configured(&resource, uid)
            .unwrap()
            .expect("initial peer configuration drifted");
        assert_eq!(
            observed
                .peers
                .iter()
                .map(|peer| peer.node_id)
                .collect::<Vec<_>>(),
            [1, 2]
        );

        assert!(drbd.configured(&changed, uid).unwrap().is_none());
        drbd.adjust(&changed, &binding, &volumes, false).unwrap();
        assert!(drbd.configured(&changed, uid).unwrap().is_some());
        drbd.remove(&resource, uid).unwrap();
        cleanup.0 = None;

        let original = drbd.resolve(&resource, &binding).unwrap();
        let updated = drbd.resolve(&changed, &binding).unwrap();
        let has_credential = |log: &[u8]| {
            check_child_arguments(&original, log).is_err()
                || check_child_arguments(&updated, log).is_err()
        };
        for tool in ["drbdadm", "drbdsetup"] {
            let log = Zeroizing::new(fs::read(shim_dir.join(format!("{tool}.log"))).unwrap());
            assert!(!log.is_empty(), "{tool} shim recorded no invocations");
            assert!(
                !has_credential(&log),
                "{tool} received a credential in argv or environment"
            );
        }

        // Exercise the same shim and detector with a deliberate argv leak.
        let _ = Command::new(shim_dir.join("drbdsetup"))
            .arg("--version")
            .arg(test_credential(&changed.peers[0]).as_str())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        let log = Zeroizing::new(fs::read(shim_dir.join("drbdsetup.log")).unwrap());
        assert!(has_credential(&log), "shim missed the deliberate argv leak");
    }
}
