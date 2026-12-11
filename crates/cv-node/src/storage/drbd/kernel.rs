//! The in-kernel configuration reported by drbdsetup show --json.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
    path::Path,
};

use cv_hostcmd::{args, HostCommand, Input, Tool};
use cv_storage::{fabric::StorageFailure, model::DiskUid};
use cv_storage_model::{DrbdNode, DrbdResource, OnNoQuorum, Protocol, Quorum};
use serde::Deserialize;
use tonic::Status;
use zeroize::Zeroizing;

use super::{invalid_observation, CredentialFingerprint, Drbd};
use crate::storage::run_command;

#[derive(Deserialize)]
struct Resource<'a> {
    resource: &'a str,
    #[serde(borrow)]
    options: Options<'a>,
    #[serde(rename = "_this_host", borrow)]
    local: Local<'a>,
    #[serde(default, borrow)]
    connections: Vec<Connection<'a>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Options<'a> {
    auto_promote: bool,
    quorum: &'a str,
    on_no_quorum: &'a str,
    on_no_data_accessible: &'a str,
}

#[derive(Deserialize)]
struct Local<'a> {
    #[serde(rename = "node-id")]
    node_id: u8,
    #[serde(borrow)]
    volumes: Vec<Volume<'a>>,
}

#[derive(Deserialize)]
struct Volume<'a> {
    volume_nr: u32,
    device_minor: u32,
    #[serde(rename = "backing-disk")]
    backing: Option<&'a str>,
    #[serde(rename = "meta-disk")]
    metadata: Option<&'a str>,
    // Some drbdsetup versions emit both the diskless marker and device
    // settings under "disk". Only attached backing needs disk option checks.
    #[serde(flatten)]
    settings: BTreeMap<String, serde_json::Value>,
}

#[derive(Deserialize)]
struct Connection<'a> {
    #[serde(rename = "_peer_node_id")]
    node_id: u8,
    paths: Vec<PeerPath>,
    #[serde(borrow)]
    net: Net<'a>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Net<'a> {
    protocol: &'a str,
    allow_two_primaries: bool,
    cram_hmac_alg: &'a str,
    #[serde(borrow)]
    shared_secret: Option<&'a str>,
}

#[derive(Deserialize)]
struct PeerPath {
    this_host: Endpoint,
    remote_host: Endpoint,
}

#[derive(Deserialize)]
struct Endpoint {
    address: IpAddr,
    port: u16,
    family: String,
}

impl Endpoint {
    fn matches(&self, expected: SocketAddr) -> bool {
        self.address == expected.ip()
            && self.port == expected.port()
            && self.family == if expected.is_ipv4() { "ipv4" } else { "ipv6" }
    }
}

impl Resource<'_> {
    fn matches(&self, resource: &DrbdResource, local: &DrbdNode, absent: &BTreeSet<u8>) -> bool {
        let Quorum::Majority = resource.quorum;
        let OnNoQuorum::IoError = resource.on_no_quorum;
        if self.resource != resource.name
            || self.local.node_id != local.node_id
            || self.options.auto_promote
            || self.options.quorum != "majority"
            || self.options.on_no_quorum != "io-error"
            || self.options.on_no_data_accessible != "io-error"
        {
            return false;
        }
        let [volume] = self.local.volumes.as_slice() else {
            return false;
        };
        if volume.volume_nr != 0 || volume.device_minor != resource.volumes[0].minor {
            return false;
        }
        let disk_matches = match local.backing.get(&0) {
            None => volume.backing.is_none() && volume.metadata.is_none(),
            Some(backing) => {
                volume.backing.map(Path::new) == Some(backing.data.as_path())
                    && volume.metadata.map(Path::new)
                        == Some(backing.metadata.as_deref().unwrap_or(Path::new("internal")))
                    && ["disk-barrier", "disk-flushes", "disk-drain", "md-flushes"]
                        .into_iter()
                        .zip([false, true, true, true])
                        .all(|(option, enabled)| {
                            volume
                                .settings
                                .get("disk")
                                .and_then(|disk| disk.get(option))
                                .and_then(serde_json::Value::as_bool)
                                == Some(enabled)
                        })
            }
        };
        let mut peers = resource
            .nodes
            .iter()
            .filter(|node| node.node_id != local.node_id && !absent.contains(&node.node_id));
        disk_matches
            && peers.clone().count() == self.connections.len()
            && peers.all(|node| {
                self.connections
                    .iter()
                    .any(|conn| conn.matches(resource, local, node))
            })
    }
}

impl Connection<'_> {
    fn matches(&self, resource: &DrbdResource, local: &DrbdNode, peer: &DrbdNode) -> bool {
        let Protocol::C = resource.protocol;
        let [path] = self.paths.as_slice() else {
            return false;
        };
        self.node_id == peer.node_id
            && path.this_host.matches(local.address)
            && path.remote_host.matches(peer.address)
            && self.net.protocol == "C"
            && !self.net.allow_two_primaries
            && self.net.cram_hmac_alg == "sha256"
            && self.net.shared_secret != Some("")
    }
}

pub(in crate::storage) struct LiveConfiguration {
    pub(super) fingerprint: Option<CredentialFingerprint>,
}

#[allow(clippy::result_large_err)]
impl Drbd {
    pub(in crate::storage) fn live_configuration(
        &self,
        resource: &DrbdResource,
        uid: DiskUid,
        absent: &BTreeSet<u8>,
        fingerprint_peer: Option<u8>,
    ) -> Result<Option<LiveConfiguration>, Status> {
        self.owned(resource, uid)?;
        let output = run_command(
            HostCommand::new(Tool::DrbdSetup).args(args![
                "show",
                &resource.name,
                "--json",
                "--show-defaults",
            ]),
            Input::Null,
            "could not inspect DRBD configuration",
        )?;
        let stdout = Zeroizing::new(output.stdout);
        let _stderr = Zeroizing::new(output.stderr);
        if !output.status.success() {
            return Err(invalid_observation());
        }
        // Borrow selected fields. The kernel may include shared-secret in the
        // readback, so do not retain the dump or copy it into an error.
        let resources: Vec<Resource<'_>> =
            serde_json::from_slice(&stdout).map_err(|_| invalid_observation())?;
        let [config] = resources.as_slice() else {
            return Ok(None);
        };
        if !config.matches(resource, self.local(resource)?, absent) {
            return Ok(None);
        }
        let unavailable = || StorageFailure::DrbdFingerprintUnavailable.status();
        let committed = self.configuration(resource, uid)?.ok_or_else(unavailable)?;
        let key = self.fingerprint_key(false)?;
        let mut fingerprint = None;
        for conn in &config.connections {
            let expected = committed
                .keyed_credentials
                .get(&conn.node_id)
                .ok_or_else(unavailable)?;
            if expected.key_id() != Some(key.id) {
                return Err(StorageFailure::DrbdFingerprintKeyMismatch.status());
            }
            let secret = conn.net.shared_secret.ok_or_else(unavailable)?;
            let actual = key.sign(secret);
            if *expected != actual {
                return Ok(None);
            }
            if fingerprint_peer == Some(conn.node_id) {
                fingerprint = Some(actual);
            }
        }
        Ok(Some(LiveConfiguration { fingerprint }))
    }
}
