use std::{
    collections::{BTreeMap, HashMap},
    error::Error,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll},
    time::Duration,
};

use cv_fabric::{
    service::{ServiceChannel, ServiceTokenManager},
    transport::FabricEndpoint,
    ClientTls, CredentialKind, ServerBinding,
};
use cv_iam::ServiceResource;
use futures::{stream, StreamExt};
use hyper_util::rt::TokioIo;
use openraft::{
    entry::RaftEntry,
    errors::{ForwardToLeader, RPCError, ReplicationClosed, StreamingError, Unreachable},
    network::{RPCOption, RaftNetworkFactory, RaftNetworkV2},
    raft::{
        AppendEntriesRequest, AppendError, AppendResult, SnapshotResponse, StreamAppendError,
        StreamAppendResult, VoteRequest, VoteResponse,
    },
    storage::RaftStateMachine,
    type_config::alias::{LogIdOf, SnapshotOf, VoteOf},
    Membership, RaftLogReader, RaftSnapshotBuilder,
};
use prost::Message;
use rustls::{
    pki_types::{DnsName, ServerName},
    RootCertStore,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncSeekExt},
    net::TcpStream,
    runtime::Handle,
    sync::oneshot,
    time::{timeout, timeout_at, Instant},
};
use tokio_rustls::{client::TlsStream, TlsConnector};
use tonic::{
    codegen::Service,
    metadata::MetadataValue,
    service::{interceptor::InterceptedService, Interceptor},
    transport::{Channel, Endpoint, Uri},
    ConnectError, Request, Status,
};

use crate::MetaError;

use super::{
    cluster_identity::ClusterDigest,
    decode,
    rpc::{
        meta_rpc_client::MetaRpcClient, snapshot_frame::Frame, snapshot_reply::Reply, Payload,
        ProbeRequest, ReadIndexRequest, SnapshotChunk, SnapshotFrame, SnapshotHeader,
    },
    service_identity::{MetaServiceIdentity, ServiceSlot},
    Command, CommandResponse, MemberNode, RedbLogStore, RedbStateMachine, SnapshotData, TypeConfig,
};

pub(super) const SNAPSHOT_CHUNK_BYTES: usize =
    crate::apply::MAX_VALUE_BYTES + crate::apply::MAX_KEY_BYTES + 128;
// Allow for the log id, entry variant, request header, and protobuf envelope.
pub(super) const APPEND_OVERHEAD: usize = 256;

pub(super) type Client = MetaRpcClient<InterceptedService<Channel, ClusterHeader>>;
pub(super) type ServiceClient = MetaRpcClient<InterceptedService<ServiceChannel, ClusterHeader>>;

#[derive(Clone)]
pub(super) struct ClusterHeader(ClusterDigest);

pub(super) const CLUSTER_DIGEST: &str = "raft-cluster-digest-bin";

impl Interceptor for ClusterHeader {
    fn call(&mut self, mut request: Request<()>) -> Result<Request<()>, Status> {
        request
            .metadata_mut()
            .insert_bin(CLUSTER_DIGEST, MetadataValue::from_bytes(&self.0));
        Ok(request)
    }
}

pub(super) fn matches_cluster<T>(request: &Request<T>, digest: &ClusterDigest) -> bool {
    let values = request.metadata().get_all_bin(CLUSTER_DIGEST);
    let mut values = values.iter();
    values
        .next()
        .and_then(|value| value.to_bytes().ok())
        .is_some_and(|value| value.as_ref() == digest)
        && values.next().is_none()
}
pub(crate) type WriteAttempt<T = CommandResponse> = Result<Result<T, MetaError>, WriteFailure>;

#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum WriteFailure {
    Rejected(ForwardToLeader<TypeConfig>),
    NotSent(String),
    Unknown(String),
}

impl WriteFailure {
    pub(super) fn unknown(error: impl std::fmt::Display) -> Self {
        Self::Unknown(error.to_string())
    }

    pub(crate) fn into_meta_error(self) -> MetaError {
        match self {
            Self::Rejected(forward) => MetaError::NotLeader {
                leader: forward
                    .leader_node
                    .and_then(|node| public_address(&node.addr)),
            },
            Self::NotSent(error) | Self::Unknown(error) => unavailable(error),
        }
    }
}

pub(super) fn redact_meta_error(error: MetaError) -> MetaError {
    match error {
        MetaError::Storage(detail) => {
            tracing::warn!(%detail, "MetaStore RPC storage failure");
            MetaError::Storage("storage operation failed".into())
        }
        MetaError::Unavailable(detail) => {
            tracing::warn!(%detail, "MetaStore RPC unavailable");
            unavailable("metadata operation unavailable")
        }
        MetaError::PermissionDenied(_) => permission_denied(),
        other => other,
    }
}

pub(super) fn redact_write_failure(error: WriteFailure) -> WriteFailure {
    match error {
        WriteFailure::NotSent(detail) => {
            tracing::warn!(%detail, "MetaStore RPC failed before submission");
            WriteFailure::NotSent("metadata operation unavailable".into())
        }
        WriteFailure::Unknown(detail) => {
            tracing::warn!(%detail, "MetaStore RPC outcome unknown");
            WriteFailure::Unknown("metadata operation outcome unknown".into())
        }
        rejected @ WriteFailure::Rejected(_) => rejected,
    }
}

pub(super) type ReadIndexResult = Result<LogIdOf<TypeConfig>, MetaError>;

type ServiceChannels = Arc<tokio::sync::Mutex<HashMap<(String, String, String), ServiceChannel>>>;

#[derive(Clone)]
pub(crate) struct Network {
    tls: ClientTls,
    cluster_digest: ClusterDigest,
    sender: u64,
    peer_assignments: Arc<BTreeMap<String, String>>,
    services: Arc<ServiceSlot>,
    roots: RootCertStore,
    service_channels: ServiceChannels,
    runtime: Handle,
    channels: Arc<Mutex<HashMap<(String, String), Channel>>>,
    #[cfg(test)]
    test_channels: Arc<Mutex<HashMap<String, Channel>>>,
    #[cfg(test)]
    pub(super) test_append_delay_ms: Arc<std::sync::atomic::AtomicU64>,
    timeout: Duration,
    connect_timeout: Duration,
    max_message_bytes: usize,
    snapshots: Weak<SnapshotSource>,
    oversized_snapshots: OversizedSnapshots,
}

type OversizedSnapshots = Arc<Mutex<BTreeMap<u64, MemberNode>>>;

pub(super) struct SnapshotSource {
    state: tokio::sync::Mutex<RedbStateMachine>,
    log: RedbLogStore,
    budget: Duration,
}

impl SnapshotSource {
    pub(super) fn new(state: RedbStateMachine, log: RedbLogStore, budget: Duration) -> Self {
        Self {
            state: state.into(),
            log,
            budget,
        }
    }

    async fn snapshot(
        &self,
        committed: LogIdOf<TypeConfig>,
    ) -> io::Result<SnapshotOf<TypeConfig, SnapshotData>> {
        let mut state = self.state.lock().await;
        if let Some(snapshot) = state
            .get_current_snapshot()
            .await?
            .filter(|snapshot| snapshot.meta.last_log_id >= Some(committed))
        {
            return Ok(snapshot);
        }
        state.get_snapshot_builder().await.build_snapshot().await
    }
}

impl Network {
    pub(super) fn new(
        tls: ClientTls,
        sender: u64,
        timeout: Duration,
        connect_timeout: Duration,
        max_message_bytes: usize,
        cluster_digest: ClusterDigest,
    ) -> Self {
        Self {
            tls,
            cluster_digest,
            sender,
            peer_assignments: Arc::default(),
            services: Arc::default(),
            roots: RootCertStore::empty(),
            service_channels: Arc::default(),
            runtime: Handle::current(),
            timeout,
            connect_timeout,
            max_message_bytes,
            channels: Arc::default(),
            #[cfg(test)]
            test_channels: Arc::default(),
            #[cfg(test)]
            test_append_delay_ms: Arc::default(),
            snapshots: Weak::new(),
            oversized_snapshots: Arc::default(),
        }
    }

    pub(super) fn with_service_identity(
        mut self,
        assignments: BTreeMap<String, String>,
        roots: RootCertStore,
        services: Arc<ServiceSlot>,
    ) -> Self {
        self.peer_assignments = Arc::new(assignments);
        self.roots = roots;
        self.services = services;
        self
    }

    fn server_binding(&self, node: &str) -> Result<ServerBinding, MetaError> {
        let assignment_id = self
            .peer_assignments
            .get(node)
            .ok_or_else(|| MetaError::InvalidArgument("peer assignment binding is missing".into()))?
            .clone();
        Ok(ServerBinding {
            component: "meta-peer".into(),
            assignment_id,
        })
    }

    async fn service_client(&self, member: &MemberNode) -> Result<ServiceClient, MetaError> {
        let identity = self.services.get().map_err(unavailable)?;
        let tokens = identity.client.current().await.map_err(unavailable)?;
        self.service_client_with(member, &tokens).await
    }

    async fn service_client_with(
        &self,
        member: &MemberNode,
        tokens: &Arc<ServiceTokenManager>,
    ) -> Result<ServiceClient, MetaError> {
        let address = PeerAddress::parse(&member.addr)?;
        let key = (
            address.authority.to_owned(),
            member.node_id.clone(),
            tokens.client_id().to_owned(),
        );
        let mut channels = self.service_channels.lock().await;
        let channel = if let Some(channel) = channels.get(&key) {
            channel.renew_for(tokens).await.map_err(unavailable)?;
            channel.clone()
        } else {
            let endpoint = FabricEndpoint {
                address: key.0.clone(),
                node_id: key.1.clone(),
            };
            let channel = tokens
                .bind(
                    ServiceResource::Meta,
                    endpoint,
                    self.roots.clone(),
                    CredentialKind::MetaPeer,
                    self.server_binding(&member.node_id)?,
                )
                .await
                .map_err(unavailable)?;
            channels.insert(key, channel.clone());
            channel
        };
        Ok(service_rpc_client(
            channel,
            self.max_message_bytes,
            self.cluster_digest,
        ))
    }

    pub(super) fn with_snapshots(mut self, source: &Arc<SnapshotSource>) -> Self {
        self.snapshots = Arc::downgrade(source);
        self
    }

    pub(super) fn replication_errors(
        &self,
        membership: &Membership<u64, MemberNode>,
    ) -> BTreeMap<u64, String> {
        self.oversized_snapshots
            .lock()
            .expect("replication errors lock poisoned")
            .iter()
            .filter(|(id, member)| membership.get_node(id) == Some(member))
            .map(|(&id, _)| (id, snapshot_size_error(id)))
            .collect()
    }

    fn client(&self, member: &MemberNode) -> Result<Client, MetaError> {
        #[cfg(test)]
        if let Some(channel) = self.test_channels.lock().unwrap().get(&member.node_id) {
            return Ok(rpc_client(
                channel.clone(),
                self.max_message_bytes,
                self.cluster_digest,
            ));
        }
        let address = PeerAddress::parse(&member.addr)?;
        let key = (address.authority.to_owned(), member.node_id.clone());
        let mut channels = self.channels.lock().expect("peer channel cache poisoned");
        if let Some(channel) = channels.get(&key) {
            return Ok(rpc_client(
                channel.clone(),
                self.max_message_bytes,
                self.cluster_digest,
            ));
        }
        let channel = self.dial(&address, &member.node_id)?;
        channels.insert(key, channel.clone());
        Ok(rpc_client(
            channel,
            self.max_message_bytes,
            self.cluster_digest,
        ))
    }

    #[cfg(test)]
    pub(super) fn set_test_channel(&self, node_id: String, channel: Channel) {
        self.test_channels.lock().unwrap().insert(node_id, channel);
    }

    fn dial(&self, address: &PeerAddress<'_>, expected: &str) -> Result<Channel, MetaError> {
        let uri = format!("http://{}", address.authority)
            .parse::<Uri>()
            .map_err(|_| invalid_address())?;
        let origin = format!("https://{}", address.authority)
            .parse::<Uri>()
            .map_err(|_| invalid_address())?;
        // Tonic spawns its channel worker on the current runtime even for a lazy connection.
        let _runtime = self.runtime.enter();
        Ok(Endpoint::from(uri)
            // The custom connector performs TLS. The origin still advertises HTTPS on the wire.
            .origin(origin)
            .timeout(self.timeout)
            .connect_with_connector_lazy(Connector {
                tls: TlsConnector::from(
                    self.tls
                        .for_server(
                            expected,
                            CredentialKind::MetaPeer,
                            &self.server_binding(expected)?,
                        )
                        .map_err(unavailable)?,
                ),
                timeout: self.connect_timeout,
                host: address.host.to_owned(),
                port: address.port,
                server_name: address.tls_server_name()?,
            }))
    }

    pub(super) async fn probe(
        &self,
        id: u64,
        member: &MemberNode,
        until: Instant,
    ) -> Result<(), MetaError> {
        // Verify a fresh connection before publishing it under the new address.
        let address = PeerAddress::parse(&member.addr)?;
        let binding = self.server_binding(&member.node_id).map_err(|_| {
            MetaError::InvalidArgument(format!("new address does not identify Raft node {id}"))
        })?;
        let channel = self.dial(&address, &member.node_id)?;
        let mut client = rpc_client(channel.clone(), self.max_message_bytes, self.cluster_digest);
        let budget = until.saturating_duration_since(Instant::now());
        match timeout_at(
            until,
            client.probe(deadline(ProbeRequest {}, self.sender, id, budget)),
        )
        .await
        .map_err(unavailable)?
        {
            Ok(reply)
                if reply.get_ref().raft_id == id
                    && reply.get_ref().node_id == member.node_id
                    && reply.get_ref().credential_kind == "meta-peer"
                    && reply.get_ref().assignment_id == binding.assignment_id => {}
            Err(error)
                if error.code() != tonic::Code::FailedPrecondition
                    && !is_server_identity_error(&error) =>
            {
                return Err(client_status_error(error));
            }
            _ => {
                return Err(MetaError::InvalidArgument(format!(
                    "new address does not identify Raft node {id}"
                )));
            }
        }
        self.channels
            .lock()
            .expect("peer channel cache poisoned")
            .insert(
                (address.authority.to_owned(), member.node_id.clone()),
                channel,
            );
        Ok(())
    }

    pub(crate) async fn forward(
        &self,
        service: Option<&MetaServiceIdentity>,
        id: u64,
        member: &MemberNode,
        command: &Command,
        until: Instant,
    ) -> WriteAttempt {
        let prepare = async {
            let service =
                service.ok_or_else(|| unavailable("metadata client identity unavailable"))?;
            let tokens = service.client.current().await.map_err(unavailable)?;
            let target = self.server_binding(&member.node_id)?;
            let proof = service
                .sign_forward(self.sender, target.assignment_id, command, &tokens, false)
                .await
                .map_err(super::node::service_error)?;
            let channel = self.service_client_with(member, &tokens).await?;
            Ok::<_, MetaError>((channel, proof))
        };
        let (client, proof) = match timeout_at(until, prepare).await {
            Ok(Ok(ready)) => ready,
            Ok(Err(error @ MetaError::PermissionDenied(_))) => return Ok(Err(error)),
            Ok(Err(error)) => return Err(WriteFailure::NotSent(error.to_string())),
            Err(error) => return Err(WriteFailure::NotSent(error.to_string())),
        };
        let proof = proof.as_deref().map(delegation_metadata).transpose()?;
        self.send_request(id, client, command, until, async |client, mut request| {
            if let Some(proof) = proof {
                request.metadata_mut().insert("cv-delegation", proof);
            }
            client.forward(request).await
        })
        .await
    }

    pub(crate) async fn forward_delegated(
        &self,
        id: u64,
        member: &MemberNode,
        command: &Command,
        delegation: &str,
        until: Instant,
    ) -> WriteAttempt {
        let proof = delegation_metadata(delegation)?;
        self.forward_request(id, member, command, until, async |client, mut request| {
            request.metadata_mut().insert("cv-delegation", proof);
            client.forward(request).await
        })
        .await
    }

    pub(super) async fn forward_request<T: DeserializeOwned>(
        &self,
        id: u64,
        member: &MemberNode,
        request: &impl Serialize,
        until: Instant,
        send: impl AsyncFnOnce(
            &mut ServiceClient,
            Request<Payload>,
        ) -> Result<tonic::Response<Payload>, Status>,
    ) -> WriteAttempt<T> {
        let client = timeout_at(until, self.service_client(member))
            .await
            .map_err(|error| WriteFailure::NotSent(error.to_string()))?
            .map_err(|error| WriteFailure::NotSent(error.to_string()))?;
        self.send_request(id, client, request, until, send).await
    }

    async fn send_request<T: DeserializeOwned>(
        &self,
        id: u64,
        mut client: ServiceClient,
        request: &impl Serialize,
        until: Instant,
        send: impl AsyncFnOnce(
            &mut ServiceClient,
            Request<Payload>,
        ) -> Result<tonic::Response<Payload>, Status>,
    ) -> WriteAttempt<T> {
        let payload = encode(request).map_err(|error| WriteFailure::NotSent(error.to_string()))?;
        let budget = until.saturating_duration_since(Instant::now());
        if budget.is_zero() {
            return Err(WriteFailure::NotSent(
                "forward deadline elapsed before dispatch".into(),
            ));
        }
        let response = timeout_at(
            until,
            send(&mut client, deadline(payload, self.sender, id, budget)),
        )
        .await
        .map_err(WriteFailure::unknown)?;
        forward_response(response)
    }

    pub(crate) async fn read_index(
        &self,
        id: u64,
        member: &MemberNode,
        budget: Duration,
    ) -> ReadIndexResult {
        let service = self.services.get().map_err(unavailable)?;
        self.read_index_with(&service, id, member, budget).await
    }

    pub(crate) async fn read_index_with(
        &self,
        service: &MetaServiceIdentity,
        id: u64,
        member: &MemberNode,
        budget: Duration,
    ) -> ReadIndexResult {
        let until = Instant::now() + budget;
        let response = timeout_at(until, async {
            let tokens = service.client.current().await.map_err(unavailable)?;
            let mut client = self.service_client_with(member, &tokens).await?;
            let request = deadline(
                ReadIndexRequest {},
                self.sender,
                id,
                until.saturating_duration_since(Instant::now()),
            );
            client
                .read_index(request)
                .await
                .map_err(client_status_error)
        })
        .await
        .map_err(unavailable)??;
        decode(&response.into_inner().data).map_err(unavailable)?
    }
}

fn delegation_metadata(
    delegation: &str,
) -> Result<MetadataValue<tonic::metadata::Ascii>, WriteFailure> {
    let mut proof: MetadataValue<_> = delegation
        .parse()
        .map_err(|_| WriteFailure::NotSent("invalid delegation metadata".into()))?;
    proof.set_sensitive(true);
    Ok(proof)
}

pub(super) fn forward_response<T: DeserializeOwned>(
    response: Result<tonic::Response<Payload>, Status>,
) -> WriteAttempt<T> {
    match response {
        Ok(response) => decode(&response.into_inner().data).map_err(WriteFailure::unknown)?,
        Err(status) if is_access_denied(&status) => Ok(Err(permission_denied())),
        Err(status) => Err(forward_transport_error(status)),
    }
}

fn is_server_identity_error(status: &Status) -> bool {
    let mut current = status.source();
    while let Some(error) = current {
        let tls_error = error
            .downcast_ref::<io::Error>()
            .and_then(io::Error::get_ref);
        if matches!(
            tls_error.and_then(|error| error.downcast_ref::<rustls::Error>()),
            Some(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure
            ))
        ) {
            return true;
        }
        current = error.source();
    }
    false
}

fn is_access_denied(status: &Status) -> bool {
    matches!(
        status.code(),
        tonic::Code::PermissionDenied | tonic::Code::Unauthenticated
    )
}

fn client_status_error(status: Status) -> MetaError {
    if is_access_denied(&status) {
        return permission_denied();
    }
    unavailable(status)
}

fn permission_denied() -> MetaError {
    MetaError::PermissionDenied("fabric request denied".into())
}

fn forward_transport_error(status: Status) -> WriteFailure {
    // The recipient check runs before dispatch. ConnectError also proves the
    // call could not submit an operation.
    if status.code() == tonic::Code::FailedPrecondition {
        return WriteFailure::NotSent(status.to_string());
    }
    let mut source = status.source();
    while let Some(error) = source {
        if let Some(connect) = error.downcast_ref::<ConnectError>() {
            return WriteFailure::NotSent(connect.to_string());
        }
        source = error.source();
    }
    WriteFailure::unknown(status)
}

pub(super) fn service_rpc_client(
    channel: ServiceChannel,
    max_message_bytes: usize,
    cluster_digest: ClusterDigest,
) -> ServiceClient {
    MetaRpcClient::with_interceptor(channel, ClusterHeader(cluster_digest))
        .max_decoding_message_size(max_message_bytes)
        .max_encoding_message_size(max_message_bytes)
}

pub(super) fn rpc_client(
    channel: Channel,
    max_message_bytes: usize,
    cluster_digest: ClusterDigest,
) -> Client {
    MetaRpcClient::with_interceptor(channel, ClusterHeader(cluster_digest))
        .max_decoding_message_size(max_message_bytes)
        .max_encoding_message_size(max_message_bytes)
}

pub(crate) struct PeerAddress<'a> {
    authority: &'a str,
    host: &'a str,
    port: u16,
    ip: Option<IpAddr>,
}

impl<'a> PeerAddress<'a> {
    pub(crate) fn parse(address: &'a str) -> Result<Self, MetaError> {
        let authority = if let Some((scheme, authority)) = address.split_once("://") {
            if !scheme.eq_ignore_ascii_case("https") {
                return Err(invalid_address());
            }
            authority
        } else {
            address
        };
        let (host, port) = authority.rsplit_once(':').ok_or_else(invalid_address)?;
        if !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid_address());
        }
        let port = port
            .parse::<u16>()
            .ok()
            .filter(|&port| port != 0)
            .ok_or_else(invalid_address)?;
        let (host, ip) = if let Some(host) = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
        {
            let ip = host.parse::<Ipv6Addr>().map_err(|_| invalid_address())?;
            (host, Some(IpAddr::V6(ip)))
        } else if let Ok(ip) = host.parse::<Ipv4Addr>() {
            (host, Some(IpAddr::V4(ip)))
        } else {
            let name = host.strip_suffix('.').unwrap_or(host);
            if name.len() > 253 || !name.split('.').all(valid_dns_label) {
                return Err(invalid_address());
            }
            // TLS must be able to authenticate the name. In particular, ambiguous
            // numeric address spellings must use the literal parser above.
            DnsName::try_from(name).map_err(|_| invalid_address())?;
            (host, None)
        };
        Ok(Self {
            authority,
            host,
            port,
            ip,
        })
    }

    fn for_display(address: &'a str) -> Option<Self> {
        Self::parse(address).ok().or_else(|| {
            // Keep userinfo out of status responses for malformed stored addresses.
            let (userinfo, endpoint) = address.rsplit_once('@')?;
            let userinfo = userinfo.strip_prefix("https://").unwrap_or(userinfo);
            if userinfo.contains(['/', '?', '#']) {
                return None;
            }
            Self::parse(endpoint).ok()
        })
    }

    pub(crate) fn duplicate_key(&self) -> String {
        let host = self.host.strip_suffix('.').unwrap_or(self.host);
        self.format_endpoint(host)
    }

    fn tls_server_name(&self) -> Result<ServerName<'static>, MetaError> {
        if let Some(ip) = self.ip {
            return Ok(ServerName::IpAddress(ip.into()));
        }
        // DNS resolution uses `host` as admitted. SNI takes the DNS name without
        // its trailing root dot, including at the 253-character length limit.
        let name = self.host.strip_suffix('.').unwrap_or(self.host);
        DnsName::try_from(name.to_owned())
            .map(ServerName::DnsName)
            .map_err(|_| invalid_address())
    }

    fn format_endpoint(&self, dns_host: &str) -> String {
        let host = match self.ip {
            Some(IpAddr::V6(ip)) => format!("[{ip}]"),
            Some(IpAddr::V4(ip)) => ip.to_string(),
            None => dns_host.to_ascii_lowercase(),
        };
        format!("{host}:{}", self.port)
    }
}

fn valid_dns_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

pub(crate) fn public_address(address: &str) -> Option<String> {
    let address = PeerAddress::for_display(address)?;
    Some(address.format_endpoint(address.host))
}

fn invalid_address() -> MetaError {
    MetaError::InvalidArgument(
        "invalid Raft peer address (expected host:port or https://host:port)".into(),
    )
}

#[derive(Clone)]
struct Connector {
    tls: TlsConnector,
    timeout: Duration,
    host: String,
    port: u16,
    server_name: ServerName<'static>,
}

impl Service<Uri> for Connector {
    type Response = TokioIo<TlsStream<TcpStream>>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: Uri) -> Self::Future {
        let tls = self.tls.clone();
        let budget = self.timeout;
        let host = self.host.clone();
        let port = self.port;
        let server_name = self.server_name.clone();
        Box::pin(async move {
            timeout(budget, async move {
                let socket = TcpStream::connect((host.as_str(), port)).await?;
                socket.set_nodelay(true)?;
                let stream = tls.connect(server_name, socket).await?;
                if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
                    return Err(io::Error::other("peer did not negotiate HTTP/2"));
                }
                Ok(TokioIo::new(stream))
            })
            .await?
        })
    }
}

impl RaftNetworkFactory<TypeConfig> for Network {
    type Network = Peer;

    async fn new_client(&mut self, id: u64, node: &MemberNode) -> Peer {
        Peer {
            id,
            member: node.clone(),
            sender: self.sender,
            client: self.client(node),
            timeout: self.timeout,
            heartbeat: false,
            max_message_bytes: self.max_message_bytes,
            snapshots: self.snapshots.clone(),
            oversized_snapshots: self.oversized_snapshots.clone(),
        }
    }

    async fn new_heartbeat_client(&mut self, id: u64, node: &MemberNode) -> Peer {
        Peer {
            heartbeat: true,
            ..self.new_client(id, node).await
        }
    }
}

pub(crate) struct Peer {
    id: u64,
    member: MemberNode,
    sender: u64,
    client: Result<Client, MetaError>,
    timeout: Duration,
    heartbeat: bool,
    max_message_bytes: usize,
    snapshots: Weak<SnapshotSource>,
    oversized_snapshots: OversizedSnapshots,
}

impl Peer {
    #[cfg(test)]
    pub(super) fn set_test_client(&mut self, client: Client) {
        self.client = Ok(client);
    }

    fn client(&mut self) -> Result<&mut Client, RPCError<TypeConfig>> {
        self.client.as_mut().map_err(rpc_error)
    }

    async fn replicate_requested_snapshot(
        &mut self,
        vote: VoteOf<TypeConfig>,
        prev: LogIdOf<TypeConfig>,
        last: Option<LogIdOf<TypeConfig>>,
        committed: Option<LogIdOf<TypeConfig>>,
    ) -> Result<AppendResult<TypeConfig>, RPCError<TypeConfig>> {
        let source = self
            .snapshots
            .upgrade()
            .ok_or_else(|| rpc_error("snapshot source unavailable"))?;
        let committed = committed
            .ok_or_else(|| rpc_error("snapshot requested before the leader committed a log"))?;
        let sender = self.sender;
        let target = self.id;
        timeout(source.budget, async {
            let snapshot = source.snapshot(committed).await.map_err(rpc_error)?;
            let snapshot_last = snapshot.meta.last_log_id;
            let leader_identity = snapshot
                .meta
                .last_membership
                .membership()
                .get_node(&sender)
                .map(|node| node.node_id.clone());
            let reply = match send_snapshot(
                self.client()?,
                sender,
                target,
                vote,
                snapshot,
                source.budget,
            )
            .await
            {
                Ok(reply) => reply,
                Err(SnapshotSendError::TooLarge) => {
                    return self
                        .start_log_replay(
                            &source.log,
                            vote,
                            prev,
                            committed,
                            leader_identity.as_deref(),
                        )
                        .await;
                }
                Err(SnapshotSendError::Rpc(error)) => return Err(error),
            };
            if reply.vote > vote {
                return Ok(Err(AppendError::HigherVote(reply.vote)));
            }
            if reply.vote != vote {
                return Err(rpc_error(
                    "snapshot response did not confirm the leader vote",
                ));
            }
            // OpenRaft expects an append acknowledgement inside the request's log range.
            // A completed snapshot acknowledges its committed prefix even if it extends past it.
            self.clear_snapshot_size_error();
            if snapshot_last < Some(prev) {
                return Ok(Err(AppendError::Conflict {
                    log_id: prev,
                    hint: None,
                }));
            }
            Ok(Ok(snapshot_last.min(last)))
        })
        .await
        .map_err(rpc_error)?
    }

    async fn start_log_replay(
        &mut self,
        log: &RedbLogStore,
        vote: VoteOf<TypeConfig>,
        prev: LogIdOf<TypeConfig>,
        committed: LogIdOf<TypeConfig>,
        leader_identity: Option<&str>,
    ) -> Result<AppendResult<TypeConfig>, RPCError<TypeConfig>> {
        // Snapshot-required is emitted only for an empty receiver. The durable log is
        // contiguous, so entry zero must still exist to replay the prefix.
        let Some(first) = log
            .clone()
            .try_get_log_entries(0..1)
            .await
            .map_err(rpc_error)?
            .pop()
        else {
            return Err(self.record_snapshot_size_error());
        };
        let first_membership = first.get_membership();
        let binding = first_membership
            .as_ref()
            .and_then(|membership| membership.get_node(&self.sender));
        if binding.is_none() || binding.map(|node| node.node_id.as_str()) != leader_identity {
            tracing::debug!(
                leader = self.sender,
                learner = self.id,
                "Retained Raft genesis does not bind the current leader"
            );
            return Err(self.record_snapshot_size_error());
        }
        let first_id = first.log_id;
        let append = AppendEntriesRequest {
            vote,
            prev_log_id: None,
            entries: vec![first],
            leader_commit: Some(committed),
        };
        let request = deadline(
            append_payload(append, self.max_message_bytes)?,
            self.sender,
            self.id,
            self.timeout,
        );
        let reply = self
            .client()?
            .append_entries(request)
            .await
            .map_err(rpc_error)?;
        let result: StreamAppendResult<TypeConfig> = decode_rpc(reply.into_inner())?;
        match result {
            Ok(Some(id)) if id == first_id => {
                self.clear_snapshot_size_error();
                if id == prev {
                    return Ok(Ok(Some(id)));
                }
                // Report the original conflict so OpenRaft finds the common prefix.
                // The receiver now has a log and can accept ordinary appends.
                Ok(Err(AppendError::Conflict {
                    log_id: prev,
                    hint: None,
                }))
            }
            Err(StreamAppendError::HigherVote(vote)) => Ok(Err(AppendError::HigherVote(vote))),
            _ => Err(rpc_error(
                "learner did not acknowledge the retained log prefix",
            )),
        }
    }

    fn record_snapshot_size_error(&self) -> RPCError<TypeConfig> {
        let message = snapshot_size_error(self.id);
        let previous = self
            .oversized_snapshots
            .lock()
            .expect("replication errors lock poisoned")
            .insert(self.id, self.member.clone());
        if previous.as_ref() != Some(&self.member) {
            tracing::error!(node_id = self.id, "{message}");
        }
        rpc_error(message)
    }

    fn clear_snapshot_size_error(&self) {
        let mut errors = self
            .oversized_snapshots
            .lock()
            .expect("replication errors lock poisoned");
        if errors.get(&self.id) == Some(&self.member) {
            errors.remove(&self.id);
        }
    }
}

impl RaftNetworkV2<TypeConfig> for Peer {
    type SnapshotData = SnapshotData;

    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<AppendResult<TypeConfig>, RPCError<TypeConfig>> {
        let vote = rpc.vote;
        let prev = rpc.prev_log_id;
        let last = rpc.last_log_id();
        let committed = rpc.leader_commit;
        // OpenRaft 0.10 supplies a heartbeat-derived TTL to both streams. Keep
        // that deadline for the heartbeat worker, which waits for each response
        // before sending another. Replication uses the configured RPC budget
        // even for empty log probes.
        let budget = if self.heartbeat {
            self.timeout.min(option.soft_ttl())
        } else {
            self.timeout
        };
        let request = deadline(
            append_payload(rpc, self.max_message_bytes)?,
            self.sender,
            self.id,
            budget,
        );
        let reply = self.client()?.append_entries(request).await;
        let response = match reply {
            Ok(response) => response,
            Err(status) if is_snapshot_required(&status) => {
                let prev = prev.ok_or_else(|| {
                    rpc_error("snapshot requested for an append without a previous log")
                })?;
                return self
                    .replicate_requested_snapshot(vote, prev, last, committed)
                    .await;
            }
            Err(status) => return Err(rpc_error(status)),
        };
        let result: StreamAppendResult<TypeConfig> = decode_rpc(response.into_inner())?;
        if matches!(result, Ok(Some(_))) {
            self.clear_snapshot_size_error();
        }
        Ok(result.map_err(Into::into))
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
        let request = deadline(
            encode(&rpc).map_err(rpc_error)?,
            self.sender,
            self.id,
            self.timeout.min(option.soft_ttl()),
        );
        let response = self.client()?.vote(request).await.map_err(rpc_error)?;
        decode_rpc(response.into_inner())
    }

    async fn pre_vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
        let request = deadline(
            encode(&rpc).map_err(rpc_error)?,
            self.sender,
            self.id,
            self.timeout.min(option.soft_ttl()),
        );
        let response = self.client()?.pre_vote(request).await.map_err(rpc_error)?;
        decode_rpc(response.into_inner())
    }

    async fn full_snapshot(
        &mut self,
        vote: VoteOf<TypeConfig>,
        snapshot: SnapshotOf<TypeConfig, SnapshotData>,
        cancel: impl Future<Output = ReplicationClosed> + Send + 'static,
        option: RPCOption,
    ) -> Result<SnapshotResponse<TypeConfig>, StreamingError<TypeConfig>> {
        let budget = option.soft_ttl();
        let id = self.id;
        let sender = self.sender;
        let result = tokio::select! {
            biased;
            closed = cancel => return Err(closed.into()),
            result = timeout(budget, send_snapshot(self.client()?, sender, id, vote, snapshot, budget)) => {
                result.map_err(rpc_error)?
            }
        };
        match result {
            Ok(reply) => {
                if reply.vote == vote {
                    self.clear_snapshot_size_error();
                }
                Ok(reply)
            }
            Err(SnapshotSendError::TooLarge) => {
                // OpenRaft schedules this path only when its purge boundary prevents replay.
                Err(self.record_snapshot_size_error().into())
            }
            Err(SnapshotSendError::Rpc(error)) => Err(error.into()),
        }
    }
}

fn append_payload(
    mut rpc: AppendEntriesRequest<TypeConfig>,
    cap: usize,
) -> Result<Payload, RPCError<TypeConfig>> {
    let size = postcard::experimental::serialized_size(&rpc).map_err(rpc_error)?;
    if size.saturating_add(6) > cap && !rpc.entries.is_empty() {
        let entries = std::mem::take(&mut rpc.entries);
        // The empty request already accounts for the vector tag. Allow space for
        // its length to grow and for the protobuf bytes field around the request.
        let mut size = postcard::experimental::serialized_size(&rpc).map_err(rpc_error)? + 16;
        for entry in entries {
            size = size.saturating_add(
                postcard::experimental::serialized_size(&entry).map_err(rpc_error)?,
            );
            if size > cap {
                break;
            }
            rpc.entries.push(entry);
        }
        if rpc.entries.is_empty() {
            return Err(rpc_error("one Raft entry exceeds the RPC message limit"));
        }
    }
    let payload = encode(&rpc).map_err(rpc_error)?;
    if payload.encoded_len() > cap {
        return Err(rpc_error("AppendEntries exceeds the RPC message limit"));
    }
    Ok(payload)
}

pub(super) fn snapshot_id(metadata: &[u8]) -> [u8; 32] {
    Sha256::digest(metadata).into()
}

pub(super) fn snapshot_header(
    vote: &VoteOf<TypeConfig>,
    snapshot: &SnapshotOf<TypeConfig, SnapshotData>,
) -> Result<SnapshotHeader, RPCError<TypeConfig>> {
    let metadata = encode(&snapshot.meta).map_err(rpc_error)?.data;
    Ok(SnapshotHeader {
        vote: encode(vote).map_err(rpc_error)?.data,
        snapshot_id: snapshot_id(&metadata).to_vec(),
        metadata,
        size: snapshot.snapshot.len(),
        sha256: snapshot.snapshot.digest().to_vec(),
    })
}

#[derive(Debug, thiserror::Error)]
pub(super) enum SnapshotSendError {
    #[error("snapshot exceeds the receiver's max_snapshot_bytes")]
    TooLarge,
    #[error(transparent)]
    Rpc(#[from] RPCError<TypeConfig>),
}

impl SnapshotSendError {
    fn from_status(status: Status) -> Self {
        if status.code() == tonic::Code::ResourceExhausted
            && status
                .metadata()
                .get(SNAPSHOT_TOO_LARGE)
                .is_some_and(|value| value == "true")
        {
            return Self::TooLarge;
        }
        rpc_error(status).into()
    }
}

fn snapshot_size_error(id: u64) -> String {
    format!("learner {id} needs a snapshot larger than its max_snapshot_bytes")
}

const SNAPSHOT_TOO_LARGE: &str = "raft-snapshot-too-large";

pub(super) fn snapshot_too_large() -> Status {
    let mut status = Status::resource_exhausted("snapshot exceeds max_snapshot_bytes");
    status
        .metadata_mut()
        .insert(SNAPSHOT_TOO_LARGE, "true".parse().unwrap());
    status
}

pub(super) async fn send_snapshot(
    client: &mut Client,
    sender: u64,
    id: u64,
    vote: VoteOf<TypeConfig>,
    snapshot: SnapshotOf<TypeConfig, SnapshotData>,
    budget: Duration,
) -> Result<SnapshotResponse<TypeConfig>, SnapshotSendError> {
    let header = snapshot_header(&vote, &snapshot)?;
    let bytes = snapshot.snapshot;
    let size = bytes.len();
    let mut file = tokio::fs::File::open(bytes.path())
        .await
        .map_err(rpc_error)?;
    let (resume, offset) = oneshot::channel();
    let chunks = stream::once(async move {
        let offset = offset.await.ok()?;
        file.seek(io::SeekFrom::Start(offset)).await.ok()?;
        Some((file, bytes, offset))
    })
    .flat_map(|start| {
        stream::unfold(start, |start| async move {
            let (mut file, bytes, offset) = start?;
            let count = (bytes.len() - offset).min(SNAPSHOT_CHUNK_BYTES as u64) as usize;
            if count == 0 {
                return None;
            }
            let mut data = vec![0; count];
            // Ending the stream early makes the receiver reject an incomplete transfer.
            file.read_exact(&mut data).await.ok()?;
            let frame = SnapshotFrame {
                frame: Some(Frame::Chunk(SnapshotChunk { offset, data })),
            };
            Some((frame, Some((file, bytes, offset + count as u64))))
        })
    });
    let frames = stream::iter([SnapshotFrame {
        frame: Some(Frame::Header(header)),
    }])
    .chain(chunks);
    let mut replies = client
        .install_snapshot(deadline(frames, sender, id, budget))
        .await
        .map_err(SnapshotSendError::from_status)?
        .into_inner();
    match replies
        .message()
        .await
        .map_err(SnapshotSendError::from_status)?
        .and_then(|reply| reply.reply)
    {
        Some(Reply::Offset(offset)) if offset <= size => {
            resume
                .send(offset)
                .map_err(|_| rpc_error("snapshot request closed"))?;
        }
        _ => return Err(rpc_error("invalid snapshot resume offset").into()),
    }

    match replies
        .message()
        .await
        .map_err(SnapshotSendError::from_status)?
        .and_then(|reply| reply.reply)
    {
        Some(Reply::Installed(data)) => decode_rpc(Payload { data }).map_err(Into::into),
        _ => Err(rpc_error("missing snapshot installation response").into()),
    }
}

const SNAPSHOT_REQUIRED: &str = "raft-snapshot-required";

pub(super) fn snapshot_required() -> Status {
    let mut status = Status::failed_precondition("snapshot required");
    status
        .metadata_mut()
        .insert(SNAPSHOT_REQUIRED, "true".parse().unwrap());
    status
}

fn is_snapshot_required(status: &Status) -> bool {
    status.code() == tonic::Code::FailedPrecondition
        && status
            .metadata()
            .get(SNAPSHOT_REQUIRED)
            .is_some_and(|value| value == "true")
}

const TARGET_NODE_ID: &str = "target-node-id";
const SENDER_NODE_ID: &str = "sender-node-id";

pub(super) fn targeted<T>(message: T, sender: u64, target: u64) -> Request<T> {
    let mut request = Request::new(message);
    request.metadata_mut().insert(SENDER_NODE_ID, sender.into());
    request.metadata_mut().insert(TARGET_NODE_ID, target.into());
    request
}

fn raft_id<T>(request: &Request<T>, field: &'static str) -> Option<u64> {
    let mut values = request.metadata().get_all(field).iter();
    let id = values.next()?.to_str().ok()?.parse().ok()?;
    values.next().is_none().then_some(id)
}

pub(super) fn verify_target<T>(request: &Request<T>, id: u64) -> Result<(), Status> {
    if raft_id(request, TARGET_NODE_ID) != Some(id) {
        return Err(Status::failed_precondition("RPC recipient mismatch"));
    }
    Ok(())
}

pub(super) fn claimed_sender<T>(request: &Request<T>) -> Result<u64, Status> {
    raft_id(request, SENDER_NODE_ID)
        .ok_or_else(|| Status::permission_denied("missing or invalid RPC sender"))
}

fn deadline<T>(message: T, sender: u64, id: u64, budget: Duration) -> Request<T> {
    let mut request = targeted(message, sender, id);
    request.set_timeout(budget);
    request
}

pub(super) fn encode(value: &impl Serialize) -> Result<Payload, Status> {
    postcard::to_stdvec(value)
        .map(|data| Payload { data })
        .map_err(|error| {
            tracing::error!(%error, "failed to encode MetaStore RPC response");
            Status::internal("failed to encode MetaStore message")
        })
}

pub(super) fn decode_request<T: DeserializeOwned>(data: &[u8]) -> Result<T, Status> {
    decode(data).map_err(|error| Status::invalid_argument(error.to_string()))
}

fn decode_rpc<T: DeserializeOwned>(payload: Payload) -> Result<T, RPCError<TypeConfig>> {
    decode(&payload.data).map_err(rpc_error)
}

fn rpc_error(error: impl std::fmt::Display) -> RPCError<TypeConfig> {
    Unreachable::from_string(error).into()
}

pub(crate) fn unavailable(error: impl std::fmt::Display) -> MetaError {
    MetaError::Unavailable(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_peer_endpoint_formats() {
        assert_eq!(
            PeerAddress::parse("HTTPS://Node.Example.:00443")
                .unwrap()
                .duplicate_key(),
            "node.example:443"
        );
        assert_eq!(
            PeerAddress::parse("https://[2001:0DB8:0000::1]:443")
                .unwrap()
                .duplicate_key(),
            "[2001:db8::1]:443"
        );
        for invalid in [
            "http://node.example:443",
            "node.example:443/",
            "https://node.example:443/path",
            "node.example:443?query",
            "https://node.example:443#fragment",
            "node.example",
            "node.example:0",
            "node.example:65536",
            "host:123:443",
            "node..example:443",
            "-node.example:443",
            "node-.example:443",
            "bad_label.example:443",
            "nodé.example:443",
            "127.0.0.256:443",
            "127.1:443",
            "0x7f000001:443",
            "[127.0.0.1]:443",
            "::1:443",
        ] {
            assert!(PeerAddress::parse(invalid).is_err(), "accepted {invalid}");
        }
        assert!(PeerAddress::parse(&format!("{}.example:443", "a".repeat(64))).is_err());
        let limit = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        let absolute = format!("{limit}.:443");
        let parsed = PeerAddress::parse(&absolute).unwrap();
        assert_eq!(parsed.host.len(), 254);
        assert!(parsed.tls_server_name().is_ok());
        assert!(PeerAddress::parse(&format!("{limit}a:443")).is_err());
    }

    #[test]
    fn double_trailing_dot_rejected() {
        for address in ["node.example..:443", "https://Node.Example..:443"] {
            assert!(PeerAddress::parse(address).is_err());
            assert!(PeerAddress::for_display(address).is_none());
        }
    }

    #[test]
    fn root_dot_preserved_for_dial() {
        let address = "https://Node.Example.:00443";
        let parsed = PeerAddress::for_display(address).unwrap();
        assert_eq!(parsed.authority, "Node.Example.:00443");
        assert_eq!((parsed.host, parsed.port), ("Node.Example.", 443));
        assert_eq!(parsed.tls_server_name().unwrap().to_str(), "Node.Example");
        assert_eq!(
            public_address(address).as_deref(),
            Some("node.example.:443")
        );
    }

    struct FailedConnector(fn() -> io::Error);

    impl Service<Uri> for FailedConnector {
        type Response = TokioIo<tokio::io::DuplexStream>;
        type Error = io::Error;
        type Future = std::future::Ready<io::Result<Self::Response>>;

        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, _: Uri) -> Self::Future {
            std::future::ready(Err((self.0)()))
        }
    }

    #[tokio::test]
    async fn tonic_preserves_local_connection_failure_before_forward() {
        let channel = Endpoint::from_static("http://peer.invalid").connect_with_connector_lazy(
            FailedConnector(|| io::ErrorKind::ConnectionRefused.into()),
        );
        let error = rpc_client(
            channel,
            crate::raft_store::default_max_rpc_message_bytes(),
            [0; 32],
        )
        .forward(Payload::default())
        .await
        .unwrap_err();
        assert!(matches!(
            forward_transport_error(error),
            WriteFailure::NotSent(_)
        ));
    }

    #[tokio::test]
    async fn tonic_preserves_server_identity_mismatch_for_probe() {
        let channel = Endpoint::from_static("http://peer.invalid").connect_with_connector_lazy(
            FailedConnector(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    rustls::Error::InvalidCertificate(
                        rustls::CertificateError::ApplicationVerificationFailure,
                    ),
                )
            }),
        );
        let error = rpc_client(
            channel,
            crate::raft_store::default_max_rpc_message_bytes(),
            [0; 32],
        )
        .probe(ProbeRequest {})
        .await
        .unwrap_err();
        assert!(is_server_identity_error(&error));
    }

    #[test]
    fn append_payload_sends_the_prefix_that_fits() {
        use openraft::{
            entry::RaftEntry,
            type_config::alias::{CommittedLeaderIdOf, EntryOf},
            vote::RaftLeaderId,
        };

        let leader = CommittedLeaderIdOf::<TypeConfig>::new(1, 1);
        let append = AppendEntriesRequest {
            vote: VoteOf::<TypeConfig>::new_committed(1, 1),
            prev_log_id: None,
            entries: (1..=3)
                .map(|index| {
                    EntryOf::<TypeConfig>::new_normal(
                        LogIdOf::<TypeConfig>::new(leader, index),
                        Command::Put {
                            key: vec![index as u8],
                            value: vec![7; 1024 * 1024],
                            lease: None,
                        },
                    )
                })
                .collect(),
            leader_commit: None,
        };
        let limit = 2_500_000;
        let payload = append_payload(append, limit).unwrap();
        assert!(payload.encoded_len() <= limit);
        let rpc: AppendEntriesRequest<TypeConfig> = decode(&payload.data).unwrap();
        assert_eq!(rpc.entries.len(), 2);
        assert_eq!(rpc.last_log_id().unwrap().index, 2);
    }

    #[test]
    fn only_connection_failure_proves_forward_was_not_sent() {
        let error = ConnectError(Box::new(io::Error::from(io::ErrorKind::ConnectionRefused)));
        assert!(matches!(
            forward_transport_error(Status::from_error(Box::new(error))),
            WriteFailure::NotSent(_)
        ));
        for status in [
            Status::unavailable("server or connection disappeared"),
            Status::deadline_exceeded("request timed out"),
        ] {
            assert!(matches!(
                forward_transport_error(status),
                WriteFailure::Unknown(_)
            ));
        }
    }
}
