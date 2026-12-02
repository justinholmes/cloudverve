//! Shared node and registry gRPC transport and request binding.

use std::{io, sync::Arc, time::Duration};

use futures::{Stream, StreamExt};
use hyper_util::rt::TokioIo;
use rustls::{
    pki_types::{CertificateDer, ServerName},
    server::ResolvesServerCert,
    RootCertStore,
};
use serde::{Deserialize, Serialize};
use tokio::{
    net::{TcpListener, TcpStream},
    time::{timeout, Instant},
};
use tokio_rustls::{server::TlsStream, TlsAcceptor, TlsConnector};
use tonic::{
    codegen::http::uri::Authority,
    transport::{server::TcpIncoming, Channel, Endpoint},
    Request, Status,
};
use tower::service_fn;
use x509_parser::{oid_registry::OID_X509_SERIALNUMBER, parse_x509_certificate};

use crate::{authorize_peer, peer_certificates, ClientTls, CredentialKind, PeerIdentity};

pub const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
pub const RPC_TIMEOUT: Duration = Duration::from_secs(3);

pub const DELEGATION: &str = "cv-delegation";

const SENDER: &str = "sender-node-id";
const TARGET: &str = "target-node-id";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);

/// A physical address and the certificate identity expected at that address.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FabricEndpoint {
    pub address: String,
    pub node_id: String,
}

impl FabricEndpoint {
    pub fn channel(&self, tls: &ClientTls) -> io::Result<Channel> {
        self.channel_with_tls(tls.for_node(&self.node_id).map_err(io::Error::other)?)
    }

    pub fn control_channel(&self, tls: &ClientTls, assignment: &str) -> io::Result<Channel> {
        self.channel_with_tls(
            tls.for_control_instance(&self.node_id, assignment)
                .map_err(io::Error::other)?,
        )
    }

    /// Opens this endpoint with an additional server identity pin supplied by the caller.
    pub fn channel_with_tls(&self, tls: Arc<rustls::ClientConfig>) -> io::Result<Channel> {
        let authority = parse_address(&self.address)?;
        let host = authority.host().trim_matches(['[', ']']).to_owned();
        let port = authority.port_u16().expect("validated port");
        let tls = TlsConnector::from(tls);
        let server_name = ServerName::try_from(self.node_id.clone()).map_err(io::Error::other)?;
        let endpoint =
            Endpoint::from_shared(format!("http://{authority}")).map_err(io::Error::other)?;
        let origin = format!("https://{authority}")
            .parse()
            .map_err(io::Error::other)?;
        // The connector supplies TLS and checks the expected node ID independently of DNS.
        Ok(endpoint
            .origin(origin)
            .connect_with_connector_lazy(service_fn(move |_| {
                let (host, tls, server_name) = (host.clone(), tls.clone(), server_name.clone());
                async move {
                    timeout(HANDSHAKE_TIMEOUT, async {
                        let socket = TcpStream::connect((host.as_str(), port)).await?;
                        socket.set_nodelay(true)?;
                        let stream = tls.connect(server_name, socket).await?;
                        if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
                            return Err(io::Error::other("fabric peer did not negotiate HTTP/2"));
                        }
                        Ok(TokioIo::new(stream))
                    })
                    .await?
                }
            })))
    }
}

pub fn parse_address(address: &str) -> io::Result<Authority> {
    address
        .parse::<Authority>()
        .ok()
        .filter(|authority| !authority.host().is_empty() && !address.contains('@'))
        .filter(|authority| authority.port_u16().is_some_and(|port| port != 0))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a fabric host:port address",
            )
        })
}

pub fn server_tls(
    identity: Arc<dyn ResolvesServerCert>,
    roots: RootCertStore,
) -> Result<Arc<rustls::ServerConfig>, rustls::server::VerifierBuilderError> {
    let mut tls = cv_tls::server_config(identity, cv_tls::ClientAuth::Required(roots))?;
    Arc::make_mut(&mut tls).alpn_protocols = vec![b"h2".to_vec()];
    Ok(tls)
}

pub fn incoming(
    listener: TcpListener,
    tls: Arc<rustls::ServerConfig>,
) -> impl Stream<Item = io::Result<TlsStream<TcpStream>>> {
    let acceptor = TlsAcceptor::from(tls);
    TcpIncoming::from(listener)
        .with_nodelay(Some(true))
        .map(move |socket| {
            let acceptor = acceptor.clone();
            async move {
                let socket = socket?;
                Ok::<_, io::Error>(
                    timeout(HANDSHAKE_TIMEOUT, acceptor.accept(socket))
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .filter(|stream| stream.get_ref().1.alpn_protocol() == Some(b"h2")),
                )
            }
        })
        .buffer_unordered(32)
        .filter_map(|connection| async move { connection.transpose() })
}

/// Builds a deadline-bound request with explicit certificate sender and recipient bindings.
pub fn request<T>(body: T, sender: &str, target: &str, budget: Duration) -> Request<T> {
    let mut request = Request::new(body);
    request
        .metadata_mut()
        .insert(SENDER, sender.parse().expect("validated sender"));
    request
        .metadata_mut()
        .insert(TARGET, target.parse().expect("validated target"));
    request.set_timeout(budget);
    request
}

/// Identity and certificates established by the verified transport, with request bindings.
pub struct BoundPeer {
    identity: PeerIdentity,
    chain: Arc<Vec<CertificateDer<'static>>>,
    deadline: Instant,
    recipient: String,
    bearer: Option<tonic::metadata::MetadataValue<tonic::metadata::Ascii>>,
    delegation: Option<tonic::metadata::MetadataValue<tonic::metadata::Ascii>>,
}

#[allow(clippy::result_large_err)]
impl BoundPeer {
    pub fn from_request<T>(request: &Request<T>, local: &str) -> Result<Self, Status> {
        let chain = peer_certificates(request)
            .ok_or_else(|| Status::unauthenticated("missing fabric certificate"))?;
        let identity = chain
            .first()
            .and_then(PeerIdentity::from_leaf)
            .ok_or_else(|| Status::unauthenticated("invalid fabric certificate identity"))?;
        let value = |name| {
            let mut values = request.metadata().get_all(name).into_iter();
            let first = values.next()?.to_str().ok()?;
            values.next().is_none().then_some(first)
        };
        authorize_peer(&identity, value(SENDER))?;
        if value(TARGET) != Some(local) {
            return Err(Status::permission_denied(
                "fabric request target does not match this node",
            ));
        }
        let budget = value("grpc-timeout")
            .and_then(grpc_timeout)
            .ok_or_else(|| Status::invalid_argument("a fabric request requires a deadline"))?;
        let peer = Self {
            identity,
            chain,
            deadline: Instant::now() + budget.min(RPC_TIMEOUT),
            recipient: local.into(),
            bearer: single_metadata(request, "authorization"),
            delegation: single_metadata(request, DELEGATION),
        };
        peer.ensure_current()?;
        Ok(peer)
    }

    pub fn node_id(&self) -> &str {
        self.identity.node_id()
    }

    pub fn require_kind(&self, kind: CredentialKind) -> Result<(), Status> {
        self.identity.require_kind(kind)
    }

    pub fn chain(&self) -> &[CertificateDer<'static>] {
        &self.chain
    }

    /// Returns the optional assignment identifier signed in the leaf subject.
    pub fn assignment_id(&self) -> Result<Option<String>, Status> {
        let invalid = || Status::unauthenticated("invalid fabric certificate assignment");
        let (_, cert) = parse_x509_certificate(self.chain[0].as_ref()).map_err(|_| invalid())?;
        let mut attributes = cert.subject().iter_by_oid(&OID_X509_SERIALNUMBER);
        let Some(attribute) = attributes.next() else {
            return Ok(None);
        };
        if attributes.next().is_some() {
            return Err(invalid());
        }
        attribute
            .as_str()
            .map(|id| Some(id.to_owned()))
            .map_err(|_| invalid())
    }

    /// Read the single bearer header carried on this authenticated request.
    pub fn bearer_token(&self) -> Option<&str> {
        let (scheme, token) = self.bearer.as_ref()?.to_str().ok()?.split_once(' ')?;
        (scheme.eq_ignore_ascii_case("Bearer")
            && !token.is_empty()
            && !token.bytes().any(|byte| byte.is_ascii_whitespace()))
        .then_some(token)
    }

    pub fn recipient(&self) -> &str {
        &self.recipient
    }

    pub fn delegation(&self) -> Option<&str> {
        self.delegation.as_ref()?.to_str().ok()
    }

    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    /// Rechecks an open stream before processing another message.
    pub fn ensure_current(&self) -> Result<(), Status> {
        if Instant::now() >= self.deadline {
            return Err(Status::deadline_exceeded("fabric request deadline elapsed"));
        }
        let (_, cert) = parse_x509_certificate(self.chain[0].as_ref())
            .map_err(|_| Status::unauthenticated("invalid fabric certificate"))?;
        if !cert.validity().is_valid() {
            return Err(Status::unauthenticated(
                "fabric certificate is outside its validity period",
            ));
        }
        Ok(())
    }
}

fn single_metadata<T>(
    request: &Request<T>,
    name: &'static str,
) -> Option<tonic::metadata::MetadataValue<tonic::metadata::Ascii>> {
    let mut values = request.metadata().get_all(name).into_iter();
    let mut value = values.next()?.clone();
    if values.next().is_some() {
        return None;
    }
    value.set_sensitive(true);
    Some(value)
}

fn grpc_timeout(value: &str) -> Option<Duration> {
    let (&unit, digits) = value.as_bytes().split_last()?;
    let amount = if !digits.is_empty() && digits.len() <= 8 && digits.iter().all(u8::is_ascii_digit)
    {
        std::str::from_utf8(digits).ok()?.parse::<u64>().ok()?
    } else {
        return None;
    };
    Some(match unit {
        b'H' => Duration::from_secs(amount * 3600),
        b'M' => Duration::from_secs(amount * 60),
        b'S' => Duration::from_secs(amount),
        b'm' => Duration::from_millis(amount),
        b'u' => Duration::from_micros(amount),
        b'n' => Duration::from_nanos(amount),
        _ => return None,
    })
}
