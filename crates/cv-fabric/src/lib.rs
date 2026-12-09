//! Certificate-bound identities for mutually authenticated fabric RPCs.

use std::sync::Arc;

use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        verify_server_cert_signed_by_trust_anchor, verify_server_name, ResolvesClientCert,
    },
    crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms},
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::ParsedCertificate,
    CertificateError, ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
};
use tonic::{transport::server::TlsConnectInfo, Request, Status};
use x509_parser::{parse_x509_certificate, prelude::GeneralName};

pub mod network;
pub mod service;
pub mod transport;

#[allow(clippy::result_large_err)]
pub mod node {
    tonic::include_proto!("cloudverve.node.v1");
}

pub fn peer_certificates<T>(request: &Request<T>) -> Option<Arc<Vec<CertificateDer<'static>>>> {
    request.peer_certs().or_else(|| {
        request
            .extensions()
            .get::<TlsConnectInfo<()>>()
            .and_then(TlsConnectInfo::peer_certs)
    })
}

/// The shared DNS SAN on node certificates.
pub const FABRIC_NAME: &str = "cloudverve-fabric";
pub const META_NAME: &str = "cloudverve-meta";
pub const COMMAND_NAME: &str = "cloudverve-command";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialKind {
    Node,
    MetaPeer,
    Command,
}

impl CredentialKind {
    pub const fn san(self) -> &'static str {
        match self {
            Self::Node => FABRIC_NAME,
            Self::MetaPeer => META_NAME,
            Self::Command => COMMAND_NAME,
        }
    }
}

/// A node identity derived from an authenticated TLS peer's leaf certificate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerIdentity {
    node_id: String,
    kind: CredentialKind,
}

impl PeerIdentity {
    /// Extracts the identity from a tonic server request's TLS connection info.
    ///
    /// The server transport must require and verify client certificates.
    pub fn from_request<T>(request: &Request<T>) -> Result<Self, Status> {
        let chain = peer_certificates(request);
        let identity = chain
            .as_ref()
            .and_then(|chain| chain.first())
            .and_then(Self::from_leaf)
            .ok_or_else(|| Status::unauthenticated("missing or invalid fabric peer identity"))?;
        Ok(identity)
    }

    /// Parses a leaf's identity and credential kind. The transport verifies the chain.
    pub fn from_leaf(leaf: &CertificateDer<'_>) -> Option<Self> {
        let (node_id, kind) = certificate_identity(leaf)?;
        Some(Self {
            node_id: node_id.into(),
            kind,
        })
    }

    pub fn kind(&self) -> CredentialKind {
        self.kind
    }

    #[allow(clippy::result_large_err)]
    pub fn require_kind(&self, kind: CredentialKind) -> Result<(), Status> {
        if self.kind != kind {
            return Err(Status::permission_denied(
                "fabric credential kind is not authorized",
            ));
        }
        Ok(())
    }

    /// Returns the canonical node ID from the leaf.
    pub fn node_id(&self) -> &str {
        &self.node_id
    }
}

/// Checks the peer against an operator-authorized node ID. An absent binding denies access.
#[allow(clippy::result_large_err)]
pub fn authorize_peer(peer: &PeerIdentity, expected: Option<&str>) -> Result<(), Status> {
    if expected != Some(peer.node_id()) {
        return Err(Status::permission_denied("fabric peer is not authorized"));
    }
    Ok(())
}

pub use cv_iam::resource::valid_node_id;

/// Parses the canonical node DNS SAN from a fabric leaf. The caller verifies its TLS provenance.
pub fn certificate_node_id<'a>(leaf: &'a CertificateDer<'_>) -> Option<&'a str> {
    match certificate_identity(leaf)? {
        (node_id, CredentialKind::Node) => Some(node_id),
        _ => None,
    }
}

fn certificate_identity<'a>(leaf: &'a CertificateDer<'_>) -> Option<(&'a str, CredentialKind)> {
    let (remaining, cert) = parse_x509_certificate(leaf.as_ref()).ok()?;
    if !remaining.is_empty() || cert.is_ca() {
        return None;
    }
    let mut common_names = cert.tbs_certificate.subject.iter_common_name();
    let node_id = common_names.next()?.as_str().ok()?;
    if !valid_node_id(node_id) || common_names.next().is_some() {
        return None;
    }
    let san = cert.subject_alternative_name().ok()??;
    let [GeneralName::DNSName(first), GeneralName::DNSName(second)] =
        san.value.general_names.as_slice()
    else {
        return None;
    };
    let kind = [
        CredentialKind::Node,
        CredentialKind::MetaPeer,
        CredentialKind::Command,
    ]
    .into_iter()
    .find(|kind| {
        (*first == kind.san() && *second == node_id) || (*second == kind.san() && *first == node_id)
    })?;
    Some((node_id, kind))
}

/// Builds client configurations that verify the expected fabric identity with regional roots.
#[derive(Clone)]
pub struct ClientTls {
    roots: Arc<RootCertStore>,
    base: Arc<ClientConfig>,
}

impl ClientTls {
    /// Builds the shared TLS configuration for the supplied client identity and ALPN protocols.
    pub fn new(
        roots: RootCertStore,
        client_cert: Arc<dyn ResolvesClientCert>,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Self {
        let mut base = cv_tls::client_config(roots.clone(), Some(client_cert));
        Arc::make_mut(&mut base).alpn_protocols = alpn_protocols;
        Self {
            roots: Arc::new(roots),
            base,
        }
    }

    /// Pins a connection to a node ID independently of the address used to dial it.
    pub fn for_node(&self, expected: &str) -> Result<Arc<ClientConfig>, Error> {
        self.for_peer(expected, CredentialKind::Node)
    }

    /// Pins the server's node, credential, component and assignment.
    pub fn for_server(
        &self,
        expected: &str,
        kind: CredentialKind,
        binding: &ServerBinding,
    ) -> Result<Arc<ClientConfig>, Error> {
        if !cv_iam::resource::valid_uuid(&binding.assignment_id) {
            return Err(Error::General("invalid expected server assignment".into()));
        }
        self.for_identity(Some((expected, kind)), Some(binding.clone()))
    }

    /// Pins both the certificate node ID and the service credential kind.
    pub fn for_peer(
        &self,
        expected: &str,
        kind: CredentialKind,
    ) -> Result<Arc<ClientConfig>, Error> {
        self.for_identity(Some((expected, kind)), None)
    }

    pub fn for_https_server(&self, binding: &ServerBinding) -> Result<Arc<ClientConfig>, Error> {
        self.for_identity(None, Some(binding.clone()))
    }

    /// Pin the issuer to the control component and its CA-signed assignment.
    pub fn for_control_instance(
        &self,
        node: &str,
        assignment: &str,
    ) -> Result<Arc<ClientConfig>, Error> {
        if assignment.is_empty() {
            return Err(Error::General("missing control assignment".into()));
        }
        self.for_node_assignment(node, "control", assignment)
    }

    /// Pins the service and operator assignment carried in the verified server leaf.
    /// The roots supplied to this client belong to the recipient's region.
    pub fn for_node_assignment(
        &self,
        expected: &str,
        component: &str,
        assignment: &str,
    ) -> Result<Arc<ClientConfig>, Error> {
        self.for_server(
            expected,
            CredentialKind::Node,
            &ServerBinding {
                component: component.into(),
                assignment_id: assignment.into(),
            },
        )
    }

    fn for_identity(
        &self,
        expected: Option<(&str, CredentialKind)>,
        binding: Option<ServerBinding>,
    ) -> Result<Arc<ClientConfig>, Error> {
        if expected.is_some_and(|(node, _)| !valid_node_id(node))
            || binding.as_ref().is_some_and(|pin| {
                !cv_iam::resource::valid_uuid(&pin.assignment_id)
                    || !cv_iam::resource::valid_id(&pin.component)
            })
        {
            return Err(Error::General("invalid expected server identity".into()));
        }
        let mut config = (*self.base).clone();
        let algorithms = config.crypto_provider().signature_verification_algorithms;
        config
            .dangerous()
            .set_certificate_verifier(Arc::new(ServerIdentityVerifier {
                roots: Arc::clone(&self.roots),
                algorithms,
                expected: expected.map(|(node, kind)| (node.into(), kind)),
                binding,
            }));
        Ok(Arc::new(config))
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerBinding {
    pub component: String,
    pub assignment_id: String,
}

impl ServerBinding {
    pub fn from_leaf(leaf: &CertificateDer<'_>) -> Option<Self> {
        use x509_parser::oid_registry::OID_X509_SERIALNUMBER;

        let (_, cert) = parse_x509_certificate(leaf.as_ref()).ok()?;
        let subject = cert.subject();
        let mut components = subject.iter_organizational_unit();
        let component = components.next()?.as_str().ok()?;
        let mut assignments = subject.iter_by_oid(&OID_X509_SERIALNUMBER);
        let assignment_id = assignments.next()?.as_str().ok()?;
        if components.next().is_some()
            || assignments.next().is_some()
            || !cv_iam::resource::valid_id(component)
            || !cv_iam::resource::valid_uuid(assignment_id)
        {
            return None;
        }
        Some(Self {
            component: component.into(),
            assignment_id: assignment_id.into(),
        })
    }
}

#[derive(Debug)]
struct ServerIdentityVerifier {
    roots: Arc<RootCertStore>,
    algorithms: WebPkiSupportedAlgorithms,
    expected: Option<(String, CredentialKind)>,
    binding: Option<ServerBinding>,
}

impl ServerCertVerifier for ServerIdentityVerifier {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let parsed = ParsedCertificate::try_from(leaf)?;
        verify_server_cert_signed_by_trust_anchor(
            &parsed,
            &self.roots,
            intermediates,
            now,
            self.algorithms.all,
        )?;
        if self.expected.is_none() {
            verify_server_name(&parsed, server_name)?;
        }
        if self
            .expected
            .as_ref()
            .is_some_and(|(node, kind)| certificate_identity(leaf) != Some((node.as_str(), *kind)))
            || self
                .binding
                .as_ref()
                .is_some_and(|expected| ServerBinding::from_leaf(leaf).as_ref() != Some(expected))
        {
            return Err(CertificateError::ApplicationVerificationFailure.into());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, signature, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests;
