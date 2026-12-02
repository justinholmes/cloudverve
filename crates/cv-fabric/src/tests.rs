use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::{
    crypto::aws_lc_rs::sign::any_supported_type,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
    sign::{CertifiedKey, SingleCertAndKey},
};
use tokio::io::{duplex, DuplexStream};
use tokio_rustls::{client::TlsStream, TlsAcceptor, TlsConnector};
use tonic::{transport::server::Connected, Code};

use super::*;

fn ca(name: &str) -> (RootCertStore, Issuer<'static, KeyPair>) {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let key = KeyPair::generate().unwrap();
    let mut roots = RootCertStore::empty();
    roots
        .add(params.self_signed(&key).unwrap().der().clone())
        .unwrap();
    (roots, Issuer::new(params, key))
}

fn leaf(
    issuer: &Issuer<'_, KeyPair>,
    cn: &str,
    sans: &[&str],
) -> (CertificateDer<'static>, Arc<SingleCertAndKey>) {
    let mut params =
        CertificateParams::new(sans.iter().map(|san| san.to_string()).collect::<Vec<_>>()).unwrap();
    params.distinguished_name.push(DnType::CommonName, cn);
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ClientAuth,
        ExtendedKeyUsagePurpose::ServerAuth,
    ];
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, issuer).unwrap().der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let certified = CertifiedKey::new(vec![cert.clone()], any_supported_type(&key).unwrap());
    (cert, Arc::new(SingleCertAndKey::from(certified)))
}

#[test]
fn only_canonical_node_labels_are_valid() {
    for valid in ["a", "a0", "0a", "node-1", "1-2"] {
        assert!(valid_node_id(valid), "{valid}");
    }
    for invalid in [
        "",
        "123",
        "cloudverve-fabric",
        "Node-1",
        "-node",
        "node-",
        "node.a",
        "a_b",
    ] {
        assert!(!valid_node_id(invalid), "{invalid}");
    }
    assert!(valid_node_id(&"a".repeat(63)));
    assert!(!valid_node_id(&"a".repeat(64)));
}

#[test]
fn requires_matching_common_name_and_exact_dns_sans() {
    let (_, issuer) = ca("fabric-ca");
    let name = "node-a";
    for sans in [[FABRIC_NAME, name], [name, FABRIC_NAME]] {
        assert_eq!(
            certificate_identity(&leaf(&issuer, name, &sans).0),
            Some((name, CredentialKind::Node))
        );
    }
    for (cn, sans) in [
        (name, vec![FABRIC_NAME]),
        (name, vec![FABRIC_NAME, "node-b"]),
        (name, vec![FABRIC_NAME, "NODE-A"]),
        (name, vec![FABRIC_NAME, name, "node-b"]),
        (name, vec![FABRIC_NAME, name, "127.0.0.1"]),
        (name, vec![FABRIC_NAME, FABRIC_NAME]),
        ("Node-a", vec![FABRIC_NAME, "Node-a"]),
        (FABRIC_NAME, vec![FABRIC_NAME, FABRIC_NAME]),
    ] {
        assert_eq!(certificate_identity(&leaf(&issuer, cn, &sans).0), None);
    }
}

#[tokio::test]
async fn peer_identity_comes_from_verified_client_leaf() {
    let (roots, issuer) = ca("fabric-ca");
    let (_, server) = leaf(&issuer, "node-b", &[FABRIC_NAME, "node-b"]);
    let (_, client) = leaf(&issuer, "node-a", &[FABRIC_NAME, "node-a"]);
    let server =
        cv_tls::server_config(server, cv_tls::ClientAuth::Required(roots.clone())).unwrap();
    let client = ClientTls::new(roots, client, vec![])
        .for_node("node-b")
        .unwrap();
    let (server_io, client_io) = duplex(16 * 1024);
    let (server, client) = tokio::join!(
        TlsAcceptor::from(server).accept(server_io),
        TlsConnector::from(client).connect(ServerName::try_from("127.0.0.1").unwrap(), client_io),
    );
    let _client = client.unwrap();
    let mut request = Request::new(());
    request
        .metadata_mut()
        .insert("node-id", "node-b".parse().unwrap());
    assert_eq!(
        PeerIdentity::from_request(&request).unwrap_err().code(),
        Code::Unauthenticated
    );
    request
        .extensions_mut()
        .insert(server.unwrap().connect_info());
    let peer = PeerIdentity::from_request(&request).unwrap();
    assert_eq!(peer.node_id(), "node-a");
    authorize_peer(&peer, Some("node-a")).unwrap();
    for expected in [None, Some("node-b")] {
        assert_eq!(
            authorize_peer(&peer, expected).unwrap_err().code(),
            Code::PermissionDenied
        );
    }
}

async fn connect(
    roots: RootCertStore,
    server: Arc<SingleCertAndKey>,
    client: Arc<SingleCertAndKey>,
    expected: &str,
) -> std::io::Result<TlsStream<DuplexStream>> {
    let server =
        cv_tls::server_config(server, cv_tls::ClientAuth::Required(roots.clone())).unwrap();
    let client = ClientTls::new(roots, client, vec![])
        .for_node(expected)
        .unwrap();
    let (server_io, client_io) = duplex(16 * 1024);
    let (_, result) = tokio::join!(
        TlsAcceptor::from(server).accept(server_io),
        TlsConnector::from(client).connect(ServerName::try_from("127.0.0.1").unwrap(), client_io),
    );
    result
}

#[tokio::test]
async fn server_verification_checks_both_chain_and_node_id() {
    let (roots, issuer) = ca("fabric-ca");
    let (_, other_issuer) = ca("other-ca");
    let (_, server) = leaf(&issuer, "node-b", &[FABRIC_NAME, "node-b"]);
    let (_, client) = leaf(&issuer, "node-a", &[FABRIC_NAME, "node-a"]);
    let (_, impostor) = leaf(&other_issuer, "node-b", &[FABRIC_NAME, "node-b"]);
    connect(roots.clone(), server.clone(), client.clone(), "node-b")
        .await
        .unwrap();
    for (server, expected, certificate_error) in [
        (
            server,
            "node-c",
            CertificateError::ApplicationVerificationFailure,
        ),
        (impostor, "node-b", CertificateError::UnknownIssuer),
    ] {
        let error = connect(roots.clone(), server, client.clone(), expected)
            .await
            .unwrap_err();
        assert_eq!(
            error
                .get_ref()
                .and_then(|source| source.downcast_ref::<Error>()),
            Some(&Error::InvalidCertificate(certificate_error)),
        );
    }
}

#[test]
fn service_markers_classify_credentials_and_cannot_be_node_ids() {
    let (_, issuer) = ca("regional-ca");
    let name = "node-a";
    for kind in [
        CredentialKind::Node,
        CredentialKind::MetaPeer,
        CredentialKind::Command,
    ] {
        assert!(!valid_node_id(kind.san()));
        for sans in [[kind.san(), name], [name, kind.san()]] {
            let (cert, _) = leaf(&issuer, name, &sans);
            let identity = PeerIdentity::from_leaf(&cert).unwrap();
            assert_eq!(identity.kind(), kind);
            assert_eq!(identity.node_id(), name);
        }
    }
    let (mixed, _) = leaf(&issuer, name, &[name, META_NAME, FABRIC_NAME]);
    assert!(PeerIdentity::from_leaf(&mixed).is_none());
}

mod networking;
