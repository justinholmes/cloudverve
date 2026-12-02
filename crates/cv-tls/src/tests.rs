use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use rustls::{
    pki_types::{PrivatePkcs8KeyDer, ServerName},
    server::ServerSessionMemoryCache,
    version::TLS12,
    AlertDescription, Error, HandshakeKind, NamedGroup, ProtocolVersion,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    time::timeout,
};
use tokio_rustls::{client, server, TlsAcceptor, TlsConnector};

use super::*;

const NAME: &str = "example.internal";

struct Identities {
    roots: RootCertStore,
    server: Arc<SingleCertAndKey>,
    client: Arc<SingleCertAndKey>,
}

impl Identities {
    fn new(ca_name: &str) -> Self {
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, ca_name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let ca = params.self_signed(&key).unwrap();
        let issuer = Issuer::new(params, key);
        let mut roots = RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        Self {
            roots,
            server: identity(&issuer, ExtendedKeyUsagePurpose::ServerAuth),
            client: identity(&issuer, ExtendedKeyUsagePurpose::ClientAuth),
        }
    }
}

fn identity(issuer: &Issuer<'_, KeyPair>, usage: ExtendedKeyUsagePurpose) -> Arc<SingleCertAndKey> {
    let mut params = CertificateParams::new(vec![NAME.into()]).unwrap();
    params.extended_key_usages = vec![usage];
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, issuer).unwrap();
    let key = PrivatePkcs8KeyDer::from(key.serialize_der()).into();
    let certified = CertifiedKey::from_der(vec![cert.der().clone()], key, &provider()).unwrap();
    Arc::new(SingleCertAndKey::from(certified))
}

async fn handshake(
    server: Arc<ServerConfig>,
    client: Arc<ClientConfig>,
) -> (
    io::Result<server::TlsStream<DuplexStream>>,
    io::Result<client::TlsStream<DuplexStream>>,
) {
    let (server_io, client_io) = tokio::io::duplex(32 * 1024);
    timeout(Duration::from_secs(5), async {
        tokio::join!(
            TlsAcceptor::from(server).accept(server_io),
            TlsConnector::from(client).connect(ServerName::try_from(NAME).unwrap(), client_io),
        )
    })
    .await
    .expect("TLS handshake timed out")
}

fn assert_negotiated(session: &rustls::CommonState, group: NamedGroup) {
    assert_eq!(session.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(
        session.negotiated_key_exchange_group().unwrap().name(),
        group
    );
}

#[tokio::test]
async fn hybrid_group_negotiated() {
    let ids = Identities::new("Test CA");
    let server = server_config(ids.server, ClientAuth::None).unwrap();
    let client = client_config(ids.roots, None);
    let (server, client) = handshake(server, client).await;
    assert_negotiated(server.unwrap().get_ref().1, NamedGroup::X25519MLKEM768);
    assert_negotiated(client.unwrap().get_ref().1, NamedGroup::X25519MLKEM768);
}

#[tokio::test]
async fn tls12_refused() {
    let ids = Identities::new("Test CA");
    let server = server_config(ids.server.clone(), ClientAuth::None).unwrap();
    let legacy_client = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS12])
        .unwrap()
        .with_root_certificates(ids.roots.clone())
        .with_no_client_auth();
    let (_, client) = handshake(server, Arc::new(legacy_client)).await;
    let error = client.unwrap_err();
    assert_eq!(
        error.get_ref().unwrap().downcast_ref::<Error>(),
        Some(&Error::AlertReceived(AlertDescription::ProtocolVersion)),
    );

    let legacy_server = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(ids.server);
    let client = client_config(ids.roots, None);
    let (server, client) = handshake(Arc::new(legacy_server), client).await;
    assert!(server.is_err());
    assert!(client.is_err());
}

#[tokio::test]
async fn classical_client_falls_back_to_x25519() {
    let ids = Identities::new("Test CA");
    let server = server_config(ids.server, ClientAuth::None).unwrap();
    let mut classical = aws_lc_rs::default_provider();
    classical.kx_groups = vec![aws_lc_rs::kx_group::X25519];
    let client = ClientConfig::builder_with_provider(Arc::new(classical))
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(ids.roots)
        .with_no_client_auth();
    let (server, client) = handshake(server, Arc::new(client)).await;
    assert_negotiated(server.unwrap().get_ref().1, NamedGroup::X25519);
    assert_negotiated(client.unwrap().get_ref().1, NamedGroup::X25519);
}

#[tokio::test]
async fn client_cert_required_when_configured() {
    let ids = Identities::new("Test CA");
    let server = server_config(ids.server, ClientAuth::Required(ids.roots.clone())).unwrap();
    let (unauthenticated, _) =
        handshake(server.clone(), client_config(ids.roots.clone(), None)).await;
    let error = unauthenticated.unwrap_err();
    assert_eq!(
        error.get_ref().unwrap().downcast_ref::<Error>(),
        Some(&Error::NoCertificatesPresented),
    );

    let untrusted = client_config(ids.roots.clone(), Some(Identities::new("Other CA").client));
    let (unauthenticated, _) = handshake(server.clone(), untrusted).await;
    let error = unauthenticated.unwrap_err();
    assert_eq!(
        error.get_ref().unwrap().downcast_ref::<Error>(),
        Some(&Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer
        )),
    );

    let client = client_config(ids.roots, Some(ids.client));
    let (server, client) = handshake(server, client).await;
    assert!(server.unwrap().get_ref().1.peer_certificates().is_some());
    assert!(client.is_ok());
}

#[tokio::test]
async fn resumption_disabled_full_handshake_every_connection() {
    let ids = Identities::new("Test CA");
    let server = server_config(ids.server, ClientAuth::Required(ids.roots.clone())).unwrap();
    let client = client_config(ids.roots, Some(ids.client));
    assert!(!server.session_storage.can_cache());
    assert_eq!(server.send_tls13_tickets, 0);

    // Exercise the client policy independently against a server that issues tickets.
    let mut ticket_server = server.as_ref().clone();
    ticket_server.session_storage = ServerSessionMemoryCache::new(16);
    ticket_server.send_tls13_tickets = 2;

    for server in [server, Arc::new(ticket_server)] {
        for _ in 0..2 {
            let (server, client) = handshake(server.clone(), client.clone()).await;
            let mut server = server.unwrap();
            let mut client = client.unwrap();
            // Read application data so any preceding TLS 1.3 tickets are processed.
            timeout(Duration::from_secs(5), async {
                server.write_all(b"x").await.unwrap();
                server.flush().await.unwrap();
                assert_eq!(client.read_u8().await.unwrap(), b'x');
            })
            .await
            .unwrap();
            assert_eq!(
                server.get_ref().1.handshake_kind(),
                Some(HandshakeKind::Full)
            );
            assert_eq!(
                client.get_ref().1.handshake_kind(),
                Some(HandshakeKind::Full)
            );
        }
    }
}

#[cfg(unix)]
mod key_files {
    use std::{
        fs::{self, OpenOptions},
        io::{self, Write},
        os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt},
        path::Path,
    };

    use super::{load_private_key, KeyPair};

    fn write_key(path: &Path, pem: &str) {
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .unwrap()
            .write_all(pem.as_bytes())
            .unwrap();
    }

    #[test]
    fn symlinked_key_dir_ancestor_rejected() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("keys");
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let key = directory.join("key.pem");
        write_key(&key, &KeyPair::generate().unwrap().serialize_pem());
        assert!(load_private_key(&key).is_ok());

        let link = root.path().join("link");
        symlink(&directory, &link).unwrap();
        assert!(load_private_key(&link.join("./key.pem")).is_err());
    }

    #[test]
    fn group_writable_key_dir_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let key = directory.path().join("key.pem");
        write_key(&key, &KeyPair::generate().unwrap().serialize_pem());
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o770)).unwrap();
        assert_eq!(
            load_private_key(&key).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn multi_key_bundle_rejected() {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let key = directory.path().join("key.pem");
        let pem = KeyPair::generate().unwrap().serialize_pem();
        write_key(&key, &format!("\n {pem}\t\r\n"));
        assert!(load_private_key(&key).is_ok());

        for bundle in [
            format!("{pem}{pem}"),
            format!("{pem}unexpected trailing data\n"),
            format!("{} unexpected trailing data\n", pem.trim_end()),
            format!("{pem}-----BEGIN PRIVATE KEY-----\n"),
        ] {
            fs::write(&key, bundle).unwrap();
            assert_eq!(
                load_private_key(&key).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }
}
