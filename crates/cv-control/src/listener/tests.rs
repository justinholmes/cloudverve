use std::{fs, future::pending, os::unix::fs::PermissionsExt};

use axum::routing::get;
use rustls::{pki_types::ServerName, ClientConfig, RootCertStore};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream},
    net::TcpStream,
};
use tokio_rustls::TlsConnector;

use super::*;

fn credentials() -> (tempfile::TempDir, TlsFiles, CertificateDer<'static>) {
    let directory = tempfile::tempdir().unwrap();
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["control.example.internal".into()]).unwrap();
    let files = TlsFiles {
        cert: directory.path().join("cert.pem"),
        key: directory.path().join("key.pem"),
    };
    fs::write(&files.cert, cert.pem()).unwrap();
    fs::write(&files.key, signing_key.serialize_pem()).unwrap();
    fs::set_permissions(&files.key, fs::Permissions::from_mode(0o600)).unwrap();
    (directory, files, cert.der().clone())
}

async fn assert_https(io: impl AsyncRead + AsyncWrite + Unpin, cert: CertificateDer<'static>) {
    timeout(Duration::from_secs(5), async {
        let mut roots = RootCertStore::empty();
        roots.add(cert).unwrap();
        let mut config = ClientConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let mut stream = TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("control.example.internal").unwrap(), io)
            .await
            .unwrap();
        assert_eq!(stream.get_ref().1.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
        assert_eq!(
            stream.get_ref().1.negotiated_key_exchange_group().unwrap().name(),
            rustls::NamedGroup::X25519MLKEM768,
        );
        assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"http/1.1".as_slice()));
        stream.write_all(b"GET /healthz HTTP/1.1\r\nHost: control.example.internal\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(response.ends_with("\r\n\r\nok"));
    }).await.unwrap();
}

fn health_router() -> Router {
    Router::new().route("/healthz", get(|| async { "ok" }))
}

struct DuplexListener(Option<DuplexStream>);

impl Listener for DuplexListener {
    type Io = DuplexStream;
    type Addr = ();

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.0.take() {
            Some(stream) => (stream, ()),
            None => pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(())
    }
}

#[tokio::test]
async fn tls_listener_serves() {
    let (_directory, files, cert) = credentials();
    let (client, server) = tokio::io::duplex(32 * 1024);
    let listener = TlsListener::new(DuplexListener(Some(server)), tls_config(&files).unwrap());
    let server = tokio::spawn(serve(listener, health_router(), pending()));
    assert_https(client, cert).await;
    server.abort();
    let _ = server.await;
}

#[tokio::test]
#[ignore = "Controller: requires TCP loopback sockets disabled in the workspace sandbox"]
async fn tls_socket_listener_controller() {
    let (_directory, files, cert) = credentials();
    let listener = BoundListener::bind(Listen::Tcp("127.0.0.1:0".parse().unwrap()), Some(files))
        .await
        .unwrap();
    let BoundListener::Tls(tls) = &listener else {
        panic!("expected TLS listener")
    };
    let address = tls.local_addr().unwrap();
    let server = tokio::spawn(listener.serve(health_router(), pending()));
    assert_https(TcpStream::connect(address).await.unwrap(), cert).await;
    server.abort();
    let _ = server.await;
}

#[test]
fn tls_key_must_be_owner_only() {
    let (_directory, files, _) = credentials();
    fs::set_permissions(&files.key, fs::Permissions::from_mode(0o640)).unwrap();
    assert_eq!(
        tls_config(&files).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
}
