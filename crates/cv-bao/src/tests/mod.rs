mod real;

use std::{
    fs, io,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use axum::{
    extract::Request,
    response::{IntoResponse, Response},
    serve::Listener,
    Json, Router,
};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use rustls::{
    crypto::aws_lc_rs, pki_types::PrivatePkcs8KeyDer, server::WebPkiClientVerifier, version::TLS13,
    RootCertStore, ServerConfig,
};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Notify,
    task::JoinHandle,
    time::{timeout, Instant},
};
use tokio_rustls::{server::TlsStream, TlsAcceptor};

use crate::{
    kv::KvSecret,
    transit::{CipherOptions, DecryptInput, EncryptInput, KeyType},
    *,
};

const MOCK_TOKEN: &str = "mock-session-value";

struct Mock {
    addr: Url,
    task: JoinHandle<io::Result<()>>,
}

impl Mock {
    fn serve(listener: impl Listener<Addr = SocketAddr>, router: Router, addr: Url) -> Self {
        let task = tokio::spawn(async move { axum::serve(listener, router).await });
        Self { addr, task }
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn test_client(addr: Url, method: AuthMethod) -> BaoClient {
    let transport = Transport::new(
        addr,
        Transport::builder(Duration::from_secs(5)),
        DEFAULT_MAX_RESPONSE_BYTES,
    )
    .unwrap();
    let mount = method.default_mount();
    BaoClient {
        inner: Arc::new(Session::new(transport, method, mount)),
    }
}

async fn mock_tcp() -> TcpListener {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("mock server requires loopback TCP")
}

async fn http_mock(router: Router) -> (Mock, BaoClient) {
    let tcp = mock_tcp().await;
    let addr = format!("http://{}", tcp.local_addr().unwrap())
        .parse()
        .unwrap();
    let server = Mock::serve(tcp, router, addr);
    let client = test_client(
        server.addr.clone(),
        AuthMethod::TestToken(MOCK_TOKEN.into()),
    );
    (server, client)
}

struct TestTls {
    dir: TempDir,
    cert_connections: Arc<AtomicUsize>,
    listener: TlsListener,
}

struct TlsListener {
    tcp: TcpListener,
    acceptor: TlsAcceptor,
    cert_connections: Arc<AtomicUsize>,
}

impl Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (tcp, addr) = self.tcp.accept().await.unwrap();
            if let Ok(tls) = self.acceptor.accept(tcp).await {
                let (_, session) = tls.get_ref();
                assert_eq!(
                    session.negotiated_key_exchange_group().unwrap().name(),
                    rustls::NamedGroup::X25519MLKEM768
                );
                if session.peer_certificates().is_some() {
                    self.cert_connections.fetch_add(1, Ordering::SeqCst);
                }
                return (tls, addr);
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tcp.local_addr()
    }
}

impl TestTls {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);

        let mut server_params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let server_key = KeyPair::generate().unwrap();
        let server_cert = server_params.signed_by(&server_key, &issuer).unwrap();

        let mut client_params = CertificateParams::default();
        client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let client_key = KeyPair::generate().unwrap();
        let client_cert = client_params.signed_by(&client_key, &issuer).unwrap();
        fs::write(dir.path().join("ca.pem"), ca_cert.pem()).unwrap();
        fs::write(dir.path().join("client.pem"), client_cert.pem()).unwrap();
        private_file(
            &dir.path().join("client-key.pem"),
            client_key.serialize_pem().as_bytes(),
        );
        private_file(&dir.path().join("wrapped"), b"mock-wrapping-value\n");

        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![
            aws_lc_rs::kx_group::X25519MLKEM768,
            aws_lc_rs::kx_group::X25519,
        ];
        let provider = Arc::new(provider);
        let mut roots = RootCertStore::empty();
        roots.add(ca_cert.der().clone()).unwrap();
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                .allow_unauthenticated()
                .build()
                .unwrap();
        let config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![server_cert.der().clone()],
                PrivatePkcs8KeyDer::from(server_key.serialize_der()).into(),
            )
            .unwrap();
        let cert_connections = Arc::new(AtomicUsize::new(0));
        let listener = TlsListener {
            tcp: mock_tcp().await,
            acceptor: TlsAcceptor::from(Arc::new(config)),
            cert_connections: Arc::clone(&cert_connections),
        };

        Self {
            dir,
            cert_connections,
            listener,
        }
    }

    fn serve(self, router: Router) -> (TempDir, Mock) {
        let port = self.listener.local_addr().unwrap().port();
        let addr = format!("https://localhost:{port}").parse().unwrap();
        (self.dir, Mock::serve(self.listener, router, addr))
    }
}

fn private_file(path: &Path, content: &[u8]) {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).unwrap().write_all(content).unwrap();
}

fn cert_method(dir: &Path) -> AuthMethod {
    AuthMethod::Cert {
        cert: dir.join("client.pem"),
        key: dir.join("client-key.pem"),
    }
}

#[cfg(unix)]
fn approle_method(dir: &Path, lookup_token: Option<&str>) -> AuthMethod {
    AuthMethod::AppRole {
        role_name: "bootstrap".into(),
        role_id: "mock-role-value".into(),
        secret_id_file: dir.join("wrapped"),
        secret_id_lookup_token: lookup_token.map(SecretString::from),
    }
}

fn tls_client(server: &Mock, dir: &Path, auth: AuthMethod) -> BaoClient {
    BaoClient::new(BaoConfig {
        addr: server.addr.clone(),
        ca_pem: dir.join("ca.pem"),
        timeout: Duration::from_secs(5),
        auth,
        max_response_bytes: None,
    })
    .unwrap()
}

fn auth_response(token: &str, ttl: u64, renewable: bool) -> Json<Value> {
    Json(json!({ "auth": {
        "client_token": token,
        "lease_duration": ttl,
        "renewable": renewable,
    }}))
}

fn denied() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({"errors": ["permission denied"]})),
    )
        .into_response()
}

fn key_metadata() -> Json<Value> {
    Json(json!({ "data": {
        "name": "example",
        "type": "aes256-gcm96",
        "latest_version": 1,
        "min_decryption_version": 1,
        "min_encryption_version": 0,
        "deletion_allowed": false,
        "keys": {"1": 123},
    }}))
}

#[cfg(unix)]
#[tokio::test]
async fn approle_login_then_cert_login() {
    let tls = TestTls::new().await;
    let cert_connections = Arc::clone(&tls.cert_connections);
    let app_logins = Arc::new(AtomicUsize::new(0));
    let app_logins_on_server = Arc::clone(&app_logins);
    let router = Router::new().fallback(move |headers: axum::http::HeaderMap, request: Request| {
        let cert_connections = Arc::clone(&cert_connections);
        let app_logins = Arc::clone(&app_logins_on_server);
        async move {
            assert_eq!(request.method(), Method::POST);
            match request.uri().path() {
                "/v1/sys/wrapping/lookup" => {
                    assert_eq!(headers[TOKEN_HEADER], "mock-wrapping-value");
                    Json(json!({"data": {"creation_path": "auth/approle/role/bootstrap/secret-id"}}))
                }
                "/v1/sys/wrapping/unwrap" => {
                    assert_eq!(cert_connections.load(Ordering::SeqCst), 0);
                    assert_eq!(headers[TOKEN_HEADER], "mock-wrapping-value");
                    Json(json!({"data": {"secret_id": "mock-unwrapped-value", "secret_id_num_uses": 1}}))
                }
                "/v1/auth/approle/role/bootstrap/secret-id/lookup" => {
                    assert_eq!(headers[TOKEN_HEADER], "mock-lookup-token");
                    let bytes = axum::body::to_bytes(request.into_body(), 4096)
                        .await
                        .unwrap();
                    assert_eq!(
                        serde_json::from_slice::<Value>(&bytes).unwrap(),
                        json!({"secret_id": "mock-unwrapped-value"})
                    );
                    Json(json!({"data": {"secret_id_num_uses": 1}}))
                }
                "/v1/auth/approle/login" => {
                    assert!(!headers.contains_key(TOKEN_HEADER));
                    let bytes = axum::body::to_bytes(request.into_body(), 4096)
                        .await
                        .unwrap();
                    assert_eq!(
                        serde_json::from_slice::<Value>(&bytes).unwrap(),
                        json!({
                            "role_id": "mock-role-value", "secret_id": "mock-unwrapped-value",
                        })
                    );
                    app_logins.fetch_add(1, Ordering::SeqCst);
                    auth_response("mock-approle-session", 60, true)
                }
                "/v1/auth/cert/login" => {
                    assert_eq!(app_logins.load(Ordering::SeqCst), 1);
                    assert_eq!(cert_connections.load(Ordering::SeqCst), 1);
                    assert!(!headers.contains_key(TOKEN_HEADER));
                    auth_response("mock-cert-session", 60, true)
                }
                _ => panic!("unexpected request path"),
            }
        }
    });
    let (dir, server) = tls.serve(router);
    let client = tls_client(
        &server,
        dir.path(),
        approle_method(dir.path(), Some("mock-lookup-token")),
    );
    client.login().await.unwrap();
    client.login().await.unwrap();
    assert_eq!(app_logins.load(Ordering::SeqCst), 1);
    let cert_client = tls_client(&server, dir.path(), cert_method(dir.path()));
    cert_client.login().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn custom_auth_mounts_with_client_cert_resolver() {
    use rustls::{
        pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
        sign::{CertifiedKey, SingleCertAndKey},
    };

    let tls = TestTls::new().await;
    let cert_connections = Arc::clone(&tls.cert_connections);
    let router = Router::new().fallback(move |request: Request| {
        let cert_connections = Arc::clone(&cert_connections);
        async move {
            match request.uri().path() {
                "/v1/sys/wrapping/lookup" => Json(json!({
                    "data": {"creation_path": "auth/fabric/bootstrap/role/bootstrap/secret-id"}
                })),
                "/v1/sys/wrapping/unwrap" => Json(json!({
                    "data": {"secret_id": "mock-unwrapped-value", "secret_id_num_uses": 1}
                })),
                "/v1/auth/fabric/bootstrap/login" => {
                    assert_eq!(cert_connections.load(Ordering::SeqCst), 0);
                    auth_response("mock-approle-session", 60, false)
                }
                "/v1/auth/fabric/cert/login" => {
                    assert_eq!(cert_connections.load(Ordering::SeqCst), 1);
                    auth_response("mock-cert-session", 60, false)
                }
                _ => panic!("unexpected request path"),
            }
        }
    });
    let (dir, server) = tls.serve(router);
    let connect = |auth, mount| {
        BaoClient::new_with_auth_mount(
            BaoConfig {
                addr: server.addr.clone(),
                ca_pem: dir.path().join("ca.pem"),
                timeout: Duration::from_secs(5),
                auth,
                max_response_bytes: None,
            },
            mount,
        )
        .unwrap()
    };
    connect(approle_method(dir.path(), None), "fabric/bootstrap")
        .login()
        .await
        .unwrap();

    let chain = vec![CertificateDer::from_pem_file(dir.path().join("client.pem")).unwrap()];
    let der = PrivateKeyDer::from_pem_file(dir.path().join("client-key.pem")).unwrap();
    let identity = CertifiedKey::from_der(chain, der, &aws_lc_rs::default_provider()).unwrap();
    let resolver = Arc::new(SingleCertAndKey::from(identity));
    connect(AuthMethod::CertResolver(resolver), "fabric/cert")
        .login()
        .await
        .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn wrong_creation_path_rejected() {
    let router = Router::new().fallback(|request: Request| async move {
        assert_eq!(request.method(), Method::POST);
        assert_eq!(request.uri().path(), "/v1/sys/wrapping/lookup");
        assert_eq!(request.headers()[TOKEN_HEADER], "mock-wrapping-value");
        Json(json!({"data": {"creation_path": "auth/approle/role/other/secret-id"}}))
    });
    let (dir, server) = TestTls::new().await.serve(router);
    let client = tls_client(&server, dir.path(), approle_method(dir.path(), None));
    assert_eq!(client.login().await, Err(BaoError::UnexpectedWrappingPath));
}

#[cfg(unix)]
#[tokio::test]
async fn reusable_secret_id_rejected() {
    let router = Router::new().fallback(|request: Request| async move {
        assert_eq!(request.method(), Method::POST);
        match request.uri().path() {
            "/v1/sys/wrapping/lookup" => {
                assert_eq!(request.headers()[TOKEN_HEADER], "mock-wrapping-value");
                Json(json!({"data": {"creation_path": "auth/approle/role/bootstrap/secret-id"}}))
                    .into_response()
            }
            "/v1/sys/wrapping/unwrap" => {
                assert_eq!(request.headers()[TOKEN_HEADER], "mock-wrapping-value");
                Json(
                    json!({"data": {"secret_id": "mock-unwrapped-value", "secret_id_num_uses": 0}}),
                )
                .into_response()
            }
            "/v1/auth/approle/role/bootstrap/secret-id/lookup" => {
                assert_eq!(request.headers()[TOKEN_HEADER], "mock-denied-token");
                denied()
            }
            _ => panic!("unexpected request path"),
        }
    });
    let (dir, server) = TestTls::new().await.serve(router);
    for token in [None, Some("mock-denied-token")] {
        let client = tls_client(&server, dir.path(), approle_method(dir.path(), token));
        let error = client.login().await.unwrap_err();
        assert_eq!(error, BaoError::SecretIdNotSingleUse);
        assert!(!error.to_string().contains("mock-unwrapped-value"));
    }
}

#[tokio::test]
async fn token_renewed_at_two_thirds() {
    let renewed = Arc::new(Notify::new());
    let renewed_on_server = Arc::clone(&renewed);
    let router = Router::new().fallback(move |request: Request| {
        let renewed = Arc::clone(&renewed_on_server);
        async move {
            match request.uri().path() {
                "/v1/auth/cert/login" => auth_response(MOCK_TOKEN, 3, true),
                "/v1/auth/token/renew-self" => {
                    assert_eq!(request.headers()[TOKEN_HEADER], MOCK_TOKEN);
                    renewed.notify_one();
                    auth_response(MOCK_TOKEN, 30, true)
                }
                _ => panic!("unexpected request path"),
            }
        }
    });
    let (dir, server) = TestTls::new().await.serve(router);
    let client = tls_client(&server, dir.path(), cert_method(dir.path()));
    let started = Instant::now();
    client.login().await.unwrap();
    timeout(Duration::from_secs(4), renewed.notified())
        .await
        .unwrap();
    assert!(started.elapsed() >= Duration::from_secs(2));
}

#[tokio::test]
async fn token_expiry_relogin_retries_reads_only() {
    let logins = Arc::new(AtomicUsize::new(0));
    let reads = Arc::new(AtomicUsize::new(0));
    let writes = Arc::new(AtomicUsize::new(0));
    let denied_reads = Arc::new(AtomicUsize::new(0));
    let router = Router::new().fallback({
        let (logins, reads, writes) =
            (Arc::clone(&logins), Arc::clone(&reads), Arc::clone(&writes));
        let denied_reads = Arc::clone(&denied_reads);
        move |request: Request| {
            let denied_reads = Arc::clone(&denied_reads);
            let (logins, reads, writes) =
                (Arc::clone(&logins), Arc::clone(&reads), Arc::clone(&writes));
            async move {
                match (request.method(), request.uri().path()) {
                    (&Method::POST, "/v1/auth/cert/login") => {
                        let n = 1 + logins.fetch_add(1, Ordering::SeqCst);
                        auth_response(&format!("mock-lease-{n}"), 60, false).into_response()
                    }
                    (&Method::GET, "/v1/transit/keys/example") => {
                        let read = reads.fetch_add(1, Ordering::SeqCst);
                        let expected_token = ["mock-lease-1", "mock-lease-2", "mock-lease-3"][read];
                        assert_eq!(request.headers()[TOKEN_HEADER], expected_token);
                        if read == 0 {
                            denied()
                        } else {
                            key_metadata().into_response()
                        }
                    }
                    (&Method::GET, "/v1/transit/keys/denied") => {
                        denied_reads.fetch_add(1, Ordering::SeqCst);
                        denied()
                    }
                    (&Method::POST, "/v1/transit/keys/example/rotate") => {
                        writes.fetch_add(1, Ordering::SeqCst);
                        assert_eq!(request.headers()[TOKEN_HEADER], "mock-lease-2");
                        denied()
                    }
                    _ => panic!("unexpected request"),
                }
            }
        }
    });
    let (dir, server) = TestTls::new().await.serve(router);
    let client = tls_client(&server, dir.path(), cert_method(dir.path()));
    let transit = client.transit("transit").unwrap();

    assert_eq!(transit.read_key("example").await.unwrap().latest_version, 1);
    assert_eq!(reads.load(Ordering::SeqCst), 2);
    assert_eq!(
        transit.rotate("example").await,
        Err(BaoError::PermissionDenied)
    );
    assert_eq!(writes.load(Ordering::SeqCst), 1);
    assert_eq!(transit.read_key("example").await.unwrap().latest_version, 1);
    assert_eq!(logins.load(Ordering::SeqCst), 3);
    assert_eq!(
        transit.read_key("denied").await.unwrap_err(),
        BaoError::PermissionDenied
    );
    assert_eq!(denied_reads.load(Ordering::SeqCst), 2);
    assert_eq!(logins.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn cancelled_refresh_then_concurrent_get_relogins() {
    #[derive(Default)]
    struct Sync {
        logins: AtomicUsize,
        second_read_started: Notify,
        first_refresh_started: Notify,
        finish_second_read: Notify,
    }

    let sync = Arc::new(Sync::default());
    let server_sync = Arc::clone(&sync);
    let router = Router::new().fallback(move |request: Request| {
        let sync = Arc::clone(&server_sync);
        async move {
            match request.uri().path() {
                "/v1/auth/cert/login" => match sync.logins.fetch_add(1, Ordering::SeqCst) {
                    0 => auth_response("mock-rejected-token", 60, false).into_response(),
                    1 => {
                        sync.first_refresh_started.notify_one();
                        std::future::pending().await
                    }
                    2 => auth_response("mock-replacement-token", 60, false).into_response(),
                    _ => panic!("unexpected login"),
                },
                "/v1/transit/keys/first" => {
                    assert_eq!(request.headers()[TOKEN_HEADER], "mock-rejected-token");
                    sync.second_read_started.notified().await;
                    denied()
                }
                "/v1/transit/keys/second" => {
                    match request.headers()[TOKEN_HEADER].to_str().unwrap() {
                        "mock-rejected-token" => {
                            sync.second_read_started.notify_one();
                            sync.finish_second_read.notified().await;
                            denied()
                        }
                        "mock-replacement-token" => key_metadata().into_response(),
                        _ => panic!("unexpected token"),
                    }
                }
                _ => panic!("unexpected request path"),
            }
        }
    });
    let (dir, server) = TestTls::new().await.serve(router);
    let client = tls_client(&server, dir.path(), cert_method(dir.path()));
    client.login().await.unwrap();
    let first = tokio::spawn({
        let client = client.clone();
        async move { client.transit("transit").unwrap().read_key("first").await }
    });
    let second =
        tokio::spawn(async move { client.transit("transit").unwrap().read_key("second").await });
    timeout(
        Duration::from_secs(3),
        sync.first_refresh_started.notified(),
    )
    .await
    .unwrap();
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    sync.finish_second_read.notify_one();
    let key = timeout(Duration::from_secs(3), second)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(key.latest_version, 1);
    assert_eq!(sync.logins.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn transit_batch_roundtrip() {
    let router = Router::new().fallback(|request: Request| async move {
        assert_eq!(request.headers()[TOKEN_HEADER], MOCK_TOKEN);
        assert_eq!(request.method(), Method::POST);
        let (parts, body) = request.into_parts();
        let body = axum::body::to_bytes(body, 4096).await.unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        match parts.uri.path() {
            "/v1/custom/transit/encrypt/example" => {
                assert_eq!(
                    body,
                    json!({"batch_input": [
                        {"plaintext": "YQ==", "associated_data": "YWFk", "key_version": 1},
                        {"plaintext": "Yg=="},
                    ]})
                );
                Json(json!({"data": {"batch_results": [
                    {"ciphertext": "vault:v1:one", "key_version": 1},
                    {"ciphertext": "vault:v1:two", "key_version": 1},
                ]}}))
                .into_response()
            }
            "/v1/custom/transit/decrypt/example" => {
                assert_eq!(
                    body,
                    json!({"batch_input": [
                        {"ciphertext": "vault:v1:one", "associated_data": "YWFk"},
                        {"ciphertext": "vault:v1:two"},
                        {"ciphertext": "bad"},
                    ]})
                );
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"data": {"batch_results": [
                        {"plaintext": "YQ=="},
                        {"plaintext": "Yg=="},
                        {"error": "invalid ciphertext"},
                    ]}})),
                )
                    .into_response()
            }
            _ => panic!("unexpected request path"),
        }
    });
    let (_server, client) = http_mock(router).await;
    let transit = client.transit("custom/transit").unwrap();
    let aad = || CipherOptions {
        associated_data: Some(b"aad"),
        ..Default::default()
    };
    let encrypted = transit
        .encrypt(
            "example",
            &[
                EncryptInput {
                    plaintext: b"a",
                    key_version: Some(1),
                    options: aad(),
                },
                EncryptInput {
                    plaintext: b"b",
                    key_version: None,
                    options: CipherOptions::default(),
                },
            ],
        )
        .await
        .unwrap();
    let ciphertext = |index: usize| encrypted[index].as_ref().unwrap().ciphertext.as_str();
    let decoded = transit
        .decrypt(
            "example",
            &[
                DecryptInput {
                    ciphertext: ciphertext(0),
                    options: aad(),
                },
                DecryptInput {
                    ciphertext: ciphertext(1),
                    options: CipherOptions::default(),
                },
                DecryptInput {
                    ciphertext: "bad",
                    options: CipherOptions::default(),
                },
            ],
        )
        .await
        .unwrap();
    assert_eq!(decoded[0].as_ref().unwrap().expose_secret(), b"a");
    assert_eq!(decoded[1].as_ref().unwrap().expose_secret(), b"b");
    assert_eq!(decoded[2].as_ref().unwrap_err(), &BaoError::BatchItem);
}

#[tokio::test]
async fn kv_cas_conflict_typed() {
    let router = Router::new().fallback(|request: Request| async move {
        assert_eq!(request.method(), Method::POST);
        assert_eq!(request.uri().path(), "/v1/secrets/data/project/example");
        let body = axum::body::to_bytes(request.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({
                "data": { "value": 5 }, "options": {"cas": 0},
            })
        );
        (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "errors": ["check-and-set parameter did not match the current version"],
            })),
        )
    });
    let (_server, client) = http_mock(router).await;
    let value = KvSecret::from_serializable(&json!({"value": 5})).unwrap();
    let error = client
        .kv("secrets")
        .unwrap()
        .put("project/example", &value, Some(0))
        .await
        .unwrap_err();
    assert_eq!(error, BaoError::CasConflict);
}

#[tokio::test]
async fn secret_never_in_debug_or_error() {
    const SECRET: &str = "mock-private-value";
    let router = Router::new()
        .fallback(|| async { (StatusCode::BAD_REQUEST, Json(json!({"errors": [SECRET]}))) });
    let (_server, client) = http_mock(router).await;
    let secret = KvSecret::from_serializable(&json!({"value": SECRET})).unwrap();
    assert!(!format!("{secret:?}").contains(SECRET));
    let error = client
        .kv("secrets")
        .unwrap()
        .put("example", &secret, Some(0))
        .await
        .unwrap_err();
    assert_eq!(error, BaoError::Http(StatusCode::BAD_REQUEST));
    assert!(!format!("{error:?} {error}").contains(SECRET));
}

#[test]
fn bounded_response_buffer_does_not_grow() {
    assert!(matches!(
        ResponseBuffer::new(Some(7), 6),
        Err(BaoError::ResponseTooLarge)
    ));
    for (length, limit) in [(None, 6), (Some(6), 12)] {
        let mut body = ResponseBuffer::new(length, limit).unwrap();
        let capacity = body.bytes.capacity();
        let allocation = body.bytes.as_ptr();
        body.append(b"abc").unwrap();
        body.append(b"def").unwrap();
        assert_eq!(body.append(b"g"), Err(BaoError::ResponseTooLarge));
        assert_eq!(&*body.bytes, b"abcdef");
        assert_eq!(body.bytes.capacity(), capacity);
        assert_eq!(body.bytes.as_ptr(), allocation);
    }
}

#[tokio::test]
async fn response_limit_applies_to_successes_and_errors() {
    let router = Router::new().fallback(|request: Request| async move {
        let status = if request.uri().path().ends_with("/failure") {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::OK
        };
        (status, "oversized")
    });
    let (server, mut client) = http_mock(router).await;
    Arc::get_mut(&mut client.inner)
        .unwrap()
        .transport
        .max_response_bytes = 8;
    let transit = client.transit("transit").unwrap();
    for key in ["success", "failure"] {
        assert_eq!(
            transit.read_key(key).await.unwrap_err(),
            BaoError::ResponseTooLarge
        );
    }
    drop(server);
}

#[test]
fn path_components_cannot_change_the_route() {
    let root = Url::parse("https://openbao.example.internal/").unwrap();
    for invalid in ["", ".", "..", "a/b", "a\\b"] {
        assert_eq!(
            append(root.clone(), ["v1", invalid]),
            Err(BaoError::InvalidPath)
        );
    }
    let url = append(root, ["v1", "a?b#c%d"]).unwrap();
    assert_eq!(url.path(), "/v1/a%3Fb%23c%25d");
    assert!(url.query().is_none());
    assert!(url.fragment().is_none());
}

#[test]
fn public_client_requires_https() {
    let config = BaoConfig {
        addr: "http://openbao.example.internal:8200".parse().unwrap(),
        ca_pem: PathBuf::from("server-ca.pem"),
        timeout: Duration::from_secs(1),
        max_response_bytes: None,
        auth: AuthMethod::AppRole {
            role_name: "bootstrap".into(),
            role_id: "mock-role-value".into(),
            secret_id_file: PathBuf::from("wrapped"),
            secret_id_lookup_token: None,
        },
    };
    assert!(matches!(
        BaoClient::new(config),
        Err(BaoError::Configuration(_))
    ));
}
