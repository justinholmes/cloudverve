use std::{
    fs::{self, OpenOptions},
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use axum::{extract::State, http::Method, response::IntoResponse, serve::Listener, Json};
use cv_bao::{AuthMethod, BaoConfig};
use cv_tls::{load_cert_resolver, load_roots, server_config, ClientAuth};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use tokio_rustls::{server::TlsStream, TlsAcceptor};

use super::*;

struct TlsListener(TcpListener, TlsAcceptor);

impl Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (tcp, address) = self.0.accept().await.unwrap();
            if let Ok(stream) = self.1.accept(tcp).await {
                assert!(stream.get_ref().1.peer_certificates().is_some());
                return (stream, address);
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
}

#[derive(Default)]
struct Kv {
    unavailable: AtomicBool,
    items: Mutex<BTreeMap<String, Option<Value>>>,
}

async fn openbao(State(kv): State<Arc<Kv>>, request: Request<Body>) -> Response {
    let (parts, body) = request.into_parts();
    let path = parts.uri.path();
    if path == "/v1/auth/service-cert/login" {
        assert_eq!(parts.method, Method::POST);
        return Json(json!({"auth": {
            "client_token": "test-session",
            "lease_duration": 120,
            "renewable": false
        }}))
        .into_response();
    }
    if kv.unavailable.load(Ordering::SeqCst) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"errors":[MARKER, STANDARD.encode(MARKER)]})),
        )
            .into_response();
    }
    let (kind, path) = path
        .strip_prefix("/v1/fixture-kv/")
        .unwrap()
        .split_once('/')
        .unwrap();
    assert!(path.starts_with("cloudverve/secrets/sample-project/export-key/"));
    let version_metadata = json!({
        "version": 1, "created_time": "", "deletion_time": "", "destroyed": false
    });
    let bytes = to_bytes(body, usize::MAX).await.unwrap();
    let mut items = kv.items.lock().unwrap();
    match (parts.method, kind) {
        (Method::POST, "data") => {
            let input: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(input["options"]["cas"], 0);
            if items.contains_key(path) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"errors":["check-and-set parameter did not match the current version"]})),
                ).into_response();
            }
            items.insert(path.into(), Some(input["data"].clone()));
            Json(json!({"data": version_metadata})).into_response()
        }
        (Method::GET, "data") => {
            assert_eq!(parts.uri.query(), Some("version=1"));
            match items.get(path).and_then(Option::as_ref) {
                Some(value) => Json(json!({"data": {"data": value, "metadata": version_metadata}}))
                    .into_response(),
                None => StatusCode::NOT_FOUND.into_response(),
            }
        }
        (Method::POST, "destroy") => {
            assert_eq!(
                serde_json::from_slice::<Value>(&bytes).unwrap(),
                json!({"versions": [1]})
            );
            items.get_mut(path).unwrap().take();
            StatusCode::NO_CONTENT.into_response()
        }
        _ => panic!("Unexpected test KV request"),
    }
}

struct Mock {
    _files: tempfile::TempDir,
    server: JoinHandle<io::Result<()>>,
    kv: Arc<Kv>,
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Mock {
    async fn start() -> (Self, BaoClient) {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("test requires loopback TCP");
        let address = format!("https://localhost:{}", tcp.local_addr().unwrap().port());
        let files = tempfile::tempdir().unwrap();
        let ca = files.path().join("ca.pem");
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        fs::write(&ca, params.self_signed(&key).unwrap().pem()).unwrap();
        let issuer = Issuer::new(params, key);
        let issue = |id, usage| {
            let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
            params.extended_key_usages = vec![usage];
            let key = KeyPair::generate().unwrap();
            let cert = files.path().join(format!("{id}.pem"));
            let private = files.path().join(format!("{id}-key.pem"));
            fs::write(&cert, params.signed_by(&key, &issuer).unwrap().pem()).unwrap();
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options
                .open(&private)
                .unwrap()
                .write_all(key.serialize_pem().as_bytes())
                .unwrap();
            (cert, private)
        };
        let (cert, key) = issue("server", ExtendedKeyUsagePurpose::ServerAuth);
        let acceptor = TlsAcceptor::from(
            server_config(
                load_cert_resolver(&cert, &key).unwrap(),
                ClientAuth::Required(load_roots(&ca).unwrap()),
            )
            .unwrap(),
        );
        let (cert, key) = issue("client", ExtendedKeyUsagePurpose::ClientAuth);
        let client = BaoClient::new_with_auth_mount(
            BaoConfig {
                addr: address.parse().unwrap(),
                ca_pem: ca,
                timeout: Duration::from_secs(3),
                auth: AuthMethod::Cert { cert, key },
                max_response_bytes: None,
            },
            "service-cert",
        )
        .unwrap();
        let kv = Arc::new(Kv::default());
        let app = Router::new().fallback(openbao).with_state(kv.clone());
        let server =
            tokio::spawn(async move { axum::serve(TlsListener(tcp, acceptor), app).await });
        (
            Self {
                _files: files,
                server,
                kv,
            },
            client,
        )
    }
}

async fn start() -> (Mock, Secrets, Router) {
    let (mock, client) = Mock::start().await;
    let service = Secrets::with_payloads(
        Arc::new(MemStore::new()),
        Arc::new(KvPayloads {
            client,
            mount: "fixture-kv".into(),
        }),
        Arc::new(TracingRotationSink),
        None,
    );
    seed(&service).await;
    let router = router(service.clone(), Arc::new(TestVerifier));
    let root = format!("/v1/projects/{PROJECT}/secrets");
    let response = request(
        &router,
        "POST",
        &root,
        "admin",
        r#"{"secret_id":"export-key","secret":{}}"#,
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    (mock, service, router)
}

#[tokio::test]
#[ignore = "Controller: requires loopback TCP sockets"]
async fn tcp_version_roundtrip_over_tls() {
    let (mock, _, router) = start().await;
    let path = format!("/v1/{NAME}/versions");
    let encoded = STANDARD.encode(MARKER);
    let response = request(
        &router,
        "POST",
        &path,
        "admin",
        &json!({"data": encoded}).to_string(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let access = format!("{path}/latest:access");
    assert_eq!(
        request(&router, "POST", &access, "admin", "")
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let response = request(&router, "POST", &access, "reader", "").await;
    assert_eq!(response.status(), StatusCode::OK);
    let value = response_json(response).await;
    assert_eq!(value["name"], format!("{NAME}/versions/1"));
    assert_eq!(value["payload"]["data"], encoded);
    let response = request(&router, "POST", &format!("{path}/1:destroy"), "admin", "").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response_json(response).await["state"], "destroyed");
    let versions = mock.kv.items.lock().unwrap();
    assert_eq!(versions.len(), 1);
    assert!(versions.values().all(Option::is_none));
}

#[tokio::test]
#[ignore = "Controller: requires loopback TCP sockets"]
async fn tcp_openbao_unavailable_is_redacted_and_retryable() {
    let (mock, service, router) = start().await;
    let path = format!("/v1/{NAME}/versions");
    let encoded = STANDARD.encode(MARKER);
    let add = json!({"data": encoded}).to_string();
    mock.kv.unavailable.store(true, Ordering::SeqCst);
    let response = request(&router, "POST", &path, "admin", &add).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let value = response_json(response).await;
    assert_eq!(value["error"]["status"], "UNAVAILABLE");
    assert!(value["error"]["message"]
        .as_str()
        .unwrap()
        .contains("retry"));
    assert!(!value.to_string().contains(MARKER));
    assert!(!value.to_string().contains(&encoded));
    assert!(service
        .list_versions(&principal(ADMIN), NAME)
        .await
        .unwrap()
        .is_empty());

    mock.kv.unavailable.store(false, Ordering::SeqCst);
    let response = request(&router, "POST", &path, "admin", &add).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(
        response_json(response).await["name"],
        format!("{NAME}/versions/2")
    );

    service.delete(&principal(ADMIN), NAME).await.unwrap();
    let paths = mock.kv.items.lock().unwrap();
    assert_eq!(paths.len(), 2);
    assert!(paths.values().all(Option::is_none));
}
