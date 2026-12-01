use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        Mutex,
    },
    time::Instant,
};

use cv_bao::BaoError;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, SanType,
};
use rustls::{
    crypto::aws_lc_rs, pki_types::CertificateDer, server::Acceptor, version::TLS13, ClientConfig,
    ClientConnection, RootCertStore,
};
use tempfile::TempDir;
use time::OffsetDateTime;

use super::*;

const NODE: &str = "node.example.internal";
const START: u64 = 1_800_000_000;
const TTL: u64 = 72 * 60 * 60;
const RENEWAL_AGE: u64 = 48 * 60 * 60;
const SCHEMES: &[SignatureScheme] = &[SignatureScheme::ECDSA_NISTP256_SHA256];

#[derive(Debug, Eq, PartialEq)]
enum Event {
    BootstrapSign,
    CertLogin(Option<CertificateDer<'static>>),
    CertSign,
}

struct MockBao {
    issuer: Issuer<'static, KeyPair>,
    ca_pem: String,
    now: Arc<AtomicU64>,
    offline: AtomicBool,
    events: Mutex<Vec<Event>>,
}

impl MockBao {
    fn sign_csr(&self, csr: &str, issued_at: u64) -> IssuedCertificate {
        // Parsing through rcgen verifies the CSR signature and signs its public key.
        let mut request = CertificateSigningRequestParams::from_pem(csr).unwrap();
        assert_eq!(
            request.params.distinguished_name.get(&DnType::CommonName),
            Some(&rcgen::DnValue::Utf8String(NODE.into()))
        );
        assert_eq!(
            request.params.subject_alt_names,
            ["cloudverve-fabric", NODE].map(|name| SanType::DnsName(name.try_into().unwrap()))
        );
        request.params.not_before = OffsetDateTime::from_unix_timestamp(issued_at as i64).unwrap();
        request.params.not_after = request.params.not_before + time::Duration::seconds(TTL as i64);
        request.params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let leaf = request.signed_by(&self.issuer).unwrap();
        IssuedCertificate {
            certificate: leaf.pem(),
            issuing_ca: self.ca_pem.clone(),
            ca_chain: vec![self.ca_pem.clone()],
            serial_number: "01".into(),
            expiration: issued_at + TTL,
        }
    }

    fn check_reachable(&self) -> Result<()> {
        if self.offline.load(Relaxed) {
            return Err(BaoError::Transport.into());
        }
        Ok(())
    }
}

struct MockSession {
    bao: Arc<MockBao>,
    resolver: Option<Arc<dyn ResolvesClientCert>>,
}

impl SigningSession for MockSession {
    async fn login(&self) -> Result<()> {
        let resolver = self
            .resolver
            .as_ref()
            .expect("background login uses cert auth");
        let leaf = resolve_client(resolver.as_ref()).map(|identity| identity.cert[0].clone());
        let has_cert = leaf.is_some();
        self.bao.events.lock().unwrap().push(Event::CertLogin(leaf));
        self.bao.check_reachable()?;
        if !has_cert {
            return Err(BaoError::PermissionDenied.into());
        }
        Ok(())
    }

    async fn sign(
        &self,
        mount: &str,
        role: &str,
        csr: &str,
        ttl: &str,
    ) -> Result<IssuedCertificate> {
        assert_eq!((mount, role, ttl), ("pki/fabric", "fabric-node", "72h"));
        self.bao
            .events
            .lock()
            .unwrap()
            .push(if self.resolver.is_some() {
                Event::CertSign
            } else {
                Event::BootstrapSign
            });
        self.bao.check_reachable()?;
        Ok(self.bao.sign_csr(csr, self.bao.now.load(Relaxed)))
    }
}

struct Fixture {
    dir: TempDir,
    bao: Arc<MockBao>,
}

impl Fixture {
    fn new() -> Self {
        let mut ca = CertificateParams::default();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let ca_pem = ca.self_signed(&key).unwrap().pem();
        Self {
            dir: tempfile::tempdir().unwrap(),
            bao: Arc::new(MockBao {
                issuer: Issuer::new(ca, key),
                ca_pem,
                now: Arc::new(AtomicU64::new(START)),
                offline: AtomicBool::new(false),
                events: Mutex::new(Vec::new()),
            }),
        }
    }

    fn cache(&self) -> PathBuf {
        self.dir.path().join("node.identity")
    }

    fn seed(&self, issued_at: u64) -> CertificateDer<'static> {
        let (csr, key) = certificate::create_request(NODE).unwrap();
        let chain = certificate::issued_chain(&self.bao.sign_csr(&csr, issued_at)).unwrap();
        cache::store(&self.cache(), key.as_ref(), &chain).unwrap();
        chain[0].clone()
    }

    async fn load(&self, bootstrap: bool) -> Result<NodeIdentity> {
        let cfg = NodePkiConfig {
            node_id: NODE.into(),
            cache_path: self.cache(),
            openbao: OpenBaoConfig {
                addr: "https://openbao.example.internal".parse().unwrap(),
                ca_pem: self.dir.path().join("ca.pem"),
                timeout: Duration::from_secs(5),
            },
            pki_mount: "pki/fabric".into(),
            pki_role: FABRIC_NODE_ROLE.into(),
            cert_auth_mount: "auth-fabric/cert".into(),
            approle: bootstrap.then(|| AppRoleConfig {
                auth_mount: "auth-fabric/bootstrap".into(),
                role_name: "fabric-bootstrap".into(),
                role_id: "mock-role".into(),
                secret_id_file: self.dir.path().join("wrapped"),
                secret_id_lookup_token: None,
            }),
        };
        let bao = Arc::clone(&self.bao);
        let now = Arc::clone(&self.bao.now);
        NodeIdentity::load(
            cfg,
            move |auth, mount| {
                let resolver = match auth {
                    AuthMethod::AppRole { role_name, .. } => {
                        assert_eq!(mount, "auth-fabric/bootstrap");
                        assert_eq!(role_name, "fabric-bootstrap");
                        None
                    }
                    AuthMethod::CertResolver(resolver) => {
                        assert_eq!(mount, "auth-fabric/cert");
                        Some(resolver)
                    }
                    _ => panic!("unexpected authentication method"),
                };
                Ok(MockSession {
                    bao: Arc::clone(&bao),
                    resolver,
                })
            },
            Arc::new(move || now.load(Relaxed)),
        )
        .await
    }

    fn set_time(&self, timestamp: u64) {
        self.bao.now.store(timestamp, Relaxed);
    }

    fn set_offline(&self, offline: bool) {
        self.bao.offline.store(offline, Relaxed);
    }

    async fn wait_for_events(&self, count: usize) {
        eventually(|| self.bao.events.lock().unwrap().len() >= count).await;
    }
}

async fn eventually(check: impl Fn() -> bool) {
    // Wall-clock limit also bounds waits for blocking filesystem work with paused Tokio time.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !check() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for the renewal worker"
        );
        tokio::task::yield_now().await;
    }
}

fn resolve_client(resolver: &dyn ResolvesClientCert) -> Option<Arc<CertifiedKey>> {
    resolver.resolve(&[], SCHEMES)
}

fn resolve_server(resolver: &dyn ResolvesServerCert) -> Option<Arc<CertifiedKey>> {
    // Let rustls parse a real ClientHello without opening any sockets.
    let config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    let mut client = ClientConnection::new(Arc::new(config), NODE.try_into().unwrap()).unwrap();
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    let mut acceptor = Acceptor::default();
    acceptor.read_tls(&mut hello.as_slice()).unwrap();
    let accepted = acceptor.accept().unwrap().unwrap();
    resolver.resolve(accepted.client_hello())
}

#[tokio::test(start_paused = true)]
async fn bootstrap_with_approle_then_cert_auth() {
    let fixture = Fixture::new();
    let identity = fixture.load(true).await.unwrap();
    let certified = resolve_client(identity.client_resolver().as_ref()).unwrap();
    certified.keys_match().unwrap();
    assert_eq!(certified.cert.len(), 2);
    assert_eq!(
        cache::load(&fixture.cache(), NODE).unwrap().certified.cert,
        certified.cert
    );
    fixture.wait_for_events(2).await;
    assert_eq!(
        *fixture.bao.events.lock().unwrap(),
        [
            Event::BootstrapSign,
            Event::CertLogin(Some(certified.cert[0].clone()))
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn boot_with_openbao_down_uses_cached_cert() {
    let fixture = Fixture::new();
    let original = fixture.seed(START);
    fixture.set_time(START + RENEWAL_AGE);
    fixture.set_offline(true);
    let identity = fixture.load(false).await.unwrap();
    let resolver = identity.client_resolver();
    assert_eq!(resolve_client(resolver.as_ref()).unwrap().cert[0], original);
    fixture.wait_for_events(1).await;
    assert_eq!(
        *fixture.bao.events.lock().unwrap(),
        [Event::CertLogin(Some(original.clone()))]
    );

    fixture.set_offline(false);
    tokio::time::advance(MIN_RETRY).await;
    eventually(|| resolve_client(resolver.as_ref()).unwrap().cert[0] != original).await;
    assert_eq!(
        *fixture.bao.events.lock().unwrap(),
        [
            Event::CertLogin(Some(original.clone())),
            Event::CertLogin(Some(original)),
            Event::CertSign,
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn expired_cache_and_openbao_down_fails_closed() {
    let fixture = Fixture::new();
    let original = fixture.seed(START);
    fixture.set_time(START + TTL);
    fixture.set_offline(true);
    assert!(matches!(
        fixture.load(true).await,
        Err(Error::OpenBao(BaoError::Transport))
    ));
    assert_eq!(*fixture.bao.events.lock().unwrap(), [Event::BootstrapSign]);
    assert_eq!(
        cache::load(&fixture.cache(), NODE).unwrap().certified.cert[0],
        original
    );
}

#[tokio::test(start_paused = true)]
async fn renewal_swaps_resolver_without_restart() {
    let fixture = Fixture::new();
    let identity = fixture.load(true).await.unwrap();
    let client = identity.client_resolver();
    let server = identity.server_resolver();
    let original = resolve_client(client.as_ref()).unwrap();
    assert!(Arc::ptr_eq(
        &original,
        &resolve_server(server.as_ref()).unwrap()
    ));
    fixture.wait_for_events(2).await;

    fixture.set_time(START + RENEWAL_AGE - 1);
    tokio::time::advance(CLOCK_RECHECK).await;
    tokio::task::yield_now().await;
    assert_eq!(fixture.bao.events.lock().unwrap().len(), 2);
    assert!(Arc::ptr_eq(
        &original,
        &resolve_client(client.as_ref()).unwrap()
    ));

    fixture.set_time(START + RENEWAL_AGE);
    tokio::time::advance(MIN_RETRY).await;
    eventually(|| !Arc::ptr_eq(&original, &resolve_client(client.as_ref()).unwrap())).await;
    let renewed = resolve_client(client.as_ref()).unwrap();
    assert_ne!(renewed.key.public_key(), original.key.public_key());
    assert!(Arc::ptr_eq(
        &renewed,
        &resolve_server(server.as_ref()).unwrap()
    ));
    assert_eq!(
        cache::load(&fixture.cache(), NODE).unwrap().certified.cert,
        renewed.cert
    );

    tokio::time::advance(MIN_RETRY).await;
    fixture.wait_for_events(4).await;
    assert_eq!(
        fixture.bao.events.lock().unwrap()[2..],
        [
            Event::CertSign,
            Event::CertLogin(Some(renewed.cert[0].clone())),
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn expired_identity_stops_resolving_after_failed_renewal() {
    let fixture = Fixture::new();
    fixture.seed(START);
    fixture.set_time(START + RENEWAL_AGE);
    fixture.set_offline(true);
    let identity = fixture.load(false).await.unwrap();
    fixture.wait_for_events(1).await;
    let client = identity.client_resolver();
    let server = identity.server_resolver();
    fixture.set_time(START + TTL - 1);
    assert!(client.has_certs());
    assert!(resolve_server(server.as_ref()).is_some());
    fixture.set_time(START + TTL);
    assert!(!client.has_certs());
    assert!(resolve_client(client.as_ref()).is_none());
    assert!(resolve_server(server.as_ref()).is_none());
}

#[test]
fn cached_key_mode_0600_and_parent_synced() {
    let fixture = Fixture::new();
    let prior = fixture.seed(START);
    let path = fixture.cache();
    let original = fs::File::open(&path).unwrap();
    let (csr, key) = certificate::create_request(NODE).unwrap();
    let chain =
        certificate::issued_chain(&fixture.bao.sign_csr(&csr, START + RENEWAL_AGE)).unwrap();
    let mut synced = false;
    cache::store_and_sync(&path, key.as_ref(), &chain, |parent| {
        let directory = fs::metadata(fixture.dir.path())?;
        assert_eq!(parent.metadata()?.ino(), directory.ino());
        assert_eq!(parent.metadata()?.dev(), directory.dev());
        let updated = fs::metadata(&path)?;
        assert_eq!(updated.permissions().mode() & 0o7777, 0o600);
        assert_ne!(updated.ino(), original.metadata()?.ino());
        let certified = cache::load(&path, NODE).unwrap().certified;
        assert_eq!(certified.cert, chain);
        assert_ne!(certified.cert[0], prior);
        parent.sync_all()?;
        synced = true;
        Ok(())
    })
    .unwrap();
    assert!(synced);
}

#[test]
fn cache_rejects_mismatched_keys_and_permissive_files() {
    let fixture = Fixture::new();
    let (csr, _) = certificate::create_request(NODE).unwrap();
    let chain = certificate::issued_chain(&fixture.bao.sign_csr(&csr, START)).unwrap();
    let (_, other_key) = certificate::create_request(NODE).unwrap();
    let path = fixture.cache();
    cache::store(&path, other_key.as_ref(), &chain).unwrap();
    assert!(matches!(
        cache::load(&path, NODE),
        Err(Error::InvalidIdentity)
    ));

    fixture.seed(START);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        cache::load(&path, NODE),
        Err(Error::InvalidIdentity)
    ));
}
