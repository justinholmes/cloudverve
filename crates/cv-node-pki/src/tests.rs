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
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::{pki_types::CertificateDer, server::Acceptor, ClientConnection, RootCertStore};
use tempfile::TempDir;
use time::OffsetDateTime;

use super::*;

const NODE: &str = "node-one";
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
    issuer_pem: String,
    root_pem: String,
    extra_chain_pem: Mutex<Option<&'static str>>,
    now: Arc<AtomicU64>,
    offline: AtomicBool,
    events: Mutex<Vec<Event>>,
}

impl MockBao {
    fn sign_csr(&self, csr: &str, issued_at: u64) -> IssuedCertificate {
        self.sign_csr_with(csr, issued_at, |_| {})
    }

    fn sign_csr_with(
        &self,
        csr: &str,
        issued_at: u64,
        configure_leaf: impl FnOnce(&mut CertificateParams),
    ) -> IssuedCertificate {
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
        request.params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let subject = &mut request.params.distinguished_name;
        if subject.get(&DnType::OrganizationalUnitName).is_none() {
            subject.push(DnType::OrganizationalUnitName, "node-agent");
            subject.push(
                DnType::CustomDnType(vec![2, 5, 4, 5]),
                Uuid::from_u128(1).to_string(),
            );
            subject.push(
                DnType::CustomDnType(vec![0, 9, 2342, 19200300, 100, 1, 1]),
                Uuid::from_u128(2).to_string(),
            );
        }
        request.params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        configure_leaf(&mut request.params);
        let expiration = request.params.not_after.unix_timestamp() as u64;
        let leaf = request.signed_by(&self.issuer).unwrap();
        IssuedCertificate {
            certificate: leaf.pem(),
            issuing_ca: self.issuer_pem.clone(),
            ca_chain: vec![self.issuer_pem.clone(), self.root_pem.clone()],
            serial_number: "01".into(),
            expiration,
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
        request: SigningRequest<'_>,
    ) -> Result<IssuedCertificate> {
        let SigningRequest::Node(request) = request else {
            panic!("expected a node signing request");
        };
        assert_eq!(
            (mount, role, request.ttl),
            ("pki/fabric", "fabric-node", "72h")
        );
        assert_eq!(request.common_name, NODE);
        assert_eq!(request.alt_names, format!("{FABRIC_NAME},{NODE}"));
        assert_eq!(request.serial_number, Uuid::from_u128(1).to_string());
        assert_eq!(request.user_ids, Uuid::from_u128(2).to_string());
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
        let mut issued = self.bao.sign_csr(request.csr, self.bao.now.load(Relaxed));
        if let Some(extra) = *self.bao.extra_chain_pem.lock().unwrap() {
            issued.ca_chain.push(extra.into());
        }
        Ok(issued)
    }
}

struct Fixture {
    dir: TempDir,
    bao: Arc<MockBao>,
}

impl Fixture {
    fn new() -> Self {
        let mut root = ca_params("Fabric Root");
        root.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
        let root_key = KeyPair::generate().unwrap();
        let root_pem = root.self_signed(&root_key).unwrap().pem();
        let root = Issuer::new(root, root_key);
        let issuer = ca_params("Fabric Issuer");
        let issuer_key = KeyPair::generate().unwrap();
        let issuer_pem = issuer.signed_by(&issuer_key, &root).unwrap().pem();
        let fixture = Self {
            dir: tempfile::tempdir().unwrap(),
            bao: Arc::new(MockBao {
                issuer: Issuer::new(issuer, issuer_key),
                issuer_pem,
                root_pem,
                extra_chain_pem: Mutex::new(None),
                now: Arc::new(AtomicU64::new(START)),
                offline: AtomicBool::new(false),
                events: Mutex::new(Vec::new()),
            }),
        };
        fs::write(fixture.trust(), &fixture.bao.root_pem).unwrap();
        fixture
    }

    fn cache(&self) -> PathBuf {
        self.dir.path().join("node.identity")
    }

    fn trust(&self) -> PathBuf {
        self.dir.path().join("node-ca.pem")
    }

    fn cached(&self, now: u64) -> Result<Identity> {
        let roots = certificate::load_roots(&self.trust()).unwrap();
        cache::load(&self.cache(), NODE, &roots, now)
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
            assignment_id: Uuid::from_u128(1),
            instance_id: Uuid::from_u128(2),
            cache_path: self.cache(),
            node_ca_pem: self.trust(),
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
            Arc::new(move || Duration::from_secs(now.load(Relaxed))),
            |low, high| low + (high - low) / 2,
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

fn ca_params(name: &str) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    params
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
    let config = cv_tls::client_config(RootCertStore::empty(), None);
    let mut client = ClientConnection::new(config, NODE.try_into().unwrap()).unwrap();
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
    assert_eq!(certified.cert.len(), 3);
    assert_eq!(
        fixture.cached(START).unwrap().certified.cert,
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

#[tokio::test]
async fn untrusted_issuer_rejected() {
    let fixture = Fixture::new();
    let other_ca = Fixture::new();
    fs::write(fixture.trust(), &other_ca.bao.root_pem).unwrap();

    assert!(matches!(
        fixture.load(true).await,
        Err(Error::UntrustedChain)
    ));
    assert!(!fixture.cache().exists());
    assert_eq!(*fixture.bao.events.lock().unwrap(), [Event::BootstrapSign]);
}

#[tokio::test]
async fn cached_chain_untrusted_rejected() {
    let fixture = Fixture::new();
    let original = fixture.seed(START);
    let other_ca = Fixture::new();
    fs::write(fixture.trust(), &other_ca.bao.root_pem).unwrap();

    assert!(matches!(
        fixture.load(false).await,
        Err(Error::UntrustedChain)
    ));
    assert!(fixture.bao.events.lock().unwrap().is_empty());
    fs::write(fixture.trust(), &fixture.bao.root_pem).unwrap();
    assert_eq!(fixture.cached(START).unwrap().certified.cert[0], original);
}

#[tokio::test]
async fn malformed_extra_chain_cert_rejected() {
    let fixture = Fixture::new();
    // The PEM decodes, but its DER contains an empty sequence rather than a certificate.
    *fixture.bao.extra_chain_pem.lock().unwrap() =
        Some("-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n");
    assert!(matches!(
        fixture.load(true).await,
        Err(Error::InvalidIdentity)
    ));
    assert!(!fixture.cache().exists());

    let (csr, key) = certificate::create_request(NODE).unwrap();
    let issued = fixture.bao.sign_csr(&csr, START);
    let mut chain = certificate::issued_chain(&issued).unwrap();
    let mut trailing_der = chain.last().unwrap().as_ref().to_vec();
    trailing_der.push(0);
    chain.push(trailing_der.into());
    cache::store(&fixture.cache(), key.as_ref(), &chain).unwrap();
    assert!(matches!(
        fixture.load(false).await,
        Err(Error::InvalidIdentity)
    ));
}

#[test]
fn leaf_policy_requires_exact_names_and_explicit_usages() {
    let fixture = Fixture::new();
    let (csr, key) = certificate::create_request(NODE).unwrap();
    let roots = certificate::load_roots(&fixture.trust()).unwrap();
    let invalid_leaves: [fn(&mut CertificateParams); 8] = [
        |params| {
            params.subject_alt_names.push(SanType::DnsName(
                "other.example.internal".try_into().unwrap(),
            ))
        },
        |params| params.subject_alt_names[0] = SanType::IpAddress("192.0.2.1".parse().unwrap()),
        |params| {
            params.subject_alt_names[0] =
                SanType::URI("https://node.example.internal".try_into().unwrap())
        },
        |params| params.key_usages.clear(),
        |params| params.key_usages = vec![KeyUsagePurpose::KeyAgreement],
        |params| params.extended_key_usages.clear(),
        |params| params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth],
        |params| {
            params
                .extended_key_usages
                .push(ExtendedKeyUsagePurpose::Any)
        },
    ];

    for configure_leaf in invalid_leaves {
        let issued = fixture.bao.sign_csr_with(&csr, START, configure_leaf);
        let chain = certificate::issued_chain(&issued).unwrap();
        assert!(matches!(
            Identity::new(chain, key.as_ref(), NODE, &roots, START),
            Err(Error::InvalidIdentity)
        ));
    }
}

#[test]
fn leaf_validity_allows_bounded_backdating_and_start_time_skew() {
    let fixture = Fixture::new();
    let (csr, key) = certificate::create_request(NODE).unwrap();
    let roots = certificate::load_roots(&fixture.trust()).unwrap();
    let validate = |backdate: i64, now| {
        let issued = fixture.bao.sign_csr_with(&csr, START, |params| {
            params.not_before -= time::Duration::seconds(backdate);
        });
        let chain = certificate::issued_chain(&issued).unwrap();
        Identity::new(chain, key.as_ref(), NODE, &roots, now)
    };

    assert!(validate(300, START).is_ok());
    assert!(matches!(validate(301, START), Err(Error::InvalidIdentity)));
    let identity = validate(0, START - 60).unwrap();
    assert!(identity.is_current(START - 60));
    assert!(!identity.is_current(START - 61));
    assert!(matches!(
        validate(0, START - 61),
        Err(Error::CertificateNotCurrent)
    ));
    assert!(matches!(
        validate(0, START + TTL),
        Err(Error::CertificateExpired)
    ));
}

#[test]
fn renewal_and_retry_jitter_stay_within_the_expiry_budget() {
    let fixture = Fixture::new();
    fixture.seed(START);
    let identity = fixture.cached(START).unwrap();
    assert_eq!(
        identity.renewal_time(|low, _| low),
        START + RENEWAL_AGE - RENEWAL_AGE / 10
    );
    assert_eq!(
        identity.renewal_time(|_, high| high),
        START + RENEWAL_AGE + RENEWAL_AGE / 10
    );
    let remaining = Duration::from_millis(2_500);
    assert_eq!(
        retry_delay(MAX_RETRY, remaining, |low, _| low),
        Duration::ZERO
    );
    assert_eq!(retry_delay(MAX_RETRY, remaining, |_, high| high), remaining);
    assert_eq!(
        retry_delay(RETRY_BASE, remaining, |_, high| high),
        RETRY_BASE
    );
    let remaining = Duration::from_nanos(500);
    assert_eq!(
        retry_delay(MAX_RETRY, remaining, |low, _| low),
        Duration::ZERO
    );
    assert_eq!(retry_delay(MAX_RETRY, remaining, |_, high| high), remaining);
    assert_eq!(
        retry_delay(MAX_RETRY, Duration::ZERO, |_, high| high),
        MAX_RETRY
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
    tokio::time::advance(RETRY_BASE).await;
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
        Err(Error::NeedsBootstrap)
    ));
    assert!(fixture.bao.events.lock().unwrap().is_empty());
    assert_eq!(fixture.cached(START).unwrap().certified.cert[0], original);

    fs::rename(fixture.cache(), fixture.dir.path().join("expired.identity")).unwrap();
    fixture.set_offline(false);
    let recovered = fixture.load(true).await.unwrap();
    assert_ne!(
        resolve_client(recovered.client_resolver().as_ref())
            .unwrap()
            .cert[0],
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
    tokio::time::advance(RETRY_BASE).await;
    eventually(|| !Arc::ptr_eq(&original, &resolve_client(client.as_ref()).unwrap())).await;
    let renewed = resolve_client(client.as_ref()).unwrap();
    assert_ne!(renewed.key.public_key(), original.key.public_key());
    assert!(Arc::ptr_eq(
        &renewed,
        &resolve_server(server.as_ref()).unwrap()
    ));
    assert_eq!(
        fixture.cached(START + RENEWAL_AGE).unwrap().certified.cert,
        renewed.cert
    );

    tokio::time::advance(RETRY_BASE).await;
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
        let certified = fixture.cached(START + RENEWAL_AGE).unwrap().certified;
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
    assert!(matches!(fixture.cached(START), Err(Error::InvalidIdentity)));

    fixture.seed(START);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(fixture.cached(START), Err(Error::InvalidIdentity)));
}

#[test]
fn compute_identity_requires_client_only_leaf_and_matching_ids() {
    let fixture = Fixture::new();
    let scope = Scope::Compute {
        instance: Uuid::from_u128(1),
        assignment: Uuid::from_u128(2),
    };
    let (csr, key) = certificate::create_scoped_request(NODE, scope).unwrap();
    let issued = fixture.bao.sign_csr_with(&csr, START, |params| {
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    });
    let chain = certificate::issued_chain(&issued).unwrap();
    let roots = certificate::load_roots(&fixture.trust()).unwrap();
    assert!(Identity::new_scoped(chain.clone(), key.as_ref(), NODE, scope, &roots, START).is_ok());
    assert!(Identity::new_scoped(
        chain.clone(),
        key.as_ref(),
        NODE,
        Scope::Node,
        &roots,
        START
    )
    .is_err());
    let wrong = Scope::Compute {
        instance: Uuid::from_u128(1),
        assignment: Uuid::from_u128(3),
    };
    assert!(Identity::new_scoped(chain, key.as_ref(), NODE, wrong, &roots, START).is_err());
    let both_usages = fixture.bao.sign_csr(&csr, START);
    let chain = certificate::issued_chain(&both_usages).unwrap();
    assert!(Identity::new_scoped(chain, key.as_ref(), NODE, scope, &roots, START).is_err());
}
