use std::{fs, future::pending, os::unix::fs::PermissionsExt, path::Path};

use axum::serve::Listener;
use cv_iam::{Binding, InstanceSpec, Member, Principal};
use cv_meta::MemStore;
use cv_token::{verify_certificate_bound, Audience, SigningKey, VerificationKey};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

use super::*;
use crate::listener::{serve_tls, TlsListener};
use cv_iam::{InstanceIdentity, TrustIdentity};
use cv_token::certificate_thumbprint;

const ISSUER: &str = "https://control.example.internal";
const SERVER: &str = "exchange.example.internal";
const NODE: &str = "control-one";
const ACCOUNT: &str = "cv-system/controller";
const CLIENT: &str = "controller-one";
const INSTANCE: &str = "9d289dc1-589f-4497-9d9c-1b1042b76795";
const ASSIGNMENT: &str = "d2db141e-95c2-42ba-9bc2-aca90970166b";
const WORKER: &str = "storage-worker";
const WORKER_INSTANCE: &str = "a55778d3-9bc4-4182-8f4b-3a654dc9632f";
const WORKER_ASSIGNMENT: &str = "c558bc2f-31a7-4cea-8cbc-bc21eb9607d0";
const FORM: &str =
    "grant_type=client_credentials&client_id=controller-one&resource=urn%3Acloudverve%3Anode-agent";

#[test]
fn registry_cutover_rejects_retirement_grant_spanning_regions() {
    let mut grant = cv_iam::MetaGrant {
        action: cv_iam::MetaAction::Forward,
        cluster: [0; 32],
        sender: 1,
        members: Default::default(),
        key_prefixes: [
            "nodes/",
            "node-registrations/",
            "node-assignments-retired/region-one/",
        ]
        .map(String::from)
        .into(),
        manage_leases: true,
        relay: false,
    };
    assert!(registry_forward_ready(&grant, "region-one"));
    grant
        .key_prefixes
        .insert("node-assignments-retired/".into());
    assert!(!registry_forward_ready(&grant, "region-one"));
}

type SignHook = Box<dyn FnOnce() + Send>;

struct Keys(SigningKey, std::sync::Mutex<Option<SignHook>>);

impl SigningKeyProvider for Keys {
    fn current(&self) -> cv_token::Result<SigningKey> {
        if let Some(hook) = self.1.lock().unwrap().take() {
            hook();
        }
        Ok(self.0.clone())
    }

    fn verification_keys(&self) -> cv_token::Result<Vec<VerificationKey>> {
        Ok(vec![self.0.verification_key().clone()])
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    service: Arc<ServiceTokens>,
    ca: Issuer<'static, KeyPair>,
    meta_ca: Issuer<'static, KeyPair>,
    meta_trust: TrustIdentity,
    compute_ca: Issuer<'static, KeyPair>,
    compute_trust: TrustIdentity,
    worker_ca: Issuer<'static, KeyPair>,
    roots: RootCertStore,
    instance: InstanceSpec,
    keys: Arc<Keys>,
    store: Arc<dyn MetaStore>,
    regional: Arc<dyn MetaStore>,
}

impl Fixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec![SERVER.into()]).unwrap();
        let tls = write_pair(dir.path(), "server", &cert, &signing_key);
        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();

        let (ca, control_trust, control_file) =
            issue_ca(dir.path(), "control", ComponentKind::Control);
        let (meta_ca, meta_trust, meta_file) =
            issue_ca(dir.path(), "meta-client", ComponentKind::MetaClient);
        let (compute_ca, compute_trust, compute_file) =
            issue_ca(dir.path(), "compute", ComponentKind::Compute);
        let (worker_ca, worker_trust, worker_file) =
            issue_ca(dir.path(), WORKER, ComponentKind::StorageWorker);
        let region = control_trust.region.clone();
        let instance = InstanceSpec {
            meta_grants: vec![],
            client_id: CLIENT.into(),
            tls_client_auth_san_dns: NODE.into(),
            identity: InstanceIdentity {
                trust: control_trust,
                node_id: NODE.into(),
                instance_id: INSTANCE.into(),
                assignment_id: ASSIGNMENT.into(),
            },
            resources: [ServiceResource::NodeAgent].into(),
        };
        let keys = Arc::new(Keys(
            SigningKey::from_pkcs8(
                aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8v1(
                    &aws_lc_rs::rand::SystemRandom::new(),
                )
                .unwrap()
                .as_ref(),
            )
            .unwrap(),
            Default::default(),
        ));
        let store: Arc<dyn MetaStore> = Arc::new(MemStore::new());
        let regional: Arc<dyn MetaStore> = Arc::new(MemStore::new());
        let regional_stores = [(region.clone(), regional.clone())].into();
        let service = Arc::new(
            ServiceTokens::new(
                ServiceIdentitySettings {
                    meta_client: None,
                    components: vec![SystemControlSeed {
                        account: WORKER.into(),
                        instance: InstanceSpec {
                            client_id: WORKER.into(),
                            tls_client_auth_san_dns: WORKER.into(),
                            identity: InstanceIdentity {
                                trust: worker_trust,
                                node_id: WORKER.into(),
                                instance_id: WORKER_INSTANCE.into(),
                                assignment_id: WORKER_ASSIGNMENT.into(),
                            },
                            resources: [ServiceResource::NodeAgent].into(),
                            meta_grants: vec![],
                        },
                    }],
                    local_clients: Default::default(),
                    listen: "127.0.0.1:0".parse().unwrap(),
                    endpoint: format!("https://{SERVER}/v1/token"),
                    registry_region: region.clone(),
                    tls,
                    issuing_cas: vec![control_file, meta_file, compute_file, worker_file],
                    controls: vec![SystemControlSeed {
                        account: "controller".into(),
                        instance: instance.clone(),
                    }],
                },
                ISSUER.into(),
                keys.clone(),
                store.clone(),
                regional_stores,
            )
            .unwrap(),
        );
        service.bootstrap().await.unwrap();
        Self {
            _dir: dir,
            service,
            ca,
            meta_ca,
            meta_trust,
            compute_ca,
            compute_trust,
            worker_ca,
            roots,
            instance,
            keys,
            store,
            regional,
        }
    }

    fn repo(&self) -> &IamRepo<dyn MetaStore> {
        &self.service.repo
    }

    fn identity(
        &self,
        name: &str,
        instance: &str,
        assignment: &str,
        component: &str,
    ) -> (Arc<ClientConfig>, CertificateDer<'static>) {
        let kind = if component == WORKER {
            CredentialKind::Command
        } else {
            CredentialKind::Node
        };
        self.identity_with_kind(name, instance, assignment, component, kind)
    }

    fn identity_with_kind(
        &self,
        name: &str,
        instance: &str,
        assignment: &str,
        component: &str,
        kind: CredentialKind,
    ) -> (Arc<ClientConfig>, CertificateDer<'static>) {
        let node = if component == WORKER { WORKER } else { NODE };
        let mut params = CertificateParams::new(vec![kind.san().into(), node.into()]).unwrap();
        params.distinguished_name.push(DnType::CommonName, node);
        params
            .distinguished_name
            .push(DnType::OrganizationalUnitName, component);
        params.distinguished_name.push(
            DnType::CustomDnType(vec![0, 9, 2342, 19200300, 100, 1, 1]),
            instance,
        );
        params
            .distinguished_name
            .push(DnType::CustomDnType(vec![2, 5, 4, 5]), assignment);
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        params.key_usages.push(KeyUsagePurpose::DigitalSignature);
        let key = KeyPair::generate().unwrap();
        let ca = match component {
            "meta-client" => &self.meta_ca,
            "compute" => &self.compute_ca,
            WORKER => &self.worker_ca,
            _ => &self.ca,
        };
        let cert = params.signed_by(&key, ca).unwrap();
        let files = write_pair(self._dir.path(), name, &cert, &key);
        let resolver = cv_tls::load_cert_resolver(&files.cert, &files.key).unwrap();
        (
            cv_tls::client_config(self.roots.clone(), Some(resolver)),
            cert.der().clone(),
        )
    }

    async fn admin(&self) -> Principal {
        let plan = self
            .repo()
            .plan_bootstrap_owner("admin-project", "admin", false, false)
            .await
            .unwrap();
        assert!(
            self.store
                .txn(plan.compares, plan.ops, vec![])
                .await
                .unwrap()
                .succeeded
        );
        self.repo()
            .verify_access_key(&plan.result.0, &plan.result.1)
            .await
            .unwrap()
    }

    async fn local(
        &self,
        client: Arc<ClientConfig>,
        client_id: &str,
        resource: ServiceResource,
    ) -> Result<ServiceToken, ExchangeError> {
        self.service
            .issue_in_process(client, server_name(), client_id, resource)
            .await
    }

    async fn http(&self, client: Arc<ClientConfig>, body: &str, headers: &str) -> (u16, Value) {
        let (client_io, server_io) = tokio::io::duplex(32 * 1024);
        let listener = TlsListener::new(OneConnection(Some(server_io)), self.service.tls.clone());
        let server = tokio::spawn(serve_tls(
            listener,
            self.service.clone().router(),
            pending(),
        ));
        let response = tokio::time::timeout(Duration::from_secs(5), async {
            let mut stream = TlsConnector::from(client).connect(server_name(), client_io).await.unwrap();
            stream.write_all(format!(
                "POST /v1/token HTTP/1.1\r\nHost: {SERVER}\r\nConnection: close\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n{headers}\r\n{body}",
                body.len(),
            ).as_bytes()).await.unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).await.unwrap();
            response
        }).await.unwrap();
        server.abort();
        let _ = server.await;
        let (response_headers, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(response_headers.contains("cache-control: no-store"));
        let status = response_headers
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        if status == 401 {
            let expected = if headers.contains("Authorization: Basic ") {
                "Basic"
            } else {
                "TLS-Client-Cert"
            };
            assert!(response_headers.contains(&format!(
                r#"www-authenticate: {expected} realm="cloudverve""#
            )));
        }
        (status, serde_json::from_str(body).unwrap())
    }
}

struct OneConnection(Option<DuplexStream>);

impl Listener for OneConnection {
    type Io = DuplexStream;
    type Addr = ();

    async fn accept(&mut self) -> (Self::Io, ()) {
        match self.0.take() {
            Some(stream) => (stream, ()),
            None => pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<()> {
        Ok(())
    }
}

fn issue_ca(
    dir: &Path,
    name: &str,
    component: ComponentKind,
) -> (Issuer<'static, KeyPair>, TrustIdentity, IssuingCaFile) {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages.push(KeyUsagePurpose::KeyCertSign);
    let key = KeyPair::generate().unwrap();
    let ca = params.self_signed(&key).unwrap();
    let cert = dir.join(format!("{name}-ca.pem"));
    fs::write(&cert, ca.pem()).unwrap();
    let identity = TrustIdentity {
        region: "region-one".into(),
        component,
        issuer_sha256: certificate_thumbprint(ca.der().as_ref()),
    };
    let file = IssuingCaFile {
        region: identity.region.clone(),
        component,
        cert,
    };
    (Issuer::new(params, key), identity, file)
}

fn write_pair(dir: &Path, name: &str, cert: &Certificate, key: &KeyPair) -> TlsFiles {
    let files = TlsFiles {
        cert: dir.join(format!("{name}.pem")),
        key: dir.join(format!("{name}.key")),
    };
    fs::write(&files.cert, cert.pem()).unwrap();
    fs::write(&files.key, key.serialize_pem()).unwrap();
    fs::set_permissions(&files.key, fs::Permissions::from_mode(0o600)).unwrap();
    files
}

fn server_name() -> ServerName<'static> {
    ServerName::try_from(SERVER).unwrap()
}

#[tokio::test]
async fn token_bound_to_presenting_certificate() {
    let fixture = Fixture::new().await;
    let (client, leaf) = fixture.identity("first", INSTANCE, ASSIGNMENT, "control");
    let (renewed, other_leaf) = fixture.identity("renewed", INSTANCE, ASSIGNMENT, "control");
    let (status, body) = fixture.http(client, FORM, "").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["expires_in"], 600);
    let token = body["access_token"].as_str().unwrap();
    let keys = fixture.keys.verification_keys().unwrap();
    let resource = ServiceResource::NodeAgent;
    let claims =
        verify_certificate_bound(&keys, token, ISSUER, resource, NODE, leaf.as_ref()).unwrap();
    assert_eq!(claims.aud, Audience::Single(resource.audience().into()));
    assert_eq!(claims.sub, format!("sa:{ACCOUNT}"));
    assert_eq!(
        claims.cv_uid.unwrap(),
        fixture
            .repo()
            .get_service_account(ACCOUNT)
            .await
            .unwrap()
            .uid
    );
    assert_eq!(claims.cv_epoch, Some(0));
    assert_eq!(claims.exp - claims.iat, 600);
    assert!(
        verify_certificate_bound(&keys, token, ISSUER, resource, NODE, other_leaf.as_ref())
            .is_err()
    );
    assert!(verify_certificate_bound(
        &keys,
        token,
        ISSUER,
        resource,
        "another-node",
        leaf.as_ref()
    )
    .is_err());
    let local = fixture.local(renewed, CLIENT, resource).await.unwrap();
    assert!(verify_certificate_bound(
        &keys,
        &local.access_token,
        ISSUER,
        resource,
        NODE,
        other_leaf.as_ref()
    )
    .is_ok());
}

#[tokio::test]
async fn forwarded_cert_header_rejected() {
    let fixture = Fixture::new().await;
    let (client, _) = fixture.identity("first", INSTANCE, ASSIGNMENT, "control");
    for headers in [
        "X-Forwarded-Client-Cert: forged\r\n",
        "X-SSL-Client-Cert: forged\r\n",
        "Client-Cert-Chain: forged\r\n",
        "Authorization: Basic Y2xpZW50OnNlY3JldA==\r\n",
    ] {
        let (status, body) = fixture.http(client.clone(), FORM, headers).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (401, Some("invalid_client"))
        );
    }
    let form = format!("{FORM}&client_secret=secret");
    let (status, body) = fixture.http(client, &form, "").await;
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client"))
    );
}

#[tokio::test]
async fn unregistered_instance_denied() {
    let fixture = Fixture::new().await;
    let (valid, _) = fixture.identity("valid", INSTANCE, ASSIGNMENT, "control");
    let (mismatched, _) = fixture.identity("assignment", INSTANCE, INSTANCE, "control");
    let (other_kind, _) = fixture.identity("kind", INSTANCE, ASSIGNMENT, "registry");
    for (client, client_id) in [
        (valid.clone(), "unknown-client"),
        (mismatched, CLIENT),
        (other_kind, CLIENT),
    ] {
        let form = FORM.replace(CLIENT, client_id);
        let (status, body) = fixture.http(client.clone(), &form, "").await;
        assert_eq!(
            (status, body["error"].as_str()),
            (401, Some("invalid_client"))
        );
        assert!(matches!(
            fixture
                .local(client, client_id, ServiceResource::NodeAgent)
                .await,
            Err(ExchangeError::InvalidClient)
        ));
    }
    let no_private_key = cv_tls::client_config(fixture.roots.clone(), None);
    assert!(matches!(
        fixture
            .local(no_private_key, CLIENT, ServiceResource::NodeAgent)
            .await,
        Err(ExchangeError::InvalidClient)
    ));
    let (status, body) = fixture
        .http(
            valid.clone(),
            "grant_type=client_credentials&client_id=controller-one",
            "",
        )
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_target"))
    );
    let (status, body) = fixture
        .http(
            valid.clone(),
            &format!("{FORM}&resource=urn%3Acloudverve%3Anode-agent"),
            "",
        )
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request"))
    );
    for resource in ["meta", "unknown"] {
        let (status, body) = fixture
            .http(valid.clone(), &FORM.replace("node-agent", resource), "")
            .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (400, Some("invalid_target"))
        );
    }
    assert!(matches!(
        fixture.local(valid, CLIENT, ServiceResource::Meta).await,
        Err(ExchangeError::InvalidTarget)
    ));
}

#[tokio::test]
async fn retired_assignment_refused_token() {
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let (client, _) = fixture.identity("retired", INSTANCE, ASSIGNMENT, "control");
    let account = fixture.repo().get_service_account(ACCOUNT).await.unwrap();
    let mut replacement = fixture.instance.clone();
    replacement.client_id = "replacement".into();
    replacement.identity.instance_id = "419aa7f1-c35b-480a-ac16-66810f2ee96f".into();
    replacement.identity.assignment_id = "8653ed20-be70-4cc5-aaf6-6fa6341185eb".into();
    let (replacement_leaf, _) = fixture.identity(
        "replacement",
        &replacement.identity.instance_id,
        &replacement.identity.assignment_id,
        "control",
    );
    let resource = ServiceResource::NodeAgent;
    fixture
        .repo()
        .register_system_instance(&admin, replacement, ACCOUNT, &account.uid)
        .await
        .unwrap();
    fixture
        .repo()
        .retire_system_assignment(&admin, ASSIGNMENT)
        .await
        .unwrap();
    fixture.service.bootstrap().await.unwrap();
    let (status, body) = fixture.http(client.clone(), FORM, "").await;
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client"))
    );
    assert!(matches!(
        fixture.local(client, CLIENT, resource).await,
        Err(ExchangeError::InvalidClient)
    ));
    assert!(fixture
        .local(replacement_leaf, "replacement", resource)
        .await
        .is_ok());
}

#[tokio::test]
async fn storage_worker_exchanges_a_dedicated_subject_and_gets_only_storage_grants() {
    let fixture = Fixture::new().await;
    let (client, leaf) = fixture.identity(WORKER, WORKER_INSTANCE, WORKER_ASSIGNMENT, WORKER);
    let resource = ServiceResource::NodeAgent;
    let token = fixture
        .local(client.clone(), WORKER, resource)
        .await
        .unwrap();
    let claims = verify_certificate_bound(
        &fixture.keys.verification_keys().unwrap(),
        &token.access_token,
        ISSUER,
        resource,
        WORKER,
        leaf.as_ref(),
    )
    .unwrap();
    let worker = fixture
        .repo()
        .get_service_account("cv-system/storage-worker")
        .await
        .unwrap();
    assert_eq!(
        claims.access_member(),
        Some(Member::ServiceAccount {
            account: "cv-system/storage-worker".into(),
            uid: Some(worker.uid),
        })
    );
    assert!(matches!(
        fixture.local(client.clone(), CLIENT, resource).await,
        Err(ExchangeError::InvalidClient)
    ));
    assert!(fixture
        .local(client, WORKER, ServiceResource::Control)
        .await
        .is_err());

    let permissions = [
        "system:commands.execute-storage",
        "system:commands.validate-drbd",
        "system:commands.ping",
    ];
    for (client_id, instance, assignment, component, expected) in [
        (
            WORKER,
            WORKER_INSTANCE,
            WORKER_ASSIGNMENT,
            WORKER,
            &permissions[..2],
        ),
        (CLIENT, INSTANCE, ASSIGNMENT, "control", &permissions[2..]),
    ] {
        let (_, leaf) = fixture.identity(client_id, instance, assignment, component);
        let caller = fixture
            .service
            .authenticate(&leaf, Some(client_id), resource)
            .await
            .unwrap();
        let (grants, _) = fixture
            .repo()
            .authorize(
                &caller.principal,
                ResourceName::parse("projects/cv-system").unwrap(),
                &permissions,
                AuthorizationContext::None,
            )
            .await
            .unwrap();
        assert_eq!(
            grants.iter().map(String::as_str).collect::<Vec<_>>(),
            expected
        );
    }
}

#[tokio::test]
async fn storage_recovery_registration_exchanges_a_control_token_for_the_worker_account() {
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let account = fixture
        .repo()
        .get_service_account("cv-system/storage-worker")
        .await
        .unwrap();
    let client_id = "storage-recovery";
    let (client, leaf) = fixture.identity_with_kind(
        client_id,
        &Uuid::new_v4().to_string(),
        &Uuid::new_v4().to_string(),
        WORKER,
        CredentialKind::Node,
    );
    let identity = fixture
        .service
        .trust
        .identify(&leaf, CredentialKind::Node)
        .unwrap();
    let resource = ServiceResource::Control;
    fixture
        .repo()
        .register_system_instance(
            &admin,
            InstanceSpec {
                client_id: client_id.into(),
                tls_client_auth_san_dns: identity.node_id.clone(),
                identity,
                resources: [resource].into(),
                meta_grants: vec![],
            },
            "cv-system/storage-worker",
            &account.uid,
        )
        .await
        .unwrap();

    let token = fixture
        .local(client.clone(), client_id, resource)
        .await
        .unwrap();
    let claims = verify_certificate_bound(
        &fixture.keys.verification_keys().unwrap(),
        &token.access_token,
        ISSUER,
        resource,
        WORKER,
        leaf.as_ref(),
    )
    .unwrap();
    assert_eq!(
        claims.access_member(),
        Some(Member::ServiceAccount {
            account: "cv-system/storage-worker".into(),
            uid: Some(account.uid),
        })
    );
    assert!(matches!(
        fixture
            .local(client, client_id, ServiceResource::NodeAgent)
            .await,
        Err(ExchangeError::InvalidTarget)
    ));
}

#[tokio::test]
async fn disabled_deleted_and_epoch_mismatched_accounts_denied() {
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let (client, _) = fixture.identity("first", INSTANCE, ASSIGNMENT, "control");
    let resource = ServiceResource::NodeAgent;
    let account = fixture.repo().get_service_account(ACCOUNT).await.unwrap();
    assert!(fixture
        .local(client.clone(), CLIENT, resource)
        .await
        .is_ok());
    fixture
        .repo()
        .disable_service_account(ACCOUNT)
        .await
        .unwrap();
    assert!(matches!(
        fixture.local(client.clone(), CLIENT, resource).await,
        Err(ExchangeError::InvalidClient)
    ));
    assert_eq!(fixture.http(client.clone(), FORM, "").await.0, 401);

    fixture
        .repo()
        .enable_service_account(ACCOUNT)
        .await
        .unwrap();
    let mut root = fixture.repo().get_iam_policy("org").await.unwrap();
    root.bindings.push(Binding {
        role: "system.control".into(),
        members: vec![Member::ServiceAccount {
            account: ACCOUNT.into(),
            uid: Some(account.uid),
        }],
        import_pair: None,
    });
    let plan = fixture
        .repo()
        .plan_policy_write(&admin, "org", root)
        .await
        .unwrap();
    assert!(
        fixture
            .store
            .txn(plan.compares, plan.ops, vec![])
            .await
            .unwrap()
            .succeeded
    );
    assert!(matches!(
        fixture.local(client.clone(), CLIENT, resource).await,
        Err(ExchangeError::InvalidClient)
    ));
    assert_eq!(fixture.http(client.clone(), FORM, "").await.0, 401);

    fixture
        .repo()
        .delete_service_account(ACCOUNT)
        .await
        .unwrap();
    assert!(matches!(
        fixture.local(client.clone(), CLIENT, resource).await,
        Err(ExchangeError::InvalidClient)
    ));
    fixture
        .repo()
        .create_service_account("cv-system", "controller")
        .await
        .unwrap();
    assert_eq!(fixture.http(client, FORM, "").await.0, 401);
}

#[tokio::test]
async fn missing_client_certificate_fails_handshake() {
    let fixture = Fixture::new().await;
    let client = TlsConnector::from(cv_tls::client_config(fixture.roots, None));
    let server = TlsAcceptor::from(fixture.service.tls.clone());
    let (client_io, server_io) = tokio::io::duplex(32 * 1024);
    let (_, result) = tokio::join!(
        client.connect(server_name(), client_io),
        server.accept(server_io)
    );
    assert!(result.is_err());
}

#[tokio::test]
async fn exchange_ignores_extensions_and_rejects_duplicates_and_any_secret() {
    let fixture = Fixture::new().await;
    let (client, _) = fixture.identity("first", INSTANCE, ASSIGNMENT, "control");
    for (suffix, status, error) in [
        ("&extension=value&scope=openid", 200, None),
        ("&extension=one&extension=two", 400, Some("invalid_request")),
        ("&client_id=controller-one", 400, Some("invalid_request")),
        ("&client_secret=", 401, Some("invalid_client")),
        (
            "&client_secret=a&client_secret=b",
            401,
            Some("invalid_client"),
        ),
    ] {
        let (actual, body) = fixture
            .http(client.clone(), &format!("{FORM}{suffix}"), "")
            .await;
        assert_eq!(
            (actual, body["error"].as_str()),
            (status, error),
            "{suffix}"
        );
    }
}

#[tokio::test]
async fn meta_client_can_exchange_through_both_paths() {
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let account = fixture.repo().get_service_account(ACCOUNT).await.unwrap();
    let mut instance = fixture.instance.clone();
    instance.client_id = "meta-client".into();
    instance.identity.trust = fixture.meta_trust.clone();
    instance.identity.instance_id = Uuid::new_v4().to_string();
    instance.identity.assignment_id = Uuid::new_v4().to_string();
    instance.resources = [ServiceResource::Meta].into();
    let (client, leaf) = fixture.identity(
        "meta",
        &instance.identity.instance_id,
        &instance.identity.assignment_id,
        "meta-client",
    );
    fixture
        .repo()
        .register_system_instance(&admin, instance, ACCOUNT, &account.uid)
        .await
        .unwrap();
    let form =
        "grant_type=client_credentials&client_id=meta-client&resource=urn%3Acloudverve%3Ameta";
    let (status, body) = fixture.http(client.clone(), form, "").await;
    assert_eq!(status, 200, "{body}");
    let local = fixture
        .local(client, "meta-client", ServiceResource::Meta)
        .await
        .unwrap();
    let keys = fixture.keys.verification_keys().unwrap();
    for token in [body["access_token"].as_str().unwrap(), &local.access_token] {
        assert!(verify_certificate_bound(
            &keys,
            token,
            ISSUER,
            ServiceResource::Meta,
            NODE,
            leaf.as_ref()
        )
        .is_ok());
    }
}

fn control_operator() -> cv_registry::OperatorFields {
    cv_registry::OperatorFields {
        zone: "zone-one".into(),
        roles: vec![cv_registry::Role::Control],
        labels: BTreeMap::new(),
        schedulable: false,
        underlay: None,
        drain: cv_registry::DrainState::None,
    }
}

#[tokio::test]
async fn retired_uuid_cannot_mint_even_with_live_registration() {
    use cv_registry::{AssignmentRevocations, NodeAssignment};
    let fixture = Fixture::new().await;
    let region = &fixture.instance.identity.trust.region;
    let registry = RegistryRepo::new(fixture.regional.clone(), region).unwrap();
    let assignment_id = Uuid::parse_str(ASSIGNMENT).unwrap();
    let assignment = NodeAssignment::new(region, NODE, assignment_id).unwrap();
    let (client, _) = fixture.identity("first", INSTANCE, ASSIGNMENT, "control");
    registry
        .admit(&assignment, control_operator())
        .await
        .unwrap();
    assert_eq!(fixture.http(client.clone(), FORM, "").await.0, 200);
    registry.delete(NODE, assignment_id).await.unwrap();
    assert!(registry.is_assignment_retired(assignment_id).await.unwrap());
    assert!(
        AssignmentRevocations::is_revoked(fixture.regional.as_ref(), &assignment)
            .await
            .unwrap()
    );
    let resource = ServiceResource::NodeAgent;
    assert!(fixture
        .repo()
        .authenticate_system_instance(CLIENT, &fixture.instance.identity, resource, ISSUER)
        .await
        .is_ok());
    assert_eq!(fixture.http(client.clone(), FORM, "").await.0, 401);
    assert!(matches!(
        fixture.local(client, CLIENT, resource).await,
        Err(ExchangeError::InvalidClient)
    ));
}

#[tokio::test]
async fn reused_name_new_assignment_can_mint() {
    use cv_registry::{AssignmentRevocations, NodeAssignment};
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let account = fixture.repo().get_service_account(ACCOUNT).await.unwrap();
    let region = &fixture.instance.identity.trust.region;
    let registry = RegistryRepo::new(fixture.regional.clone(), region).unwrap();
    let old_id = Uuid::parse_str(ASSIGNMENT).unwrap();
    let old = NodeAssignment::new(region, NODE, old_id).unwrap();
    registry.admit(&old, control_operator()).await.unwrap();
    registry.delete(NODE, old_id).await.unwrap();

    let new_id = Uuid::new_v4();
    let new = NodeAssignment::new(region, NODE, new_id).unwrap();
    registry.admit(&new, control_operator()).await.unwrap();
    let mut replacement = fixture.instance.clone();
    replacement.client_id = "replacement".into();
    replacement.identity.instance_id = Uuid::new_v4().to_string();
    replacement.identity.assignment_id = new_id.to_string();
    let (client, _) = fixture.identity(
        "replacement",
        &replacement.identity.instance_id,
        &replacement.identity.assignment_id,
        "control",
    );
    fixture
        .repo()
        .register_system_instance(&admin, replacement, ACCOUNT, &account.uid)
        .await
        .unwrap();
    registry.delete(NODE, old_id).await.unwrap();
    assert!(
        !AssignmentRevocations::is_revoked(fixture.regional.as_ref(), &new)
            .await
            .unwrap()
    );
    assert_eq!(
        fixture
            .http(client.clone(), &FORM.replace(CLIENT, "replacement"), "")
            .await
            .0,
        200
    );
    assert!(fixture
        .local(client, "replacement", ServiceResource::NodeAgent)
        .await
        .is_ok());
}

#[tokio::test]
async fn client_exchange_adapter_uses_the_supplied_tls_leaf() {
    let fixture = Fixture::new().await;
    let (_, leaf) = fixture.identity("adapter-client", INSTANCE, ASSIGNMENT, "control");
    let path = fixture._dir.path().join("adapter-client.key");
    let key = cv_tls::load_private_key(&path).unwrap();
    let signing = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).unwrap();
    let credential =
        ServiceCredential::new(rustls::sign::CertifiedKey::new(vec![leaf.clone()], signing))
            .unwrap();
    let exchange = fixture
        .service
        .clone()
        .in_process_exchange(fixture.roots.clone());
    let token = exchange
        .exchange(CLIENT, ServiceResource::NodeAgent, &credential)
        .await
        .unwrap();
    verify_certificate_bound(
        &fixture.keys.verification_keys().unwrap(),
        &token,
        ISSUER,
        ServiceResource::NodeAgent,
        NODE,
        leaf.as_ref(),
    )
    .unwrap();
}

mod workload;
