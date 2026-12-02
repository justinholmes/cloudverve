use std::{
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cv_iam::{
    ComponentKind, IamRepo, InstanceIdentity, InstanceSpec, Principal, ServiceResource,
    SystemBootstrap, SystemControlSeed,
};
use cv_meta_core::{Compare, MemStore, MetaStore};
use cv_token::{Claims, SigningKey, SigningKeyProvider, TokenType, VerificationKey};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::{
    crypto::aws_lc_rs::sign::any_supported_type,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    sign::{CertifiedKey, SingleCertAndKey},
};
use serde_json::{json, Value};
use time::OffsetDateTime;
use tokio::io::{duplex, DuplexStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tonic::{
    transport::server::{Connected, TlsConnectInfo},
    Code, Request,
};
use tower::{Layer, ServiceExt};

use super::*;
use crate::CredentialKind;

const ISSUER: &str = "https://issuer.example.internal";
const REGION: &str = "region-one";
const NODE: &str = "control-one";
const CLIENT: &str = "controller-one";
const INSTANCE: &str = "9d289dc1-589f-4497-9d9c-1b1042b76795";
const ASSIGNMENT: &str = "d2db141e-95c2-42ba-9bc2-aca90970166b";
const OTHER_INSTANCE: &str = "5c9f5b02-fc05-40a8-acc8-f32511f1ee52";
const OTHER_ASSIGNMENT: &str = "aa3b3d95-b88e-477f-944d-8d4bc505ebc7";
const AUDIENCE: ServiceResource = ServiceResource::NodeAgent;
const TARGET_KEY: &[u8] = b"assignments/target";
const SHORT_JWKS_AGE: Duration = Duration::from_secs(10);

struct Keys(SigningKey, aws_lc_rs::signature::Ed25519KeyPair);

impl SigningKeyProvider for Keys {
    fn current(&self) -> cv_token::Result<SigningKey> {
        Ok(self.0.clone())
    }

    fn verification_keys(&self) -> cv_token::Result<Vec<VerificationKey>> {
        Ok(vec![self.0.verification_key().clone()])
    }
}

fn signing_key() -> Keys {
    let der = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8v1(
        &aws_lc_rs::rand::SystemRandom::new(),
    )
    .unwrap();
    Keys(
        SigningKey::from_pkcs8(der.as_ref()).unwrap(),
        aws_lc_rs::signature::Ed25519KeyPair::from_pkcs8(der.as_ref()).unwrap(),
    )
}

struct KeySource {
    keys: Mutex<Vec<VerificationKey>>,
    calls: AtomicUsize,
    offline: AtomicBool,
}

#[async_trait]
impl JwksSource for KeySource {
    async fn fetch(&self) -> Result<Vec<VerificationKey>, ServiceAuthError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if self.offline.load(Ordering::Relaxed) {
            return Err(ServiceAuthError::Unavailable);
        }
        Ok(self.keys.lock().unwrap().clone())
    }
}

struct TargetState {
    store: Arc<MemStore>,
    unavailable: AtomicBool,
}

#[async_trait]
impl AssignmentAuthorizer for TargetState {
    async fn authorize(
        &self,
        _: &ServiceCaller,
        _: ServiceMethod,
        _: RpcTarget<'_>,
        _: &(dyn std::any::Any + Sync),
    ) -> Result<Vec<Compare>, ServiceAuthError> {
        if self.unavailable.load(Ordering::Relaxed) {
            return Err(ServiceAuthError::Unavailable);
        }
        let entry = self
            .store
            .get(TARGET_KEY)
            .await
            .unwrap()
            .ok_or(ServiceAuthError::Denied)?;
        Ok(vec![Compare::ModRevision(entry.key, entry.mod_revision)])
    }
}

struct Fixture {
    store: Arc<MemStore>,
    assignments: Arc<TargetState>,
    trust: Arc<ServiceTrust>,
    ca: Issuer<'static, KeyPair>,
    region_two: Issuer<'static, KeyPair>,
    identity: InstanceIdentity,
    credential: Arc<ServiceCredential>,
    leaf: CertificateDer<'static>,
    principal: Principal,
    signing: Keys,
    source: Arc<KeySource>,
    keys: Arc<IssuerKeys>,
    verifier: ServiceVerifier,
}

fn ca(name: &str) -> (CertificateDer<'static>, Issuer<'static, KeyPair>) {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap().der().clone();
    (cert, Issuer::new(params, key))
}

fn make_leaf(
    ca: &Issuer<'_, KeyPair>,
    kind: CredentialKind,
    component: &str,
    instance: &str,
    assignment: &str,
    expired: bool,
) -> CertifiedKey {
    let mut params = CertificateParams::new(vec![kind.san().into(), NODE.into()]).unwrap();
    params.distinguished_name.push(DnType::CommonName, NODE);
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
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ClientAuth,
        ExtendedKeyUsagePurpose::ServerAuth,
    ];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    if expired {
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::from_secs(600);
        params.not_after = now - Duration::from_secs(60);
    }
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, ca).unwrap().der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    CertifiedKey::new(vec![cert], any_supported_type(&key).unwrap())
}

impl Fixture {
    async fn new() -> Self {
        let (root, ca) = ca("control-one");
        let (other_root, region_two) = self::ca("control-two");
        let trust = Arc::new(
            ServiceTrust::new([
                ServiceCa {
                    region: REGION.into(),
                    component: ComponentKind::Control,
                    certificate: root,
                },
                ServiceCa {
                    region: "region-two".into(),
                    component: ComponentKind::Control,
                    certificate: other_root,
                },
            ])
            .unwrap(),
        );
        let certified = make_leaf(
            &ca,
            CredentialKind::Command,
            "control",
            INSTANCE,
            ASSIGNMENT,
            false,
        );
        let leaf = certified.cert[0].clone();
        let credential = Arc::new(ServiceCredential::new(certified).unwrap());
        let identity = trust.identify(&leaf, CredentialKind::Command).unwrap();
        let store = Arc::new(MemStore::new());
        store.put(TARGET_KEY.into(), vec![1], None).await.unwrap();
        let iam = IamRepo::from_shared(store.clone());
        iam.bootstrap_system_identity(
            &SystemBootstrap {
                issuer: ISSUER.into(),
                trust: trust.identities().cloned().collect(),
            },
            &[SystemControlSeed {
                account: "controller".into(),
                instance: InstanceSpec {
                    client_id: CLIENT.into(),
                    tls_client_auth_san_dns: NODE.into(),
                    identity: identity.clone(),
                    resources: [AUDIENCE, ServiceResource::Registry].into(),
                },
            }],
        )
        .await
        .unwrap();
        let principal = iam
            .authenticate_system_instance(CLIENT, &identity, AUDIENCE, ISSUER)
            .await
            .unwrap();
        let signing = signing_key();
        let source = Arc::new(KeySource {
            keys: Mutex::new(signing.verification_keys().unwrap()),
            calls: AtomicUsize::new(0),
            offline: AtomicBool::new(false),
        });
        let keys =
            Arc::new(IssuerKeys::new(ISSUER.into(), source.clone(), SHORT_JWKS_AGE).unwrap());
        let assignments = Arc::new(TargetState {
            store: store.clone(),
            unavailable: AtomicBool::new(false),
        });
        let verifier = ServiceVerifier::new(
            trust.clone(),
            keys.clone(),
            Arc::new(IamServiceAuthorizer::new(iam, assignments.clone())),
        );
        Self {
            store,
            assignments,
            trust,
            ca,
            region_two,
            identity,
            credential,
            leaf,
            principal,
            signing,
            source,
            keys,
            verifier,
        }
    }

    async fn admin(&self) -> Principal {
        let iam = IamRepo::from_shared(self.store.clone());
        let plan = iam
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
        iam.verify_access_key(&plan.result.0, &plan.result.1)
            .await
            .unwrap()
    }

    fn claims(&self, leaf: &CertificateDer<'_>) -> Claims {
        Claims::certificate_bound(ISSUER, &self.principal, AUDIENCE, NODE, leaf.as_ref()).unwrap()
    }

    fn token(&self) -> String {
        cv_token::mint(&self.signing, &self.claims(&self.leaf), TokenType::Access).unwrap()
    }

    async fn connection(&self, credential: &ServiceCredential) -> OpenConnection {
        open_connection(&self.trust, &self.ca, credential).await
    }

    async fn authorize(
        &self,
        request: &Request<()>,
    ) -> Result<AuthorizedService, ServiceAuthError> {
        self.verifier
            .authorize(request, ping(), command_target())
            .await
    }
}

async fn open_connection(
    trust: &ServiceTrust,
    ca: &Issuer<'_, KeyPair>,
    credential: &ServiceCredential,
) -> OpenConnection {
    let server = make_leaf(
        ca,
        CredentialKind::Node,
        "control",
        INSTANCE,
        ASSIGNMENT,
        false,
    );
    let roots = trust.roots().clone();
    let config = cv_tls::server_config(
        Arc::new(SingleCertAndKey::from(server)),
        cv_tls::ClientAuth::Required(roots.clone()),
    )
    .unwrap();
    let client = credential.fabric_tls(roots).for_node(NODE).unwrap();
    let (client_io, server_io) = duplex(16 * 1024);
    let (client, server) = tokio::join!(
        TlsConnector::from(client).connect(ServerName::try_from(NODE).unwrap(), client_io),
        TlsAcceptor::from(config).accept(server_io),
    );
    OpenConnection {
        _client: client.unwrap(),
        server: server.unwrap(),
    }
}

struct OpenConnection {
    _client: tokio_rustls::client::TlsStream<DuplexStream>,
    server: tokio_rustls::server::TlsStream<DuplexStream>,
}

impl OpenConnection {
    fn info(&self) -> TlsConnectInfo<()> {
        self.server.connect_info()
    }

    fn request(&self, token: &str) -> Request<()> {
        let mut request = Request::new(());
        request.extensions_mut().insert(self.info());
        request
            .metadata_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
        request
    }
}

fn command_target() -> RpcTarget<'static> {
    RpcTarget::system(Some(NodeTarget {
        region: REGION,
        node_id: "agent-one",
        assignment_id: OTHER_ASSIGNMENT,
    }))
}

fn ping() -> ServiceMethod {
    ServiceMethod {
        rpc: "Ping",
        audience: AUDIENCE,
        credential: CredentialKind::Command,
        component: ComponentKind::Control,
        grant: ServiceGrant::Iam("system:commands.ping".parse().unwrap()),
    }
}

fn forge(signing: &Keys, header: Value, claims: Value) -> String {
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap()),
    );
    // Use a real signature, including for invalid claims that the issuer cannot mint.
    let signature = signing.1.sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()))
}

macro_rules! reject_claim {
    ($name:ident, $header:ident, $claims:ident, $mutation:block) => {
        #[tokio::test]
        async fn $name() {
            let fixture = Fixture::new().await;
            let connection = fixture.connection(&fixture.credential).await;
            let mut header = json!({"alg":"EdDSA", "typ":"at+jwt", "kid":fixture.signing.0.verification_key().kid()});
            let mut claims = serde_json::to_value(fixture.claims(&fixture.leaf)).unwrap();
            let ($header, $claims) = (&mut header, &mut claims);
            $mutation
            let token = forge(&fixture.signing, header, claims);
            assert_eq!(
                fixture.authorize(&connection.request(&token)).await.unwrap_err(),
                ServiceAuthError::InvalidCredentials,
            );
        }
    };
}

reject_claim!(rejects_non_eddsa_algorithm, header, _claims, {
    header["alg"] = json!("HS256");
});
reject_claim!(rejects_non_access_jwt_type, header, _claims, {
    header["typ"] = json!("JWT");
});
reject_claim!(rejects_unknown_signing_key, header, _claims, {
    header["kid"] = json!("unknown");
});
reject_claim!(rejects_wrong_issuer, _header, claims, {
    claims["iss"] = json!("https://other.example.internal");
});
reject_claim!(rejects_wrong_audience, _header, claims, {
    claims["aud"] = json!("cv:registry");
});
reject_claim!(rejects_single_element_audience_array, _header, claims, {
    claims["aud"] = json!(["cv:node-agent"]);
});
reject_claim!(rejects_multiple_audiences, _header, claims, {
    claims["aud"] = json!(["cv:node-agent", "cv:registry"]);
});
reject_claim!(rejects_long_token_lifetime, _header, claims, {
    claims["exp"] = json!(claims["iat"].as_i64().unwrap() + 601);
});
reject_claim!(rejects_zero_token_lifetime, _header, claims, {
    claims["exp"] = claims["iat"].clone();
});
reject_claim!(rejects_expired_token, _header, claims, {
    let now = claims["iat"].as_i64().unwrap();
    claims["iat"] = json!(now - 120);
    claims["nbf"] = json!(now - 120);
    claims["exp"] = json!(now - 60);
});
reject_claim!(rejects_future_issued_token, _header, claims, {
    claims["iat"] = json!(claims["iat"].as_i64().unwrap() + 120);
});
reject_claim!(rejects_not_yet_valid_token, _header, claims, {
    claims["nbf"] = json!(claims["iat"].as_i64().unwrap() + 120);
});
reject_claim!(rejects_out_of_order_not_before, _header, claims, {
    claims["nbf"] = claims["exp"].clone();
});
reject_claim!(rejects_non_integer_timestamp, _header, claims, {
    claims["iat"] = json!(1.5);
});
reject_claim!(rejects_missing_timestamp, _header, claims, {
    claims.as_object_mut().unwrap().remove("nbf");
});
reject_claim!(rejects_missing_subject, _header, claims, {
    claims.as_object_mut().unwrap().remove("sub");
});
reject_claim!(rejects_foreign_account, _header, claims, {
    claims["sub"] = json!("sa:another-project/controller");
});
reject_claim!(rejects_noncanonical_subject, _header, claims, {
    claims["sub"] = json!("sa:cv-system/Controller");
});
reject_claim!(rejects_missing_uid, _header, claims, {
    claims.as_object_mut().unwrap().remove("cv_uid");
});
reject_claim!(rejects_wrong_uid, _header, claims, {
    claims["cv_uid"] = json!(OTHER_ASSIGNMENT);
});
reject_claim!(rejects_missing_credential_epoch, _header, claims, {
    claims.as_object_mut().unwrap().remove("cv_epoch");
});
reject_claim!(rejects_wrong_credential_epoch, _header, claims, {
    claims["cv_epoch"] = json!(999);
});
reject_claim!(rejects_federation_claim_even_if_null, _header, claims, {
    claims["cv_federated_issuer"] = Value::Null;
});
reject_claim!(rejects_missing_confirmation, _header, claims, {
    claims.as_object_mut().unwrap().remove("cnf");
});
reject_claim!(rejects_wrong_certificate_thumbprint, _header, claims, {
    claims["cnf"]["x5t#S256"] = json!(cv_token::certificate_thumbprint(b"other leaf"));
});
reject_claim!(rejects_wrong_token_node, _header, claims, {
    claims["cv_node"] = json!("node-two");
});

#[tokio::test]
async fn rejects_missing_multiple_and_malformed_bearer_headers() {
    let fixture = Fixture::new().await;
    let connection = fixture.connection(&fixture.credential).await;
    for header in [
        None,
        Some("Basic abc"),
        Some("Bearer a, Bearer b"),
        Some("Bearer  abc"),
        Some("Bearer"),
    ] {
        let mut request = Request::new(());
        request.extensions_mut().insert(connection.info());
        if let Some(value) = header {
            request
                .metadata_mut()
                .insert("authorization", value.parse().unwrap());
        }
        assert_eq!(
            fixture.authorize(&request).await.unwrap_err(),
            ServiceAuthError::InvalidCredentials
        );
    }
    let mut request = connection.request(&fixture.token());
    request
        .metadata_mut()
        .append("authorization", "Bearer abc".parse().unwrap());
    assert_eq!(
        fixture.authorize(&request).await.unwrap_err(),
        ServiceAuthError::InvalidCredentials
    );
}

#[tokio::test]
async fn rejects_missing_tls_even_with_bearer_token() {
    let fixture = Fixture::new().await;
    let mut request = Request::new(());
    request.metadata_mut().insert(
        "authorization",
        format!("Bearer {}", fixture.token()).parse().unwrap(),
    );
    assert_eq!(
        fixture.authorize(&request).await.unwrap_err(),
        ServiceAuthError::InvalidCredentials
    );
}

#[tokio::test]
async fn rejects_bad_signature() {
    let fixture = Fixture::new().await;
    let token = fixture.token();
    let (input, _) = token.rsplit_once('.').unwrap();
    let token = format!("{input}.{}", URL_SAFE_NO_PAD.encode([0; 64]));
    let connection = fixture.connection(&fixture.credential).await;
    assert_eq!(
        fixture
            .authorize(&connection.request(&token))
            .await
            .unwrap_err(),
        ServiceAuthError::InvalidCredentials
    );
}

#[tokio::test]
async fn rejects_wrong_kind_component_assignment_and_region() {
    let fixture = Fixture::new().await;
    for (ca, kind, component, instance, assignment) in [
        (
            &fixture.ca,
            CredentialKind::Node,
            "control",
            INSTANCE,
            ASSIGNMENT,
        ),
        (
            &fixture.ca,
            CredentialKind::Command,
            "registry",
            INSTANCE,
            ASSIGNMENT,
        ),
        (
            &fixture.ca,
            CredentialKind::Command,
            "control",
            OTHER_INSTANCE,
            ASSIGNMENT,
        ),
        (
            &fixture.ca,
            CredentialKind::Command,
            "control",
            INSTANCE,
            OTHER_ASSIGNMENT,
        ),
        (
            &fixture.region_two,
            CredentialKind::Command,
            "control",
            INSTANCE,
            ASSIGNMENT,
        ),
    ] {
        let key = make_leaf(ca, kind, component, instance, assignment, false);
        let token = cv_token::mint(
            &fixture.signing,
            &fixture.claims(&key.cert[0]),
            TokenType::Access,
        )
        .unwrap();
        let credential = ServiceCredential::new(key).unwrap();
        let connection = fixture.connection(&credential).await;
        assert_eq!(
            fixture
                .authorize(&connection.request(&token))
                .await
                .unwrap_err(),
            ServiceAuthError::InvalidCredentials
        );
    }
}

#[tokio::test]
async fn rejects_expired_leaf() {
    let fixture = Fixture::new().await;
    let key = make_leaf(
        &fixture.ca,
        CredentialKind::Command,
        "control",
        INSTANCE,
        ASSIGNMENT,
        true,
    );
    assert!(fixture
        .trust
        .identify(&key.cert[0], CredentialKind::Command)
        .is_none());
}

#[tokio::test]
async fn layer_checks_exact_grant_and_inserts_commit_fences() {
    let fixture = Fixture::new().await;
    let connection = fixture.connection(&fixture.credential).await;
    let token = fixture.token();
    let inner = tower::service_fn(|request: Request<()>| async move {
        Ok::<_, tonic::Status>(
            request
                .extensions()
                .get::<AuthorizedService>()
                .unwrap()
                .clone(),
        )
    });
    let target = |_: &()| Ok(command_target());
    let evidence = ServiceAuthLayer::new(fixture.verifier.clone(), ping(), target)
        .layer(inner)
        .oneshot(connection.request(&token))
        .await
        .unwrap();
    assert_eq!(evidence.caller().instance(), &fixture.identity);
    assert!(
        fixture
            .store
            .txn(evidence.compares().to_vec(), vec![], vec![])
            .await
            .unwrap()
            .succeeded
    );
    let method = ServiceMethod {
        grant: ServiceGrant::Iam("system:registries.write".parse().unwrap()),
        ..ping()
    };
    let result = ServiceAuthLayer::new(fixture.verifier.clone(), method, target)
        .layer(inner)
        .oneshot(connection.request(&token))
        .await
        .unwrap_err();
    assert_eq!(result.code(), Code::PermissionDenied);
    fixture
        .store
        .put(TARGET_KEY.into(), vec![2], None)
        .await
        .unwrap();
    assert!(
        !fixture
            .store
            .txn(evidence.compares().to_vec(), vec![], vec![])
            .await
            .unwrap()
            .succeeded
    );
}

#[tokio::test]
async fn open_channel_retirement_fenced() {
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let connection = fixture.connection(&fixture.credential).await;
    let request = connection.request(&fixture.token());
    let evidence = fixture.authorize(&request).await.unwrap();
    IamRepo::from_shared(fixture.store.clone())
        .retire_system_assignment(&admin, ASSIGNMENT)
        .await
        .unwrap();
    assert_eq!(
        fixture.authorize(&request).await.unwrap_err(),
        ServiceAuthError::InvalidCredentials
    );
    assert!(
        !fixture
            .store
            .txn(evidence.compares().to_vec(), vec![], vec![])
            .await
            .unwrap()
            .succeeded
    );
}

#[tokio::test]
async fn disabled_account_is_fenced_on_open_connection() {
    let fixture = Fixture::new().await;
    let connection = fixture.connection(&fixture.credential).await;
    let request = connection.request(&fixture.token());
    fixture.authorize(&request).await.unwrap();
    let plan = IamRepo::from_shared(fixture.store.clone())
        .plan_set_account_disabled("cv-system/controller", true)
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
    assert_eq!(
        fixture.authorize(&request).await.unwrap_err(),
        ServiceAuthError::InvalidCredentials
    );
}

#[tokio::test(start_paused = true)]
async fn jwks_rollover_no_failed_calls() {
    let fixture = Fixture::new().await;
    let connection = fixture.connection(&fixture.credential).await;
    let first = connection.request(&fixture.token());
    fixture.authorize(&first).await.unwrap();
    let rotated = signing_key();
    fixture
        .source
        .keys
        .lock()
        .unwrap()
        .extend(rotated.verification_keys().unwrap());
    tokio::time::advance(Duration::from_secs(2)).await;
    let token =
        cv_token::mint(&rotated, &fixture.claims(&fixture.leaf), TokenType::Access).unwrap();
    let second = connection.request(&token);
    let (a, b, c) = tokio::join!(
        fixture.authorize(&first),
        fixture.authorize(&second),
        fixture.authorize(&second)
    );
    a.unwrap();
    b.unwrap();
    c.unwrap();
    assert_eq!(fixture.source.calls.load(Ordering::Relaxed), 2);
    let claims = serde_json::to_value(fixture.claims(&fixture.leaf)).unwrap();
    for kid in ["one", "two", "three"] {
        let token = forge(
            &rotated,
            json!({"alg":"EdDSA", "typ":"at+jwt", "kid":kid}),
            claims.clone(),
        );
        assert_eq!(
            fixture
                .authorize(&connection.request(&token))
                .await
                .unwrap_err(),
            ServiceAuthError::InvalidCredentials
        );
    }
    assert_eq!(fixture.source.calls.load(Ordering::Relaxed), 2);
}

#[tokio::test(start_paused = true)]
async fn issuer_outage_accepts_only_fully_valid_tokens() {
    let fixture = Fixture::new().await;
    let connection = fixture.connection(&fixture.credential).await;
    let valid = connection.request(&fixture.token());
    fixture.authorize(&valid).await.unwrap();
    fixture.source.offline.store(true, Ordering::Relaxed);
    fixture.authorize(&valid).await.unwrap();
    let mut expired = fixture.claims(&fixture.leaf);
    expired.iat -= 720;
    expired.nbf -= 720;
    expired.exp -= 720;
    let expired = cv_token::mint(&fixture.signing, &expired, TokenType::Access).unwrap();
    assert_eq!(
        fixture
            .authorize(&connection.request(&expired))
            .await
            .unwrap_err(),
        ServiceAuthError::InvalidCredentials
    );
    fixture
        .assignments
        .unavailable
        .store(true, Ordering::Relaxed);
    assert_eq!(
        fixture.authorize(&valid).await.unwrap_err(),
        ServiceAuthError::Unavailable
    );
    fixture
        .assignments
        .unavailable
        .store(false, Ordering::Relaxed);
    tokio::time::advance(SHORT_JWKS_AGE).await;
    assert_eq!(
        fixture.authorize(&valid).await.unwrap_err(),
        ServiceAuthError::Unavailable
    );
}

const SYSTEM_POLICY: &[u8] = b"/iam/policies/projects/cv-system";

async fn clear_system_grants(fixture: &Fixture) -> u64 {
    fixture
        .store
        .put(
            SYSTEM_POLICY.into(),
            serde_json::to_vec(&cv_iam::Policy {
                version: cv_iam::Policy::VERSION,
                bindings: vec![],
                etag: String::new(),
            })
            .unwrap(),
            None,
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn iam_watch_gap_discards_cached_policy_even_at_same_epoch() {
    let fixture = Fixture::new().await;
    let connection = fixture.connection(&fixture.credential).await;
    let request = connection.request(&fixture.token());
    fixture.authorize(&request).await.unwrap();
    // Leave a matching batch unread, then compact past it. Rewriting the
    // same epoch value isolates the watch gap from epoch-based invalidation.
    let entry = fixture.store.get(b"/iam/epoch").await.unwrap().unwrap();
    let epoch = Compare::Value(entry.key.clone(), entry.value.clone());
    fixture
        .store
        .put(entry.key, entry.value, None)
        .await
        .unwrap();
    let floor = clear_system_grants(&fixture).await;
    fixture.store.compact(floor);
    assert_eq!(
        IamRepo::from_shared(fixture.store.clone())
            .authorization_precondition()
            .await
            .unwrap(),
        epoch
    );
    assert_eq!(
        fixture.authorize(&request).await.unwrap_err(),
        ServiceAuthError::Denied
    );
}

#[tokio::test(start_paused = true)]
async fn cached_policy_expires_thirty_seconds_after_observation() {
    let fixture = Fixture::new().await;
    let connection = fixture.connection(&fixture.credential).await;
    let request = connection.request(&fixture.token());
    fixture.authorize(&request).await.unwrap();
    clear_system_grants(&fixture).await;
    tokio::time::advance(Duration::from_secs(29)).await;
    fixture.authorize(&request).await.unwrap();
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(
        fixture.authorize(&request).await.unwrap_err(),
        ServiceAuthError::Denied
    );
}

#[tokio::test]
async fn changed_iam_epoch_invalidates_policy_and_commit_fences() {
    let fixture = Fixture::new().await;
    let connection = fixture.connection(&fixture.credential).await;
    let request = connection.request(&fixture.token());
    let evidence = fixture.authorize(&request).await.unwrap();
    clear_system_grants(&fixture).await;
    // An ordinary IAM write advances the epoch and makes the previous
    // authorization snapshot ineligible for reuse or commit.
    fixture.admin().await;
    assert_eq!(
        fixture.authorize(&request).await.unwrap_err(),
        ServiceAuthError::Denied
    );
    assert!(
        !fixture
            .store
            .txn(evidence.compares().to_vec(), vec![], vec![])
            .await
            .unwrap()
            .succeeded
    );
}

#[tokio::test]
async fn own_node_grant_checks_region_node_and_assignment() {
    let fixture = Fixture::new().await;
    let (root, ca) = ca("node-agent");
    let trust = Arc::new(
        ServiceTrust::new([ServiceCa {
            region: REGION.into(),
            component: ComponentKind::NodeAgent,
            certificate: root,
        }])
        .unwrap(),
    );
    let certified = make_leaf(
        &ca,
        CredentialKind::Node,
        "node-agent",
        INSTANCE,
        ASSIGNMENT,
        false,
    );
    let leaf = certified.cert[0].clone();
    let credential = ServiceCredential::new(certified).unwrap();
    let identity = trust.identify(&leaf, CredentialKind::Node).unwrap();
    let store = Arc::new(MemStore::new());
    store.put(TARGET_KEY.into(), vec![1], None).await.unwrap();
    let iam = IamRepo::from_shared(store.clone());
    iam.bootstrap_system_identity(
        &SystemBootstrap {
            issuer: ISSUER.into(),
            trust: trust.identities().cloned().collect(),
        },
        &[],
    )
    .await
    .unwrap();
    let plan = iam
        .plan_bootstrap_owner("admin-project", "admin", false, false)
        .await
        .unwrap();
    assert!(
        store
            .txn(plan.compares, plan.ops, vec![])
            .await
            .unwrap()
            .succeeded
    );
    let admin = iam
        .verify_access_key(&plan.result.0, &plan.result.1)
        .await
        .unwrap();
    let account = iam
        .create_service_account("cv-system", "agent-one")
        .await
        .unwrap();
    iam.register_system_instance(
        &admin,
        InstanceSpec {
            client_id: "agent-one".into(),
            tls_client_auth_san_dns: NODE.into(),
            identity,
            resources: [ServiceResource::Registry].into(),
        },
        "cv-system/agent-one",
        &account.uid,
    )
    .await
    .unwrap();
    let principal = iam
        .authenticate_system_assignment(
            &trust.identify(&leaf, CredentialKind::Node).unwrap(),
            ServiceResource::Registry,
            ISSUER,
        )
        .await
        .unwrap()
        .0;
    let mut policy = iam.get_iam_policy("projects/cv-system").await.unwrap();
    policy.bindings.push(cv_iam::Binding {
        role: "system.node-agent".into(),
        members: vec![principal.member().clone()],
        import_pair: None,
    });
    iam.set_iam_policy("projects/cv-system", policy)
        .await
        .unwrap();
    let verifier = ServiceVerifier::new(
        trust.clone(),
        fixture.keys.clone(),
        Arc::new(IamServiceAuthorizer::new(
            iam,
            Arc::new(TargetState {
                store,
                unavailable: AtomicBool::new(false),
            }),
        )),
    );
    let claims = Claims::certificate_bound(
        ISSUER,
        &principal,
        ServiceResource::Registry,
        NODE,
        leaf.as_ref(),
    )
    .unwrap();
    let token = cv_token::mint(&fixture.signing, &claims, TokenType::Access).unwrap();
    let connection = open_connection(&trust, &ca, &credential).await;
    let method = ServiceMethod {
        rpc: "AuthorizeCommand",
        audience: ServiceResource::Registry,
        credential: CredentialKind::Node,
        component: ComponentKind::NodeAgent,
        grant: ServiceGrant::Iam("system:commands.authorize".parse().unwrap()),
    };
    let own = NodeTarget {
        region: REGION,
        node_id: NODE,
        assignment_id: ASSIGNMENT,
    };
    let request = connection.request(&token);
    verifier
        .authorize(&request, method, RpcTarget::system(Some(own)))
        .await
        .unwrap();
    for targets in [
        None,
        Some(NodeTarget {
            region: "region-two",
            ..own
        }),
        Some(NodeTarget {
            node_id: "other-node",
            ..own
        }),
        Some(NodeTarget {
            assignment_id: OTHER_ASSIGNMENT,
            ..own
        }),
    ] {
        assert_eq!(
            verifier
                .authorize(&request, method, RpcTarget::system(targets))
                .await
                .unwrap_err(),
            ServiceAuthError::Denied,
        );
    }
}

struct Exchange {
    signing: Keys,
    principal: Principal,
    calls: AtomicUsize,
    offline: AtomicBool,
}

#[async_trait]
impl TokenExchange for Exchange {
    async fn exchange(
        &self,
        client: &str,
        audience: ServiceResource,
        credential: &ServiceCredential,
    ) -> Result<String, ServiceAuthError> {
        assert_eq!(client, CLIENT);
        if audience == AUDIENCE {
            self.calls.fetch_add(1, Ordering::Relaxed);
        }
        tokio::task::yield_now().await;
        if self.offline.load(Ordering::Relaxed) {
            return Err(ServiceAuthError::Unavailable);
        }
        let claims = Claims::certificate_bound(
            ISSUER,
            &self.principal,
            audience,
            NODE,
            credential.leaf().as_ref(),
        )
        .unwrap();
        Ok(cv_token::mint(&self.signing, &claims, TokenType::Access).unwrap())
    }
}

#[tokio::test(start_paused = true)]
async fn token_refresh_coalesces_and_rollover_pairs_the_new_leaf_and_channel() {
    let fixture = Fixture::new().await;
    let exchange = Arc::new(Exchange {
        signing: signing_key(),
        principal: fixture.principal.clone(),
        calls: AtomicUsize::new(0),
        offline: AtomicBool::new(false),
    });
    fixture
        .source
        .keys
        .lock()
        .unwrap()
        .extend(exchange.signing.verification_keys().unwrap());
    let manager = Arc::new(
        ServiceTokenManager::new(
            fixture.keys.clone(),
            exchange.clone(),
            CLIENT.into(),
            fixture.credential.clone(),
        )
        .unwrap(),
    );
    let connect =
        |credential: Arc<ServiceCredential>| async move { Ok(credential.thumbprint().to_owned()) };
    let (a, b) = tokio::join!(
        manager.bind(AUDIENCE, connect),
        manager.bind(AUDIENCE, connect)
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!(exchange.calls.load(Ordering::Relaxed), 1);
    let registry = manager
        .bind(ServiceResource::Registry, connect)
        .await
        .unwrap();
    let (_, request) = registry.request(Request::new(())).await.unwrap();
    let token = request
        .metadata()
        .get("authorization")
        .unwrap()
        .to_str()
        .unwrap()
        .strip_prefix("Bearer ")
        .unwrap();
    fixture
        .keys
        .verify(token, ServiceResource::Registry, NODE, &fixture.leaf)
        .await
        .unwrap();
    assert_eq!(exchange.calls.load(Ordering::Relaxed), 1);
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(440)).await;
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(exchange.calls.load(Ordering::Relaxed), 2);
    let (first, second) = tokio::join!(a.request(Request::new(())), b.request(Request::new(())));
    first.unwrap();
    second.unwrap();
    assert_eq!(exchange.calls.load(Ordering::Relaxed), 2);

    let certified = make_leaf(
        &fixture.ca,
        CredentialKind::Command,
        "control",
        INSTANCE,
        ASSIGNMENT,
        false,
    );
    let leaf = certified.cert[0].clone();
    let replacement = Arc::new(ServiceCredential::new(certified).unwrap());
    let replacement_manager = Arc::new(
        ServiceTokenManager::new(
            fixture.keys.clone(),
            exchange.clone(),
            CLIENT.into(),
            replacement.clone(),
        )
        .unwrap(),
    );
    let mut next = a;
    let failed = next
        .renew(&replacement_manager, |_| async {
            Err(ServiceAuthError::Unavailable)
        })
        .await;
    assert_eq!(failed.unwrap_err(), ServiceAuthError::Unavailable);
    assert_eq!(
        next.request(Request::new(())).await.unwrap().0,
        fixture.credential.thumbprint()
    );
    next.renew(&replacement_manager, connect).await.unwrap();
    drop((b, registry, manager));
    let (label, next_request) = next.request(Request::new(())).await.unwrap();
    assert_eq!(label, replacement.thumbprint());
    let next_token = next_request
        .metadata()
        .get("authorization")
        .unwrap()
        .to_str()
        .unwrap()
        .strip_prefix("Bearer ")
        .unwrap();
    fixture
        .keys
        .verify(next_token, AUDIENCE, NODE, &leaf)
        .await
        .unwrap();
    assert_eq!(
        fixture
            .keys
            .verify(next_token, AUDIENCE, NODE, &fixture.leaf)
            .await
            .unwrap_err(),
        ServiceAuthError::InvalidCredentials
    );
    assert_eq!(exchange.calls.load(Ordering::Relaxed), 3);

    exchange.offline.store(true, Ordering::Relaxed);
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(440)).await;
    tokio::time::sleep(Duration::from_millis(1)).await;
    next.request(Request::new(())).await.unwrap();
    next.request(Request::new(())).await.unwrap();
    assert_eq!(exchange.calls.load(Ordering::Relaxed), 4);
    tokio::time::advance(Duration::from_secs(160)).await;
    assert_eq!(
        next.request(Request::new(())).await.unwrap_err(),
        ServiceAuthError::Unavailable
    );
}

#[test]
fn service_errors_have_generic_grpc_and_http_mappings() {
    use tonic::codegen::http::StatusCode;
    for (error, code, http) in [
        (
            ServiceAuthError::InvalidCredentials,
            Code::Unauthenticated,
            StatusCode::UNAUTHORIZED,
        ),
        (
            ServiceAuthError::Denied,
            Code::PermissionDenied,
            StatusCode::FORBIDDEN,
        ),
        (
            ServiceAuthError::Unavailable,
            Code::Unavailable,
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    ] {
        assert_eq!(tonic::Status::from(error).code(), code);
        assert_eq!(error.http_status(), http);
    }
}
