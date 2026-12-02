use cv_iam::{Member, Principal, Provenance};
use cv_token::{Claims, SigningKey, SigningKeyProvider, TokenType};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::{
    crypto::aws_lc_rs::sign::any_supported_type,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
};
use tokio::io::duplex;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::*;

struct TestKeys(SigningKey);

impl SigningKeyProvider for TestKeys {
    fn current(&self) -> cv_token::Result<SigningKey> {
        Ok(self.0.clone())
    }
    fn verification_keys(&self) -> cv_token::Result<Vec<VerificationKey>> {
        Ok(vec![self.0.verification_key().clone()])
    }
}

fn leaf(ca: &Issuer<'_, KeyPair>, node: &str, server: Option<Uuid>) -> Arc<CertifiedKey> {
    let mut params =
        CertificateParams::new(vec![cv_fabric::FABRIC_NAME.into(), node.into()]).unwrap();
    params.distinguished_name.push(DnType::CommonName, node);
    params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    if let Some(assignment) = server {
        params
            .distinguished_name
            .push(DnType::OrganizationalUnitName, "control");
        params.distinguished_name.push(
            DnType::CustomDnType(vec![2, 5, 4, 5]),
            assignment.to_string(),
        );
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
    } else {
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
    }
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, ca).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    Arc::new(CertifiedKey::new(
        vec![cert.der().clone()],
        any_supported_type(&key).unwrap(),
    ))
}

#[tokio::test]
async fn pinned_mint_credentials_keep_leaf_and_bearer_together_on_reconnect() {
    const SENDER: &str = "compute-one";
    const TARGET: &str = "issuer-one";
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages.push(KeyUsagePurpose::KeyCertSign);
    let ca_key = KeyPair::generate().unwrap();
    let mut roots = RootCertStore::empty();
    roots
        .add(ca_params.self_signed(&ca_key).unwrap().der().clone())
        .unwrap();
    let ca = Issuer::new(ca_params, ca_key);
    let endpoint = MintEndpoint {
        fabric: FabricEndpoint {
            address: "127.0.0.1:1234".into(),
            node_id: TARGET.into(),
        },
        assignment: Uuid::from_u128(3),
        server_roots: roots.clone(),
        token_issuer: "https://issuer.example".into(),
    };
    let server = transport::server_tls(
        Arc::new(SingleCertAndKey::from(leaf(
            &ca,
            TARGET,
            Some(endpoint.assignment),
        ))),
        roots,
    )
    .unwrap();
    let key = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8v1(
        &aws_lc_rs::rand::SystemRandom::new(),
    )
    .unwrap();
    let keys = TestKeys(SigningKey::from_pkcs8(key.as_ref()).unwrap());
    let verify = keys.verification_keys().unwrap();
    let principal = Principal::new(
        Member::ServiceAccount {
            account: "cv-system/compute".into(),
            uid: Some(Uuid::from_u128(4).to_string()),
        },
        vec![],
        Provenance::Native,
    )
    .unwrap();
    let token = |identity: &CertifiedKey| {
        let claims = Claims::certificate_bound(
            &endpoint.token_issuer,
            &principal,
            ServiceResource::Control,
            SENDER,
            identity.cert[0].as_ref(),
        )
        .unwrap();
        cv_token::mint(&keys, &claims, TokenType::Access).unwrap()
    };
    let first = leaf(&ca, SENDER, None);
    let old_token = token(&first);
    let old = Arc::new(
        PinnedMintCredentials::new(&endpoint, first.clone(), &old_token, &verify, 1).unwrap(),
    );
    let (_, _, old_tls) = pin_tls(&endpoint, first, &old_token, &verify).unwrap();
    let (publish, observe) = watch::channel(Some(old.clone()));
    let in_flight = observe.borrow().clone().unwrap();
    let second = leaf(&ca, SENDER, None);
    let new_token = token(&second);
    assert!(PinnedMintCredentials::new(&endpoint, second.clone(), &old_token, &verify, 1).is_err());
    let renewal = Arc::new(
        PinnedMintCredentials::new(&endpoint, second.clone(), &new_token, &verify, 1).unwrap(),
    );
    let (_, _, new_tls) = pin_tls(&endpoint, second, &new_token, &verify).unwrap();
    publish.send_replace(Some(renewal));
    let latest = observe.borrow().clone().unwrap();
    assert_ne!(in_flight.leaf(), latest.leaf());
    for (tls, credentials) in [
        (&old_tls, &in_flight),
        (&new_tls, &latest),
        (&old_tls, &in_flight),
    ] {
        let client = tls
            .for_control_instance(TARGET, &endpoint.assignment.to_string())
            .unwrap();
        let (client_io, server_io) = duplex(16 * 1024);
        let (client, server) = tokio::join!(
            TlsConnector::from(client).connect(ServerName::try_from(TARGET).unwrap(), client_io),
            TlsAcceptor::from(server.clone()).accept(server_io)
        );
        client.unwrap();
        let server = server.unwrap();
        let leaf = &server.get_ref().1.peer_certificates().unwrap()[0];
        assert_eq!(leaf, credentials.leaf());
        let bearer = credentials
            .bearer
            .to_str()
            .unwrap()
            .strip_prefix("Bearer ")
            .unwrap();
        assert!(verify_certificate_bound(
            &verify,
            bearer,
            &endpoint.token_issuer,
            ServiceResource::Control,
            SENDER,
            leaf.as_ref()
        )
        .is_ok());
    }
}

struct RefreshCall {
    channel: &'static str,
    bearer: String,
    delegation: String,
    reply: tokio::sync::oneshot::Sender<
        Result<network::RefreshWorkloadDelegationReply, tonic::Status>,
    >,
}

struct RefreshServer {
    channel: &'static str,
    calls: tokio::sync::mpsc::UnboundedSender<RefreshCall>,
}

#[tonic::async_trait]
impl network::workload_identity_server::WorkloadIdentity for RefreshServer {
    async fn mint_workload_identity(
        &self,
        _: tonic::Request<network::MintWorkloadIdentityRequest>,
    ) -> Result<tonic::Response<network::MintWorkloadIdentityReply>, tonic::Status> {
        panic!("the rotation fixture only serves delegation refresh")
    }

    async fn refresh_workload_delegation(
        &self,
        request: tonic::Request<network::RefreshWorkloadDelegationRequest>,
    ) -> Result<tonic::Response<network::RefreshWorkloadDelegationReply>, tonic::Status> {
        let (reply, receive) = tokio::sync::oneshot::channel();
        let metadata = request.metadata();
        let read = |name| metadata.get(name).unwrap().to_str().unwrap().to_owned();
        assert!(
            self.calls
                .send(RefreshCall {
                    channel: self.channel,
                    bearer: read("authorization"),
                    delegation: read(DELEGATION),
                    reply,
                })
                .is_ok(),
            "fixture is listening"
        );
        receive
            .await
            .expect("fixture replied")
            .map(tonic::Response::new)
    }
}

async fn refresh_channel(service: RefreshServer) -> (Channel, tokio::task::JoinHandle<()>) {
    use hyper_util::rt::TokioIo;
    use tonic::{
        codegen::tokio_stream::{self, StreamExt},
        transport::{Endpoint, Server},
    };
    let (client, server) = duplex(16 * 1024);
    let incoming =
        tokio_stream::iter([Ok::<_, std::io::Error>(server)]).chain(tokio_stream::pending());
    let serve = tokio::spawn(async move {
        Server::builder()
            .add_service(network::workload_identity_server::WorkloadIdentityServer::new(service))
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });
    let mut client = Some(client);
    let connect = tower::service_fn(move |_| {
        std::future::ready(
            client
                .take()
                .map(TokioIo::new)
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotConnected)),
        )
    });
    let channel = Endpoint::from_static("http://issuer.example")
        .connect_with_connector(connect)
        .await
        .unwrap();
    (channel, serve)
}

#[tokio::test(start_paused = true)]
async fn renewal_survives_compute_credential_rotation() {
    use crate::metadata::{lock, tests::guest, GuestPayload, GuestServices};
    use std::time::{Duration, UNIX_EPOCH};

    let (calls_tx, mut calls) = tokio::sync::mpsc::unbounded_channel();
    let (old, old_server) = refresh_channel(RefreshServer {
        channel: "old",
        calls: calls_tx.clone(),
    })
    .await;
    let (new, new_server) = refresh_channel(RefreshServer {
        channel: "new",
        calls: calls_tx,
    })
    .await;
    let issuer_assignment = Uuid::from_u128(10);
    let credentials = |channel, bearer| {
        Arc::new(PinnedMintCredentials {
            leaf: CertificateDer::from(Vec::new()),
            channel,
            bearer: private_header(bearer).unwrap(),
            registry_generation: 1,
            sender: "compute-one".into(),
            recipient: "issuer-one".into(),
            recipient_assignment: issuer_assignment,
        })
    };
    let (publish, observe) = watch::channel(Some(credentials(old, "Bearer expired")));
    let identity =
        FabricGuestIdentity::new("compute-one".into(), "issuer-one".into(), observe).unwrap();
    let mut services = GuestServices::with_delegation_refresher(
        tokio::runtime::Handle::current(),
        Arc::new(identity),
    );
    let (binding, snapshot) = guest();
    let now = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    services
        .publish_with_payload(
            binding.clone(),
            snapshot.clone(),
            GuestPayload {
                delegation: Some(Arc::new(MintDelegation {
                    recipient_assignment: issuer_assignment,
                    token: "valid-delegation".to_owned().into(),
                    expires_at_unix_s: now + 90,
                    renewable: true,
                })),
                ..GuestPayload::default()
            },
        )
        .unwrap();
    let active = services
        .reader()
        .authenticate(&binding.project, &binding, binding.ip, snapshot.metadata_ip)
        .unwrap();
    let slot = &active.publication.live_delegation;
    let step = Duration::from_millis(50);
    let budget = Duration::from_secs(1);
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(61)).await;
    let first = timeout(budget, calls.recv()).await.unwrap().unwrap();
    assert_eq!(
        (
            first.channel,
            first.bearer.as_str(),
            first.delegation.as_str()
        ),
        ("old", "Bearer expired", "valid-delegation")
    );
    first
        .reply
        .send(Err(tonic::Status::unauthenticated(
            "Expired compute credentials",
        )))
        .unwrap();
    tokio::time::sleep(step).await;
    assert_eq!(
        lock(slot).as_ref().unwrap().token.as_str(),
        "valid-delegation"
    );
    assert!(calls.try_recv().is_err());

    publish.send_replace(Some(credentials(new, "Bearer rotated")));
    let second = timeout(budget, calls.recv()).await.unwrap().unwrap();
    assert_eq!(
        (
            second.channel,
            second.bearer.as_str(),
            second.delegation.as_str()
        ),
        ("new", "Bearer rotated", "valid-delegation")
    );
    second
        .reply
        .send(Ok(network::RefreshWorkloadDelegationReply {
            token: "renewed-delegation".into(),
            expires_at_unix_s: now + 180,
            renewable: true,
        }))
        .unwrap();
    tokio::time::sleep(step).await;
    assert_eq!(
        lock(slot).as_ref().unwrap().token.as_str(),
        "renewed-delegation"
    );

    tokio::time::advance(Duration::from_secs(81)).await;
    let third = timeout(budget, calls.recv()).await.unwrap().unwrap();
    assert_eq!(third.delegation, "renewed-delegation");
    third
        .reply
        .send(Err(network::delegation_rejected()))
        .unwrap();
    tokio::time::sleep(step).await;
    assert!(lock(slot).is_none());
    assert!(calls.try_recv().is_err());
    old_server.abort();
    new_server.abort();
}
