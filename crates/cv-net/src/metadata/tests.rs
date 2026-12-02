use std::future::pending;

use axum::body::to_bytes;
use serde_json::{json, Value};
use tokio::sync::Notify;

use super::*;
use crate::model::GuestNic;

pub(super) fn guest() -> (LiveBinding, Arc<GuestSnapshot>) {
    let binding = LiveBinding {
        project: "sample-project".into(),
        attachment: AttachmentKey {
            id: Uuid::from_u128(1),
            generation: 3,
        },
        tap_ifindex: 42,
        ip: "10.0.0.10".parse().unwrap(),
        mac: [2, 0, 0, 0, 0, 1],
    };
    let nic = GuestNic {
        attachment: binding.attachment,
        mac: binding.mac,
        ip: binding.ip,
        prefix_len: 24,
        gateway: "10.0.0.1".parse().unwrap(),
        mtu: 1450,
        primary: true,
    };
    let secondary = GuestNic {
        attachment: AttachmentKey {
            id: Uuid::from_u128(2),
            generation: 1,
        },
        mac: [2, 0, 0, 0, 0, 2],
        ip: "172.20.0.200".parse().unwrap(),
        prefix_len: 25,
        gateway: "172.20.0.129".parse().unwrap(),
        mtu: 1400,
        primary: false,
    };
    let snapshot = Arc::new(GuestSnapshot {
        vm: "projects/sample-project/zones/zone-a/vms/demo".into(),
        instance_id: Uuid::from_u128(27),
        zone: "zone-a".into(),
        nics: vec![nic, secondary],
        metadata_ip: "169.254.169.254".parse().unwrap(),
    });
    (binding, snapshot)
}

pub(super) fn fixture_delegation() -> Arc<MintDelegation> {
    Arc::new(MintDelegation {
        recipient_assignment: Uuid::from_u128(10),
        token: Zeroizing::new("fixture-delegation".into()),
        expires_at_unix_s: i64::MAX / 4,
        renewable: false,
    })
}

struct Mint;

#[async_trait]
impl GuestIdentityClient for Mint {
    async fn mint(
        &self,
        _: &LiveBinding,
        audience: &str,
        delegation: &MintDelegation,
    ) -> Result<String, NetError> {
        assert_eq!(delegation.token.as_str(), "fixture-delegation");
        if audience == "allowed" {
            Ok("signed-token".into())
        } else {
            Err(NetError::Kernel("unavailable".into()))
        }
    }
}

fn request(method: Method, path: &str) -> hyper::http::request::Builder {
    Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, "169.254.169.254")
        .header("metadata-request", "true")
}

fn session(
    services: &GuestServices,
    binding: &LiveBinding,
    snapshot: &GuestSnapshot,
) -> GuestSession {
    services
        .reader()
        .authenticate(&binding.project, binding, binding.ip, snapshot.metadata_ip)
        .unwrap()
}

#[tokio::test]
async fn seed_and_instance_share_committed_multi_nic_snapshot() {
    let (binding, snapshot) = guest();
    let mut services = GuestServices::default();
    let user_data = b"#cloud-config\nsecret-payload: example";
    services
        .publish_with_payload(
            binding.clone(),
            snapshot.clone(),
            GuestPayload {
                user_data: GuestUserData::Available(Arc::new(Zeroizing::new(user_data.to_vec()))),
                delegation: None,
            },
        )
        .unwrap();
    let reader = services.reader();
    let seed = reader.seed(&binding).unwrap();
    let metadata = Metadata::new("169.254.169.254".parse().unwrap(), Arc::new(Mint)).unwrap();
    let session = session(&services, &binding, &snapshot);
    let response = metadata
        .respond(
            &session,
            request(Method::GET, "/v1/instance").body(()).unwrap(),
        )
        .await;
    let body = to_bytes(response.into_body(), 8192).await.unwrap();
    let instance: Value = serde_json::from_slice(&body).unwrap();
    let mut seed_metadata: Value = serde_json::from_slice(&seed.meta_data).unwrap();
    assert_eq!(
        seed_metadata.as_object_mut().unwrap().remove("instance-id"),
        Some(json!(snapshot.instance_id))
    );
    assert_eq!(instance, seed_metadata);
    assert!(instance["nics"][0].get("attachment").is_none());
    assert!(!String::from_utf8_lossy(&body).contains("secret-payload"));
    let network: Value = serde_json::from_slice(&seed.network_config).unwrap();
    let primary = &network["ethernets"]["nic0"];
    assert_eq!(primary["match"]["macaddress"], "02:00:00:00:00:01");
    assert_eq!(primary["addresses"], json!(["10.0.0.10/24"]));
    assert_eq!(primary["mtu"], 1450);
    assert_eq!(primary["dhcp4"], false);
    assert_eq!(
        primary["routes"][0],
        json!({"to": "0.0.0.0/0", "via": "10.0.0.1"})
    );
    assert_eq!(
        primary["routes"][1],
        json!({"to": "169.254.169.254/32", "scope": "link", "on-link": true})
    );
    assert_eq!(
        primary["nameservers"]["addresses"],
        json!(["169.254.169.254"])
    );
    let secondary = &network["ethernets"]["nic1"];
    assert_eq!(secondary["match"]["macaddress"], "02:00:00:00:00:02");
    assert_eq!(secondary["addresses"], json!(["172.20.0.200/25"]));
    assert_eq!(secondary["mtu"], 1400);
    assert_eq!(secondary["dhcp4"], false);
    assert!(secondary.get("routes").is_none() && secondary.get("nameservers").is_none());
    assert_eq!(seed.user_data, user_data);
    let response = metadata
        .respond(
            &session,
            request(Method::GET, "/v1/user-data").body(()).unwrap(),
        )
        .await;
    assert_eq!(
        to_bytes(response.into_body(), 8192).await.unwrap(),
        &user_data[..]
    );
    services.withdraw(binding.attachment).unwrap();
    assert!(reader.user_data(&binding).await.is_err());
}

#[tokio::test]
async fn metadata_authority_and_withdrawal_gate_responses() {
    let (binding, snapshot) = guest();
    let mut services = GuestServices::default();
    services
        .publish_with_payload(
            binding.clone(),
            snapshot.clone(),
            GuestPayload {
                delegation: Some(fixture_delegation()),
                ..GuestPayload::default()
            },
        )
        .unwrap();
    let reader = services.reader();
    for wrong in [
        LiveBinding {
            tap_ifindex: 1,
            ..binding.clone()
        },
        LiveBinding {
            mac: [2, 0, 0, 0, 0, 9],
            ..binding.clone()
        },
        LiveBinding {
            ip: "10.0.0.11".parse().unwrap(),
            ..binding.clone()
        },
        LiveBinding {
            project: "other-project".into(),
            ..binding.clone()
        },
    ] {
        assert!(reader
            .authenticate(&binding.project, &wrong, binding.ip, snapshot.metadata_ip)
            .is_none());
    }
    assert!(reader
        .authenticate(
            &binding.project,
            &binding,
            "10.0.0.11".parse().unwrap(),
            snapshot.metadata_ip
        )
        .is_none());
    struct NoTap;
    impl CheckedIngress for NoTap {
        fn local_tap(
            &self,
            _: &str,
            _: GuestTransport,
            _: SocketAddrV4,
            _: SocketAddrV4,
        ) -> Option<LiveBinding> {
            None
        }
    }
    assert!(reader
        .accept(
            &binding.project,
            &NoTap,
            GuestTransport::Metadata,
            SocketAddrV4::new(binding.ip, 2222),
            SocketAddrV4::new(snapshot.metadata_ip, 80)
        )
        .is_none());
    let metadata = Metadata::new("169.254.169.254".parse().unwrap(), Arc::new(Mint)).unwrap();
    let session = session(&services, &binding, &snapshot);
    for (request, code) in [
        (request(Method::GET, "/v1/instance"), 200),
        (request(Method::GET, "/v1/instance?vm=other"), 400),
        (request(Method::GET, "/v1/user-data"), 404),
        (request(Method::GET, "/v1/maintenance-events"), 404),
        (
            request(Method::GET, "/v1/identity-token?audience=allowed"),
            200,
        ),
        (
            request(Method::GET, "/v1/identity-token?audience=foreign"),
            503,
        ),
        (
            request(
                Method::GET,
                "/v1/identity-token?audience=allowed&audience=foreign",
            ),
            400,
        ),
        (request(Method::GET, "/v1/identity-token"), 400),
        (
            request(Method::GET, "/v1/instance").header("x-forwarded-host", "localhost"),
            403,
        ),
        (
            request(Method::GET, "/v1/instance").header("proxy-authorization", "test"),
            403,
        ),
        (
            request(Method::GET, "http://169.254.169.254/v1/instance"),
            403,
        ),
        (
            Request::builder()
                .uri("/v1/instance")
                .header(HOST, "wrong")
                .header("metadata-request", "true"),
            403,
        ),
        (
            Request::builder()
                .uri("/v1/instance")
                .header(HOST, "169.254.169.254"),
            403,
        ),
        (request(Method::POST, "/v1/instance"), 405),
        (request(Method::HEAD, "/v1/instance"), 405),
        (request(Method::GET, "/unknown"), 404),
    ] {
        let response = metadata.respond(&session, request.body(()).unwrap()).await;
        assert_eq!(response.status().as_u16(), code);
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    }
    assert!(session.deliver(|| ()).is_ok());
    let started = Arc::new(Notify::new());
    let pending_reply = tokio::spawn({
        let session = session.clone();
        let started = started.clone();
        async move {
            session
                .until_closed(async {
                    started.notify_one();
                    pending::<()>().await
                })
                .await
        }
    });
    started.notified().await;
    services.withdraw(binding.attachment).unwrap();
    assert!(pending_reply.await.unwrap().is_none());
    assert!(session
        .deliver(|| panic!("stale response was sent"))
        .is_err());
    assert!(services.publish(binding, snapshot).is_err());
}

#[test]
fn refresh_committed_snapshot_closes_previous_sessions() {
    let (binding, snapshot) = guest();
    let mut services = GuestServices::default();
    services.publish(binding.clone(), snapshot.clone()).unwrap();
    let old = session(&services, &binding, &snapshot);
    let mut changed = snapshot.as_ref().clone();
    changed.nics[1].mtu = 1370;
    let changed = Arc::new(changed);
    services.publish(binding.clone(), changed.clone()).unwrap();
    assert!(old.deliver(|| ()).is_err());
    let current = session(&services, &binding, &changed);
    assert_eq!(current.publication.snapshot.nics[1].mtu, 1370);
    assert!(current.deliver(|| ()).is_ok());
}

#[test]
fn withdrawal_before_publication_retires_the_generation() {
    let (mut binding, snapshot) = guest();
    let mut services = GuestServices::default();
    services.withdraw(binding.attachment).unwrap();
    let older = AttachmentKey {
        generation: binding.attachment.generation - 1,
        ..binding.attachment
    };
    services.withdraw(older).unwrap();
    assert!(services.publish(binding.clone(), snapshot.clone()).is_err());
    let mut newer = snapshot.as_ref().clone();
    binding.attachment.generation += 1;
    newer.nics[0].attachment = binding.attachment;
    services.publish(binding.clone(), Arc::new(newer)).unwrap();
    services.withdraw(older).unwrap();
    assert!(services.reader().seed(&binding).is_ok());
    let higher = AttachmentKey {
        generation: binding.attachment.generation + 1,
        ..binding.attachment
    };
    services.withdraw(higher).unwrap();
    assert!(services.reader().seed(&binding).is_err());
}

#[tokio::test]
async fn one_snapshot_and_payload_replaces_seed_and_http_together() {
    let (binding, snapshot) = guest();
    let mut services = GuestServices::default();
    services.publish(binding.clone(), snapshot.clone()).unwrap();
    let old = session(&services, &binding, &snapshot);
    let mut updated = snapshot.as_ref().clone();
    updated.nics[1].mtu = 1300;
    let updated = Arc::new(updated);
    services
        .publish_with_payload(
            binding.clone(),
            updated.clone(),
            GuestPayload {
                user_data: GuestUserData::Available(Arc::new(Zeroizing::new(b"current".to_vec()))),
                delegation: None,
            },
        )
        .unwrap();
    assert!(old.deliver(|| ()).is_err());
    let current = session(&services, &binding, &updated);
    let seed = services.reader().seed(&binding).unwrap();
    let metadata = Metadata::new("169.254.169.254".parse().unwrap(), Arc::new(Mint)).unwrap();
    let response = metadata
        .respond(
            &current,
            request(Method::GET, "/v1/instance").body(()).unwrap(),
        )
        .await;
    let instance: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
    let mut seeded: Value = serde_json::from_slice(&seed.meta_data).unwrap();
    seeded.as_object_mut().unwrap().remove("instance-id");
    assert_eq!(instance, seeded);
    assert_eq!(instance["nics"][1]["mtu"], 1300);
    let response = metadata
        .respond(
            &current,
            request(Method::GET, "/v1/user-data").body(()).unwrap(),
        )
        .await;
    assert_eq!(
        to_bytes(response.into_body(), 8192).await.unwrap(),
        seed.user_data.as_slice()
    );
}

#[tokio::test]
async fn absent_identity_proof_and_unavailable_user_data_fail_closed() {
    let (binding, snapshot) = guest();
    let mut services = GuestServices::default();
    services
        .publish_with_payload(
            binding.clone(),
            snapshot.clone(),
            GuestPayload {
                user_data: GuestUserData::Unavailable,
                delegation: None,
            },
        )
        .unwrap();
    let reader = services.reader();
    assert!(reader.seed(&binding).is_err());
    assert!(reader.user_data(&binding).await.is_err());
    let metadata = Metadata::new("169.254.169.254".parse().unwrap(), Arc::new(Mint)).unwrap();
    let session = session(&services, &binding, &snapshot);
    for path in ["/v1/user-data", "/v1/identity-token?audience=allowed"] {
        let response = metadata
            .respond(&session, request(Method::GET, path).body(()).unwrap())
            .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    }
}

struct RefreshCall {
    proof: String,
    complete: tokio::sync::oneshot::Sender<Result<MintDelegation, DelegationRefreshError>>,
}

struct RefreshFixture(tokio::sync::mpsc::UnboundedSender<RefreshCall>);

#[async_trait]
impl MintDelegationRefresher for RefreshFixture {
    async fn refresh(
        &self,
        _: &LiveBinding,
        current: &MintDelegation,
    ) -> Result<MintDelegation, DelegationRefreshError> {
        let (complete, result) = tokio::sync::oneshot::channel();
        self.0
            .send(RefreshCall {
                proof: current.token.to_string(),
                complete,
            })
            .map_err(|_| DelegationRefreshError::Unavailable)?;
        result
            .await
            .map_err(|_| DelegationRefreshError::Unavailable)?
    }
}

fn renewal_proof(token: &str, expiry: i64) -> MintDelegation {
    MintDelegation {
        recipient_assignment: Uuid::from_u128(10),
        token: Zeroizing::new(token.into()),
        expires_at_unix_s: expiry,
        renewable: true,
    }
}

fn unix_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .try_into()
        .unwrap()
}

async fn advance_seconds(seconds: u64) {
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tokio::task::yield_now().await;
}

fn renewing_services() -> (
    GuestServices,
    tokio::sync::mpsc::UnboundedReceiver<RefreshCall>,
) {
    let (send, calls) = tokio::sync::mpsc::unbounded_channel();
    let services = GuestServices::with_delegation_refresher(
        tokio::runtime::Handle::current(),
        Arc::new(RefreshFixture(send)),
    );
    (services, calls)
}

#[tokio::test(start_paused = true)]
async fn replay_keeps_payload_and_one_renewal_until_issuer_withdraws_authority() {
    let (binding, snapshot) = guest();
    let (mut services, mut calls) = renewing_services();
    let now = unix_seconds();
    services
        .publish_with_payload(
            binding.clone(),
            snapshot.clone(),
            GuestPayload {
                user_data: GuestUserData::Available(Arc::new(Zeroizing::new(
                    b"provisioned".to_vec(),
                ))),
                delegation: Some(Arc::new(renewal_proof("fixture-delegation", now + 90))),
            },
        )
        .unwrap();
    let active = session(&services, &binding, &snapshot);
    tokio::task::yield_now().await;
    advance_seconds(30).await;
    assert!(calls.try_recv().is_err());
    services
        .publish(binding.clone(), Arc::new(snapshot.as_ref().clone()))
        .unwrap();
    assert!(active.deliver(|| ()).is_ok());
    assert_eq!(
        services.reader().seed(&binding).unwrap().user_data,
        b"provisioned"
    );
    let metadata = Metadata::new("169.254.169.254".parse().unwrap(), Arc::new(Mint)).unwrap();
    let response = metadata
        .respond(
            &active,
            request(Method::GET, "/v1/identity-token?audience=allowed")
                .body(())
                .unwrap(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    advance_seconds(31).await;
    let first = calls.try_recv().unwrap();
    assert_eq!(first.proof, "fixture-delegation");
    services.publish(binding.clone(), snapshot.clone()).unwrap();
    assert!(calls.try_recv().is_err());
    assert!(first
        .complete
        .send(Ok(renewal_proof("renewed", now + 180)))
        .is_ok());
    tokio::task::yield_now().await;
    assert_eq!(
        lock(&active.publication.live_delegation)
            .as_ref()
            .unwrap()
            .token
            .as_str(),
        "renewed"
    );
    services.publish(binding.clone(), snapshot.clone()).unwrap();
    services
        .publish_with_payload(
            binding.clone(),
            snapshot.clone(),
            GuestPayload {
                user_data: GuestUserData::Available(Arc::new(Zeroizing::new(
                    b"provisioned".to_vec(),
                ))),
                delegation: Some(Arc::new(renewal_proof("fixture-delegation", now + 90))),
            },
        )
        .unwrap();
    assert_eq!(
        lock(&active.publication.live_delegation)
            .as_ref()
            .unwrap()
            .token
            .as_str(),
        "renewed"
    );
    advance_seconds(81).await;
    let second = calls.try_recv().unwrap();
    assert_eq!(second.proof, "renewed");
    assert!(second
        .complete
        .send(Err(DelegationRefreshError::AuthorityWithdrawn))
        .is_ok());
    tokio::task::yield_now().await;
    services.publish(binding.clone(), snapshot).unwrap();
    assert!(lock(&active.publication.live_delegation).is_none());
    let response = metadata
        .respond(
            &active,
            request(Method::GET, "/v1/identity-token?audience=allowed")
                .body(())
                .unwrap(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    advance_seconds(180).await;
    assert!(calls.try_recv().is_err());
    assert_eq!(
        services.reader().seed(&binding).unwrap().user_data,
        b"provisioned"
    );
}

#[tokio::test(start_paused = true)]
async fn delegation_retries_are_bounded_and_local_withdrawal_cancels_in_flight_refresh() {
    let (binding, snapshot) = guest();
    let (mut services, mut calls) = renewing_services();
    let payload = || GuestPayload {
        delegation: Some(Arc::new(renewal_proof("initial", unix_seconds() + 90))),
        ..GuestPayload::default()
    };
    services
        .publish_with_payload(binding.clone(), snapshot.clone(), payload())
        .unwrap();
    let active = session(&services, &binding, &snapshot);
    tokio::task::yield_now().await;
    advance_seconds(61).await;
    for delay in [1, 2, 4, 0] {
        let call = calls.try_recv().unwrap();
        assert!(call
            .complete
            .send(Err(DelegationRefreshError::Unavailable))
            .is_ok());
        tokio::task::yield_now().await;
        assert!(calls.try_recv().is_err());
        advance_seconds(delay).await;
    }
    assert!(lock(&active.publication.live_delegation).is_some());
    advance_seconds(30).await;
    assert!(lock(&active.publication.live_delegation).is_none());
    assert!(calls.try_recv().is_err());

    let mut next = snapshot.as_ref().clone();
    next.nics[1].mtu -= 1;
    let next = Arc::new(next);
    services
        .publish_with_payload(binding.clone(), next.clone(), payload())
        .unwrap();
    let active = session(&services, &binding, &next);
    tokio::task::yield_now().await;
    advance_seconds(61).await;
    let pending = calls.try_recv().unwrap();
    services.withdraw(binding.attachment).unwrap();
    tokio::task::yield_now().await;
    assert!(pending
        .complete
        .send(Ok(renewal_proof("stale", unix_seconds() + 180)))
        .is_err());
    assert!(lock(&active.publication.live_delegation).is_none());
    advance_seconds(180).await;
    assert!(calls.try_recv().is_err());
}

#[test]
fn renewable_delegation_requires_a_configured_refresher() {
    let (binding, snapshot) = guest();
    let mut services = GuestServices::default();
    let payload = GuestPayload {
        delegation: Some(Arc::new(renewal_proof("initial", unix_seconds() + 90))),
        ..GuestPayload::default()
    };
    assert!(services
        .publish_with_payload(binding.clone(), snapshot, payload)
        .is_err());
    assert!(services.reader().seed(&binding).is_err());
}
