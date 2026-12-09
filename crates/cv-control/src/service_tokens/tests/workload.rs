use cv_fabric::{network, transport};
use cv_meta::{Compare, Op};
use cv_net::model::AttachmentKey;
use cv_node_inventory::{Cpu, Inventory, Memory};
use cv_registry::{AgentFields, NodeAssignment, RegistrationRequest, Role};
use cv_token::{DelegationScope, Expectations, TokenType};
use tonic::{transport::server::Connected, Code};

use super::*;
use crate::network::mint::{
    CommittedWorkload, VmChange, WorkloadIssuer, WorkloadMintRpc, WorkloadOrigin, WorkloadState,
};

const AUDIENCE: &str = "https://workload.example.internal";
const RECIPIENT: &str = "issuer-node";
const PROJECT: &str = "sample-project";
const ORIGIN_ACCOUNT: &str = "sample-project/vm-owner";
const VM_UID: Uuid = Uuid::from_u128(77);
const OPERATION: Uuid = Uuid::from_u128(90);
const RECIPIENT_ID: Uuid = Uuid::from_u128(88);
const GATE: &[u8] = b"test/restore/gate";

struct Workloads {
    store: Arc<dyn MetaStore>,
    attachment: AttachmentKey,
    node: NodeAssignment,
    assignment: Uuid,
    registration: Uuid,
    origin: WorkloadOrigin,
    generation: u64,
}

#[tonic::async_trait]
impl WorkloadState for Workloads {
    async fn live_attachment(
        &self,
        region: &str,
        attachment: Uuid,
    ) -> Result<Option<CommittedWorkload>, cv_api::ApiError> {
        if self.attachment.id != attachment || region != self.node.region() {
            return Ok(None);
        }
        let Some(gate) = self.store.get(GATE).await? else {
            return Ok(None);
        };
        Ok(Some(CommittedWorkload {
            attachment: self.attachment,
            compute_assignment: self.assignment,
            compute_registration: self.registration,
            node: self.node.clone(),
            registry_generation: self.generation,
            vm: "projects/sample-project/zones/zone-one/vms/worker-a".into(),
            vm_uid: VM_UID,
            origin: self.origin.clone(),
            subject: "immutable-workload".into(),
            fences: vec![Compare::ModRevision(GATE.to_vec(), gate.mod_revision)],
        }))
    }
}

struct WorkloadFixture {
    fixture: Fixture,
    admin: Principal,
    service: Arc<WorkloadIssuer>,
    registry: RegistryRepo<dyn MetaStore>,
    instance: InstanceSpec,
    client: Arc<ClientConfig>,
    leaf: CertificateDer<'static>,
    bearer: String,
    delegation: String,
    origin: WorkloadOrigin,
    request: network::MintWorkloadIdentityRequest,
}

impl WorkloadFixture {
    async fn new() -> Self {
        Self::with_authority_seconds(120).await
    }

    async fn with_authority_seconds(seconds: i64) -> Self {
        let fixture = Fixture::new().await;
        let admin = fixture.admin().await;
        let account = fixture.repo().get_service_account(ACCOUNT).await.unwrap();
        let mut instance = fixture.instance.clone();
        instance.client_id = "compute-one".into();
        instance.identity.trust = fixture.compute_trust.clone();
        instance.identity.instance_id = Uuid::new_v4().to_string();
        instance.identity.assignment_id = Uuid::new_v4().to_string();
        instance.resources = [ServiceResource::Control].into();
        fixture
            .repo()
            .register_system_instance(&admin, instance.clone(), ACCOUNT, &account.uid)
            .await
            .unwrap();
        let (client, leaf) = fixture.identity(
            "compute",
            &instance.identity.instance_id,
            &instance.identity.assignment_id,
            "compute",
        );
        let bearer = fixture
            .local(
                client.clone(),
                &instance.client_id,
                ServiceResource::Control,
            )
            .await
            .unwrap()
            .access_token;
        let region = &instance.identity.trust.region;
        let registry = RegistryRepo::new(fixture.regional.clone(), region).unwrap();
        let node = NodeAssignment::new(region, NODE, Uuid::new_v4()).unwrap();
        let mut operator = control_operator();
        operator.roles = vec![Role::Compute];
        registry.admit(&node, operator).await.unwrap();
        let generation = registry.register(&node, &registration(0)).await.unwrap();
        let attachment = AttachmentKey {
            id: Uuid::new_v4(),
            generation: 5,
        };
        fixture
            .regional
            .txn(
                vec![],
                vec![Op::Put {
                    key: GATE.to_vec(),
                    value: vec![],
                    lease: None,
                }],
                vec![],
            )
            .await
            .unwrap();
        let iam = fixture.repo();
        iam.create_project(PROJECT).await.unwrap();
        let owner = iam
            .create_service_account(PROJECT, "vm-owner")
            .await
            .unwrap();
        let principal = Principal::new(
            Member::ServiceAccount {
                account: ORIGIN_ACCOUNT.into(),
                uid: Some(owner.uid),
            },
            vec![],
            cv_iam::Provenance::Native,
        )
        .unwrap();
        let project = "projects/sample-project";
        let mut policy = iam.get_iam_policy(project).await.unwrap();
        policy.bindings.push(Binding {
            role: "compute.vm-admin".into(),
            members: vec![principal.member().clone()],
            import_pair: None,
        });
        iam.set_iam_policy(project, policy).await.unwrap();
        let origin = WorkloadOrigin {
            operation: OPERATION,
            principal,
            change: VmChange::Update,
            valid_until: unix_seconds() + seconds,
        };
        let workloads = Workloads {
            store: fixture.regional.clone(),
            attachment,
            node,
            assignment: Uuid::parse_str(&instance.identity.assignment_id).unwrap(),
            registration: Uuid::parse_str(&instance.identity.instance_id).unwrap(),
            origin: origin.clone(),
            generation,
        };
        let service = Arc::new(
            WorkloadIssuer::new(
                fixture.service.clone(),
                Arc::new(workloads),
                [AUDIENCE.to_owned()].into(),
                NodeAssignment::new(region, RECIPIENT, RECIPIENT_ID).unwrap(),
            )
            .unwrap(),
        );
        let delegation = service.delegate(attachment.id).await.unwrap();
        let request = network::MintWorkloadIdentityRequest {
            attachment_id: attachment.id.as_bytes().to_vec(),
            assignment_generation: attachment.generation,
            registry_generation: generation,
            audience: AUDIENCE.into(),
        };
        Self {
            fixture,
            admin,
            service,
            registry,
            instance,
            client,
            leaf,
            bearer,
            delegation,
            origin,
            request,
        }
    }

    async fn grant_mint(&self) {
        let account = self
            .fixture
            .repo()
            .get_service_account(ACCOUNT)
            .await
            .unwrap();
        let target = cv_iam::SYSTEM_PROJECT_RESOURCE;
        let mut policy = self.fixture.repo().get_iam_policy(target).await.unwrap();
        policy.bindings.push(Binding {
            role: "system.compute".into(),
            members: vec![Member::ServiceAccount {
                account: ACCOUNT.into(),
                uid: Some(account.uid),
            }],
            import_pair: None,
        });
        self.fixture
            .repo()
            .set_iam_policy(target, policy)
            .await
            .unwrap();
    }

    async fn call(
        &self,
        body: network::MintWorkloadIdentityRequest,
    ) -> Result<network::MintWorkloadIdentityReply, tonic::Status> {
        self.call_as(body, self.client.clone(), Some(&self.bearer))
            .await
    }

    async fn call_as(
        &self,
        body: network::MintWorkloadIdentityRequest,
        client: Arc<ClientConfig>,
        bearer: Option<&str>,
    ) -> Result<network::MintWorkloadIdentityReply, tonic::Status> {
        self.call_with(body, client, bearer, &[&self.delegation])
            .await
    }

    async fn call_with(
        &self,
        body: network::MintWorkloadIdentityRequest,
        client: Arc<ClientConfig>,
        bearer: Option<&str>,
        delegations: &[&str],
    ) -> Result<network::MintWorkloadIdentityReply, tonic::Status> {
        use network::workload_identity_server::WorkloadIdentity;
        let request = self.rpc_request(body, client, bearer, delegations).await;
        WorkloadMintRpc::new(self.service.clone())
            .mint_workload_identity(request)
            .await
            .map(tonic::Response::into_inner)
    }

    async fn rpc_request<T>(
        &self,
        body: T,
        client: Arc<ClientConfig>,
        bearer: Option<&str>,
        delegations: &[&str],
    ) -> tonic::Request<T> {
        let (client_io, server_io) = tokio::io::duplex(32 * 1024);
        let (client, server) = tokio::join!(
            TlsConnector::from(client).connect(server_name(), client_io),
            TlsAcceptor::from(self.fixture.service.tls.clone()).accept(server_io),
        );
        let _client = client.unwrap();
        let mut request = transport::request(body, NODE, RECIPIENT, Duration::from_secs(2));
        request
            .extensions_mut()
            .insert(server.unwrap().connect_info());
        if let Some(token) = bearer {
            request
                .metadata_mut()
                .insert("authorization", format!("Bearer {token}").parse().unwrap());
        }
        for proof in delegations {
            request
                .metadata_mut()
                .append(transport::DELEGATION, proof.parse().unwrap());
        }
        request
    }

    async fn refresh(
        &self,
        body: network::RefreshWorkloadDelegationRequest,
        proof: &[&str],
    ) -> Result<network::RefreshWorkloadDelegationReply, tonic::Status> {
        use network::workload_identity_server::WorkloadIdentity;
        let request = self
            .rpc_request(body, self.client.clone(), Some(&self.bearer), proof)
            .await;
        WorkloadMintRpc::new(self.service.clone())
            .refresh_workload_delegation(request)
            .await
            .map(tonic::Response::into_inner)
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

fn registration(previous: u64) -> RegistrationRequest {
    RegistrationRequest {
        expected_generation: previous,
        request_id: Uuid::new_v4(),
        agent: AgentFields {
            fabric_address: "192.0.2.10:443".into(),
            version: "1.0.0".into(),
        },
        inventory: Inventory {
            boot_id: None,
            cpu: Cpu {
                model: None,
                sockets: 1,
                cores: 2,
                threads: 2,
                numa_nodes: 1,
                flags: Default::default(),
            },
            memory: Memory {
                total_bytes: 4096,
                allocatable_bytes: 4096,
            },
            block_devices: vec![],
            network_interfaces: vec![],
            kernel_version: "test".into(),
            components: BTreeMap::new(),
            storage: None,
            network: None,
        },
    }
}

#[tokio::test]
async fn workload_mint_checks_method_role_session_assignment_and_audience() {
    let f = WorkloadFixture::new().await;
    assert_eq!(
        f.call(f.request.clone()).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    f.grant_mint().await;
    assert!(f.call(f.request.clone()).await.is_ok());
    for body in [
        network::MintWorkloadIdentityRequest {
            assignment_generation: 4,
            ..f.request.clone()
        },
        network::MintWorkloadIdentityRequest {
            registry_generation: f.request.registry_generation + 1,
            ..f.request.clone()
        },
        network::MintWorkloadIdentityRequest {
            audience: "foreign".into(),
            ..f.request.clone()
        },
    ] {
        assert_eq!(
            f.call(body).await.unwrap_err().code(),
            Code::PermissionDenied
        );
    }
    let (ordinary, _) = f
        .fixture
        .identity("control-colocated", INSTANCE, ASSIGNMENT, "control");
    assert!(f
        .call_as(f.request.clone(), ordinary, Some(&f.bearer))
        .await
        .is_err());
    let mut colocated = f.fixture.instance.clone();
    colocated.client_id = "control-with-mint-grant".into();
    colocated.identity.instance_id = Uuid::new_v4().to_string();
    colocated.identity.assignment_id = Uuid::new_v4().to_string();
    colocated.resources = [ServiceResource::Control].into();
    let (client, _) = f.fixture.identity(
        "control-with-mint-grant",
        &colocated.identity.instance_id,
        &colocated.identity.assignment_id,
        "control",
    );
    let account = f.fixture.repo().get_service_account(ACCOUNT).await.unwrap();
    f.fixture
        .repo()
        .register_system_instance(&f.admin, colocated.clone(), ACCOUNT, &account.uid)
        .await
        .unwrap();
    let bearer = f
        .fixture
        .local(
            client.clone(),
            &colocated.client_id,
            ServiceResource::Control,
        )
        .await
        .unwrap()
        .access_token;
    assert_eq!(
        f.call_as(f.request.clone(), client, Some(&bearer))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    for bad in [None, Some("invalid-token")] {
        assert_eq!(
            f.call_as(f.request.clone(), f.client.clone(), bad)
                .await
                .unwrap_err()
                .code(),
            Code::Unauthenticated
        );
    }
    let principal = f
        .fixture
        .service
        .authenticate(&f.leaf, None, ServiceResource::Control)
        .await
        .unwrap()
        .principal;
    let mut expired = Claims::certificate_bound(
        ISSUER,
        &principal,
        ServiceResource::Control,
        NODE,
        f.leaf.as_ref(),
    )
    .unwrap();
    expired.iat -= 3600;
    expired.nbf -= 3600;
    expired.exp -= 3600;
    let expired = cv_token::mint(&*f.fixture.keys, &expired, TokenType::Access).unwrap();
    assert_eq!(
        f.call_as(f.request.clone(), f.client.clone(), Some(&expired))
            .await
            .unwrap_err()
            .code(),
        Code::Unauthenticated
    );
    f.registry
        .set_roles(NODE, vec![Role::Control])
        .await
        .unwrap();
    assert_eq!(
        f.call(f.request.clone()).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    f.registry
        .set_roles(NODE, vec![Role::Compute])
        .await
        .unwrap();
    let current = f.registry.get(NODE).await.unwrap().unwrap();
    f.registry
        .register(
            &current.record.assignment,
            &registration(f.request.registry_generation),
        )
        .await
        .unwrap();
    assert_eq!(
        f.call(f.request.clone()).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    f.fixture
        .repo()
        .retire_system_assignment(&f.admin, &f.instance.identity.assignment_id)
        .await
        .unwrap();
    assert_eq!(
        f.call(f.request.clone()).await.unwrap_err().code(),
        Code::Unauthenticated
    );
}

#[tokio::test]
async fn issuer_jwks_validates_fresh_scoped_identity_tokens() {
    let f = WorkloadFixture::new().await;
    f.grant_mint().await;
    let first = f.call(f.request.clone()).await.unwrap();
    let second = f.call(f.request.clone()).await.unwrap();
    assert_ne!(first.token, second.token);
    assert!(!format!("{first:?}").contains(&first.token));
    let keys = f.fixture.keys.verification_keys().unwrap();
    let discovery = cv_token::discovery_document(&ISSUER.parse().unwrap()).unwrap();
    assert_eq!(discovery["jwks_uri"], format!("{ISSUER}/v1/jwks"));
    let jwks = cv_token::jwks(&keys);
    let entry = &jwks["keys"][0];
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let public: [u8; 32] = URL_SAFE_NO_PAD
        .decode(entry["x"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let keys = [VerificationKey::from_public_key(public)];
    assert_eq!(entry["kid"], keys[0].kid());
    let verify = |token: &str| {
        cv_token::verify(
            &keys,
            token,
            &Expectations {
                issuer: ISSUER,
                audience: AUDIENCE,
                token_type: TokenType::Identity,
                leeway: Duration::ZERO,
            },
        )
        .unwrap()
    };
    let first = verify(&first.token);
    let second = verify(&second.token);
    assert_ne!(first.jti, second.jti);
    for claims in [first, second] {
        assert_eq!(claims.sub, "workload:sample-project/immutable-workload");
        assert_eq!(claims.aud, Audience::Single(AUDIENCE.into()));
        assert_eq!(claims.exp - claims.iat, 900);
        assert_eq!(claims.nbf, claims.iat);
        assert!(claims.cnf.is_none() && claims.cv_uid.is_none() && claims.cv_epoch.is_none());
    }
    f.fixture
        .regional
        .txn(vec![], vec![Op::Delete { key: GATE.to_vec() }], vec![])
        .await
        .unwrap();
    assert_eq!(
        f.call(f.request.clone()).await.unwrap_err().code(),
        Code::PermissionDenied
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn workload_mint_observes_restore_gate_closed_during_signing() {
    let f = WorkloadFixture::new().await;
    f.grant_mint().await;
    let regional = f.fixture.regional.clone();
    *f.fixture.keys.1.lock().unwrap() = Some(Box::new(move || {
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async move {
                regional
                    .txn(vec![], vec![Op::Delete { key: GATE.to_vec() }], vec![])
                    .await
                    .unwrap();
            })
        });
    }));
    assert_eq!(
        f.call(f.request.clone()).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    assert!(f.fixture.keys.1.lock().unwrap().is_none());
}

#[tokio::test]
async fn workload_mint_requires_signed_delegation_and_exact_origin_scope() {
    let f = WorkloadFixture::new().await;
    f.grant_mint().await;
    assert!(f.call(f.request.clone()).await.is_ok());
    for proofs in [
        &[][..],
        &[f.delegation.as_str(), f.delegation.as_str()][..],
        &["unsigned"][..],
        &[f.bearer.as_str()][..],
    ] {
        assert_eq!(
            f.call_with(f.request.clone(), f.client.clone(), Some(&f.bearer), proofs)
                .await
                .unwrap_err()
                .code(),
            Code::Unauthenticated
        );
    }
    let scope = DelegationScope::new(
        &f.origin.principal,
        OPERATION,
        "system:workload-identities.mint",
        VM_UID,
        f.instance.identity.instance_id.parse().unwrap(),
        RECIPIENT_ID,
    );
    for wrong in [
        DelegationScope {
            resource_uid: Uuid::from_u128(1),
            ..scope.clone()
        },
        DelegationScope {
            operation: Uuid::from_u128(1),
            ..scope.clone()
        },
        DelegationScope {
            action: "system:workload-identities.get".into(),
            ..scope.clone()
        },
        DelegationScope {
            caller_registration: Uuid::from_u128(1),
            ..scope.clone()
        },
        DelegationScope {
            recipient_assignment: Uuid::from_u128(1),
            ..scope.clone()
        },
        DelegationScope {
            principal: "user:other@example.test".into(),
            credential_epoch: None,
            ..scope.clone()
        },
        DelegationScope {
            credential_epoch: Some(1),
            ..scope
        },
    ] {
        let signed = cv_token::mint_delegation(
            f.fixture.keys.as_ref(),
            ISSUER,
            &wrong,
            f.origin.valid_until,
        )
        .unwrap();
        assert_eq!(
            f.call_with(
                f.request.clone(),
                f.client.clone(),
                Some(&f.bearer),
                &[&signed]
            )
            .await
            .unwrap_err()
            .code(),
            Code::Unauthenticated
        );
    }
    let iam = f.fixture.repo();
    iam.disable_service_account(ORIGIN_ACCOUNT).await.unwrap();
    assert_eq!(
        f.call(f.request.clone()).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    let attachment = Uuid::from_slice(&f.request.attachment_id).unwrap();
    assert_eq!(
        f.service.delegate(attachment).await.unwrap_err().code(),
        Code::PermissionDenied
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn workload_mint_rechecks_origin_authority_after_signing() {
    let f = WorkloadFixture::new().await;
    f.grant_mint().await;
    let store = f.fixture.store.clone();
    *f.fixture.keys.1.lock().unwrap() = Some(Box::new(move || {
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async move {
                IamRepo::from_shared(store)
                    .disable_service_account(ORIGIN_ACCOUNT)
                    .await
                    .unwrap();
            })
        });
    }));
    assert_eq!(
        f.call(f.request.clone()).await.unwrap_err().code(),
        Code::Unavailable
    );
    assert!(f.fixture.keys.1.lock().unwrap().is_none());
    assert_eq!(
        f.call(f.request.clone()).await.unwrap_err().code(),
        Code::PermissionDenied
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refresh_delegation_rechecks_the_same_scope_and_live_authority() {
    let f = WorkloadFixture::with_authority_seconds(1200).await;
    f.grant_mint().await;
    let request = network::RefreshWorkloadDelegationRequest {
        attachment_id: f.request.attachment_id.clone(),
        assignment_generation: f.request.assignment_generation,
        registry_generation: f.request.registry_generation,
    };
    let scope = DelegationScope::new(
        &f.origin.principal,
        OPERATION,
        "system:workload-identities.mint",
        VM_UID,
        f.instance.identity.instance_id.parse().unwrap(),
        RECIPIENT_ID,
    );
    let old_expiry = unix_seconds() + 60;
    let old =
        cv_token::mint_delegation(f.fixture.keys.as_ref(), ISSUER, &scope, old_expiry).unwrap();
    assert_eq!(
        f.refresh(request.clone(), &[]).await.unwrap_err().code(),
        Code::Unauthenticated
    );
    let wrong = network::RefreshWorkloadDelegationRequest {
        assignment_generation: request.assignment_generation + 1,
        ..request.clone()
    };
    assert_eq!(
        f.refresh(wrong, &[&old]).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    let refreshed = f.refresh(request.clone(), &[&old]).await.unwrap();
    assert!(refreshed.renewable);
    assert!(
        refreshed.expires_at_unix_s > old_expiry
            && refreshed.expires_at_unix_s <= f.origin.valid_until
    );
    let keys = f.fixture.keys.verification_keys().unwrap();
    assert_eq!(
        cv_token::verified_delegation_expiry(
            &keys,
            &refreshed.token,
            ISSUER,
            &scope,
            f.origin.valid_until
        )
        .unwrap(),
        refreshed.expires_at_unix_s
    );
    assert!(f
        .call_with(
            f.request.clone(),
            f.client.clone(),
            Some(&f.bearer),
            &[&refreshed.token]
        )
        .await
        .is_ok());
    let regional = f.fixture.regional.clone();
    *f.fixture.keys.1.lock().unwrap() = Some(Box::new(move || {
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async move {
                regional.delete(GATE.to_vec()).await.unwrap();
            })
        });
    }));
    assert_eq!(
        f.refresh(request.clone(), &[&refreshed.token])
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert!(f.fixture.keys.1.lock().unwrap().is_none());
    assert_eq!(
        f.refresh(request, &[&refreshed.token])
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
}

#[tokio::test]
async fn refresh_distinguishes_expired_caller_credentials_from_rejected_delegation() {
    use network::workload_identity_server::WorkloadIdentity;

    let f = WorkloadFixture::new().await;
    f.grant_mint().await;
    let body = network::RefreshWorkloadDelegationRequest {
        attachment_id: f.request.attachment_id.clone(),
        assignment_generation: f.request.assignment_generation,
        registry_generation: f.request.registry_generation,
    };
    let identity = f
        .fixture
        .service
        .authenticate(&f.leaf, None, ServiceResource::Control)
        .await
        .unwrap();
    let mut expired = Claims::certificate_bound(
        ISSUER,
        &identity.principal,
        ServiceResource::Control,
        NODE,
        f.leaf.as_ref(),
    )
    .unwrap();
    expired.iat -= 3600;
    expired.nbf -= 3600;
    expired.exp -= 3600;
    let expired = cv_token::mint(f.fixture.keys.as_ref(), &expired, TokenType::Access).unwrap();
    let request = f
        .rpc_request(
            body.clone(),
            f.client.clone(),
            Some(&expired),
            &[&f.delegation],
        )
        .await;
    let caller_error = WorkloadMintRpc::new(f.service.clone())
        .refresh_workload_delegation(request)
        .await
        .unwrap_err();
    assert_eq!(caller_error.code(), Code::Unauthenticated);
    assert!(!network::is_delegation_rejected(&caller_error));

    let proof_error = f.refresh(body, &["invalid-delegation"]).await.unwrap_err();
    assert_eq!(proof_error.code(), Code::Unauthenticated);
    assert!(network::is_delegation_rejected(&proof_error));
}
