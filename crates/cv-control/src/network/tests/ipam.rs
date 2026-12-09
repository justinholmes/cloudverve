use std::{net::Ipv4Addr, sync::Arc, time::Duration};

use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    Router,
};
use cv_api::{
    ApiError, AuthenticatedPrincipal, CanonicalRequest, IdemScope, Idempotency, MutationPlan,
    PolicyDecision, PolicySource, TokenVerifier,
};
use cv_iam::{
    repo::network_retirement::{
        project_allocation_key, vni_key, ProjectAllocation, VniReservation,
    },
    Binding, IamRepo, Policy, Principal, Provenance, ResourceName,
};
use cv_meta::{Compare, ManualClock, MemStore, MetaStore, Op};
use cv_net::model::{Attachment, Ipv4Cidr, NodeSession, WithdrawalProof};
use cv_node_inventory::{
    Component, ComponentStatus, Cpu, InterfaceAddress, Inventory, Memory, NetworkInterface,
};
use cv_registry::{
    AgentFields, DrainState, NodeAssignment, OperatorFields, RegistrationRequest, Role,
};
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

use super::ipam::{network_prefix, withdrawal_key};
use super::*;
use recovery_tests::IndependentRecovery;

const A: &str = "test-project";
const B: &str = "other-project";
const LIVE_STORE_ID: Uuid = Uuid::from_u128(1);
const REGION: &str = "region-a";
const OWNER: &str = "user:owner@example.internal";
const VIEWER: &str = "user:viewer@example.internal";

#[tokio::test]
async fn unready_overlay_blocks_new_placement_but_allows_existing_topology_recovery() {
    let f = Fixture::new().await;
    f.network(A, "lan", cidr("10.0.1.0", 24)).await;
    f.vm(&intent(A, "existing", "lan", None)).await;
    let registry = cv_registry::RegistryRepo::new(f.store.clone(), REGION).unwrap();
    let target = NodeSession {
        node: "compute-a".into(),
        generation: 1,
    };
    let status = registry.get(&target.node).await.unwrap().unwrap();
    let mut inventory = status.inventory.unwrap();
    inventory.network.as_mut().unwrap().ready = false;
    registry
        .publish_inventory(&status.record.assignment, target.generation, &inventory)
        .await
        .unwrap();

    assert!(f.repo.project_topology(A, &target).await.is_ok());
    assert!(matches!(
        f.repo
            .plan_vm_network(&f.owner, &intent(A, "new", "lan", None), &[])
            .await,
        Err(ApiError::FailedPrecondition(_))
    ));
}

struct Fixture {
    store: Arc<MemStore>,
    clock: ManualClock,
    iam: IamRepo<MemStore>,
    owner: Principal,
    repo: Arc<NetworkRepo<MemStore>>,
}

impl Fixture {
    async fn new() -> Self {
        let clock = ManualClock::new();
        let store = Arc::new(MemStore::with_clock(clock.clone()));
        let iam = IamRepo::from_shared(store.clone());
        let owner = principal(OWNER);
        for project in [A, B] {
            let plan = iam
                .plan_create_project(project, Some(owner.member()))
                .await
                .unwrap();
            assert!(
                store
                    .txn(plan.compares, plan.ops, vec![])
                    .await
                    .unwrap()
                    .succeeded
            );
            let name = format!("projects/{project}");
            let mut policy = iam.get_iam_policy(&name).await.unwrap();
            policy.bindings.push(Binding {
                role: "compute.network-viewer".into(),
                members: vec![VIEWER.parse().unwrap()],
                import_pair: None,
            });
            iam.set_iam_policy(&name, policy).await.unwrap();
        }
        let mut settings = NetworkSettings {
            region: REGION.into(),
            minimum_underlay_mtu: 1500,
            metadata_ip: addr("169.254.169.254"),
            dns_upstreams: vec![addr("192.0.2.53")],
            reserved_ranges: vec![cidr("10.0.1.4", 30)],
            endpoints: Default::default(),
        };
        let registry = cv_registry::RegistryRepo::new(store.clone(), REGION).unwrap();
        for (node, peer, ip) in [
            ("compute-a", "compute-b", "192.0.2.10"),
            ("compute-b", "compute-a", "192.0.2.11"),
        ] {
            let ip = addr(ip);
            settings.endpoints.insert(
                node.into(),
                UnderlayEndpoint {
                    interface: "fabric0".into(),
                    path_mtu: 1500,
                    address: ip,
                    ingress_paths: [(peer.into(), "fabric0".into())].into(),
                },
            );
            let node = NodeAssignment::new(REGION, node, Uuid::new_v4()).unwrap();
            registry
                .admit(
                    &node,
                    OperatorFields {
                        zone: "east".into(),
                        roles: vec![Role::Compute],
                        labels: Default::default(),
                        schedulable: true,
                        underlay: Some(cv_registry::UnderlayConfig {
                            interface: "fabric0".into(),
                            endpoint: ip,
                            ingress_path: "fabric0".into(),
                            path_mtu: 1500,
                        }),
                        drain: DrainState::None,
                    },
                )
                .await
                .unwrap();
            registry
                .register(
                    &node,
                    &RegistrationRequest {
                        expected_generation: 0,
                        request_id: Uuid::new_v4(),
                        agent: AgentFields {
                            fabric_address: format!("{ip}:443"),
                            version: "1".into(),
                        },
                        inventory: Inventory {
                            boot_id: None,
                            cpu: Cpu {
                                model: None,
                                sockets: 1,
                                cores: 1,
                                threads: 1,
                                numa_nodes: 1,
                                flags: Default::default(),
                            },
                            memory: Memory {
                                total_bytes: 100,
                                allocatable_bytes: 100,
                            },
                            block_devices: vec![],
                            network_interfaces: vec![NetworkInterface {
                                name: "fabric0".into(),
                                mac: "02:00:00:00:00:01".into(),
                                mtu: 1500,
                                speed_mbps: None,
                                addresses: vec![InterfaceAddress {
                                    address: ip.into(),
                                    prefix_len: 24,
                                }],
                            }],
                            components: [Component::CloudHypervisor, Component::Nftables]
                                .map(|component| {
                                    (component, ComponentStatus::Present { version: None })
                                })
                                .into(),
                            kernel_version: "fixture".into(),
                            network: Some(cv_node_inventory::NetworkReadiness {
                                ready: true,
                                interface: "fabric0".into(),
                                endpoint: ip,
                                min_usable_underlay_mtu: 1500,
                            }),
                            storage: None,
                        },
                    },
                )
                .await
                .unwrap();
        }
        let repo = Arc::new(
            NetworkRepo::new(store.clone(), settings)
                .await
                .unwrap()
                .with_recovery_authority(Arc::new(IndependentRecovery::default()), LIVE_STORE_ID),
        );
        Self {
            store,
            clock,
            iam,
            owner,
            repo,
        }
    }

    async fn apply<T>(&self, plan: MutationPlan<T>) -> Option<T> {
        self.store
            .txn(plan.compares, plan.ops, vec![])
            .await
            .unwrap()
            .succeeded
            .then_some(plan.result)
    }

    async fn network(&self, project: &str, id: &str, subnet: Ipv4Cidr) {
        let plan = self
            .repo
            .plan_network(&self.owner, network(project, id, subnet))
            .await
            .unwrap();
        assert!(self.apply(plan).await.is_some());
    }

    async fn vm(&self, intent: &VmNetworkIntent) -> VmNetworkPlan {
        self.apply(
            self.repo
                .plan_vm_network(&self.owner, intent, &[])
                .await
                .unwrap(),
        )
        .await
        .unwrap()
    }

    async fn proof(&self, project: &str, prior: &Attachment, revision: u64) -> VerifiedWithdrawal {
        let proof = WithdrawalProof {
            project: project.into(),
            attachment: prior.key,
            node: prior.node.clone(),
            intent_revision: revision,
        };
        self.store
            .put(
                withdrawal_key(project, prior.key),
                serde_json::to_vec(&proof).unwrap(),
                None,
            )
            .await
            .unwrap();
        self.repo
            .committed_withdrawal(project, prior.key)
            .await
            .unwrap()
    }

    fn router(&self) -> Router {
        let store: Arc<dyn MetaStore> = self.store.clone();
        let iam = Arc::new(IamRepo::from_shared(store.clone()));
        let auth = Arc::new(TestAuth(iam.clone()));
        network_routes(self.repo.clone(), auth.clone(), auth.clone())
            .merge(cv_api::iam_routes::router(store, iam, auth.clone(), auth))
    }
}

fn principal(member: &str) -> Principal {
    Principal::new(member.parse().unwrap(), vec![], Provenance::Native).unwrap()
}

fn addr(ip: &str) -> Ipv4Addr {
    ip.parse().unwrap()
}

fn cidr(ip: &str, prefix_len: u8) -> Ipv4Cidr {
    Ipv4Cidr {
        network: addr(ip),
        prefix_len,
    }
}

fn network(project: &str, id: &str, cidr: Ipv4Cidr) -> NetworkChange {
    NetworkChange::Create(NewNetwork {
        name: format!("projects/{project}/networks/{id}"),
        cidr,
        labels: Default::default(),
    })
}

fn intent(project: &str, vm: &str, network: &str, ip: Option<&str>) -> VmNetworkIntent {
    VmNetworkIntent {
        vm: format!("projects/{project}/zones/east/vms/{vm}"),
        instance_id: Uuid::new_v4(),
        creating: true,
        node: "compute-a".into(),
        nics: vec![NicRequest {
            nic: "nic0".into(),
            network: format!("projects/{project}/networks/{network}"),
            ip: ip.map(addr),
            primary: true,
        }],
    }
}

async fn request(
    router: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(token) = token {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    let response = router
        .clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body).unwrap()
        },
    )
}

struct TestAuth(Arc<IamRepo<dyn MetaStore>>);

#[async_trait]
impl TokenVerifier for TestAuth {
    async fn verify(&self, token: &str) -> Result<AuthenticatedPrincipal, ApiError> {
        let member = match token {
            "owner" => OWNER,
            "viewer" => VIEWER,
            _ => return Err(cv_api::auth::invalid_bearer()),
        };
        Ok(AuthenticatedPrincipal {
            member: member.into(),
            credential_epoch: 0,
            groups: vec![],
            provenance: Provenance::Native,
        })
    }
}

#[async_trait]
impl PolicySource for TestAuth {
    async fn has_permission(
        &self,
        caller: &AuthenticatedPrincipal,
        resource: &str,
        permission: &str,
    ) -> PolicyDecision {
        match self.authorize_mutation(caller, resource, permission).await {
            Ok(_) => PolicyDecision::Allow,
            Err(ApiError::PermissionDenied(_)) => PolicyDecision::Deny,
            Err(_) => PolicyDecision::Unavailable,
        }
    }

    async fn authorize_mutation(
        &self,
        caller: &AuthenticatedPrincipal,
        resource: &str,
        permission: &str,
    ) -> Result<Vec<Compare>, ApiError> {
        let principal = caller.as_iam_principal().unwrap();
        let (grants, compares) = self
            .0
            .authorize(
                &principal,
                ResourceName::parse(resource).unwrap(),
                &[permission],
                Default::default(),
            )
            .await?;
        if grants.contains(permission) {
            Ok(compares)
        } else {
            Err(ApiError::PermissionDenied("Permission denied".into()))
        }
    }
}

#[tokio::test]
async fn overlapping_cidr_creates_and_explicit_ip_reservations_serialize() {
    let f = Fixture::new().await;
    let subnet = cidr("10.0.0.0", 30);
    let (first, second) = tokio::join!(
        f.repo.plan_network(&f.owner, network(A, "first", subnet)),
        f.repo.plan_network(&f.owner, network(A, "second", subnet))
    );
    let (first, second) = tokio::join!(f.apply(first.unwrap()), f.apply(second.unwrap()));
    let selected = first.or(second).unwrap().unwrap();
    assert_eq!(
        f.store
            .range(&network_prefix(A), 100)
            .await
            .unwrap()
            .0
            .len(),
        1
    );
    let loser = if selected.name.ends_with("/first") {
        "second"
    } else {
        "first"
    };
    assert!(matches!(
        f.repo
            .plan_network(&f.owner, network(A, loser, subnet))
            .await,
        Err(ApiError::InvalidArgument(_))
    ));

    let id = selected.name.rsplit('/').next().unwrap();
    let left = intent(A, "left", id, Some("10.0.0.2"));
    let right = intent(A, "right", id, Some("10.0.0.2"));
    let (first, second) = tokio::join!(
        f.repo.plan_vm_network(&f.owner, &left, &[]),
        f.repo.plan_vm_network(&f.owner, &right, &[])
    );
    let (first, second) = tokio::join!(f.apply(first.unwrap()), f.apply(second.unwrap()));
    let loser = if first.is_some() {
        assert!(second.is_none());
        &right
    } else {
        assert!(second.is_some());
        &left
    };
    assert!(matches!(
        f.repo.plan_vm_network(&f.owner, loser, &[]).await,
        Err(ApiError::AlreadyExists(_))
    ));
    assert!(matches!(
        f.repo
            .plan_vm_network(&f.owner, &intent(A, "auto", id, None), &[])
            .await,
        Err(ApiError::ResourceExhausted(_))
    ));
    assert!(matches!(
        f.repo.guest_snapshot(&loser.vm).await,
        Err(ApiError::NotFound(_))
    ));
    assert_eq!(
        f.store
            .range(
                format!("/compute/projects/{A}/vm-identities/").as_bytes(),
                10
            )
            .await
            .unwrap()
            .0
            .len(),
        1
    );
    assert_eq!(
        f.store
            .range(
                format!("/compute/projects/{A}/attachment-ids/").as_bytes(),
                10
            )
            .await
            .unwrap()
            .0
            .len(),
        1
    );
    f.store
        .put(
            format!("/compute/regions/{REGION}/next-vni").into_bytes(),
            b"16777216".to_vec(),
            None,
        )
        .await
        .unwrap();
    assert!(matches!(
        f.repo
            .plan_network(&f.owner, network(B, "lan", subnet))
            .await,
        Err(ApiError::ResourceExhausted(_))
    ));
    assert!(f
        .store
        .get(&project_allocation_key(B))
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn nested_cidr_creates_serialize_in_either_order() {
    let f = Fixture::new().await;
    let parent = cidr("10.0.0.0", 24);
    let child = cidr("10.0.0.128", 25);
    for (project, first_cidr, second_cidr) in [(A, parent, child), (B, child, parent)] {
        let first = network(project, "first", first_cidr);
        let second = network(project, "second", second_cidr);
        let (first_plan, second_plan) = tokio::join!(
            f.repo.plan_network(&f.owner, first.clone()),
            f.repo.plan_network(&f.owner, second.clone())
        );
        let (first_result, second_result) =
            tokio::join!(f.apply(first_plan.unwrap()), f.apply(second_plan.unwrap()));
        assert_ne!(first_result.is_some(), second_result.is_some());
        let rejected = if first_result.is_none() {
            first
        } else {
            second
        };
        assert!(matches!(
            f.repo.plan_network(&f.owner, rejected).await,
            Err(ApiError::InvalidArgument(_))
        ));
        assert_eq!(
            f.store
                .range(&network_prefix(project), 2)
                .await
                .unwrap()
                .0
                .len(),
            1
        );
    }
}

#[tokio::test]
async fn network_mutation_replay_stop_start_and_vni_retirement() {
    let f = Fixture::new().await;
    let router = f.router();
    let url = format!("/v1/projects/{A}/networks");
    let body =
        json!({"network_id": "lan", "cidr": cidr("10.0.0.0", 24), "request_id": Uuid::new_v4()});
    let first = request(&router, "POST", &url, Some("owner"), body.clone()).await;
    assert_eq!(first.0, StatusCode::CREATED);
    assert_eq!(
        request(&router, "POST", &url, Some("owner"), body).await,
        first
    );
    f.network(B, "lan", cidr("10.0.0.0", 24)).await;
    let a = f
        .store
        .get(&project_allocation_key(A))
        .await
        .unwrap()
        .unwrap();
    let b = f
        .store
        .get(&project_allocation_key(B))
        .await
        .unwrap()
        .unwrap();
    let a: ProjectAllocation = serde_json::from_slice(&a.value).unwrap();
    let b: ProjectAllocation = serde_json::from_slice(&b.value).unwrap();
    assert_ne!(a.vni, b.vni);

    let mut vm = intent(A, "worker", "lan", None);
    let scope = IdemScope {
        principal: f.owner.stable_identity(),
        method: "compute:vms.create",
    };
    let canonical = CanonicalRequest::new(Uuid::new_v4(), &vm.vm, json!(&vm)).unwrap();
    let idem = Idempotency::new(f.store.clone());
    let (started, _) = idem
        .execute_with_revision(&scope, &canonical, super::ipam::changed(), || {
            f.repo.plan_vm_network(&f.owner, &vm, &[])
        })
        .await
        .unwrap();
    let (replay, _): (VmNetworkPlan, _) = idem
        .execute_with_revision(&scope, &canonical, super::ipam::changed(), || async {
            panic!("allocation replay replanned")
        })
        .await
        .unwrap();
    assert_eq!(started, replay);
    vm.creating = false;
    let restarted = f.vm(&vm).await;
    assert_eq!(started, restarted);
    assert_eq!(f.repo.guest_snapshot(&vm.vm).await.unwrap(), started.guest);

    let delete = format!("/v1/projects/{A}?request_id={}", Uuid::new_v4());
    let response = request(&router, "DELETE", &delete, Some("owner"), Value::Null).await;
    assert_eq!(response.1["error"]["status"], "FAILED_PRECONDITION");
    let attachment = &started.attachments[0];
    let proof = f.proof(A, attachment, attachment.intent_revision + 1).await;
    assert_eq!(
        f.apply(f.repo.plan_release(&proof).await.unwrap()).await,
        Some(())
    );
    assert_eq!(
        request(&router, "DELETE", &delete, Some("owner"), Value::Null)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        request(&router, "DELETE", &delete, Some("owner"), Value::Null)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    let record = f
        .store
        .get(&vni_key(REGION, a.vni.unwrap()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<VniReservation>(&record.value).unwrap(),
        VniReservation {
            project: A.into(),
            retired: true
        }
    );
    assert!(f
        .store
        .get(format!("/compute/projects/{A}/vm-identities/{}", vm.instance_id).as_bytes())
        .await
        .unwrap()
        .is_some());
    assert!(f.repo.guest_snapshot(&vm.vm).await.is_err());
    assert!(f.iam.create_project(A).await.is_err());
    let project = "third-project";
    let plan = f
        .iam
        .plan_create_project(project, Some(f.owner.member()))
        .await
        .unwrap();
    assert!(
        f.store
            .txn(plan.compares, plan.ops, vec![])
            .await
            .unwrap()
            .succeeded
    );
    f.network(project, "lan", cidr("10.0.0.0", 24)).await;
    let next = f
        .store
        .get(&project_allocation_key(project))
        .await
        .unwrap()
        .unwrap();
    let next: ProjectAllocation = serde_json::from_slice(&next.value).unwrap();
    assert!(next.vni > a.vni && next.vni > b.vni);
}

#[tokio::test]
async fn same_network_move_keeps_the_nic_allocation_with_lower_free_addresses() {
    let f = Fixture::new().await;
    f.network(A, "lan", cidr("10.0.0.0", 24)).await;
    f.network(A, "new-lan", cidr("10.1.0.0", 24)).await;
    let blocker = f
        .vm(&intent(A, "blocker", "lan", None))
        .await
        .attachments
        .remove(0);
    let mut worker = intent(A, "worker", "lan", None);
    let initial = f.vm(&worker).await;
    let prior = &initial.attachments[0];
    assert_eq!(blocker.ip, addr("10.0.0.2"));
    assert_eq!(prior.ip, addr("10.0.0.3"));
    let release = f.proof(A, &blocker, blocker.intent_revision + 1).await;
    assert_eq!(
        f.apply(f.repo.plan_release(&release).await.unwrap()).await,
        Some(())
    );

    worker.creating = false;
    worker.node = "compute-b".into();
    assert!(matches!(
        f.repo.plan_vm_network(&f.owner, &worker, &[]).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    let proof = f.proof(A, prior, prior.intent_revision + 1).await;
    worker.nics[0].ip = Some(blocker.ip);
    assert!(matches!(
        f.repo
            .plan_vm_network(&f.owner, &worker, std::slice::from_ref(&proof))
            .await,
        Err(ApiError::InvalidArgument(_))
    ));
    worker.nics[0].ip = None;
    worker.nics.push(NicRequest {
        nic: "secondary".into(),
        network: worker.nics[0].network.clone(),
        ip: Some(prior.ip),
        primary: false,
    });
    assert!(matches!(
        f.repo
            .plan_vm_network(&f.owner, &worker, std::slice::from_ref(&proof))
            .await,
        Err(ApiError::AlreadyExists(_))
    ));
    assert_eq!(
        f.repo.guest_snapshot(&worker.vm).await.unwrap(),
        initial.guest
    );
    worker.nics[1].ip = None;
    let planned = f
        .repo
        .plan_vm_network(&f.owner, &worker, &[proof])
        .await
        .unwrap();
    let moved = f.apply(planned).await.unwrap();
    let current = &moved.attachments[0];
    assert_eq!(current.node, worker.node);
    assert_eq!((current.ip, current.mac), (prior.ip, prior.mac));
    assert_ne!(current.key, prior.key);
    assert!(current.key.generation > prior.key.generation);
    assert_eq!(moved.attachments[1].ip, blocker.ip);
    assert_eq!(
        f.repo.guest_snapshot(&worker.vm).await.unwrap(),
        moved.guest
    );

    worker.nics[0].network = format!("projects/{A}/networks/new-lan");
    let proof = f.proof(A, current, current.intent_revision + 1).await;
    let planned = f
        .repo
        .plan_vm_network(&f.owner, &worker, &[proof])
        .await
        .unwrap();
    let switched = f.apply(planned).await.unwrap();
    assert_eq!(switched.attachments[0].ip, addr("10.1.0.2"));
    assert_ne!(switched.attachments[0].mac, current.mac);
}

#[tokio::test]
async fn metadata_configuration_cannot_overlap_a_committed_subnet() {
    let f = Fixture::new().await;
    let mut settings = f.repo.settings.clone();
    settings.metadata_ip = addr("10.1.0.2");
    let stale = NetworkRepo::new(f.store.clone(), settings.clone())
        .await
        .unwrap()
        .with_recovery_authority(Arc::new(IndependentRecovery::default()), LIVE_STORE_ID);
    f.network(B, "lan", cidr("10.1.0.0", 24)).await;
    assert!(matches!(
        NetworkRepo::new(f.store.clone(), settings).await,
        Err(ApiError::FailedPrecondition(message)) if message.contains(&format!("projects/{B}/networks/lan"))
    ));
    for ip in [None, Some("10.1.0.2")] {
        let worker = intent(B, "worker", "lan", ip);
        assert!(matches!(
            stale.plan_vm_network(&f.owner, &worker, &[]).await,
            Err(ApiError::FailedPrecondition(_))
        ));
        assert!(matches!(
            f.repo.guest_snapshot(&worker.vm).await,
            Err(ApiError::NotFound(_))
        ));
    }
    let worker = f.vm(&intent(B, "worker", "lan", None)).await;
    assert_eq!(worker.attachments[0].ip, addr("10.1.0.2"));
    assert_eq!(worker.guest.metadata_ip, f.repo.settings.metadata_ip);
    f.network(B, "safe", cidr("10.2.0.0", 24)).await;
    let mut survivor_intent = intent(B, "survivor", "safe", None);
    let survivor = f.vm(&survivor_intent).await;
    survivor_intent.creating = false;
    let unchanged = stale
        .plan_vm_network(&f.owner, &survivor_intent, &[])
        .await
        .unwrap();
    assert_eq!(f.apply(unchanged).await.as_ref(), Some(&survivor));
    let target = NodeSession {
        node: "compute-a".into(),
        generation: 1,
    };
    let conflicting_subnet = &worker.attachments[0].network;
    assert!(matches!(
        stale.project_topology(B, &target).await,
        Err(ApiError::FailedPrecondition(message)) if message.contains(conflicting_subnet)
    ));
    let delete = NetworkChange::Delete {
        name: conflicting_subnet.clone(),
    };
    assert!(matches!(
        stale.plan_network(&f.owner, delete.clone()).await,
        Err(ApiError::FailedPrecondition(message)) if message == "Network still has attachments"
    ));
    let prior = &worker.attachments[0];
    let stale_proof = f.proof(B, prior, prior.intent_revision).await;
    assert!(matches!(
        stale.plan_release(&stale_proof).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    let proof = f.proof(B, prior, prior.intent_revision + 1).await;
    let release = stale.plan_release(&proof).await.unwrap();
    assert_eq!(f.apply(release).await, Some(()));
    let released_guest = stale.guest_snapshot(&worker.guest.vm).await.unwrap();
    assert!(released_guest.nics.is_empty());
    assert_eq!(released_guest.metadata_ip, worker.guest.metadata_ip);
    assert!(matches!(
        stale.project_topology(B, &target).await,
        Err(ApiError::FailedPrecondition(message)) if message.contains(conflicting_subnet)
    ));
    let deletion = stale.plan_network(&f.owner, delete).await.unwrap();
    assert_eq!(f.apply(deletion).await, Some(None));
    let topology = stale.project_topology(B, &target).await.unwrap();
    assert_eq!(topology.attachments, survivor.attachments);
    assert_eq!(topology.networks.len(), 1);
    assert_eq!(
        topology.networks[0].name,
        "projects/other-project/networks/safe"
    );
}

#[tokio::test]
async fn platform_exclusion_changes_name_conflicting_guest_reservations() {
    let f = Fixture::new().await;
    let excluded_ip = addr("10.1.0.2");
    let mut reserved_range = f.repo.settings.clone();
    reserved_range.reserved_ranges.push(cidr("10.1.0.2", 32));
    let stale = NetworkRepo::new(f.store.clone(), reserved_range.clone())
        .await
        .unwrap()
        .with_recovery_authority(Arc::new(IndependentRecovery::default()), LIVE_STORE_ID);
    let mut dns_upstream = f.repo.settings.clone();
    dns_upstream.dns_upstreams.push(excluded_ip);
    let mut underlay_endpoint = f.repo.settings.clone();
    underlay_endpoint
        .endpoints
        .get_mut("compute-b")
        .unwrap()
        .address = excluded_ip;

    for project in [A, B] {
        f.network(project, "lan", cidr("10.1.0.0", 24)).await;
    }
    let mut restart = intent(A, "automatic", "lan", None);
    let automatic = f.vm(&restart).await;
    let explicit = f.vm(&intent(B, "explicit", "lan", Some("10.1.0.2"))).await;
    assert_eq!(automatic.attachments[0].ip, excluded_ip);
    assert_eq!(explicit.attachments[0].ip, excluded_ip);
    let describe = |plan: &VmNetworkPlan| {
        let nic = &plan.attachments[0];
        format!("{} NIC {} ({})", nic.vm, nic.nic, nic.ip)
    };
    let first_conflict = describe(&automatic);
    let second_conflict = describe(&explicit);
    for settings in [reserved_range, dns_upstream, underlay_endpoint] {
        assert!(matches!(
            NetworkRepo::new(f.store.clone(), settings).await,
            Err(ApiError::FailedPrecondition(message))
                if message.contains(&first_conflict) && message.contains(&second_conflict)
        ));
    }

    restart.creating = false;
    assert!(matches!(
        stale.plan_vm_network(&f.owner, &restart, &[]).await,
        Err(ApiError::FailedPrecondition(message)) if message.contains(&first_conflict)
    ));
    let target = NodeSession {
        node: restart.node.clone(),
        generation: 1,
    };
    assert!(matches!(
        stale.project_topology(A, &target).await,
        Err(ApiError::FailedPrecondition(message)) if message.contains(&first_conflict)
    ));
    let mut compatible = f.repo.settings.clone();
    compatible.reserved_ranges.push(cidr("10.1.0.3", 32));
    let accepted = NetworkRepo::new(f.store.clone(), compatible)
        .await
        .unwrap()
        .with_recovery_authority(Arc::new(IndependentRecovery::default()), LIVE_STORE_ID);
    let plan = accepted
        .plan_vm_network(&f.owner, &restart, &[])
        .await
        .unwrap();
    assert_eq!(f.apply(plan).await, Some(automatic));
}

#[tokio::test]
async fn ipam_rejects_reserved_ranges_and_attached_network_delete() {
    let f = Fixture::new().await;
    for subnet in [
        cidr("10.0.1.1", 24),
        cidr("10.0.1.0", 31),
        cidr("169.254.0.0", 16),
    ] {
        assert!(matches!(
            f.repo
                .plan_network(&f.owner, network(A, "lan", subnet))
                .await,
            Err(ApiError::InvalidArgument(_))
        ));
    }
    let router = f.router();
    for prefix in [32, 33] {
        let (status, body) = request(
            &router,
            "POST",
            &format!("/v1/projects/{A}/networks"),
            Some("owner"),
            json!({
                "network_id": "too-small", "request_id": Uuid::new_v4(),
                "cidr": cidr("10.40.0.10", prefix),
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"]["status"], "INVALID_ARGUMENT");
    }
    assert!(f
        .store
        .range(&network_prefix(A), 1)
        .await
        .unwrap()
        .0
        .is_empty());
    f.network(A, "lan", cidr("10.0.1.0", 24)).await;
    for ip in ["10.0.1.0", "10.0.1.1", "10.0.1.4", "10.0.1.255", "10.0.2.2"] {
        assert!(matches!(
            f.repo
                .plan_vm_network(&f.owner, &intent(A, "worker", "lan", Some(ip)), &[])
                .await,
            Err(ApiError::InvalidArgument(_))
        ));
    }
    let mut vm = intent(A, "worker", "lan", None);
    vm.nics.push(NicRequest {
        nic: "explicit".into(),
        network: vm.nics[0].network.clone(),
        ip: Some(addr("10.0.1.2")),
        primary: false,
    });
    let plan = f.vm(&vm).await;
    assert_eq!(plan.attachments[1].ip, addr("10.0.1.3"));
    let mut peer = intent(A, "peer", "lan", None);
    peer.node = "compute-b".into();
    assert_eq!(f.vm(&peer).await.attachments[0].ip, addr("10.0.1.8"));
    let target = NodeSession {
        node: vm.node.clone(),
        generation: 1,
    };
    let topology = f.repo.project_topology(A, &target).await.unwrap();
    assert_eq!(
        topology.endpoint_ingress_paths[&addr("192.0.2.11")],
        "fabric0"
    );
    assert_eq!(topology.mtu, 1450);
    let mut macs = std::collections::BTreeSet::new();
    for mac in topology
        .attachments
        .iter()
        .map(|a| a.mac)
        .chain(topology.endpoints.iter().map(|e| e.gateway_mac))
    {
        assert_eq!(mac[0] & 3, 2);
        assert!(macs.insert(mac));
    }
    let name = vm.nics[0].network.clone();
    let updated = f
        .apply(
            f.repo
                .plan_network(
                    &f.owner,
                    NetworkChange::UpdateLabels {
                        name: name.clone(),
                        labels: [("purpose".into(), "test".into())].into(),
                    },
                )
                .await
                .unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated.cidr, cidr("10.0.1.0", 24));
    assert_eq!(updated.gateway, addr("10.0.1.1"));
    assert!(matches!(
        f.repo
            .plan_network(&f.owner, NetworkChange::Delete { name })
            .await,
        Err(ApiError::FailedPrecondition(_))
    ));
    let response = request(
        &router,
        "PATCH",
        &format!("/v1/projects/{A}/networks/lan"),
        Some("owner"),
        json!({
            "request_id": Uuid::new_v4(), "labels": {}, "gateway": "10.0.1.2"
        }),
    )
    .await;
    assert_eq!(response.1["error"]["status"], "INVALID_ARGUMENT");
}

#[tokio::test]
async fn oversize_network_and_attachment_intents_leave_no_reservations() {
    let f = Fixture::new().await;
    let large = |index, size| {
        NetworkChange::Create(NewNetwork {
            name: format!("projects/{A}/networks/n-{index}"),
            cidr: Ipv4Cidr {
                network: Ipv4Addr::new(10, index, 0, 0),
                prefix_len: 24,
            },
            labels: [("payload".into(), "x".repeat(size))].into(),
        })
    };
    assert!(matches!(
        f.repo.plan_network(&f.owner, large(0, 1024 * 1024)).await,
        Err(ApiError::ResourceExhausted(_))
    ));
    assert!(f
        .store
        .get(&project_allocation_key(A))
        .await
        .unwrap()
        .is_none());
    assert!(f.store.get(&vni_key(REGION, 1)).await.unwrap().is_none());
    for index in 0..4 {
        let plan = f
            .repo
            .plan_network(&f.owner, large(index, 1_000_000))
            .await
            .unwrap();
        assert!(f.apply(plan).await.is_some());
    }
    assert!(matches!(
        f.repo.plan_network(&f.owner, large(4, 220_000)).await,
        Err(ApiError::ResourceExhausted(_))
    ));
    assert_eq!(
        f.store.range(&network_prefix(A), 10).await.unwrap().0.len(),
        4
    );

    let vm = intent(A, "worker", "n-0", None);
    let scope = IdemScope {
        principal: f.owner.stable_identity(),
        method: "compute:vms.create",
    };
    let req = CanonicalRequest::new(Uuid::new_v4(), &vm.vm, json!(&vm)).unwrap();
    let idem = Idempotency::new(f.store.clone());
    let rejected = idem
        .execute_with_revision(&scope, &req, super::ipam::changed(), || async {
            let mut plan = f.repo.plan_vm_network(&f.owner, &vm, &[]).await?;
            // Each record fits. Their combined lifecycle writes and receipt exceed
            // the complete encoded transaction limit.
            for suffix in 0..3 {
                plan.ops.push(Op::Put {
                    key: format!("/fixture/vm-payload/{suffix}").into_bytes(),
                    value: vec![0; 720_000],
                    lease: None,
                });
            }
            Ok(plan)
        })
        .await;
    assert!(matches!(rejected, Err(ApiError::ResourceExhausted(_))));
    assert!(f.repo.guest_snapshot(&vm.vm).await.is_err());
    assert!(f.store.range(b"/fixture/", 10).await.unwrap().0.is_empty());
    assert!(f.store.range(b"/api/idem/", 10).await.unwrap().0.is_empty());

    // Fill the remaining wire budget so adding even one attachment would
    // expand the already committed snapshot past 4 MiB.
    let mut low = 0;
    let mut high = 220_000;
    while low + 1 < high {
        let middle = (low + high) / 2;
        match f.repo.plan_network(&f.owner, large(4, middle)).await {
            Ok(_) => low = middle,
            Err(ApiError::ResourceExhausted(_)) => high = middle,
            Err(error) => panic!("unexpected admission response: {error}"),
        }
    }
    let plan = f.repo.plan_network(&f.owner, large(4, low)).await.unwrap();
    assert!(f.apply(plan).await.is_some());
    assert!(matches!(
        f.repo.plan_vm_network(&f.owner, &vm, &[]).await,
        Err(ApiError::ResourceExhausted(_))
    ));
    assert!(f.repo.guest_snapshot(&vm.vm).await.is_err());
    assert!(f
        .store
        .range(
            format!("/compute/projects/{A}/attachment-ids/").as_bytes(),
            10
        )
        .await
        .unwrap()
        .0
        .is_empty());
}

#[tokio::test]
async fn reuse_requires_proof_for_the_old_attachment_generation() {
    let f = Fixture::new().await;
    f.network(A, "lan", cidr("10.0.0.0", 30)).await;
    let mut first = intent(A, "first", "lan", None);
    let old = f.vm(&first).await.attachments.remove(0);
    let second = intent(A, "second", "lan", Some("10.0.0.2"));
    assert!(matches!(
        f.repo.plan_vm_network(&f.owner, &second, &[]).await,
        Err(ApiError::AlreadyExists(_))
    ));
    first.creating = false;
    first.node = "compute-b".into();
    assert!(matches!(
        f.repo.plan_vm_network(&f.owner, &first, &[]).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    assert!(f.repo.committed_withdrawal(A, old.key).await.is_err());

    let mut other_generation = old.clone();
    other_generation.key.generation += 1;
    let mismatch = f.proof(A, &other_generation, old.intent_revision + 1).await;
    let stale = f.proof(A, &old, old.intent_revision).await;
    for proof in [mismatch, stale] {
        assert!(matches!(
            f.repo.plan_release(&proof).await,
            Err(ApiError::FailedPrecondition(_))
        ));
        assert!(matches!(
            f.repo.plan_vm_network(&f.owner, &first, &[proof]).await,
            Err(ApiError::FailedPrecondition(_))
        ));
    }
    let mut wrong_node = old.clone();
    wrong_node.node = "compute-b".into();
    let partial = f.proof(A, &wrong_node, old.intent_revision + 1).await;
    assert!(matches!(
        f.repo.plan_release(&partial).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    let proof = f.proof(A, &old, old.intent_revision + 1).await;
    let release = f.repo.plan_release(&proof).await.unwrap();
    // A proof that changes after planning cannot authorize a transaction.
    f.proof(A, &old, old.intent_revision + 2).await;
    assert!(f.apply(release).await.is_none());
    let proof = f.repo.committed_withdrawal(A, old.key).await.unwrap();
    let moved = f
        .apply(
            f.repo
                .plan_vm_network(&f.owner, &first, std::slice::from_ref(&proof))
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    let new = &moved.attachments[0];
    assert_eq!(new.ip, old.ip);
    assert_ne!(new.key, old.key);
    assert!(new.key.generation > old.key.generation);
    assert!(matches!(
        f.repo.plan_release(&proof).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    let proof = f.proof(A, new, new.intent_revision + 1).await;
    assert_eq!(
        f.apply(f.repo.plan_release(&proof).await.unwrap()).await,
        Some(())
    );
    assert_eq!(f.vm(&second).await.attachments[0].ip, old.ip);

    f.network(B, "lan", cidr("10.0.0.0", 24)).await;
    let mut multihomed = intent(B, "multi", "lan", None);
    multihomed.nics.push(NicRequest {
        nic: "secondary".into(),
        network: multihomed.nics[0].network.clone(),
        ip: None,
        primary: false,
    });
    let current = f.vm(&multihomed).await;
    let first_nic = &current.attachments[0];
    let one_proof = f.proof(B, first_nic, first_nic.intent_revision + 1).await;
    multihomed.creating = false;
    multihomed.node = "compute-b".into();
    assert!(matches!(
        f.repo
            .plan_vm_network(&f.owner, &multihomed, &[one_proof])
            .await,
        Err(ApiError::FailedPrecondition(_))
    ));
    assert_eq!(
        f.repo.guest_snapshot(&multihomed.vm).await.unwrap(),
        current.guest
    );
}

#[tokio::test]
async fn network_routes_authenticate_audit_and_page_within_project() {
    let f = Fixture::new().await;
    let router = f.router();
    let url = format!("/v1/projects/{A}/networks");
    let create =
        |id, subnet| json!({"network_id": id, "cidr": subnet, "request_id": Uuid::new_v4()});
    assert_eq!(
        request(&router, "GET", &url, None, Value::Null).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(
            &router,
            "POST",
            &url,
            Some("viewer"),
            create("lan", cidr("10.0.0.0", 24))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(
            &router,
            "POST",
            &url,
            Some("owner"),
            create("lan", cidr("10.0.0.0", 24))
        )
        .await
        .0,
        StatusCode::CREATED
    );
    assert_eq!(
        request(
            &router,
            "POST",
            &url,
            Some("owner"),
            create("other", cidr("10.1.0.0", 24))
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let item = format!("{url}/lan");
    assert_eq!(
        request(&router, "GET", &item, Some("viewer"), Value::Null)
            .await
            .0,
        StatusCode::OK
    );
    let patch = json!({"request_id": Uuid::new_v4(), "labels": {"env": "test"}});
    assert_eq!(
        request(&router, "PATCH", &item, Some("viewer"), patch.clone())
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(&router, "PATCH", &item, Some("owner"), patch)
            .await
            .1["labels"]["env"],
        "test"
    );
    let (status, page) = request(
        &router,
        "GET",
        &format!("{url}?page_size=1"),
        Some("viewer"),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        page["networks"][0]["name"],
        format!("projects/{A}/networks/lan")
    );
    let cursor = page["next_page_token"].as_str().unwrap();
    let read_next =
        |project| format!("/v1/projects/{project}/networks?page_size=1&page_token={cursor}");
    let next = request(&router, "GET", &read_next(A), Some("viewer"), Value::Null).await;
    assert_eq!(
        next.1["networks"][0]["name"],
        format!("projects/{A}/networks/other")
    );
    assert!(next.1.get("next_page_token").is_none());
    assert_eq!(
        request(&router, "GET", &read_next(B), Some("viewer"), Value::Null)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );

    f.network(B, "lan", cidr("10.0.0.0", 24)).await;
    let foreign_project = format!("projects/{B}");
    let mut policy = f.iam.get_iam_policy(&foreign_project).await.unwrap();
    policy
        .bindings
        .retain(|binding| binding.role != "compute.network-viewer");
    f.iam
        .set_iam_policy(&foreign_project, policy)
        .await
        .unwrap();
    let foreign_collection = format!("/v1/{foreign_project}/networks");
    for path in [&foreign_collection, &format!("{foreign_collection}/lan")] {
        assert_eq!(
            request(&router, "GET", path, Some("owner"), Value::Null)
                .await
                .0,
            StatusCode::OK
        );
        let (status, body) = request(&router, "GET", path, Some("viewer"), Value::Null).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"]["status"], "PERMISSION_DENIED");
    }
    assert_eq!(
        request(&router, "GET", &item, Some("viewer"), Value::Null)
            .await
            .0,
        StatusCode::OK
    );

    let delete = format!("{item}?request_id={}", Uuid::new_v4());
    assert_eq!(
        request(&router, "DELETE", &delete, Some("viewer"), Value::Null)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(&router, "DELETE", &delete, Some("owner"), Value::Null)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        request(&router, "DELETE", &delete, Some("owner"), Value::Null)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        request(&router, "GET", &item, Some("viewer"), Value::Null)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let rows = f
        .store
        .range(
            format!("/compute/projects/{A}/network-audit/").as_bytes(),
            20,
        )
        .await
        .unwrap()
        .0;
    assert_eq!(rows.len(), 4);
    for row in rows {
        let audit: Value = serde_json::from_slice(&row.value).unwrap();
        assert_eq!(audit["caller"], OWNER);
        assert_eq!(audit["project"], format!("projects/{A}"));
        assert!(audit["target"]
            .as_str()
            .unwrap()
            .starts_with(&format!("projects/{A}/networks/")));
    }
}

#[tokio::test]
async fn allocation_rechecks_iam_epoch_and_resource_ownership() {
    let f = Fixture::new().await;
    f.network(A, "lan", cidr("10.0.0.0", 24)).await;
    let mut vm = intent(A, "worker", "lan", None);
    let plan = f.repo.plan_vm_network(&f.owner, &vm, &[]).await.unwrap();
    let target = format!("projects/{A}");
    let mut policy = f.iam.get_iam_policy(&target).await.unwrap();
    let restored = policy.bindings.clone();
    policy.bindings.clear();
    let policy = f.iam.set_iam_policy(&target, policy).await.unwrap();
    assert!(f.apply(plan).await.is_none());
    assert!(matches!(
        f.repo.plan_vm_network(&f.owner, &vm, &[]).await,
        Err(ApiError::PermissionDenied(_))
    ));
    f.iam
        .set_iam_policy(
            &target,
            Policy {
                bindings: restored,
                ..policy
            },
        )
        .await
        .unwrap();

    let plan = f.repo.plan_vm_network(&f.owner, &vm, &[]).await.unwrap();
    let name = vm.nics[0].network.clone();
    assert!(f
        .apply(
            f.repo
                .plan_network(&f.owner, NetworkChange::Delete { name })
                .await
                .unwrap()
        )
        .await
        .is_some());
    f.network(A, "lan", cidr("10.0.0.0", 24)).await;
    assert!(f.apply(plan).await.is_none());
    let started = f.vm(&vm).await;
    vm.creating = false;
    let plan = f.repo.plan_vm_network(&f.owner, &vm, &[]).await.unwrap();
    // Simulate an ownership row replacement by the VM lifecycle planner.
    let key = format!("/compute/projects/{A}/vm-network-intents/east/vms/worker").into_bytes();
    f.store.delete(key.clone()).await.unwrap();
    let replacement = intent(A, "worker", "lan", None);
    assert!(matches!(
        f.repo.plan_vm_network(&f.owner, &replacement, &[]).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    let mut replaced = started;
    replaced.guest.instance_id = Uuid::new_v4();
    replaced.workload_subject = format!("vm-{}", replaced.guest.instance_id);
    f.store
        .put(key, serde_json::to_vec(&replaced).unwrap(), None)
        .await
        .unwrap();
    assert!(f.apply(plan).await.is_none());

    let other = intent(A, "lease-check", "lan", None);
    let plan = f.repo.plan_vm_network(&f.owner, &other, &[]).await.unwrap();
    f.clock.advance(Duration::from_secs(16));
    assert!(f.apply(plan).await.is_none());
    assert!(matches!(
        f.repo.plan_vm_network(&f.owner, &other, &[]).await,
        Err(ApiError::FailedPrecondition(_))
    ));
}

#[path = "convergence.rs"]
mod convergence_tests;
#[path = "recovery.rs"]
mod recovery_tests;
