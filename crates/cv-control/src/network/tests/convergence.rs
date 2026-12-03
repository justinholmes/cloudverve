use std::{collections::BTreeMap, sync::Mutex};

use cv_api::{Operation, OperationState, Operations};
use cv_meta::{KeyValue, LeaseId, MetaError, Revision, TxnResult, WatchStream};
use cv_net::model::{
    Action, AttachmentKey, Direction, FirewallRule, FirewallSnapshot, NetworkCommand, PolicyAck,
    ProjectObservation, Protocol,
};

use super::*;
use crate::network::convergence::{
    validate_policy, DataplaneFenceVerifier, PolicyApplyError, PolicyTransport, WithdrawalEvidence,
    WithdrawalIntent,
};

#[derive(Clone, Copy)]
pub(super) enum Apply {
    Acknowledge,
    LoseAck,
    Reject,
}

#[derive(Default)]
pub(super) struct Fabric {
    behaviour: Mutex<BTreeMap<String, Apply>>,
    kernel: Mutex<BTreeMap<String, PolicyAck>>,
    sent: Mutex<Vec<String>>,
    fences: Mutex<BTreeMap<Uuid, WithdrawalIntent>>,
}

impl Fabric {
    fn responds(&self, node: &str, action: Apply) {
        self.behaviour.lock().unwrap().insert(node.into(), action);
    }

    pub(super) fn fence(&self, intent: WithdrawalIntent) -> WithdrawalEvidence {
        let fence_id = Uuid::new_v4();
        let evidence = WithdrawalEvidence::Fence {
            project: intent.proof.project.clone(),
            attachment: intent.proof.attachment,
            fence_id,
        };
        self.fences.lock().unwrap().insert(fence_id, intent);
        evidence
    }
}

#[async_trait]
impl PolicyTransport for Fabric {
    async fn describe(
        &self,
        project: &str,
        target: &NodeSession,
        _assignment: Uuid,
        _operation: &str,
    ) -> Result<ProjectObservation, ApiError> {
        let mut ack = self.kernel.lock().unwrap().get(&target.node).cloned();
        if let Some(ack) = &mut ack {
            ack.session = target.clone();
        }
        Ok(observed(project, target.clone(), 0, vec![], ack))
    }

    async fn apply(
        &self,
        command: NetworkCommand<FirewallSnapshot>,
        _assignment: Uuid,
        _operation: &str,
    ) -> Result<PolicyAck, PolicyApplyError> {
        let mut sent = self.sent.lock().unwrap();
        sent.push(command.idempotency_key.clone());
        let behaviour = self
            .behaviour
            .lock()
            .unwrap()
            .get(&command.target.node)
            .copied();
        match behaviour {
            Some(Apply::Reject) => Err(PolicyApplyError::Rejected(ApiError::FailedPrecondition(
                "The kernel rejected the ruleset".into(),
            ))),
            Some(Apply::Acknowledge | Apply::LoseAck) => {
                let ack = policy_ack(&command.intent, command.target);
                assert_eq!(ack.digest, command.intent_digest);
                self.kernel
                    .lock()
                    .unwrap()
                    .insert(ack.session.node.clone(), ack.clone());
                if matches!(behaviour, Some(Apply::Acknowledge)) {
                    Ok(ack)
                } else {
                    Err(PolicyApplyError::Retry)
                }
            }
            None => Err(PolicyApplyError::Retry),
        }
    }
}

#[async_trait]
impl DataplaneFenceVerifier for Fabric {
    async fn verify(&self, fence_id: Uuid, intent: &WithdrawalIntent) -> Result<(), ApiError> {
        if self.fences.lock().unwrap().get(&fence_id) == Some(intent) {
            Ok(())
        } else {
            Err(ApiError::FailedPrecondition(
                "Dataplane fence is incomplete".into(),
            ))
        }
    }
}

pub(super) fn controller(f: &Fixture, fabric: &Arc<Fabric>) -> NetworkController<MemStore> {
    NetworkController::new(f.repo.clone(), fabric.clone(), fabric.clone())
}

pub(super) fn rule(project: &str, id: &str) -> FirewallRule {
    FirewallRule {
        name: format!("projects/{project}/firewalls/{id}"),
        priority: 1,
        direction: Direction::Ingress,
        action: Action::Deny,
        protocol: Protocol::Any,
        source: None,
        destination: None,
        destination_ports: None,
    }
}

pub(super) fn session(node: &str, generation: u64) -> NodeSession {
    NodeSession {
        node: node.into(),
        generation,
    }
}

pub(super) fn policy_ack(snapshot: &FirewallSnapshot, session: NodeSession) -> PolicyAck {
    PolicyAck {
        project: snapshot.project.clone(),
        generation: snapshot.generation,
        digest: snapshot.digest().unwrap(),
        session,
    }
}

pub(super) fn observed(
    project: &str,
    session: NodeSession,
    topology_revision: u64,
    staged_attachments: Vec<AttachmentKey>,
    policy: Option<PolicyAck>,
) -> ProjectObservation {
    ProjectObservation {
        project: project.into(),
        session,
        topology_revision,
        policy,
        staged_attachments,
        active_attachments: vec![],
        path_ready: true,
        services_ready: true,
        gateway_ready: false,
        gateway_withdrawals: vec![],
    }
}

pub(super) async fn create_rule(
    f: &Fixture,
    c: &NetworkController<MemStore>,
    id: &str,
) -> Operation {
    f.apply(
        c.plan_firewall(&f.owner, FirewallChange::Create(rule(A, id)))
            .await
            .unwrap(),
    )
    .await
    .unwrap()
}

async fn operation(f: &Fixture, op: &Operation) -> Operation {
    Operations::new(f.store.clone())
        .get(&op.name)
        .await
        .unwrap()
}

#[tokio::test]
async fn firewall_mutations_commit_desired_audit_and_operation_together() {
    let f = Fixture::new().await;
    let c = Arc::new(controller(&f, &Arc::new(Fabric::default())));
    let store: Arc<dyn MetaStore> = f.store.clone();
    let auth = Arc::new(TestAuth(Arc::new(IamRepo::from_shared(store))));
    let router = firewall_routes(c.clone(), auth.clone(), auth);
    let base = format!("/v1/projects/{A}/firewalls");
    let body = |id: &str| {
        json!({
            "firewall_id": id, "priority": 1, "direction": "ingress", "action": "deny",
            "protocol": "any", "request_id": Uuid::new_v4(),
        })
    };
    let oversized = json!({"firewall_id": "x".repeat(2 * 1024 * 1024)});
    assert_eq!(
        request(&router, "POST", &base, Some("owner"), oversized)
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert!(c.desired_firewall(A).await.unwrap().rules.is_empty());

    let first = body("first");
    let second = body("second");
    let (a, b) = tokio::join!(
        request(&router, "POST", &base, Some("owner"), first.clone()),
        request(&router, "POST", &base, Some("owner"), second.clone())
    );
    let (accepted, rejected, original, other) = if a.0 == StatusCode::ACCEPTED {
        (a, b, first, second)
    } else {
        (b, a, second, first)
    };
    assert_eq!(accepted.0, StatusCode::ACCEPTED);
    assert_eq!(rejected.1["error"]["status"], "FAILED_PRECONDITION");
    let op: Operation = serde_json::from_value(accepted.1.clone()).unwrap();
    let audit = f
        .store
        .range(
            format!("/compute/projects/{A}/network-audit/").as_bytes(),
            10,
        )
        .await
        .unwrap()
        .0;
    assert_eq!(audit.len(), 1);
    let event: Value = serde_json::from_slice(&audit[0].value).unwrap();
    let target = format!(
        "projects/{A}/firewalls/{}",
        original["firewall_id"].as_str().unwrap()
    );
    assert_eq!(event["operation"], op.name);
    assert_eq!(event["target"], target);
    assert_eq!(event["generation"], 1);
    assert_eq!(event["caller"], f.owner.stable_identity());
    let stored_rule = f
        .store
        .get(format!("/compute/{target}").as_bytes())
        .await
        .unwrap()
        .unwrap();
    let stored_op = f
        .store
        .get(format!("/api/operations/{}", op.name).as_bytes())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(audit[0].mod_revision, stored_rule.mod_revision);
    assert_eq!(audit[0].mod_revision, stored_op.mod_revision);
    let replay = request(&router, "POST", &base, Some("owner"), original).await;
    assert_eq!(replay, accepted);
    assert_eq!(
        request(
            &router,
            "DELETE",
            &format!("/v1/{target}?request_id={}", Uuid::new_v4()),
            Some("viewer"),
            Value::Null
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );

    c.reconcile_project(A).await.unwrap();
    assert!(operation(&f, &op).await.is_done());
    assert_eq!(
        request(&router, "POST", &base, Some("owner"), other)
            .await
            .0,
        StatusCode::ACCEPTED
    );
    let uri = format!("{base}?page_size=1");
    let (_, page) = request(&router, "GET", &uri, Some("viewer"), Value::Null).await;
    assert_eq!(
        page["firewalls"][0]["rule"]["name"],
        format!("projects/{A}/firewalls/first")
    );
    assert_eq!(page["firewalls"][0]["generation"], 2);
    let cursor = page["next_page_token"].as_str().unwrap();
    let (_, page) = request(
        &router,
        "GET",
        &format!("{uri}&page_token={cursor}"),
        Some("viewer"),
        Value::Null,
    )
    .await;
    assert_eq!(
        page["firewalls"][0]["rule"]["name"],
        format!("projects/{A}/firewalls/second")
    );
    assert_eq!(page["generation"], 2);
    assert_eq!(
        request(
            &router,
            "GET",
            &format!("/v1/projects/{B}/firewalls?page_token={cursor}"),
            Some("viewer"),
            Value::Null
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let (_, desired) = request(
        &router,
        "GET",
        &format!("/v1/{target}"),
        Some("viewer"),
        Value::Null,
    )
    .await;
    assert_eq!(desired["generation"], 2);
}

#[test]
fn projected_policy_preflight_measures_the_complete_rpc() {
    let long_project = format!("p{}", "a".repeat(22));
    let mut snapshot = FirewallSnapshot {
        project: long_project.clone(),
        generation: 1,
        rules: Vec::new(),
    };
    let mut valid = rule(&long_project, "first");
    valid.protocol = Protocol::Tcp;
    valid.source = Some(cidr("10.0.0.0", 8));
    valid.destination = Some(cidr("172.16.0.0", 12));
    valid.destination_ports = Some((1024, u16::MAX));
    snapshot.rules = (0..45_000)
        .map(|index| FirewallRule {
            name: format!(
                "projects/{long_project}/firewalls/{}-{index}",
                "r".repeat(50)
            ),
            ..valid.clone()
        })
        .collect();
    assert!(matches!(
        validate_policy(&snapshot),
        Err(ApiError::ResourceExhausted(_))
    ));
}

#[tokio::test]
async fn firewall_correction_inherits_obligations_after_permanent_rejection() {
    let f = Fixture::new().await;
    f.network(A, "lan", cidr("10.0.0.0", 24)).await;
    f.vm(&intent(A, "first", "lan", None)).await;
    let mut second = intent(A, "second", "lan", None);
    second.node = "compute-b".into();
    f.vm(&second).await;
    let fabric = Arc::new(Fabric::default());
    let c = controller(&f, &fabric);
    fabric.responds("compute-a", Apply::Reject);
    let first = create_rule(&f, &c, "first").await;
    c.reconcile_project_at(A, 1).await.unwrap();
    let failed = operation(&f, &first).await;
    assert_eq!(failed.state, OperationState::Running);
    assert_eq!(
        failed.metadata.unwrap()["rejected_nodes"]["compute-a"]["status"],
        "FAILED_PRECONDITION"
    );

    let mut correction = rule(A, "first");
    correction.priority = 10;
    let second = f
        .apply(
            c.plan_firewall(&f.owner, FirewallChange::Update(correction))
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(c.desired_firewall(A).await.unwrap().generation, 2);
    let superseded = operation(&f, &first).await;
    assert!(superseded.is_done());
    assert!(superseded.error.is_some());
    let old_record = f
        .store
        .get(format!("/api/operations/{}", first.name).as_bytes())
        .await
        .unwrap()
        .unwrap();
    let new_record = f
        .store
        .get(format!("/api/operations/{}", second.name).as_bytes())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(old_record.mod_revision, new_record.mod_revision);

    fabric.responds("compute-a", Apply::Acknowledge);
    c.reconcile_project_at(A, 2).await.unwrap();
    assert_eq!(
        operation(&f, &second).await.metadata.unwrap()["pending_nodes"],
        json!(["compute-b"])
    );
    fabric.responds("compute-b", Apply::Acknowledge);
    c.reconcile_project_at(A, 20_000).await.unwrap();
    assert!(operation(&f, &second).await.is_done());
}

#[tokio::test]
async fn partitioned_removed_node_still_blocks_firewall_completion() {
    let f = Fixture::new().await;
    f.network(A, "lan", cidr("10.0.0.0", 24)).await;
    let mut vm = intent(A, "first", "lan", Some("10.0.0.8"));
    let first = f.vm(&vm).await;
    let fabric = Arc::new(Fabric::default());
    let c = controller(&f, &fabric);
    let op = create_rule(&f, &c, "first").await;
    c.reconcile_project_at(A, 1).await.unwrap();
    let peer = session("compute-a", 1);
    let ack = policy_ack(&c.desired_firewall(A).await.unwrap(), peer.clone());
    c.record_policy_ack(&ack, &peer).await.unwrap();
    let isolated = Arc::new(
        NetworkRepo::new(
            Arc::new(StoreAtCommit {
                store: f.store.clone(),
                change: CommitChange::QuorumLoss,
            }),
            f.repo.settings.clone(),
        )
        .await
        .unwrap()
        .with_recovery_authority(Arc::new(IndependentRecovery::default()), LIVE_STORE_ID),
    );
    let partitioned = NetworkController::new(isolated, fabric.clone(), fabric.clone());
    assert!(matches!(
        partitioned.reconcile_project_at(A, 2).await,
        Err(ApiError::Unavailable(_))
    ));
    assert_eq!(operation(&f, &op).await.state, OperationState::Running);

    let registry = &f.repo.registry;
    let standby = registry.record("compute-b").await.unwrap();
    f.clock.advance(Duration::from_secs(10));
    registry.renew(&standby.assignment, 1).await.unwrap();
    f.clock.advance(Duration::from_secs(10));
    f.store.tick();
    c.reconcile_project_at(A, 20_000).await.unwrap();
    let node = registry.record("compute-a").await.unwrap();
    assert!(!registry.get("compute-a").await.unwrap().unwrap().alive);
    registry
        .delete("compute-a", node.assignment.assignment_id())
        .await
        .unwrap();
    c.reconcile_project_at(A, 90_000).await.unwrap();
    let current = operation(&f, &op).await;
    assert_eq!(current.state, OperationState::Running);
    assert_eq!(
        current.metadata.unwrap()["pending_nodes"],
        json!(["compute-a"])
    );
    let mut reuse = intent(A, "replacement", "lan", Some("10.0.0.8"));
    reuse.node = "compute-b".into();
    assert!(matches!(
        f.repo.plan_vm_network(&f.owner, &reuse, &[]).await,
        Err(ApiError::AlreadyExists(_))
    ));
    vm.creating = false;
    vm.nics.clear();
    assert!(matches!(
        f.repo.plan_vm_network(&f.owner, &vm, &[]).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    assert!(f
        .repo
        .committed_withdrawal(A, first.attachments[0].key)
        .await
        .is_err());
}

#[tokio::test]
async fn joining_node_cannot_race_firewall_completion() {
    let f = Fixture::new().await;
    f.network(A, "lan", cidr("10.0.0.0", 24)).await;
    let c = controller(&f, &Arc::new(Fabric::default()));
    let op = create_rule(&f, &c, "first").await;
    // This attachment was added after the rollout captured its initial obligations.
    let vm = f.vm(&intent(A, "first", "lan", None)).await;
    let attachment = vm.attachments[0].key;
    let node = session("compute-a", 1);
    let topology = f.repo.project_topology(A, &node).await.unwrap();
    let snapshot = c.desired_firewall(A).await.unwrap();
    let correct = policy_ack(&snapshot, node.clone());
    let mut bad = correct.clone();
    bad.digest[0] ^= 1;
    assert!(c.record_policy_ack(&bad, &node).await.is_err());
    assert!(c
        .record_policy_ack(&correct, &session("compute-a", 2))
        .await
        .is_err());
    let mut staged = observed(
        A,
        node.clone(),
        topology.revision,
        vec![attachment],
        Some(bad),
    );
    assert!(c
        .plan_forwarding_admission(&staged, attachment)
        .await
        .is_err());
    staged.policy = Some(correct);
    staged.session.generation += 1;
    assert!(c
        .plan_forwarding_admission(&staged, attachment)
        .await
        .is_err());
    staged.session = node;
    let before_completion = c
        .plan_forwarding_admission(&staged, attachment)
        .await
        .unwrap();
    c.reconcile_project_at(A, 1).await.unwrap();
    assert!(operation(&f, &op).await.is_done());
    assert!(f.apply(before_completion).await.is_none());
    assert!(f
        .apply(
            c.plan_forwarding_admission(&staged, attachment)
                .await
                .unwrap()
        )
        .await
        .is_some());
    assert!(c
        .minting_fences(A, attachment, &staged.session)
        .await
        .is_ok());
}

#[tokio::test]
async fn controller_restart_resumes_uncertain_policy_apply() {
    let f = Fixture::new().await;
    f.network(A, "lan", cidr("10.0.0.0", 24)).await;
    f.vm(&intent(A, "first", "lan", None)).await;
    let fabric = Arc::new(Fabric::default());
    fabric.responds("compute-a", Apply::LoseAck);
    let old = controller(&f, &fabric);
    let op = create_rule(&f, &old, "first").await;
    old.reconcile_project_at(A, 1).await.unwrap();
    assert_eq!(operation(&f, &op).await.state, OperationState::Running);
    drop(old);

    let restarted = controller(&f, &fabric);
    restarted.reconcile_project_at(A, 2).await.unwrap();
    assert_eq!(operation(&f, &op).await.state, OperationState::Running);
    assert_eq!(fabric.sent.lock().unwrap().len(), 1);
    restarted.reconcile_project_at(A, 20_000).await.unwrap();
    assert!(operation(&f, &op).await.is_done());
    assert_eq!(fabric.sent.lock().unwrap().len(), 1);
}

// Reads remain available long enough to attempt completion, but no mutation
// or read-only comparison can commit without a quorum.
struct StoreAtCommit {
    store: Arc<MemStore>,
    change: CommitChange,
}

enum CommitChange {
    QuorumLoss,
    LeaseExpiry(ManualClock),
    Role,
    Inventory,
}

#[async_trait]
impl MetaStore for StoreAtCommit {
    async fn get(&self, key: &[u8]) -> Result<Option<KeyValue>, MetaError> {
        self.store.get(key).await
    }

    async fn range(
        &self,
        prefix: &[u8],
        limit: usize,
    ) -> Result<(Vec<KeyValue>, Revision), MetaError> {
        self.store.range(prefix, limit).await
    }

    async fn put(&self, _: Vec<u8>, _: Vec<u8>, _: Option<LeaseId>) -> Result<Revision, MetaError> {
        Err(quorum_lost())
    }

    async fn delete(&self, _: Vec<u8>) -> Result<Revision, MetaError> {
        Err(quorum_lost())
    }

    async fn txn(
        &self,
        compares: Vec<Compare>,
        success: Vec<Op>,
        failure: Vec<Op>,
    ) -> Result<TxnResult, MetaError> {
        let registry = cv_registry::RegistryRepo::new(self.store.clone(), REGION).unwrap();
        match &self.change {
            CommitChange::QuorumLoss => return Err(quorum_lost()),
            CommitChange::LeaseExpiry(clock) => {
                clock.advance(Duration::from_secs(20));
                self.store.tick();
            }
            CommitChange::Role => registry
                .set_roles("compute-b", vec![Role::Storage])
                .await
                .unwrap(),
            CommitChange::Inventory => {
                let status = registry.get("compute-b").await.unwrap().unwrap();
                let mut inventory = status.inventory.unwrap();
                inventory.kernel_version = "changed-after-topology-read".into();
                registry
                    .publish_inventory(&status.record.assignment, 1, &inventory)
                    .await
                    .unwrap();
            }
        }
        self.store.txn(compares, success, failure).await
    }

    async fn lease_grant(&self, _: u32) -> Result<LeaseId, MetaError> {
        Err(quorum_lost())
    }

    async fn lease_keepalive(&self, _: LeaseId) -> Result<u32, MetaError> {
        Err(quorum_lost())
    }

    async fn lease_keepalive_if(&self, _: LeaseId, _: Compare) -> Result<Option<u32>, MetaError> {
        Err(quorum_lost())
    }

    async fn lease_revoke(&self, _: LeaseId) -> Result<(), MetaError> {
        Err(quorum_lost())
    }

    async fn watch(&self, _: &[u8], _: Revision) -> Result<WatchStream, MetaError> {
        Err(quorum_lost())
    }
}

fn quorum_lost() -> MetaError {
    MetaError::Unavailable("No metadata quorum".into())
}

#[tokio::test]
async fn topology_publication_compares_every_endpoint_registry_read() {
    for failure in [CommitChange::Role, CommitChange::Inventory] {
        let f = Fixture::new().await;
        assert_topology_registry_race(&f, failure).await;
    }
    let f = Fixture::new().await;
    assert_topology_registry_race(&f, CommitChange::LeaseExpiry(f.clock.clone())).await;
}

async fn assert_topology_registry_race(f: &Fixture, change: CommitChange) {
    f.network(A, "lan", cidr("10.0.0.0", 24)).await;
    f.vm(&intent(A, "first", "lan", None)).await;
    let mut other = intent(A, "second", "lan", None);
    other.node = "compute-b".into();
    f.vm(&other).await;
    let target = session("compute-a", 1);
    assert_eq!(
        f.repo
            .project_topology(A, &target)
            .await
            .unwrap()
            .endpoints
            .len(),
        2
    );
    let store = Arc::new(StoreAtCommit {
        store: f.store.clone(),
        change,
    });
    let interposed = NetworkRepo::new(store, f.repo.settings.clone())
        .await
        .unwrap()
        .with_recovery_authority(Arc::new(IndependentRecovery::default()), LIVE_STORE_ID);
    assert!(matches!(
        interposed.project_topology(A, &target).await,
        Err(ApiError::Aborted(_))
    ));
}

#[tokio::test]
async fn forwarding_admission_commits_a_higher_revision_and_withdrawal_fences_it() {
    let f = Fixture::new().await;
    f.network(A, "lan", cidr("10.0.0.0", 24)).await;
    let nic = f
        .vm(&intent(A, "first", "lan", None))
        .await
        .attachments
        .remove(0);
    let c = controller(&f, &Arc::new(Fabric::default()));
    let node = session("compute-a", 1);
    let topology = f.repo.project_topology(A, &node).await.unwrap();
    let ack = policy_ack(&c.desired_firewall(A).await.unwrap(), node.clone());
    let staged = cv_net::model::AttachVmNetworkRequest {
        project: A.into(),
        attachment: nic.clone(),
        topology_revision: topology.revision,
        policy_generation: ack.generation,
        policy_digest: ack.digest,
        admission: None,
    };
    let observation = observed(A, node.clone(), topology.revision, vec![nic.key], Some(ack));
    let one = c
        .plan_forwarding_admission(&observation, nic.key)
        .await
        .unwrap();
    let concurrent = c
        .plan_forwarding_admission(&observation, nic.key)
        .await
        .unwrap();
    let admission = f.apply(one).await.unwrap();
    assert!(f.apply(concurrent).await.is_none());
    let activation = admission.activation_request(&staged).unwrap();
    assert_eq!(activation.attachment.key, staged.attachment.key);
    assert_eq!(activation.topology_revision, staged.topology_revision);
    assert!(activation.attachment.intent_revision > staged.attachment.intent_revision);
    assert_eq!(
        activation.attachment.intent_revision,
        admission.intent_revision
    );
    assert_eq!(
        f.apply(
            c.plan_forwarding_admission(&observation, nic.key)
                .await
                .unwrap()
        )
        .await,
        Some(admission.clone())
    );
    assert!(c.minting_fences(A, nic.key, &node).await.is_ok());
    let withdraw = f
        .apply(c.plan_withdrawal(A, nic.key).await.unwrap())
        .await
        .unwrap();
    assert!(withdraw.proof.intent_revision > admission.intent_revision);
    assert!(c
        .plan_forwarding_admission(&observation, nic.key)
        .await
        .is_err());
}

#[tokio::test]
async fn firewall_operation_binds_service_account_epoch_and_rule_incarnation() {
    let f = Fixture::new().await;
    let account = f
        .iam
        .create_service_account(A, "policy-writer")
        .await
        .unwrap();
    let id = account.id();
    let bootstrap = f
        .iam
        .plan_bootstrap_owner("bootstrap-project", "admin", false, false)
        .await
        .unwrap();
    assert!(
        f.store
            .txn(bootstrap.compares, bootstrap.ops, vec![])
            .await
            .unwrap()
            .succeeded
    );
    let mut root = f
        .iam
        .get_iam_policy(cv_iam::ORGANIZATION_ROOT)
        .await
        .unwrap();
    root.bindings.push(Binding {
        role: cv_iam::PROJECT_CREATOR.into(),
        members: vec![format!("sa:{id}#{}", account.uid).parse().unwrap()],
        import_pair: None,
    });
    f.iam
        .set_iam_policy(cv_iam::ORGANIZATION_ROOT, root)
        .await
        .unwrap();
    let (key, secret) = f.iam.create_access_key(&id).await.unwrap();
    let caller = f.iam.verify_access_key(&key, &secret).await.unwrap();
    assert!(caller.credential_epoch() > 0);
    let project = format!("projects/{A}");
    let mut policy = f.iam.get_iam_policy(&project).await.unwrap();
    policy.bindings.push(Binding {
        role: "compute.network-admin".into(),
        members: vec![caller.member().clone()],
        import_pair: None,
    });
    f.iam.set_iam_policy(&project, policy).await.unwrap();

    let c = controller(&f, &Arc::new(Fabric::default()));
    let operations = Operations::new(f.store.clone());
    let initial = rule(A, "rule-a");
    let mut first_uid = None;
    for (index, change) in [
        FirewallChange::Create(initial.clone()),
        FirewallChange::Update(initial.clone()),
        FirewallChange::Delete {
            name: initial.name.clone(),
        },
        FirewallChange::Create(initial.clone()),
    ]
    .into_iter()
    .enumerate()
    {
        let op = f
            .apply(c.plan_firewall(&caller, change).await.unwrap())
            .await
            .unwrap();
        let (_, access, origin) = operations.get_with_firewall_access(&op.name).await.unwrap();
        let origin = origin.unwrap();
        let access = access.unwrap();
        assert_eq!(access.submitter, caller.stable_identity());
        assert_eq!(access.target, initial.name);
        assert_eq!(origin.credential_epoch, caller.credential_epoch());
        match (index, first_uid) {
            (0, _) => first_uid = Some(origin.resource_uid),
            (3, Some(uid)) => assert_ne!(uid, origin.resource_uid),
            (_, Some(uid)) => assert_eq!(uid, origin.resource_uid),
            _ => unreachable!(),
        }
        c.reconcile_project_at(A, 1).await.unwrap();
    }
}
