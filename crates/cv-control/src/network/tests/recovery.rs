use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
};

use cv_api::{OperationState, Operations};
use cv_net::{
    model::NatSpace,
    nat::{gateway_ledger_key, NatBlockState, NatLedger},
};

use super::{
    convergence_tests::{controller, observed, policy_ack, rule, session, Fabric},
    *,
};
use crate::network::{
    convergence::WithdrawalEvidence,
    recovery::{
        RecoveryAuthority, RecoveryScope, RestoreAssignment, RestoreCheckpoint, RestoreEpoch,
        RestoreEvidence, RestorePath, RestorePathAttestation, RestoreProject, RestoreRecord,
    },
};

const REPLACEMENT_STORE_ID: Uuid = Uuid::from_u128(2);

#[derive(Default)]
pub(super) struct IndependentRecovery {
    live: Option<Arc<dyn MetaStore>>,
    epoch: Mutex<Option<RestoreEpoch>>,
    checkpoints: Mutex<BTreeMap<Uuid, RestoreCheckpoint>>,
    fail_open_once: AtomicBool,
    epoch_unavailable: AtomicBool,
}

#[async_trait]
impl RecoveryAuthority for IndependentRecovery {
    async fn current_epoch(&self, region: &str) -> Result<Option<RestoreEpoch>, ApiError> {
        assert_eq!(region, REGION);
        if self.epoch_unavailable.swap(false, Ordering::SeqCst) {
            return Err(ApiError::Unavailable("Restore epoch is unavailable".into()));
        }
        Ok(*self.epoch.lock().unwrap())
    }

    async fn live_meta_store(
        &self,
        region: &str,
        _epoch: Uuid,
    ) -> Result<Arc<dyn MetaStore>, ApiError> {
        assert_eq!(region, REGION);
        self.live
            .clone()
            .ok_or_else(|| ApiError::Unavailable("Live metadata store is unavailable".into()))
    }

    async fn publish_epoch(
        &self,
        region: &str,
        previous: Option<RestoreEpoch>,
        next: RestoreEpoch,
    ) -> Result<(), ApiError> {
        assert_eq!(region, REGION);
        let mut current = self.epoch.lock().unwrap();
        if *current != previous {
            return Err(ApiError::Aborted("The restore epoch changed".into()));
        }
        *current = Some(next);
        Ok(())
    }

    async fn checkpoint(
        &self,
        region: &str,
        evidence: &RestoreEvidence,
    ) -> Result<RestoreCheckpoint, ApiError> {
        assert_eq!(region, REGION);
        if self.fail_open_once.swap(false, Ordering::SeqCst) {
            self.epoch_unavailable.store(true, Ordering::SeqCst);
        }
        Ok(self
            .checkpoints
            .lock()
            .unwrap()
            .get(&evidence.checkpoint)
            .cloned()
            .unwrap())
    }
}

#[tokio::test]
async fn node_fence_requires_proof_for_every_old_assignment() {
    let f = Fixture::new().await;
    f.network(A, "lan", cidr("10.0.0.0", 24)).await;
    let a = f
        .vm(&intent(A, "first", "lan", None))
        .await
        .attachments
        .remove(0);
    let b = f
        .vm(&intent(A, "second", "lan", None))
        .await
        .attachments
        .remove(0);
    let fabric = Arc::new(Fabric::default());
    let c = controller(&f, &fabric);
    let operation = f
        .apply(
            c.plan_firewall(&f.owner, FirewallChange::Create(rule(A, "first")))
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    let old = f
        .apply(c.plan_withdrawal(A, a.key).await.unwrap())
        .await
        .unwrap();
    let second = f
        .apply(c.plan_withdrawal(A, b.key).await.unwrap())
        .await
        .unwrap();

    assert!(f
        .repo
        .project_topology(A, &session("compute-a", 1))
        .await
        .is_err());
    let mut wrong_revision = old.proof.clone();
    wrong_revision.intent_revision += 1;
    let proof = WithdrawalEvidence::Node {
        proof: wrong_revision,
        peer: session("compute-a", 1),
    };
    assert!(c.verify_withdrawal(&proof).await.is_err());
    let mut wrong_generation = old.proof.clone();
    wrong_generation.attachment.generation += 1;
    let proof = WithdrawalEvidence::Node {
        proof: wrong_generation,
        peer: session("compute-a", 1),
    };
    assert!(c.verify_withdrawal(&proof).await.is_err());

    let evidence = fabric.fence(old);
    let verified = c.verify_withdrawal(&evidence).await.unwrap();
    assert!(f
        .apply(f.repo.plan_release(&verified).await.unwrap())
        .await
        .is_some());
    c.reconcile_project_at(A, 1).await.unwrap();
    let operations = Operations::new(f.store.clone());
    assert_eq!(
        operations.get(&operation.name).await.unwrap().state,
        OperationState::Running
    );

    let invalid_fence = if let WithdrawalEvidence::Fence { fence_id, .. } = evidence {
        WithdrawalEvidence::Fence {
            project: A.into(),
            attachment: b.key,
            fence_id,
        }
    } else {
        unreachable!()
    };
    assert!(c.verify_withdrawal(&invalid_fence).await.is_err());
    let stale = WithdrawalEvidence::Node {
        proof: second.proof.clone(),
        peer: session("compute-a", 2),
    };
    assert!(c.verify_withdrawal(&stale).await.is_err());
    c.verify_withdrawal(&fabric.fence(second)).await.unwrap();
    c.reconcile_project_at(A, 2).await.unwrap();
    assert!(operations.get(&operation.name).await.unwrap().is_done());
}

async fn snapshot(store: &MemStore) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut entries = BTreeMap::new();
    for prefix in [
        b"/compute/".as_slice(),
        b"/api/operations/".as_slice(),
        b"/api/idem/".as_slice(),
        b"/api/expiry/".as_slice(),
    ] {
        entries.extend(
            store
                .range(prefix, usize::MAX)
                .await
                .unwrap()
                .0
                .into_iter()
                .map(|entry| (entry.key, entry.value)),
        );
    }
    entries
}

#[tokio::test]
async fn restore_before_withdrawal_keeps_allocations_forwarding_and_mint_closed() {
    let mut f = Fixture::new().await;
    let source = configure_recovery(&mut f).await;
    let fabric = Arc::new(Fabric::default());
    let c = controller(&f, &fabric);

    f.network(A, "lan", cidr("10.0.0.0", 24)).await;
    f.network(B, "lan", cidr("10.0.0.0", 24)).await;
    let vm = f.vm(&intent(A, "first", "lan", Some("10.0.0.8"))).await;
    let old = &vm.attachments[0];
    let peer = session(&old.node, 1);
    let topology = f.repo.project_topology(A, &peer).await.unwrap();
    let desired = c.desired_firewall(A).await.unwrap();
    let staged = observed(
        A,
        peer.clone(),
        topology.revision,
        vec![old.key],
        Some(policy_ack(&desired, peer.clone())),
    );
    assert!(f
        .apply(c.plan_forwarding_admission(&staged, old.key).await.unwrap())
        .await
        .is_some());
    assert!(c.minting_fences(A, old.key, &peer).await.is_ok());

    let before = snapshot(&f.store).await;
    let intent = f
        .apply(c.plan_withdrawal(A, old.key).await.unwrap())
        .await
        .unwrap();
    let first_floor = intent.proof.intent_revision;
    let proof = c
        .verify_withdrawal(&WithdrawalEvidence::Node {
            proof: intent.proof,
            peer: peer.clone(),
        })
        .await
        .unwrap();
    f.apply(f.repo.plan_release(&proof).await.unwrap())
        .await
        .unwrap();
    assert!(c.minting_fences(A, old.key, &peer).await.is_err());

    let mut post = super::intent(A, "later", "lan", None);
    post.node = "compute-b".into();
    let later = f.vm(&post).await;
    let newer = &later.attachments[0];
    let intent = f
        .apply(c.plan_withdrawal(A, newer.key).await.unwrap())
        .await
        .unwrap();
    let former_floor = intent.proof.intent_revision;
    let proof = c.verify_withdrawal(&fabric.fence(intent)).await.unwrap();
    f.apply(f.repo.plan_release(&proof).await.unwrap())
        .await
        .unwrap();
    f.apply(f.repo.plan_project_retirement(B).await.unwrap())
        .await
        .unwrap();
    let operation = f
        .apply(
            c.plan_firewall(&f.owner, FirewallChange::Create(rule(A, "first")))
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    c.reconcile_project_at(A, 1).await.unwrap();
    let after = snapshot(&f.store).await;
    let projects: BTreeMap<String, RestoreProject> = [
        (A.into(), version(&f, &c, A).await),
        (B.into(), version(&f, &c, B).await),
    ]
    .into();
    let gate = f.repo.recovery_gate();
    let epoch = Uuid::new_v4();
    gate.close_for_restore(epoch, LIVE_STORE_ID).await.unwrap();

    let changed = after
        .iter()
        .filter(|(key, value)| before.get(*key) != Some(*value))
        .map(|(key, value)| RestoreRecord {
            key: key.clone(),
            value: Some(value.clone()),
        });
    let deleted = before
        .keys()
        .filter(|key| !after.contains_key(*key))
        .map(|key| RestoreRecord {
            key: key.clone(),
            value: None,
        });
    let records: Vec<_> = changed.chain(deleted).collect();
    for record in &records {
        match before.get(&record.key) {
            Some(value) => {
                f.store
                    .put(record.key.clone(), value.clone(), None)
                    .await
                    .unwrap();
            }
            None => {
                f.store.delete(record.key.clone()).await.unwrap();
            }
        }
    }
    f.repo
        .recovery_gate()
        .publish_restore_epoch(epoch)
        .await
        .unwrap();
    assert!(gate.check(&RecoveryScope::Allocation).await.is_err());
    assert!(c.plan_forwarding_admission(&staged, old.key).await.is_err());
    assert!(c.minting_fences(A, old.key, &peer).await.is_err());
    let mut replacement = super::intent(A, "replacement", "lan", Some("10.0.0.8"));
    replacement.node = "compute-b".into();
    assert!(f
        .repo
        .plan_vm_network(&f.owner, &replacement, &[])
        .await
        .is_err());
    let first_path = RestoreAssignment {
        project: A.into(),
        node: old.node.clone(),
        node_assignment: f
            .repo
            .registry
            .record(&old.node)
            .await
            .unwrap()
            .assignment
            .assignment_id(),
        attachment: old.key,
    };
    let former_path = RestoreAssignment {
        project: A.into(),
        node: newer.node.clone(),
        node_assignment: f
            .repo
            .registry
            .record(&newer.node)
            .await
            .unwrap()
            .assignment
            .assignment_id(),
        attachment: newer.key,
    };
    let missing_gateway = addr("192.0.2.20");
    let retired_gateway = addr("192.0.2.21");
    let ledger = NatLedger {
        spaces: [(NatSpace::Tcp, [(3, NatBlockState::Retired)].into())].into(),
    };
    let incomplete = RestoreEvidence {
        epoch,
        checkpoint: Uuid::new_v4(),
    };
    let complete = RestoreEvidence {
        epoch,
        checkpoint: Uuid::new_v4(),
    };
    source.checkpoints.lock().unwrap().insert(
        incomplete.checkpoint,
        RestoreCheckpoint {
            records: records.clone(),
            projects: projects.clone(),
            paths: vec![
                RestorePath::FencedAndRebuilt(RestorePathAttestation {
                    assignment: first_path.clone(),
                    epoch,
                    version: projects[A].clone(),
                    attachment_revision: first_floor,
                }),
                RestorePath::Unverified(former_path.clone()),
            ],
            gateway_ledgers: BTreeMap::new(),
        },
    );
    assert!(c.reconcile_restore(&incomplete).await.is_err());
    assert!(gate.check(&RecoveryScope::Forwarding).await.is_err());

    source.checkpoints.lock().unwrap().insert(
        complete.checkpoint,
        RestoreCheckpoint {
            records,
            projects: projects.clone(),
            paths: vec![
                RestorePath::FencedAndRebuilt(RestorePathAttestation {
                    assignment: first_path,
                    epoch,
                    version: projects[A].clone(),
                    attachment_revision: first_floor,
                }),
                RestorePath::FencedAndRebuilt(RestorePathAttestation {
                    assignment: former_path,
                    epoch,
                    version: projects[A].clone(),
                    attachment_revision: former_floor,
                }),
            ],
            gateway_ledgers: [(retired_gateway, ledger.clone())].into(),
        },
    );
    source.fail_open_once.store(true, Ordering::SeqCst);
    assert!(matches!(
        c.reconcile_restore(&complete).await,
        Err(ApiError::Unavailable(_))
    ));
    assert!(gate.check(&RecoveryScope::Allocation).await.is_err());
    let c = controller(&f, &fabric);
    c.reconcile_restore(&complete).await.unwrap();
    c.reconcile_restore(&complete).await.unwrap();
    for scope in [
        RecoveryScope::Allocation,
        RecoveryScope::Forwarding,
        RecoveryScope::Minting,
        RecoveryScope::Gateway(retired_gateway),
    ] {
        gate.check(&scope).await.unwrap();
    }
    assert!(gate
        .check(&RecoveryScope::Gateway(missing_gateway))
        .await
        .is_err());
    let ownership = f
        .store
        .get(format!("/compute/nat/gateways/{retired_gateway}/ownership").as_bytes())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<NatLedger>(&ownership.value).unwrap(),
        ledger
    );
    assert_eq!(c.desired_firewall(A).await.unwrap().generation, 1);
    assert!(Operations::new(f.store.clone())
        .get(&operation.name)
        .await
        .unwrap()
        .is_done());
    assert!(f.repo.committed_withdrawal(A, old.key).await.is_ok());
    let vni = f.store.get(&vni_key(REGION, 2)).await.unwrap().unwrap();
    assert!(
        serde_json::from_slice::<VniReservation>(&vni.value)
            .unwrap()
            .retired
    );
    let identity = format!(
        "/compute/projects/{A}/vm-identities/{}",
        later.guest.instance_id
    );
    assert!(f.store.get(identity.as_bytes()).await.unwrap().is_some());
    assert!(c.plan_forwarding_admission(&staged, old.key).await.is_err());
    assert!(c.minting_fences(A, old.key, &peer).await.is_err());
    let new = f.vm(&replacement).await;
    assert_eq!(new.attachments[0].ip, old.ip);
    assert!(new.attachments[0].intent_revision > newer.intent_revision);
}

async fn configure_recovery(f: &mut Fixture) -> Arc<IndependentRecovery> {
    let source = Arc::new(IndependentRecovery {
        live: Some(f.store.clone()),
        ..IndependentRecovery::default()
    });
    f.repo = Arc::new(
        NetworkRepo::new(f.store.clone(), f.repo.settings.clone())
            .await
            .unwrap()
            .with_recovery_authority(source.clone(), LIVE_STORE_ID),
    );
    source
}

async fn version(f: &Fixture, c: &NetworkController<MemStore>, project: &str) -> RestoreProject {
    let topology_revision = f
        .store
        .get(&project_allocation_key(project))
        .await
        .unwrap()
        .map_or(0, |entry| {
            serde_json::from_slice::<ProjectAllocation>(&entry.value)
                .unwrap()
                .revision
        });
    let (policy, _) = c.read_policy_snapshot(project).await.unwrap();
    RestoreProject {
        topology_revision,
        policy_generation: policy.generation,
        policy_digest: policy.digest().unwrap(),
    }
}

async fn cutover(f: &Fixture) -> Uuid {
    let epoch = Uuid::new_v4();
    f.repo
        .recovery_gate()
        .close_for_restore(epoch, LIVE_STORE_ID)
        .await
        .unwrap();
    f.repo
        .recovery_gate()
        .publish_restore_epoch(epoch)
        .await
        .unwrap();
    epoch
}

fn evidence(
    source: &IndependentRecovery,
    epoch: Uuid,
    checkpoint: RestoreCheckpoint,
) -> RestoreEvidence {
    let id = Uuid::new_v4();
    source.checkpoints.lock().unwrap().insert(id, checkpoint);
    RestoreEvidence {
        epoch,
        checkpoint: id,
    }
}

#[tokio::test]
async fn restore_authority_is_required_and_cutover_fences_in_flight_work() {
    let mut f = Fixture::new().await;
    let no_authority = NetworkRepo::new(f.store.clone(), f.repo.settings.clone())
        .await
        .unwrap();
    for scope in [
        RecoveryScope::Allocation,
        RecoveryScope::Forwarding,
        RecoveryScope::Minting,
        RecoveryScope::Gateway(addr("192.0.2.20")),
    ] {
        assert!(no_authority.recovery_gate().check(&scope).await.is_err());
    }
    let source = configure_recovery(&mut f).await;
    f.network(A, "lan", cidr("10.0.0.0", 24)).await;
    let vm = f.vm(&super::intent(A, "first", "lan", None)).await;
    let old = vm.attachments[0].key;
    let peer = session("compute-a", 1);
    let c = controller(&f, &Arc::new(Fabric::default()));
    let topology = f.repo.project_topology(A, &peer).await.unwrap();
    let ack = policy_ack(&c.desired_firewall(A).await.unwrap(), peer.clone());
    let obs = observed(A, peer.clone(), topology.revision, vec![old], Some(ack));
    let admission = c.plan_forwarding_admission(&obs, old).await.unwrap();
    f.apply(c.plan_forwarding_admission(&obs, old).await.unwrap())
        .await
        .unwrap();
    let mint = c.minting_fences(A, old, &peer).await.unwrap();
    let allocation = f
        .repo
        .plan_vm_network(&f.owner, &super::intent(A, "new-vm", "lan", None), &[])
        .await
        .unwrap();

    let epoch = Uuid::new_v4();
    assert!(f
        .repo
        .recovery_gate()
        .publish_restore_epoch(epoch)
        .await
        .is_err());
    assert_eq!(source.current_epoch(REGION).await.unwrap(), None);
    f.repo
        .recovery_gate()
        .close_for_restore(epoch, LIVE_STORE_ID)
        .await
        .unwrap();
    // The metadata cutover fences old plans even before the independent epoch changes.
    assert!(f.apply(admission).await.is_none());
    assert!(f.apply(allocation).await.is_none());
    assert!(!f.store.txn(mint, vec![], vec![]).await.unwrap().succeeded);
    f.repo
        .recovery_gate()
        .publish_restore_epoch(epoch)
        .await
        .unwrap();
    assert!(c.plan_forwarding_admission(&obs, old).await.is_err());
    assert!(c.minting_fences(A, old, &peer).await.is_err());
}

#[tokio::test]
async fn project_deletion_is_fenced_before_and_during_replay() {
    let mut f = Fixture::new().await;
    let source = configure_recovery(&mut f).await;
    f.network(A, "lan", cidr("10.0.0.0", 24)).await;
    let before = f.iam.plan_delete_project(A).await.unwrap();
    let no_overlay = f.iam.plan_delete_project(B).await.unwrap();
    let c = controller(&f, &Arc::new(Fabric::default()));
    let projects = [(A.into(), version(&f, &c, A).await)].into();
    let epoch = cutover(&f).await;
    for plan in [before, no_overlay] {
        assert!(
            !f.store
                .txn(plan.compares, plan.ops, vec![])
                .await
                .unwrap()
                .succeeded
        );
    }
    for project in [A, B] {
        assert!(matches!(
            f.iam.plan_delete_project(project).await,
            Err(cv_iam::IamError::FailedPrecondition(_))
        ));
    }
    let ready = evidence(
        &source,
        epoch,
        RestoreCheckpoint {
            projects,
            records: vec![],
            paths: vec![],
            gateway_ledgers: BTreeMap::new(),
        },
    );
    c.reconcile_restore(&ready).await.unwrap();
    f.iam.delete_project(A).await.unwrap();
    assert!(f
        .store
        .get(&project_allocation_key(A))
        .await
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn restore_rejects_stale_path_versions_and_wrong_recovered_policy() {
    let mut f = Fixture::new().await;
    let source = configure_recovery(&mut f).await;
    f.network(A, "lan", cidr("10.0.0.0", 24)).await;
    let vm = f.vm(&super::intent(A, "first", "lan", None)).await;
    let old = &vm.attachments[0];
    let fabric = Arc::new(Fabric::default());
    let c = controller(&f, &fabric);
    let op = super::convergence_tests::create_rule(&f, &c, "first").await;
    let peer = session(&old.node, 1);
    let ack = policy_ack(&c.desired_firewall(A).await.unwrap(), peer.clone());
    c.record_policy_ack(&ack, &peer).await.unwrap();
    c.reconcile_project_at(A, 1).await.unwrap();
    assert!(Operations::new(f.store.clone())
        .get(&op.name)
        .await
        .unwrap()
        .is_done());
    let wanted = version(&f, &c, A).await;
    let epoch = cutover(&f).await;
    let assignment = RestoreAssignment {
        project: A.into(),
        node: old.node.clone(),
        attachment: old.key,
        node_assignment: f
            .repo
            .registry
            .record(&old.node)
            .await
            .unwrap()
            .assignment
            .assignment_id(),
    };
    let valid = RestorePathAttestation {
        assignment,
        epoch,
        version: wanted.clone(),
        attachment_revision: old.intent_revision,
    };
    let mut stale = valid.clone();
    stale.version.policy_generation -= 1;
    let mut wrong = valid.clone();
    wrong.version.policy_digest[0] ^= 1;
    for (project, path, peer) in [
        (wanted.clone(), stale, peer.clone()),
        (wanted.clone(), valid.clone(), session(&peer.node, 2)),
        (wrong.version.clone(), wrong, peer.clone()),
    ] {
        let wrong = evidence(
            &source,
            epoch,
            RestoreCheckpoint {
                projects: [(A.into(), project)].into(),
                records: vec![],
                paths: vec![RestorePath::Current {
                    attestation: path,
                    session: peer,
                }],
                gateway_ledgers: BTreeMap::new(),
            },
        );
        assert!(c.reconcile_restore(&wrong).await.is_err());
        assert!(f
            .repo
            .recovery_gate()
            .check(&RecoveryScope::Forwarding)
            .await
            .is_err());
    }
    let correct = evidence(
        &source,
        epoch,
        RestoreCheckpoint {
            projects: [(A.into(), wanted)].into(),
            records: vec![],
            paths: vec![RestorePath::Current {
                attestation: valid,
                session: peer,
            }],
            gateway_ledgers: BTreeMap::new(),
        },
    );
    c.reconcile_restore(&correct).await.unwrap();
}

#[tokio::test]
async fn restore_rejects_lost_or_reassigned_nat_blocks() {
    let mut f = Fixture::new().await;
    let source = configure_recovery(&mut f).await;
    let c = controller(&f, &Arc::new(Fabric::default()));
    let gateway = addr("192.0.2.20");
    let key = gateway_ledger_key(gateway);
    let retained = NatLedger {
        spaces: [(
            NatSpace::Tcp,
            [
                (3, NatBlockState::Retired),
                (4, NatBlockState::Owned { project: A.into() }),
                (5, NatBlockState::Retiring { project: A.into() }),
            ]
            .into(),
        )]
        .into(),
    };
    f.store
        .put(key.clone(), serde_json::to_vec(&retained).unwrap(), None)
        .await
        .unwrap();
    let epoch = cutover(&f).await;
    for bad in [
        (3, None),
        (3, Some(NatBlockState::Owned { project: A.into() })),
        (4, Some(NatBlockState::Owned { project: B.into() })),
        (5, Some(NatBlockState::Owned { project: A.into() })),
    ] {
        let mut wrong = retained.clone();
        let blocks = wrong.spaces.get_mut(&NatSpace::Tcp).unwrap();
        if let Some(value) = bad.1 {
            blocks.insert(bad.0, value);
        } else {
            blocks.remove(&bad.0);
        }
        let input = evidence(
            &source,
            epoch,
            RestoreCheckpoint {
                projects: BTreeMap::new(),
                records: vec![],
                paths: vec![],
                gateway_ledgers: [(gateway, wrong)].into(),
            },
        );
        assert!(c.reconcile_restore(&input).await.is_err());
        assert!(f
            .repo
            .recovery_gate()
            .check(&RecoveryScope::Gateway(gateway))
            .await
            .is_err());
        let record = f.store.get(&key).await.unwrap().unwrap();
        assert_eq!(
            serde_json::from_slice::<NatLedger>(&record.value).unwrap(),
            retained
        );
    }
    let mut valid = retained;
    valid
        .spaces
        .get_mut(&NatSpace::Tcp)
        .unwrap()
        .insert(5, NatBlockState::Retired);
    let input = evidence(
        &source,
        epoch,
        RestoreCheckpoint {
            projects: BTreeMap::new(),
            records: vec![],
            paths: vec![],
            gateway_ledgers: [(gateway, valid.clone())].into(),
        },
    );
    c.reconcile_restore(&input).await.unwrap();
    assert!(f
        .repo
        .recovery_gate()
        .check(&RecoveryScope::Gateway(gateway))
        .await
        .is_ok());
    let record = f.store.get(&key).await.unwrap().unwrap();
    assert_eq!(
        serde_json::from_slice::<NatLedger>(&record.value).unwrap(),
        valid
    );
}

#[tokio::test]
async fn restored_firewall_update_keeps_its_idempotency_receipt_and_expiry() {
    let mut f = Fixture::new().await;
    let source = configure_recovery(&mut f).await;
    let c = Arc::new(controller(&f, &Arc::new(Fabric::default())));
    super::convergence_tests::create_rule(&f, &c, "first").await;
    c.reconcile_project_at(A, 1).await.unwrap();
    let iam_store: Arc<dyn MetaStore> = f.store.clone();
    let auth = Arc::new(TestAuth(Arc::new(IamRepo::from_shared(iam_store))));
    let router = firewall_routes(c.clone(), auth.clone(), auth);
    let before = snapshot(&f.store).await;
    let uri = format!("/v1/projects/{A}/firewalls/first");
    let request_id = Uuid::new_v4();
    let body = json!({
        "request_id": request_id, "priority": 2, "direction": "ingress",
        "action": "allow", "protocol": "any",
    });
    let original = request(&router, "PATCH", &uri, Some("owner"), body.clone()).await;
    assert_eq!(original.0, StatusCode::ACCEPTED);
    c.reconcile_project_at(A, 2).await.unwrap();
    let policy = version(&f, &c, A).await;
    let after = snapshot(&f.store).await;
    let records = after
        .into_iter()
        .filter(|(key, value)| before.get(key) != Some(value))
        .map(|(key, value)| RestoreRecord {
            key,
            value: Some(value),
        })
        .collect::<Vec<_>>();
    let epoch = Uuid::new_v4();
    f.repo
        .recovery_gate()
        .close_for_restore(epoch, LIVE_STORE_ID)
        .await
        .unwrap();
    for record in &records {
        if let Some(value) = before.get(&record.key) {
            f.store
                .put(record.key.clone(), value.clone(), None)
                .await
                .unwrap();
        } else {
            f.store.delete(record.key.clone()).await.unwrap();
        }
    }
    f.repo
        .recovery_gate()
        .publish_restore_epoch(epoch)
        .await
        .unwrap();
    assert_ne!(
        request(&router, "PATCH", &uri, Some("owner"), body.clone())
            .await
            .0,
        StatusCode::ACCEPTED
    );
    let without_receipt = records
        .iter()
        .filter(|record| {
            !record.key.starts_with(b"/api/idem/")
                && !record
                    .value
                    .as_ref()
                    .is_some_and(|value| value.starts_with(b"/api/idem/"))
        })
        .cloned()
        .collect();
    let incomplete = evidence(
        &source,
        epoch,
        RestoreCheckpoint {
            records: without_receipt,
            projects: [(A.into(), policy.clone())].into(),
            paths: vec![],
            gateway_ledgers: BTreeMap::new(),
        },
    );
    assert!(c.reconcile_restore(&incomplete).await.is_err());
    let restore = evidence(
        &source,
        epoch,
        RestoreCheckpoint {
            records,
            projects: [(A.into(), policy)].into(),
            paths: vec![],
            gateway_ledgers: BTreeMap::new(),
        },
    );
    c.reconcile_restore(&restore).await.unwrap();

    let replay = request(&router, "PATCH", &uri, Some("owner"), body.clone()).await;
    assert_eq!(replay, original);
    assert_eq!(c.desired_firewall(A).await.unwrap().generation, 2);
    let receipt = f
        .store
        .range(b"/api/idem/", 10)
        .await
        .unwrap()
        .0
        .into_iter()
        .next()
        .unwrap();
    assert!(receipt.key.ends_with(request_id.to_string().as_bytes()));
    let expiry = f
        .store
        .range(b"/api/expiry/", 20)
        .await
        .unwrap()
        .0
        .into_iter()
        .find(|index| index.value == receipt.key)
        .unwrap();
    assert_eq!(receipt.mod_revision, expiry.mod_revision);
    let operation = f
        .store
        .get(format!("/api/operations/{}", original.1["name"].as_str().unwrap()).as_bytes())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(operation.mod_revision, receipt.mod_revision);
    let mut mutated = body;
    mutated["priority"] = json!(3);
    assert_eq!(
        request(&router, "PATCH", &uri, Some("owner"), mutated)
            .await
            .1["error"]["status"],
        "ABORTED"
    );
}

#[tokio::test]
async fn replacement_publishes_only_after_fencing_and_committing_on_live_store() {
    let mut f = Fixture::new().await;
    let source = configure_recovery(&mut f).await;
    f.network(A, "lan", cidr("10.0.0.0", 24)).await;
    let live = f.repo.recovery_gate();
    let allocation = f
        .repo
        .plan_vm_network(&f.owner, &intent(A, "first", "lan", None), &[])
        .await
        .unwrap();
    let replacement_store = Arc::new(MemStore::new());
    let replacement = NetworkRepo::new(replacement_store.clone(), f.repo.settings.clone())
        .await
        .unwrap()
        .with_recovery_authority(source.clone(), REPLACEMENT_STORE_ID);
    let replacement = replacement.recovery_gate();
    let epoch = Uuid::new_v4();

    replacement
        .close_for_restore(epoch, REPLACEMENT_STORE_ID)
        .await
        .unwrap();
    assert!(matches!(
        replacement.publish_restore_epoch(epoch).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    assert_eq!(source.current_epoch(REGION).await.unwrap(), None);
    assert!(
        f.store
            .txn(allocation.compares.clone(), vec![], vec![])
            .await
            .unwrap()
            .succeeded
    );

    live.close_for_restore(epoch, REPLACEMENT_STORE_ID)
        .await
        .unwrap();
    assert!(f.apply(allocation).await.is_none());
    assert_eq!(source.current_epoch(REGION).await.unwrap(), None);
    let marker = format!("/compute/regions/{REGION}/network-restore");
    let prior_live = f.store.get(marker.as_bytes()).await.unwrap().unwrap();
    let prior_replacement = replacement_store
        .get(marker.as_bytes())
        .await
        .unwrap()
        .unwrap();

    replacement.publish_restore_epoch(epoch).await.unwrap();
    assert_eq!(
        source.current_epoch(REGION).await.unwrap(),
        Some(RestoreEpoch {
            epoch,
            store_id: REPLACEMENT_STORE_ID,
        })
    );
    let published = f.store.get(marker.as_bytes()).await.unwrap().unwrap();
    assert!(published.mod_revision > prior_live.mod_revision);
    assert_eq!(
        replacement_store
            .get(marker.as_bytes())
            .await
            .unwrap()
            .unwrap(),
        prior_replacement
    );
    replacement.publish_restore_epoch(epoch).await.unwrap();
    assert_eq!(
        f.store.get(marker.as_bytes()).await.unwrap().unwrap(),
        published
    );
}

#[tokio::test]
async fn completion_only_restore_preserves_existing_unexpired_firewall_receipt() {
    for include_identical_receipt in [false, true] {
        let mut f = Fixture::new().await;
        let source = configure_recovery(&mut f).await;
        let c = Arc::new(controller(&f, &Arc::new(Fabric::default())));
        super::convergence_tests::create_rule(&f, &c, "first").await;
        c.reconcile_project_at(A, 1).await.unwrap();
        let iam_store: Arc<dyn MetaStore> = f.store.clone();
        let auth = Arc::new(TestAuth(Arc::new(IamRepo::from_shared(iam_store))));
        let router = firewall_routes(c.clone(), auth.clone(), auth);
        let uri = format!("/v1/projects/{A}/firewalls/first");
        let body = json!({
            "request_id": Uuid::new_v4(), "priority": 2, "direction": "ingress",
            "action": "allow", "protocol": "any",
        });
        let submitted = request(&router, "PATCH", &uri, Some("owner"), body.clone()).await;
        assert_eq!(submitted.0, StatusCode::ACCEPTED);
        let before = snapshot(&f.store).await;
        let receipt = f.store.range(b"/api/idem/", 1).await.unwrap().0.remove(0);
        let index = f
            .store
            .range(b"/api/expiry/", 20)
            .await
            .unwrap()
            .0
            .into_iter()
            .find(|entry| entry.value == receipt.key)
            .unwrap();
        let operation = submitted.1["name"].as_str().unwrap();
        assert!(!Operations::new(f.store.clone())
            .get(operation)
            .await
            .unwrap()
            .is_done());

        c.reconcile_project_at(A, 2).await.unwrap();
        let expected = version(&f, &c, A).await;
        let mut records: Vec<_> = snapshot(&f.store)
            .await
            .into_iter()
            .filter(|(key, value)| before.get(key) != Some(value))
            .map(|(key, value)| RestoreRecord {
                key,
                value: Some(value),
            })
            .collect();
        assert!(!records
            .iter()
            .any(|record| record.key == receipt.key || record.key == index.key));
        let epoch = cutover(&f).await;
        for record in &records {
            if let Some(value) = before.get(&record.key) {
                f.store
                    .put(record.key.clone(), value.clone(), None)
                    .await
                    .unwrap();
            } else {
                f.store.delete(record.key.clone()).await.unwrap();
            }
        }
        if include_identical_receipt {
            records.extend([&receipt, &index].map(|entry| RestoreRecord {
                key: entry.key.clone(),
                value: Some(entry.value.clone()),
            }));
        }
        let checkpoint = evidence(
            &source,
            epoch,
            RestoreCheckpoint {
                records,
                projects: [(A.into(), expected)].into(),
                paths: vec![],
                gateway_ledgers: BTreeMap::new(),
            },
        );

        c.reconcile_restore(&checkpoint).await.unwrap();
        assert!(Operations::new(f.store.clone())
            .get(operation)
            .await
            .unwrap()
            .is_done());
        assert_eq!(f.store.get(&receipt.key).await.unwrap().unwrap(), receipt);
        assert_eq!(f.store.get(&index.key).await.unwrap().unwrap(), index);
        assert_eq!(
            request(&router, "PATCH", &uri, Some("owner"), body).await,
            submitted
        );
        assert_eq!(c.desired_firewall(A).await.unwrap().generation, 2);
    }
}

#[tokio::test]
async fn old_store_cannot_reopen_after_restore() {
    use cv_iam::repo::network_retirement::{NetworkRestoreBarrier, NETWORK_RESTORE_BARRIER};

    let mut old = Fixture::new().await;
    let source = configure_recovery(&mut old).await;
    let pending = old
        .repo
        .plan_network(&old.owner, network(A, "old-lan", cidr("10.0.0.0", 24)))
        .await
        .unwrap();
    let mut replacement = Fixture::new().await;
    replacement.repo = Arc::new(
        NetworkRepo::new(replacement.store.clone(), replacement.repo.settings.clone())
            .await
            .unwrap()
            .with_recovery_authority(source.clone(), REPLACEMENT_STORE_ID),
    );
    let epoch = Uuid::new_v4();
    old.repo
        .recovery_gate()
        .close_for_restore(epoch, REPLACEMENT_STORE_ID)
        .await
        .unwrap();
    replacement
        .repo
        .recovery_gate()
        .close_for_restore(epoch, REPLACEMENT_STORE_ID)
        .await
        .unwrap();
    replacement
        .repo
        .recovery_gate()
        .publish_restore_epoch(epoch)
        .await
        .unwrap();
    let evidence = evidence(
        &source,
        epoch,
        RestoreCheckpoint {
            records: vec![],
            projects: BTreeMap::new(),
            paths: vec![],
            gateway_ledgers: BTreeMap::new(),
        },
    );
    let fabric = Arc::new(Fabric::default());
    let old_controller = controller(&old, &fabric);
    let replacement_controller = controller(&replacement, &fabric);
    assert!(matches!(
        old_controller.reconcile_restore(&evidence).await,
        Err(ApiError::FailedPrecondition(_))
    ));

    replacement_controller
        .reconcile_restore(&evidence)
        .await
        .unwrap();
    replacement_controller
        .reconcile_restore(&evidence)
        .await
        .unwrap();
    replacement
        .network(B, "active-lan", cidr("10.0.0.0", 24))
        .await;
    let key = vni_key(REGION, 1);
    let entry = replacement.store.get(&key).await.unwrap().unwrap();
    assert_eq!(
        serde_json::from_slice::<VniReservation>(&entry.value)
            .unwrap()
            .project,
        B
    );
    assert!(old.apply(pending).await.is_none());

    // Restarting the former controller with the published epoch cannot reopen
    // the old store, even if it is mistakenly configured with the new UUID.
    for store_id in [LIVE_STORE_ID, REPLACEMENT_STORE_ID] {
        let repo = Arc::new(
            NetworkRepo::new(old.store.clone(), old.repo.settings.clone())
                .await
                .unwrap()
                .with_recovery_authority(source.clone(), store_id),
        );
        let restarted = NetworkController::new(repo.clone(), fabric.clone(), fabric.clone());
        assert!(matches!(
            restarted.reconcile_restore(&evidence).await,
            Err(ApiError::FailedPrecondition(_))
        ));
        assert!(matches!(
            repo.plan_network(&old.owner, network(A, "old-lan", cidr("10.0.0.0", 24)))
                .await,
            Err(ApiError::FailedPrecondition(_))
        ));
        assert!(repo
            .recovery_gate()
            .close_for_restore(Uuid::new_v4(), store_id)
            .await
            .is_err());
    }
    assert!(old
        .repo
        .recovery_gate()
        .close_for_restore(epoch, LIVE_STORE_ID)
        .await
        .is_err());
    assert!(old.store.get(&key).await.unwrap().is_none());
    let entry = old
        .store
        .get(NETWORK_RESTORE_BARRIER)
        .await
        .unwrap()
        .unwrap();
    let barrier: NetworkRestoreBarrier = serde_json::from_slice(&entry.value).unwrap();
    assert!(!barrier.open);
    assert_eq!(barrier.store_id, LIVE_STORE_ID);
    assert_eq!(barrier.reopen_store_id, REPLACEMENT_STORE_ID);
}
