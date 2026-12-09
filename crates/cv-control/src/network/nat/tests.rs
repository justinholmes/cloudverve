use std::sync::{Arc, Mutex};

use cv_meta::MemStore;
use cv_net::{
    gateway::{withdraw_gateway, GatewayKernel, GatewayPlan, NatStage},
    kernel::{KernelBatch, NetError, ProjectKernel},
    model::SnapshotDigest,
};

use super::*;

const A: &str = "project-alpha";
const B: &str = "project-bravo";
const ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const ROTATED: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const TRANSIT: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);

async fn fixture() -> (Arc<MemStore>, NatRepo<MemStore>) {
    let store = Arc::new(MemStore::new());
    let iam = IamRepo::from_shared(store.clone());
    for project in [A, B] {
        iam.create_project(project).await.unwrap();
    }
    (store.clone(), NatRepo::new(store))
}

async fn commit<T>(store: &MemStore, plan: MutationPlan<T>) -> T {
    assert!(
        store
            .txn(plan.compares, plan.ops, vec![])
            .await
            .unwrap()
            .succeeded
    );
    plan.result
}

async fn block(
    store: &MemStore,
    repo: &NatRepo<MemStore>,
    project: &str,
    gateway: Ipv4Addr,
    space: NatSpace,
) -> NatBlock {
    commit(
        store,
        repo.plan_block(project, gateway, space).await.unwrap(),
    )
    .await
}

#[tokio::test]
async fn nat_blocks_expand_or_exhaust_and_ownership_survives_restart() {
    let (store, repo) = fixture().await;
    let (a, b) = tokio::join!(
        repo.plan_block(A, ADDRESS, NatSpace::Tcp),
        repo.plan_block(B, ADDRESS, NatSpace::Tcp)
    );
    let a = a.unwrap();
    let b = b.unwrap();
    assert_eq!(a.result, b.result);
    let (win, lose) = tokio::join!(
        store.txn(a.compares, a.ops, vec![]),
        store.txn(b.compares, b.ops, vec![])
    );
    assert_ne!(win.unwrap().succeeded, lose.unwrap().succeeded);
    let (winner, loser) = match &repo.ownership(ADDRESS).await.unwrap()[&a.result] {
        NatBlockState::Owned { project } if project == A => (A, B),
        NatBlockState::Owned { project } if project == B => (B, A),
        state => panic!("unexpected ownership: {state:?}"),
    };
    assert_eq!(
        block(&store, &repo, loser, ADDRESS, NatSpace::Tcp)
            .await
            .index,
        1
    );
    assert_eq!(
        block(&store, &repo, loser, ADDRESS, NatSpace::Tcp)
            .await
            .index,
        2
    );
    for space in [NatSpace::Udp, NatSpace::IcmpEcho] {
        assert_eq!(block(&store, &repo, loser, ADDRESS, space).await.index, 0);
        assert_eq!(block(&store, &repo, winner, ADDRESS, space).await.index, 1);
    }

    let stale = repo
        .plan_block(winner, ADDRESS, NatSpace::Tcp)
        .await
        .unwrap();
    let retired = commit(&store, repo.plan_retire(winner, ADDRESS).await.unwrap()).await;
    assert_eq!(retired.len(), 3);
    assert!(
        !store
            .txn(stale.compares, stale.ops, vec![])
            .await
            .unwrap()
            .succeeded
    );
    assert_eq!(
        block(&store, &repo, loser, ROTATED, NatSpace::Tcp)
            .await
            .index,
        0
    );
    let restarted = NatRepo::new(store.clone());
    assert!(matches!(
        restarted.plan_block(winner, ADDRESS, NatSpace::Udp).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    for index in 3..NAT_BLOCK_COUNT {
        assert_eq!(
            block(&store, &restarted, loser, ADDRESS, NatSpace::Tcp)
                .await
                .index,
            index
        );
    }
    assert!(matches!(
        restarted.plan_block(loser, ADDRESS, NatSpace::Tcp).await,
        Err(ApiError::ResourceExhausted(_))
    ));
    let ownership = restarted.ownership(ADDRESS).await.unwrap();
    for block in retired {
        assert_eq!(ownership[&block], NatBlockState::Retired);
    }
    assert_eq!(
        block(&store, &restarted, loser, ADDRESS, NatSpace::Udp)
            .await
            .index,
        2
    );
    assert_eq!(restarted.ownership(ROTATED).await.unwrap().len(), 1);
}

#[derive(Default)]
struct Dataplane {
    intent: Option<GatewaySnapshot>,
    closed: bool,
    routes_gone: bool,
    project_flushed: bool,
    uplink_flushed: bool,
    verified: bool,
}

struct Writer {
    session: NodeSession,
    dataplane: Arc<Mutex<Dataplane>>,
    fail_at: Option<NatStage>,
}

impl ProjectKernel for Writer {
    fn commit(&mut self, _: KernelBatch) -> Result<(), NetError> {
        unreachable!("gateway fixture has no firewall")
    }

    fn active_policy(&self) -> Result<Option<(u64, SnapshotDigest)>, NetError> {
        Ok(None)
    }

    fn conntrack_zone(&self) -> Result<u16, NetError> {
        Ok(17)
    }

    fn gateway(&mut self) -> Result<&mut dyn GatewayKernel, NetError> {
        Ok(self)
    }
}

impl GatewayKernel for Writer {
    fn session(&self) -> &NodeSession {
        &self.session
    }

    fn install(&mut self, _: &GatewayPlan) -> Result<(), NetError> {
        assert!(self.dataplane.lock().unwrap().intent.is_none());
        Ok(())
    }

    fn begin_retirement(&mut self, gateway: &GatewaySnapshot, _: u16) -> Result<(), NetError> {
        let mut dataplane = self.dataplane.lock().unwrap();
        assert_eq!(
            dataplane.intent.get_or_insert_with(|| gateway.clone()),
            gateway
        );
        Ok(())
    }

    fn close_packet_gate(&mut self) -> Result<(), NetError> {
        let mut dataplane = self.dataplane.lock().unwrap();
        assert!(dataplane.intent.is_some());
        dataplane.closed = true;
        Ok(())
    }

    fn withdraw_routes_and_mappings(&mut self) -> Result<(), NetError> {
        let mut dataplane = self.dataplane.lock().unwrap();
        assert!(dataplane.closed);
        dataplane.routes_gone = true;
        Ok(())
    }

    fn flush_nat(&mut self, stage: NatStage) -> Result<(), NetError> {
        let mut dataplane = self.dataplane.lock().unwrap();
        assert!(dataplane.closed && dataplane.routes_gone);
        if self.fail_at == Some(stage) {
            return Err(NetError::Kernel("crash during flush".into()));
        }
        match stage {
            NatStage::Project => dataplane.project_flushed = true,
            NatStage::Uplink => {
                assert!(dataplane.project_flushed);
                dataplane.uplink_flushed = true;
            }
        }
        Ok(())
    }

    fn verify_withdrawn(&mut self) -> Result<(), NetError> {
        let mut dataplane = self.dataplane.lock().unwrap();
        assert!(
            dataplane.closed
                && dataplane.routes_gone
                && dataplane.project_flushed
                && dataplane.uplink_flushed
        );
        dataplane.verified = true;
        Ok(())
    }
}

#[tokio::test]
async fn nat_retirement_crash_keeps_both_stages_closed() {
    let (store, repo) = fixture().await;
    let block = block(&store, &repo, A, ADDRESS, NatSpace::Tcp).await;
    let sessions = [4, 5].map(|generation| NodeSession {
        node: "node-one".into(),
        generation,
    });
    let transits = [TRANSIT, Ipv4Addr::new(100, 64, 0, 2)];
    let mut last_revision = 0;
    for (session, transit) in sessions.iter().zip(transits) {
        last_revision = commit(
            &store,
            repo.plan_gateway(A, ADDRESS, transit, session)
                .await
                .unwrap(),
        )
        .await
        .revision;
    }
    assert!(matches!(
        repo.plan_gateway(
            A,
            ADDRESS,
            TRANSIT,
            &NodeSession {
                node: "node-one".into(),
                generation: 6
            }
        )
        .await,
        Err(ApiError::AlreadyExists(_))
    ));
    assert!(repo.retirement_paths(A, ADDRESS).await.is_err());
    let retirement = repo.plan_retire(A, ADDRESS).await.unwrap();
    assert_eq!(commit(&store, retirement).await, [block]);
    let restarted = NatRepo::new(store.clone());
    assert_eq!(
        restarted.ownership(ADDRESS).await.unwrap()[&block],
        NatBlockState::Retiring { project: A.into() }
    );
    assert!(matches!(
        restarted.plan_block(A, ADDRESS, NatSpace::Tcp).await,
        Err(ApiError::FailedPrecondition(_))
    ));
    let paths = restarted.retirement_paths(A, ADDRESS).await.unwrap();
    assert_eq!(paths.len(), 2);
    assert!(paths.iter().all(|(_, path)| path.revision > last_revision));
    let dataplane = Arc::new(Mutex::new(Dataplane::default()));
    let mut failing = Writer {
        session: sessions[0].clone(),
        dataplane: dataplane.clone(),
        fail_at: Some(NatStage::Uplink),
    };
    assert!(withdraw_gateway(&mut failing, &paths[0].1).is_err());
    {
        let state = dataplane.lock().unwrap();
        assert!(state.closed && state.routes_gone && state.project_flushed);
        assert!(!state.uplink_flushed && !state.verified);
    }
    drop(failing);
    let check_reserved = async |index: usize| {
        assert!(matches!(
            restarted
                .plan_gateway(B, ROTATED, transits[index], &sessions[index])
                .await,
            Err(ApiError::AlreadyExists(_))
        ));
    };
    check_reserved(0).await;
    let mut resumed = Writer {
        session: sessions[0].clone(),
        dataplane: dataplane.clone(),
        fail_at: None,
    };
    let proof = withdraw_gateway(&mut resumed, &paths[0].1).unwrap();
    let mut other = Writer {
        session: sessions[1].clone(),
        dataplane: Arc::default(),
        fail_at: None,
    };
    let second = withdraw_gateway(&mut other, &paths[1].1).unwrap();
    let mut stale = second.clone();
    stale.session.generation += 1;
    assert!(restarted
        .finish_retirement(std::slice::from_ref(&proof))
        .await
        .is_err());
    assert!(restarted
        .finish_retirement(&[proof.clone(), stale])
        .await
        .is_err());
    let mut incomplete = second.clone();
    incomplete.blocks.clear();
    assert!(restarted
        .finish_retirement(&[proof.clone(), incomplete])
        .await
        .is_err());
    assert!(restarted
        .finish_retirement(&[proof.clone(), proof.clone()])
        .await
        .is_err());
    check_reserved(0).await;
    check_reserved(1).await;

    // Both gateways verified teardown. The controller can crash before
    // committing finalization without releasing either reserved transit.
    let finalizer = NatRepo::new(store.clone());
    check_reserved(0).await;
    finalizer
        .finish_retirement(&[proof.clone(), second.clone()])
        .await
        .unwrap();
    assert_eq!(
        finalizer.ownership(ADDRESS).await.unwrap()[&block],
        NatBlockState::Retired
    );
    let replacement = finalizer
        .plan_gateway(B, ROTATED, TRANSIT, &sessions[0])
        .await
        .unwrap();
    commit(&store, replacement).await;
    finalizer.finish_retirement(&[proof, second]).await.unwrap();
    assert!(dataplane.lock().unwrap().closed);
}

#[tokio::test]
async fn verified_session_adoption_fences_old_plans_and_proofs() {
    let (store, repo) = fixture().await;
    let old = NodeSession {
        node: "node-one".into(),
        generation: 3,
    };
    let current = NodeSession {
        generation: 4,
        ..old.clone()
    };
    let foreign = NodeSession {
        node: "node-two".into(),
        ..current.clone()
    };
    block(&store, &repo, A, ADDRESS, NatSpace::Tcp).await;
    let installed = commit(
        &store,
        repo.plan_gateway(A, ADDRESS, TRANSIT, &old).await.unwrap(),
    )
    .await;
    let old_plan = repo.plan_gateway(A, ADDRESS, TRANSIT, &old).await.unwrap();
    assert!(matches!(
        repo.plan_gateway(A, ADDRESS, TRANSIT, &current).await,
        Err(ApiError::AlreadyExists(_))
    ));
    assert!(repo
        .plan_adopt_gateway(A, ADDRESS, &old, &foreign)
        .await
        .is_err());
    assert!(repo
        .plan_adopt_gateway(A, ADDRESS, &current, &old)
        .await
        .is_err());

    let adopted = commit(
        &store,
        repo.plan_adopt_gateway(A, ADDRESS, &old, &current)
            .await
            .unwrap(),
    )
    .await;
    assert!(adopted.revision > installed.revision);
    assert_eq!(adopted.transit, installed.transit);
    assert_eq!(adopted.blocks, installed.blocks);
    assert!(
        !store
            .txn(old_plan.compares, old_plan.ops, vec![])
            .await
            .unwrap()
            .succeeded
    );
    assert!(matches!(
        repo.plan_gateway(A, ADDRESS, TRANSIT, &old).await,
        Err(ApiError::AlreadyExists(_))
    ));

    commit(&store, repo.plan_retire(A, ADDRESS).await.unwrap()).await;
    let paths = repo.retirement_paths(A, ADDRESS).await.unwrap();
    assert_eq!(paths.len(), 1);
    assert_eq!(paths[0].0, current);
    let mut proof = NatRetirementProof {
        project: A.into(),
        session: old,
        gateway: ADDRESS,
        revision: paths[0].1.revision,
        blocks: adopted.blocks,
    };
    assert!(repo
        .finish_retirement(std::slice::from_ref(&proof))
        .await
        .is_err());
    proof.session = current;
    repo.finish_retirement(&[proof]).await.unwrap();
}

#[tokio::test]
async fn crash_between_retirement_commit_and_journal_withdraws_on_adoption() {
    let (store, repo) = fixture().await;
    let old = NodeSession {
        node: "node-one".into(),
        generation: 1,
    };
    let successor = NodeSession {
        generation: 2,
        ..old.clone()
    };
    block(&store, &repo, A, ADDRESS, NatSpace::Tcp).await;
    let installed = commit(
        &store,
        repo.plan_gateway(A, ADDRESS, TRANSIT, &old).await.unwrap(),
    )
    .await;
    let stale_adoption = repo
        .plan_adopt_gateway(A, ADDRESS, &old, &successor)
        .await
        .unwrap();
    commit(&store, repo.plan_retire(A, ADDRESS).await.unwrap()).await;
    assert!(
        !store
            .txn(stale_adoption.compares, stale_adoption.ops, vec![])
            .await
            .unwrap()
            .succeeded
    );
    let restarted = NatRepo::new(store.clone());
    let request = GatewayRecoveryRequest {
        revision_floor: installed.revision,
        gateway: installed,
        previous: old.clone(),
        target: successor.clone(),
        retiring: false,
    };
    let GatewayRecoveryState::Withdraw {
        gateway,
        original,
        finalized: false,
    } = restarted
        .recover_gateway(request.clone(), &[])
        .await
        .unwrap()
    else {
        panic!("committed retirement was not returned");
    };
    assert_eq!(original, old);
    assert_eq!(
        restarted.retirement_paths(A, ADDRESS).await.unwrap(),
        [(old.clone(), gateway.clone())]
    );
    assert!(matches!(
        restarted
            .plan_gateway(B, ROTATED, TRANSIT, &successor)
            .await,
        Err(ApiError::AlreadyExists(_))
    ));
    let mut proof = NatRetirementProof {
        project: A.into(),
        session: successor,
        gateway: ADDRESS,
        revision: gateway.revision,
        blocks: gateway.blocks.clone(),
    };
    assert!(restarted
        .finish_retirement(std::slice::from_ref(&proof))
        .await
        .is_err());
    proof.session = old.clone();
    restarted.finish_retirement(&[proof]).await.unwrap();
    assert_eq!(
        restarted.recover_gateway(request, &[]).await.unwrap(),
        GatewayRecoveryState::Withdraw {
            gateway,
            original: old,
            finalized: true,
        }
    );
}

#[tokio::test]
async fn recovery_resolves_an_adoption_commit_whose_reply_was_lost() {
    let (store, repo) = fixture().await;
    let old = NodeSession {
        node: "node-one".into(),
        generation: 5,
    };
    let successor = NodeSession {
        generation: 6,
        ..old.clone()
    };
    let next = NodeSession {
        generation: 7,
        ..old.clone()
    };
    let installed = commit(
        &store,
        repo.plan_gateway(A, ADDRESS, TRANSIT, &old).await.unwrap(),
    )
    .await;
    let request = GatewayRecoveryRequest {
        revision_floor: installed.revision,
        gateway: installed.clone(),
        previous: old,
        target: successor.clone(),
        retiring: false,
    };
    let stale_retirement = repo.plan_retire(A, ADDRESS).await.unwrap();
    let active = repo.recover_gateway(request.clone(), &[]).await.unwrap();
    let GatewayRecoveryState::Active(adopted) = &active else {
        panic!("active path did not transfer");
    };
    assert!(adopted.revision > installed.revision);
    assert!(
        !store
            .txn(stale_retirement.compares, stale_retirement.ops, vec![])
            .await
            .unwrap()
            .succeeded
    );
    assert_eq!(
        repo.recover_gateway(request.clone(), &[]).await.unwrap(),
        active
    );
    commit(&store, repo.plan_retire(A, ADDRESS).await.unwrap()).await;
    let extended = GatewayRecoveryRequest {
        target: next,
        ..request
    };
    let decision = repo.recover_gateway(extended, &[]).await.unwrap();
    let GatewayRecoveryState::Withdraw {
        original,
        finalized: false,
        ..
    } = decision
    else {
        panic!("an interrupted adoption was allowed to bypass retirement");
    };
    assert_eq!(original, successor);
}

#[tokio::test]
async fn recovery_rejects_missing_ownership_rollbacks_and_foreign_paths() {
    let (store, repo) = fixture().await;
    let previous = NodeSession {
        node: "node-one".into(),
        generation: 3,
    };
    let target = NodeSession {
        generation: 4,
        ..previous.clone()
    };
    let owned = block(&store, &repo, A, ADDRESS, NatSpace::Tcp).await;
    let foreign = block(&store, &repo, B, ADDRESS, NatSpace::Tcp).await;
    let installed = commit(
        &store,
        repo.plan_gateway(A, ADDRESS, TRANSIT, &previous)
            .await
            .unwrap(),
    )
    .await;
    let request = GatewayRecoveryRequest {
        revision_floor: installed.revision,
        gateway: installed.clone(),
        previous: previous.clone(),
        target,
        retiring: false,
    };

    for invalid in [
        GatewayRecoveryRequest {
            revision_floor: installed.revision + 1,
            ..request.clone()
        },
        GatewayRecoveryRequest {
            retiring: true,
            ..request.clone()
        },
        GatewayRecoveryRequest {
            gateway: GatewaySnapshot {
                blocks: vec![owned, foreign],
                ..installed.clone()
            },
            ..request.clone()
        },
        GatewayRecoveryRequest {
            gateway: GatewaySnapshot {
                transit: Ipv4Addr::new(100, 64, 0, 8),
                ..installed
            },
            ..request.clone()
        },
    ] {
        assert!(repo.recover_gateway(invalid, &[]).await.is_err());
    }
    // A denial must never have consumed the old session's reservation.
    assert!(repo
        .plan_gateway(A, ADDRESS, TRANSIT, &previous)
        .await
        .is_ok());
    assert!(matches!(
        repo.recover_gateway(request, &[]).await.unwrap(),
        GatewayRecoveryState::Active(_)
    ));
}

#[tokio::test]
async fn recovery_cannot_commit_after_its_authority_changes() {
    let (store, repo) = fixture().await;
    let previous = NodeSession {
        node: "node-one".into(),
        generation: 1,
    };
    let target = NodeSession {
        generation: 2,
        ..previous.clone()
    };
    let installed = commit(
        &store,
        repo.plan_gateway(A, ADDRESS, TRANSIT, &previous)
            .await
            .unwrap(),
    )
    .await;
    let request = GatewayRecoveryRequest {
        revision_floor: installed.revision,
        gateway: installed,
        previous: previous.clone(),
        target,
        retiring: false,
    };
    let key = b"/test/recovery-authority".to_vec();
    let revision = store
        .put(key.clone(), b"version-1".to_vec(), None)
        .await
        .unwrap();
    let stale = Compare::ModRevision(key.clone(), revision);
    let live = store
        .put(key.clone(), b"version-2".to_vec(), None)
        .await
        .unwrap();
    assert!(matches!(
        repo.recover_gateway(request.clone(), &[stale]).await,
        Err(ApiError::Aborted(_))
    ));
    assert!(repo
        .plan_gateway(A, ADDRESS, TRANSIT, &previous)
        .await
        .is_ok());
    assert!(matches!(
        repo.recover_gateway(request, &[Compare::ModRevision(key, live)])
            .await
            .unwrap(),
        GatewayRecoveryState::Active(_)
    ));
}
