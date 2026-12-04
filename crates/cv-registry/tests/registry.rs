mod common;

use std::{error::Error, io, sync::Arc, time::Duration};

use cv_meta::{ManualClock, MemStore, MetaStore, Op, WatchBatch, WatchEvent, WatchStream};
use cv_node_inventory::MAX_INVENTORY_BYTES;
use cv_registry::{
    AssignmentRevocations, DrainState, NodeAssignment, PkiRevocation, RegistryError, RegistryRepo,
    Role,
};
use futures::{FutureExt, StreamExt};

use common::*;

fn committed_batch(watch: &mut WatchStream) -> WatchBatch {
    watch
        .next()
        .now_or_never()
        .expect("committed watch batch")
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn registration_retries_preserve_operator_fields_and_current_inventory() {
    let store = Arc::new(MemStore::new());
    let repo = RegistryRepo::new(store.clone(), REGION).unwrap();
    let node = assignment();
    let initial = request(0, 1);
    assert!(matches!(
        repo.register(&node, &initial).await,
        Err(RegistryError::NotAdmitted)
    ));
    repo.admit(&node, operator()).await.unwrap();
    let similar_id =
        NodeAssignment::new(REGION, "node-a-extra", uuid::Uuid::from_u128(200)).unwrap();
    repo.admit(&similar_id, operator()).await.unwrap();
    assert!(!repo.get(NODE).await.unwrap().unwrap().alive);
    assert_eq!(repo.register(&node, &initial).await.unwrap(), 1);
    assert_eq!(repo.renew(&node, 1).await.unwrap(), 15);
    let original_alive = store.get(ALIVE_KEY).await.unwrap().unwrap();
    let live = repo.get(NODE).await.unwrap().unwrap();
    assert_eq!(live.record.operator, operator());
    assert_eq!(live.record.agent.unwrap().fields, initial.agent);
    assert!(live.alive);
    assert!(repo
        .get(NODE)
        .await
        .unwrap()
        .unwrap()
        .placement_eligible(Role::Compute));
    assert!(!repo
        .get(NODE)
        .await
        .unwrap()
        .unwrap()
        .placement_eligible(Role::Storage));
    assert!(!repo
        .get(NODE)
        .await
        .unwrap()
        .unwrap()
        .placement_eligible(Role::Control));

    let mut latest = initial.inventory.clone();
    latest.kernel_version = "second".into();
    repo.publish_inventory(&node, 1, &latest).await.unwrap();
    repo.cordon(NODE).await.unwrap();
    repo.drain(NODE).await.unwrap();
    let record_before_retry = store.get(NODE_KEY).await.unwrap().unwrap();
    assert_eq!(repo.register(&node, &initial).await.unwrap(), 1);
    assert_eq!(
        store.get(NODE_KEY).await.unwrap().unwrap(),
        record_before_retry
    );
    assert_eq!(store.get(ALIVE_KEY).await.unwrap().unwrap(), original_alive);

    let mut changed = initial.clone();
    changed.inventory = latest.clone();
    assert!(matches!(
        repo.register(&node, &changed).await,
        Err(RegistryError::RegistrationConflict)
    ));
    let expected_operator = cv_registry::OperatorFields {
        schedulable: false,
        drain: DrainState::Requested,
        ..operator()
    };
    let live = repo.get(NODE).await.unwrap().unwrap();
    assert_eq!(live.record.operator, expected_operator);
    assert_eq!(live.inventory.as_ref(), Some(&latest));
    assert!(!live.placement_eligible(Role::Compute));
    let nodes = repo.list().await.unwrap();
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0], live);
    assert_eq!(nodes[1].record.assignment, similar_id);
    assert!(!nodes[1].alive);

    let mut takeover = request(1, 2);
    takeover.agent.version = "1.2.4".into();
    assert_eq!(repo.register(&node, &takeover).await.unwrap(), 2);
    assert!(matches!(
        repo.register(&node, &request(0, 3)).await,
        Err(RegistryError::StaleGeneration { current: 2 })
    ));
    let updated = repo.get(NODE).await.unwrap().unwrap();
    assert_eq!(updated.record.operator, expected_operator);
    assert_eq!(updated.record.agent.unwrap().fields, takeover.agent);
}

#[tokio::test]
async fn retry_after_takeover_returns_original_result() {
    let store = Arc::new(MemStore::new());
    let node = assignment();
    let repo = RegistryRepo::new(store.clone(), REGION).unwrap();
    let initial = request(0, 1);
    repo.admit(&node, operator()).await.unwrap();
    assert_eq!(repo.register(&node, &initial).await.unwrap(), 1);
    let (results, _) = store.range(b"node-registrations/", 10).await.unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].lease, None);
    assert_eq!(
        results[0].mod_revision,
        store.get(ALIVE_KEY).await.unwrap().unwrap().mod_revision
    );

    let mut takeover = request(1, 2);
    takeover.agent.version = "1.2.4".into();
    takeover.inventory.kernel_version = "latest".into();
    assert_eq!(repo.register(&node, &takeover).await.unwrap(), 2);
    let before_retry = store.range(b"", usize::MAX).await.unwrap();
    let repo = RegistryRepo::new(store.clone(), REGION).unwrap();
    assert_eq!(repo.register(&node, &initial).await.unwrap(), 1);
    let mut conflicting = initial;
    conflicting.expected_generation = 2;
    assert!(matches!(
        repo.register(&node, &conflicting).await,
        Err(RegistryError::RegistrationConflict)
    ));
    assert_eq!(store.range(b"", usize::MAX).await.unwrap(), before_retry);
    let status = repo.get(NODE).await.unwrap().unwrap();
    assert!(status.alive);
    assert_eq!(status.record.agent.unwrap().generation, 2);
    assert_eq!(status.inventory, Some(takeover.inventory));

    let other = NodeAssignment::new(REGION, "node-a-extra", uuid::Uuid::from_u128(200)).unwrap();
    repo.admit(&other, operator()).await.unwrap();
    assert_eq!(repo.register(&other, &request(0, 2)).await.unwrap(), 1);
}

#[tokio::test]
async fn takeover_replaces_both_keys_and_fences_stale_generation() {
    let clock = ManualClock::new();
    let store = Arc::new(MemStore::with_clock(clock.clone()));
    let repo = RegistryRepo::new(store.clone(), REGION)
        .unwrap()
        .with_lease_ttl(5)
        .unwrap();
    let node = assignment();
    let initial = request(0, 1);
    repo.admit(&node, operator()).await.unwrap();
    repo.register(&node, &initial).await.unwrap();
    let alive = store.get(ALIVE_KEY).await.unwrap().unwrap();
    assert_eq!(
        store.get(INVENTORY_KEY).await.unwrap().unwrap().lease,
        alive.lease
    );
    let mut watch = store
        .watch(b"nodes/", alive.mod_revision + 1)
        .await
        .unwrap();

    clock.advance(Duration::from_secs(4));
    let takeover = request(1, 2);
    assert_eq!(repo.register(&node, &takeover).await.unwrap(), 2);
    let batch = committed_batch(&mut watch);
    assert_eq!(batch.events.len(), 3);
    let replacement = store.get(ALIVE_KEY).await.unwrap().unwrap();
    let inventory = store.get(INVENTORY_KEY).await.unwrap().unwrap();
    assert_eq!(
        store.get(NODE_KEY).await.unwrap().unwrap().mod_revision,
        batch.revision
    );
    assert_eq!(replacement.mod_revision, batch.revision);
    assert_eq!(inventory.mod_revision, batch.revision);
    assert_eq!(replacement.create_revision, alive.create_revision);
    assert_eq!(replacement.lease, inventory.lease);
    assert_ne!(replacement.lease, alive.lease);
    assert!(matches!(
        repo.renew(&node, 1).await,
        Err(RegistryError::StaleGeneration { current: 2 })
    ));
    assert!(matches!(
        repo.publish_inventory(&node, 1, &initial.inventory).await,
        Err(RegistryError::StaleGeneration { current: 2 })
    ));

    clock.advance(Duration::from_secs(1));
    assert!(repo.get(NODE).await.unwrap().unwrap().alive);
    assert_eq!(store.range(b"nodes/", 0).await.unwrap().1, batch.revision);
    let mut latest = takeover.inventory.clone();
    latest.kernel_version = "latest".into();
    repo.publish_inventory(&node, 2, &latest).await.unwrap();
    let batch = committed_batch(&mut watch);
    assert_eq!(batch.events.len(), 1);
    assert_eq!(
        store.get(INVENTORY_KEY).await.unwrap().unwrap().lease,
        replacement.lease
    );

    clock.advance(Duration::from_secs(4));
    store.tick();
    let expiry = committed_batch(&mut watch);
    assert_eq!(expiry.revision, batch.revision + 1);
    assert_eq!(
        expiry.events,
        [ALIVE_KEY, INVENTORY_KEY].map(|key| WatchEvent::Delete {
            key: key.to_vec(),
            mod_revision: expiry.revision,
        })
    );
    let dead = repo.get(NODE).await.unwrap().unwrap();
    assert!(!dead.alive);
    assert!(dead.inventory.is_none());
    assert!(!dead.placement_eligible(Role::Compute));
    assert_eq!(dead.record.agent.unwrap().generation, 2);
    assert_eq!(store.get(NODE_KEY).await.unwrap().unwrap().lease, None);
    assert!(matches!(
        repo.renew(&node, 2).await,
        Err(RegistryError::LeaseExpired)
    ));
    assert!(matches!(
        repo.publish_inventory(&node, 2, &latest).await,
        Err(RegistryError::LeaseExpired)
    ));
    assert_eq!(repo.register(&node, &takeover).await.unwrap(), 2);
    assert!(!repo.get(NODE).await.unwrap().unwrap().alive);
    assert_eq!(repo.register(&node, &request(2, 3)).await.unwrap(), 3);
    let live = repo.get(NODE).await.unwrap().unwrap();
    assert!(live.placement_eligible(Role::Compute));
    assert!(store.get(ALIVE_KEY).await.unwrap().unwrap().create_revision > expiry.revision);
}

#[tokio::test]
async fn oversized_inventory_is_rejected_without_changing_the_session() {
    let store = Arc::new(MemStore::new());
    let repo = RegistryRepo::new(store.clone(), REGION).unwrap();
    let node = assignment();
    repo.admit(&node, operator()).await.unwrap();
    repo.register(&node, &request(0, 1)).await.unwrap();
    let mut takeover = request(1, 2);
    takeover.inventory.kernel_version.clear();
    let overhead = takeover.inventory.serialized_size().unwrap();
    takeover.inventory.kernel_version = "x".repeat(MAX_INVENTORY_BYTES - overhead);
    repo.publish_inventory(&node, 1, &takeover.inventory)
        .await
        .unwrap();
    assert_eq!(
        store.get(INVENTORY_KEY).await.unwrap().unwrap().value.len(),
        MAX_INVENTORY_BYTES
    );
    let before = store.range(b"nodes/", usize::MAX).await.unwrap();
    takeover.inventory.kernel_version.push('x');
    assert!(matches!(
        repo.publish_inventory(&node, 1, &takeover.inventory).await,
        Err(RegistryError::Inventory(
            cv_node_inventory::Error::Oversized { .. }
        ))
    ));
    assert!(matches!(
        repo.register(&node, &takeover).await,
        Err(RegistryError::Inventory(
            cv_node_inventory::Error::Oversized { .. }
        ))
    ));
    assert_eq!(store.range(b"nodes/", usize::MAX).await.unwrap(), before);
}

#[tokio::test]
async fn registration_rejects_a_valid_snapshot_that_exceeds_the_command_budget() {
    let store = Arc::new(MemStore::new());
    let repo = RegistryRepo::new(store.clone(), REGION).unwrap();
    let node = assignment();
    repo.admit(&node, operator()).await.unwrap();
    repo.register(&node, &request(0, 1)).await.unwrap();
    let record = store.get(NODE_KEY).await.unwrap().unwrap();
    let lease = store.get(ALIVE_KEY).await.unwrap().unwrap().lease.unwrap();
    let before = store.range(b"", usize::MAX).await.unwrap();
    let mut takeover = request(1, 2);
    let extra = MAX_INVENTORY_BYTES - record.value.len() - 32;
    takeover.agent.version.push_str(&"x".repeat(extra));
    takeover.inventory.kernel_version.clear();
    let overhead = takeover.inventory.serialized_size().unwrap();
    takeover.inventory.kernel_version = "x".repeat(MAX_INVENTORY_BYTES - overhead);
    assert_eq!(
        takeover.inventory.to_json().unwrap().len(),
        MAX_INVENTORY_BYTES
    );
    assert!(matches!(
        repo.register(&node, &takeover).await,
        Err(RegistryError::RegistrationTooLarge { bytes, limit })
            if bytes > limit && limit == store.max_command_bytes()
    ));
    assert_eq!(store.range(b"", usize::MAX).await.unwrap(), before);

    takeover.inventory.kernel_version = "smaller".into();
    assert_eq!(repo.register(&node, &takeover).await.unwrap(), 2);
    assert_eq!(
        store.get(ALIVE_KEY).await.unwrap().unwrap().lease,
        Some(lease + 1)
    );
}

struct UnavailablePki;

impl PkiRevocation for UnavailablePki {
    fn revocation_ops(&self, _: &NodeAssignment) -> Result<Vec<Op>, Box<dyn Error + Send + Sync>> {
        Err(io::Error::other("cannot plan revocation").into())
    }
}

#[tokio::test]
async fn deletion_retires_assignment_and_commits_credential_fence_atomically() {
    let store = Arc::new(MemStore::new());
    let repo = RegistryRepo::new(store.clone(), REGION).unwrap();
    let node = assignment();
    repo.admit(&node, operator()).await.unwrap();
    let initial = request(0, 1);
    repo.register(&node, &initial).await.unwrap();
    let before = store.range(b"", usize::MAX).await.unwrap();
    let unavailable = RegistryRepo::new(store.clone(), REGION)
        .unwrap()
        .with_pki_revocation(Arc::new(UnavailablePki));
    assert!(matches!(
        unavailable.delete(NODE, node.assignment_id()).await,
        Err(RegistryError::PkiRevocation(_))
    ));
    assert_eq!(store.range(b"", usize::MAX).await.unwrap(), before);
    let mut watch = store.watch(b"", before.1 + 1).await.unwrap();
    repo.delete(NODE, node.assignment_id()).await.unwrap();
    let batch = committed_batch(&mut watch);
    assert_eq!(batch.events.len(), 6);
    for key in [NODE_KEY, ALIVE_KEY, INVENTORY_KEY] {
        assert!(batch.events.contains(&WatchEvent::Delete {
            key: key.to_vec(),
            mod_revision: batch.revision
        }));
    }
    let (results, _) = store.range(b"node-registrations/", 10).await.unwrap();
    assert!(results.is_empty());
    assert!(batch.events.iter().any(|event| matches!(event,
        WatchEvent::Delete { key, mod_revision }
        if key.starts_with(b"node-registrations/node-a/") && *mod_revision == batch.revision
    )));
    let fence = store
        .get(format!("pki/node-revocations/{REGION}/{}", node.assignment_id()).as_bytes())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fence.mod_revision, batch.revision);
    assert_eq!(fence.lease, None);
    assert!(AssignmentRevocations::is_revoked(store.as_ref(), &node)
        .await
        .unwrap());
    assert!(repo.get(NODE).await.unwrap().is_none());
    assert!(repo.list().await.unwrap().is_empty());
    let retired = store
        .get(format!("node-assignments-retired/{REGION}/{}", node.assignment_id()).as_bytes())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retired.mod_revision, batch.revision);
    assert_eq!(
        serde_json::from_slice::<NodeAssignment>(&retired.value).unwrap(),
        node
    );
    assert!(repo
        .is_assignment_retired(node.assignment_id())
        .await
        .unwrap());
    assert!(matches!(
        repo.admit(&node, operator()).await,
        Err(RegistryError::Retired)
    ));
    assert!(matches!(
        repo.register(&node, &initial).await,
        Err(RegistryError::Retired)
    ));
    assert!(matches!(
        repo.renew(&node, 1).await,
        Err(RegistryError::Retired)
    ));
    assert!(matches!(
        repo.publish_inventory(&node, 1, &initial.inventory).await,
        Err(RegistryError::Retired)
    ));
    unavailable
        .delete(NODE, node.assignment_id())
        .await
        .unwrap();
    assert_eq!(
        store.range(b"", usize::MAX).await.unwrap().1,
        batch.revision
    );
}

#[tokio::test]
async fn registration_requires_a_canonical_assignment_in_the_registry_region() {
    for bad in [
        "",
        "cloudverve-fabric",
        "123",
        "NODE",
        "node/other",
        "node-",
    ] {
        assert!(matches!(
            NodeAssignment::new(REGION, bad, uuid::Uuid::from_u128(100)),
            Err(RegistryError::InvalidNodeId)
        ));
    }
    let repo = RegistryRepo::new(Arc::new(MemStore::new()), REGION).unwrap();
    let node = assignment();
    repo.admit(&node, operator()).await.unwrap();
    let other_region = NodeAssignment::new("region-b", NODE, uuid::Uuid::from_u128(100)).unwrap();
    assert!(matches!(
        repo.register(&other_region, &request(0, 1)).await,
        Err(RegistryError::WrongRegion)
    ));
    assert!(repo
        .get(NODE)
        .await
        .unwrap()
        .unwrap()
        .record
        .agent
        .is_none());
}

#[tokio::test]
async fn signed_assignment_retirement_fences_only_the_retired_uuid() {
    let store = Arc::new(MemStore::new());
    let repo = RegistryRepo::new(store.clone(), REGION).unwrap();
    let old_id = uuid::Uuid::from_u128(1);
    let new_id = uuid::Uuid::from_u128(2);
    let old = NodeAssignment::new(REGION, NODE, old_id).unwrap();
    let new = NodeAssignment::new(REGION, NODE, new_id).unwrap();
    let initial = request(0, 1);
    repo.admit(&old, operator()).await.unwrap();
    assert_eq!(repo.register(&old, &initial).await.unwrap(), 1);
    repo.delete(NODE, old_id).await.unwrap();
    assert!(repo.is_assignment_retired(old_id).await.unwrap());
    let other_region = RegistryRepo::new(store, "region-b").unwrap();
    assert!(!other_region.is_assignment_retired(old_id).await.unwrap());
    assert!(!repo.is_assignment_retired(new_id).await.unwrap());
    repo.admit(&new, operator()).await.unwrap();
    assert_eq!(repo.register(&new, &initial).await.unwrap(), 1);
    assert!(matches!(
        repo.register(&old, &initial).await,
        Err(RegistryError::Retired)
    ));
    assert!(matches!(
        repo.renew(&old, 1).await,
        Err(RegistryError::Retired)
    ));
    assert!(matches!(
        repo.publish_inventory(&old, 1, &initial.inventory).await,
        Err(RegistryError::Retired)
    ));
    assert_eq!(repo.renew(&new, 1).await.unwrap(), 15);
}

#[tokio::test]
async fn registered_node_fences_recovery_on_cordoned_nodes() {
    let clock = ManualClock::new();
    let store = Arc::new(MemStore::with_clock(clock.clone()));
    let repo = RegistryRepo::new(store.clone(), REGION).unwrap();
    let node = assignment();
    repo.admit(&node, operator()).await.unwrap();
    assert!(repo.registered_node(NODE).await.unwrap().is_none());
    let initial = request(0, 1);
    repo.register(&node, &initial).await.unwrap();
    repo.cordon(NODE).await.unwrap();
    repo.drain(NODE).await.unwrap();
    assert!(repo
        .placement_snapshot(&operator().zone)
        .await
        .unwrap()
        .is_empty());
    let current = repo.registered_node(NODE).await.unwrap().unwrap();
    assert_eq!(current.compares.len(), 3);
    assert!(
        store
            .txn(current.compares.clone(), vec![], vec![])
            .await
            .unwrap()
            .succeeded
    );
    let mut replacement = request(1, 2);
    replacement.inventory.boot_id = Some(uuid::Uuid::from_u128(42));
    repo.register(&node, &replacement).await.unwrap();
    assert!(
        !store
            .txn(current.compares, vec![], vec![])
            .await
            .unwrap()
            .succeeded
    );
    let current = repo.registered_node(NODE).await.unwrap().unwrap();
    assert_eq!(
        current.status.inventory.unwrap().boot_id,
        replacement.inventory.boot_id
    );
    clock.advance(Duration::from_secs(16));
    assert!(repo.registered_node(NODE).await.unwrap().is_none());
    assert!(
        !store
            .txn(current.compares, vec![], vec![])
            .await
            .unwrap()
            .succeeded
    );
}

#[tokio::test]
async fn compute_readiness_requires_admitted_endpoint_and_current_inventory() {
    let clock = ManualClock::new();
    let store = Arc::new(MemStore::with_clock(clock.clone()));
    let repo = RegistryRepo::new(store.clone(), REGION).unwrap();
    let assignment = assignment();
    repo.admit(&assignment, operator()).await.unwrap();
    let mut report = request(0, 1);
    report.inventory.network.as_mut().unwrap().endpoint = "192.0.2.99".parse().unwrap();
    repo.register(&assignment, &report).await.unwrap();
    assert!(repo
        .get(NODE)
        .await
        .unwrap()
        .unwrap()
        .network_endpoint()
        .is_none());
    let mut inventory = request(0, 1).inventory;
    let readiness = inventory.network.as_mut().unwrap();
    readiness.min_usable_underlay_mtu = 1499;
    repo.publish_inventory(&assignment, 1, &inventory)
        .await
        .unwrap();
    assert!(!repo
        .get(NODE)
        .await
        .unwrap()
        .unwrap()
        .placement_eligible(Role::Compute));
    let mut inventory = request(0, 1).inventory;
    inventory.network.as_mut().unwrap().ready = false;
    repo.publish_inventory(&assignment, 1, &inventory)
        .await
        .unwrap();
    assert!(repo
        .get(NODE)
        .await
        .unwrap()
        .unwrap()
        .network_endpoint()
        .is_none());

    repo.publish_inventory(&assignment, 1, &request(0, 1).inventory)
        .await
        .unwrap();
    let live = repo.get(NODE).await.unwrap().unwrap();
    assert_eq!(live.network_endpoint(), Some(&underlay()));
    assert!(live.placement_eligible(Role::Compute));
    assert!(repo.session_compares(NODE, 2, Role::Compute).await.is_err());
    assert!(repo.session_compares(NODE, 1, Role::Control).await.is_err());
    let compares = repo.session_compares(NODE, 1, Role::Compute).await.unwrap();
    repo.set_roles(NODE, vec![Role::Storage]).await.unwrap();
    assert!(!store.txn(compares, vec![], vec![]).await.unwrap().succeeded);
    repo.set_roles(NODE, vec![Role::Compute]).await.unwrap();
    clock.advance(Duration::from_secs(16));
    assert!(!repo
        .get(NODE)
        .await
        .unwrap()
        .unwrap()
        .placement_eligible(Role::Compute));
    assert!(repo.session_compares(NODE, 1, Role::Compute).await.is_err());
}
