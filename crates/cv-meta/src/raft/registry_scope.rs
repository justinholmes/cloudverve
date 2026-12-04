//! Verify the target and session of a registry mutation on the receiving leader.

use cv_fabric::service::ServiceAuthError::{self, Denied, Unavailable};
use cv_iam::resource::{valid_id, valid_uuid};
use serde::Deserialize;

use crate::{Compare, LeaseId, MetaStore, Op};

use super::{service_identity::ForwardError, Command};

#[derive(Deserialize, PartialEq)]
struct Assignment {
    region: String,
    node_id: String,
    assignment_id: String,
}

#[derive(Deserialize)]
struct Node {
    assignment: Assignment,
    operator: serde_json::Value,
    registration: Option<Registration>,
}

#[derive(Deserialize)]
struct Registration {
    agent: Agent,
    lease: LeaseId,
}

#[derive(Deserialize)]
struct Agent {
    generation: u64,
}

enum Mutation<'a> {
    RegisterOrPublish(&'a [Op]),
    Renew(LeaseId),
}

pub(super) fn lease_owner(region: &str, id: LeaseId) -> Vec<u8> {
    super::service_identity::lease_owner(&format!("registry/{region}"), id)
}

pub(super) struct RegistryFences {
    pub(super) compares: Vec<Compare>,
    pub(super) unbound: bool,
}

pub(super) async fn fences(
    store: &dyn MetaStore,
    region: &str,
    command: &mut Command,
) -> Result<RegistryFences, ForwardError> {
    let (compares, mutation) = match command {
        Command::Txn {
            compares,
            success,
            failure,
        }
        | Command::TimedTxn {
            compares,
            success,
            failure,
            ..
        } if !success.is_empty() && failure.is_empty() => {
            (compares.as_slice(), Mutation::RegisterOrPublish(success))
        }
        Command::LeaseKeepaliveIf { id, compare, .. } => {
            (std::slice::from_ref(compare), Mutation::Renew(*id))
        }
        Command::LeaseGrant { .. } => {
            return Ok(RegistryFences {
                compares: vec![],
                unbound: true,
            });
        }
        Command::LeaseRevoke { id } => {
            let compare = lease_binding(store, region, *id, b"", false).await?;
            return Ok(RegistryFences {
                compares: vec![compare],
                unbound: true,
            });
        }
        _ => return Err(Denied.into()),
    };
    let renewing = matches!(mutation, Mutation::Renew(_));
    let (key, revision) = node_revision(compares)?;
    let node_id = std::str::from_utf8(&key[b"nodes/".len()..]).map_err(|_| Denied)?;
    let entry = store
        .get(key)
        .await
        .map_err(|_| Unavailable)?
        .ok_or(Denied)?;
    if entry.mod_revision != revision || !valid_id(node_id) {
        return Err(Denied.into());
    }
    let node: Node = serde_json::from_slice(&entry.value).map_err(|_| Unavailable)?;
    let assignment = &node.assignment.assignment_id;
    if node.assignment.region != region
        || node.assignment.node_id != node_id
        || !valid_uuid(assignment)
    {
        return Err(Denied.into());
    }
    let retired = format!("node-assignments-retired/{region}/{assignment}").into_bytes();
    let revoked = format!("pki/node-revocations/{region}/{assignment}").into_bytes();
    for marker in [&retired, &revoked] {
        if store.get(marker).await.map_err(|_| Unavailable)?.is_some() {
            return Err(Denied.into());
        }
    }
    let (lease, registering) = match mutation {
        Mutation::RegisterOrPublish(ops) => check_writes(&node, key, ops)?,
        Mutation::Renew(id) if node.registration.is_some_and(|session| session.lease == id) => {
            (id, false)
        }
        Mutation::Renew(_) => return Err(Denied.into()),
    };
    let binding = format!("{node_id}/{assignment}").into_bytes();
    let lease_fence = lease_binding(
        store,
        region,
        lease,
        if registering { b"" } else { &binding },
        renewing,
    )
    .await?;
    if registering {
        let (Command::Txn { success, .. } | Command::TimedTxn { success, .. }) = command else {
            return Err(Denied.into());
        };
        // Claim the lease in the same successful transaction as the node and
        // liveness records. A failed compare leaves the lease unbound.
        success.push(Op::Put {
            key: lease_owner(region, lease),
            value: binding,
            lease: Some(lease),
        });
    }
    Ok(RegistryFences {
        compares: vec![
            Compare::ModRevision(entry.key, revision),
            Compare::Missing(retired),
            Compare::Missing(revoked),
            lease_fence,
        ],
        unbound: registering,
    })
}

async fn lease_binding(
    store: &dyn MetaStore,
    region: &str,
    id: LeaseId,
    expected: &[u8],
    renewing: bool,
) -> Result<Compare, ForwardError> {
    let key = lease_owner(region, id);
    let marker = store
        .get(&key)
        .await
        .map_err(|_| Unavailable)?
        .ok_or(Denied)?;
    if marker.lease != Some(id) {
        return Err(Denied.into());
    }
    if renewing && marker.value.is_empty() {
        return Err(ForwardError::ReRegistrationRequired);
    }
    if marker.value != expected {
        return Err(Denied.into());
    }
    Ok(Compare::ModRevision(key, marker.mod_revision))
}

/// Operator and other metadata clients may write a node's administrative
/// fields. Only Registry can create or replace its session and leased rows.
pub(super) async fn protect_registration(
    store: &dyn MetaStore,
    command: &Command,
) -> Result<Vec<Compare>, ServiceAuthError> {
    let mut writes = Vec::new();
    match command {
        Command::Put { key, value, lease } => {
            writes.push((key.as_slice(), value.as_slice(), *lease))
        }
        Command::Txn {
            success, failure, ..
        }
        | Command::TimedTxn {
            success, failure, ..
        } => {
            writes.extend(success.iter().chain(failure).filter_map(|op| match op {
                Op::Put { key, value, lease } => Some((key.as_slice(), value.as_slice(), *lease)),
                _ => None,
            }));
        }
        _ => return Ok(Vec::new()),
    }
    let mut fences = Vec::new();
    for (key, value, lease) in writes {
        if key.starts_with(b"node-registrations/") {
            return Err(Denied);
        }
        let Some(node_id) = key.strip_prefix(b"nodes/") else {
            continue;
        };
        if lease.is_some() || node_id.contains(&b'/') {
            return Err(Denied);
        }
        #[derive(Deserialize)]
        struct Record {
            assignment: Assignment,
            registration: Option<serde_json::Value>,
        }
        let proposed: Record = serde_json::from_slice(value).map_err(|_| Denied)?;
        if proposed.assignment.node_id.as_bytes() != node_id
            || !valid_id(&proposed.assignment.node_id)
            || !valid_uuid(&proposed.assignment.assignment_id)
        {
            return Err(Denied);
        }
        let old = store.get(key).await.map_err(|_| Unavailable)?;
        if let Some(entry) = old {
            let record: Record = serde_json::from_slice(&entry.value).map_err(|_| Unavailable)?;
            if proposed.assignment != record.assignment
                || proposed.registration != record.registration
            {
                return Err(Denied);
            }
            fences.push(Compare::ModRevision(entry.key, entry.mod_revision));
        } else if proposed.registration.is_some() {
            return Err(Denied);
        } else {
            fences.push(Compare::Missing(key.to_vec()));
        }
    }
    Ok(fences)
}

fn node_revision(compares: &[Compare]) -> Result<(&[u8], u64), ServiceAuthError> {
    let mut revision = None;
    for compare in compares.iter().flat_map(|compare| match compare {
        Compare::All(children) => children.as_slice(),
        compare => std::slice::from_ref(compare),
    }) {
        let Compare::ModRevision(key, value) = compare else {
            continue;
        };
        if key
            .strip_prefix(b"nodes/")
            .is_some_and(|suffix| !suffix.contains(&b'/'))
        {
            let binding = (key.as_slice(), *value);
            if revision.is_some_and(|previous| previous != binding) {
                return Err(Denied);
            }
            revision = Some(binding);
        }
    }
    revision.ok_or(Denied)
}

fn check_writes(node: &Node, key: &[u8], ops: &[Op]) -> Result<(LeaseId, bool), ServiceAuthError> {
    let alive = [key, b"/alive"].concat();
    let inventory = [key, b"/inventory"].concat();
    if let [Op::Put {
        key,
        lease: Some(lease),
        ..
    }] = ops
    {
        if key == &inventory
            && node
                .registration
                .as_ref()
                .is_some_and(|session| session.lease == *lease)
        {
            return Ok((*lease, false));
        }
    }
    let [Op::Put {
        key: target,
        value,
        lease: None,
    }, Op::Put {
        key: alive_key,
        value: alive_value,
        lease: Some(alive_lease),
    }, Op::Put {
        key: inventory_key,
        lease: Some(inventory_lease),
        ..
    }, Op::Put {
        key: result,
        value: result_value,
        lease: None,
    }] = ops
    else {
        return Err(Denied);
    };
    let replacement: Node = serde_json::from_slice(value).map_err(|_| Denied)?;
    let session = replacement.registration.ok_or(Denied)?;
    let previous = node
        .registration
        .as_ref()
        .map_or(0, |session| session.agent.generation);
    let result_prefix = format!(
        "node-registrations/{}/{}/",
        node.assignment.node_id, node.assignment.assignment_id
    );
    let result_id = result
        .strip_prefix(result_prefix.as_bytes())
        .and_then(|id| std::str::from_utf8(id).ok());
    let result: Agent = serde_json::from_slice(result_value).map_err(|_| Denied)?;
    if target == key
        && replacement.assignment == node.assignment
        && replacement.operator == node.operator
        && previous.checked_add(1) == Some(session.agent.generation)
        && result.generation == session.agent.generation
        && result_id.is_some_and(valid_uuid)
        && alive_key == &alive
        && alive_value.as_slice() == session.agent.generation.to_be_bytes()
        && inventory_key == &inventory
        && alive_lease == &session.lease
        && inventory_lease == &session.lease
        && node
            .registration
            .as_ref()
            .is_none_or(|previous| previous.lease != session.lease)
    {
        Ok((session.lease, true))
    } else {
        Err(Denied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ASSIGNMENT: &str = "2711992e-3895-4efa-9fd3-249da628fda8";
    const OTHER: &str = "507fea3b-c604-4556-a6b4-a5bfbed12b91";
    const NODE: &[u8] = b"nodes/node-a";

    fn node(assignment: &str, generation: u64, lease: LeaseId) -> Vec<u8> {
        node_value("node-a", assignment, generation, lease)
    }

    fn node_value(node: &str, assignment: &str, generation: u64, lease: LeaseId) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "assignment": {"region": "region-a", "node_id": node, "assignment_id": assignment},
            "operator": {"zone": "zone-a"},
            "registration": {"agent": {"generation": generation}, "lease": lease}
        }))
        .unwrap()
    }

    fn register(assignment: &str, generation: u64, revision: u64, lease: LeaseId) -> Command {
        register_node("node-a", assignment, generation, revision, lease)
    }

    fn register_node(
        node: &str,
        assignment: &str,
        generation: u64,
        revision: u64,
        lease: LeaseId,
    ) -> Command {
        let key = format!("nodes/{node}").into_bytes();
        Command::Txn {
            compares: vec![Compare::ModRevision(key.clone(), revision)],
            success: vec![
                Op::Put {
                    key,
                    value: node_value(node, assignment, generation, lease),
                    lease: None,
                },
                Op::Put {
                    key: format!("nodes/{node}/alive").into_bytes(),
                    value: generation.to_be_bytes().to_vec(),
                    lease: Some(lease),
                },
                Op::Put {
                    key: format!("nodes/{node}/inventory").into_bytes(),
                    value: vec![],
                    lease: Some(lease),
                },
                Op::Put {
                    key: format!("node-registrations/{node}/{assignment}/{OTHER}").into_bytes(),
                    value: serde_json::to_vec(&serde_json::json!({"generation": generation}))
                        .unwrap(),
                    lease: None,
                },
            ],
            failure: vec![],
        }
    }

    async fn seed_lease(store: &crate::MemStore, binding: &[u8]) -> LeaseId {
        let lease = store.lease_grant(60).await.unwrap();
        store
            .put(
                lease_owner("region-a", lease),
                binding.to_vec(),
                Some(lease),
            )
            .await
            .unwrap();
        lease
    }

    #[tokio::test]
    async fn legacy_renewal_requires_a_fresh_registration_to_bind_the_lease() {
        let store = crate::MemStore::new();
        let legacy = seed_lease(&store, b"").await;
        let legacy_key = lease_owner("region-a", legacy);
        let revision = store
            .put(NODE.to_vec(), node(ASSIGNMENT, 3, legacy), None)
            .await
            .unwrap();
        let mut renew = Command::LeaseKeepaliveIf {
            id: legacy,
            compare: Compare::ModRevision(NODE.to_vec(), revision),
            renewed_at_ms: 0,
        };
        let old_marker = store.get(&legacy_key).await.unwrap();
        assert!(matches!(
            fences(&store, "region-a", &mut renew).await,
            Err(ForwardError::ReRegistrationRequired)
        ));
        assert_eq!(store.get(&legacy_key).await.unwrap(), old_marker);
        assert!(matches!(
            fences(
                &store,
                "region-a",
                &mut register(ASSIGNMENT, 4, revision, legacy)
            )
            .await,
            Err(ForwardError::Authorization(Denied))
        ));

        let fresh = seed_lease(&store, b"").await;
        let mut registration = register(ASSIGNMENT, 4, revision, fresh);
        let checks = fences(&store, "region-a", &mut registration).await.unwrap();
        let Command::Txn { success, .. } = registration else {
            panic!("expected registration")
        };
        let result = store.txn(checks.compares, success, vec![]).await.unwrap();
        assert!(result.succeeded);
        let marker = store
            .get(&lease_owner("region-a", fresh))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(marker.value, format!("node-a/{ASSIGNMENT}").as_bytes());
        assert_eq!(marker.lease, Some(fresh));
        assert_eq!(marker.mod_revision, result.revision);
        assert_eq!(store.get(&legacy_key).await.unwrap(), old_marker);

        let mut renew = Command::LeaseKeepaliveIf {
            id: fresh,
            compare: Compare::ModRevision(NODE.to_vec(), result.revision),
            renewed_at_ms: 0,
        };
        assert!(fences(&store, "region-a", &mut renew).await.is_ok());
    }

    #[tokio::test]
    async fn registration_seals_assignment_and_exact_successor_generation() {
        let store = crate::MemStore::new();
        let revision = store
            .put(NODE.to_vec(), node(ASSIGNMENT, 3, 2), None)
            .await
            .unwrap();
        let lease = seed_lease(&store, b"").await;
        let accepted = fences(
            &store,
            "region-a",
            &mut register(ASSIGNMENT, 4, revision, lease),
        )
        .await
        .unwrap();
        let accepted = accepted.compares;
        assert!(accepted.contains(&Compare::ModRevision(NODE.to_vec(), revision)));
        for mut command in [
            register(OTHER, 4, revision, lease),
            register(ASSIGNMENT, 5, revision, lease),
            register(ASSIGNMENT, 4, revision + 1, lease),
        ] {
            assert_eq!(
                fences(&store, "region-a", &mut command)
                    .await
                    .err()
                    .unwrap(),
                Denied.into()
            );
        }
        store
            .put(NODE.to_vec(), node(OTHER, 1, 3), None)
            .await
            .unwrap();
        assert!(!store.txn(accepted, vec![], vec![]).await.unwrap().succeeded);
    }
    #[tokio::test]
    async fn a_lease_is_bound_once_and_foreign_sessions_cannot_renew_it() {
        let store = crate::MemStore::new();
        let lease = seed_lease(&store, b"").await;
        let revision = store
            .put(NODE.to_vec(), node(ASSIGNMENT, 3, 2), None)
            .await
            .unwrap();
        assert!(matches!(
            protect_registration(&store, &register(ASSIGNMENT, 4, revision, lease)).await,
            Err(Denied)
        ));
        let mut first = register(ASSIGNMENT, 4, revision, lease);
        let first_fence = fences(&store, "region-a", &mut first).await.unwrap();
        let mut duplicate = register(ASSIGNMENT, 4, revision, lease);
        let stale = fences(&store, "region-a", &mut duplicate).await.unwrap();
        let Command::Txn { success, .. } = first else {
            panic!("expected registration")
        };
        assert!(
            store
                .txn(first_fence.compares, success, vec![])
                .await
                .unwrap()
                .succeeded
        );
        assert!(
            !store
                .txn(stale.compares, vec![], vec![])
                .await
                .unwrap()
                .succeeded
        );

        let other = b"nodes/node-b".to_vec();
        let foreign = store
            .put(
                other.clone(),
                node_value("node-b", OTHER, 1, lease + 1),
                None,
            )
            .await
            .unwrap();
        let mut register_again = register_node("node-b", OTHER, 2, foreign, lease);
        assert!(matches!(
            fences(&store, "region-a", &mut register_again).await,
            Err(ForwardError::Authorization(Denied))
        ));

        // A row claiming the lease does not confer authority to renew it.
        let foreign = store
            .put(other.clone(), node_value("node-b", OTHER, 1, lease), None)
            .await
            .unwrap();
        let mut renew = Command::LeaseKeepaliveIf {
            id: lease,
            compare: Compare::ModRevision(other, foreign),
            renewed_at_ms: 0,
        };
        assert!(matches!(
            fences(&store, "region-a", &mut renew).await,
            Err(ForwardError::Authorization(Denied))
        ));
    }
}
