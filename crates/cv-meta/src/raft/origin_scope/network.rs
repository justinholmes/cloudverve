use cv_iam::repo::network_retirement::{
    network_retirement_fence, plan_project_retirement, project_allocation_key, vni_key,
    ProjectAllocation, VniReservation, NETWORK_RESTORE_BARRIER,
};
use serde::de::DeserializeOwned;
use serde::Deserialize;

use super::{op_key, Action, Record, Scope};
use crate::{Compare, Op};
use cv_fabric::service::ServiceAuthError::{self, Denied, Unavailable};
use cv_iam::{resource::valid_uuid, ResourceKind, ResourceName};

pub(super) struct Effects<'a> {
    pub(super) ops: Vec<&'a Op>,
    pub(super) compares: Vec<Vec<u8>>,
    withdrawals: Vec<String>,
}

impl Effects<'_> {
    pub(super) fn allows_compare(&self, compare: &Compare) -> bool {
        match compare {
            Compare::Missing(key) => self.compares.contains(key),
            Compare::ModRevision(key, _) => {
                self.compares.contains(key)
                    || std::str::from_utf8(key).is_ok_and(|key| {
                        self.withdrawals.iter().any(|prefix| {
                            key.strip_prefix(prefix)
                                .and_then(|suffix| suffix.split_once('/'))
                                .is_some_and(|(id, generation)| {
                                    valid_uuid(id) && generation.parse::<u64>().is_ok()
                                })
                        })
                    })
            }
            _ => false,
        }
    }
}

pub(super) async fn effects<'a>(
    scope: &mut Scope<'_>,
    branch: &'a [Op],
    region: &str,
) -> Result<Effects<'a>, ServiceAuthError> {
    let mut effects = Effects {
        ops: Vec::new(),
        compares: Vec::new(),
        withdrawals: Vec::new(),
    };
    for op in branch {
        let Ok(key) = std::str::from_utf8(op_key(op)) else {
            continue;
        };
        if let (Op::Delete { .. }, Some(project)) = (op, key.strip_prefix("/iam/projects/")) {
            let name = format!("projects/{project}");
            let name = ResourceName::parse(&name).map_err(|_| Denied)?;
            if name.kind() != ResourceKind::Project
                || !scope.has(name, "projects:projects", &["delete"])
            {
                continue;
            }
            let plan = plan_project_retirement(scope.store, project)
                .await
                .map_err(|error| match error {
                    cv_iam::IamError::FailedPrecondition(_) => Denied,
                    _ => Unavailable,
                })?;
            for expected in &plan.ops {
                effects
                    .ops
                    .push(branch.iter().find(|op| *op == expected).ok_or(Denied)?);
            }
            for compare in plan.compares {
                if compare_key(&compare) != Some(NETWORK_RESTORE_BARRIER) {
                    effects
                        .compares
                        .extend(compare_key(&compare).map(<[u8]>::to_vec));
                }
                if !scope.compares.contains(&compare) {
                    scope.compares.push(compare);
                }
            }
            continue;
        }

        let Some(name) = key
            .strip_prefix("/compute/")
            .and_then(|name| ResourceName::parse(name).ok())
        else {
            continue;
        };
        let family = match name.kind() {
            ResourceKind::Network => "compute:networks",
            ResourceKind::Firewall => "compute:firewalls",
            _ => continue,
        };
        let action = match op {
            Op::Put {
                value, lease: None, ..
            } => {
                let proposed: serde_json::Value = decode(value)?;
                if proposed["name"].as_str() != Some(name.as_str()) {
                    return Err(Denied);
                }
                if let Some(current) = scope.read_fenced(op_key(op)).await? {
                    if name.kind() == ResourceKind::Network {
                        let current: serde_json::Value = decode(&current.value)?;
                        if proposed["cidr"] != current["cidr"]
                            || proposed["gateway"] != current["gateway"]
                        {
                            return Err(Denied);
                        }
                    }
                    Action::Update
                } else {
                    Action::Create
                }
            }
            Op::Delete { .. } => Action::Delete,
            _ => return Err(Denied),
        };
        if !scope.record_action(Record { name, family }, action) {
            return Err(Denied);
        }
        let project = name.project().ok_or(Denied)?;
        let overlay = project_allocation_key(project);
        effects.compares.extend([
            overlay.clone(),
            format!("/compute/regions/{region}/network-restore").into_bytes(),
        ]);
        let barrier = network_retirement_fence(scope.store)
            .await
            .map_err(|error| match error {
                cv_iam::IamError::FailedPrecondition(_) => Denied,
                _ => Unavailable,
            })?;
        if !scope.compares.contains(&barrier) {
            scope.compares.push(barrier);
        }

        if name.kind() == ResourceKind::Network {
            allocation(
                scope,
                branch,
                &mut effects,
                &overlay,
                project,
                region,
                action,
            )
            .await?;
        } else {
            firewall(scope, branch, &mut effects, project, name.as_str()).await?;
        }
        audit(scope, branch, &mut effects, name, family, action).await?;
    }
    Ok(effects)
}

async fn allocation<'a>(
    scope: &mut Scope<'_>,
    branch: &'a [Op],
    effects: &mut Effects<'a>,
    overlay: &[u8],
    project: &str,
    region: &str,
    action: Action,
) -> Result<(), ServiceAuthError> {
    let (op, value) = proposed(branch, overlay).ok_or(Denied)?;
    let next: ProjectAllocation = decode(value)?;
    let current: ProjectAllocation = scope
        .read_fenced(overlay)
        .await?
        .map(|entry| decode(&entry.value))
        .transpose()?
        .unwrap_or_else(|| ProjectAllocation {
            region: region.into(),
            vni: None,
            revision: 0,
            next_mac: 1,
            live_attachments: 0,
            retired: false,
        });
    if next.region != region
        || next.region != current.region
        || next.retired
        || current.retired
        || current.revision.checked_add(1) != Some(next.revision)
        || next.next_mac != current.next_mac
        || next.live_attachments != current.live_attachments
    {
        return Err(Denied);
    }
    if next.vni != current.vni {
        let vni = next
            .vni
            .filter(|vni| (1..=0x00ff_ffff).contains(vni))
            .ok_or(Denied)?;
        if current.vni.is_some() || !matches!(action, Action::Create) {
            return Err(Denied);
        }
        let counter = format!("/compute/regions/{region}/next-vni").into_bytes();
        let reservation = vni_key(region, vni);
        let current_vni: u32 = scope
            .read_fenced(&counter)
            .await?
            .map(|entry| decode(&entry.value))
            .transpose()?
            .unwrap_or(1);
        let (counter_op, value) = proposed(branch, &counter).ok_or(Denied)?;
        let (reservation_op, reservation_value) = proposed(branch, &reservation).ok_or(Denied)?;
        let owner: VniReservation = decode(reservation_value)?;
        if vni != current_vni
            || decode::<u32>(value)? != vni + 1
            || owner.project != project
            || owner.retired
            || scope.read_fenced(&reservation).await?.is_some()
        {
            return Err(Denied);
        }
        effects.ops.extend([counter_op, reservation_op]);
        effects.compares.extend([counter, reservation]);
    }
    effects.ops.push(op);
    Ok(())
}

#[derive(Deserialize)]
struct Policy {
    generation: u64,
    rollout: Option<Rollout>,
}

#[derive(Deserialize)]
struct Rollout {
    operation: String,
    nodes: std::collections::BTreeMap<String, Obligation>,
}

#[derive(Deserialize)]
struct Obligation {
    rejection: Option<serde_json::Value>,
}

async fn firewall<'a>(
    scope: &mut Scope<'_>,
    branch: &'a [Op],
    effects: &mut Effects<'a>,
    project: &str,
    target: &str,
) -> Result<(), ServiceAuthError> {
    let policy = format!("/compute/projects/{project}/firewall-state/desired").into_bytes();
    let (op, value) = proposed(branch, &policy).ok_or(Denied)?;
    let next: Policy = decode(value)?;
    let rollout = next.rollout.ok_or(Denied)?;
    let operation = ResourceName::parse(&rollout.operation).map_err(|_| Denied)?;
    if operation.kind() != ResourceKind::Operation || operation.project() != Some(project) {
        return Err(Denied);
    }
    let operation_key = format!("/api/operations/{}", operation.as_str());
    let (_, value) = proposed(branch, operation_key.as_bytes()).ok_or(Denied)?;
    let new_operation: serde_json::Value = decode(value)?;
    if new_operation["target"].as_str() != Some(target)
        || new_operation["state"].as_str() != Some("pending")
        || new_operation["metadata"]["generation"].as_u64() != Some(next.generation)
    {
        return Err(Denied);
    }
    let current: Option<Policy> = scope
        .read_fenced(&policy)
        .await?
        .map(|entry| decode(&entry.value))
        .transpose()?;
    if current
        .as_ref()
        .map_or(0, |current| current.generation)
        .checked_add(1)
        != Some(next.generation)
    {
        return Err(Denied);
    }
    if let Some(old) = current.and_then(|current| current.rollout) {
        if !old.nodes.values().any(|node| node.rejection.is_some()) {
            return Err(Denied);
        }
        let old_key = format!("/api/operations/{}", old.operation).into_bytes();
        let (old_op, replacement) = proposed(branch, &old_key).ok_or(Denied)?;
        let current = scope.read_fenced(&old_key).await?.ok_or(Denied)?;
        let previous: serde_json::Value = decode(&current.value)?;
        let replacement: serde_json::Value = decode(replacement)?;
        if previous["state"].as_str() == Some("done")
            || replacement["state"].as_str() != Some("done")
            || !replacement["error"].is_object()
            || !replacement["response"].is_null()
            || !same_operation(previous, replacement)
        {
            return Err(Denied);
        }
        effects.ops.push(old_op);
        effects.compares.push(old_key);
    }
    effects.ops.push(op);
    effects.compares.push(policy);
    effects
        .withdrawals
        .push(format!("/compute/projects/{project}/withdrawals/"));
    Ok(())
}

fn same_operation(mut previous: serde_json::Value, mut replacement: serde_json::Value) -> bool {
    let (Some(previous), Some(replacement)) =
        (previous.as_object_mut(), replacement.as_object_mut())
    else {
        return false;
    };
    for field in ["state", "error", "metadata", "expires_at_ms"] {
        previous.remove(field);
        replacement.remove(field);
    }
    previous == replacement
}

async fn audit<'a>(
    scope: &mut Scope<'_>,
    branch: &'a [Op],
    effects: &mut Effects<'a>,
    target: ResourceName<'_>,
    family: &str,
    action: Action,
) -> Result<(), ServiceAuthError> {
    let project = target.project().ok_or(Denied)?;
    let prefix = format!("/compute/projects/{project}/network-audit/");
    let verb = match action {
        Action::Create => "create",
        Action::Update => "update",
        Action::Delete => "delete",
        _ => return Err(Denied),
    };
    let permission = format!("{family}.{verb}");
    for op in branch {
        let Op::Put {
            key,
            value,
            lease: None,
        } = op
        else {
            continue;
        };
        let Some(id) = std::str::from_utf8(key)
            .ok()
            .and_then(|key| key.strip_prefix(&prefix))
        else {
            continue;
        };
        let record: serde_json::Value = decode(value)?;
        if valid_uuid(id)
            && record["target"].as_str() == Some(target.as_str())
            && record["caller"].as_str() == Some(scope.principal)
            && [record["action"].as_str(), record["permission"].as_str()]
                .contains(&Some(permission.as_str()))
        {
            if scope.read_fenced(key).await?.is_some() {
                return Err(Denied);
            }
            effects.ops.push(op);
        }
    }
    Ok(())
}

fn proposed<'a>(branch: &'a [Op], key: &[u8]) -> Option<(&'a Op, &'a [u8])> {
    branch.iter().find_map(|op| match op {
        Op::Put {
            key: actual,
            value,
            lease: None,
        } if actual == key => Some((op, value.as_slice())),
        _ => None,
    })
}

fn decode<T: DeserializeOwned>(value: &[u8]) -> Result<T, ServiceAuthError> {
    serde_json::from_slice(value).map_err(|_| Denied)
}

fn compare_key(compare: &Compare) -> Option<&[u8]> {
    match compare {
        Compare::Missing(key) | Compare::ModRevision(key, _) | Compare::Value(key, _) => Some(key),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use cv_iam::{ForwardGrant, Principal, Provenance};
    use cv_token::RequestOrigin;
    use serde_json::{json, Value};

    use super::*;

    fn put(key: impl Into<Vec<u8>>, value: Value) -> Op {
        Op::Put {
            key: key.into(),
            value: serde_json::to_vec(&value).unwrap(),
            lease: None,
        }
    }

    #[tokio::test]
    async fn forwarded_network_creation_only_reserves_its_project_vni() {
        let store = crate::MemStore::new();
        let principal = Principal::new(
            "user:network-editor@example.internal".parse().unwrap(),
            vec![],
            Provenance::Native,
        )
        .unwrap();
        let origin = RequestOrigin {
            grants: vec![ForwardGrant {
                resource: "projects/tenant-one".into(),
                permissions: vec!["compute:networks.create".into()],
                direct_role: None,
                iam_epoch: Compare::Missing(b"/iam/epoch".to_vec()),
            }],
            services: vec![],
            groups: vec![],
            federated_issuer: None,
        };
        let name = "projects/tenant-one/networks/app";
        let reservation = vni_key("region-one", 1);
        let mut ops = vec![
            put(format!("/compute/{name}"), json!({"name": name})),
            put(
                project_allocation_key("tenant-one"),
                json!({
                    "region": "region-one", "vni": 1, "revision": 1,
                    "next_mac": 1, "live_attachments": 0, "retired": false
                }),
            ),
            put("/compute/regions/region-one/next-vni", json!(2)),
            put(
                reservation.clone(),
                json!({"project": "tenant-one", "retired": false}),
            ),
        ];
        let authorize = |success| super::super::Command::Txn {
            compares: vec![Compare::Missing(reservation.clone())],
            success,
            failure: vec![],
        };
        let mut compares = vec![];
        super::super::authorize(
            &store,
            &origin,
            &principal,
            &authorize(ops.clone()),
            &mut compares,
            "region-one",
        )
        .await
        .unwrap();
        assert!(compares.contains(&Compare::Missing(reservation.clone())));

        ops[3] = put(
            reservation.clone(),
            json!({"project": "tenant-two", "retired": false}),
        );
        assert_eq!(
            super::super::authorize(
                &store,
                &origin,
                &principal,
                &authorize(ops),
                &mut vec![],
                "region-one",
            )
            .await,
            Err(Denied),
        );
    }
}
