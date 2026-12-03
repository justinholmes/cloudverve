//! The overlay retirement records shared by project deletion and IPAM.

use super::*;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProjectAllocation {
    pub region: String,
    pub vni: Option<u32>,
    pub revision: u64,
    pub next_mac: u64,
    pub live_attachments: u64,
    pub retired: bool,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct VniReservation {
    pub project: String,
    pub retired: bool,
}

/// The cutover barrier is shared by regional networking and IAM project deletion.
pub const NETWORK_RESTORE_BARRIER: &[u8] = b"/compute/network-restore-barrier";

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct NetworkRestoreBarrier {
    pub region: String,
    pub epoch: uuid::Uuid,
    #[serde(default)]
    pub store_id: uuid::Uuid,
    #[serde(default)]
    pub reopen_store_id: uuid::Uuid,
    pub open: bool,
}

pub async fn network_retirement_fence<S: MetaStore + ?Sized>(store: &S) -> Result<Compare> {
    let key = NETWORK_RESTORE_BARRIER.to_vec();
    let Some(entry) = store.get(&key).await? else {
        return Ok(Compare::Missing(key));
    };
    let barrier: NetworkRestoreBarrier = serde_json::from_slice(&entry.value)?;
    if !barrier.open || barrier.store_id.is_nil() || barrier.store_id != barrier.reopen_store_id {
        return Err(IamError::FailedPrecondition(
            "Network restore gate is closed".into(),
        ));
    }
    Ok(Compare::Value(key, entry.value))
}

pub fn project_allocation_key(project: &str) -> Vec<u8> {
    format!("/compute/projects/{project}/overlay").into_bytes()
}

pub fn vni_key(region: &str, vni: u32) -> Vec<u8> {
    format!("/compute/regions/{region}/vnis/{vni}").into_bytes()
}

pub async fn plan_project_retirement<S: MetaStore + ?Sized>(
    store: &S,
    project: &str,
) -> Result<IamMutation<()>> {
    check_project_id(project)?;
    let key = project_allocation_key(project);
    let mut plan = IamMutation {
        compares: vec![network_retirement_fence(store).await?],
        ops: vec![],
        result: (),
    };
    let Some(entry) = store.get(&key).await? else {
        plan.compares.push(Compare::Missing(key));
        return Ok(plan);
    };
    let mut overlay: ProjectAllocation = serde_json::from_slice(&entry.value)?;
    plan.compares
        .push(Compare::ModRevision(key.clone(), entry.mod_revision));
    if overlay.retired {
        return Ok(plan);
    }
    if overlay.live_attachments != 0 {
        return Err(IamError::FailedPrecondition(
            "Project still has network attachments".into(),
        ));
    }
    if let Some(vni) = overlay.vni {
        let key = vni_key(&overlay.region, vni);
        let entry = store.get(&key).await?.ok_or(IamError::Internal)?;
        let mut reservation: VniReservation = serde_json::from_slice(&entry.value)?;
        if reservation.project != project || reservation.retired {
            return Err(IamError::Internal);
        }
        reservation.retired = true;
        plan.compares
            .push(Compare::ModRevision(key.clone(), entry.mod_revision));
        plan.ops.push(put(key, &reservation)?);
    }
    overlay.retired = true;
    overlay.revision = overlay
        .revision
        .checked_add(1)
        .ok_or_else(|| IamError::ResourceExhausted("Project topology revision exhausted".into()))?;
    plan.ops.push(put(key, &overlay)?);
    for collection in ["networks", "vm-network-intents"] {
        plan.ops.push(Op::DeletePrefix {
            prefix: format!("/compute/projects/{project}/{collection}/").into_bytes(),
        });
    }
    // Keep instance and attachment identity reservations and the retired overlay.
    store.preflight_txn(&plan.compares, &plan.ops, &[])?;
    Ok(plan)
}
