//! Authoritative NAT ownership and gateway withdrawal obligations.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    sync::Arc,
};

use cv_api::{ApiError, MutationPlan};
use cv_iam::IamRepo;
use cv_meta::{Compare, KeyValue, MetaStore, Op};
use cv_net::{
    gateway::{GatewayRecoveryRequest, GatewayRecoveryState},
    model::{GatewaySnapshot, NatBlock, NatRetirementProof, NatSpace, NodeSession},
    nat::{canonical_blocks, unicast, NatBlockState, NAT_BLOCK_COUNT},
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use super::ipam::{changed, corrupt, exhausted, invalid, project_id};

pub struct NatRepo<S: MetaStore + ?Sized> {
    store: Arc<S>,
}

#[derive(Default, Deserialize, Serialize)]
struct Ledger {
    spaces: BTreeMap<NatSpace, BTreeMap<u16, NatBlockState>>,
}

#[derive(Clone, Copy, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Phase {
    #[default]
    Active,
    Retiring,
    Retired,
}

#[derive(Default, Deserialize, Serialize)]
struct Assignment {
    revision: u64,
    phase: Phase,
    paths: Vec<Path>,
    retired_blocks: Vec<NatBlock>,
}

#[derive(Clone, Deserialize, Serialize)]
struct Path {
    session: NodeSession,
    transit: Ipv4Addr,
    #[serde(default)]
    prior_generations: BTreeSet<u64>,
}

impl Path {
    fn adopt(&mut self, target: &NodeSession) {
        self.prior_generations.insert(self.session.generation);
        self.session = target.clone();
    }
}

#[derive(Debug, Deserialize, Serialize, Eq, PartialEq)]
struct TransitOwner {
    gateway: Ipv4Addr,
    project: String,
    session: NodeSession,
}

impl<S: MetaStore + ?Sized> NatRepo<S> {
    pub fn new(store: Arc<S>) -> Self {
        Self { store }
    }

    /// Reserve an additional block. Only a missing entry is free, even after
    /// restarting the controller or bringing a previously used address back.
    pub async fn plan_block(
        &self,
        project: &str,
        gateway: Ipv4Addr,
        space: NatSpace,
    ) -> Result<MutationPlan<NatBlock>, ApiError> {
        validate(project, gateway)?;
        let owner = self.live_project(project).await?;
        let (assignment, assignment_fence) = self.assignment(project, gateway).await?;
        assignment.require_active()?;
        let (mut ledger, ledger_fence) = self.ledger(gateway).await?;
        let blocks = ledger.spaces.entry(space).or_default();
        let index = (0..NAT_BLOCK_COUNT)
            .filter(|index| !blocks.contains_key(index))
            .min_by_key(|&index| {
                let adjacent = [index.checked_sub(1), index.checked_add(1)];
                !adjacent.into_iter().flatten().any(|neighbor| {
                    matches!(blocks.get(&neighbor), Some(NatBlockState::Owned { project: p }) if p == project)
                })
            })
            .ok_or_else(|| exhausted("No free NAT blocks for this gateway and protocol"))?;
        blocks.insert(
            index,
            NatBlockState::Owned {
                project: project.into(),
            },
        );
        self.plan(
            vec![owner, assignment_fence, ledger_fence],
            vec![put(ledger_key(gateway), &ledger)?],
            NatBlock {
                gateway,
                space,
                index,
            },
        )
    }

    /// Reserve a local transit path and snapshot the committed blocks. The
    /// resulting intent may be sent to its target only after the plan commits.
    /// Replacement sessions may reserve a distinct transit. Older paths
    /// remain recorded until verified withdrawal releases their reservations.
    pub async fn plan_gateway(
        &self,
        project: &str,
        gateway: Ipv4Addr,
        transit: Ipv4Addr,
        session: &NodeSession,
    ) -> Result<MutationPlan<GatewaySnapshot>, ApiError> {
        validate(project, gateway)?;
        if !unicast(transit) || transit == gateway || !valid_session(session) {
            return Err(invalid("Invalid NAT transit or target session"));
        }
        let owner = self.live_project(project).await?;
        let (mut assignment, assignment_fence) = self.assignment(project, gateway).await?;
        assignment.require_active()?;
        let (ledger, ledger_fence) = self.ledger(gateway).await?;
        let blocks = ledger.blocks(project, gateway, Phase::Active);
        let mut ops = Vec::new();
        let mut compares = vec![owner, assignment_fence, ledger_fence];
        let transit_key = transit_key(&session.node, transit);
        let entry = self.store.get(&transit_key).await?;
        let transit_owner = TransitOwner {
            gateway,
            project: project.into(),
            session: session.clone(),
        };
        compares.push(fence(&transit_key, entry.as_ref()));
        if let Some(path) = assignment
            .paths
            .iter()
            .find(|path| path.session == *session)
        {
            if path.transit != transit {
                return Err(precondition(
                    "Existing NAT path requires verified withdrawal",
                ));
            }
            if entry.as_ref().map(decode).transpose()? != Some(transit_owner) {
                return Err(corrupt());
            }
        } else {
            if entry.is_some() {
                return Err(ApiError::AlreadyExists(
                    "NAT transit address is reserved".into(),
                ));
            }
            ops.push(put(transit_key, &transit_owner)?);
            assignment.paths.push(Path {
                session: session.clone(),
                transit,
                prior_generations: BTreeSet::new(),
            });
        }
        assignment.advance()?;
        ops.push(put(assignment_key(project, gateway), &assignment)?);
        self.plan(
            compares,
            ops,
            GatewaySnapshot {
                project: project.into(),
                transit,
                uplink: gateway,
                blocks,
                revision: assignment.revision,
            },
        )
    }

    /// Transfer the reservation for the same physical path after the
    /// authenticated current session verifies and adopts its local journal.
    /// The caller must verify that both sessions identify the same assignment.
    pub async fn plan_adopt_gateway(
        &self,
        project: &str,
        gateway: Ipv4Addr,
        previous: &NodeSession,
        current: &NodeSession,
    ) -> Result<MutationPlan<GatewaySnapshot>, ApiError> {
        validate(project, gateway)?;
        if !valid_session(previous)
            || !valid_session(current)
            || previous.node != current.node
            || previous.generation >= current.generation
        {
            return Err(invalid("Invalid NAT session adoption"));
        }
        let owner = self.live_project(project).await?;
        let (mut assignment, assignment_fence) = self.assignment(project, gateway).await?;
        assignment.require_active()?;
        let (ledger, ledger_fence) = self.ledger(gateway).await?;
        if assignment.paths.iter().any(|path| path.session == *current) {
            return Err(precondition("NAT target session already has a path"));
        }
        let path = assignment
            .paths
            .iter_mut()
            .find(|path| path.session == *previous)
            .ok_or_else(|| precondition("Previous NAT session does not own a path"))?;
        let transit = path.transit;
        let key = transit_key(&previous.node, transit);
        let entry = self.store.get(&key).await?.ok_or_else(corrupt)?;
        let mut transit_owner: TransitOwner = decode(&entry)?;
        if transit_owner.session != *previous
            || transit_owner.project != project
            || transit_owner.gateway != gateway
        {
            return Err(corrupt());
        }
        path.adopt(current);
        transit_owner.session = current.clone();
        assignment.advance()?;
        self.plan(
            vec![
                owner,
                assignment_fence,
                ledger_fence,
                fence(&key, Some(&entry)),
            ],
            vec![
                put(key, &transit_owner)?,
                put(assignment_key(project, gateway), &assignment)?,
            ],
            GatewaySnapshot {
                project: project.into(),
                transit,
                uplink: gateway,
                blocks: ledger.blocks(project, gateway, Phase::Active),
                revision: assignment.revision,
            },
        )
    }

    /// Resolve restart against the committed ledger. The authenticated caller
    /// verifies the current registry session and stable physical assignment.
    /// Its authorization and assignment fences are checked at commit. Active
    /// session transfer and retirement contend on the same revision.
    pub async fn recover_gateway(
        &self,
        request: GatewayRecoveryRequest,
        authorization: &[Compare],
    ) -> Result<GatewayRecoveryState, ApiError> {
        let GatewayRecoveryRequest {
            gateway: local,
            revision_floor,
            previous,
            target,
            retiring,
        } = request;
        let project = &local.project;
        let gateway = local.uplink;
        validate(project, gateway)?;
        if !valid_session(&previous)
            || !valid_session(&target)
            || previous.node != target.node
            || previous.generation > target.generation
            || !unicast(local.transit)
            || local.transit == gateway
            || local.revision == 0
        {
            return Err(invalid("Invalid NAT recovery scope"));
        }
        let installed = canonical_blocks(gateway, &local.blocks)
            .ok_or_else(|| invalid("Invalid NAT recovery blocks"))?;
        let unavailable = || precondition("NAT recovery does not match committed ownership");
        for _ in 0..8 {
            let (mut assignment, assignment_fence) = self.assignment(project, gateway).await?;
            let (ledger, ledger_fence) = self.ledger(gateway).await?;
            let mut compares = authorization.to_vec();
            compares.extend([assignment_fence, ledger_fence]);
            let mut ops = vec![];
            let result = async {
                let path = assignment
                    .paths
                    .iter_mut()
                    .find(|path| {
                        path.transit == local.transit
                            && path.session.node == target.node
                            && (path.session == previous
                                || path.prior_generations.contains(&previous.generation))
                            && path.session.generation <= target.generation
                    })
                    .ok_or_else(unavailable)?;
                let phase = assignment.phase;
                let blocks = if phase == Phase::Active {
                    ledger.blocks(project, gateway, Phase::Active)
                } else {
                    assignment.retired_blocks.clone()
                };
                let committed = canonical_blocks(gateway, &blocks).ok_or_else(corrupt)?;
                if assignment.revision < revision_floor.max(local.revision)
                    || !installed.is_subset(&committed)
                {
                    return Err(unavailable());
                }
                if phase == Phase::Retired {
                    // A finalized path's transit reservation can already belong
                    // to someone else. Never inspect or mutate it for replay.
                    if blocks.iter().any(|block| {
                        ledger
                            .spaces
                            .get(&block.space)
                            .and_then(|entries| entries.get(&block.index))
                            != Some(&NatBlockState::Retired)
                    }) {
                        return Err(corrupt());
                    }
                } else {
                    let key = transit_key(&target.node, path.transit);
                    let entry = self.store.get(&key).await?;
                    compares.push(fence(&key, entry.as_ref()));
                    let mut owner: TransitOwner = entry
                        .as_ref()
                        .map(decode)
                        .transpose()?
                        .ok_or_else(unavailable)?;
                    if owner.gateway != gateway
                        || owner.project != *project
                        || owner.session != path.session
                    {
                        return Err(unavailable());
                    }
                    if phase == Phase::Active {
                        if retiring {
                            return Err(unavailable());
                        }
                        compares.push(self.live_project(project).await?);
                        if path.session != target {
                            path.adopt(&target);
                            owner.session = target.clone();
                            ops.push(put(key, &owner)?);
                        }
                    } else if blocks != ledger.blocks(project, gateway, Phase::Retiring)
                        || !ledger.blocks(project, gateway, Phase::Active).is_empty()
                    {
                        return Err(corrupt());
                    }
                }
                let original = path.session.clone();
                if !ops.is_empty() {
                    if assignment
                        .paths
                        .iter()
                        .filter(|path| path.session == target)
                        .count()
                        != 1
                    {
                        return Err(unavailable());
                    }
                    assignment.advance()?;
                    ops.push(put(assignment_key(project, gateway), &assignment)?);
                }
                let gateway = GatewaySnapshot {
                    project: project.clone(),
                    transit: local.transit,
                    uplink: gateway,
                    blocks,
                    revision: assignment.revision,
                };
                Ok(if phase == Phase::Active {
                    GatewayRecoveryState::Active(gateway)
                } else {
                    GatewayRecoveryState::Withdraw {
                        gateway,
                        original,
                        finalized: phase == Phase::Retired,
                    }
                })
            }
            .await;
            // Failed validation may reflect a racing read across keys. Only
            // accept a decision once all relevant revisions agree.
            if result.is_err() {
                ops.clear();
            }
            self.store.preflight_txn(&compares, &ops, &[])?;
            if self.store.txn(compares, ops, vec![]).await?.succeeded {
                return result;
            }
        }
        Err(changed())
    }

    /// Irreversibly close allocations for this project and address. This plan
    /// must commit before any of the returned paths is withdrawn.
    pub async fn plan_retire(
        &self,
        project: &str,
        gateway: Ipv4Addr,
    ) -> Result<MutationPlan<Vec<NatBlock>>, ApiError> {
        validate(project, gateway)?;
        let (mut assignment, assignment_fence) = self.assignment(project, gateway).await?;
        let (mut ledger, ledger_fence) = self.ledger(gateway).await?;
        let compares = vec![assignment_fence, ledger_fence];
        if assignment.phase != Phase::Active {
            return self.plan(compares, vec![], assignment.retired_blocks);
        }
        assignment.advance()?;
        assignment.retired_blocks = ledger.blocks(project, gateway, Phase::Active);
        assignment.phase = if assignment.paths.is_empty() {
            Phase::Retired
        } else {
            Phase::Retiring
        };
        ledger.set_phase(project, &assignment.retired_blocks, assignment.phase)?;
        self.plan(
            compares,
            vec![
                put(ledger_key(gateway), &ledger)?,
                put(assignment_key(project, gateway), &assignment)?,
            ],
            assignment.retired_blocks,
        )
    }

    /// Load the original sessions, reserved transits and committed withdrawal
    /// revision. An unreachable session remains an obligation.
    pub async fn retirement_paths(
        &self,
        project: &str,
        gateway: Ipv4Addr,
    ) -> Result<Vec<(NodeSession, GatewaySnapshot)>, ApiError> {
        validate(project, gateway)?;
        let (assignment, _) = self.assignment(project, gateway).await?;
        if assignment.phase == Phase::Active {
            return Err(precondition("NAT retirement intent has not committed"));
        }
        if assignment.phase == Phase::Retired {
            return Ok(vec![]);
        }
        Ok(assignment
            .paths
            .into_iter()
            .map(|path| {
                (
                    path.session,
                    GatewaySnapshot {
                        project: project.into(),
                        transit: path.transit,
                        uplink: gateway,
                        blocks: assignment.retired_blocks.clone(),
                        revision: assignment.revision,
                    },
                )
            })
            .collect())
    }

    /// Finalize only with complete evidence from the authenticated observation
    /// or fencing layer. This transaction releases transits and tombstones
    /// blocks together. Local gates stay closed after a proof is produced.
    pub async fn finish_retirement(&self, proofs: &[NatRetirementProof]) -> Result<(), ApiError> {
        let mut groups = BTreeMap::<_, BTreeMap<_, Vec<_>>>::new();
        for proof in proofs {
            validate(&proof.project, proof.gateway)?;
            groups
                .entry(proof.gateway)
                .or_default()
                .entry(proof.project.as_str())
                .or_default()
                .push(proof);
        }
        let mut compares = Vec::new();
        let mut ops = Vec::new();
        for (gateway, projects) in groups {
            let (mut ledger, ledger_fence) = self.ledger(gateway).await?;
            compares.push(ledger_fence);
            let mut write_ledger = false;
            for (project, proofs) in projects {
                let (mut assignment, assignment_fence) = self.assignment(project, gateway).await?;
                compares.push(assignment_fence);
                assignment.check_proofs(gateway, &proofs)?;
                if assignment.phase == Phase::Retired {
                    continue;
                }
                if ledger.blocks(project, gateway, Phase::Retiring) != assignment.retired_blocks
                    || !ledger.blocks(project, gateway, Phase::Active).is_empty()
                {
                    return Err(corrupt());
                }
                for path in &assignment.paths {
                    let key = transit_key(&path.session.node, path.transit);
                    let entry = self.store.get(&key).await?.ok_or_else(corrupt)?;
                    let owner: TransitOwner = decode(&entry)?;
                    if owner.project != project
                        || owner.gateway != gateway
                        || owner.session != path.session
                    {
                        return Err(corrupt());
                    }
                    compares.push(fence(&key, Some(&entry)));
                    ops.push(Op::Delete { key });
                }
                ledger.set_phase(project, &assignment.retired_blocks, Phase::Retired)?;
                assignment.phase = Phase::Retired;
                ops.push(put(assignment_key(project, gateway), &assignment)?);
                write_ledger = true;
            }
            if write_ledger {
                ops.push(put(ledger_key(gateway), &ledger)?);
            }
        }
        if !compares.is_empty() {
            self.store.preflight_txn(&compares, &ops, &[])?;
            if !self.store.txn(compares, ops, vec![]).await?.succeeded {
                return Err(changed());
            }
        }
        Ok(())
    }

    /// Ownership and tombstones for one address, including inactive addresses.
    pub async fn ownership(
        &self,
        gateway: Ipv4Addr,
    ) -> Result<BTreeMap<NatBlock, NatBlockState>, ApiError> {
        if !unicast(gateway) {
            return Err(invalid("Invalid NAT gateway address"));
        }
        let (ledger, _) = self.ledger(gateway).await?;
        Ok(ledger
            .spaces
            .into_iter()
            .flat_map(|(space, blocks)| {
                blocks.into_iter().map(move |(index, state)| {
                    (
                        NatBlock {
                            gateway,
                            space,
                            index,
                        },
                        state,
                    )
                })
            })
            .collect())
    }

    async fn live_project(&self, project: &str) -> Result<Compare, ApiError> {
        Ok(IamRepo::from_shared(self.store.clone())
            .project_revision_precondition(project)
            .await?)
    }

    async fn assignment(
        &self,
        project: &str,
        gateway: Ipv4Addr,
    ) -> Result<(Assignment, Compare), ApiError> {
        self.load(assignment_key(project, gateway)).await
    }

    async fn ledger(&self, gateway: Ipv4Addr) -> Result<(Ledger, Compare), ApiError> {
        let (ledger, fence): (Ledger, _) = self.load(ledger_key(gateway)).await?;
        if ledger
            .spaces
            .values()
            .any(|blocks| blocks.keys().any(|&index| index >= NAT_BLOCK_COUNT))
        {
            return Err(corrupt());
        }
        Ok((ledger, fence))
    }

    async fn load<T: Default + DeserializeOwned>(
        &self,
        key: Vec<u8>,
    ) -> Result<(T, Compare), ApiError> {
        let entry = self.store.get(&key).await?;
        let value = entry.as_ref().map(decode).transpose()?.unwrap_or_default();
        Ok((value, fence(&key, entry.as_ref())))
    }

    fn plan<T>(
        &self,
        compares: Vec<Compare>,
        ops: Vec<Op>,
        result: T,
    ) -> Result<MutationPlan<T>, ApiError> {
        self.store.preflight_txn(&compares, &ops, &[])?;
        Ok(MutationPlan {
            compares,
            ops,
            result,
        })
    }
}

impl Ledger {
    fn blocks(&self, project: &str, gateway: Ipv4Addr, phase: Phase) -> Vec<NatBlock> {
        self.spaces
            .iter()
            .flat_map(|(&space, blocks)| {
                blocks.iter().filter_map(move |(&index, state)| {
                    let matches = match state {
                        NatBlockState::Owned { project: owner } => {
                            phase == Phase::Active && owner == project
                        }
                        NatBlockState::Retiring { project: owner } => {
                            phase == Phase::Retiring && owner == project
                        }
                        NatBlockState::Retired => false,
                    };
                    matches.then_some(NatBlock {
                        gateway,
                        space,
                        index,
                    })
                })
            })
            .collect()
    }

    fn set_phase(
        &mut self,
        project: &str,
        blocks: &[NatBlock],
        phase: Phase,
    ) -> Result<(), ApiError> {
        for block in blocks {
            let state = self
                .spaces
                .get_mut(&block.space)
                .and_then(|entries| entries.get_mut(&block.index))
                .ok_or_else(corrupt)?;
            *state = match (&*state, phase) {
                (NatBlockState::Owned { project: owner }, Phase::Retiring) if owner == project => {
                    NatBlockState::Retiring {
                        project: project.into(),
                    }
                }
                (
                    NatBlockState::Owned { project: owner }
                    | NatBlockState::Retiring { project: owner },
                    Phase::Retired,
                ) if owner == project => NatBlockState::Retired,
                _ => return Err(corrupt()),
            };
        }
        Ok(())
    }
}

impl Assignment {
    fn require_active(&self) -> Result<(), ApiError> {
        if self.phase == Phase::Active {
            Ok(())
        } else {
            Err(precondition(
                "NAT ownership for this project and address is permanently closed",
            ))
        }
    }

    fn advance(&mut self) -> Result<(), ApiError> {
        self.revision = self
            .revision
            .checked_add(1)
            .ok_or_else(|| exhausted("NAT revision exhausted"))?;
        Ok(())
    }

    fn check_proofs(
        &self,
        gateway: Ipv4Addr,
        proofs: &[&NatRetirementProof],
    ) -> Result<(), ApiError> {
        let missing =
            || precondition("Complete NAT retirement proofs for the committed paths are required");
        if self.phase == Phase::Active || self.paths.len() != proofs.len() {
            return Err(missing());
        }
        let blocks = canonical_blocks(gateway, &self.retired_blocks).ok_or_else(corrupt)?;
        let mut pending: BTreeSet<_> = self
            .paths
            .iter()
            .map(|path| (path.session.node.as_str(), path.session.generation))
            .collect();
        for proof in proofs {
            if proof.revision != self.revision
                || !pending.remove(&(proof.session.node.as_str(), proof.session.generation))
                || canonical_blocks(gateway, &proof.blocks).as_ref() != Some(&blocks)
            {
                return Err(missing());
            }
        }
        Ok(())
    }
}

fn validate(project: &str, gateway: Ipv4Addr) -> Result<(), ApiError> {
    project_id(project)?;
    if !unicast(gateway) {
        return Err(invalid("Invalid NAT gateway address"));
    }
    Ok(())
}

fn valid_session(session: &NodeSession) -> bool {
    session.generation > 0 && cv_fabric::valid_node_id(&session.node)
}

fn ledger_key(gateway: Ipv4Addr) -> Vec<u8> {
    format!("/compute/nat/gateways/{gateway}/ownership").into_bytes()
}

fn assignment_key(project: &str, gateway: Ipv4Addr) -> Vec<u8> {
    format!("/compute/nat/gateways/{gateway}/projects/{project}").into_bytes()
}

fn transit_key(node: &str, transit: Ipv4Addr) -> Vec<u8> {
    format!("/compute/nat/transits/{node}/{transit}").into_bytes()
}

fn fence(key: &[u8], entry: Option<&KeyValue>) -> Compare {
    Compare::ModRevision(key.to_vec(), entry.map_or(0, |entry| entry.mod_revision))
}

fn decode<T: DeserializeOwned>(entry: &KeyValue) -> Result<T, ApiError> {
    serde_json::from_slice(&entry.value).map_err(|_| corrupt())
}

fn put(key: Vec<u8>, value: &impl Serialize) -> Result<Op, ApiError> {
    Ok(Op::Put {
        key,
        value: serde_json::to_vec(value).map_err(|_| corrupt())?,
        lease: None,
    })
}

fn precondition(message: &str) -> ApiError {
    ApiError::FailedPrecondition(message.into())
}

#[cfg(test)]
mod tests;
