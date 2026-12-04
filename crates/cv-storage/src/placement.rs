//! Leased placement evidence and reservation accounting.

use std::collections::{BTreeMap, BTreeSet};

use cv_api::{
    values::{AttachMethod, DiskType, PerformanceClass, ReplicaLayout},
    ApiError,
};
use cv_meta::Compare;
use cv_node_inventory::{
    storage::{MeasuredIo, PoolQualification, ReplicationMode},
    Inventory,
};
use cv_registry::{ApprovedPool, AttachmentCapability, PlacementNode, Role, StorageLink};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    model::{
        effective_limits, BackingVolume, DiskRecord, DiskSettings, IoLimits, Membership, NodeBoot,
        PerformancePlacement, ReplicaRecord, ReplicaRole, RequestedLimits,
    },
    qos::{
        mixed, physical_headroom, reproducible, within_mixed_envelope,
        within_qualified_capacity as io_le,
    },
    repo::{capacity, precondition, Draft},
};

const GIB: u64 = 1 << 30;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Placement {
    pub disk_name: String,
    pub disk_uid: Uuid,
    pub layout: ReplicaLayout,
    pub settings: DiskSettings,
    pub members: Vec<PlacedReplica>,
    pub consumer: Option<ComputePlacement>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PlacedReplica {
    pub record: ReplicaRecord,
    pub boot: NodeBoot,
    pub registration_generation: u64,
    pub fabric_address: String,
    pub ana: Option<AnaGroup>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ComputePlacement {
    pub region: String,
    pub boot: NodeBoot,
    pub registration_generation: u64,
    pub fabric_address: String,
    pub method: AttachMethod,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AnaGroup {
    pub port: u16,
    pub group: u32,
}

impl Placement {
    pub(crate) fn membership(&self) -> Membership {
        Membership {
            revision: 1,
            replicas: self
                .members
                .iter()
                .map(|member| member.record.clone())
                .collect(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Metric {
    Data,
    Metadata,
    Iops,
    Mbps,
    Ram,
    Vcpu,
    DiskCount,
    DiskGib,
    SnapshotCount,
    SnapshotGib,
    VmCount,
}

pub(crate) type Usage = BTreeMap<Metric, u64>;

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct Reservation {
    charges: BTreeMap<String, Usage>,
    ports: BTreeMap<String, u32>,
}

impl Reservation {
    pub(crate) fn backing_bytes(&self, member: &PlacedReplica) -> Option<u64> {
        let backing = member.record.backing.as_ref()?;
        let key = format!(
            "/storage/budgets/pools/{}/{}/{}",
            member.record.region, member.record.node_id, backing.pool_id
        );
        self.charges.get(&key)?.get(&Metric::Data).copied()
    }

    pub(crate) fn charge(&mut self, key: String, usage: Usage) {
        debug_assert!(!self.charges.contains_key(&key));
        self.charges.insert(key, usage);
    }

    /// Stage increases, keeping any old charges until observed convergence.
    pub(crate) async fn hold(
        &self,
        previous: &Self,
        draft: &mut Draft<'_>,
    ) -> Result<Self, ApiError> {
        let mut held = previous.clone();
        for (key, requested) in &self.charges {
            let before = previous.charges.get(key);
            let mut total: Usage = draft.read(key).await?.unwrap_or_default();
            let charged = held.charges.entry(key.clone()).or_default();
            for (&metric, &amount) in requested {
                let old = before
                    .and_then(|values| values.get(&metric))
                    .copied()
                    .unwrap_or(0);
                let increment = amount.saturating_sub(old);
                if increment > 0 {
                    let value = total.entry(metric).or_default();
                    *value = value.checked_add(increment).ok_or_else(capacity)?;
                }
                charged.insert(metric, old.max(amount));
            }
            draft.put(key, &total)?;
        }
        for (key, &group) in &self.ports {
            if let Some(&old) = previous.ports.get(key) {
                if group != old {
                    return Err(precondition("Cannot move an existing ANA group"));
                }
            } else {
                let mut groups: BTreeSet<u32> = draft.read(key).await?.unwrap_or_default();
                if !groups.insert(group) {
                    return Err(capacity());
                }
                draft.put(key, &groups)?;
                held.ports.insert(key.clone(), group);
            }
        }
        Ok(held)
    }

    /// Only called after the journal has verified the required endpoint receipts.
    pub(crate) async fn settle(
        &self,
        target: &Self,
        draft: &mut Draft<'_>,
    ) -> Result<(), ApiError> {
        for (key, charged) in &self.charges {
            let mut total: Usage = draft.read(key).await?.ok_or_else(crate::repo::internal)?;
            let keep = target.charges.get(key);
            for (&metric, &amount) in charged {
                let residual = keep
                    .and_then(|usage| usage.get(&metric))
                    .copied()
                    .unwrap_or(0);
                let release = amount
                    .checked_sub(residual)
                    .ok_or_else(crate::repo::internal)?;
                let value = total.entry(metric).or_default();
                *value = value
                    .checked_sub(release)
                    .ok_or_else(crate::repo::internal)?;
            }
            draft.put(key, &total)?;
        }
        for (key, &group) in &self.ports {
            if target.ports.get(key) != Some(&group) {
                let mut groups: BTreeSet<u32> =
                    draft.read(key).await?.ok_or_else(crate::repo::internal)?;
                if !groups.remove(&group) {
                    return Err(crate::repo::internal());
                }
                draft.put(key, &groups)?;
            }
        }
        Ok(())
    }

    async fn projected(
        &self,
        key: &str,
        draft: &mut Draft<'_>,
        previous: &Self,
    ) -> Result<Usage, ApiError> {
        let mut usage: Usage = draft.read(key).await?.unwrap_or_default();
        for (&metric, &requested) in &self.charges[key] {
            let old = previous
                .charges
                .get(key)
                .map_or(0, |old| amount(old, metric));
            let total = usage.entry(metric).or_default();
            *total = total
                .checked_add(requested.saturating_sub(old))
                .ok_or_else(capacity)?;
        }
        Ok(usage)
    }

    pub(crate) fn extend(&mut self, other: Self) {
        self.charges.extend(other.charges);
        self.ports.extend(other.ports);
    }
}

fn amount(usage: &Usage, metric: Metric) -> u64 {
    usage.get(&metric).copied().unwrap_or(0)
}

fn headroom(total: u64) -> u64 {
    (u128::from(total) * 70 / 100) as u64
}

fn within(usage: &Usage, limits: &Usage) -> bool {
    limits
        .iter()
        .all(|(&metric, &limit)| amount(usage, metric) <= limit)
}

pub(crate) async fn check_limits(
    draft: &mut Draft<'_>,
    reservation: &Reservation,
    key: &str,
    previous: &Reservation,
    limits: Usage,
) -> Result<(), ApiError> {
    if !within(&reservation.projected(key, draft, previous).await?, &limits) {
        return Err(capacity());
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(crate) struct DiskDemand {
    pub disk_type: DiskType,
    pub layout: ReplicaLayout,
    pub settings: DiskSettings,
    pub uid: Uuid,
}

struct Candidate {
    member: PlacedReplica,
    reservation: Reservation,
    compares: Vec<Compare>,
}

pub(crate) async fn select(
    draft: &mut Draft<'_>,
    disk_name: &str,
    demand: DiskDemand,
    nodes: &[PlacementNode],
    consumer: Option<ComputePlacement>,
    now: u64,
) -> Result<(Placement, Reservation), ApiError> {
    let required = diskful_count(demand.layout);
    let mut diskful = Vec::new();
    let mut tiebreaker = None;
    let previous = Reservation::default();

    for node in nodes.iter().filter(|node| {
        node.status.placement_eligible(Role::Storage)
            && !consumer.as_ref().is_some_and(|consumer| {
                consumer.method == AttachMethod::DrbdDiskless
                    && consumer.boot.node_id == node.status.record.assignment.node_id()
            })
    }) {
        if let Some(candidate) = eligible(
            draft,
            node,
            demand,
            now,
            &previous,
            MemberChoice::NewDiskful,
        )
        .await?
        {
            diskful.push(candidate);
        }
        if demand.layout == ReplicaLayout::TwoDiskful && tiebreaker.is_none() {
            tiebreaker = eligible(
                draft,
                node,
                demand,
                now,
                &previous,
                MemberChoice::Tiebreaker,
            )
            .await?;
        }
    }
    // A diskful-eligible node can be used as a tiebreaker. Pick its role
    // only after checking whether it is needed for the required diskful count.
    if let Some(first) = &tiebreaker {
        let id = &first.member.boot.node_id;
        if diskful
            .iter()
            .filter(|candidate| candidate.member.boot.node_id != *id)
            .count()
            < required
        {
            tiebreaker = None;
            for node in nodes.iter().filter(|node| {
                !diskful.iter().any(|candidate| {
                    candidate.member.boot.node_id == node.status.record.assignment.node_id()
                }) && !consumer.as_ref().is_some_and(|consumer| {
                    consumer.method == AttachMethod::DrbdDiskless
                        && consumer.boot.node_id == node.status.record.assignment.node_id()
                })
            }) {
                if let Some(candidate) = eligible(
                    draft,
                    node,
                    demand,
                    now,
                    &previous,
                    MemberChoice::Tiebreaker,
                )
                .await?
                {
                    tiebreaker = Some(candidate);
                    break;
                }
            }
        }
    }
    if demand.layout == ReplicaLayout::TwoDiskful && tiebreaker.is_none() {
        return Err(capacity());
    }
    let mut selected: Vec<_> = diskful
        .into_iter()
        .filter(|candidate| {
            tiebreaker
                .as_ref()
                .is_none_or(|tie| candidate.member.boot.node_id != tie.member.boot.node_id)
        })
        .take(required)
        .collect();
    if selected.len() != required {
        return Err(capacity());
    }
    selected.extend(tiebreaker);
    Ok(assemble(draft, disk_name, demand, consumer, selected))
}

pub(crate) async fn resize(
    draft: &mut Draft<'_>,
    disk: &DiskRecord,
    state: &Placement,
    nodes: &[PlacementNode],
    desired: DiskSettings,
    previous: &Reservation,
    now: u64,
) -> Result<(Placement, Reservation), ApiError> {
    let demand = DiskDemand {
        disk_type: disk.disk_type,
        layout: disk.layout,
        settings: desired,
        uid: disk.uid,
    };
    let mut selected = Vec::new();
    for member in &disk.membership.replicas {
        let node = find_node(nodes, &member.node_id)?;
        if node.status.record.assignment.region() != member.region {
            return Err(capacity());
        }
        let choice = match &member.backing {
            Some(backing) => {
                let ana = state
                    .members
                    .iter()
                    .find(|entry| entry.record == *member)
                    .and_then(|entry| entry.ana)
                    .ok_or_else(capacity)?;
                MemberChoice::Existing(backing, ana)
            }
            None => MemberChoice::Tiebreaker,
        };
        let candidate = eligible(draft, node, demand, now, previous, choice)
            .await?
            .ok_or_else(capacity)?;
        selected.push(candidate);
    }
    Ok(assemble(draft, &disk.name, demand, None, selected))
}

pub(crate) async fn capture(
    draft: &mut Draft<'_>,
    placement: &Placement,
    nodes: &[PlacementNode],
    now: u64,
) -> Result<Reservation, ApiError> {
    let mut reservation = Reservation::default();
    for member in &placement.members {
        let Some(backing) = &member.record.backing else {
            continue;
        };
        let node = find_node(nodes, &member.boot.node_id)?;
        let (inventory, config, link) = storage(node).ok_or_else(capacity)?;
        let (pool, approved) = qualified_pool(
            inventory,
            config,
            link,
            &backing.pool_id,
            placement.layout,
            now,
        )
        .ok_or_else(capacity)?;
        let key = pool_key(node, &pool.pool_id);
        reservation.charge(
            key.clone(),
            [
                (
                    Metric::Data,
                    placement
                        .settings
                        .size_gib
                        .checked_mul(GIB)
                        .and_then(|bytes| bytes.checked_add(approved.volume_overhead_bytes))
                        .ok_or_else(capacity)?,
                ),
                (Metric::Metadata, approved.volume_metadata_bytes),
            ]
            .into(),
        );
        check_limits(
            draft,
            &reservation,
            &key,
            &Reservation::default(),
            physical_limits(pool, approved),
        )
        .await?;
        draft.compares.extend(node.compares.clone());
        draft
            .compares
            .push(Compare::BeforeDeadline(pool.valid_until_unix_ms));
    }
    Ok(reservation)
}

pub(crate) async fn compute(
    draft: &mut Draft<'_>,
    nodes: &[PlacementNode],
    boot: &NodeBoot,
    needs_storage: bool,
    ram: u64,
    vcpu: u64,
) -> Result<(ComputePlacement, Reservation), ApiError> {
    let node = find_node(nodes, &boot.node_id)?;
    let inventory = node.status.inventory.as_ref().ok_or_else(capacity)?;
    if boot.boot_id.is_nil()
        || inventory.boot_id != Some(boot.boot_id)
        || !node.status.placement_eligible(Role::Compute)
    {
        return Err(capacity());
    }
    let config = node.status.placement.as_ref().ok_or_else(capacity)?;
    let method = match config.attachment {
        Some(AttachmentCapability::NvmeTcp) | None
            if !needs_storage
                || inventory
                    .storage
                    .as_ref()
                    .is_some_and(|storage| storage.nvme_tcp_initiator) =>
        {
            AttachMethod::NvmeTcp
        }
        Some(AttachmentCapability::DrbdDiskless)
            if !needs_storage
                || inventory.storage.as_ref().is_some_and(|storage| {
                    storage.drbd_ready && storage.drbd_diskless_consumer
                }) && config
                    .storage_link
                    .as_ref()
                    .is_some_and(|link| link.matches_inventory(inventory)) =>
        {
            AttachMethod::DrbdDiskless
        }
        _ => return Err(capacity()),
    };
    let agent = node.status.record.agent.as_ref().ok_or_else(capacity)?;
    let compute = ComputePlacement {
        region: node.status.record.assignment.region().into(),
        boot: boot.clone(),
        registration_generation: agent.generation,
        fabric_address: agent.fields.fabric_address.clone(),
        method,
    };
    let mut reservation = Reservation::default();
    if ram != 0 || vcpu != 0 {
        let key = format!("/storage/budgets/hosts/{}", node_id(node));
        reservation.charge(
            key.clone(),
            [(Metric::Ram, ram), (Metric::Vcpu, vcpu)].into(),
        );
        check_limits(
            draft,
            &reservation,
            &key,
            &Reservation::default(),
            [
                (Metric::Ram, inventory.memory.allocatable_bytes),
                (
                    Metric::Vcpu,
                    (inventory.cpu.threads as u64)
                        .saturating_mul(u64::from(config.vcpu_per_thread.unwrap_or(4))),
                ),
            ]
            .into(),
        )
        .await?;
    }
    draft.compares.extend(node.compares.clone());
    Ok((compute, reservation))
}

/// Refresh the identities used by the read-only placement validator on attach.
pub(crate) fn refresh_members(
    draft: &mut Draft<'_>,
    placement: &mut Placement,
    nodes: &[PlacementNode],
    now: u64,
) -> Result<(), ApiError> {
    refresh_members_except(draft, placement, nodes, now, None)
}

pub(crate) fn refresh_members_except(
    draft: &mut Draft<'_>,
    placement: &mut Placement,
    nodes: &[PlacementNode],
    now: u64,
    outgoing: Option<&NodeBoot>,
) -> Result<(), ApiError> {
    for member in &mut placement.members {
        if outgoing == Some(&member.boot) {
            continue;
        }
        let node = find_node(nodes, &member.boot.node_id)?;
        let (inventory, config, link) = storage(node).ok_or_else(capacity)?;
        let evidence = inventory.storage.as_ref().ok_or_else(capacity)?;
        if node.status.record.assignment.region() != member.record.region
            || config.failure_domain != member.record.failure_domain
            || (placement.layout != ReplicaLayout::Single && !evidence.drbd_ready)
            || member.ana.is_some_and(|ana| {
                !evidence.nvme_tcp_target
                    || config
                        .nvme_port
                        .is_none_or(|port| ana.port != port.id || ana.group > port.ana_groups)
            })
        {
            return Err(capacity());
        }
        if let Some(backing) = &member.record.backing {
            let (pool, _) = qualified_pool(
                inventory,
                config,
                link,
                &backing.pool_id,
                placement.layout,
                now,
            )
            .ok_or_else(capacity)?;
            draft
                .compares
                .push(Compare::BeforeDeadline(pool.valid_until_unix_ms));
        }
        let agent = node.status.record.agent.as_ref().ok_or_else(capacity)?;
        member.boot.boot_id = inventory
            .boot_id
            .filter(|id| !id.is_nil())
            .ok_or_else(capacity)?;
        member.registration_generation = agent.generation;
        member
            .fabric_address
            .clone_from(&agent.fields.fabric_address);
        draft.compares.extend(node.compares.clone());
    }
    Ok(())
}

enum MemberChoice<'a> {
    NewDiskful,
    Existing(&'a BackingVolume, AnaGroup),
    Tiebreaker,
}

async fn eligible(
    draft: &mut Draft<'_>,
    node: &PlacementNode,
    demand: DiskDemand,
    now: u64,
    previous: &Reservation,
    choice: MemberChoice<'_>,
) -> Result<Option<Candidate>, ApiError> {
    let result = reserve_member(draft, node, demand, now, previous, choice).await;
    match result {
        Ok(candidate) => Ok(Some(candidate)),
        Err(ApiError::InsufficientCapacity(_)) => Ok(None),
        Err(error) => Err(error),
    }
}

async fn reserve_member(
    draft: &mut Draft<'_>,
    node: &PlacementNode,
    demand: DiskDemand,
    now: u64,
    previous: &Reservation,
    choice: MemberChoice<'_>,
) -> Result<Candidate, ApiError> {
    let (inventory, config, link) = storage(node).ok_or_else(capacity)?;
    let evidence = inventory.storage.as_ref().ok_or_else(capacity)?;
    let boot = inventory
        .boot_id
        .filter(|id| !id.is_nil())
        .ok_or_else(capacity)?;
    let agent = node.status.record.agent.as_ref().ok_or_else(capacity)?;
    if demand.disk_type == DiskType::Zonal && !evidence.drbd_ready {
        return Err(capacity());
    }
    let mut member = PlacedReplica {
        record: ReplicaRecord {
            node_id: node.status.record.assignment.node_id().into(),
            region: node.status.record.assignment.region().into(),
            zone: node.status.record.operator.zone.clone(),
            failure_domain: config.failure_domain.clone(),
            role: ReplicaRole::Tiebreaker,
            backing: None,
        },
        boot: NodeBoot {
            node_id: node.status.record.assignment.node_id().into(),
            boot_id: boot,
        },
        registration_generation: agent.generation,
        fabric_address: agent.fields.fabric_address.clone(),
        ana: None,
    };
    let mut reservation = Reservation::default();
    let mut compares = node.compares.clone();
    let tie = matches!(choice, MemberChoice::Tiebreaker);
    let network = demand
        .settings
        .limits
        .mbps
        .checked_mul(if tie {
            8
        } else {
            8 * diskful_count(demand.layout).saturating_sub(1).max(1) as u64
        })
        .ok_or_else(capacity)?;
    let link_key = format!(
        "/storage/budgets/links/{}/{}",
        node_id(node),
        link.interface
    );
    reservation.charge(link_key.clone(), [(Metric::Mbps, network)].into());
    check_limits(
        draft,
        &reservation,
        &link_key,
        previous,
        [(
            Metric::Mbps,
            headroom(u64::from(link.mbps)).saturating_sub(link.headroom_mbps),
        )]
        .into(),
    )
    .await?;
    if tie {
        return Ok(Candidate {
            member,
            reservation,
            compares,
        });
    }

    let port = config
        .nvme_port
        .filter(|_| evidence.nvme_tcp_target)
        .ok_or_else(capacity)?;
    let port_key = format!("/storage/budgets/ports/{}/{}", node_id(node), port.id);
    let groups: BTreeSet<u32> = draft.read(&port_key).await?.unwrap_or_default();
    let group = match choice {
        MemberChoice::Existing(_, ana)
            if ana.port == port.id
                && ana.group <= port.ana_groups
                && groups.contains(&ana.group) =>
        {
            ana.group
        }
        MemberChoice::NewDiskful => (1..=port.ana_groups)
            .find(|group| !groups.contains(group))
            .ok_or_else(capacity)?,
        _ => return Err(capacity()),
    };
    reservation.ports.insert(port_key, group);

    for pool_id in config.pools.keys() {
        let existing = match choice {
            MemberChoice::Existing(backing, _) if backing.pool_id == *pool_id => Some(backing),
            MemberChoice::Existing(..) => continue,
            _ => None,
        };
        let Some((pool, approved)) =
            qualified_pool(inventory, config, link, pool_id, demand.layout, now)
        else {
            continue;
        };
        if !supports_disk(demand, pool, approved) {
            continue;
        }
        let key = pool_key(node, pool_id);
        let io = [
            (Metric::Iops, demand.settings.limits.iops),
            (Metric::Mbps, demand.settings.limits.mbps),
        ];
        let data = demand
            .settings
            .size_gib
            .checked_mul(GIB)
            .and_then(|size| size.checked_add(approved.volume_overhead_bytes))
            .ok_or_else(capacity)?;
        let mut pool_charge = Reservation::default();
        pool_charge.charge(
            key.clone(),
            io.into_iter()
                .chain([
                    (Metric::Data, data),
                    (Metric::Metadata, approved.volume_metadata_bytes),
                ])
                .collect(),
        );
        let usage = pool_charge.projected(&key, draft, previous).await?;
        let physical = physical_limits(pool, approved);
        if physical
            .iter()
            .any(|(&metric, &limit)| amount(&usage, metric) > limit)
            || !io_fits(pool, approved, &usage)
        {
            continue;
        }

        // Pools on one node also share a node-wide I/O budget. Use the same
        // qualified envelope for the aggregate before admitting a new charge.
        let node_key = format!("/storage/budgets/io/{}", node_id(node));
        pool_charge.charge(node_key.clone(), io.into());
        let node_usage = pool_charge.projected(&node_key, draft, previous).await?;
        let fits_node = config
            .pools
            .keys()
            .filter_map(|id| qualified_pool(inventory, config, link, id, demand.layout, now))
            .all(|(pool, approved)| io_fits(pool, approved, &node_usage));
        if !fits_node {
            continue;
        }
        member.record.role = ReplicaRole::Diskful;
        member.record.backing = Some(existing.cloned().unwrap_or_else(|| BackingVolume {
            pool_id: pool_id.clone(),
            volume_id: format!("cv-{}", demand.uid.simple()),
        }));
        member.ana = Some(AnaGroup {
            port: port.id,
            group,
        });
        reservation.extend(pool_charge);
        compares.push(Compare::BeforeDeadline(pool.valid_until_unix_ms));
        return Ok(Candidate {
            member,
            reservation,
            compares,
        });
    }
    Err(capacity())
}

fn supports_disk(demand: DiskDemand, pool: &PoolQualification, approved: &ApprovedPool) -> bool {
    let DiskSettings {
        size_gib,
        class,
        limits,
    } = demand.settings;
    let profile = PerformancePlacement {
        layout: demand.layout,
        diskful_media: vec![pool.media; diskful_count(demand.layout)],
        reference_10_gbe: pool.profile.link_mbps == 10_000,
        profile_ceiling: approved.per_volume_ceiling.map(|io| IoLimits {
            iops: io.iops,
            mbps: io.mbps,
        }),
    };
    effective_limits(
        class,
        size_gib,
        RequestedLimits {
            iops: Some(limits.iops),
            mbps: Some(limits.mbps),
        },
        &profile,
    )
    .is_ok()
}

pub(crate) fn check_settings(
    settings: DiskSettings,
    layout: ReplicaLayout,
) -> Result<(), ApiError> {
    use cv_node_inventory::storage::{DiskfulMedia, MediaKind};

    let unrestricted = PerformancePlacement {
        layout,
        diskful_media: vec![
            DiskfulMedia {
                kind: if settings.class == PerformanceClass::Performance {
                    MediaKind::Nvme
                } else {
                    MediaKind::Unknown
                },
                power_loss_protection: true,
            };
            diskful_count(layout)
        ],
        reference_10_gbe: false,
        profile_ceiling: None,
    };
    effective_limits(
        settings.class,
        settings.size_gib,
        RequestedLimits {
            iops: Some(settings.limits.iops),
            mbps: Some(settings.limits.mbps),
        },
        &unrestricted,
    )?;
    Ok(())
}

fn qualified_pool<'a>(
    inventory: &'a Inventory,
    config: &'a cv_registry::PlacementConfig,
    link: &StorageLink,
    pool_id: &str,
    layout: ReplicaLayout,
    now: u64,
) -> Option<(&'a PoolQualification, &'a ApprovedPool)> {
    let approved = config.pools.get(pool_id)?;
    let background_mbps: u128 = config
        .pools
        .values()
        .map(|pool| {
            (u128::from(pool.copy_headroom.mbps) + u128::from(pool.rebuild_headroom.mbps)) * 8
        })
        .sum();
    if background_mbps > u128::from(link.headroom_mbps) {
        return None;
    }
    let profile = &approved.profile;
    let replication = if layout == ReplicaLayout::Single {
        ReplicationMode::Local
    } else {
        ReplicationMode::DrbdProtocolC
    };
    if profile.kernel_version != inventory.kernel_version
        || profile.pool_configuration.is_empty()
        || profile.data_path_configuration.is_empty()
        || profile.link_interface != link.interface
        || profile.link_mbps != u64::from(link.mbps)
        || profile.link_mtu != link.mtu
        || profile.replication != replication
        || !profile.flush
        || !profile.fua
        || approved.volume_overhead_bytes == 0
        || approved.volume_metadata_bytes == 0
        || approved.data_headroom_bytes == 0
        || approved.metadata_headroom_bytes == 0
        || approved.copy_headroom.iops == 0
        || approved.copy_headroom.mbps == 0
        || approved.rebuild_headroom.iops == 0
        || approved.rebuild_headroom.mbps == 0
        || link.headroom_mbps == 0
    {
        return None;
    }
    let mut matching = inventory
        .storage
        .as_ref()?
        .pools
        .iter()
        .filter(|pool| pool.pool_id == pool_id);
    let pool = matching.next()?;
    if matching.next().is_some()
        || !pool.is_current(pool_id, profile, now)
        || !pool
            .random_4k
            .iter()
            .any(|test| reproducible(test) && test.block_size_bytes == 4096)
        || !pool
            .sequential
            .iter()
            .any(|test| reproducible(test) && test.block_size_bytes > 4096)
        || !pool.mixed_workload.iter().any(mixed)
        || !io_le(approved.copy_headroom, pool.copy)
        || !io_le(approved.rebuild_headroom, pool.rebuild)
    {
        return None;
    }
    Some((pool, approved))
}

fn io_fits(pool: &PoolQualification, approved: &ApprovedPool, usage: &Usage) -> bool {
    let required = MeasuredIo {
        iops: amount(usage, Metric::Iops)
            .saturating_add(approved.copy_headroom.iops)
            .saturating_add(approved.rebuild_headroom.iops),
        mbps: amount(usage, Metric::Mbps)
            .saturating_add(approved.copy_headroom.mbps)
            .saturating_add(approved.rebuild_headroom.mbps),
    };
    io_le(required, pool.sustained_read)
        && io_le(required, pool.sustained_write)
        && within_mixed_envelope(required, &pool.mixed_workload)
}

fn physical_limits(pool: &PoolQualification, approved: &ApprovedPool) -> Usage {
    // Inventory records observed physical use, which can include allocations
    // outside this ledger. Keep headroom even when its ownership is unknown.
    [
        (
            Metric::Data,
            physical_headroom(pool.thin_pool.data, approved.data_headroom_bytes),
        ),
        (
            Metric::Metadata,
            physical_headroom(pool.thin_pool.metadata, approved.metadata_headroom_bytes),
        ),
    ]
    .into()
}

fn diskful_count(layout: ReplicaLayout) -> usize {
    match layout {
        ReplicaLayout::Single => 1,
        ReplicaLayout::TwoDiskful => 2,
        ReplicaLayout::ThreeDiskful => 3,
    }
}

fn storage(
    node: &PlacementNode,
) -> Option<(&Inventory, &cv_registry::PlacementConfig, &StorageLink)> {
    if !node.status.placement_eligible(Role::Storage) {
        return None;
    }
    let inventory = node.status.inventory.as_ref()?;
    let config = node.status.placement.as_ref()?;
    let link = config.storage_link.as_ref()?;
    link.matches_inventory(inventory)
        .then_some((inventory, config, link))
}

fn node_id(node: &PlacementNode) -> String {
    let assignment = &node.status.record.assignment;
    format!("{}/{}", assignment.region(), assignment.node_id())
}

fn pool_key(node: &PlacementNode, pool: &str) -> String {
    format!("/storage/budgets/pools/{}/{pool}", node_id(node))
}

fn find_node<'a>(nodes: &'a [PlacementNode], id: &str) -> Result<&'a PlacementNode, ApiError> {
    nodes
        .iter()
        .find(|node| node.status.record.assignment.node_id() == id)
        .ok_or_else(capacity)
}

fn assemble(
    draft: &mut Draft<'_>,
    disk_name: &str,
    demand: DiskDemand,
    consumer: Option<ComputePlacement>,
    candidates: Vec<Candidate>,
) -> (Placement, Reservation) {
    let mut reservation = Reservation::default();
    let mut members = Vec::new();
    for candidate in candidates {
        draft.compares.extend(candidate.compares);
        reservation.extend(candidate.reservation);
        members.push(candidate.member);
    }
    (
        Placement {
            disk_uid: demand.uid,
            disk_name: disk_name.into(),
            layout: demand.layout,
            settings: demand.settings,
            members,
            consumer,
        },
        reservation,
    )
}

/// Limit background copies to both measured pool headroom and the storage link.
pub(crate) fn copy_limits(
    node: &PlacementNode,
    pool_id: &str,
    layout: ReplicaLayout,
    ceiling: IoLimits,
    repair: bool,
) -> Result<IoLimits, ApiError> {
    let (inventory, config, link) = storage(node).ok_or_else(capacity)?;
    let (pool, approved) = qualified_pool(
        inventory,
        config,
        link,
        pool_id,
        layout,
        crate::repo::unix_ms()?,
    )
    .ok_or_else(capacity)?;
    let (measured, reserved) = if repair {
        (pool.rebuild, approved.rebuild_headroom)
    } else {
        (pool.copy, approved.copy_headroom)
    };
    let limits = IoLimits {
        iops: ceiling.iops.min(measured.iops).min(reserved.iops),
        mbps: ceiling
            .mbps
            .min(measured.mbps)
            .min(reserved.mbps)
            .min(link.headroom_mbps / 8),
    };
    if limits.iops == 0 || limits.mbps == 0 {
        return Err(capacity());
    }
    Ok(limits)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn replacement(
    draft: &mut Draft<'_>,
    disk: &DiskRecord,
    placement: &Placement,
    retiring: &PlacedReplica,
    nodes: &[PlacementNode],
    now: u64,
    retained: &[u64],
    excluded: &BTreeSet<String>,
) -> Result<(PlacedReplica, Reservation), ApiError> {
    let demand = DiskDemand {
        disk_type: disk.disk_type,
        layout: disk.layout,
        settings: disk.desired,
        uid: disk.uid,
    };
    for node in nodes {
        let id = node.status.record.assignment.node_id();
        if excluded.contains(id)
            || !node.status.placement_eligible(Role::Storage)
            || placement
                .members
                .iter()
                .any(|member| member.boot.node_id == id)
            || placement
                .consumer
                .as_ref()
                .is_some_and(|consumer| consumer.boot.node_id == id)
        {
            continue;
        }
        let choice = if retiring.record.backing.is_some() {
            MemberChoice::NewDiskful
        } else {
            MemberChoice::Tiebreaker
        };
        if let Some(candidate) =
            eligible(draft, node, demand, now, &Reservation::default(), choice).await?
        {
            if candidate.member.record.region != retiring.record.region
                || candidate.member.record.zone != retiring.record.zone
            {
                continue;
            }
            if !retained.is_empty() {
                let mut projected = draft.clone();
                let previous = Reservation::default();
                candidate
                    .reservation
                    .hold(&previous, &mut projected)
                    .await?;
                let can_hold = async {
                    for bytes in retained {
                        let reserved = rebuild_copy(
                            &mut projected,
                            node,
                            &candidate.member,
                            disk.layout,
                            *bytes,
                            now,
                        )
                        .await?;
                        reserved.hold(&previous, &mut projected).await?;
                    }
                    Ok::<_, ApiError>(())
                }
                .await;
                match can_hold {
                    Ok(()) => {}
                    Err(ApiError::InsufficientCapacity(_)) => continue,
                    Err(error) => return Err(error),
                }
            }
            draft.compares.extend(candidate.compares);
            return Ok((candidate.member, candidate.reservation));
        }
    }
    Err(capacity())
}

pub(crate) async fn rebuild_copy(
    draft: &mut Draft<'_>,
    node: &PlacementNode,
    member: &PlacedReplica,
    layout: ReplicaLayout,
    length_bytes: u64,
    now: u64,
) -> Result<Reservation, ApiError> {
    let (inventory, config, link) = storage(node).ok_or_else(capacity)?;
    let backing = member.record.backing.as_ref().ok_or_else(capacity)?;
    let (pool, approved) = qualified_pool(inventory, config, link, &backing.pool_id, layout, now)
        .ok_or_else(capacity)?;
    let key = pool_key(node, &pool.pool_id);
    let mut reservation = Reservation::default();
    reservation.charge(
        key.clone(),
        [
            (Metric::Data, length_bytes),
            (Metric::Metadata, approved.volume_metadata_bytes),
        ]
        .into(),
    );
    check_limits(
        draft,
        &reservation,
        &key,
        &Reservation::default(),
        physical_limits(pool, approved),
    )
    .await?;
    draft.compares.extend(node.compares.clone());
    draft
        .compares
        .push(Compare::BeforeDeadline(pool.valid_until_unix_ms));
    Ok(reservation)
}

impl Reservation {
    /// Transfer accounting to a durable retirement record without releasing
    /// physical capacity, link budget or a target's group on an absent node.
    pub(crate) fn take_member(&mut self, member: &PlacedReplica) -> Self {
        let node = format!("{}/{}", member.record.region, member.record.node_id);
        let pool = format!("/storage/budgets/pools/{node}/");
        let link = format!("/storage/budgets/links/{node}/");
        let port = format!("/storage/budgets/ports/{node}/");
        let io = format!("/storage/budgets/io/{node}");
        let mut retired = Self::default();
        self.charges.retain(|key, usage| {
            if key.starts_with(&pool) || key.starts_with(&link) || key == &io {
                retired.charges.insert(key.clone(), std::mem::take(usage));
                false
            } else {
                true
            }
        });
        self.ports.retain(|key, group| {
            if key.starts_with(&port) {
                retired.ports.insert(key.clone(), *group);
                false
            } else {
                true
            }
        });
        retired
    }
}
