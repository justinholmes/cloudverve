use std::time::Duration;

use cv_node_inventory::{InventoryConfig, Role};
use cv_registry::service::{
    parse_roles,
    rpc::{InventoryReport, Observation, ObserveRequest, RegisterRequest, Session},
};
use tokio::{
    sync::watch,
    task::spawn_blocking,
    time::{sleep, sleep_until, Instant},
};
use tonic::{Code, Status};
use uuid::Uuid;

use crate::clients::{retryable, RegistryClients};

const INVENTORY_REFRESH: Duration = Duration::from_secs(30);

pub struct Agent {
    pub region: String,
    pub zone: String,
    pub address: String,
    pub renew_every: Duration,
    pub clients: RegistryClients,
}

#[derive(Clone, PartialEq)]
pub struct Snapshot {
    pub(crate) roles: Vec<Role>,
    pub(crate) bytes: Vec<u8>,
}

impl Agent {
    pub async fn run(
        self,
        roles: watch::Sender<Vec<Role>>,
        mut inventory: watch::Receiver<Option<Snapshot>>,
        active: watch::Sender<Option<u64>>,
    ) -> Result<(), Status> {
        let mut backoff = Backoff::default();
        let mut observation = loop {
            match self
                .clients
                .call(ObserveRequest {}, |mut client, request| async move {
                    client.observe(request).await
                })
                .await
            {
                Ok(observation) => break observation,
                Err(error) if retryable(&error) || error.code() == Code::PermissionDenied => {
                    tracing::warn!(%error, "Waiting for node admission or control connectivity");
                    backoff.sleep().await;
                }
                Err(error) => return Err(error),
            }
        };
        loop {
            let assigned_roles = self.check_assignment(&observation)?;
            roles.send_if_modified(|old| replace_if_changed(old, assigned_roles.clone()));
            let snapshot = inventory
                .wait_for(|snapshot| {
                    snapshot
                        .as_ref()
                        .is_some_and(|snapshot| snapshot.roles == assigned_roles)
                })
                .await
                .map_err(|_| Status::internal("inventory collector stopped"))?
                .clone()
                .expect("matching snapshot");
            let generation = self.register(observation.generation, &snapshot).await?;
            active.send_replace(Some(generation));

            // Inventory corrections and slow inventory RPCs must not delay renewal.
            let expiry = tokio::select! {
                result = self.renew(generation, &roles) => result,
                () = publish(&self.clients, generation, &roles, inventory.clone(), snapshot) => {
                    Err(Status::internal("inventory reporter stopped"))
                }
            };
            active.send_replace(None);
            // A committed expiry permits a fresh registration against our own
            // generation. A takeover by another process returns Aborted.
            observation = expiry?;
        }
    }

    #[allow(clippy::result_large_err)]
    fn check_assignment(&self, reply: &Observation) -> Result<Vec<Role>, Status> {
        if reply.region != self.region || reply.zone != self.zone {
            return Err(Status::failed_precondition(
                "registry assignment differs from configured region or zone",
            ));
        }
        if !(1..=3600).contains(&reply.lease_ttl_seconds)
            || self.renew_every >= Duration::from_secs(reply.lease_ttl_seconds.into())
        {
            return Err(Status::failed_precondition(
                "renewal interval must be shorter than the registry lease TTL",
            ));
        }
        parse_roles(&reply.roles)
    }

    async fn register(&self, expected: u64, snapshot: &Snapshot) -> Result<u64, Status> {
        let request = RegisterRequest {
            expected_generation: expected,
            request_id: Uuid::new_v4().to_string(),
            fabric_address: self.address.clone(),
            version: env!("CARGO_PKG_VERSION").into(),
            inventory_json: snapshot.bytes.clone(),
        };
        let mut backoff = Backoff::default();
        loop {
            match self
                .clients
                .call(request.clone(), |mut client, request| async move {
                    client.register(request).await
                })
                .await
            {
                Ok(reply) if expected.checked_add(1) == Some(reply.generation) => {
                    return Ok(reply.generation)
                }
                Ok(_) => {
                    return Err(Status::data_loss(
                        "registry returned an unexpected generation",
                    ))
                }
                Err(error) if retryable(&error) || error.code() == Code::FailedPrecondition => {
                    tracing::warn!(%error, "Retrying node registration");
                    backoff.sleep().await;
                }
                Err(error) => return Err(error),
            }
        }
    }

    async fn renew(
        &self,
        generation: u64,
        roles: &watch::Sender<Vec<Role>>,
    ) -> Result<Observation, Status> {
        let period = self.renew_every;
        let mut next = Instant::now();
        let mut backoff = Backoff::default();
        loop {
            sleep_until(next).await;
            let started = Instant::now();
            match self
                .clients
                .call(Session { generation }, |mut client, request| async move {
                    client.renew(request).await
                })
                .await
            {
                Ok(reply) => {
                    let assigned = self.check_assignment(&reply)?;
                    roles.send_if_modified(|old| replace_if_changed(old, assigned));
                    next = started + period;
                    backoff = Backoff::default();
                }
                Err(error) if error.code() == Code::FailedPrecondition => {
                    // Refresh assignment fields, while retaining the generation as
                    // the takeover precondition if another boot registers meanwhile.
                    let reply = self.observe_expired(generation).await?;
                    return Ok(reply);
                }
                Err(error) if retryable(&error) => {
                    tracing::warn!(%error, "Retrying node lease renewal");
                    next = Instant::now() + backoff.next().min(period);
                }
                Err(error) => return Err(error),
            }
        }
    }

    async fn observe_expired(&self, generation: u64) -> Result<Observation, Status> {
        let mut backoff = Backoff::default();
        loop {
            match self
                .clients
                .call(ObserveRequest {}, |mut client, request| async move {
                    client.observe(request).await
                })
                .await
            {
                Ok(reply) if reply.generation == generation => return Ok(reply),
                Ok(_) => return Err(Status::aborted("registration was replaced")),
                Err(error) if retryable(&error) => backoff.sleep().await,
                Err(error) => return Err(error),
            }
        }
    }
}

pub async fn sample_inventory(
    config: InventoryConfig,
    period: Duration,
    mut roles: watch::Receiver<Vec<Role>>,
    output: watch::Sender<Option<Snapshot>>,
    underlay: Option<(cv_net::overlay::Underlay, cv_net::overlay::PathHealth)>,
) -> Result<(), Status> {
    loop {
        let started = Instant::now();
        let config = config.clone();
        let collected_roles = roles.borrow_and_update().clone();
        let underlay = underlay.clone();
        let inventory = spawn_blocking(move || {
            let mut inventory = config.collect(&collected_roles)?;
            if collected_roles.contains(&Role::Compute) {
                inventory.network = underlay
                    .as_ref()
                    .map(|(profile, health)| cv_node::network::probe_readiness(profile, health));
            }
            let bytes = inventory.to_json()?;
            Ok::<_, cv_node_inventory::Error>(Snapshot {
                roles: collected_roles,
                bytes,
            })
        })
        .await
        .map_err(|_| Status::internal("inventory collection task failed"))?;
        match inventory {
            Ok(snapshot) => {
                output.send_if_modified(|old| replace_if_changed(old, Some(snapshot)));
            }
            Err(error) => {
                tracing::warn!(%error, "Could not collect node inventory");
            }
        }
        tokio::select! {
            () = sleep_until(started + period) => {}
            changed = roles.changed() => {
                changed.map_err(|_| Status::internal("inventory role source stopped"))?;
            }
        }
    }
}

async fn publish(
    client: &RegistryClients,
    generation: u64,
    roles: &watch::Sender<Vec<Role>>,
    mut inventory: watch::Receiver<Option<Snapshot>>,
    initial: Snapshot,
) {
    let mut published = initial.bytes;
    let mut refresh = Instant::now() + INVENTORY_REFRESH;
    let mut backoff = Backoff::default();
    loop {
        let snapshot = inventory
            .borrow_and_update()
            .clone()
            .filter(|snapshot| snapshot.roles == *roles.borrow());
        if let Some(snapshot) = snapshot {
            if snapshot.bytes != published || Instant::now() >= refresh {
                let started = Instant::now();
                let report = InventoryReport {
                    generation,
                    inventory_json: snapshot.bytes.clone(),
                };
                match client
                    .call(report, |mut client, request| async move {
                        client.publish_inventory(request).await
                    })
                    .await
                {
                    Ok(_) => {
                        published = snapshot.bytes;
                        refresh = started + INVENTORY_REFRESH;
                        backoff = Backoff::default();
                    }
                    Err(error) => {
                        tracing::warn!(%error, "Retrying node inventory publication");
                        backoff.sleep().await;
                    }
                }
                continue;
            }
            tokio::select! {
                () = sleep_until(refresh) => {}
                changed = inventory.changed() => if changed.is_err() { return; }
            }
        } else if inventory.changed().await.is_err() {
            return;
        }
    }
}

fn replace_if_changed<T: PartialEq>(value: &mut T, new: T) -> bool {
    if *value == new {
        return false;
    }
    *value = new;
    true
}

struct Backoff(Duration);

impl Default for Backoff {
    fn default() -> Self {
        Self(Duration::from_millis(250))
    }
}

impl Backoff {
    fn next(&mut self) -> Duration {
        let delay = self.0;
        self.0 = (delay * 2).min(Duration::from_secs(2));
        delay
    }

    async fn sleep(&mut self) {
        sleep(self.next()).await;
    }
}
