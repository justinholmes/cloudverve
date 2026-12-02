use cv_meta::{LeaseId, MetaError};
use tokio::time::{interval, MissedTickBehavior};

use super::*;

const LOCK: &[u8] = b"/kms/worker";
const LOCK_TTL: u32 = 60;
const BATCH: usize = 32;

#[derive(Default)]
struct Cursors {
    trim: Option<Vec<u8>>,
    rotation: Option<Vec<u8>>,
    staged: Option<Vec<u8>>,
}

struct WorkerLease {
    id: LeaseId,
    revision: Revision,
}

impl WorkerLease {
    fn fence(&self) -> Compare {
        Compare::ModRevision(LOCK.to_vec(), self.revision)
    }
}

impl Kms {
    /// Drives bounded lifecycle work. Every replica can run this loop.
    pub async fn run_worker(&self) {
        let mut ticks = interval(Duration::from_secs(10));
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut cursors = Cursors::default();
        loop {
            ticks.tick().await;
            if let Err(error) = self.sweep_pass(self.clock.wall_time(), &mut cursors).await {
                tracing::warn!(%error, "KMS lifecycle worker will retry");
            }
        }
    }

    /// Runs one lease-protected pass and returns the number of versions marked destroyed.
    pub async fn sweep_once(&self, now: SystemTime) -> Result<usize> {
        self.sweep_pass(now, &mut Cursors::default()).await
    }

    async fn sweep_pass(&self, now: SystemTime, cursors: &mut Cursors) -> Result<usize> {
        let now = seconds(now)?;
        let Some(lease) = self.acquire_worker().await? else {
            return Ok(0);
        };
        let result = self.sweep(&lease, now, cursors).await;
        let release = self.store.lease_revoke(lease.id).await;
        let count = result?;
        match release {
            Ok(()) | Err(MetaError::LeaseNotFound(_)) => Ok(count),
            Err(error) => Err(error.into()),
        }
    }

    async fn acquire_worker(&self) -> Result<Option<WorkerLease>> {
        if self.store.get(LOCK).await?.is_some() {
            return Ok(None);
        }
        let id = self.store.lease_grant(LOCK_TTL).await?;
        let txn = self
            .store
            .txn(
                vec![Compare::Missing(LOCK.to_vec())],
                vec![Op::Put {
                    key: LOCK.to_vec(),
                    value: vec![],
                    lease: Some(id),
                }],
                vec![],
            )
            .await;
        if let Ok(result) = &txn {
            if result.succeeded {
                return Ok(Some(WorkerLease {
                    id,
                    revision: result.revision,
                }));
            }
        }
        let _ = self.store.lease_revoke(id).await;
        txn?;
        Ok(None)
    }

    async fn sweep(&self, lease: &WorkerLease, now: u64, cursors: &mut Cursors) -> Result<usize> {
        let (entries, _) = self.store.range(DESTROY.as_bytes(), BATCH).await?;
        let mut destroyed = 0;
        for entry in entries
            .into_iter()
            .take_while(|entry| due(DESTROY, now, entry))
        {
            match self.finish_destroy(lease, entry, now).await {
                Ok(true) => destroyed += 1,
                Ok(false) => {}
                Err(ApiError::Aborted(_)) => self.check_worker(lease).await?,
                Err(error) => return Err(error),
            }
        }

        let mut first_error = None;
        // Resume after failed work so later queue entries can make progress.
        for (prefix, cursor) in [
            (TRIM, &mut cursors.trim),
            (ROTATE, &mut cursors.rotation),
            (STAGED, &mut cursors.staged),
        ] {
            let (entries, _) = self
                .store
                .range_after(prefix.as_bytes(), cursor.as_deref(), BATCH)
                .await?;
            let mut exhausted = entries.len() < BATCH;
            for entry in entries {
                if prefix != TRIM && !due(prefix, now, &entry) {
                    exhausted = true;
                    break;
                }
                *cursor = Some(entry.key.clone());
                let result = match prefix {
                    TRIM => self.trim_prefix(lease, entry).await,
                    ROTATE => self.rotate_due(lease, entry, now).await,
                    _ => self.reclaim(lease, entry, now).await,
                };
                if let Err(error) = result {
                    self.check_worker(lease).await?;
                    let unavailable = matches!(error, ApiError::Unavailable(_));
                    first_error.get_or_insert(error);
                    if unavailable {
                        exhausted = false;
                        break;
                    }
                }
            }
            if exhausted {
                *cursor = None;
            }
        }
        first_error.map_or(Ok(destroyed), Err)
    }

    async fn check_worker(&self, lease: &WorkerLease) -> Result<()> {
        self.store.lease_keepalive(lease.id).await?;
        self.commit(vec![lease.fence()], vec![]).await?;
        Ok(())
    }

    async fn finish_destroy(&self, lease: &WorkerLease, index: KeyValue, now: u64) -> Result<bool> {
        let name: String = decode(&index)?;
        let mut entry = self.read_version(&name).await?;
        let (key, _) = version_parts(&name)?;
        let due = entry.0.version.state == VersionState::DestroyScheduled
            && entry
                .0
                .version
                .restore_until
                .is_some_and(|at| at <= now && deadline(DESTROY, at, &name) == index.key);
        let mut ops = vec![delete(index.key.clone())];
        if due {
            entry.0.version.state = VersionState::Destroyed;
            ops.push(entry.write()?);
            ops.push(put(location(TRIM, key), &key)?);
        }
        self.commit(vec![lease.fence(), entry.fence(), revision(&index)], ops)
            .await?;
        Ok(due)
    }

    async fn trim_prefix(&self, lease: &WorkerLease, index: KeyValue) -> Result<()> {
        let key: String = decode(&index)?;
        for _ in 0..BATCH {
            let mut record = self.read::<KeyRecord>(location(KEYS, &key)).await?;
            let mut fences = vec![lease.fence(), record.fence(), revision(&index)];
            if let Some(id) = record
                .0
                .trimmed_through
                .checked_add(1)
                .filter(|id| *id <= record.0.latest)
            {
                let version = self
                    .read::<VersionRecord>(version_location(&key, id))
                    .await?;
                if version.0.version.state == VersionState::Destroyed {
                    self.check_worker(lease).await?;
                    bao(self.transit.trim(&version.0.backing)).await?;
                    record.0.trimmed_through = id;
                    fences.push(version.fence());
                    self.commit(fences, vec![record.write()?]).await?;
                    continue;
                }
            }
            self.commit(fences, vec![delete(index.key)]).await?;
            break;
        }
        Ok(())
    }

    async fn rotate_due(&self, lease: &WorkerLease, index: KeyValue, now: u64) -> Result<()> {
        let name: String = decode(&index)?;
        let entry = self.read::<KeyRecord>(location(KEYS, &name)).await?;
        let schedule = entry.0.key.rotate_at.zip(entry.0.key.rotation_interval);
        let fences = vec![lease.fence(), revision(&index)];
        if let Some((at, interval)) =
            schedule.filter(|(at, _)| *at <= now && deadline(ROTATE, *at, &name) == index.key)
        {
            // Preserve the cadence while skipping elapsed slots during downtime.
            let elapsed = now - at;
            let next = now
                .checked_add(interval - elapsed % interval)
                .ok_or_else(internal)?;
            self.check_worker(lease).await?;
            self.append(entry, fences, None, Some(next)).await?;
        } else {
            self.commit(fences, vec![delete(index.key)]).await?;
        }
        Ok(())
    }

    async fn reclaim(&self, lease: &WorkerLease, mut entry: KeyValue, now: u64) -> Result<()> {
        let mut stage: Staging = decode(&entry)?;
        self.check_worker(lease).await?;
        let resolved = match stage.phase {
            StagePhase::Abandoned { resolved } => resolved,
            phase => {
                let resolved = matches!(phase, StagePhase::Provisioned);
                stage.phase = StagePhase::Abandoned { resolved };
                // Fence publication before attempting deletion. The backing name
                // belongs exclusively to this staging record and is never reused.
                entry.mod_revision = self
                    .commit(
                        vec![lease.fence(), revision(&entry)],
                        vec![put(entry.key.clone(), &stage)?],
                    )
                    .await?;
                resolved
            }
        };
        if !resolved {
            if !bao(self.transit.exists(&stage.backing)).await? {
                // A missing key cannot establish the outcome of a timed-out or
                // cancelled request. Revisit the name until any late material is removed.
                let retry = now.checked_add(60).ok_or_else(internal)?;
                self.commit(
                    vec![lease.fence(), revision(&entry)],
                    vec![
                        delete(entry.key.clone()),
                        put(deadline(STAGED, retry, &stage.backing), &stage)?,
                    ],
                )
                .await?;
                return Ok(());
            }
            // Keep the observation durable in case Transit deletes the key
            // but the response is lost.
            stage.phase = StagePhase::Abandoned { resolved: true };
            entry.mod_revision = self
                .commit(
                    vec![lease.fence(), revision(&entry)],
                    vec![put(entry.key.clone(), &stage)?],
                )
                .await?;
        }
        bao(self.transit.discard(&stage.backing)).await?;
        self.commit(
            vec![lease.fence(), revision(&entry)],
            vec![delete(entry.key)],
        )
        .await?;
        Ok(())
    }
}

fn revision(entry: &KeyValue) -> Compare {
    Compare::ModRevision(entry.key.clone(), entry.mod_revision)
}

fn due(prefix: &str, now: u64, entry: &KeyValue) -> bool {
    let cutoff = format!("{prefix}{now:020}/");
    entry
        .key
        .get(..cutoff.len())
        .is_some_and(|date| date <= cutoff.as_bytes())
}
