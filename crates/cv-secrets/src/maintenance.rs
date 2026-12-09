use std::time::Duration;

use async_trait::async_trait;
use cv_iam::{IamRepo, Principal};
use cv_meta::{Compare, MetaStore, Op};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::time::timeout;
use uuid::Uuid;

use crate::{now, put, secret_name, Entry, Result, Rotation, Secrets, VersionKey, VersionStatus};

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RotationEvent {
    pub secret: String,
    #[serde(with = "time::serde::rfc3339")]
    pub scheduled_time: OffsetDateTime,
}

#[async_trait]
pub trait RotationSink: Send + Sync {
    /// A successful delivery may be repeated after a crash. The secret name and
    /// scheduled time identify the event for deduplication.
    async fn emit(&self, event: RotationEvent) -> Result<()>;
}

/// Emits a tracing event. It does not publish to messaging or rotate the payload.
pub struct TracingRotationSink;

#[async_trait]
impl RotationSink for TracingRotationSink {
    async fn emit(&self, event: RotationEvent) -> Result<()> {
        tracing::info!(secret = %event.secret, scheduled_time = %event.scheduled_time, "Secret rotation due");
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Work {
    name: String,
    due: u64,
    action: WorkAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    backoff: Option<PurgeBackoff>,
}

#[derive(Deserialize, Serialize)]
struct PurgeBackoff {
    failures: u8,
    retry_at: u64,
}

pub(crate) struct PurgeCursor {
    after: Vec<u8>,
    due_through: u64,
}

#[derive(Deserialize, Serialize)]
enum WorkAction {
    Rotate,
    Purge { generation: Uuid, id: u64 },
    Delete { generation: Uuid },
}

const BATCH: usize = 16;
const PURGE_PREFIX: &[u8] = b"/secrets/work/purge/";
const MAX_PURGE_BACKOFF_SECONDS: u64 = 300;

impl Work {
    pub fn rotation(name: &str, rotation: &Rotation) -> Self {
        Self {
            name: name.into(),
            due: unix_seconds(rotation.next_rotation_time),
            action: WorkAction::Rotate,
            backoff: None,
        }
    }

    pub fn purge(key: &VersionKey<'_>, due: u64) -> Self {
        Self {
            name: key.name.into(),
            due,
            action: WorkAction::Purge {
                generation: key.generation,
                id: key.id,
            },
            backoff: None,
        }
    }

    fn delete(name: &str, generation: Uuid) -> Self {
        Self {
            name: name.into(),
            due: 0,
            action: WorkAction::Delete { generation },
            backoff: None,
        }
    }

    fn key(&self) -> Vec<u8> {
        let suffix = match self.action {
            WorkAction::Rotate => format!("rotate/{:020}/{}", self.due, self.name),
            WorkAction::Purge { generation, id } => {
                format!("purge/{:020}/{}/{generation}/{id}", self.due, self.name)
            }
            WorkAction::Delete { generation } => {
                format!("delete/{:020}/{}/{generation}", self.due, self.name)
            }
        };
        format!("/secrets/work/{suffix}").into_bytes()
    }

    pub fn put(&self) -> Result<Op> {
        put(self.key(), self)
    }

    pub fn remove(&self) -> Op {
        Op::Delete { key: self.key() }
    }
}

impl Secrets {
    pub async fn delete(&self, caller: &Principal, name: &str) -> Result<()> {
        let entry = self.find_secret(name).await?;
        let mut compares = self
            .authorize(caller, name, "secrets:secrets.delete")
            .await?;
        compares.push(self.project_fence(secret_name(name)?).await?);
        let mut entry = entry.ok_or_else(crate::secret_missing)?;
        compares.push(entry.compare());
        let job = Work::delete(name, entry.value.generation);
        if entry.value.deleting {
            self.commit(compares, vec![]).await?;
        } else {
            entry.value.deleting = true;
            let mut ops = vec![
                entry.save()?,
                job.put()?,
                Op::Delete {
                    key: crate::generation_key(entry.value.generation),
                },
            ];
            if let Some(rotation) = &entry.value.secret.rotation {
                ops.push(Work::rotation(name, rotation).remove());
            }
            self.commit(compares, ops).await?;
        }
        let generation = entry.value.generation;
        while !self.finish_delete(name, generation, None).await? {}
        Ok(())
    }

    pub(crate) async fn finish_purge(
        &self,
        key: &VersionKey<'_>,
        due: u64,
        fence: Option<&Compare>,
    ) -> Result<()> {
        let (mut entry, seal) = loop {
            let Some(mut entry) = self.entry::<VersionStatus>(&key.row()).await? else {
                return Ok(());
            };
            match entry.value {
                VersionStatus::Pending { due: reserved_due } if reserved_due == due => {
                    // Claim the abandoned reservation before fencing the backend.
                    entry.value = VersionStatus::Destroying { due, seal: true };
                    self.commit(
                        with_fence(vec![entry.compare()], fence),
                        vec![entry.save()?],
                    )
                    .await?;
                }
                VersionStatus::Destroying {
                    due: requested_due,
                    seal,
                } if requested_due == due => {
                    break (entry, seal);
                }
                _ => return Ok(()),
            }
        };
        let job = Work::purge(key, due);
        self.payloads.purge(&key.path()?, seal).await?;
        let final_state = if seal {
            Op::Delete { key: key.row() }
        } else {
            entry.value = VersionStatus::Destroyed;
            entry.save()?
        };
        self.commit(
            with_fence(vec![entry.compare()], fence),
            vec![
                final_state,
                Op::Delete {
                    key: key.wrapping(),
                },
                job.remove(),
            ],
        )
        .await
    }

    /// Runs each maintenance phase concurrently with an independent half-pass timeout.
    pub async fn maintain(&self, fence: Compare, pass_budget: Duration) -> Result<()> {
        let now = now();
        let phase_budget = pass_budget / 2;
        let (rotation, deletion, purge) = tokio::join!(
            timeout(phase_budget, self.maintain_jobs("rotate", now, &fence)),
            timeout(phase_budget, self.maintain_jobs("delete", now, &fence)),
            timeout(
                phase_budget,
                self.maintain_purges(unix_seconds(now), &fence)
            ),
        );
        for (phase, outcome) in [
            ("rotation", rotation),
            ("delete", deletion),
            ("purge", purge),
        ] {
            outcome.map_err(|_| {
                cv_api::ApiError::Unavailable(format!("Secret {phase} maintenance timed out"))
            })??;
        }
        Ok(())
    }

    async fn maintain_jobs(&self, kind: &str, now: OffsetDateTime, fence: &Compare) -> Result<()> {
        let prefix = format!("/secrets/work/{kind}/");
        let (rows, _) = self.store.range(prefix.as_bytes(), BATCH).await?;
        for row in rows {
            let entry = Entry::<Work>::decode(row)?;
            if entry.value.due > unix_seconds(now) {
                break;
            }
            let work = &entry.value;
            let result = match work.action {
                WorkAction::Rotate => self.rotate(&entry, now, fence).await,
                WorkAction::Purge { .. } => return Err(crate::invalid_metadata()),
                WorkAction::Delete { generation } => self
                    .finish_delete(&work.name, generation, Some(fence))
                    .await
                    .map(|_| ()),
            };
            if let Err(error) = result {
                tracing::warn!(status = %error.detail().status, "Secret maintenance will retry");
            }
        }
        Ok(())
    }

    pub(crate) async fn maintain_purges(&self, at: u64, fence: &Compare) -> Result<()> {
        let mut cursor = self.purge_cursor.lock().await;
        // A fixed cutoff lets the scan wrap even while new jobs keep arriving.
        let due_through = cursor.as_ref().map_or(at, |scan| scan.due_through);
        let after = cursor.as_ref().map(|scan| scan.after.as_slice());
        let (rows, _) = self
            .store
            .range_after(PURGE_PREFIX, after, BATCH + 1)
            .await?;
        let last_page = rows.len() <= BATCH;
        for row in rows.into_iter().take(BATCH) {
            // Advance before calling OpenBao so a timed-out pass resumes after this job.
            *cursor = Some(PurgeCursor {
                after: row.key.clone(),
                due_through,
            });
            let mut job = Entry::<Work>::decode(row)?;
            let WorkAction::Purge { generation, id } = job.value.action else {
                return Err(crate::invalid_metadata());
            };
            if job.value.due > due_through {
                // Subsequent keys are ordered by their original due time.
                *cursor = None;
                return Ok(());
            }
            if job
                .value
                .backoff
                .as_ref()
                .is_some_and(|retry| retry.retry_at > at)
            {
                continue;
            }
            let key = VersionKey {
                name: &job.value.name,
                generation,
                id,
            };
            if let Err(error) = self.finish_purge(&key, job.value.due, Some(fence)).await {
                tracing::warn!(status = %error.detail().status, "Secret purge will retry");
                let failures = job.value.backoff.as_ref().map_or(0, |retry| retry.failures);
                let delay = (1_u64 << failures.min(9)).min(MAX_PURGE_BACKOFF_SECONDS);
                job.value.backoff = Some(PurgeBackoff {
                    failures: failures.saturating_add(1),
                    retry_at: at.max(unix_seconds(now())).saturating_add(delay),
                });
                // A foreground retry may have completed or a new worker may own the lease.
                self.store
                    .txn(
                        vec![fence.clone(), job.compare()],
                        vec![job.save()?],
                        vec![],
                    )
                    .await?;
            }
        }
        if last_page {
            *cursor = None;
        }
        Ok(())
    }

    async fn rotate(&self, job: &Entry<Work>, now: OffsetDateTime, fence: &Compare) -> Result<()> {
        let name = &job.value.name;
        let Some(mut record) = self.find_secret(name).await? else {
            return Ok(());
        };
        let Some(rotation) = record.value.secret.rotation.as_ref() else {
            return Ok(());
        };
        if rotation.next_rotation_time > now || Work::rotation(name, rotation).key() != job.row.key
        {
            return Ok(());
        }

        let compares = vec![fence.clone(), job.compare(), record.compare()];
        // The schedule, project and lease must still be live when delivery starts.
        let project = match self.project_fence(secret_name(name)?).await {
            Ok(project) => project,
            Err(cv_api::ApiError::NotFound(_)) => {
                return self.commit(compares, vec![job.value.remove()]).await;
            }
            Err(error) => return Err(error),
        };
        if !record.value.secret.expired(now) {
            let mut delivery = compares.clone();
            delivery.push(project);
            self.commit(delivery, vec![]).await?;
            self.rotation
                .emit(RotationEvent {
                    secret: name.clone(),
                    scheduled_time: rotation.next_rotation_time,
                })
                .await?;
        }

        record.value.secret.rotation = rotation.next_after(now);
        let mut ops = vec![job.value.remove(), record.save()?];
        if let Some(next) = &record.value.secret.rotation {
            ops.push(Work::rotation(name, next).put()?);
        }
        self.commit(compares, ops).await
    }

    async fn finish_delete(
        &self,
        name: &str,
        generation: Uuid,
        fence: Option<&Compare>,
    ) -> Result<bool> {
        let Some(record) = self
            .find_secret(name)
            .await?
            .filter(|record| record.value.generation == generation && record.value.deleting)
        else {
            return Ok(true);
        };
        let prefix = VersionKey::new(&record, 0).prefix("versions");
        let (rows, _) = self.store.range(prefix.as_bytes(), BATCH).await?;
        if rows.is_empty() {
            self.commit(
                with_fence(vec![record.compare()], fence),
                vec![
                    IamRepo::<dyn MetaStore>::remove_secret_policy(secret_name(name)?)?,
                    Op::Delete {
                        key: record.row.key,
                    },
                    Op::DeletePrefix {
                        prefix: VersionKey {
                            name,
                            generation,
                            id: 0,
                        }
                        .prefix("enabled")
                        .into_bytes(),
                    },
                    Work::delete(name, generation).remove(),
                ],
            )
            .await?;
            return Ok(true);
        }
        for row in rows {
            let entry = Entry::<VersionStatus>::decode(row)?;
            let id = VersionKey::id_from_row(&entry.row.key)?;
            let key = VersionKey::new(&record, id);
            match entry.value {
                VersionStatus::Destroyed => {}
                VersionStatus::Pending { .. } | VersionStatus::Destroying { seal: true, .. } => {
                    self.payloads.purge(&key.path()?, true).await?;
                }
                _ => self.payloads.purge(&key.path()?, false).await?,
            }
            let mut ops = vec![
                Op::Delete { key: key.row() },
                Op::Delete {
                    key: key.wrapping(),
                },
            ];
            if let Some(due) = entry.value.cleanup() {
                ops.push(Work::purge(&key, due).remove());
            }
            self.commit(
                with_fence(vec![record.compare(), entry.compare()], fence),
                ops,
            )
            .await?;
        }
        Ok(false)
    }
}

fn with_fence(mut compares: Vec<Compare>, fence: Option<&Compare>) -> Vec<Compare> {
    compares.extend(fence.cloned());
    compares
}

pub(crate) fn unix_seconds(at: OffsetDateTime) -> u64 {
    at.unix_timestamp().try_into().unwrap_or_default()
}
