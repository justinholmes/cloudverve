use std::{
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use cv_iam::{IamError, IamRepo, Member};
use cv_meta::{Compare, KeyValue, MetaStore, Op};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::time::timeout;

use crate::expiry::unix_ms;

use crate::{
    auth::permission_result, ApiError, AuthenticatedPrincipal, Idempotency, Operation,
    OperationUpdate, Operations, PolicySource, SweepLease,
};

use super::Mutation;

const PENDING: &[u8] = b"/control/pending-project-creates/";

#[derive(Serialize, Deserialize)]
struct PendingProject {
    name: String,
    project: String,
    owner: Member,
}

/// Creates and processes durable project operations.
pub struct ProjectCreates {
    store: Arc<dyn MetaStore>,
    repo: Arc<IamRepo<dyn MetaStore>>,
    operations: Operations<dyn MetaStore>,
    cursor: Mutex<Option<Vec<u8>>>,
}

impl ProjectCreates {
    pub fn new(store: Arc<dyn MetaStore>, repo: Arc<IamRepo<dyn MetaStore>>) -> Self {
        Self {
            operations: Operations::new(store.clone()),
            store,
            repo,
            cursor: Mutex::new(None),
        }
    }

    pub(super) async fn submit(
        &self,
        idempotency: &Idempotency<dyn MetaStore>,
        mutation: &Mutation,
        project: &str,
        owner: Member,
    ) -> Result<Operation, ApiError> {
        idempotency
            .execute(&mutation.scope, &mutation.request, || {
                let mut plan = self.operations.plan_create_organization(
                    Some(json!({"target": format!("projects/{project}")})),
                    match &owner {
                        Member::ServiceAccount { uid: Some(uid), .. } => uid.clone(),
                        member => member.to_string(),
                    },
                )?;
                plan.compares.extend(mutation.authorization.iter().cloned());
                let pending = PendingProject {
                    name: plan.result.name.clone(),
                    project: project.into(),
                    owner,
                };
                let key = [PENDING, pending.name.as_bytes()].concat();
                plan.compares.push(Compare::Missing(key.clone()));
                plan.ops.push(Op::Put {
                    key,
                    value: serde_json::to_vec(&pending)
                        .map_err(|_| ApiError::Internal("Cannot encode project work".into()))?,
                    lease: None,
                });
                Ok(plan)
            })
            .await
    }

    pub(super) async fn get_visible(
        &self,
        name: &str,
        principal: &AuthenticatedPrincipal,
        policies: &dyn PolicySource,
    ) -> Result<Operation, ApiError> {
        let (operation, submitter) = self.operations.get_with_submitter(name).await?;
        permission_result(
            policies
                .can_read_creation(principal, name, submitter.as_deref().unwrap_or_default())
                .await,
        )
        .map_err(|error| match error {
            ApiError::PermissionDenied(_) => crate::operations::not_found(),
            error => error,
        })?;
        Ok(operation)
    }

    /// Processes one bounded batch. Each operation and its pending index entry
    /// are committed together, and the project effect shares the completion transaction.
    pub async fn finish_pending(
        &self,
        lease: &SweepLease<dyn MetaStore>,
        batch: usize,
    ) -> Result<(), ApiError> {
        let after = self
            .cursor
            .lock()
            .expect("project scan cursor poisoned")
            .clone();
        let (entries, _) = self
            .store
            .range_after(PENDING, after.as_deref(), batch)
            .await?;
        let wrap = entries.len() < batch;
        let mut first_error = None;
        for entry in entries {
            // Advance before awaiting work so timeout and cancellation also make scan progress.
            *self.cursor.lock().expect("project scan cursor poisoned") = Some(entry.key.clone());
            if let Err(error) = self.process(lease, entry).await {
                first_error.get_or_insert(error);
            }
        }
        if wrap {
            *self.cursor.lock().expect("project scan cursor poisoned") = None;
        }
        first_error.map_or(Ok(()), Err)
    }

    async fn process(
        &self,
        lease: &SweepLease<dyn MetaStore>,
        entry: KeyValue,
    ) -> Result<(), ApiError> {
        let pending: PendingProject = serde_json::from_slice(&entry.value)
            .map_err(|_| ApiError::Internal("Invalid pending project work".into()))?;
        let result = timeout(Duration::from_secs(5), self.finish(lease, &entry, &pending))
            .await
            .unwrap_or_else(|_| {
                Err(ApiError::Unavailable(
                    "Project operation attempt timed out".into(),
                ))
            });
        if let Err(error) = result {
            if let Some(mut retry) = self
                .operations
                .plan_retry(&pending.name, unix_ms(SystemTime::now())?)
                .await?
            {
                retry.compares.extend([
                    lease.fence(),
                    Compare::ModRevision(entry.key, entry.mod_revision),
                ]);
                self.store.txn(retry.compares, retry.ops, vec![]).await?;
            }
            return Err(error);
        }
        Ok(())
    }

    async fn finish(
        &self,
        lease: &SweepLease<dyn MetaStore>,
        entry: &KeyValue,
        pending: &PendingProject,
    ) -> Result<(), ApiError> {
        let (operation, work) = self.operations.work_state(&pending.name).await?;
        if let Some(work) = work {
            let now = unix_ms(SystemTime::now())?;
            let pending_age_seconds = now.saturating_sub(work.submitted_at_ms) / 1000;
            if pending_age_seconds >= 60 {
                tracing::warn!(operation = %pending.name, pending_age_seconds, "Project creation remains pending");
            } else {
                tracing::debug!(operation = %pending.name, pending_age_seconds, "Project creation pending age");
            }
            if work.retry_at_ms > now {
                return Ok(());
            }
        }
        if operation.state == crate::OperationState::Pending {
            let mut running = self
                .operations
                .plan_update(
                    &pending.name,
                    operation.metadata.clone(),
                    OperationUpdate::Running,
                )
                .await?;
            running.compares.extend([
                lease.fence(),
                Compare::ModRevision(entry.key.clone(), entry.mod_revision),
            ]);
            if !self
                .store
                .txn(running.compares, running.ops, vec![])
                .await?
                .succeeded
            {
                return Err(ApiError::Aborted(
                    "Project operation or worker lease changed".into(),
                ));
            }
        }
        let mut compares = vec![
            lease.fence(),
            Compare::ModRevision(entry.key.clone(), entry.mod_revision),
        ];
        let mut ops = vec![Op::Delete {
            key: entry.key.clone(),
        }];
        if !operation.is_done() {
            let update = match self.repo.project_owner_preconditions(&pending.owner).await {
                Err(error @ IamError::FailedPrecondition(_)) => {
                    OperationUpdate::Failed(error.into())
                }
                Err(error) => return Err(error.into()),
                Ok(_) if self.repo.project_id_reserved(&pending.project).await? => {
                    OperationUpdate::Failed(ApiError::AlreadyExists(
                        "Project ID is reserved".into(),
                    ))
                }
                Ok(owner_fences) => {
                    let project = self
                        .repo
                        .plan_create_project(&pending.project, Some(&pending.owner))
                        .await?;
                    compares.extend(owner_fences);
                    compares.extend(project.compares);
                    ops.extend(project.ops);
                    OperationUpdate::Succeeded(json!(project.result))
                }
            };
            let terminal = self
                .operations
                .plan_update(&pending.name, operation.metadata, update)
                .await?;
            compares.extend(terminal.compares);
            ops.extend(terminal.ops);
        }
        let applied = self.store.txn(compares, ops, vec![]).await?;
        if !applied.succeeded {
            return Err(ApiError::Aborted(
                "Project operation or worker lease changed".into(),
            ));
        }
        Ok(())
    }
}
