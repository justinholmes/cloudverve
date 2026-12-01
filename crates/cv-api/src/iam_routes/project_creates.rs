use std::sync::Arc;

use cv_iam::{IamRepo, Member};
use cv_meta::{Compare, KeyValue, MetaStore, Op};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    ApiError, CanonicalRequest, IdemScope, Idempotency, Operation, OperationUpdate, Operations,
    SweepLease,
};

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
}

impl ProjectCreates {
    pub fn new(store: Arc<dyn MetaStore>, repo: Arc<IamRepo<dyn MetaStore>>) -> Self {
        Self {
            operations: Operations::new(store.clone()),
            store,
            repo,
        }
    }

    pub(super) async fn submit(
        &self,
        idempotency: &Idempotency<dyn MetaStore>,
        scope: &IdemScope,
        request: &CanonicalRequest,
        parent: &str,
        project: &str,
        owner: Member,
    ) -> Result<Operation, ApiError> {
        idempotency
            .execute(scope, request, || {
                let mut plan = self.operations.plan_create(
                    parent,
                    Some(json!({"target": format!("projects/{project}")})),
                )?;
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

    /// Processes one bounded batch. Each operation and its pending index entry
    /// are committed together, and the project effect shares the completion transaction.
    pub async fn finish_pending(
        &self,
        lease: &SweepLease<dyn MetaStore>,
        batch: usize,
    ) -> Result<(), ApiError> {
        let (entries, _) = self.store.range(PENDING, batch).await?;
        let mut first_error = None;
        for entry in entries {
            if let Err(error) = self.finish(lease, entry).await {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    async fn finish(
        &self,
        lease: &SweepLease<dyn MetaStore>,
        entry: KeyValue,
    ) -> Result<(), ApiError> {
        let pending: PendingProject = serde_json::from_slice(&entry.value)
            .map_err(|_| ApiError::Internal("Invalid pending project work".into()))?;
        let operation = self.operations.get(&pending.name).await?;
        let mut compares = vec![
            lease.fence(),
            Compare::ModRevision(entry.key.clone(), entry.mod_revision),
        ];
        let mut ops = vec![Op::Delete { key: entry.key }];
        if !operation.done {
            let update = if self.repo.project_id_reserved(&pending.project).await? {
                OperationUpdate::Failed(ApiError::AlreadyExists("Project ID is reserved".into()))
            } else {
                let project = self
                    .repo
                    .plan_create_project(&pending.project, Some(&pending.owner))?;
                compares.extend(project.compares);
                ops.extend(project.ops);
                OperationUpdate::Succeeded(json!(project.result))
            };
            let terminal = self
                .operations
                .plan_update(&pending.name, operation.metadata, update)
                .await?;
            compares.extend(terminal.compares);
            ops.extend(terminal.ops);
        }
        // A failed comparison leaves the work pending for the next lock holder.
        self.store.txn(compares, ops, vec![]).await?;
        Ok(())
    }
}
