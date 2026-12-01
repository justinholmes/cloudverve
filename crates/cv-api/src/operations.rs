//! Long-running operations are stored under `/api/operations/{uuid}`.

use std::sync::Arc;

use cv_meta::{Compare, KeyValue, MetaStore, Op};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::{ApiError, ErrorDetail};

/// A long-running mutation and its current state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Operation {
    pub name: String,
    pub done: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorDetail>,
    #[serde(
        default,
        deserialize_with = "optional_json",
        skip_serializing_if = "Option::is_none"
    )]
    pub response: Option<Value>,
    #[serde(
        default,
        deserialize_with = "optional_json",
        skip_serializing_if = "Option::is_none"
    )]
    pub metadata: Option<Value>,
}

fn optional_json<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

/// The state to write when updating an operation.
pub enum OperationUpdate {
    Pending,
    Succeeded(Value),
    Failed(ApiError),
}

pub struct Operations<S: ?Sized> {
    store: Arc<S>,
}

impl<S: ?Sized> Clone for Operations<S> {
    fn clone(&self) -> Self {
        Self {
            store: self.store.clone(),
        }
    }
}

impl<S: MetaStore + ?Sized> Operations<S> {
    pub fn new(store: Arc<S>) -> Self {
        Self { store }
    }

    /// Creates a pending operation with a generated name.
    pub async fn create(&self, metadata: Option<Value>) -> Result<Operation, ApiError> {
        let operation = Operation {
            name: format!("operations/{}", Uuid::new_v4()),
            done: false,
            error: None,
            response: None,
            metadata,
        };
        let key = operation_key(&operation.name)?;
        self.write(Compare::Missing(key.clone()), key, &operation)
            .await?
            .then_some(operation)
            .ok_or_else(|| ApiError::AlreadyExists("Operation already exists".into()))
    }

    /// Replaces metadata and advances the operation. A completed update can be retried.
    pub async fn update(
        &self,
        name: &str,
        metadata: Option<Value>,
        update: OperationUpdate,
    ) -> Result<Operation, ApiError> {
        let key = operation_key(name)?;
        let (current, entry) = self.read(&key).await?;
        let (done, error, response) = match update {
            OperationUpdate::Pending => (false, None, None),
            OperationUpdate::Succeeded(response) => (true, None, Some(response)),
            OperationUpdate::Failed(error) => (true, Some(error.detail()), None),
        };
        let operation = Operation {
            name: current.name.clone(),
            done,
            error,
            response,
            metadata,
        };
        if operation == current {
            return Ok(current);
        }
        if current.done {
            return Err(ApiError::Aborted("Operation is already complete".into()));
        }
        self.write(
            Compare::ModRevision(key.clone(), entry.mod_revision),
            key,
            &operation,
        )
        .await?
        .then_some(operation)
        .ok_or_else(|| ApiError::Aborted("Operation changed during update".into()))
    }

    pub async fn get(&self, name: &str) -> Result<Operation, ApiError> {
        let (operation, _) = self.read(&operation_key(name)?).await?;
        Ok(operation)
    }

    async fn read(&self, key: &[u8]) -> Result<(Operation, KeyValue), ApiError> {
        let entry = self
            .store
            .get(key)
            .await?
            .ok_or_else(|| ApiError::NotFound("Operation not found".into()))?;
        let operation = serde_json::from_slice(&entry.value)
            .map_err(|_| ApiError::Internal("Invalid stored operation".into()))?;
        Ok((operation, entry))
    }

    async fn write(
        &self,
        compare: Compare,
        key: Vec<u8>,
        operation: &Operation,
    ) -> Result<bool, ApiError> {
        let value = serde_json::to_vec(operation)
            .map_err(|_| ApiError::Internal("Cannot encode operation".into()))?;
        let result = self
            .store
            .txn(
                vec![compare],
                vec![Op::Put {
                    key,
                    value,
                    lease: None,
                }],
                vec![],
            )
            .await?;
        Ok(result.succeeded)
    }
}

fn operation_key(name: &str) -> Result<Vec<u8>, ApiError> {
    name.strip_prefix("operations/")
        .and_then(|id| Uuid::parse_str(id).ok())
        .map(|id| format!("/api/operations/{id}").into_bytes())
        .ok_or_else(|| ApiError::InvalidArgument("Invalid operation name".into()))
}
