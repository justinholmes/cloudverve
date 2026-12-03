//! Atomic mutation and replay storage under `/api/idem/`.

use std::{
    future::Future,
    sync::Arc,
    time::{Duration, SystemTime},
};

use cv_meta::{Compare, MetaError, MetaStore, Op, Revision};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{value::RawValue, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    expiry::{
        deadline, hex, index_key, index_put, put, unix_ms, EXPIRY_PREFIX, IDEM_PREFIX, LOCK_KEY,
        OPERATION_PREFIX,
    },
    operations::retain_for_replay,
    ApiError,
};

const REPLAY_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);
const EXECUTION_TIMEOUT: Duration = Duration::from_secs(10);

/// A stable verified member and server-defined RPC identifier.
pub struct IdemScope {
    pub principal: String,
    pub method: &'static str,
}

/// The canonical target and validated payload of a mutation.
#[derive(Clone)]
pub struct CanonicalRequest {
    request_id: Uuid,
    target: String,
    hash: [u8; 32],
}

impl CanonicalRequest {
    /// Supply the canonical resource name and apply RPC defaults to the payload
    /// before calling this constructor. The request ID is supplied separately.
    pub fn new(
        request_id: Uuid,
        target: impl Into<String>,
        mut payload: Value,
    ) -> Result<Self, ApiError> {
        let target = target.into();
        payload.sort_all_objects();
        let serialized = serde_json::to_vec(&(&target, payload))
            .map_err(|_| ApiError::Internal("Cannot encode canonical request".into()))?;
        let hash = Sha256::digest(serialized).into();
        Ok(Self {
            request_id,
            target,
            hash,
        })
    }

    fn key(&self, scope: &IdemScope) -> Result<Vec<u8>, ApiError> {
        if scope.principal.is_empty()
            || scope.method.is_empty()
            || !scope
                .method
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b":._-".contains(&byte))
        {
            return Err(ApiError::InvalidArgument(
                "Invalid idempotency scope".into(),
            ));
        }
        Ok(receipt_key(&scope.principal, scope.method, self.request_id))
    }
}

pub(crate) fn receipt_prefix(principal: &str, method: &str) -> String {
    let principal = hex(&Sha256::digest(principal.as_bytes()));
    format!("/api/idem/{principal}/{method}/")
}

pub(crate) fn receipt_key(principal: &str, method: &str, request_id: Uuid) -> Vec<u8> {
    format!("{}{request_id}", receipt_prefix(principal, method)).into_bytes()
}

/// Canonicalization for state-dependent defaults and an equivalent encoding
/// for receipts written before the context was persisted.
pub struct RequestDefaults<C, L> {
    pub canonicalize: C,
    pub legacy_alternative: L,
}

/// A pure plan for one metadata transaction. Use `Operations::plan_create` or
/// `Operations::plan_reference` for results that return an operation resource.
pub struct MutationPlan<T> {
    pub compares: Vec<Compare>,
    pub ops: Vec<Op>,
    pub result: T,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Record<T> {
    hash: [u8; 32],
    pub(crate) expires_at: u64,
    pub(crate) result: T,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    context: Option<Value>,
}

pub struct Idempotency<S: ?Sized> {
    store: Arc<S>,
}

impl<S: ?Sized> Clone for Idempotency<S> {
    fn clone(&self) -> Self {
        Self {
            store: self.store.clone(),
        }
    }
}

impl<S: MetaStore + ?Sized> Idempotency<S> {
    pub fn new(store: Arc<S>) -> Self {
        Self { store }
    }

    /// Commits the mutation and its replay result together after validating the
    /// result can be decoded. Authenticate and authorize before building the scope
    /// from the verified member. Planning may run in multiple contenders and must
    /// be free of side effects.
    pub async fn execute<T: Serialize + DeserializeOwned>(
        &self,
        scope: &IdemScope,
        request: &CanonicalRequest,
        plan: impl FnOnce() -> Result<MutationPlan<T>, ApiError>,
    ) -> Result<T, ApiError> {
        self.execute_with_conflict(
            scope,
            request,
            ApiError::Aborted("Mutation precondition failed".into()),
            plan,
        )
        .await
    }

    /// Supplies the RPC's conflict error for a failed plan comparison.
    pub async fn execute_with_conflict<T: Serialize + DeserializeOwned>(
        &self,
        scope: &IdemScope,
        request: &CanonicalRequest,
        conflict: ApiError,
        plan: impl FnOnce() -> Result<MutationPlan<T>, ApiError>,
    ) -> Result<T, ApiError> {
        self.execute_with_revision(scope, request, conflict, || async { plan() })
            .await
            .map(|(result, _)| result)
    }

    /// Supports asynchronous planning and returns the original commit revision on replay.
    /// The revision can be used for a result field, such as an etag, that is only known at commit.
    pub async fn execute_with_revision<T, F>(
        &self,
        scope: &IdemScope,
        request: &CanonicalRequest,
        conflict: ApiError,
        plan: impl FnOnce() -> F,
    ) -> Result<(T, Revision), ApiError>
    where
        T: Serialize + DeserializeOwned,
        F: Future<Output = Result<MutationPlan<T>, ApiError>>,
    {
        self.execute_with_context(
            scope,
            request,
            conflict,
            RequestDefaults {
                canonicalize: |_: &Value| Ok(request.clone()),
                legacy_alternative: no_legacy_alternative,
            },
            || async { Ok((plan().await?, None)) },
        )
        .await
    }

    /// When defaults depend on committed resource state, store the context in
    /// the same transaction as the receipt. On replay, canonicalize against
    /// that context before comparing the request hash.
    pub async fn execute_with_context<T, F, C, L, LegacyFuture>(
        &self,
        scope: &IdemScope,
        request: &CanonicalRequest,
        conflict: ApiError,
        defaults: RequestDefaults<C, L>,
        plan: impl FnOnce() -> F,
    ) -> Result<(T, Revision), ApiError>
    where
        T: Serialize + DeserializeOwned,
        F: Future<Output = Result<(MutationPlan<T>, Option<Value>), ApiError>>,
        C: Fn(&Value) -> Result<CanonicalRequest, ApiError>,
        L: Fn(T) -> LegacyFuture,
        LegacyFuture: Future<Output = Result<Option<CanonicalRequest>, ApiError>>,
    {
        let check_identity = |normalized: CanonicalRequest| {
            if normalized.target != request.target || normalized.request_id != request.request_id {
                return Err(ApiError::Internal(
                    "Idempotency context changed request identity".into(),
                ));
            }
            Ok(normalized.hash)
        };
        let hash = |context: Option<&Value>| match context {
            Some(context) => check_identity((defaults.canonicalize)(context)?),
            None => Ok(request.hash),
        };
        let legacy = |result| async {
            (defaults.legacy_alternative)(result)
                .await?
                .map(check_identity)
                .transpose()
        };
        tokio::time::timeout(
            EXECUTION_TIMEOUT,
            self.execute_inner(scope, request, conflict, hash, legacy, plan),
        )
        .await
        .map_err(|_| ApiError::Unavailable("Idempotent transaction timed out".into()))?
    }

    /// Tests for an exact, unexpired deletion receipt scoped to the same verified identity.
    /// A different request using the ID cannot use this receipt as authorization.
    #[cfg(feature = "iam")]
    pub(crate) async fn has_delete_receipt(
        &self,
        scope: &IdemScope,
        request: &CanonicalRequest,
    ) -> Result<bool, ApiError> {
        match self
            .replay::<(), _>(&request.key(scope)?, &|_| Ok(request.hash), &|_| {
                std::future::ready(Ok(None))
            })
            .await
        {
            Ok(result) => Ok(result.is_some()),
            Err(ApiError::Aborted(_)) => Ok(false),
            Err(error) => Err(error),
        }
    }

    async fn execute_inner<T, F, LegacyFuture>(
        &self,
        scope: &IdemScope,
        request: &CanonicalRequest,
        conflict: ApiError,
        hash: impl Fn(Option<&Value>) -> Result<[u8; 32], ApiError>,
        legacy: impl Fn(T) -> LegacyFuture,
        plan: impl FnOnce() -> F,
    ) -> Result<(T, Revision), ApiError>
    where
        T: Serialize + DeserializeOwned,
        F: Future<Output = Result<(MutationPlan<T>, Option<Value>), ApiError>>,
        LegacyFuture: Future<Output = Result<Option<[u8; 32]>, ApiError>>,
    {
        let key = request.key(scope)?;
        if let Some(replay) = self.replay(&key, &hash, &legacy).await? {
            return Ok(replay);
        }
        let (mut plan, context) = match plan().await {
            Ok(plan) => plan,
            Err(error) => return self.replay(&key, &hash, &legacy).await?.ok_or(error),
        };
        if plan.ops.iter().any(touches_reserved_key) {
            return Err(ApiError::InvalidArgument(
                "Mutation plan touches a reserved API key".into(),
            ));
        }
        let expires_at = deadline(SystemTime::now(), REPLAY_WINDOW)?;
        retain_for_replay(&mut plan, &request.target, expires_at)?;
        let encoded_result = serde_json::value::to_raw_value(&plan.result)
            .map_err(|_| ApiError::Internal("Cannot encode mutation result".into()))?;
        let result = decode_result(encoded_result.as_ref())?;
        let record = Record {
            hash: hash(context.as_ref())?,
            expires_at,
            result: encoded_result.as_ref(),
            context,
        };
        let value = serde_json::to_vec(&record)
            .map_err(|_| ApiError::Internal("Cannot encode mutation result".into()))?;
        plan.compares.insert(0, Compare::Missing(key.clone()));
        plan.ops.push(index_put(expires_at, &key)?);
        plan.ops.push(put(key.clone(), value));
        let committed = match self.store.preflight_txn(&plan.compares, &plan.ops, &[]) {
            Ok(()) => self.store.txn(plan.compares, plan.ops, vec![]).await,
            Err(error) => Err(error),
        };
        let failure = match committed {
            Ok(committed) if committed.succeeded => return Ok((result, committed.revision)),
            Ok(_) => conflict,
            Err(error @ MetaError::PermissionDenied(_)) => return Err(error.into()),
            Err(error) => error.into(),
        };
        self.replay(&key, &hash, &legacy).await?.ok_or(failure)
    }

    async fn replay<T, LegacyFuture>(
        &self,
        key: &[u8],
        hash: &impl Fn(Option<&Value>) -> Result<[u8; 32], ApiError>,
        legacy: &impl Fn(T) -> LegacyFuture,
    ) -> Result<Option<(T, Revision)>, ApiError>
    where
        T: DeserializeOwned,
        LegacyFuture: Future<Output = Result<Option<[u8; 32]>, ApiError>>,
    {
        for _ in 0..3 {
            let Some(entry) = self.store.get(key).await? else {
                return Ok(None);
            };
            let record: Record<&RawValue> = serde_json::from_slice(&entry.value)
                .map_err(|_| ApiError::Internal("Invalid idempotency record".into()))?;
            if record.expires_at > unix_ms(SystemTime::now())? {
                if record.hash != hash(record.context.as_ref())? {
                    let equivalent = if record.context.is_none() {
                        match decode_result(record.result) {
                            Ok(result) => legacy(result).await? == Some(record.hash),
                            Err(_) => false,
                        }
                    } else {
                        false
                    };
                    if !equivalent {
                        return Err(ApiError::Aborted(
                            "Request ID already used for a different request".into(),
                        ));
                    }
                }
                return decode_result(record.result)
                    .map(|result| Some((result, entry.mod_revision)));
            }
            let index = index_key(record.expires_at, key)?;
            let cleared = self
                .store
                .txn(
                    vec![
                        Compare::ModRevision(key.to_vec(), entry.mod_revision),
                        Compare::ModRevision(index.clone(), entry.mod_revision),
                    ],
                    vec![Op::Delete { key: key.to_vec() }, Op::Delete { key: index }],
                    vec![],
                )
                .await?;
            if cleared.succeeded {
                return Ok(None);
            }
        }
        Err(ApiError::Aborted(
            "Idempotency record changed during expiry".into(),
        ))
    }
}

async fn no_legacy_alternative<T>(_: T) -> Result<Option<CanonicalRequest>, ApiError> {
    Ok(None)
}

fn decode_result<T: DeserializeOwned>(result: &RawValue) -> Result<T, ApiError> {
    serde_json::from_str(result.get())
        .map_err(|_| ApiError::Internal("Cannot decode mutation result".into()))
}

fn touches_reserved_key(op: &Op) -> bool {
    let reserved = [IDEM_PREFIX, EXPIRY_PREFIX, LOCK_KEY];
    match op {
        Op::Put { key, .. } => reserved.iter().any(|prefix| key.starts_with(prefix)),
        Op::Delete { key } => reserved
            .iter()
            .chain([&OPERATION_PREFIX])
            .any(|prefix| key.starts_with(prefix)),
        Op::DeletePrefix { prefix } => reserved
            .iter()
            .chain([&OPERATION_PREFIX])
            .any(|reserved| prefix.starts_with(reserved) || reserved.starts_with(prefix)),
    }
}
