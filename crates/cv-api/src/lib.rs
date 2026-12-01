//! Shared HTTP API infrastructure for cloudverve.

pub mod auth;
pub mod error;
pub mod expiry;
#[cfg(feature = "iam")]
pub mod iam_routes;
pub mod idempotency;
pub mod operations;
pub mod router;

pub use auth::{authorize, AuthenticatedPrincipal, PolicyDecision, PolicySource, TokenVerifier};
pub use error::{ApiError, ErrorDetail};
pub use expiry::{SweepLease, Sweeper};
pub use idempotency::{CanonicalRequest, IdemScope, Idempotency, MutationPlan};
pub use operations::{Operation, OperationUpdate, Operations};
pub use router::{router, ApiState, GET_OPERATION_PERMISSION};
