//! Shared HTTP API infrastructure for cloudverve.

pub mod auth;
pub mod error;
pub mod idempotency;
pub mod operations;
pub mod router;

pub use auth::{authorize, AuthenticatedPrincipal, PolicySource, TokenVerifier};
pub use error::{ApiError, ErrorDetail};
pub use idempotency::Idempotency;
pub use operations::{Operation, OperationUpdate, Operations};
pub use router::{router, ApiState, GET_OPERATION_PERMISSION};
