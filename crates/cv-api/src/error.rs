use axum::{
    http::{header::WWW_AUTHENTICATE, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use cv_meta::MetaError;
use serde::{Deserialize, Serialize};
use thiserror::Error;

const STORAGE_NOT_FOUND: &str = "Storage resource not found";

/// An API failure with a message suitable for the client.
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ApiError {
    #[error("{0}")]
    InvalidArgument(String),
    #[error("{0}")]
    Unauthenticated(String),
    #[error("{0}")]
    PermissionDenied(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    MethodNotAllowed(String),
    #[error("{0}")]
    AlreadyExists(String),
    #[error("{0}")]
    Aborted(String),
    #[error("{0}")]
    FailedPrecondition(String),
    #[error("{0}")]
    VersionMismatch(String),
    #[error("{0}")]
    ResourceExhausted(String),
    #[error("{0}")]
    InsufficientCapacity(String),
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    Internal(String),
}

/// The JSON error shared by HTTP failures and failed operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorDetail {
    pub code: u16,
    pub status: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<ErrorReason>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ErrorReason {
    InsufficientCapacity,
    VersionMismatch,
}

#[derive(Serialize)]
struct ErrorBody {
    error: ErrorDetail,
}

impl ApiError {
    pub fn storage_not_found() -> Self {
        Self::NotFound(STORAGE_NOT_FOUND.into())
    }

    /// Preserve the denial for trusted callers while returning the same HTTP
    /// response as an absent storage resource.
    pub fn hidden_storage_denial() -> Self {
        Self::PermissionDenied(STORAGE_NOT_FOUND.into())
    }

    fn status(&self) -> (StatusCode, &'static str) {
        match self {
            Self::InvalidArgument(_) => (StatusCode::BAD_REQUEST, "INVALID_ARGUMENT"),
            Self::Unauthenticated(_) => (StatusCode::UNAUTHORIZED, "UNAUTHENTICATED"),
            Self::PermissionDenied(message) if message == STORAGE_NOT_FOUND => {
                (StatusCode::NOT_FOUND, "NOT_FOUND")
            }
            Self::PermissionDenied(_) => (StatusCode::FORBIDDEN, "PERMISSION_DENIED"),
            Self::NotFound(_) => (StatusCode::NOT_FOUND, "NOT_FOUND"),
            Self::MethodNotAllowed(_) => (StatusCode::METHOD_NOT_ALLOWED, "UNIMPLEMENTED"),
            Self::AlreadyExists(_) => (StatusCode::CONFLICT, "ALREADY_EXISTS"),
            Self::FailedPrecondition(_) | Self::VersionMismatch(_) => {
                (StatusCode::BAD_REQUEST, "FAILED_PRECONDITION")
            }
            Self::Aborted(_) => (StatusCode::CONFLICT, "ABORTED"),
            Self::ResourceExhausted(_) | Self::InsufficientCapacity(_) => {
                (StatusCode::TOO_MANY_REQUESTS, "RESOURCE_EXHAUSTED")
            }
            Self::Unavailable(_) => (StatusCode::SERVICE_UNAVAILABLE, "UNAVAILABLE"),
            Self::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL"),
        }
    }

    pub fn detail(&self) -> ErrorDetail {
        let (code, status) = self.status();
        ErrorDetail {
            code: code.as_u16(),
            status: status.into(),
            message: self.to_string(),
            reason: match self {
                Self::InsufficientCapacity(_) => Some(ErrorReason::InsufficientCapacity),
                Self::VersionMismatch(_) => Some(ErrorReason::VersionMismatch),
                _ => None,
            },
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (code, _) = self.status();
        let mut response = (
            code,
            Json(ErrorBody {
                error: self.detail(),
            }),
        )
            .into_response();
        if code == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        response
    }
}

impl From<MetaError> for ApiError {
    fn from(error: MetaError) -> Self {
        match error {
            MetaError::PermissionDenied(_) => Self::PermissionDenied("Permission denied".into()),
            MetaError::NotLeader { .. }
            | MetaError::Unavailable(_)
            | MetaError::Compacted { .. }
            | MetaError::LeaseNotFound(_)
            | MetaError::ReRegistrationRequired => {
                Self::Unavailable("Metadata store unavailable".into())
            }
            MetaError::TooLarge => Self::ResourceExhausted("Metadata size limit exceeded".into()),
            MetaError::InvalidArgument(_) | MetaError::Storage(_) => {
                Self::Internal("Metadata store failure".into())
            }
        }
    }
}
