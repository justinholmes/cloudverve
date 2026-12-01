use reqwest::StatusCode;
use serde::Deserialize;
use serde_json::value::RawValue;

pub type Result<T> = std::result::Result<T, BaoError>;

/// OpenBao errors intentionally omit response text, request URLs, and credential paths.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum BaoError {
    #[error("invalid OpenBao configuration: {0}")]
    Configuration(&'static str),
    #[error("unable to read a private OpenBao AppRole wrapping token")]
    BootstrapCredential,
    #[error("cannot verify AppRole wrapping token file permissions on this platform")]
    UnsupportedPlatform,
    #[error("OpenBao wrapping token was issued for a different creation path")]
    UnexpectedWrappingPath,
    #[error("OpenBao AppRole SecretID must have secret_id_num_uses equal to 1")]
    SecretIdNotSingleUse,
    #[error("invalid OpenBao API path")]
    InvalidPath,
    #[error("OpenBao request timed out")]
    Timeout,
    #[error("OpenBao transport failed")]
    Transport,
    #[error("OpenBao response exceeds its byte limit")]
    ResponseTooLarge,
    #[error("unable to allocate the OpenBao response buffer")]
    ResponseBufferAllocation,
    #[error("OpenBao permission denied")]
    PermissionDenied,
    #[error("OpenBao resource not found")]
    NotFound,
    #[error("OpenBao KV compare-and-set conflict")]
    CasConflict,
    #[error("OpenBao returned HTTP {0}")]
    Http(StatusCode),
    #[error("unable to encode an OpenBao request")]
    Encode,
    #[error("invalid OpenBao response")]
    Decode,
    #[error("OpenBao rejected a transit batch item")]
    BatchItem,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum StatusHandling {
    Standard,
    KvWrite,
    TransitBatch,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Rejection {
    pub error: BaoError,
    pub token_denied: bool,
}

impl From<BaoError> for Rejection {
    fn from(error: BaoError) -> Self {
        Self {
            error,
            token_denied: false,
        }
    }
}

impl Rejection {
    pub fn from_response(status: StatusCode, body: &[u8], handling: StatusHandling) -> Self {
        #[derive(Deserialize)]
        struct Errors<'a> {
            #[serde(borrow)]
            errors: Vec<&'a RawValue>,
        }

        let body = serde_json::from_slice::<Errors<'_>>(body).ok();
        let has = |message: &str| {
            body.as_ref()
                .is_some_and(|body| body.errors.iter().any(|error| error.get() == message))
        };
        // OpenBao uses the same permission-denied message for ACL failures and expired
        // tokens. Cert auth may refresh once, but a second denial is always terminal.
        let token_denied = status == StatusCode::FORBIDDEN
            && (has(r#""permission denied""#)
                || has(r#""invalid token""#)
                || has(r#""token expired""#));
        let error = match status {
            StatusCode::FORBIDDEN => BaoError::PermissionDenied,
            StatusCode::NOT_FOUND => BaoError::NotFound,
            StatusCode::BAD_REQUEST
                if handling == StatusHandling::KvWrite
                    && has(r#""check-and-set parameter did not match the current version""#) =>
            {
                BaoError::CasConflict
            }
            _ => BaoError::Http(status),
        };
        Self {
            error,
            token_denied,
        }
    }
}
