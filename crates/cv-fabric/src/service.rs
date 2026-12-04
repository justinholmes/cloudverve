//! Certificate-bound service authentication and authorization for internal RPCs.

pub use cv_token::certificate_thumbprint;

mod client;
mod client_connection;
mod issuer;
mod trust;
mod verify;

pub use client::{
    HttpTokenExchange, RotatingServiceTokens, ServiceChannel, ServiceCredential,
    ServiceTokenManager, TokenExchange,
};
pub use issuer::{HttpJwks, IssuerKeys, JwksSource, PublishedKeys};
pub use trust::{ServiceCa, ServiceTrust};
pub use verify::{
    AssignmentAuthorizer, AuthorizationDecision, AuthorizedService, CommandQuery,
    IamServiceAuthorizer, InProcessClient, NodeTarget, RegistryCommandAuthorizer,
    RegistryCommandDecision, RpcTarget, ServiceAuth, ServiceAuthLayer, ServiceAuthorizer,
    ServiceCaller, ServiceGrant, ServiceMethod, ServiceVerifier, VerifiedMetaDelegation,
};

/// Service routes return generic errors regardless of the failed check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceAuthError {
    InvalidCredentials,
    Denied,
    Unavailable,
}

impl std::fmt::Display for ServiceAuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidCredentials => "invalid service credentials",
            Self::Denied => "service request is not authorized",
            Self::Unavailable => "service authorization is unavailable",
        })
    }
}

impl std::error::Error for ServiceAuthError {}

impl From<ServiceAuthError> for tonic::Status {
    fn from(error: ServiceAuthError) -> Self {
        let code = match error {
            ServiceAuthError::InvalidCredentials => tonic::Code::Unauthenticated,
            ServiceAuthError::Denied => tonic::Code::PermissionDenied,
            ServiceAuthError::Unavailable => tonic::Code::Unavailable,
        };
        Self::new(code, error.to_string())
    }
}

impl ServiceAuthError {
    pub fn http_status(self) -> tonic::codegen::http::StatusCode {
        use tonic::codegen::http::StatusCode;
        match self {
            Self::InvalidCredentials => StatusCode::UNAUTHORIZED,
            Self::Denied => StatusCode::FORBIDDEN,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }
}

#[cfg(test)]
mod tests;
