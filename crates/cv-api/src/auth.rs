use std::sync::Arc;

use async_trait::async_trait;
use axum::{
    extract::{Request, State},
    http::{header::AUTHORIZATION, HeaderMap},
    middleware::Next,
    response::Response,
};

use crate::ApiError;

/// The caller identity established by a verified token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedPrincipal {
    pub member: String,
}

#[async_trait]
pub trait TokenVerifier: Send + Sync {
    /// Checks the token and its claims before returning the authenticated member.
    async fn verify(&self, token: &str) -> Option<AuthenticatedPrincipal>;
}

#[async_trait]
pub trait PolicySource: Send + Sync {
    /// Evaluates effective policy for the requested resource and permission.
    async fn has_permission(
        &self,
        principal: &AuthenticatedPrincipal,
        resource_name: &str,
        permission: &str,
    ) -> Result<bool, ApiError>;
}

/// Verifies the bearer token and installs the principal as a request extension.
pub async fn authenticate(
    State(verifier): State<Arc<dyn TokenVerifier>>,
    mut request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let unauthenticated = || ApiError::Unauthenticated("Valid bearer token required".into());
    let token = bearer_token(request.headers()).ok_or_else(unauthenticated)?;
    let principal = verifier.verify(token).await.ok_or_else(unauthenticated)?;
    request.extensions_mut().insert(principal);
    Ok(next.run(request).await)
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let mut headers = headers.get_all(AUTHORIZATION).iter();
    let (scheme, token) = headers.next()?.to_str().ok()?.split_once(' ')?;
    let token = token.trim_start_matches(' ');
    (headers.next().is_none()
        && scheme.eq_ignore_ascii_case("bearer")
        && !token.is_empty()
        && !token
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte == b','))
    .then_some(token)
}

/// Checks permission before the caller looks up the resource.
pub async fn authorize(
    principal: &AuthenticatedPrincipal,
    resource_name: &str,
    permission: &str,
    policies: &dyn PolicySource,
) -> Result<(), ApiError> {
    match policies
        .has_permission(principal, resource_name, permission)
        .await
    {
        Ok(true) => Ok(()),
        Ok(false) | Err(ApiError::NotFound(_) | ApiError::PermissionDenied(_)) => {
            Err(ApiError::PermissionDenied("Permission denied".into()))
        }
        Err(error) => Err(error),
    }
}
