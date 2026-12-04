use std::{collections::BTreeSet, sync::Arc};

use async_trait::async_trait;
use axum::{
    extract::{Request, State},
    http::{header::AUTHORIZATION, HeaderMap},
    middleware::Next,
    response::Response,
};

use cv_iam::{Member, Principal, Provenance};
use cv_meta::Compare;

use crate::{ApiError, OperationAccess};

/// The caller identity established by a verified token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedPrincipal {
    pub member: String,
    pub credential_epoch: u64,
    pub groups: Vec<String>,
    pub provenance: Provenance,
}

impl AuthenticatedPrincipal {
    pub fn as_iam_principal(&self) -> Option<Principal> {
        let member = self.member.parse::<Member>().ok()?;
        Principal::new(member, self.groups.clone(), self.provenance.clone())
            .ok()
            .map(|principal| principal.with_credential_epoch(self.credential_epoch))
    }
}

#[async_trait]
pub trait TokenVerifier: Send + Sync {
    /// Checks the token and its claims before returning the authenticated member.
    async fn verify(&self, token: &str) -> Result<AuthenticatedPrincipal, ApiError>;
}

#[async_trait]
pub trait PolicySource: Send + Sync {
    /// Evaluates effective policy for the requested resource and permission.
    /// Map missing resources and lookup errors to `Deny`, and infrastructure
    /// outages to `Unavailable`.
    async fn has_permission(
        &self,
        principal: &AuthenticatedPrincipal,
        resource_name: &str,
        permission: &str,
    ) -> PolicyDecision;

    async fn can_read_creation(
        &self,
        principal: &AuthenticatedPrincipal,
        operation: &str,
        _submitter: &str,
    ) -> PolicyDecision {
        self.has_permission(principal, operation, "operations:operations.get")
            .await
    }

    async fn can_read_firewall_operation(
        &self,
        _principal: &AuthenticatedPrincipal,
        _operation: &str,
        _access: &OperationAccess,
    ) -> PolicyDecision {
        PolicyDecision::Deny
    }

    /// Authorizes a write and returns comparisons that must hold at commit.
    /// Store-backed adapters return the caller and policy versions used by the decision.
    async fn authorize_mutation(
        &self,
        principal: &AuthenticatedPrincipal,
        resource_name: &str,
        permission: &str,
    ) -> Result<Vec<Compare>, ApiError> {
        permission_result(
            self.has_permission(principal, resource_name, permission)
                .await,
        )?;
        Ok(Vec::new())
    }

    /// Returns the requested permissions that effective policy grants.
    async fn granted_permissions(
        &self,
        principal: &AuthenticatedPrincipal,
        resource_name: &str,
        wanted: &[&str],
    ) -> Result<BTreeSet<String>, ApiError> {
        let mut granted = BTreeSet::new();
        for permission in wanted {
            match self
                .has_permission(principal, resource_name, permission)
                .await
            {
                PolicyDecision::Allow => {
                    granted.insert((*permission).to_owned());
                }
                PolicyDecision::Deny => {}
                PolicyDecision::Unauthenticated => return Err(invalid_bearer()),
                PolicyDecision::Unavailable => return Err(policy_unavailable()),
            }
        }
        Ok(granted)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    Deny,
    Unauthenticated,
    Unavailable,
}

/// Verifies the bearer token and installs the principal as a request extension.
pub async fn authenticate(
    State(verifier): State<Arc<dyn TokenVerifier>>,
    mut request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let token = bearer_token(request.headers()).ok_or_else(invalid_bearer)?;
    let principal = verifier.verify(token).await?;
    let origin = principal.as_iam_principal();
    request.extensions_mut().insert(principal);
    let reply = match origin {
        Some(origin) => cv_iam::with_forward_origin(origin, next.run(request)).await,
        None => next.run(request).await,
    };
    Ok(reply)
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let mut headers = headers.get_all(AUTHORIZATION).iter();
    let (scheme, token) = headers.next()?.to_str().ok()?.split_once(' ')?;
    let token = token.trim_start_matches(' ');
    let credentials = token.trim_end_matches('=');
    (headers.next().is_none()
        && scheme.eq_ignore_ascii_case("bearer")
        && !credentials.is_empty()
        && credentials
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~+/".contains(&byte)))
    .then_some(token)
}

/// Checks permission before the caller reveals the resource.
pub async fn authorize(
    principal: &AuthenticatedPrincipal,
    resource_name: &str,
    permission: &str,
    policies: &dyn PolicySource,
) -> Result<(), ApiError> {
    permission_result(
        policies
            .has_permission(principal, resource_name, permission)
            .await,
    )
}

pub(crate) fn permission_result(decision: PolicyDecision) -> Result<(), ApiError> {
    match decision {
        PolicyDecision::Allow => Ok(()),
        PolicyDecision::Deny => Err(ApiError::PermissionDenied("Permission denied".into())),
        PolicyDecision::Unauthenticated => Err(invalid_bearer()),
        PolicyDecision::Unavailable => Err(policy_unavailable()),
    }
}

/// Fixed response for bearer credentials that cannot authenticate the request.
pub fn invalid_bearer() -> ApiError {
    ApiError::Unauthenticated("Valid bearer token required".into())
}

fn policy_unavailable() -> ApiError {
    ApiError::Unavailable("Policy service unavailable".into())
}
