use std::{collections::BTreeSet, sync::Arc, time::Duration};

use async_trait::async_trait;
use cv_api::{
    auth::invalid_bearer, ApiError, AuthenticatedPrincipal, OperationAccess, PolicyDecision,
    PolicySource, TokenVerifier,
};
use cv_iam::{
    AuthorizationContext, IamError, IamRepo, Principal, Provenance, ResourceKind, ResourceName,
};
use cv_meta::{Compare, MetaStore};
use cv_token::{Claims, Expectations, TokenType};

use crate::tokens::Tokens;

/// Control-plane token verification and IAM authorization.
///
/// Group bindings are inert in v1. Verified requests carry no groups until
/// the M8 console and identity-provider integration supplies trusted membership.
pub struct IamAuth {
    pub repo: Arc<IamRepo<dyn MetaStore>>,
    pub tokens: Arc<Tokens>,
}

fn claims_principal(claims: Claims) -> Option<Principal> {
    let member = claims.access_member()?;
    if member.references_system_project() || claims.cnf.is_some() {
        return None;
    }
    // Only the configured issuer's verified token can attest upstream provenance.
    let provenance = claims
        .cv_federated_issuer
        .map_or(Provenance::Native, |issuer| Provenance::Federated {
            issuer,
        });
    Principal::new(member, vec![], provenance)
        .ok()
        .map(|principal| principal.with_credential_epoch(claims.cv_epoch.unwrap_or_default()))
}

#[async_trait]
impl TokenVerifier for IamAuth {
    async fn verify(&self, token: &str) -> Result<AuthenticatedPrincipal, ApiError> {
        let claims = cv_token::verify(
            &self.tokens.verification_keys,
            token,
            &Expectations {
                issuer: self.tokens.issuer.as_str(),
                audience: &self.tokens.audience,
                token_type: TokenType::Access,
                leeway: Duration::from_secs(60),
            },
        )
        .map_err(|_| invalid_bearer())?;
        let principal = claims_principal(claims).ok_or_else(invalid_bearer)?;
        let live =
            self.repo
                .resolve_live_principal(&principal)
                .await
                .map_err(|error| match error {
                    IamError::Unauthenticated => invalid_bearer(),
                    other => other.into(),
                })?;
        Ok(AuthenticatedPrincipal {
            member: live.member().to_string(),
            credential_epoch: live.credential_epoch(),
            provenance: live.provenance().clone(),
            // V1 has no group provider. Group bindings are inert until M8 console/IdP integration.
            groups: vec![],
        })
    }
}

impl IamAuth {
    async fn authorize(
        &self,
        caller: &AuthenticatedPrincipal,
        target: &str,
        wanted: &[&str],
        context: AuthorizationContext<'_>,
    ) -> Result<(BTreeSet<String>, Vec<Compare>), IamError> {
        let principal = caller.as_iam_principal().ok_or(IamError::Unauthenticated)?;
        let target = ResourceName::parse(target)
            .map_err(|error| IamError::InvalidArgument(error.to_string()))?;
        self.repo
            .authorize(&principal, target, wanted, context)
            .await
    }
}

fn decision(grants: Result<(BTreeSet<String>, Vec<Compare>), IamError>) -> PolicyDecision {
    match grants {
        Ok((grants, _)) if !grants.is_empty() => PolicyDecision::Allow,
        Ok(_)
        | Err(
            IamError::NotFound(_) | IamError::InvalidArgument(_) | IamError::PermissionDenied(_),
        ) => PolicyDecision::Deny,
        Err(IamError::Unauthenticated) => PolicyDecision::Unauthenticated,
        Err(_) => PolicyDecision::Unavailable,
    }
}

#[async_trait]
impl PolicySource for IamAuth {
    async fn has_permission(
        &self,
        caller: &AuthenticatedPrincipal,
        target: &str,
        permission: &str,
    ) -> PolicyDecision {
        decision(
            self.authorize(caller, target, &[permission], AuthorizationContext::None)
                .await,
        )
    }

    async fn can_read_creation(
        &self,
        caller: &AuthenticatedPrincipal,
        operation: &str,
        submitter: &str,
    ) -> PolicyDecision {
        decision(
            self.authorize(
                caller,
                operation,
                &["operations:operations.get"],
                AuthorizationContext::Creation { submitter },
            )
            .await,
        )
    }

    async fn can_read_firewall_operation(
        &self,
        caller: &AuthenticatedPrincipal,
        operation: &str,
        access: &OperationAccess,
    ) -> PolicyDecision {
        let Ok(target) = ResourceName::parse(&access.target) else {
            return PolicyDecision::Deny;
        };
        if target.kind() != ResourceKind::Firewall {
            return PolicyDecision::Deny;
        }
        decision(
            self.authorize(
                caller,
                operation,
                &["operations:operations.get"],
                AuthorizationContext::FirewallOperation {
                    target,
                    submitter: &access.submitter,
                },
            )
            .await,
        )
    }

    async fn authorize_mutation(
        &self,
        caller: &AuthenticatedPrincipal,
        target: &str,
        permission: &str,
    ) -> Result<Vec<Compare>, ApiError> {
        let (grants, compares) = self
            .authorize(caller, target, &[permission], AuthorizationContext::None)
            .await
            .map_err(|error| match error {
                IamError::Unauthenticated => {
                    ApiError::Aborted("Caller changed during authorization".into())
                }
                error => error.into(),
            })?;
        if grants.is_empty() {
            return Err(ApiError::PermissionDenied("Permission denied".into()));
        }
        Ok(compares)
    }

    async fn granted_permissions(
        &self,
        caller: &AuthenticatedPrincipal,
        target: &str,
        wanted: &[&str],
    ) -> Result<BTreeSet<String>, ApiError> {
        Ok(self
            .authorize(caller, target, wanted, AuthorizationContext::None)
            .await?
            .0)
    }
}
