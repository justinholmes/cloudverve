use std::{collections::BTreeSet, sync::Arc, time::Duration};

use async_trait::async_trait;
use cv_api::{ApiError, AuthenticatedPrincipal, PolicyDecision, PolicySource, TokenVerifier};
use cv_iam::{
    test_permissions, IamError, IamRepo, Member, PolicySnapshot, Principal, Provenance,
    ORGANIZATION_ROOT,
};
use cv_meta::{Compare, MetaStore};
use cv_token::{Claims, Expectations, TokenType};

use crate::tokens::Tokens;

pub struct IamAuth {
    pub repo: Arc<IamRepo<dyn MetaStore>>,
    pub tokens: Arc<Tokens>,
}

fn principal(member: Member, issuer: &str) -> Option<Principal> {
    let provenance = match member {
        Member::WorkloadIdentity { .. } => Provenance::Federated {
            issuer: issuer.into(),
        },
        _ => Provenance::Native,
    };
    Principal::new(member, vec![], provenance).ok()
}

fn claims_principal(claims: Claims) -> Option<Principal> {
    let mut member = claims.sub.parse::<Member>().ok()?;
    match (&mut member, claims.uid) {
        (Member::ServiceAccount { uid, .. }, Some(claim_uid)) if uid.is_none() => {
            *uid = Some(claim_uid);
        }
        (Member::ServiceAccount { .. }, _) | (_, Some(_)) => return None,
        _ => {}
    }
    principal(member, &claims.iss)
}

#[async_trait]
impl TokenVerifier for IamAuth {
    async fn verify(&self, token: &str) -> Option<AuthenticatedPrincipal> {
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
        .ok()?;
        let principal = claims_principal(claims)?;
        let live = self.repo.resolve_live_principal(&principal).await.ok()?;
        Some(AuthenticatedPrincipal {
            member: live.member().to_string(),
        })
    }
}

const CREATE_PROJECT: &str = "resourcemanager.projects.create";

impl IamAuth {
    fn caller_principal(&self, caller: &AuthenticatedPrincipal) -> Option<Principal> {
        principal(caller.member.parse().ok()?, &self.tokens.issuer)
    }

    async fn snapshots(&self, target: &str) -> Result<Vec<PolicySnapshot>, ApiError> {
        let mut policies = vec![self.repo.policy_snapshot(ORGANIZATION_ROOT).await?];
        if target == ORGANIZATION_ROOT {
            return Ok(policies);
        }
        if let Some((project, _)) = target
            .strip_prefix("projects/")
            .and_then(|path| path.split_once('/'))
        {
            let parent = &target[.."projects/".len() + project.len()];
            policies.extend(policy_result(self.repo.policy_snapshot(parent).await)?);
        }
        policies.extend(policy_result(self.repo.policy_snapshot(target).await)?);
        Ok(policies)
    }
}

fn grants(
    principal: &Principal,
    target: &str,
    snapshots: &[PolicySnapshot],
    wanted: &[&str],
) -> BTreeSet<String> {
    let policies: Vec<_> = snapshots.iter().map(|snapshot| &snapshot.policy).collect();
    let wanted: Vec<_> = wanted
        .iter()
        .copied()
        .filter(|permission| {
            target == ORGANIZATION_ROOT
                || (*permission != CREATE_PROJECT
                    && !permission.starts_with("resourcemanager.organizations."))
        })
        .collect();
    test_permissions(principal, &policies, &wanted)
}

#[async_trait]
impl PolicySource for IamAuth {
    async fn has_permission(
        &self,
        caller: &AuthenticatedPrincipal,
        target: &str,
        permission: &str,
    ) -> PolicyDecision {
        match self
            .granted_permissions(caller, target, &[permission])
            .await
        {
            Ok(granted) if granted.contains(permission) => PolicyDecision::Allow,
            Ok(_) => PolicyDecision::Deny,
            Err(_) => PolicyDecision::Unavailable,
        }
    }

    async fn authorize_mutation(
        &self,
        caller: &AuthenticatedPrincipal,
        target: &str,
        permission: &str,
    ) -> Result<Vec<Compare>, ApiError> {
        let denied = || ApiError::PermissionDenied("Permission denied".into());
        let principal = self.caller_principal(caller).ok_or_else(denied)?;
        let mut compares = self
            .repo
            .live_principal_preconditions(&principal)
            .await
            .map_err(|error| match error {
                IamError::Unauthenticated => {
                    ApiError::Aborted("Caller changed during authorization".into())
                }
                error => error.into(),
            })?;
        let policies = self.snapshots(target).await?;
        if !grants(&principal, target, &policies, &[permission]).contains(permission) {
            return Err(denied());
        }
        compares.extend(policies.into_iter().flat_map(|snapshot| snapshot.compares));
        Ok(compares)
    }

    async fn granted_permissions(
        &self,
        caller: &AuthenticatedPrincipal,
        target: &str,
        wanted: &[&str],
    ) -> Result<BTreeSet<String>, ApiError> {
        let Some(principal) = self.caller_principal(caller) else {
            return Ok(BTreeSet::new());
        };
        Ok(grants(
            &principal,
            target,
            &self.snapshots(target).await?,
            wanted,
        ))
    }
}

fn policy_result(
    result: Result<PolicySnapshot, IamError>,
) -> Result<Option<PolicySnapshot>, ApiError> {
    match result {
        Ok(policy) => Ok(Some(policy)),
        Err(IamError::Unavailable) => {
            Err(ApiError::Unavailable("Policy service unavailable".into()))
        }
        Err(_) => Ok(None),
    }
}
