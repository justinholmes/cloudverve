use std::{collections::BTreeSet, sync::Arc, time::Duration};

use async_trait::async_trait;
use cv_api::{ApiError, AuthenticatedPrincipal, PolicyDecision, PolicySource, TokenVerifier};
use cv_iam::{test_permissions, IamError, IamRepo, Member, Principal, Provenance};
use cv_meta::MetaStore;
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

    async fn granted_permissions(
        &self,
        caller: &AuthenticatedPrincipal,
        target: &str,
        wanted: &[&str],
    ) -> Result<BTreeSet<String>, ApiError> {
        let Some(principal) = caller
            .member
            .parse()
            .ok()
            .and_then(|member| principal(member, self.tokens.issuer.as_str()))
        else {
            return Ok(BTreeSet::new());
        };
        let (project, resource) = match target
            .strip_prefix("projects/")
            .and_then(|path| path.split_once('/'))
        {
            Some((project, _)) => (&target[.."projects/".len() + project.len()], Some(target)),
            None => (target, None),
        };
        let Some(policy) = policy_result(self.repo.get_iam_policy(project).await)? else {
            return Ok(BTreeSet::new());
        };
        let mut granted = test_permissions(&principal, &[&policy], wanted);
        if let Some(resource) = resource.filter(|_| {
            wanted
                .iter()
                .any(|permission| !granted.contains(*permission))
        }) {
            if let Some(policy) = policy_result(self.repo.get_iam_policy(resource).await)? {
                granted.extend(test_permissions(&principal, &[&policy], wanted));
            }
        }
        Ok(granted)
    }
}

fn policy_result(
    result: Result<cv_iam::Policy, IamError>,
) -> Result<Option<cv_iam::Policy>, ApiError> {
    match result {
        Ok(policy) => Ok(Some(policy)),
        Err(IamError::Unavailable) => {
            Err(ApiError::Unavailable("Policy service unavailable".into()))
        }
        Err(_) => Ok(None),
    }
}
