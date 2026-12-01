use std::{collections::BTreeSet, sync::Arc, time::Duration};

use async_trait::async_trait;
use cv_api::{
    auth::invalid_bearer, ApiError, AuthenticatedPrincipal, PolicyDecision, PolicySource,
    TokenVerifier,
};
use cv_iam::{
    test_permissions, test_permissions_without_wildcards, IamError, IamRepo, Member, Policy,
    PolicySnapshot, Principal, Provenance, ORGANIZATION_ROOT,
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
        _ if claims.cv_epoch.is_some() => return None,
        _ => {}
    }
    // Tokens issued before epochs were introduced use the initial epoch.
    principal(member, &claims.iss)
        .map(|principal| principal.with_credential_epoch(claims.cv_epoch.unwrap_or_default()))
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
            credential_epoch: live.credential_epoch(),
        })
    }
}

const CREATE_PROJECT: &str = "resourcemanager.projects.create";

impl IamAuth {
    fn caller_principal(&self, caller: &AuthenticatedPrincipal) -> Option<Principal> {
        principal(caller.member.parse().ok()?, &self.tokens.issuer)
            .map(|principal| principal.with_credential_epoch(caller.credential_epoch))
    }

    async fn account_scope(
        &self,
        target: &str,
        wanted: &[&str],
        root: &Policy,
    ) -> Result<(bool, Option<Compare>), ApiError> {
        if wanted
            .iter()
            .any(|permission| organization_managed_permission(permission))
        {
            if let Some((_, account)) = target.split_once("/serviceAccounts/") {
                let email = account.split('/').next().unwrap_or_default();
                let (privileged, compare) = self
                    .repo
                    .root_service_account_membership(email, root)
                    .await?;
                return Ok((privileged, Some(compare)));
            }
        }
        Ok((false, None))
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

fn organization_managed_permission(permission: &str) -> bool {
    matches!(
        permission,
        "iam.serviceAccountKeys.create"
            | "iam.serviceAccountKeys.delete"
            | "iam.serviceAccounts.actAs"
            | "iam.serviceAccounts.getAccessToken"
            | "iam.serviceAccounts.signJwt"
            | "iam.serviceAccounts.disable"
            | "iam.serviceAccounts.enable"
            | "iam.serviceAccounts.delete"
    )
}

fn grants(
    principal: &Principal,
    target: &str,
    snapshots: &[PolicySnapshot],
    org_managed: bool,
    wanted: &[&str],
) -> BTreeSet<String> {
    let policies: Vec<_> = snapshots.iter().map(|snapshot| &snapshot.policy).collect();
    if target == ORGANIZATION_ROOT {
        return test_permissions_without_wildcards(principal, &policies, wanted);
    }
    let (root_only, inherited): (Vec<_>, Vec<_>) = wanted
        .iter()
        .copied()
        .filter(|permission| {
            *permission != CREATE_PROJECT
                && !permission.starts_with("resourcemanager.organizations.")
        })
        .partition(|permission| org_managed && organization_managed_permission(permission));
    let mut granted = test_permissions(principal, &policies, &inherited);
    granted.extend(test_permissions_without_wildcards(
        principal,
        &policies[..1],
        &root_only,
    ));
    granted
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
            Err(ApiError::Unauthenticated(_)) => PolicyDecision::Unauthenticated,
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
        let wanted = &[permission];
        let policies = self.snapshots(target).await?;
        let (org_managed, account_compare) = self
            .account_scope(target, wanted, &policies[0].policy)
            .await?;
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
        if !grants(&principal, target, &policies, org_managed, wanted).contains(permission) {
            return Err(denied());
        }
        compares.extend(policies.into_iter().flat_map(|snapshot| snapshot.compares));
        compares.extend(account_compare);
        Ok(compares)
    }

    async fn granted_permissions(
        &self,
        caller: &AuthenticatedPrincipal,
        target: &str,
        wanted: &[&str],
    ) -> Result<BTreeSet<String>, ApiError> {
        let principal = self.caller_principal(caller).ok_or_else(invalid_bearer)?;
        let snapshots = self.snapshots(target).await?;
        let (org_managed, _) = self
            .account_scope(target, wanted, &snapshots[0].policy)
            .await?;
        // A request verified just before promotion must not use the new root policy
        // with the old epoch. Read identity state after fetching the policy versions.
        self.repo
            .resolve_live_principal(&principal)
            .await
            .map_err(|_| invalid_bearer())?;
        Ok(grants(&principal, target, &snapshots, org_managed, wanted))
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
