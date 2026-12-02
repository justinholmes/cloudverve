use std::time::Duration;

use cv_iam::{Member, Principal, Provenance};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    jwt::{sign_payload, validate_time, verified_payload},
    Error, Result, SigningKeyProvider, VerificationKey,
};

const TOKEN_TYPE: &str = "cv-delegation+jwt";
const MAX_LIFETIME_SECONDS: i64 = 600;

/// The authorized origin and exact RPC scope. Build this from committed state.
#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationScope {
    pub principal: String,
    pub credential_epoch: Option<u64>,
    pub federated_issuer: Option<String>,
    pub operation: Uuid,
    pub action: String,
    pub resource_uid: Uuid,
    pub caller_registration: Uuid,
    pub recipient_assignment: Uuid,
}

impl DelegationScope {
    pub fn new(
        principal: &Principal,
        operation: Uuid,
        action: &str,
        resource_uid: Uuid,
        caller_registration: Uuid,
        recipient_assignment: Uuid,
    ) -> Self {
        Self {
            principal: principal.member().to_string(),
            credential_epoch: matches!(principal.member(), Member::ServiceAccount { .. })
                .then(|| principal.credential_epoch()),
            federated_issuer: match principal.provenance() {
                Provenance::Native => None,
                Provenance::Federated { issuer } => Some(issuer.clone()),
            },
            operation,
            action: action.into(),
            resource_uid,
            caller_registration,
            recipient_assignment,
        }
    }

    fn validate(&self) -> Result<()> {
        let member: Member = self.principal.parse().map_err(|_| Error::InvalidClaims)?;
        let valid_origin = match member {
            Member::ServiceAccount { uid: Some(_), .. } => {
                self.credential_epoch.is_some() && self.federated_issuer.is_none()
            }
            Member::User(_) | Member::WorkloadIdentity { .. } => self.credential_epoch.is_none(),
            _ => false,
        };
        if !valid_origin
            || member.to_string() != self.principal
            || member.is_system_account()
            || self.federated_issuer.as_ref().is_some_and(String::is_empty)
            || self.operation.is_nil()
            || self.action.is_empty()
            || self.resource_uid.is_nil()
            || self.caller_registration.is_nil()
            || self.recipient_assignment.is_nil()
        {
            return Err(Error::InvalidClaims);
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Delegation {
    iss: String,
    iat: i64,
    exp: i64,
    scope: DelegationScope,
}

pub fn mint_delegation(
    provider: &dyn SigningKeyProvider,
    issuer: &str,
    scope: &DelegationScope,
    authorized_until: i64,
) -> Result<String> {
    scope.validate()?;
    let iat = OffsetDateTime::now_utc().unix_timestamp();
    let exp = authorized_until.min(iat + MAX_LIFETIME_SECONDS);
    if issuer.is_empty() || exp <= iat {
        return Err(Error::InvalidClaims);
    }
    sign_payload(
        provider,
        &Delegation {
            iss: issuer.into(),
            iat,
            exp,
            scope: scope.clone(),
        },
        TOKEN_TYPE,
    )
}

/// Verify against the exact expected scope and the current authorization deadline.
pub fn verify_delegation(
    keys: &[VerificationKey],
    token: &str,
    issuer: &str,
    expected: &DelegationScope,
    authorized_until: i64,
) -> Result<()> {
    verified_delegation_expiry(keys, token, issuer, expected, authorized_until).map(|_| ())
}

/// Verify the proof and return its signed expiry in Unix seconds.
pub fn verified_delegation_expiry(
    keys: &[VerificationKey],
    token: &str,
    issuer: &str,
    expected: &DelegationScope,
    authorized_until: i64,
) -> Result<i64> {
    let payload = verified_payload(keys, token, TOKEN_TYPE)?;
    let delegation: Delegation =
        serde_json::from_value(payload).map_err(|_| Error::InvalidClaims)?;
    if delegation.iss != issuer {
        return Err(Error::IssuerMismatch);
    }
    delegation.scope.validate()?;
    if delegation.scope != *expected
        || delegation.exp > authorized_until
        || !(1..=MAX_LIFETIME_SECONDS).contains(&delegation.exp.saturating_sub(delegation.iat))
    {
        return Err(Error::InvalidClaims);
    }
    validate_time(
        delegation.iat,
        delegation.iat,
        delegation.exp,
        Duration::ZERO,
    )?;
    Ok(delegation.exp)
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::{rand::SystemRandom, signature::Ed25519KeyPair};

    use super::*;
    use crate::{verify, Expectations, SigningKey, TokenType};

    struct Keys(SigningKey);

    impl Keys {
        fn new() -> Self {
            let key = Ed25519KeyPair::generate_pkcs8v1(&SystemRandom::new()).unwrap();
            Self(SigningKey::from_pkcs8(key.as_ref()).unwrap())
        }
    }

    impl SigningKeyProvider for Keys {
        fn current(&self) -> Result<SigningKey> {
            Ok(self.0.clone())
        }
        fn verification_keys(&self) -> Result<Vec<VerificationKey>> {
            Ok(vec![self.0.verification_key().clone()])
        }
    }

    #[test]
    fn delegation_checks_signer_type_expiry_and_authorization_deadline() {
        let keys = Keys::new();
        let verification = keys.verification_keys().unwrap();
        let issuer = "https://issuer.example";
        let principal = Principal::new(
            "user:tenant@example.test".parse().unwrap(),
            vec![],
            Provenance::Native,
        )
        .unwrap();
        let scope = DelegationScope::new(
            &principal,
            Uuid::from_u128(1),
            "system:workload-identities.mint",
            Uuid::from_u128(2),
            Uuid::from_u128(3),
            Uuid::from_u128(4),
        );
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let current = mint_delegation(&keys, issuer, &scope, now + 60).unwrap();
        assert!(verify_delegation(&verification, &current, issuer, &scope, now + 60).is_ok());
        assert!(matches!(
            verify_delegation(&verification, &current, issuer, &scope, now + 59),
            Err(Error::InvalidClaims)
        ));
        assert!(matches!(
            verify_delegation(
                &verification,
                &current,
                "https://other.example",
                &scope,
                now + 60
            ),
            Err(Error::IssuerMismatch)
        ));
        let wrong_keys = Keys::new().verification_keys().unwrap();
        assert!(matches!(
            verify_delegation(&wrong_keys, &current, issuer, &scope, now + 60),
            Err(Error::UnknownKey)
        ));
        assert!(matches!(
            verify(
                &verification,
                &current,
                &Expectations {
                    issuer,
                    audience: "cv:control",
                    token_type: TokenType::Access,
                    leeway: Duration::ZERO
                }
            ),
            Err(Error::TokenTypeMismatch)
        ));
        let expired = sign_payload(
            &keys,
            &Delegation {
                iss: issuer.into(),
                iat: now - 60,
                exp: now - 1,
                scope: scope.clone(),
            },
            TOKEN_TYPE,
        )
        .unwrap();
        assert!(matches!(
            verify_delegation(&verification, &expired, issuer, &scope, now + 60),
            Err(Error::Expired)
        ));
    }
}
