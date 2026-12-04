use aws_lc_rs::signature::{UnparsedPublicKey, ED25519};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cv_iam::{
    resource::{valid_id, valid_uuid},
    ForwardGrant, ForwardServiceGrant, Member, Principal, Provenance, ServiceResource,
};
use serde::{
    de::{self, DeserializeOwned, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use serde_json::{map::Entry, Map, Value};
use std::fmt;
use std::time::Duration;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{Error, Result, SigningKeyProvider, VerificationKey};

const MAX_TOKEN_SIZE: usize = 8 * 1024;
const DEFAULT_LIFETIME_SECONDS: i64 = 15 * 60;
const MAX_LIFETIME_SECONDS: i64 = 60 * 60;
pub const SERVICE_TOKEN_LIFETIME_SECONDS: u32 = 600;
const SIGNING_ALGORITHM: &str = "EdDSA";

/// The intended recipients of a JWT, encoded as a string or an array of strings.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum Audience {
    Single(String),
    Multiple(Vec<String>),
}

impl Audience {
    fn is_valid(&self) -> bool {
        match self {
            Self::Single(value) => !value.is_empty(),
            Self::Multiple(values) => !values.is_empty() && values.iter().all(|v| !v.is_empty()),
        }
    }

    fn contains(&self, expected: &str) -> bool {
        match self {
            Self::Single(value) => value == expected,
            Self::Multiple(values) => values.iter().any(|value| value == expected),
        }
    }
}

/// RFC 8705 certificate confirmation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateConfirmation {
    #[serde(rename = "x5t#S256")]
    pub thumbprint: String,
}

pub fn certificate_thumbprint(leaf_der: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        leaf_der,
    ))
}

/// Claims for a cloudverve JWT with Unix timestamps in seconds.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Claims {
    pub iss: String,
    pub sub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cv_uid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cv_epoch: Option<u64>,
    /// Upstream issuer authenticated by a federation flow and attested by this token's signer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cv_federated_issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cnf: Option<CertificateConfirmation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cv_node: Option<String>,
    pub aud: Audience,
    pub iat: i64,
    pub nbf: i64,
    pub exp: i64,
    pub jti: String,
}

impl Claims {
    /// Creates claims for immediate use with the default 15-minute lifetime.
    pub fn new(
        issuer: impl Into<String>,
        subject: impl Into<String>,
        audience: impl Into<String>,
    ) -> Self {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        Self {
            iss: issuer.into(),
            sub: subject.into(),
            cv_uid: None,
            cv_epoch: None,
            cv_federated_issuer: None,
            cnf: None,
            cv_node: None,
            aud: Audience::Single(audience.into()),
            iat: now,
            nbf: now,
            exp: now + DEFAULT_LIFETIME_SECONDS,
            jti: Uuid::new_v4().to_string(),
        }
    }

    /// Build access claims for an authenticated system client and its TLS leaf.
    pub fn certificate_bound(
        issuer: &str,
        principal: &Principal,
        resource: ServiceResource,
        node_id: &str,
        leaf_der: &[u8],
    ) -> Result<Self> {
        let Member::ServiceAccount {
            account,
            uid: Some(uid),
        } = principal.member()
        else {
            return Err(Error::InvalidClaims);
        };
        if !principal.member().is_system_account() || *principal.provenance() != Provenance::Native
        {
            return Err(Error::InvalidClaims);
        }
        let mut claims = Self::new(issuer, format!("sa:{account}"), resource.audience());
        claims.cv_uid = Some(uid.clone());
        claims.cv_epoch = Some(principal.credential_epoch());
        claims.cv_node = Some(node_id.into());
        claims.cnf = Some(CertificateConfirmation {
            thumbprint: certificate_thumbprint(leaf_der),
        });
        claims.exp = claims.iat + i64::from(SERVICE_TOKEN_LIFETIME_SECONDS);
        claims.validate(TokenType::Access)?;
        Ok(claims)
    }

    /// The authenticated individual identified by an access token.
    pub fn access_member(&self) -> Option<Member> {
        let mut member = self.sub.parse::<Member>().ok()?;
        if member.to_string() != self.sub {
            return None;
        }
        match (&mut member, self.cv_uid.as_deref(), self.cv_epoch) {
            (Member::ServiceAccount { uid, .. }, Some(claim_uid), Some(_))
                if uid.is_none() && valid_uuid(claim_uid) =>
            {
                *uid = Some(claim_uid.to_owned());
            }
            (
                Member::User(_) | Member::WorkloadIdentity { .. } | Member::ServiceAgent { .. },
                None,
                None,
            ) => {}
            _ => return None,
        }
        Some(member)
    }

    fn validate(&self, token_type: TokenType) -> Result<()> {
        if self.iss.is_empty()
            || self.sub.is_empty()
            || self
                .cv_federated_issuer
                .as_ref()
                .is_some_and(String::is_empty)
            || token_type == TokenType::Access && self.access_member().is_none()
            || !self.aud.is_valid()
            || self.jti.is_empty()
            || self.exp <= self.iat.max(self.nbf)
            || self.exp.saturating_sub(self.iat) > MAX_LIFETIME_SECONDS
        {
            return Err(Error::InvalidClaims);
        }
        let system = self
            .access_member()
            .is_some_and(|member| member.is_system_account());
        if system || self.cnf.is_some() || self.cv_node.is_some() {
            if !(system
                && token_type == TokenType::Access
                && matches!(&self.aud, Audience::Single(aud) if ServiceResource::is_internal_audience(aud))
                && self.cv_federated_issuer.is_none()
                && self.exp.saturating_sub(self.iat) <= i64::from(SERVICE_TOKEN_LIFETIME_SECONDS)
                && self.cv_node.as_ref().is_some_and(|node| {
                    valid_id(node)
                        && node != "cloudverve-fabric"
                        && !node.bytes().all(|byte| byte.is_ascii_digit())
                })
                && self.cnf.as_ref().is_some_and(|cnf| {
                    URL_SAFE_NO_PAD
                        .decode(&cnf.thumbprint)
                        .is_ok_and(|digest| digest.len() == 32)
                }))
            {
                return Err(Error::InvalidClaims);
            }
        } else if token_type == TokenType::Access
            && match &self.aud {
                Audience::Single(aud) => ServiceResource::is_internal_audience(aud),
                Audience::Multiple(auds) => auds
                    .iter()
                    .any(|aud| ServiceResource::is_internal_audience(aud)),
            }
        {
            return Err(Error::InvalidClaims);
        }
        Ok(())
    }
}

/// Distinguishes access tokens from identity tokens issued for federation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TokenType {
    Access,
    Identity,
}

impl TokenType {
    fn as_str(self) -> &'static str {
        match self {
            Self::Access => "at+jwt",
            Self::Identity => "JWT",
        }
    }
}

/// The issuer, audience, token type, and clock skew tolerance for verification.
pub struct Expectations<'a> {
    pub issuer: &'a str,
    pub audience: &'a str,
    pub token_type: TokenType,
    pub leeway: Duration,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Header {
    alg: String,
    kid: String,
    typ: String,
}

/// Signs a compact JWT with the provider's current Ed25519 key.
pub fn mint(
    provider: &dyn SigningKeyProvider,
    claims: &Claims,
    token_type: TokenType,
) -> Result<String> {
    claims.validate(token_type)?;
    sign_payload(provider, claims, token_type.as_str())
}

pub(crate) fn sign_payload(
    provider: &dyn SigningKeyProvider,
    claims: &impl Serialize,
    typ: &str,
) -> Result<String> {
    let key = provider.current()?;
    let header = Header {
        alg: SIGNING_ALGORITHM.into(),
        kid: key.verification_key().kid().to_owned(),
        typ: typ.into(),
    };
    let header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims)?);
    let input = format!("{header}.{payload}");
    // A 64-byte Ed25519 signature takes 86 unpadded base64url characters.
    if input.len() + 1 + 86 > MAX_TOKEN_SIZE {
        return Err(Error::TokenTooLarge);
    }
    let signature = key.sign(input.as_bytes());
    Ok(format!(
        "{input}.{}",
        URL_SAFE_NO_PAD.encode(signature.as_ref())
    ))
}

/// Verifies the signature and validates the claims against the expected issuer and audience.
pub fn verify(
    keys: &[VerificationKey],
    token: &str,
    expected: &Expectations<'_>,
) -> Result<Claims> {
    let payload = verified_payload(keys, token, expected.token_type.as_str())?;
    let has_federated_issuer = payload.get("cv_federated_issuer").is_some();
    let claims: Claims = serde_json::from_value(payload).map_err(|_| Error::InvalidClaims)?;
    claims.validate(expected.token_type)?;
    if has_federated_issuer && claims.cnf.is_some() {
        return Err(Error::InvalidClaims);
    }
    if claims.iss != expected.issuer {
        return Err(Error::IssuerMismatch);
    }
    if !claims.aud.contains(expected.audience) {
        return Err(Error::AudienceMismatch);
    }

    validate_time(claims.iat, claims.nbf, claims.exp, expected.leeway)?;
    Ok(claims)
}

pub(crate) fn verified_payload(keys: &[VerificationKey], token: &str, typ: &str) -> Result<Value> {
    if token.len() > MAX_TOKEN_SIZE {
        return Err(Error::TokenTooLarge);
    }
    let (input, signature) = token.rsplit_once('.').ok_or(Error::InvalidToken)?;
    let (header, payload) = input.split_once('.').ok_or(Error::InvalidToken)?;
    if header.is_empty() || payload.is_empty() || signature.is_empty() || payload.contains('.') {
        return Err(Error::InvalidToken);
    }

    let header: Header =
        decode_object(&decode_segment(header)?).map_err(|_| Error::InvalidToken)?;
    if header.alg != SIGNING_ALGORITHM {
        return Err(Error::InvalidToken);
    }
    if header.typ != typ {
        return Err(Error::TokenTypeMismatch);
    }
    let key = keys
        .iter()
        .find(|key| key.kid() == header.kid)
        .ok_or(Error::UnknownKey)?;
    UnparsedPublicKey::new(&ED25519, key.public_key())
        .verify(input.as_bytes(), &decode_segment(signature)?)
        .map_err(|_| Error::InvalidSignature)?;

    decode_object(&decode_segment(payload)?).map_err(|_| Error::InvalidClaims)
}

pub(crate) fn validate_time(iat: i64, nbf: i64, exp: i64, leeway: Duration) -> Result<()> {
    let now = i128::from(OffsetDateTime::now_utc().unix_timestamp());
    let leeway = i128::from(leeway.as_secs());
    if now - leeway >= i128::from(exp) {
        return Err(Error::Expired);
    }
    if now + leeway < i128::from(iat.max(nbf)) {
        return Err(Error::NotYetValid);
    }
    Ok(())
}

const META_DELEGATION_TYPE: &str = "cv-meta-delegation+jwt";
const META_DELEGATION_LIFETIME: i64 = 30;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RequestOrigin {
    pub groups: Vec<String>,
    pub federated_issuer: Option<String>,
    pub grants: Vec<ForwardGrant>,
    pub services: Vec<ForwardServiceGrant>,
}

/// Origin authority for an exact forwarded mutation and recipient.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MetaDelegation {
    pub issuer: String,
    pub principal: String,
    pub uid: String,
    pub credential_epoch: u64,
    pub origin_assignment: String,
    pub origin_sender: u64,
    pub request_origin: Option<RequestOrigin>,
    pub forwarding_assignment: String,
    pub recipient_assignment: String,
    pub cluster: [u8; 32],
    pub command_sha256: [u8; 32],
    pub issued_at: i64,
    pub expires_at: i64,
}

impl MetaDelegation {
    pub fn mint(&self, provider: &dyn SigningKeyProvider) -> Result<String> {
        self.validate(&self.issuer)?;
        sign_payload(provider, self, META_DELEGATION_TYPE)
    }

    pub fn verify(keys: &[VerificationKey], token: &str, issuer: &str) -> Result<Self> {
        let claims: Self =
            serde_json::from_value(verified_payload(keys, token, META_DELEGATION_TYPE)?)
                .map_err(|_| Error::InvalidClaims)?;
        claims.validate(issuer)?;
        Ok(claims)
    }

    pub fn origin_principal(&self) -> Option<Principal> {
        let mut member = self.principal.parse::<Member>().ok()?;
        if member.to_string() != self.principal
            || member.is_wildcard()
            || self.request_origin.is_some() == member.references_system_project()
        {
            return None;
        }
        match &mut member {
            Member::ServiceAccount { uid, .. } if uid.is_none() && valid_uuid(&self.uid) => {
                *uid = Some(self.uid.clone());
            }
            Member::User(_) | Member::WorkloadIdentity { .. }
                if self.request_origin.is_some()
                    && self.uid.is_empty()
                    && self.credential_epoch == 0 => {}
            _ => return None,
        }
        let groups = self
            .request_origin
            .as_ref()
            .map_or_else(Vec::new, |origin| origin.groups.clone());
        let provenance = self
            .request_origin
            .as_ref()
            .and_then(|origin| origin.federated_issuer.clone())
            .map_or(Provenance::Native, |issuer| Provenance::Federated {
                issuer,
            });
        Principal::new(member, groups, provenance)
            .ok()
            .map(|principal| principal.with_credential_epoch(self.credential_epoch))
    }

    fn validate(&self, issuer: &str) -> Result<()> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        if self.issuer != issuer
            || self.issued_at > now
            || self.expires_at <= now
            || !(1..=META_DELEGATION_LIFETIME)
                .contains(&self.expires_at.saturating_sub(self.issued_at))
            || [
                &self.origin_assignment,
                &self.forwarding_assignment,
                &self.recipient_assignment,
            ]
            .into_iter()
            .any(|id| !valid_uuid(id))
            || self.origin_principal().is_none()
            || self.request_origin.as_ref().is_some_and(|origin| {
                origin.grants.is_empty() || origin.grants.len() > 12 || origin.services.len() > 4
            })
        {
            return Err(Error::InvalidClaims);
        }
        Ok(())
    }
}

/// Verify a service access token against the exact resource and authenticated leaf.
pub fn verify_certificate_bound(
    keys: &[VerificationKey],
    token: &str,
    issuer: &str,
    resource: ServiceResource,
    node_id: &str,
    leaf_der: &[u8],
) -> Result<Claims> {
    let claims = verify(
        keys,
        token,
        &Expectations {
            issuer,
            audience: resource.audience(),
            token_type: TokenType::Access,
            leeway: Duration::from_secs(60),
        },
    )?;
    if claims.cv_node.as_deref() != Some(node_id)
        || claims
            .cnf
            .as_ref()
            .is_none_or(|cnf| cnf.thumbprint != certificate_thumbprint(leaf_der))
    {
        return Err(Error::InvalidClaims);
    }
    Ok(claims)
}

fn decode_segment(segment: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(segment)
        .map_err(|_| Error::InvalidToken)
}

fn decode_object<T: DeserializeOwned>(bytes: &[u8]) -> serde_json::Result<T> {
    let UniqueJson(value) = serde_json::from_slice(bytes)?;
    if !value.is_object() {
        return Err(de::Error::custom("expected a JSON object"));
    }
    serde_json::from_value(value)
}

// Check member names before converting to Value, which would replace duplicates.
struct UniqueJson(Value);

impl<'de> Deserialize<'de> for UniqueJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct UniqueJsonVisitor;

        impl<'de> Visitor<'de> for UniqueJsonVisitor {
            type Value = UniqueJson;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("JSON with unique object member names")
            }

            fn visit_bool<E: de::Error>(self, value: bool) -> std::result::Result<Self::Value, E> {
                Ok(UniqueJson(Value::from(value)))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> std::result::Result<Self::Value, E> {
                Ok(UniqueJson(Value::from(value)))
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> std::result::Result<Self::Value, E> {
                Ok(UniqueJson(Value::from(value)))
            }

            fn visit_f64<E: de::Error>(self, value: f64) -> std::result::Result<Self::Value, E> {
                Ok(UniqueJson(Value::from(value)))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<Self::Value, E> {
                Ok(UniqueJson(Value::from(value)))
            }

            fn visit_unit<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(UniqueJson(Value::Null))
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(UniqueJson(value)) = seq.next_element()? {
                    values.push(value);
                }
                Ok(UniqueJson(Value::Array(values)))
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut members = Map::new();
                while let Some(name) = map.next_key::<String>()? {
                    let Entry::Vacant(entry) = members.entry(name) else {
                        return Err(de::Error::custom("duplicate JSON object member"));
                    };
                    let UniqueJson(value) = map.next_value()?;
                    entry.insert(value);
                }
                Ok(UniqueJson(Value::Object(members)))
            }
        }

        deserializer.deserialize_any(UniqueJsonVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SigningKey;
    use aws_lc_rs::{rand::SystemRandom, signature::Ed25519KeyPair};
    use serde_json::json;

    #[test]
    fn meta_delegation_has_a_distinct_type_and_exact_issuer() {
        let provider = provider();
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let id = Uuid::new_v4().to_string();
        let delegation = MetaDelegation {
            issuer: ISSUER.into(),
            principal: "sa:cv-system/origin".into(),
            uid: id.clone(),
            credential_epoch: 2,
            origin_assignment: id,
            origin_sender: 1,
            request_origin: None,
            forwarding_assignment: Uuid::new_v4().to_string(),
            recipient_assignment: Uuid::new_v4().to_string(),
            cluster: [1; 32],
            command_sha256: [2; 32],
            issued_at: now,
            expires_at: now + 30,
        };
        let token = delegation.mint(&provider).unwrap();
        let keys = provider.verification_keys().unwrap();
        assert_eq!(
            MetaDelegation::verify(&keys, &token, ISSUER).unwrap(),
            delegation
        );
        assert!(MetaDelegation::verify(&keys, &token, "https://other.example.internal").is_err());
        assert!(matches!(
            verify(&keys, &token, &expected()),
            Err(Error::TokenTypeMismatch)
        ));
    }

    #[test]
    fn meta_delegation_carries_tenant_uid_epoch_and_authorization() {
        let provider = provider();
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let uid = Uuid::new_v4().to_string();
        let assignment = Uuid::new_v4().to_string();
        let delegation = MetaDelegation {
            issuer: ISSUER.into(),
            principal: "sa:project-a/tenant".into(),
            uid: uid.clone(),
            credential_epoch: 7,
            origin_assignment: assignment.clone(),
            origin_sender: 2,
            request_origin: Some(RequestOrigin {
                groups: vec![],
                federated_issuer: None,
                services: vec![],
                grants: vec![ForwardGrant {
                    resource: "projects/project-a".into(),
                    permissions: vec!["compute:vms.create".into()],
                    direct_role: None,
                    iam_epoch: serde_json::from_value(serde_json::json!({"Missing": [47]}))
                        .unwrap(),
                }],
            }),
            forwarding_assignment: assignment,
            recipient_assignment: Uuid::new_v4().to_string(),
            cluster: [1; 32],
            command_sha256: [2; 32],
            issued_at: now,
            expires_at: now + 30,
        };
        let token = delegation.mint(&provider).unwrap();
        let claims =
            MetaDelegation::verify(&provider.verification_keys().unwrap(), &token, ISSUER).unwrap();
        let principal = claims.origin_principal().unwrap();
        assert_eq!(principal.stable_identity(), uid);
        assert_eq!(principal.credential_epoch(), 7);
        assert_eq!(claims, delegation);
        let forged = MetaDelegation {
            principal: "sa:cv-system/tenant".into(),
            ..delegation
        };
        assert!(forged.mint(&provider).is_err());
    }

    const ISSUER: &str = "https://example.internal/";
    const AUDIENCE: &str = "cloudverve";

    struct Provider(SigningKey);

    impl SigningKeyProvider for Provider {
        fn current(&self) -> Result<SigningKey> {
            Ok(self.0.clone())
        }

        fn verification_keys(&self) -> Result<Vec<VerificationKey>> {
            Ok(vec![self.0.verification_key().clone()])
        }
    }

    fn provider() -> Provider {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Provider(SigningKey::from_pkcs8(pkcs8.as_ref()).unwrap())
    }

    fn claims() -> Claims {
        Claims::new(ISSUER, "user:alice@example.internal", AUDIENCE)
    }

    fn expected() -> Expectations<'static> {
        Expectations {
            issuer: ISSUER,
            audience: AUDIENCE,
            token_type: TokenType::Access,
            leeway: Duration::from_secs(60),
        }
    }

    fn sign_segments(key: &SigningKey, header: &str, payload: &str) -> String {
        let input = format!("{header}.{payload}");
        let signature = key.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()))
    }

    #[test]
    fn duplicate_claim_rejected() {
        let provider = provider();
        let keys = provider.verification_keys().unwrap();
        let claims = claims();
        let token = mint(&provider, &claims, TokenType::Access).unwrap();
        let (header, _) = token.split_once('.').unwrap();
        let mut claims = serde_json::to_string(&claims).unwrap();
        claims.pop();
        for extension in [
            r#""extension":1,"exte\u006esion":2"#,
            r#""extension":[{"member":1,"member":2}]"#,
        ] {
            let payload = URL_SAFE_NO_PAD.encode(format!("{claims},{extension}}}"));
            let token = sign_segments(&provider.0, header, &payload);
            assert!(matches!(
                verify(&keys, &token, &expected()),
                Err(Error::InvalidClaims)
            ));
        }
    }

    #[test]
    fn array_header_rejected() {
        let provider = provider();
        let keys = provider.verification_keys().unwrap();
        let token = mint(&provider, &claims(), TokenType::Access).unwrap();
        let (_, compact) = token.split_once('.').unwrap();
        let (payload, _) = compact.split_once('.').unwrap();
        let header = URL_SAFE_NO_PAD.encode(json!(["EdDSA", keys[0].kid(), "at+jwt"]).to_string());
        let token = sign_segments(&provider.0, &header, payload);
        assert!(matches!(
            verify(&keys, &token, &expected()),
            Err(Error::InvalidToken)
        ));
    }

    #[test]
    fn array_claims_rejected() {
        let provider = provider();
        let keys = provider.verification_keys().unwrap();
        let claims = claims();
        let token = mint(&provider, &claims, TokenType::Access).unwrap();
        let (header, _) = token.split_once('.').unwrap();
        let payload = URL_SAFE_NO_PAD.encode(
            json!([
                claims.iss, claims.sub, claims.aud, claims.iat, claims.nbf, claims.exp, claims.jti
            ])
            .to_string(),
        );
        let token = sign_segments(&provider.0, header, &payload);
        assert!(matches!(
            verify(&keys, &token, &expected()),
            Err(Error::InvalidClaims)
        ));
    }

    #[test]
    fn audience_must_match_exact_string_or_array_member() {
        let provider = provider();
        let keys = provider.verification_keys().unwrap();
        let expected = expected();
        for (aud, matches_audience) in [
            (Audience::Single(AUDIENCE.into()), true),
            (Audience::Single(AUDIENCE.to_uppercase()), false),
            (
                Audience::Multiple(vec!["other".into(), AUDIENCE.into()]),
                true,
            ),
            (
                Audience::Multiple(vec!["other".into(), format!("{AUDIENCE}/")]),
                false,
            ),
        ] {
            let claims = Claims { aud, ..claims() };
            let token = mint(&provider, &claims, TokenType::Access).unwrap();
            let verified = verify(&keys, &token, &expected);
            if matches_audience {
                assert_eq!(verified.unwrap(), claims);
            } else {
                assert!(matches!(verified, Err(Error::AudienceMismatch)));
            }
        }
    }

    #[test]
    fn token_types_are_emitted_and_enforced() {
        let provider = provider();
        let keys = provider.verification_keys().unwrap();
        let claims = claims();
        for (token_type, typ, other) in [
            (TokenType::Access, "at+jwt", TokenType::Identity),
            (TokenType::Identity, "JWT", TokenType::Access),
        ] {
            let token = mint(&provider, &claims, token_type).unwrap();
            let (header, _) = token.split_once('.').unwrap();
            let header: Value = serde_json::from_slice(&decode_segment(header).unwrap()).unwrap();
            assert_eq!(header["typ"], typ);
            let expected = Expectations {
                token_type,
                ..expected()
            };
            assert_eq!(verify(&keys, &token, &expected).unwrap(), claims);
            let wrong_type = Expectations {
                token_type: other,
                ..expected
            };
            assert!(matches!(
                verify(&keys, &token, &wrong_type),
                Err(Error::TokenTypeMismatch)
            ));
        }
    }

    #[test]
    fn mint_verify_roundtrip() {
        let provider = provider();
        let claims = claims();
        assert_eq!(claims.exp - claims.iat, 900);
        assert_ne!(claims.jti, Claims::new(ISSUER, &claims.sub, AUDIENCE).jti);
        let token = mint(&provider, &claims, TokenType::Access).unwrap();
        let keys = provider.verification_keys().unwrap();

        let expected = expected();
        assert_eq!(verify(&keys, &token, &expected).unwrap(), claims);

        let recently_expired = Claims {
            iat: claims.iat - 90,
            nbf: claims.iat - 90,
            exp: claims.iat - 10,
            ..claims
        };
        let token = mint(&provider, &recently_expired, TokenType::Access).unwrap();
        assert_eq!(verify(&keys, &token, &expected).unwrap(), recently_expired);
        let no_leeway = Expectations {
            leeway: Duration::ZERO,
            ..expected
        };
        assert!(matches!(
            verify(&keys, &token, &no_leeway),
            Err(Error::Expired)
        ));
    }

    #[test]
    fn jwt_rejects_malformed_and_confused() {
        let provider = provider();
        let keys = provider.verification_keys().unwrap();
        let claims = claims();
        let expected = expected();
        let token = mint(&provider, &claims, TokenType::Access).unwrap();
        let (input, signature) = token.rsplit_once('.').unwrap();
        let (header, payload) = input.split_once('.').unwrap();
        let kid = keys[0].kid();
        let encode_header = |alg, kid, typ| {
            URL_SAFE_NO_PAD.encode(json!({"alg": alg, "kid": kid, "typ": typ}).to_string())
        };
        let none = encode_header("none", kid, "at+jwt");
        let hs256 = encode_header("HS256", kid, "at+jwt");
        let unknown = encode_header("EdDSA", "unknown", "at+jwt");
        let missing_type = URL_SAFE_NO_PAD.encode(json!({"alg": "EdDSA", "kid": kid}).to_string());
        let unknown_type = encode_header("EdDSA", kid, "unknown");
        let object_alg = URL_SAFE_NO_PAD
            .encode(json!({"alg": {"EdDSA": null}, "kid": kid, "typ": "at+jwt"}).to_string());
        let duplicate = URL_SAFE_NO_PAD.encode(format!(
            r#"{{"alg":"none","alg":"EdDSA","kid":"{kid}","typ":"at+jwt"}}"#
        ));
        let critical = URL_SAFE_NO_PAD.encode(
            json!({"alg": "EdDSA", "kid": kid, "typ": "at+jwt", "crit": ["b64"], "b64": false})
                .to_string(),
        );
        let mut bad_signature = URL_SAFE_NO_PAD.decode(signature).unwrap();
        bad_signature[0] ^= 1;

        for (case, invalid) in [
            ("none", format!("{none}.{payload}.")),
            ("HS256", sign_segments(&provider.0, &hs256, payload)),
            ("unknown kid", sign_segments(&provider.0, &unknown, payload)),
            (
                "missing typ",
                sign_segments(&provider.0, &missing_type, payload),
            ),
            (
                "unknown typ",
                sign_segments(&provider.0, &unknown_type, payload),
            ),
            (
                "object alg",
                sign_segments(&provider.0, &object_alg, payload),
            ),
            (
                "duplicate alg",
                sign_segments(&provider.0, &duplicate, payload),
            ),
            (
                "critical header",
                sign_segments(&provider.0, &critical, payload),
            ),
            (
                "bad signature",
                format!("{input}.{}", URL_SAFE_NO_PAD.encode(bad_signature)),
            ),
            (
                "non-base64url header",
                format!("+{header}.{payload}.{signature}"),
            ),
            (
                "non-base64url payload",
                sign_segments(&provider.0, header, &format!("{payload}/")),
            ),
            ("padded signature", format!("{token}=")),
            ("empty payload", sign_segments(&provider.0, header, "")),
            ("extra segment", format!("{token}.a")),
        ] {
            assert!(verify(&keys, &invalid, &expected).is_err(), "{case}");
        }

        let oversized = Claims {
            jti: "A".repeat(8193),
            ..claims.clone()
        };
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&oversized).unwrap());
        let token = sign_segments(&provider.0, header, &payload);
        assert!(matches!(
            verify(&keys, &token, &expected),
            Err(Error::TokenTooLarge)
        ));
        assert!(matches!(
            mint(&provider, &oversized, TokenType::Access),
            Err(Error::TokenTooLarge)
        ));

        let overlong_lifetime = Claims {
            exp: claims.iat + 3601,
            ..claims.clone()
        };
        assert!(matches!(
            mint(&provider, &overlong_lifetime, TokenType::Access),
            Err(Error::InvalidClaims)
        ));
        for (case, invalid_claims) in [
            (
                "expired",
                Claims {
                    iat: claims.iat - 200,
                    nbf: claims.iat - 200,
                    exp: claims.iat - 120,
                    ..claims.clone()
                },
            ),
            (
                "future nbf",
                Claims {
                    nbf: claims.iat + 120,
                    ..claims.clone()
                },
            ),
            (
                "future iat",
                Claims {
                    iat: claims.iat + 120,
                    ..claims.clone()
                },
            ),
            (
                "wrong issuer",
                Claims {
                    iss: "https://example.internal/other".into(),
                    ..claims.clone()
                },
            ),
            (
                "wrong audience",
                Claims {
                    aud: Audience::Single("other".into()),
                    ..claims.clone()
                },
            ),
            ("too long", overlong_lifetime),
        ] {
            let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&invalid_claims).unwrap());
            let invalid = sign_segments(&provider.0, header, &payload);
            assert!(verify(&keys, &invalid, &expected).is_err(), "{case}");
        }
    }
}

#[cfg(test)]
mod service_claim_tests {
    use super::*;

    #[test]
    fn service_claims_require_a_single_internal_audience_and_bounded_lifetime() {
        let uid = "446e656b-31df-4eb8-9ccf-f33ea3f51d85";
        let principal = Principal::new(
            Member::ServiceAccount {
                account: "cv-system/controller".into(),
                uid: Some(uid.into()),
            },
            vec![],
            Provenance::Native,
        )
        .unwrap()
        .with_credential_epoch(4);
        let claims = Claims::certificate_bound(
            "https://issuer.example.internal",
            &principal,
            ServiceResource::NodeAgent,
            "control-one",
            b"abc",
        )
        .unwrap();
        let wire = serde_json::to_value(&claims).unwrap();
        assert_eq!(wire["aud"], "cv:node-agent");
        assert_eq!(wire["cv_node"], "control-one");
        assert_eq!(wire["cv_uid"], uid);
        assert_eq!(wire["cv_epoch"], 4);
        assert_eq!(
            wire["cnf"]["x5t#S256"],
            "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"
        );
        assert!(wire.get("cv_federated_issuer").is_none());
        for invalid in [
            Claims {
                aud: Audience::Multiple(vec!["cv:node-agent".into()]),
                ..claims.clone()
            },
            Claims {
                aud: Audience::Multiple(vec!["cv:node-agent".into(), "cv:meta".into()]),
                ..claims.clone()
            },
            Claims {
                aud: Audience::Single("tenant-api".into()),
                ..claims.clone()
            },
            Claims {
                exp: claims.iat + 601,
                ..claims.clone()
            },
            Claims {
                cnf: None,
                ..claims.clone()
            },
            Claims {
                cv_federated_issuer: Some("https://upstream.example.internal".into()),
                ..claims
            },
        ] {
            assert!(invalid.validate(TokenType::Access).is_err());
        }
    }
}
