use aws_lc_rs::signature::{UnparsedPublicKey, ED25519};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{Error, Result, SigningKeyProvider, VerificationKey};

const MAX_TOKEN_SIZE: usize = 8 * 1024;
const DEFAULT_LIFETIME_SECONDS: i64 = 15 * 60;
const MAX_LIFETIME_SECONDS: i64 = 60 * 60;

/// Claims for a cloudverve JWT with a single audience and Unix timestamps in seconds.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Claims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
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
            aud: audience.into(),
            iat: now,
            nbf: now,
            exp: now + DEFAULT_LIFETIME_SECONDS,
            jti: Uuid::new_v4().to_string(),
        }
    }

    fn validate(&self) -> Result<()> {
        if self.iss.is_empty()
            || self.sub.is_empty()
            || self.aud.is_empty()
            || self.jti.is_empty()
            || self.exp <= self.iat.max(self.nbf)
            || self.exp.saturating_sub(self.iat) > MAX_LIFETIME_SECONDS
        {
            return Err(Error::InvalidClaims);
        }
        Ok(())
    }
}

/// The issuer, audience, and clock skew tolerance to use when verifying a token.
pub struct Expectations<'a> {
    pub issuer: &'a str,
    pub audience: &'a str,
    pub leeway: Duration,
}

#[derive(Deserialize, Serialize)]
enum Algorithm {
    #[serde(rename = "EdDSA")]
    EdDsa,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Header {
    alg: Algorithm,
    kid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    typ: Option<String>,
}

/// Signs a compact JWT with the provider's current Ed25519 key.
pub fn mint(provider: &dyn SigningKeyProvider, claims: &Claims) -> Result<String> {
    claims.validate()?;
    let key = provider.current()?;
    let header = Header {
        alg: Algorithm::EdDsa,
        kid: key.verification_key().kid().to_owned(),
        typ: Some("JWT".into()),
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
    if token.len() > MAX_TOKEN_SIZE {
        return Err(Error::TokenTooLarge);
    }
    let (input, signature) = token.rsplit_once('.').ok_or(Error::InvalidToken)?;
    let (header, payload) = input.split_once('.').ok_or(Error::InvalidToken)?;
    if header.is_empty() || payload.is_empty() || signature.is_empty() || payload.contains('.') {
        return Err(Error::InvalidToken);
    }

    let header: Header =
        serde_json::from_slice(&decode_segment(header)?).map_err(|_| Error::InvalidToken)?;
    let key = keys
        .iter()
        .find(|key| key.kid() == header.kid)
        .ok_or(Error::UnknownKey)?;
    UnparsedPublicKey::new(&ED25519, key.public_key())
        .verify(input.as_bytes(), &decode_segment(signature)?)
        .map_err(|_| Error::InvalidSignature)?;

    let claims: Claims =
        serde_json::from_slice(&decode_segment(payload)?).map_err(|_| Error::InvalidClaims)?;
    claims.validate()?;
    if claims.iss != expected.issuer {
        return Err(Error::IssuerMismatch);
    }
    if claims.aud != expected.audience {
        return Err(Error::AudienceMismatch);
    }

    let now = i128::from(OffsetDateTime::now_utc().unix_timestamp());
    let leeway = i128::from(expected.leeway.as_secs());
    if now - leeway >= i128::from(claims.exp) {
        return Err(Error::Expired);
    }
    if now + leeway < i128::from(claims.iat.max(claims.nbf)) {
        return Err(Error::NotYetValid);
    }
    Ok(claims)
}

fn decode_segment(segment: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(segment)
        .map_err(|_| Error::InvalidToken)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SigningKey;
    use aws_lc_rs::{rand::SystemRandom, signature::Ed25519KeyPair};
    use serde_json::json;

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
            leeway: Duration::from_secs(60),
        }
    }

    fn sign_segments(key: &SigningKey, header: &str, payload: &str) -> String {
        let input = format!("{header}.{payload}");
        let signature = key.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()))
    }

    #[test]
    fn mint_verify_roundtrip() {
        let provider = provider();
        let claims = claims();
        assert_eq!(claims.exp - claims.iat, 900);
        assert_ne!(claims.jti, Claims::new(ISSUER, &claims.sub, AUDIENCE).jti);
        let token = mint(&provider, &claims).unwrap();
        let keys = provider.verification_keys().unwrap();

        let expected = expected();
        assert_eq!(verify(&keys, &token, &expected).unwrap(), claims);

        let recently_expired = Claims {
            iat: claims.iat - 90,
            nbf: claims.iat - 90,
            exp: claims.iat - 10,
            ..claims
        };
        let token = mint(&provider, &recently_expired).unwrap();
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
        let token = mint(&provider, &claims).unwrap();
        let (input, signature) = token.rsplit_once('.').unwrap();
        let (header, payload) = input.split_once('.').unwrap();
        let kid = keys[0].kid();
        let encode_header =
            |alg, kid| URL_SAFE_NO_PAD.encode(json!({"alg": alg, "kid": kid}).to_string());
        let none = encode_header("none", kid);
        let hs256 = encode_header("HS256", kid);
        let unknown = encode_header("EdDSA", "unknown");
        let duplicate =
            URL_SAFE_NO_PAD.encode(format!(r#"{{"alg":"none","alg":"EdDSA","kid":"{kid}"}}"#));
        let critical = URL_SAFE_NO_PAD
            .encode(json!({"alg": "EdDSA", "kid": kid, "crit": ["b64"], "b64": false}).to_string());
        let mut bad_signature = URL_SAFE_NO_PAD.decode(signature).unwrap();
        bad_signature[0] ^= 1;

        for (case, invalid) in [
            ("none", format!("{none}.{payload}.")),
            ("HS256", sign_segments(&provider.0, &hs256, payload)),
            ("unknown kid", sign_segments(&provider.0, &unknown, payload)),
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
            mint(&provider, &oversized),
            Err(Error::TokenTooLarge)
        ));

        let overlong_lifetime = Claims {
            exp: claims.iat + 3601,
            ..claims.clone()
        };
        assert!(matches!(
            mint(&provider, &overlong_lifetime),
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
                    aud: "other".into(),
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
