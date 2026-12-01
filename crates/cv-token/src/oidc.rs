use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, Value};
use url::Url;

use crate::VerificationKey;

/// Returns the issuer metadata for federation and the client credentials grant.
pub fn discovery_document(issuer: &Url) -> Value {
    let base = issuer.as_str().trim_end_matches('/');
    json!({
        "issuer": issuer.as_str(),
        "token_endpoint": format!("{base}/v1/token"),
        "jwks_uri": format!("{base}/v1/jwks"),
        "grant_types_supported": ["client_credentials"],
        "token_endpoint_auth_methods_supported": ["client_secret_post"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["EdDSA"],
        "claims_supported": ["iss", "sub", "aud", "iat", "nbf", "exp", "jti"],
    })
}

/// Publishes the Ed25519 verification keys in an RFC 8037 JWK Set.
pub fn jwks(keys: &[VerificationKey]) -> Value {
    let keys: Vec<_> = keys
        .iter()
        .map(|key| {
            json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "x": URL_SAFE_NO_PAD.encode(key.public_key()),
                "kid": key.kid(),
                "alg": "EdDSA",
                "use": "sig",
            })
        })
        .collect();
    json!({"keys": keys})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwks_matches_rfc8037() {
        // RFC 8037, Appendices A.2 and A.3.
        let key = VerificationKey::from_public_key([
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
            0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
            0xf7, 0x07, 0x51, 0x1a,
        ]);
        assert_eq!(
            jwks(&[key]),
            json!({"keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
                "kid": "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k",
                "alg": "EdDSA",
                "use": "sig"
            }]})
        );
    }

    #[test]
    fn discovery_document_fields() {
        for (issuer, base) in [
            ("https://example.internal/", "https://example.internal"),
            (
                "https://example.internal/control",
                "https://example.internal/control",
            ),
            (
                "https://example.internal/control/",
                "https://example.internal/control",
            ),
        ] {
            let issuer = Url::parse(issuer).unwrap();
            let document = discovery_document(&issuer);
            assert_eq!(document["issuer"], issuer.as_str());
            assert_eq!(document["token_endpoint"], format!("{base}/v1/token"));
            assert_eq!(document["jwks_uri"], format!("{base}/v1/jwks"));
            assert_eq!(
                document["grant_types_supported"],
                json!(["client_credentials"])
            );
            assert_eq!(document["subject_types_supported"], json!(["public"]));
            assert_eq!(
                document["id_token_signing_alg_values_supported"],
                json!(["EdDSA"])
            );
            assert!(document.get("authorization_endpoint").is_none());
        }
    }
}
