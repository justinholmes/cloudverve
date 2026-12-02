use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, Value};
use url::Url;

use crate::{Error, Result, VerificationKey};

/// Returns the workload identity metadata for `/.well-known/openid-configuration`.
/// The issuer has no authorization endpoint because it serves non-interactive federation.
pub fn discovery_document(issuer: &Url) -> Result<Value> {
    let jwks_uri = endpoint(issuer, "jwks")?;
    Ok(json!({
        "issuer": issuer.as_str(),
        "jwks_uri": jwks_uri.as_str(),
        "response_types_supported": ["id_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["EdDSA"],
        "claims_supported": ["iss", "sub", "aud", "iat", "nbf", "exp", "jti"],
        "scopes_supported": ["openid"],
    }))
}

/// Returns OAuth authorization server metadata for the client credentials grant.
pub fn oauth_authorization_server_metadata(issuer: &Url) -> Result<Value> {
    let token_endpoint = endpoint(issuer, "token")?;
    let jwks_uri = endpoint(issuer, "jwks")?;
    Ok(json!({
        "issuer": issuer.as_str(),
        "token_endpoint": token_endpoint.as_str(),
        "grant_types_supported": ["client_credentials"],
        "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
        "jwks_uri": jwks_uri.as_str(),
    }))
}

/// Advertise the dedicated mTLS endpoint alongside the tenant token endpoint.
pub fn advertise_mtls(metadata: &mut Value, alias: &Url) -> Result<()> {
    if alias.scheme() != "https"
        || alias.path() != "/v1/token"
        || alias.query().is_some()
        || alias.fragment().is_some()
        || !alias.username().is_empty()
        || alias.password().is_some()
    {
        return Err(Error::InvalidIssuer);
    }
    metadata["token_endpoint_auth_methods_supported"] = json!([
        "client_secret_post",
        "client_secret_basic",
        "tls_client_auth"
    ]);
    metadata["tls_client_certificate_bound_access_tokens"] = json!(true);
    metadata["mtls_endpoint_aliases"] = json!({"token_endpoint": alias.as_str()});
    Ok(())
}

fn endpoint(issuer: &Url, resource: &str) -> Result<Url> {
    let path_prefix = issuer.path().trim_end_matches('/');
    if issuer.scheme() != "https"
        || issuer.query().is_some()
        || issuer.fragment().is_some()
        || !issuer.username().is_empty()
        || issuer.password().is_some()
        || path_prefix.contains("//")
    {
        return Err(Error::InvalidIssuer);
    }
    let mut url = issuer.clone();
    url.set_path(path_prefix);
    url.path_segments_mut()
        .map_err(|_| Error::InvalidIssuer)?
        .pop_if_empty()
        .extend(["v1", resource]);
    Ok(url)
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
            (
                "https://example.internal:8443/control%2Ftenant/",
                "https://example.internal:8443/control%2Ftenant",
            ),
        ] {
            let issuer = Url::parse(issuer).unwrap();
            assert_eq!(
                discovery_document(&issuer).unwrap(),
                json!({
                    "issuer": issuer.as_str(),
                    "jwks_uri": format!("{base}/v1/jwks"),
                    "response_types_supported": ["id_token"],
                    "subject_types_supported": ["public"],
                    "id_token_signing_alg_values_supported": ["EdDSA"],
                    "claims_supported": ["iss", "sub", "aud", "iat", "nbf", "exp", "jti"],
                    "scopes_supported": ["openid"],
                })
            );
            assert_eq!(
                oauth_authorization_server_metadata(&issuer).unwrap(),
                json!({
                    "issuer": issuer.as_str(),
                    "token_endpoint": format!("{base}/v1/token"),
                    "grant_types_supported": ["client_credentials"],
                    "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
                    "jwks_uri": format!("{base}/v1/jwks"),
                })
            );
        }
    }

    #[test]
    fn issuer_trailing_slashes_normalized() {
        for (path, prefix) in [
            ("///", ""),
            ("/control//", "/control"),
            ("/control%2Ftenant///", "/control%2Ftenant"),
        ] {
            let issuer = Url::parse(&format!("https://example.internal{path}")).unwrap();
            let discovery = discovery_document(&issuer).unwrap();
            let oauth = oauth_authorization_server_metadata(&issuer).unwrap();
            assert_eq!(discovery["issuer"], issuer.as_str());
            assert_eq!(oauth["issuer"], issuer.as_str());
            assert_eq!(
                discovery["jwks_uri"],
                format!("https://example.internal{prefix}/v1/jwks")
            );
            assert_eq!(oauth["jwks_uri"], discovery["jwks_uri"]);
            assert_eq!(
                oauth["token_endpoint"],
                format!("https://example.internal{prefix}/v1/token")
            );
        }
    }

    #[test]
    fn issuer_inner_empty_segment_rejected() {
        for path in ["/a//b", "/a//b///", "//a"] {
            let issuer = Url::parse(&format!("https://example.internal{path}")).unwrap();
            assert!(matches!(
                discovery_document(&issuer),
                Err(Error::InvalidIssuer)
            ));
            assert!(matches!(
                oauth_authorization_server_metadata(&issuer),
                Err(Error::InvalidIssuer)
            ));
        }
    }

    #[test]
    fn metadata_rejects_invalid_issuers() {
        for issuer in [
            "http://example.internal",
            "https://example.internal/issuer?query",
            "https://example.internal/issuer?",
            "https://example.internal/issuer#fragment",
            "https://example.internal/issuer#",
            "https://user@example.internal/issuer",
        ] {
            let issuer = Url::parse(issuer).unwrap();
            assert!(matches!(
                discovery_document(&issuer),
                Err(Error::InvalidIssuer)
            ));
            assert!(matches!(
                oauth_authorization_server_metadata(&issuer),
                Err(Error::InvalidIssuer)
            ));
        }
    }
}
