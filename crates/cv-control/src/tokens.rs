use std::{collections::BTreeMap, io, sync::Arc};

use axum::{
    extract::{rejection::FormRejection, Form, State},
    http::{
        header::{AUTHORIZATION, CACHE_CONTROL, PRAGMA, RETRY_AFTER, WWW_AUTHENTICATE},
        HeaderMap, HeaderValue,
    },
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use cv_api::ApiError;
use cv_control::service_tokens::{
    has_forwarded_certificate, ServiceIdentitySettings, ServiceTokens,
};
use cv_iam::{IamError, Member, ServiceResource};
use cv_meta::MetaStore;
use cv_token::{Claims, SigningKeyProvider, TokenType, VerificationKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::auth::IamAuth;

pub struct Tokens {
    pub issuer: String,
    pub audience: String,
    pub verification_keys: Vec<VerificationKey>,
    ttl_secs: u32,
    keys: Arc<dyn SigningKeyProvider>,
    discovery: Value,
    oauth_metadata: Value,
}

impl Tokens {
    pub fn new(
        issuer: String,
        audience: String,
        ttl_secs: u32,
        keys: Arc<dyn SigningKeyProvider>,
    ) -> cv_token::Result<Self> {
        if ServiceResource::is_internal_audience(&audience) {
            return Err(cv_token::Error::InvalidClaims);
        }
        let authority = issuer
            .strip_prefix("https://")
            .ok_or(cv_token::Error::InvalidIssuer)?;
        if authority
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || ch == '\\')
            || authority
                .split_once('/')
                .is_some_and(|(_, path)| !path.is_empty())
        {
            return Err(cv_token::Error::InvalidIssuer);
        }
        let url = Url::parse(&issuer).map_err(|_| cv_token::Error::InvalidIssuer)?;
        let mut discovery = cv_token::discovery_document(&url)?;
        let mut oauth_metadata = cv_token::oauth_authorization_server_metadata(&url)?;
        // OIDC and JWT verification compare the issuer text exactly.
        discovery["issuer"] = Value::String(issuer.clone());
        oauth_metadata["issuer"] = Value::String(issuer.clone());
        Ok(Self {
            discovery,
            oauth_metadata,
            verification_keys: keys.verification_keys()?,
            issuer,
            audience,
            ttl_secs,
            keys,
        })
    }

    /// Build the service issuer from the same issuer and key provider as discovery and JWKS.
    pub fn service_issuer(
        &self,
        settings: ServiceIdentitySettings,
        store: Arc<dyn MetaStore>,
        regional_stores: BTreeMap<String, Arc<dyn MetaStore>>,
    ) -> io::Result<ServiceTokens> {
        ServiceTokens::new(
            settings,
            self.issuer.clone(),
            self.keys.clone(),
            store,
            regional_stores,
        )
    }

    pub fn advertise_mtls(&mut self, endpoint: &Url) -> cv_token::Result<()> {
        cv_token::advertise_mtls(&mut self.discovery, endpoint)?;
        cv_token::advertise_mtls(&mut self.oauth_metadata, endpoint)
    }
}

pub fn router(auth: Arc<IamAuth>) -> Router {
    Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route(
            "/.well-known/oauth-authorization-server",
            get(oauth_metadata),
        )
        .route("/v1/jwks", get(jwks))
        .route("/v1/token", post(exchange))
        .method_not_allowed_fallback(|| async {
            ApiError::MethodNotAllowed("Method not allowed".into())
        })
        .with_state(auth)
}

async fn discovery(State(auth): State<Arc<IamAuth>>) -> Json<Value> {
    Json(auth.tokens.discovery.clone())
}

async fn oauth_metadata(State(auth): State<Arc<IamAuth>>) -> Json<Value> {
    Json(auth.tokens.oauth_metadata.clone())
}

async fn jwks(State(auth): State<Arc<IamAuth>>) -> Json<Value> {
    Json(cv_token::jwks(&auth.tokens.verification_keys))
}

#[derive(Deserialize)]
struct TokenRequest {
    grant_type: String,
    client_id: Option<String>,
    client_secret: Option<String>,
    resource: Option<String>,
}

#[derive(Serialize)]
struct TokenResponse {
    access_token: String,
    token_type: &'static str,
    expires_in: u32,
}

async fn exchange(
    State(auth): State<Arc<IamAuth>>,
    headers: HeaderMap,
    form: Result<Form<TokenRequest>, FormRejection>,
) -> Response {
    let mut response = match exchange_token(&auth, &headers, form).await {
        Ok(token) => Json(token).into_response(),
        Err(error) => {
            let header = match error {
                ApiError::Unauthenticated(_) => {
                    Some((WWW_AUTHENTICATE, r#"Basic realm="cloudverve""#))
                }
                ApiError::ResourceExhausted(_) => Some((RETRY_AFTER, "1")),
                _ => None,
            };
            let mut response = error.into_response();
            if let Some((name, value)) = header {
                response
                    .headers_mut()
                    .insert(name, HeaderValue::from_static(value));
            }
            response
        }
    };
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

async fn exchange_token(
    auth: &IamAuth,
    headers: &HeaderMap,
    form: Result<Form<TokenRequest>, FormRejection>,
) -> Result<TokenResponse, ApiError> {
    if has_forwarded_certificate(headers) {
        return Err(invalid_credentials());
    }
    let Form(form) =
        form.map_err(|_| ApiError::InvalidArgument("Invalid token request form".into()))?;
    if form.grant_type != "client_credentials" {
        return Err(ApiError::InvalidArgument(
            "grant_type must be client_credentials".into(),
        ));
    }
    if form.resource.is_some() {
        return Err(invalid_credentials());
    }
    let (key_id, secret) = credentials(headers, form).ok_or_else(invalid_credentials)?;
    let principal = auth
        .repo
        .verify_access_key(&key_id, &secret)
        .await
        .map_err(ApiError::from)?;
    let Member::ServiceAccount {
        account,
        uid: Some(uid),
    } = principal.member()
    else {
        return Err(invalid_credentials());
    };
    let tokens = &auth.tokens;
    let mut claims = Claims::new(
        tokens.issuer.as_str(),
        Member::ServiceAccount {
            account: account.clone(),
            uid: None,
        }
        .to_string(),
        &tokens.audience,
    );
    claims.cv_uid = Some(uid.clone());
    claims.cv_epoch = Some(principal.credential_epoch());
    claims.exp = claims.iat + i64::from(tokens.ttl_secs);
    let access_token =
        cv_token::mint(tokens.keys.as_ref(), &claims, TokenType::Access).map_err(|error| {
            tracing::error!(%error, "Signing an access token failed");
            ApiError::Internal("Token issuance failed".into())
        })?;
    Ok(TokenResponse {
        access_token,
        token_type: "Bearer",
        expires_in: tokens.ttl_secs,
    })
}

fn invalid_credentials() -> ApiError {
    IamError::Unauthenticated.into()
}

fn credentials(headers: &HeaderMap, form: TokenRequest) -> Option<(String, String)> {
    let mut headers = headers.get_all(AUTHORIZATION).iter();
    let Some(header) = headers.next() else {
        return form.client_id.zip(form.client_secret);
    };
    if headers.next().is_some() || form.client_id.is_some() || form.client_secret.is_some() {
        return None;
    }
    let (scheme, encoded) = header.to_str().ok()?.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = String::from_utf8(STANDARD.decode(encoded.trim_start_matches(' ')).ok()?).ok()?;
    let (key, secret) = decoded.split_once(':')?;
    Some((form_component(key)?, form_component(secret)?))
}

fn form_component(value: &str) -> Option<String> {
    if value.contains('&') {
        return None;
    }
    let component = format!("value={value}");
    let (_, decoded) = url::form_urlencoded::parse(component.as_bytes()).next()?;
    Some(decoded.into_owned())
}
