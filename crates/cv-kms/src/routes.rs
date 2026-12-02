//! Bearer-authenticated HTTP routes for KMS resources.

use std::{collections::HashMap, sync::Arc, time::SystemTime};

use axum::{
    extract::{FromRequest, FromRequestParts, Path, Request, State},
    http::{header::CACHE_CONTROL, request::Parts, HeaderValue, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::get,
    Extension, Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use cv_api::{
    auth::{authenticate, invalid_bearer},
    AuthenticatedPrincipal, CanonicalRequest, IdemScope, Idempotency, MutationPlan, TokenVerifier,
};
use cv_iam::resource::valid_project_id;
use secrecy::{ExposeSecret, SecretString};
use serde_json::json;
use zeroize::Zeroizing;

use super::*;

pub fn router(kms: Kms, verifier: Arc<dyn TokenVerifier>) -> Router {
    const BASE: &str = "/v1/projects/{project}/regions/{region}/kms";
    let rings = format!("{BASE}/key-rings");
    let ring = format!("{rings}/{{ring}}");
    let keys = format!("{ring}/keys");
    let key = format!("{keys}/{{key}}");
    let versions = format!("{key}/versions");
    let jobs = format!("{BASE}/import-jobs");
    Router::new()
        .route(&rings, get(list_rings).post(create_ring))
        .route(&ring, get(get_ring).post(ring_action))
        .route(&keys, get(list_keys).post(create_key))
        .route(&key, get(get_key).patch(update_key).post(key_action))
        .route(&versions, get(list_versions).post(create_version))
        .route(
            &format!("{versions}/{{version}}"),
            get(get_version).patch(update_version).post(version_action),
        )
        .route(&jobs, axum::routing::post(create_job))
        .route(&format!("{jobs}/{{job}}"), get(get_job))
        .route_layer(middleware::from_fn_with_state(verifier, authenticate))
        .method_not_allowed_fallback(|| async {
            ApiError::MethodNotAllowed("Method not allowed".into())
        })
        .with_state(kms)
}

struct Caller(Principal);

impl<S: Send + Sync> FromRequestParts<S> for Caller {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self> {
        let Extension(auth) = Extension::<AuthenticatedPrincipal>::from_request_parts(parts, state)
            .await
            .map_err(|_| invalid_bearer())?;
        Ok(Self(auth.as_iam_principal().ok_or_else(invalid_bearer)?))
    }
}

struct Target {
    project: String,
    region: String,
    name: String,
    action: Option<String>,
}

impl Target {
    fn plain(&self) -> Result<&str> {
        if self.action.is_some() {
            return Err(no_route());
        }
        Ok(&self.name)
    }

    fn action(&self) -> Result<&str> {
        self.action
            .as_deref()
            .ok_or_else(|| ApiError::MethodNotAllowed("Method not allowed".into()))
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Target {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self> {
        let Path(mut params) = Path::<HashMap<String, String>>::from_request_parts(parts, state)
            .await
            .map_err(|_| invalid("Invalid KMS resource name"))?;
        let project = params
            .remove("project")
            .filter(|id| valid_project_id(id))
            .ok_or_else(|| invalid("Invalid project ID"))?;
        let region = params
            .remove("region")
            .filter(|id| valid_id(id))
            .ok_or_else(|| invalid("Invalid region ID"))?;
        let mut name = format!("projects/{project}/regions/{region}/kms");
        let mut action = None;
        for (param, suffix) in [
            ("ring", "key-rings"),
            ("key", "keys"),
            ("version", "versions"),
            ("job", "import-jobs"),
        ] {
            let Some(segment) = params.remove(param) else {
                continue;
            };
            let (id, verb) = segment
                .split_once(':')
                .map_or((segment.as_str(), None), |(id, verb)| (id, Some(verb)));
            if action.is_some()
                || !valid_id(id)
                || (param == "version" && parse_version(id).is_none())
            {
                return Err(invalid("Invalid KMS resource name"));
            }
            name.push('/');
            name.push_str(suffix);
            name.push('/');
            name.push_str(id);
            action = verb.map(str::to_owned);
        }
        Ok(Self {
            project,
            region,
            name,
            action,
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct CreateRing {
    key_ring_id: String,
    #[serde(default)]
    labels: Labels,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetPolicy {
    request_id: Uuid,
    policy: Policy,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetPrimary {
    version: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetState {
    state: VersionUpdate,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct CreateJob {
    import_job_id: String,
    target_key: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Import {
    import_job: String,
    purpose: Purpose,
    algorithm: Algorithm,
    wrapped_key: SecretString,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Encrypt {
    plaintext: SecretString,
    additional_authenticated_data: Option<SecretString>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Decrypt {
    ciphertext: String,
    additional_authenticated_data: Option<SecretString>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AsymmetricDecrypt {
    ciphertext: SecretString,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Message {
    message: SecretString,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyMac {
    message: SecretString,
    mac: String,
}

async fn body<T: DeserializeOwned>(request: Request) -> Result<T> {
    Json::<T>::from_request(request, &())
        .await
        .map(|Json(body)| body)
        .map_err(|_| invalid("Invalid KMS JSON request"))
}

fn bytes(value: &SecretString) -> Result<Zeroizing<Vec<u8>>> {
    let value = value.expose_secret();
    let mut bytes = Zeroizing::new(vec![0; base64::decoded_len_estimate(value.len())]);
    let size = STANDARD
        .decode_slice(value, &mut bytes)
        .map_err(|_| invalid("Invalid base64 input"))?;
    bytes.truncate(size);
    Ok(bytes)
}

fn plaintext(response: cv_bao::transit::SecretBytes) -> Response {
    #[derive(Serialize)]
    struct Plaintext<'a> {
        plaintext: &'a str,
    }
    let value = Zeroizing::new(STANDARD.encode(response.expose_secret()));
    let mut response = Json(Plaintext { plaintext: &value }).into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn no_route() -> ApiError {
    ApiError::NotFound("Route not found".into())
}

fn created<T: Serialize>(item: T) -> Response {
    (StatusCode::CREATED, Json(item)).into_response()
}

async fn create_ring(
    State(kms): State<Kms>,
    Caller(caller): Caller,
    target: Target,
    request: Request,
) -> Result<Response> {
    let input: CreateRing = body(request).await?;
    let name = format!("{}/key-rings/{}", target.name, input.key_ring_id);
    Ok(created(
        kms.create_key_ring(&caller, &name, input.labels).await?,
    ))
}

async fn list_rings(
    State(kms): State<Kms>,
    Caller(caller): Caller,
    target: Target,
) -> Result<Response> {
    let rings = kms
        .list_key_rings(&caller, &target.project, &target.region)
        .await?;
    Ok(Json(json!({"key-rings": rings})).into_response())
}

async fn get_ring(
    State(kms): State<Kms>,
    Caller(caller): Caller,
    target: Target,
) -> Result<Json<KeyRing>> {
    Ok(Json(kms.get_key_ring(&caller, target.plain()?).await?))
}

async fn ring_action(
    State(kms): State<Kms>,
    Caller(caller): Caller,
    target: Target,
    request: Request,
) -> Result<Response> {
    policy_action(&kms, &caller, &target, request).await
}

async fn policy_action(
    kms: &Kms,
    caller: &Principal,
    target: &Target,
    request: Request,
) -> Result<Response> {
    match target.action()? {
        "get-policy" => Ok(Json(kms.get_policy(caller, &target.name).await?).into_response()),
        "set-policy" => {
            let (name, path, _, permission) = policy_target(&target.name)?;
            let authorization = kms.authorize(caller, name, permission).await?;
            kms.require_present(&path).await?;
            let input: SetPolicy = body(request).await?;
            let scope = IdemScope {
                principal: caller.stable_identity(),
                method: permission,
            };
            let request = CanonicalRequest::new(
                input.request_id,
                &target.name,
                json!({"policy": input.policy}),
            )?;
            let idempotency = Idempotency::new(kms.store.clone());
            let changed = ApiError::Aborted("IAM state or policy etag changed".into());
            let (policy, rev) = idempotency
                .execute_with_revision(&scope, &request, changed, || async {
                    let mut plan = kms.plan_policy(caller, &target.name, input.policy).await?;
                    plan.fence_authorization(&authorization)?;
                    Ok(MutationPlan {
                        compares: plan.compares,
                        ops: plan.ops,
                        result: plan.result,
                    })
                })
                .await?;
            Ok(Json(IamMutation::policy_at_revision(policy, rev)).into_response())
        }
        _ => Err(no_route()),
    }
}

async fn create_key(
    State(kms): State<Kms>,
    Caller(caller): Caller,
    target: Target,
    request: Request,
) -> Result<Response> {
    let input: CreateKey = body(request).await?;
    let name = format!("{}/keys/{}", target.plain()?, input.key_id);
    Ok(created(
        kms.create_key(&caller, &name, input, SystemTime::now())
            .await?,
    ))
}

async fn list_keys(
    State(kms): State<Kms>,
    Caller(caller): Caller,
    target: Target,
) -> Result<Response> {
    let keys = kms.list_keys(&caller, target.plain()?).await?;
    Ok(Json(json!({"keys": keys})).into_response())
}

async fn get_key(
    State(kms): State<Kms>,
    Caller(caller): Caller,
    target: Target,
) -> Result<Json<Key>> {
    Ok(Json(kms.get_key(&caller, target.plain()?).await?))
}

async fn update_key(
    State(kms): State<Kms>,
    Caller(caller): Caller,
    target: Target,
    request: Request,
) -> Result<Json<Key>> {
    let input = body(request).await?;
    Ok(Json(
        kms.update_key(&caller, target.plain()?, input, SystemTime::now())
            .await?,
    ))
}

async fn key_action(
    State(kms): State<Kms>,
    Caller(caller): Caller,
    target: Target,
    request: Request,
) -> Result<Response> {
    let name = &target.name;
    match target.action()? {
        "get-policy" | "set-policy" => policy_action(&kms, &caller, &target, request).await,
        "update-primary-version" => {
            let input: SetPrimary = body(request).await?;
            Ok(Json(kms.update_primary(&caller, name, &input.version).await?).into_response())
        }
        "encrypt" => {
            let input: Encrypt = body(request).await?;
            let plaintext = bytes(&input.plaintext)?;
            let aad = input
                .additional_authenticated_data
                .as_ref()
                .map(bytes)
                .transpose()?;
            Ok(Json(
                kms.encrypt(
                    &caller,
                    name,
                    &plaintext,
                    aad.as_ref().map(|data| data.as_slice()),
                )
                .await?,
            )
            .into_response())
        }
        "decrypt" => {
            let input: Decrypt = body(request).await?;
            let aad = input
                .additional_authenticated_data
                .as_ref()
                .map(bytes)
                .transpose()?;
            Ok(plaintext(
                kms.decrypt(
                    &caller,
                    name,
                    &input.ciphertext,
                    aad.as_ref().map(|data| data.as_slice()),
                )
                .await?,
            ))
        }
        "import" => {
            let input: Import = body(request).await?;
            let pair = ImportPair {
                job: input.import_job,
                key: name.clone(),
            };
            Ok(created(
                kms.import_version(
                    &caller,
                    pair,
                    input.purpose,
                    input.algorithm,
                    &bytes(&input.wrapped_key)?,
                )
                .await?,
            ))
        }
        _ => Err(no_route()),
    }
}

async fn create_version(
    State(kms): State<Kms>,
    Caller(caller): Caller,
    target: Target,
) -> Result<Response> {
    Ok(created(kms.create_version(&caller, target.plain()?).await?))
}

async fn list_versions(
    State(kms): State<Kms>,
    Caller(caller): Caller,
    target: Target,
) -> Result<Response> {
    let versions = kms.list_versions(&caller, target.plain()?).await?;
    Ok(Json(json!({"versions": versions})).into_response())
}

async fn get_version(
    State(kms): State<Kms>,
    Caller(caller): Caller,
    target: Target,
) -> Result<Response> {
    match target.action.as_deref() {
        None => Ok(Json(kms.get_version(&caller, &target.name).await?).into_response()),
        Some("get-public-key") => {
            let public_key = kms.get_public_key(&caller, &target.name).await?;
            Ok(Json(json!({"public-key": public_key})).into_response())
        }
        _ => Err(no_route()),
    }
}

async fn update_version(
    State(kms): State<Kms>,
    Caller(caller): Caller,
    target: Target,
    request: Request,
) -> Result<Json<KeyVersion>> {
    let input: SetState = body(request).await?;
    Ok(Json(
        kms.update_version(&caller, target.plain()?, input.state)
            .await?,
    ))
}

async fn version_action(
    State(kms): State<Kms>,
    Caller(caller): Caller,
    target: Target,
    request: Request,
) -> Result<Response> {
    let name = &target.name;
    match target.action()? {
        "destroy" => Ok(Json(
            kms.destroy_version(&caller, name, SystemTime::now())
                .await?,
        )
        .into_response()),
        "restore" => Ok(Json(kms.restore_version(&caller, name).await?).into_response()),
        "sign" => {
            let input: Message = body(request).await?;
            let signature = kms.sign(&caller, name, &bytes(&input.message)?).await?;
            Ok(Json(json!({"signature": signature})).into_response())
        }
        "decrypt" => {
            let input: AsymmetricDecrypt = body(request).await?;
            let ciphertext = bytes(&input.ciphertext)?;
            Ok(plaintext(
                kms.asymmetric_decrypt(&caller, name, &STANDARD.encode(&*ciphertext))
                    .await?,
            ))
        }
        "generate-mac" => {
            let input: Message = body(request).await?;
            let mac = kms
                .generate_mac(&caller, name, &bytes(&input.message)?)
                .await?;
            Ok(Json(json!({"mac": mac})).into_response())
        }
        "verify-mac" => {
            let input: VerifyMac = body(request).await?;
            let valid = kms
                .verify_mac(&caller, name, &bytes(&input.message)?, &input.mac)
                .await?;
            Ok(Json(json!({"valid": valid})).into_response())
        }
        _ => Err(no_route()),
    }
}

async fn create_job(
    State(kms): State<Kms>,
    Caller(caller): Caller,
    target: Target,
    request: Request,
) -> Result<Response> {
    let input: CreateJob = body(request).await?;
    let pair = ImportPair {
        job: format!("{}/import-jobs/{}", target.name, input.import_job_id),
        key: input.target_key,
    };
    Ok(created(kms.create_import_job(&caller, pair).await?))
}

async fn get_job(
    State(kms): State<Kms>,
    Caller(caller): Caller,
    target: Target,
) -> Result<Json<ImportJob>> {
    Ok(Json(kms.get_import_job(&caller, target.plain()?).await?))
}
