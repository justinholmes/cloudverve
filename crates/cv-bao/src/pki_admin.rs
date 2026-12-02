//! Operator operations for configuring isolated PKI issuers and enrollment.

use std::{collections::BTreeMap, path::Path, time::Duration};

use base64::{engine::general_purpose::STANDARD, Engine};
use reqwest::{Method, StatusCode};
use rustls::pki_types::{pem::PemObject, CertificateDer};
use secrecy::{ExposeSecret, SecretString};
use serde::{de::DeserializeOwned, Deserialize, Deserializer, Serialize};
use serde_json::json;
use url::Url;
use zeroize::Zeroizing;

use crate::{
    data, decode, encode,
    pki::{decode_public_data, AclPolicy},
    secret_http, sensitive_header, validate_https, BaoError, StatusHandling, Transport,
    DEFAULT_MAX_RESPONSE_BYTES,
};

const ROOT_TTL: &str = "8760h";
const ROOT_TTL_SECONDS: u64 = 8760 * 3600;

pub type Result<T> = std::result::Result<T, PkiAdminError>;

#[derive(Debug, thiserror::Error)]
pub enum PkiAdminError {
    #[error(transparent)]
    Client(#[from] BaoError),
    #[error("OpenBao returned HTTP {status} for {path}: {errors:?}")]
    Response {
        status: StatusCode,
        path: String,
        errors: Vec<&'static str>,
    },
    #[error("OpenBao mount {mount} does not use the expected {expected} backend")]
    MountType {
        mount: String,
        expected: &'static str,
    },
    #[error("OpenBao returned issuer ID [invalid UUID]")]
    InvalidIssuerId,
}

/// An HTTPS client authenticated by the operator's OpenBao session token.
pub struct PkiAdmin {
    transport: Transport,
    token: SecretString,
}

#[derive(Deserialize)]
pub struct Issuer {
    pub issuer_id: String,
    #[serde(deserialize_with = "deserialize_issuer_pem")]
    pub certificate: String,
}

pub struct NamedIssuer {
    pub name: String,
    pub issuer: Issuer,
}

#[derive(Deserialize)]
struct MountInfo {
    #[serde(rename = "type")]
    backend: String,
}

fn validate_issuer_id(id: &str) -> Result<()> {
    if id.len() == 36
        && id.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => matches!(byte, b'0'..=b'9' | b'a'..=b'f'),
        })
    {
        Ok(())
    } else {
        Err(PkiAdminError::InvalidIssuerId)
    }
}

fn deserialize_issuer_pem<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<String, D::Error> {
    let bundle = String::deserialize(deserializer)?;
    // Both endpoints identify the selected issuer in `certificate`. Any chain
    // certificates that follow it must stay out of the cert-auth trust anchor.
    let der =
        CertificateDer::from_pem_slice(bundle.as_bytes()).map_err(serde::de::Error::custom)?;
    let encoded = STANDARD.encode(der.as_ref());
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    Ok(pem)
}

pub struct WrappedSecretId {
    pub role_id: SecretString,
    pub wrapping_token: SecretString,
}

#[derive(Clone, Copy)]
pub enum AuthMount {
    AppRole,
    Cert,
}

impl AuthMount {
    fn backend(self) -> &'static str {
        match self {
            Self::AppRole => "approle",
            Self::Cert => "cert",
        }
    }

    fn roles(self) -> &'static str {
        match self {
            Self::AppRole => "role",
            Self::Cert => "certs",
        }
    }
}

impl PkiAdmin {
    pub fn connect(addr: Url, ca_pem: &Path, token: SecretString) -> Result<Self> {
        validate_https(&addr)?;
        if addr.path() != "/" || token.expose_secret().is_empty() {
            return Err(BaoError::Configuration(
                "PKI administration requires an HTTPS origin and an operator token",
            )
            .into());
        }
        let roots = cv_tls::load_roots(ca_pem)
            .map_err(|_| BaoError::Configuration("invalid CA certificate"))?;
        let transport = Transport::new(
            addr,
            Duration::from_secs(10),
            cv_tls::client_config(roots, None),
            DEFAULT_MAX_RESPONSE_BYTES,
        )?;
        Ok(Self { transport, token })
    }

    pub async fn acl_policy(&self, name: &str) -> Result<Option<AclPolicy>> {
        self.read(&["sys", "policies", "acl", name]).await
    }

    pub async fn write_acl_policy(&self, name: &str, policy: &str, version: i64) -> Result<()> {
        self.update(
            &["sys", "policies", "acl", name],
            &json!({"policy": policy, "cas": version.to_string(), "cas_required": true}),
        )
        .await
    }

    pub async fn ensure_pki_mount(&self, mount: &str) -> Result<()> {
        self.ensure_mount("mounts", mount, "pki", json!({"max_lease_ttl": ROOT_TTL}))
            .await?;
        #[derive(Deserialize)]
        struct Tuning {
            max_lease_ttl: u64,
        }
        let path = ["sys", "mounts", mount, "tune"];
        let tuning: Tuning = self.read(&path).await?.ok_or(BaoError::NotFound)?;
        if tuning.max_lease_ttl < ROOT_TTL_SECONDS {
            self.update(&path, &json!({"max_lease_ttl": ROOT_TTL_SECONDS}))
                .await?;
        }
        Ok(())
    }

    pub async fn ensure_auth_mount(&self, mount: &str, auth: AuthMount) -> Result<()> {
        self.ensure_mount("auth", mount, auth.backend(), json!({}))
            .await
    }

    async fn ensure_mount(
        &self,
        section: &str,
        mount: &str,
        backend: &'static str,
        config: serde_json::Value,
    ) -> Result<()> {
        let mounts = self.mounts(section).await?;
        match mounts.get(&format!("{mount}/")) {
            Some(current) if current.backend == backend => Ok(()),
            Some(_) => Err(PkiAdminError::MountType {
                mount: mount.into(),
                expected: backend,
            }),
            None => {
                self.update(
                    &["sys", section, mount],
                    &json!({"type": backend, "config": config}),
                )
                .await
            }
        }
    }

    async fn mounts(&self, section: &str) -> Result<BTreeMap<String, MountInfo>> {
        Ok(self
            .read(&["sys", section])
            .await?
            .ok_or(BaoError::NotFound)?)
    }

    pub async fn pki_mounts(&self) -> Result<Vec<String>> {
        Ok(self
            .mounts("mounts")
            .await?
            .into_iter()
            .filter(|(_, mount)| mount.backend == "pki")
            .map(|(name, _)| name.trim_end_matches('/').to_owned())
            .collect())
    }

    /// List the issuers and public certificates using the mount's public PKI endpoints.
    pub async fn issuers(&self, mount: &str) -> Result<Vec<NamedIssuer>> {
        #[derive(Deserialize)]
        struct IssuerName {
            issuer_name: String,
        }
        #[derive(Deserialize)]
        struct Issuers {
            #[serde(default)]
            key_info: BTreeMap<String, IssuerName>,
        }
        let path = [mount, "issuers"];
        let mut url = self.transport.url(path)?;
        url.query_pairs_mut().append_pair("list", "true");
        let Some(bytes) = self.request(Method::GET, &path, url, None, None).await? else {
            return Ok(vec![]);
        };
        let issuers: Issuers = decode_public_data(&bytes)?;
        #[derive(Deserialize)]
        struct PublicCertificate {
            #[serde(deserialize_with = "deserialize_issuer_pem")]
            certificate: String,
        }
        let mut result = Vec::with_capacity(issuers.key_info.len());
        for (id, info) in issuers.key_info {
            validate_issuer_id(&id)?;
            let path = [mount, "issuer", &id, "json"];
            let bytes = self
                .request(Method::GET, &path, self.transport.url(path)?, None, None)
                .await?
                .ok_or(BaoError::NotFound)?;
            let PublicCertificate { certificate } = decode_public_data(&bytes)?;
            result.push(NamedIssuer {
                name: info.issuer_name,
                issuer: Issuer {
                    issuer_id: id,
                    certificate,
                },
            });
        }
        Ok(result)
    }

    pub async fn generate_root(&self, mount: &str, name: &str) -> Result<Issuer> {
        let path = [mount, "issuers", "generate", "root", "internal"];
        // A CA subject is a display name. By default OpenBao also validates it as
        // a DNS SAN, which rejects spaces and oversized DNS labels.
        let body = json!({
            "issuer_name": name, "common_name": name, "exclude_cn_from_sans": true,
            "ttl": ROOT_TTL, "max_path_length": 0, "key_type": "ec", "key_bits": 256
        });
        let bytes = self
            .public_request(
                Method::POST,
                &path,
                self.transport.url(path)?,
                Some(encode(&body)?),
            )
            .await?
            .ok_or(BaoError::NotFound)?;
        let issuer: Issuer = decode_public_data(&bytes)?;
        validate_issuer_id(&issuer.issuer_id)?;
        Ok(issuer)
    }

    pub async fn signing_role_issuer_ref(&self, mount: &str, role: &str) -> Result<Option<String>> {
        #[derive(Deserialize)]
        struct Role {
            issuer_ref: String,
        }

        Ok(self
            .read::<Role>(&[mount, "roles", role])
            .await?
            .map(|role| role.issuer_ref))
    }

    pub async fn write_signing_role(
        &self,
        mount: &str,
        role: &str,
        fields: &impl Serialize,
    ) -> Result<()> {
        self.update(&[mount, "roles", role], fields).await
    }

    pub async fn write_auth_role(
        &self,
        mount: &str,
        auth: AuthMount,
        role: &str,
        fields: &impl Serialize,
    ) -> Result<()> {
        self.update(&["auth", mount, auth.roles(), role], fields)
            .await
    }

    pub async fn delete_signing_role(&self, mount: &str, role: &str) -> Result<()> {
        self.delete(&[mount, "roles", role]).await
    }

    pub async fn delete_auth_role(&self, mount: &str, auth: AuthMount, role: &str) -> Result<()> {
        self.delete(&["auth", mount, auth.roles(), role]).await
    }

    pub async fn wrap_secret_id(&self, mount: &str, role: &str) -> Result<WrappedSecretId> {
        #[derive(Deserialize)]
        struct Role {
            role_id: SecretString,
        }
        #[derive(Deserialize)]
        struct Wrapping {
            wrap_info: WrapInfo,
        }
        #[derive(Deserialize)]
        struct WrapInfo {
            token: SecretString,
        }

        let transport = &self.transport;
        let role_url = transport.url(["auth", mount, "role", role, "role-id"])?;
        let response = transport
            .request(
                Method::GET,
                role_url,
                Some(&self.token),
                None,
                StatusHandling::Secret,
            )
            .await
            .map_err(|rejection| rejection.error)?;
        let role_id: Role = data(&response)?;

        let url = transport.url(["auth", mount, "role", role, "secret-id"])?;
        let header = sensitive_header(&self.token)?;
        let (status, response) = tokio::time::timeout(
            transport.timeout,
            secret_http::request(
                &Method::POST,
                &url,
                Some(&header),
                Some(b"{\"num_uses\":1}"),
                &transport.tls,
                transport.max_response_bytes,
                Some("5m"),
            ),
        )
        .await
        .map_err(|_| BaoError::Timeout)??;
        if !status.is_success() {
            return Err(
                crate::Rejection::from_response(status, &response, StatusHandling::Secret)
                    .error
                    .into(),
            );
        }
        let wrapped: Wrapping = decode(&response)?;
        Ok(WrappedSecretId {
            role_id: role_id.role_id,
            wrapping_token: wrapped.wrap_info.token,
        })
    }

    #[cfg(feature = "test-support")]
    pub async fn create_test_token(&self, policy: &str) -> Result<SecretString> {
        #[derive(Deserialize)]
        struct Response {
            auth: Auth,
        }
        #[derive(Deserialize)]
        struct Auth {
            client_token: SecretString,
        }
        let url = self.transport.url(["auth", "token", "create"])?;
        let body = encode(&json!({"policies": [policy], "no_default_policy": true, "ttl": "10m"}))?;
        let bytes = self
            .transport
            .request(
                Method::POST,
                url,
                Some(&self.token),
                Some(body),
                StatusHandling::Secret,
            )
            .await
            .map_err(|rejection| rejection.error)?;
        Ok(decode::<Response>(&bytes)?.auth.client_token)
    }

    #[cfg(feature = "test-support")]
    pub async fn import_test_issuer(&self, mount: &str, bundle: &str) -> Result<()> {
        self.update(
            &[mount, "issuers", "import", "bundle"],
            &json!({"pem_bundle": bundle}),
        )
        .await
    }

    #[cfg(feature = "test-support")]
    pub async fn rename_test_issuer(&self, mount: &str, issuer_id: &str, name: &str) -> Result<()> {
        validate_issuer_id(issuer_id)?;
        self.update(&[mount, "issuer", issuer_id], &json!({"issuer_name": name}))
            .await
    }

    #[cfg(feature = "test-support")]
    pub async fn delete_acl_policy(&self, policy: &str) -> Result<()> {
        self.delete(&["sys", "policies", "acl", policy]).await
    }

    #[cfg(feature = "test-support")]
    pub async fn disable_auth_mount(&self, mount: &str) -> Result<()> {
        self.delete(&["sys", "auth", mount]).await
    }

    #[cfg(feature = "test-support")]
    pub async fn disable_pki_mount(&self, mount: &str) -> Result<()> {
        self.delete(&["sys", "mounts", mount]).await
    }

    async fn read<T: DeserializeOwned>(&self, path: &[&str]) -> Result<Option<T>> {
        let url = self.transport.url(path.iter().copied())?;
        self.public_request(Method::GET, path, url, None)
            .await?
            .map(|bytes| decode_public_data(&bytes).map_err(Into::into))
            .transpose()
    }

    async fn update(&self, path: &[&str], fields: &impl Serialize) -> Result<()> {
        let url = self.transport.url(path.iter().copied())?;
        self.public_request(Method::POST, path, url, Some(encode(fields)?))
            .await?
            .ok_or(BaoError::NotFound)?;
        Ok(())
    }

    async fn delete(&self, path: &[&str]) -> Result<()> {
        let url = self.transport.url(path.iter().copied())?;
        self.public_request(Method::DELETE, path, url, None).await?;
        Ok(())
    }

    // Only public PKI and policy operations use server diagnostics. Credential
    // replies use the zeroizing secret transport and its status-only errors.
    async fn public_request(
        &self,
        method: Method,
        path: &[&str],
        url: Url,
        body: Option<bytes::Bytes>,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.request(method, path, url, body, Some(&self.token))
            .await
    }

    async fn request(
        &self,
        method: Method,
        path: &[&str],
        url: Url,
        body: Option<bytes::Bytes>,
        token: Option<&SecretString>,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let missing_is_absent = method == Method::GET || method == Method::DELETE;
        let (status, bytes) = self
            .transport
            .request_buffered(method, url, token.map(sensitive_header).transpose()?, body)
            .await?;
        match status {
            StatusCode::NOT_FOUND if missing_is_absent => Ok(None),
            status if status.is_success() => Ok(Some(bytes)),
            status => Err(PkiAdminError::Response {
                status,
                path: path.join("/"),
                errors: diagnostics(&bytes),
            }),
        }
    }
}

fn diagnostics(body: &[u8]) -> Vec<&'static str> {
    use serde_json::value::RawValue;
    #[derive(Deserialize)]
    struct Response<'a> {
        #[serde(borrow)]
        errors: Vec<&'a RawValue>,
    }

    decode::<Response<'_>>(body).map_or_else(
        |_| Vec::new(),
        |response| {
            response
                .errors
                .into_iter()
                .filter_map(|error| match error.get() {
                    r#""permission denied""# => Some("permission denied"),
                    r#""invalid token""# => Some("invalid token"),
                    r#""issuer name already in use""# => Some("issuer name already in use"),
                    r#""issuer name contained invalid characters""# => Some("invalid issuer name"),
                    r#""idna: disallowed rune U+0020""# => {
                        Some("certificate DNS name contains a space")
                    }
                    r#""check-and-set parameter did not match the current version""# => {
                        Some("policy compare-and-set conflict")
                    }
                    _ => None,
                })
                .collect()
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_and_read_issuer_return_the_same_canonical_certificate() {
        let issuer = rcgen::generate_simple_self_signed(["node-issuer".into()]).unwrap();
        let other = rcgen::generate_simple_self_signed(["other-issuer".into()]).unwrap();
        let pem = issuer.cert.pem();
        let id = "7545992c-1910-0898-9e64-d575549fbe9c";
        let created: Issuer = decode_public_data(
            &encode(&json!({"data": {"issuer_id": id, "certificate": pem.trim_end()}})).unwrap(),
        )
        .unwrap();
        let read: Issuer = decode_public_data(
            &encode(&json!({"data": {
                "issuer_id": id,
                "certificate": format!("{}\n{}", pem.replace("\r\n", "\n").replace('\n', "\r\n"), other.cert.pem()),
                "ca_chain": [other.cert.pem()],
            }}))
            .unwrap(),
        )
        .unwrap();

        assert_eq!(created.issuer_id, read.issuer_id);
        assert_eq!(created.certificate, read.certificate);
        let mut certs = CertificateDer::pem_slice_iter(read.certificate.as_bytes());
        assert_eq!(&certs.next().unwrap().unwrap(), issuer.cert.der());
        assert!(certs.next().is_none());
        assert!(read.certificate.ends_with("-----END CERTIFICATE-----\n"));
    }

    #[test]
    fn administrative_errors_only_include_allowlisted_diagnostics() {
        let body = br#"{"errors":["idna: disallowed rune U+0020","token operator-secret"],"auth":{"client_token":"another-secret"}}"#;
        assert_eq!(diagnostics(body), ["certificate DNS name contains a space"],);
    }

    #[test]
    fn issuer_diagnostics_only_expose_canonical_uuids() {
        assert!(validate_issuer_id("7545992c-1910-0898-9e64-d575549fbe9c").is_ok());
        for malformed in [
            "operator-secret\n",
            "7545992c/1910-0898-9e64-d575549fbe9c",
            "7545992c-1910-0898-9e64-d575549fbe9cz",
        ] {
            let error = validate_issuer_id(malformed).unwrap_err();
            assert_eq!(
                error.to_string(),
                "OpenBao returned issuer ID [invalid UUID]"
            );
        }
    }
}
