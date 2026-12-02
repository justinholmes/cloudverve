//! PKI issuance using a CSR generated where the private key is held.

use serde::{Deserialize, Serialize};

use crate::{BaoClient, Mount, Result};

pub struct Pki<'a>(pub(crate) Mount<'a>);

#[derive(Debug, Deserialize)]
pub struct IssuedCertificate {
    pub certificate: String,
    pub issuing_ca: String,
    #[serde(default)]
    pub ca_chain: Vec<String>,
    pub serial_number: String,
    /// Certificate expiration as a Unix timestamp.
    pub expiration: u64,
}

#[derive(Serialize)]
pub struct AssignmentCsr<'a> {
    pub csr: &'a str,
    pub common_name: &'a str,
    pub alt_names: &'a str,
    pub serial_number: &'a str,
    pub user_ids: &'a str,
    pub ttl: &'a str,
}

#[derive(Deserialize)]
pub struct AclPolicy {
    pub policy: String,
    pub cas_required: bool,
    pub version: i64,
}

impl Pki<'_> {
    /// Signs a PEM CSR using a role configured for the CSR's key type.
    /// If omitted, the role's default TTL applies.
    pub async fn issue(
        &self,
        role: &str,
        csr_pem: &str,
        ttl: Option<&str>,
    ) -> Result<IssuedCertificate> {
        #[derive(Serialize)]
        struct Request<'a> {
            csr: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            ttl: Option<&'a str>,
        }

        self.0
            .write(&["sign", role], &Request { csr: csr_pem, ttl })
            .await
    }

    /// Signs a CSR using the assignment identity pinned by the issuer policy.
    pub async fn issue_assignment(
        &self,
        role: &str,
        request: &AssignmentCsr<'_>,
    ) -> Result<IssuedCertificate> {
        self.0.write(&["sign", role], request).await
    }
}

impl BaoClient {
    /// Read an ACL policy through a credential provisioned for policy inspection.
    pub async fn acl_policy(&self, name: &str) -> Result<AclPolicy> {
        let mount = self.mount("sys/policies/acl")?;
        let url = crate::append(mount.url.clone(), [name])?;
        let bytes = mount
            .request(
                reqwest::Method::GET,
                url,
                None,
                crate::StatusHandling::Standard,
            )
            .await?;
        decode_public_data(&bytes)
    }
}

pub(crate) fn decode_public_data<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    crate::data(bytes).or_else(|_| crate::decode(bytes))
}
