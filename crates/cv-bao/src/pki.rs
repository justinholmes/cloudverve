//! PKI issuance using a CSR generated where the private key is held.

use serde::{Deserialize, Serialize};

use crate::{Mount, Result};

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
}
