use std::{error::Error, path::PathBuf, sync::Arc, time::Duration};

use cv_bao::{AuthMethod, BaoClient, BaoConfig, BaoError};
use cv_control::node_pki::Assignment;
use cv_registry::{IssuerRetirement, NodeAssignment};
use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetirementSettings {
    address: String,
    ca: PathBuf,
    cert: PathBuf,
    key: PathBuf,
    auth_mount: String,
}

impl RetirementSettings {
    pub(super) fn connect(self) -> Result<Arc<dyn IssuerRetirement>, BaoError> {
        let address = Url::parse(&self.address)
            .map_err(|_| BaoError::Configuration("invalid issuer retirement API address"))?;
        Ok(Arc::new(OpenBaoRetirement(BaoClient::new_with_auth_mount(
            BaoConfig {
                addr: address,
                ca_pem: self.ca,
                timeout: Duration::from_secs(5),
                auth: AuthMethod::Cert {
                    cert: self.cert,
                    key: self.key,
                },
                max_response_bytes: None,
            },
            &self.auth_mount,
        )?)))
    }
}

struct OpenBaoRetirement(BaoClient);

#[async_trait::async_trait]
impl IssuerRetirement for OpenBaoRetirement {
    async fn fenced(
        &self,
        assignment: &NodeAssignment,
    ) -> Result<bool, Box<dyn Error + Send + Sync>> {
        Ok(
            Assignment::new(assignment.region(), assignment.assignment_id())?
                .is_fenced(&self.0)
                .await?,
        )
    }
}
