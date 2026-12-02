//! Customer-managed wrapping key authorization.

use cv_iam::{Member, Provenance};

use super::*;

const KEY_USER_PERMISSIONS: &[&str] = &["kms:keys.encrypt", "kms:keys.decrypt"];

pub struct CmekResolver {
    kms: Kms,
}

impl CmekResolver {
    pub fn new(kms: Kms) -> Self {
        Self { kms }
    }

    /// Returns fences for the resource transaction that persists the CMEK selection.
    pub async fn check(&self, service_agent: &Principal, key: &str) -> Result<Vec<Compare>> {
        let (record, mut fences) = self.resolve(service_agent, key).await?;
        fences.push(record.fence());
        Ok(fences)
    }

    pub(super) async fn resolve(
        &self,
        service_agent: &Principal,
        key: &str,
    ) -> Result<(Entry<KeyRecord>, Vec<Compare>)> {
        if !matches!(service_agent.member(), Member::ServiceAgent { .. }) {
            return Err(invalid("CMEK requires a service agent"));
        }
        let target = resource(key, ResourceKind::Key)?;
        let (grants, fences) = self
            .kms
            .iam
            .authorize(
                service_agent,
                target,
                KEY_USER_PERMISSIONS,
                AuthorizationContext::None,
            )
            .await?;
        if !KEY_USER_PERMISSIONS
            .iter()
            .all(|permission| grants.contains(*permission))
        {
            return Err(invalid(&format!(
                "{} requires kms.key-user on {key}",
                service_agent.member()
            )));
        }
        let record = self.kms.read::<KeyRecord>(location(KEYS, key)).await?;
        crypto::require_purpose(&record.0.key, Purpose::SymmetricEncrypt)?;
        Ok((record, fences))
    }
}

pub(super) fn service_agent(resource: ResourceName<'_>) -> Result<Principal> {
    let service = match resource.kind() {
        ResourceKind::Vm | ResourceKind::Disk => "compute",
        ResourceKind::Bucket => "storage",
        ResourceKind::Secret | ResourceKind::SecretVersion => "secrets",
        _ => return Err(invalid("Invalid envelope resource")),
    };
    Principal::new(
        Member::ServiceAgent {
            project: resource.project().ok_or_else(internal)?.into(),
            service: service.into(),
        },
        vec![],
        Provenance::Native,
    )
    .map_err(|_| internal())
}
