use cv_api::{ApiError, MutationPlan};
use cv_iam::{ResourceKind, ResourceName};
use cv_kms::{Envelope, EnvelopeResource, KeyRef, WrappedDek};
use cv_meta::Op;
use cv_net::model::GuestSnapshot;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Store with the protected VM intent. Mutation receipts only carry the public result.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SealedBootstrap {
    pub wrapped_dek: WrappedDek,
    pub ciphertext: Vec<u8>,
}

fn binding(snapshot: &GuestSnapshot) -> Result<Vec<u8>, ApiError> {
    if snapshot.instance_id.is_nil()
        || ResourceName::parse(&snapshot.vm)
            .ok()
            .is_none_or(|name| name.kind() != ResourceKind::Vm)
    {
        return Err(ApiError::InvalidArgument(
            "Invalid guest bootstrap VM identity".into(),
        ));
    }
    let mut context = b"guest-bootstrap-user-data\0".to_vec();
    context.extend_from_slice(snapshot.instance_id.as_bytes());
    context.extend_from_slice(snapshot.vm.as_bytes());
    Ok(context)
}

pub async fn seal_bootstrap(
    envelope: &Envelope,
    snapshot: &GuestSnapshot,
    key: KeyRef,
    user_data: &[u8],
) -> Result<SealedBootstrap, ApiError> {
    let context = binding(snapshot)?;
    let resource = EnvelopeResource::new(&snapshot.vm, &context)?;
    let (dek, wrapped_dek) = envelope.new_dek(resource, key).await?;
    let ciphertext = dek.seal(user_data, &context)?;
    Ok(SealedBootstrap {
        wrapped_dek,
        ciphertext,
    })
}

pub async fn open_bootstrap(
    envelope: &Envelope,
    snapshot: &GuestSnapshot,
    sealed: &SealedBootstrap,
) -> Result<Zeroizing<Vec<u8>>, ApiError> {
    let context = binding(snapshot)?;
    let resource = EnvelopeResource::new(&snapshot.vm, &context)?;
    let dek = envelope.unwrap(resource, &sealed.wrapped_dek).await?;
    dek.open(&sealed.ciphertext, &context)
}

/// Take the CMEK fence before wrapping and carry it into the intent commit.
/// Append the sealed payload as a private write in the same mutation.
pub async fn seal_for_intent<T>(
    envelope: &Envelope,
    snapshot: &GuestSnapshot,
    key: KeyRef,
    user_data: &[u8],
    plan: &mut MutationPlan<T>,
) -> Result<(), ApiError> {
    let fences = match &key {
        KeyRef::Cmek { key } => envelope.check_cmek(&snapshot.vm, key).await?,
        KeyRef::PlatformManaged { .. } => Vec::new(),
    };
    let sealed = seal_bootstrap(envelope, snapshot, key, user_data).await?;
    let value = serde_json::to_vec(&sealed)
        .map_err(|_| ApiError::Internal("Guest bootstrap encoding failed".into()))?;
    plan.compares.extend(fences);
    plan.ops.push(Op::Put {
        key: bootstrap_key(snapshot),
        value,
        lease: None,
    });
    Ok(())
}

/// Internal VM-incarnation key. Restrict access to the bootstrap owning service.
pub fn bootstrap_key(snapshot: &GuestSnapshot) -> Vec<u8> {
    format!(
        "/network/bootstrap/{}/{}",
        snapshot.vm, snapshot.instance_id
    )
    .into_bytes()
}

impl std::fmt::Debug for SealedBootstrap {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SealedBootstrap")
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
