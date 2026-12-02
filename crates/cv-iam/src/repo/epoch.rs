use std::time::Duration;

use super::*;

const KEY: &[u8] = b"/iam/epoch";

/// A snapshot taken before reading authorization state. All writes that can
/// change those decisions advance this value in the same transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct IamEpoch(Option<u64>);

/// Retry budget shared by the credential issuance paths.
#[derive(Default)]
pub struct IamEpochRetries(u32);

impl<S: MetaStore + ?Sized> IamRepo<S> {
    pub(super) async fn iam_epoch(&self) -> Result<IamEpoch> {
        let value = self
            .store
            .get(KEY)
            .await?
            .map(|entry| {
                entry
                    .value
                    .as_slice()
                    .try_into()
                    .map(u64::from_be_bytes)
                    .map_err(|_| IamError::Internal)
            })
            .transpose()?;
        Ok(IamEpoch(value))
    }

    /// Capture the IAM state before a separately supplied policy check.
    pub async fn authorization_precondition(&self) -> Result<Compare> {
        Ok(self.iam_epoch().await?.compare())
    }

    /// Subscribe after an authoritative snapshot of the epoch key.
    pub async fn watch_authorization(&self) -> Result<cv_meta::WatchStream> {
        let (_, revision) = self.store.range(KEY, 1).await?;
        let next = revision.checked_add(1).ok_or(IamError::Unavailable)?;
        Ok(self.store.watch(KEY, next).await?)
    }

    /// Retry only when IAM state moved after the failed attempt's snapshot.
    pub async fn retry_epoch_conflict(
        &self,
        snapshot: &Compare,
        retries: &mut IamEpochRetries,
    ) -> Result<bool> {
        const MAX_RETRIES: u32 = 5;
        if retries.0 >= MAX_RETRIES || self.authorization_precondition().await? == *snapshot {
            return Ok(false);
        }
        let base_ms = 2_u64 << retries.0;
        retries.0 += 1;
        let mut byte = [0];
        aws_lc_rs::rand::fill(&mut byte).map_err(|_| IamError::Internal)?;
        tokio::time::sleep(Duration::from_millis(
            base_ms + u64::from(byte[0]) % base_ms,
        ))
        .await;
        Ok(true)
    }

    pub(super) async fn check_iam_epoch(&self, epoch: IamEpoch) -> Result<()> {
        if self.iam_epoch().await? != epoch {
            return Err(iam_changed());
        }
        Ok(())
    }
}

impl IamEpoch {
    pub(super) fn compare(self) -> Compare {
        let key = KEY.to_vec();
        match self.0 {
            Some(value) => Compare::Value(key, value.to_be_bytes().to_vec()),
            None => Compare::Missing(key),
        }
    }

    pub(super) fn fence_mutation<T>(self, mut plan: IamMutation<T>) -> Result<IamMutation<T>> {
        plan.compares.push(self.compare());
        if !plan.ops.is_empty() {
            let next = self
                .0
                .unwrap_or_default()
                .checked_add(1)
                .ok_or_else(|| IamError::FailedPrecondition("IAM epoch exhausted".into()))?;
            plan.ops.push(Op::Put {
                key: KEY.to_vec(),
                value: next.to_be_bytes().to_vec(),
                lease: None,
            });
        }
        Ok(plan)
    }
}

impl<T> IamMutation<T> {
    /// Combine request authorization with a mutation planned afterward.
    pub fn fence_authorization(&mut self, authorization: &[Compare]) -> Result<()> {
        for compare in authorization {
            if self.compares.contains(compare) {
                continue;
            }
            if is_epoch(compare) && self.compares.iter().any(is_epoch) {
                return Err(IamError::Aborted("IAM changed during authorization".into()));
            }
            self.compares.push(compare.clone());
        }
        Ok(())
    }
}

fn is_epoch(compare: &Compare) -> bool {
    match compare {
        Compare::Value(key, _) | Compare::Missing(key) => key == KEY,
        _ => false,
    }
}
