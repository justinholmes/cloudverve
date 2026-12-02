use std::{
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use tokio::{
    sync::watch,
    time::{sleep, timeout, Instant},
};

use super::{lock, LiveBinding, MintDelegation};

const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(3);
const RETRY_DELAYS: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
];

pub enum DelegationRefreshError {
    Unavailable,
    AuthorityWithdrawn,
}

/// The refresh source must check the live authority for this binding and return
/// only a proof for the same recipient and committed mint scope.
#[async_trait]
pub trait MintDelegationRefresher: Send + Sync {
    async fn refresh(
        &self,
        binding: &LiveBinding,
        current: &MintDelegation,
    ) -> Result<MintDelegation, DelegationRefreshError>;
}

pub(super) type DelegationSlot = Arc<Mutex<Option<Arc<MintDelegation>>>>;

pub(super) struct DelegationRenewal {
    pub runtime: tokio::runtime::Handle,
    pub refresher: Arc<dyn MintDelegationRefresher>,
}

impl DelegationRenewal {
    pub fn start(
        &self,
        binding: LiveBinding,
        slot: DelegationSlot,
        flight: Arc<tokio::sync::Mutex<()>>,
        mut closed: watch::Receiver<bool>,
    ) {
        let refresher = self.refresher.clone();
        self.runtime.spawn(async move {
            tokio::select! {
                biased;
                _ = closed.wait_for(|closed| *closed) => {},
                _ = renew(&binding, &*refresher, &slot, &flight) => {},
            }
            lock(&slot).take();
        });
    }
}

impl MintDelegation {
    pub(super) fn remaining(&self, now: SystemTime) -> Duration {
        u64::try_from(self.expires_at_unix_s)
            .ok()
            .and_then(|seconds| UNIX_EPOCH.checked_add(Duration::from_secs(seconds)))
            .and_then(|expiry| expiry.duration_since(now).ok())
            .unwrap_or_default()
    }
}

async fn renew(
    binding: &LiveBinding,
    refresher: &dyn MintDelegationRefresher,
    slot: &DelegationSlot,
    flight: &tokio::sync::Mutex<()>,
) {
    let wall_start = SystemTime::now();
    let start = Instant::now();
    let remaining = |proof: &MintDelegation| {
        // A backward wall-clock adjustment cannot extend a published proof.
        proof
            .remaining(wall_start)
            .saturating_sub(start.elapsed())
            .min(proof.remaining(SystemTime::now()))
    };
    loop {
        let Some(current) = lock(slot).clone() else {
            return;
        };
        let lifetime = remaining(&current);
        if !current.renewable || lifetime.is_zero() {
            sleep(lifetime).await;
            return;
        }
        sleep(lifetime.mul_f64(2.0 / 3.0)).await;
        let mut backoff = RETRY_DELAYS.into_iter();
        loop {
            let budget = remaining(&current).min(ATTEMPT_TIMEOUT);
            if budget.is_zero() {
                return;
            }
            match timeout(budget, async {
                let _flight = flight.lock().await;
                refresher.refresh(binding, &current).await
            })
            .await
            {
                Ok(Ok(proof))
                    if proof.recipient_assignment == current.recipient_assignment
                        && proof.expires_at_unix_s > current.expires_at_unix_s
                        && !proof.token.is_empty()
                        && !remaining(&proof).is_zero() =>
                {
                    *lock(slot) = Some(Arc::new(proof));
                    break;
                }
                Ok(Err(DelegationRefreshError::AuthorityWithdrawn)) | Ok(Ok(_)) => return,
                Ok(Err(DelegationRefreshError::Unavailable)) | Err(_) => {
                    let left = remaining(&current);
                    match backoff.next() {
                        Some(delay) if delay < left => sleep(delay).await,
                        _ => {
                            sleep(left).await;
                            return;
                        }
                    }
                }
            }
        }
    }
}
