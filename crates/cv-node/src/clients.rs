use std::{
    future::Future,
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

use cv_fabric::{
    transport::{self, FabricEndpoint, MAX_MESSAGE_BYTES, RPC_TIMEOUT},
    ClientTls,
};
use cv_registry::service::rpc::registry_client::RegistryClient;
use tokio::time::{timeout, Instant};
use tonic::{transport::Channel, Code, Request, Response, Status};

type Client = RegistryClient<Channel>;

const INITIAL_BACKOFF: Duration = Duration::from_millis(250);
const MAX_BACKOFF: Duration = Duration::from_secs(2);
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Clone)]
pub struct RegistryClients {
    node_id: Arc<str>,
    endpoints: Arc<[(String, Client)]>,
    selection: Arc<Mutex<Selection>>,
}

struct Selection {
    last_good: Option<usize>,
    next: usize,
    health: Vec<Health>,
}

#[derive(Clone)]
struct Health {
    retry_at: Option<Instant>,
    delay: Duration,
}

impl Default for Health {
    fn default() -> Self {
        Self {
            retry_at: None,
            delay: INITIAL_BACKOFF,
        }
    }
}

/// Records cancelled attempts as well as explicit timeouts so a late command
/// deadline cannot strand every subsequent lookup on the same endpoints.
struct Attempt<'a> {
    selection: &'a Mutex<Selection>,
    index: usize,
    answered: bool,
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        let mut selection = self
            .selection
            .lock()
            .expect("endpoint selection lock poisoned");
        let health = &mut selection.health[self.index];
        if self.answered {
            *health = Health::default();
            selection.last_good = Some(self.index);
        } else {
            health.retry_at = Some(Instant::now() + health.delay);
            health.delay = (health.delay * 2).min(MAX_BACKOFF);
            if selection.last_good == Some(self.index) {
                selection.last_good = None;
            }
        }
    }
}

impl RegistryClients {
    pub fn new(node_id: &str, endpoints: &[FabricEndpoint], tls: &ClientTls) -> io::Result<Self> {
        let clients = endpoints
            .iter()
            .map(|endpoint| {
                let client = RegistryClient::new(endpoint.channel(tls)?)
                    .max_encoding_message_size(MAX_MESSAGE_BYTES)
                    .max_decoding_message_size(MAX_MESSAGE_BYTES);
                Ok((endpoint.node_id.clone(), client))
            })
            .collect::<io::Result<Vec<_>>>()?;
        Ok(Self::from_clients(node_id, clients))
    }

    pub(crate) fn from_clients(node_id: &str, clients: Vec<(String, Client)>) -> Self {
        let selection = Selection {
            last_good: None,
            next: 0,
            health: vec![Health::default(); clients.len()],
        };
        Self {
            node_id: node_id.into(),
            endpoints: clients.into(),
            selection: Arc::new(Mutex::new(selection)),
        }
    }

    fn next(&self, tried: &[bool]) -> Option<Attempt<'_>> {
        let mut selection = self
            .selection
            .lock()
            .expect("endpoint selection lock poisoned");
        let now = Instant::now();
        let len = self.endpoints.len();
        let ready = |i: usize| {
            !tried[i]
                && selection.health[i]
                    .retry_at
                    .is_none_or(|retry_at| retry_at <= now)
        };
        let index = selection.last_good.filter(|&i| ready(i)).or_else(|| {
            (0..len)
                .map(|offset| (selection.next + offset) % len)
                .find(|&i| ready(i))
        })?;
        selection.next = (index + 1) % len;
        Some(Attempt {
            selection: &self.selection,
            index,
            answered: false,
        })
    }

    pub async fn call<B, T, F>(
        &self,
        body: B,
        mut rpc: impl FnMut(Client, Request<B>) -> F,
    ) -> Result<T, Status>
    where
        B: Clone,
        F: Future<Output = Result<Response<T>, Status>>,
    {
        let deadline = Instant::now() + RPC_TIMEOUT;
        let mut last = Status::unavailable("no reachable control endpoint");
        let mut tried = vec![false; self.endpoints.len()];
        loop {
            let budget = deadline
                .saturating_duration_since(Instant::now())
                .min(ATTEMPT_TIMEOUT);
            if budget.is_zero() {
                break;
            }
            let Some(mut attempt) = self.next(&tried) else {
                break;
            };
            tried[attempt.index] = true;
            let (target, client) = &self.endpoints[attempt.index];
            let request = transport::request(body.clone(), &self.node_id, target, budget);
            match timeout(budget, rpc(client.clone(), request)).await {
                Ok(Ok(reply)) => {
                    attempt.answered = true;
                    return Ok(reply.into_inner());
                }
                Ok(Err(error)) if !retryable(&error) => {
                    attempt.answered = true;
                    return Err(error);
                }
                Ok(Err(error)) => last = error,
                Err(_) => last = Status::deadline_exceeded("control endpoint timed out"),
            }
        }
        Err(last)
    }
}

pub fn retryable(error: &Status) -> bool {
    matches!(
        error.code(),
        Code::Unavailable | Code::DeadlineExceeded | Code::Cancelled | Code::Unknown
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{pending, ready};
    use tonic::transport::Endpoint;

    fn clients(count: usize) -> RegistryClients {
        let channel = Endpoint::from_static("http://unused.invalid").connect_lazy();
        RegistryClients::from_clients(
            "node-a",
            (0..count)
                .map(|i| (format!("control-{i}"), Client::new(channel.clone())))
                .collect(),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn separate_callers_find_and_reuse_an_endpoint_beyond_one_rpc_budget() {
        let registry = clients(4);
        let mut attempted = Vec::new();
        let mut rpc = |_: Client, request: Request<()>| {
            let target = request
                .metadata()
                .get("target-node-id")
                .unwrap()
                .to_str()
                .unwrap();
            attempted.push(target.to_owned());
            let healthy = target == "control-3";
            async move {
                if healthy {
                    Ok(Response::new(()))
                } else {
                    pending().await
                }
            }
        };

        let error = registry.clone().call((), &mut rpc).await.unwrap_err();
        assert_eq!(error.code(), Code::DeadlineExceeded);
        registry.clone().call((), &mut rpc).await.unwrap();
        registry.call((), &mut rpc).await.unwrap();
        assert_eq!(
            attempted,
            [
                "control-0",
                "control-1",
                "control-2",
                "control-3",
                "control-3"
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn clones_share_endpoint_backoff_after_failure_or_cancellation() {
        let registry = clients(1);
        tokio::time::timeout(
            Duration::from_millis(10),
            registry
                .clone()
                .call((), |_, _| pending::<Result<Response<()>, Status>>()),
        )
        .await
        .unwrap_err();

        let error = registry
            .call(
                (),
                |_, _| -> std::future::Ready<Result<Response<()>, Status>> {
                    panic!("endpoint was tried during its cooldown")
                },
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), Code::Unavailable);
        tokio::time::advance(INITIAL_BACKOFF).await;
        registry
            .call((), |_, _| ready(Ok(Response::new(()))))
            .await
            .unwrap();
    }
}
