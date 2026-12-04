use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::config::RegistryEndpoint;
use cv_fabric::{
    service::{
        CommandQuery, IssuerKeys, RegistryCommandDecision, ServiceAuthError, ServiceChannel,
        ServiceCredential, ServiceTokenManager, TokenExchange,
    },
    transport::{self, FabricEndpoint, MAX_MESSAGE_BYTES, RPC_TIMEOUT},
    CredentialKind, ServerBinding,
};
use cv_iam::ServiceResource;
use cv_node_pki::NodeIdentity;
use cv_registry::service::rpc::{registry_client::RegistryClient, CommandAuthorization};
use rustls::{sign::CertifiedKey, RootCertStore};
use tokio::time::{timeout, Instant};
use tonic::{Code, Request, Response, Status};

type Client = RegistryClient<ServiceChannel>;
pub(crate) type OpenClient =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<Client, Status>> + Send>> + Send + Sync>;

pub struct RegistryIdentity {
    pub identity: Arc<NodeIdentity>,
    pub issuer: Arc<IssuerKeys>,
    pub exchange: Arc<dyn TokenExchange>,
    pub client_id: String,
}

struct Tokens {
    config: RegistryIdentity,
    current: tokio::sync::Mutex<Option<(Arc<CertifiedKey>, Arc<ServiceTokenManager>)>>,
}

impl Tokens {
    async fn manager(&self) -> Result<Arc<ServiceTokenManager>, ServiceAuthError> {
        let mut current = self.current.lock().await;
        let key = self
            .config
            .identity
            .certified_key()
            .ok_or(ServiceAuthError::InvalidCredentials)?;
        if let Some((previous, manager)) = current.as_ref() {
            if Arc::ptr_eq(previous, &key) {
                return Ok(manager.clone());
            }
        }
        let manager = Arc::new(ServiceTokenManager::new(
            self.config.issuer.clone(),
            self.config.exchange.clone(),
            self.config.client_id.clone(),
            Arc::new(ServiceCredential::new((*key).clone())?),
        )?);
        *current = Some((key, manager.clone()));
        Ok(manager)
    }
}

const INITIAL_BACKOFF: Duration = Duration::from_millis(250);
const MAX_BACKOFF: Duration = Duration::from_secs(2);
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Clone)]
pub struct RegistryClients {
    node_id: Arc<str>,
    endpoints: Arc<[(String, OpenClient)]>,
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
    pub fn new(
        node_id: &str,
        endpoints: Vec<RegistryEndpoint>,
        roots: RootCertStore,
        identity: RegistryIdentity,
    ) -> Self {
        let tokens = Arc::new(Tokens {
            config: identity,
            current: tokio::sync::Mutex::default(),
        });
        let clients = endpoints
            .into_iter()
            .map(|endpoint| {
                let tokens = tokens.clone();
                let roots = roots.clone();
                let destination = FabricEndpoint {
                    address: endpoint.address,
                    node_id: endpoint.node_id.clone(),
                };
                let binding = ServerBinding {
                    component: "registry".into(),
                    assignment_id: endpoint.assignment_id,
                };
                let state = Arc::new(tokio::sync::Mutex::new(
                    None::<(Arc<ServiceTokenManager>, ServiceChannel)>,
                ));
                let open: OpenClient = Arc::new(move || {
                    let (tokens, roots, destination, binding, state) = (
                        tokens.clone(),
                        roots.clone(),
                        destination.clone(),
                        binding.clone(),
                        state.clone(),
                    );
                    Box::pin(async move {
                        let mut state = state.lock().await;
                        let tokens = tokens.manager().await?;
                        if let Some((previous, channel)) = state.as_mut() {
                            if !Arc::ptr_eq(previous, &tokens) {
                                channel.renew(&tokens).await?;
                                *previous = tokens;
                            }
                            return Ok(registry_client(channel.clone()));
                        }
                        let channel = tokens
                            .bind(
                                ServiceResource::Registry,
                                destination,
                                roots,
                                CredentialKind::Node,
                                binding,
                            )
                            .await?;
                        *state = Some((tokens, channel.clone()));
                        Ok(registry_client(channel))
                    })
                });
                (endpoint.node_id, open)
            })
            .collect();
        Self::from_openers(node_id, clients)
    }

    #[cfg(test)]
    pub(crate) fn from_clients(node_id: &str, clients: Vec<(String, Client)>) -> Self {
        Self::from_openers(
            node_id,
            clients
                .into_iter()
                .map(|(target, client)| {
                    let open: OpenClient =
                        Arc::new(move || Box::pin(std::future::ready(Ok(client.clone()))));
                    (target, open)
                })
                .collect(),
        )
    }

    pub(crate) fn from_openers(node_id: &str, clients: Vec<(String, OpenClient)>) -> Self {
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
            let (target, open) = &self.endpoints[attempt.index];
            match timeout(budget, async {
                let client = open().await?;
                let request = transport::request(body.clone(), &self.node_id, target, budget);
                rpc(client, request).await
            })
            .await
            {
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
    pub async fn authorize_command(
        &self,
        query: &CommandQuery,
        generation: u64,
    ) -> Result<RegistryCommandDecision, ServiceAuthError> {
        self.command_decision(query, generation, Vec::new()).await
    }

    pub(crate) async fn command_decision(
        &self,
        query: &CommandQuery,
        generation: u64,
        expected_fences: Vec<u8>,
    ) -> Result<RegistryCommandDecision, ServiceAuthError> {
        if query.target_node != self.node_id.as_ref() {
            return Err(ServiceAuthError::Denied);
        }
        let check = CommandAuthorization {
            caller_assignment_id: query.caller_assignment.clone(),
            caller_principal: query.principal.clone(),
            caller_uid: query.uid.clone(),
            credential_epoch: query.credential_epoch,
            method: query.method.into(),
            target_region: query.target_region.clone(),
            target_node: query.target_node.clone(),
            target_assignment_id: query.target_assignment.clone(),
            target_generation: generation,
            expected_fences,
        };
        let started = Instant::now();
        let decision = self
            .call(check.clone(), |mut client, request| async move {
                client.authorize_command(request).await
            })
            .await
            .map_err(|error| match error.code() {
                Code::PermissionDenied | Code::Unauthenticated => ServiceAuthError::Denied,
                _ => ServiceAuthError::Unavailable,
            })?;
        if !decision.allowed || decision.query.as_ref() != Some(&check) {
            return Err(ServiceAuthError::Denied);
        }
        let reported = UNIX_EPOCH
            .checked_add(Duration::from_millis(decision.valid_until_unix_ms))
            .ok_or(ServiceAuthError::Unavailable)?;
        let remaining = reported
            .duration_since(SystemTime::now())
            .map_err(|_| ServiceAuthError::Unavailable)?;
        let valid_until = (Instant::now() + remaining.min(Duration::from_secs(30)))
            .min(started + Duration::from_secs(30));
        Ok(RegistryCommandDecision {
            query: query.clone(),
            allowed: true,
            valid_until,
            revision: decision.decision_revision,
            compares: serde_json::from_slice(&decision.comparisons_json)
                .map_err(|_| ServiceAuthError::Unavailable)?,
        })
    }
}

fn registry_client(channel: ServiceChannel) -> Client {
    RegistryClient::new(channel)
        .max_encoding_message_size(MAX_MESSAGE_BYTES)
        .max_decoding_message_size(MAX_MESSAGE_BYTES)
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
    use crate::tests::{Fixture, CONTROL, NODE};
    use std::future::{pending, ready};

    async fn clients(count: usize) -> (Fixture, RegistryClients) {
        let fixture = Fixture::new().await;
        let client = fixture.registry(NODE, CONTROL).await;
        let clients = RegistryClients::from_clients(
            "node-a",
            (0..count)
                .map(|i| (format!("control-{i}"), client.clone()))
                .collect(),
        );
        (fixture, clients)
    }

    #[tokio::test(start_paused = true)]
    async fn separate_callers_find_and_reuse_an_endpoint_beyond_one_rpc_budget() {
        let (_fixture, registry) = clients(4).await;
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
        let (_fixture, registry) = clients(1).await;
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
