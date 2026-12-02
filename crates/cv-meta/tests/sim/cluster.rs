use std::{
    collections::BTreeMap,
    future::Future,
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

use cv_meta::{
    raft::{
        sim::{Maintenance, SimNode},
        SnapshotData, TypeConfig,
    },
    MetaError, Revision, WatchBatch, WatchStream,
};
use futures::{future::BoxFuture, StreamExt};
use openraft::{
    async_runtime::watch::WatchReceiver,
    errors::{RPCError, ReplicationClosed, StreamingError, Unreachable},
    network::{RPCOption, RaftNetworkFactory, RaftNetworkV2},
    raft::{AppendEntriesRequest, AppendResult, SnapshotResponse, VoteRequest, VoteResponse},
    type_config::alias::{SnapshotOf, VoteOf},
    vote::RaftLeaderId,
    Config, ServerState,
};
use tokio::{
    sync::{oneshot, Mutex as AsyncMutex},
    time::{sleep, timeout},
};
use turmoil::{net::UdpSocket, Sim};

use crate::history::{OperationResult, ServerHistory};

pub const NODES: [u64; 3] = [1, 2, 3];
pub const CLIENT: &str = "client";
pub const TICK_MS: u64 = 5;
pub const RPC_MS: u64 = 120;
const PORT: u16 = 7000;

pub fn host(id: u64) -> String {
    format!("raft-{id}")
}

pub fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

pub fn now() -> u64 {
    turmoil::sim_elapsed()
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap()
}

pub fn others(id: u64) -> impl Iterator<Item = u64> {
    NODES.into_iter().filter(move |&other| other != id)
}

type Task = Box<dyn FnOnce(Arc<Endpoint>) -> BoxFuture<'static, ()> + Send>;

#[derive(Default)]
struct Mailbox {
    next: u64,
    pending: BTreeMap<u64, Task>,
    epoch_offset_ms: [u64; NODES.len()],
}

#[derive(Clone, Default)]
pub struct Network(Arc<Mutex<Mailbox>>);

#[derive(Debug, thiserror::Error)]
pub enum RequestFailure {
    #[error("request not delivered: {0}")]
    NotDelivered(io::Error),
    #[error("request outcome unknown: {0}")]
    Unknown(io::Error),
}

// The mailbox holds typed payloads, including a production snapshot handle.
// A request runs when its token reaches the host over Turmoil UDP. The caller
// observes the response when the return datagram arrives.
struct Ticket<'a> {
    network: &'a Network,
    id: u64,
}

impl Ticket<'_> {
    fn cancel(&self) -> bool {
        self.network
            .0
            .lock()
            .unwrap()
            .pending
            .remove(&self.id)
            .is_some()
    }
}

impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        self.cancel();
    }
}

pub struct Endpoint {
    pub node: SimNode,
    watch: AsyncMutex<Option<WatchStream>>,
}

impl Endpoint {
    pub async fn open_watch(&self, prefix: &[u8], from: Revision) -> Result<(), MetaError> {
        *self.watch.lock().await = Some(self.node.watch(prefix, from).await?);
        Ok(())
    }

    pub async fn next_watch(&self) -> Result<WatchBatch, MetaError> {
        let mut watch = self.watch.lock().await;
        timeout(ms(RPC_MS), watch.as_mut().expect("watch is open").next())
            .await
            .map_err(|e| MetaError::Unavailable(e.to_string()))?
            .ok_or_else(|| MetaError::Unavailable("watch closed".into()))?
    }
}

impl Network {
    pub fn skew_epoch(&self, id: u64, offset_ms: u64) {
        self.0.lock().unwrap().epoch_offset_ms[id as usize - 1] = offset_ms;
    }

    pub async fn call<T, F, Fut>(&self, id: u64, action: F) -> Result<T, RequestFailure>
    where
        T: Send + 'static,
        F: FnOnce(Arc<Endpoint>) -> Fut + Send + 'static,
        Fut: Future<Output = T> + Send + 'static,
    {
        self.request(id, ms(RPC_MS + 60), action).await
    }

    pub async fn call_recorded<F, Fut>(
        &self,
        id: u64,
        history: Arc<ServerHistory>,
        invoked: u64,
        action: F,
    ) -> Result<OperationResult, RequestFailure>
    where
        F: FnOnce(Arc<Endpoint>) -> Fut + Send + 'static,
        Fut: Future<Output = OperationResult> + Send + 'static,
    {
        self.call(id, move |endpoint| async move {
            let result = action(endpoint).await;
            // This runs on the receiving host before the reply is sent.
            history.record(invoked, &result);
            result
        })
        .await
    }

    async fn request<T, F, Fut>(
        &self,
        id: u64,
        budget: Duration,
        action: F,
    ) -> Result<T, RequestFailure>
    where
        T: Send + 'static,
        F: FnOnce(Arc<Endpoint>) -> Fut + Send + 'static,
        Fut: Future<Output = T> + Send + 'static,
    {
        let (reply, result) = oneshot::channel();
        let ticket = {
            let mut mailbox = self.0.lock().unwrap();
            let id = mailbox.next;
            mailbox.next += 1;
            mailbox.pending.insert(
                id,
                Box::new(move |endpoint| {
                    Box::pin(async move {
                        let _ = reply.send(action(endpoint).await);
                    })
                }),
            );
            Ticket { network: self, id }
        };
        let result = timeout(budget, async {
            let socket = UdpSocket::bind("0.0.0.0:0").await?;
            let token = ticket.id.to_le_bytes();
            socket.send_to(&token, (host(id).as_str(), PORT)).await?;
            let mut ack = [0; 8];
            loop {
                let (size, _) = socket.recv_from(&mut ack).await?;
                if size == ack.len() && ack == token {
                    return result.await.map_err(io::Error::other);
                }
            }
        })
        .await
        .unwrap_or_else(|_| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "simulated RPC deadline elapsed",
            ))
        });
        result.map_err(|error| {
            // Removing an unclaimed ticket also prevents late datagrams from
            // executing the request after we have reported its failure.
            if ticket.cancel() {
                RequestFailure::NotDelivered(error)
            } else {
                RequestFailure::Unknown(error)
            }
        })
    }

    pub fn add_nodes(&self, sim: &mut Sim<'_>, dir: &std::path::Path, history: u64) {
        for id in NODES {
            let network = self.clone();
            let data = dir.join(host(id));
            sim.host(host(id).as_str(), move || {
                let network = network.clone();
                let data = data.clone();
                async move {
                    let config = Config {
                        heartbeat_interval: 40,
                        election_timeout_min: 160,
                        election_timeout_max: 280,
                        enable_pre_vote: Some(true),
                        ..Config::default()
                    }
                    .validate()?;
                    let clock = network.clone();
                    let node = SimNode::start(
                        id,
                        &data,
                        config,
                        network.clone(),
                        Maintenance {
                            rpc_timeout: ms(RPC_MS),
                            watch_history: history,
                            compaction_interval: ms(75),
                            epoch_ms: move || {
                                let epoch: u64 = turmoil::since_epoch()
                                    .unwrap()
                                    .as_millis()
                                    .try_into()
                                    .unwrap();
                                epoch + clock.0.lock().unwrap().epoch_offset_ms[id as usize - 1]
                            },
                        },
                    )
                    .await?;
                    network.serve(node).await?;
                    Ok(())
                }
            });
        }
    }

    async fn serve(&self, node: SimNode) -> io::Result<()> {
        let endpoint = Arc::new(Endpoint {
            node,
            watch: AsyncMutex::new(None),
        });
        let socket = Arc::new(UdpSocket::bind(("0.0.0.0", PORT)).await?);
        loop {
            let mut token = [0; 8];
            let (size, from) = socket.recv_from(&mut token).await?;
            if size != token.len() {
                return Err(io::Error::other("invalid sim RPC token"));
            }
            let task = self
                .0
                .lock()
                .unwrap()
                .pending
                .remove(&u64::from_le_bytes(token));
            if let Some(task) = task {
                let endpoint = Arc::clone(&endpoint);
                let socket = Arc::clone(&socket);
                tokio::spawn(async move {
                    task(endpoint).await;
                    let _ = socket.send_to(&token, from).await;
                });
            }
        }
    }

    pub async fn initialize(&self) -> turmoil::Result {
        self.call(1, |endpoint| async move {
            let peers: BTreeMap<_, _> = NODES
                .into_iter()
                .map(|id| {
                    (
                        id,
                        cv_meta::MemberNode {
                            addr: host(id),
                            node_id: format!("node-{id}"),
                        },
                    )
                })
                .collect();
            endpoint.node.raft.initialize(peers).await
        })
        .await??;
        Ok(())
    }

    pub async fn leader(&self, candidates: impl IntoIterator<Item = u64>) -> turmoil::Result<u64> {
        let candidates: Vec<_> = candidates.into_iter().collect();
        let found = timeout(ms(1_200), async {
            loop {
                let replies = futures::future::join_all(candidates.iter().map(|&id| {
                    self.request(id, ms(35), move |endpoint| async move {
                        let metrics = endpoint.node.raft.metrics();
                        let current = metrics.borrow_watched();
                        let applied = current.last_applied?;
                        (current.state == ServerState::Leader
                            && current.current_leader == Some(id)
                            && applied.leader_id == current.vote.leader_id().to_committed())
                        .then_some((applied.leader_id, id))
                    })
                }))
                .await;
                if let Some((_, id)) = replies
                    .into_iter()
                    .filter_map(|reply| reply.ok().flatten())
                    .max()
                {
                    return id;
                }
                sleep(ms(TICK_MS)).await;
            }
        })
        .await;
        found.map_err(|_| format!("no applied leader among {candidates:?}").into())
    }
}

pub struct Peer {
    network: Network,
    id: u64,
}

impl RaftNetworkFactory<TypeConfig> for Network {
    type Network = Peer;

    async fn new_client(&mut self, id: u64, _: &cv_meta::MemberNode) -> Peer {
        Peer {
            network: self.clone(),
            id,
        }
    }
}

fn unreachable(error: impl std::fmt::Display) -> RPCError<TypeConfig> {
    Unreachable::from_string(error).into()
}

impl RaftNetworkV2<TypeConfig> for Peer {
    type SnapshotData = SnapshotData;

    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<AppendResult<TypeConfig>, RPCError<TypeConfig>> {
        self.network
            .request(self.id, option.soft_ttl(), |endpoint| async move {
                endpoint.node.append_entries(rpc).await
            })
            .await
            .map_err(unreachable)?
            .map_err(unreachable)
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
        self.network
            .request(self.id, option.soft_ttl(), |endpoint| async move {
                endpoint.node.vote(rpc).await
            })
            .await
            .map_err(unreachable)?
            .map_err(unreachable)
    }

    async fn pre_vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
        self.network
            .request(self.id, option.soft_ttl(), |endpoint| async move {
                endpoint.node.pre_vote(rpc).await
            })
            .await
            .map_err(unreachable)?
            .map_err(unreachable)
    }

    async fn full_snapshot(
        &mut self,
        vote: VoteOf<TypeConfig>,
        snapshot: SnapshotOf<TypeConfig, SnapshotData>,
        cancel: impl Future<Output = ReplicationClosed> + Send + 'static,
        option: RPCOption,
    ) -> Result<SnapshotResponse<TypeConfig>, StreamingError<TypeConfig>> {
        tokio::select! {
            biased;
            closed = cancel => Err(closed.into()),
            response = self.network.request(self.id, option.soft_ttl(), move |endpoint| async move {
                endpoint.node.install_snapshot(vote, snapshot).await
            }) => Ok(response.map_err(unreachable)?.map_err(unreachable)?),
        }
    }
}
