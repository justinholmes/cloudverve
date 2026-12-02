use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll},
    time::Duration,
};

use futures::Stream;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{oneshot, watch, OwnedSemaphorePermit, Semaphore},
    time::timeout,
};
use tonic::{
    service::interceptor::InterceptedService,
    transport::{server::Connected, Server},
};

use crate::{MetaConfig, MetaError};

use super::{
    network::unavailable, node::Rpc, rpc::meta_rpc_server::MetaRpcServer,
    snapshot_incoming::IncomingSnapshots, RedbStateMachine,
};

type ConnectionIo<T> = Mutex<Option<(T, OwnedSemaphorePermit)>>;

pub(super) struct Connections<T> {
    permits: Arc<Semaphore>,
    active: Mutex<Vec<Weak<ConnectionIo<T>>>>,
    forced: watch::Sender<bool>,
}

impl<T> Connections<T> {
    pub(super) fn new(max: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(max)),
            active: Mutex::default(),
            forced: watch::channel(false).0,
        }
    }

    pub(super) fn permit(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.permits).try_acquire_owned().ok()
    }

    pub(super) fn wrap(&self, stream: T, permit: OwnedSemaphorePermit) -> Connection<T>
    where
        T: Connected,
    {
        let connect_info = stream.connect_info();
        let mut active = self.active.lock().expect("connection pool lock poisoned");
        active.retain(|connection| connection.strong_count() != 0);
        let mut forced = self.forced.subscribe();
        let io = Arc::new(Mutex::new((!*forced.borrow()).then_some((stream, permit))));
        active.push(Arc::downgrade(&io));
        let stop = Box::pin(async move {
            let _ = forced.wait_for(|&forced| forced).await;
        });
        Connection {
            connect_info,
            io,
            stop,
            stopped: false,
        }
    }

    fn force_close(&self) {
        let mut active = self.active.lock().expect("connection pool lock poisoned");
        self.forced.send_replace(true);
        for io in active
            .drain(..)
            .filter_map(|connection| connection.upgrade())
        {
            io.lock().expect("connection lock poisoned").take();
        }
    }
}

pub(super) struct Connection<T: Connected> {
    connect_info: T::ConnectInfo,
    io: Arc<ConnectionIo<T>>,
    stop: Pin<Box<dyn Future<Output = ()> + Send>>,
    stopped: bool,
}

// The shutdown future is pinned within its box.
impl<T: Connected> Unpin for Connection<T> {}

impl<T: Connected> Connected for Connection<T> {
    type ConnectInfo = T::ConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.connect_info.clone()
    }
}

impl<T: Connected + Unpin> Connection<T> {
    fn poll_io<R>(
        &mut self,
        cx: &mut Context<'_>,
        op: impl FnOnce(Pin<&mut T>, &mut Context<'_>) -> Poll<io::Result<R>>,
    ) -> Poll<io::Result<R>> {
        if !self.stopped {
            self.stopped = self.stop.as_mut().poll(cx).is_ready();
        }
        let mut io = self.io.lock().expect("connection lock poisoned");
        if !self.stopped {
            if let Some((stream, _)) = io.as_mut() {
                return op(Pin::new(stream), cx);
            }
        }
        Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()))
    }
}

impl<T: Connected + AsyncRead + Unpin> AsyncRead for Connection<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_io(cx, |io, cx| io.poll_read(cx, buffer))
    }
}

impl<T: Connected + AsyncWrite + Unpin> AsyncWrite for Connection<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_io(cx, |io, cx| io.poll_write(cx, buffer))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_io(cx, |io, cx| io.poll_flush(cx))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_io(cx, |io, cx| io.poll_shutdown(cx))
    }
}

pub(super) async fn run<T>(
    config: MetaConfig,
    rpc: Rpc,
    machine: RedbStateMachine,
    connections: Arc<Connections<T>>,
    incoming: impl Stream<Item = io::Result<Connection<T>>> + Send + 'static,
    stopped: oneshot::Receiver<()>,
) -> Result<(), MetaError>
where
    T: Connected + AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let raft = rpc.raft.clone();
    let authenticate = rpc.authorization();
    let staged: Arc<IncomingSnapshots> = Arc::clone(&rpc.staged);
    let service = MetaRpcServer::new(rpc)
        .max_decoding_message_size(config.max_rpc_message_bytes)
        .max_encoding_message_size(config.max_rpc_message_bytes);
    let service = InterceptedService::new(service, move |mut request| {
        authenticate.authenticate(&mut request)?;
        Ok(request)
    });
    let (start_drain, drain) = oneshot::channel();
    let grace = Duration::from_millis(config.shutdown_grace_ms);
    let mut serve = tokio::spawn(async move {
        Server::builder()
            .timeout(Duration::from_millis(config.rpc_timeout_ms))
            .concurrency_limit_per_connection(config.max_concurrent_streams as usize)
            .max_concurrent_streams(config.max_concurrent_streams)
            .http2_keepalive_interval(Some(Duration::from_millis(
                config.http2_keepalive_interval_ms,
            )))
            .http2_keepalive_timeout(Some(Duration::from_millis(
                config.http2_keepalive_timeout_ms,
            )))
            .add_service(service)
            .serve_with_incoming_shutdown(incoming, async {
                let _ = drain.await;
            })
            .await
    });
    let serve_until_stopped = async {
        tokio::select! {
            result = &mut serve => result,
            _ = stopped => {
                let _ = start_drain.send(());
                match timeout(grace, &mut serve).await {
                    Ok(result) => result,
                    Err(_) => {
                        connections.force_close();
                        serve.abort();
                        match serve.await {
                            Err(error) if error.is_cancelled() => Ok(Ok(())),
                            result => result,
                        }
                    }
                }
            }
        }
    };
    let result = tokio::select! {
        result = serve_until_stopped => result.map_err(unavailable).and_then(|result| result.map_err(unavailable)),
        () = staged.expire_idle() => unreachable!("snapshot cleanup runs until shutdown"),
    };
    connections.force_close();
    machine.close_watches();
    let shutdown = raft.try_shutdown().await.map_err(unavailable);
    result.and(shutdown)
}
