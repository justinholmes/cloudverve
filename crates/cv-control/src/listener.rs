use std::{future::Future, io, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use axum::{
    extract::connect_info::Connected,
    serve::{IncomingStream, Listener},
    Router,
};
use cv_tls::{load_cert_resolver, server_config, ClientAuth};
use rustls::{pki_types::CertificateDer, ServerConfig};
use serde::{Deserialize, Serialize};
use tokio::{net::TcpListener, task::JoinSet, time::timeout};
use tokio_rustls::{server::TlsStream, TlsAcceptor};

#[derive(Debug)]
pub enum Listen {
    Tcp(SocketAddr),
    Unix(PathBuf),
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsFiles {
    pub cert: PathBuf,
    pub key: PathBuf,
}

pub enum BoundListener {
    Tcp(TcpListener),
    Tls(TlsListener),
    #[cfg(unix)]
    Unix(UnixSocket),
}

impl BoundListener {
    pub async fn bind(listen: Listen, tls: Option<TlsFiles>) -> io::Result<Self> {
        match listen {
            Listen::Tcp(address) => {
                if let Some(files) = tls {
                    let config = tls_config(&files)?;
                    Ok(Self::Tls(TlsListener::new(
                        TcpListener::bind(address).await?,
                        config,
                    )))
                } else if address.ip().is_loopback() {
                    Ok(Self::Tcp(TcpListener::bind(address).await?))
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Non-loopback listeners require TLS",
                    ))
                }
            }
            Listen::Unix(path) => {
                #[cfg(unix)]
                {
                    UnixSocket::bind(path).map(Self::Unix)
                }
                #[cfg(not(unix))]
                {
                    Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        format!("Unix socket {} is unavailable", path.display()),
                    ))
                }
            }
        }
    }

    pub(crate) async fn bind_mtls(
        address: SocketAddr,
        config: Arc<ServerConfig>,
    ) -> io::Result<Self> {
        Ok(Self::Tls(TlsListener::new(
            TcpListener::bind(address).await?,
            config,
        )))
    }

    pub async fn serve(
        self,
        app: Router,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> io::Result<()> {
        match self {
            Self::Tcp(listener) => serve(listener, app, shutdown).await,
            Self::Tls(listener) => serve_tls(listener, app, shutdown).await,
            #[cfg(unix)]
            Self::Unix(listener) => serve(listener, app, shutdown).await,
        }
    }
}

async fn serve<L, F>(listener: L, app: Router, shutdown: F) -> io::Result<()>
where
    L: Listener,
    L::Addr: std::fmt::Debug,
    F: Future<Output = ()> + Send + 'static,
{
    tracing::info!(address = ?listener.local_addr()?, "Control API listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
}

#[derive(Clone)]
pub(crate) struct TlsPeer(pub(crate) Option<CertificateDer<'static>>);

impl<L: Listener> Connected<IncomingStream<'_, TlsListener<L>>> for TlsPeer
where
    L::Addr: Send + 'static,
{
    fn connect_info(stream: IncomingStream<'_, TlsListener<L>>) -> Self {
        Self(peer_leaf(stream.io().get_ref().1))
    }
}

pub(crate) fn peer_leaf(connection: &rustls::ServerConnection) -> Option<CertificateDer<'static>> {
    connection.peer_certificates()?.first().cloned()
}

pub(crate) async fn serve_tls<L, F>(
    listener: TlsListener<L>,
    app: Router,
    shutdown: F,
) -> io::Result<()>
where
    L: Listener,
    L::Addr: std::fmt::Debug + Send + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    tracing::info!(address = ?listener.local_addr()?, "Control API listening");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<TlsPeer>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
}

fn tls_config(files: &TlsFiles) -> io::Result<Arc<ServerConfig>> {
    server_tls(files, ClientAuth::None)
}

pub(crate) fn server_tls(files: &TlsFiles, auth: ClientAuth) -> io::Result<Arc<ServerConfig>> {
    let resolver = load_cert_resolver(&files.cert, &files.key)?;
    let mut config = server_config(resolver, auth).map_err(io::Error::other)?;
    Arc::make_mut(&mut config).alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

type Accepted<I, A> = (TlsStream<I>, A);

pub struct TlsListener<L: Listener = TcpListener> {
    inner: L,
    acceptor: TlsAcceptor,
    handshakes: JoinSet<io::Result<Accepted<L::Io, L::Addr>>>,
}

impl<L: Listener> TlsListener<L> {
    pub(crate) fn new(inner: L, config: Arc<ServerConfig>) -> Self {
        Self {
            inner,
            acceptor: TlsAcceptor::from(config),
            handshakes: JoinSet::new(),
        }
    }
}

impl<L: Listener> Listener for TlsListener<L>
where
    L::Addr: Send + 'static,
{
    type Io = TlsStream<L::Io>;
    type Addr = L::Addr;

    async fn accept(&mut self) -> Accepted<L::Io, L::Addr> {
        loop {
            tokio::select! {
                result = self.handshakes.join_next(), if !self.handshakes.is_empty() => {
                    match result {
                        Some(Ok(Ok(connection))) => return connection,
                        Some(Ok(Err(error))) => tracing::debug!(%error, "HTTPS handshake failed"),
                        Some(Err(error)) => tracing::warn!(%error, "HTTPS handshake task failed"),
                        None => {}
                    }
                }
                (stream, address) = self.inner.accept(), if self.handshakes.len() < 64 => {
                    let acceptor = self.acceptor.clone();
                    self.handshakes.spawn(async move {
                        let stream = timeout(Duration::from_secs(5), acceptor.accept(stream)).await??;
                        Ok((stream, address))
                    });
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

#[cfg(unix)]
pub struct UnixSocket {
    socket: tokio::net::UnixListener,
    path: PathBuf,
    device: u64,
    inode: u64,
}

#[cfg(unix)]
impl UnixSocket {
    fn bind(path: PathBuf) -> io::Result<Self> {
        use std::{
            fs,
            os::unix::fs::{MetadataExt, PermissionsExt},
        };

        let parent = path.parent().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Unix socket requires a parent directory",
            )
        })?;
        let metadata = fs::metadata(parent)?;
        let euid = rustix::process::geteuid().as_raw();
        if !metadata.is_dir()
            || (metadata.uid() != 0 && metadata.uid() != euid)
            || metadata.mode() & 0o022 != 0
        {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "Unix socket directory must have a trusted owner and disallow group and other writes"));
        }
        let socket = tokio::net::UnixListener::bind(&path)?;
        let metadata = fs::symlink_metadata(&path)?;
        let bound = Self {
            socket,
            path,
            device: metadata.dev(),
            inode: metadata.ino(),
        };
        fs::set_permissions(&bound.path, fs::Permissions::from_mode(0o600))?;
        Ok(bound)
    }
}

#[cfg(unix)]
impl Listener for UnixSocket {
    type Io = tokio::net::UnixStream;
    type Addr = tokio::net::unix::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        Listener::accept(&mut self.socket).await
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.socket.local_addr()
    }
}

#[cfg(unix)]
impl Drop for UnixSocket {
    fn drop(&mut self) {
        use std::{fs, os::unix::fs::MetadataExt};

        if fs::symlink_metadata(&self.path)
            .is_ok_and(|metadata| metadata.dev() == self.device && metadata.ino() == self.inode)
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(all(test, unix))]
mod tests;
