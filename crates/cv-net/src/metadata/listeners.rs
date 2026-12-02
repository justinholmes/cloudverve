use std::{
    fs::File,
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    os::fd::AsFd,
    sync::Arc,
    time::Duration,
};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::{oneshot, Semaphore},
    task::{JoinHandle, JoinSet},
    time::{sleep, timeout},
};

const METADATA_TTL: u32 = 1;

use super::{CheckedIngress, GuestServiceReader, GuestTransport, Metadata};
use crate::dns::{read_frame, write_frame, Dns};

/// Own this supervisor outside the agent command loop. Each protocol rebinds
/// independently on I/O failure. Dropping it closes sockets and guest sessions.
pub struct ProjectGuestListeners([JoinHandle<()>; 3]);

#[derive(Clone)]
struct Project {
    id: String,
    address: Ipv4Addr,
    namespace: Arc<File>,
    services: GuestServiceReader,
    ingress: Arc<dyn CheckedIngress>,
}

impl ProjectGuestListeners {
    /// The namespace handle must identify the project's isolated service network.
    /// Call this from a runtime in the infrastructure network namespace.
    pub fn spawn(
        project: String,
        address: Ipv4Addr,
        namespace: File,
        services: GuestServiceReader,
        ingress: Arc<dyn CheckedIngress>,
        metadata: Arc<Metadata>,
        dns: Arc<Dns>,
    ) -> Self {
        let project = Project {
            id: project,
            address,
            namespace: Arc::new(namespace),
            services,
            ingress,
        };
        let http_project = project.clone();
        let http = tokio::spawn(async move {
            loop {
                if let Ok(listener) = http_project
                    .bind(SocketAddrV4::new(http_project.address, 80), bind_metadata)
                    .await
                    .and_then(TcpListener::from_std)
                {
                    http_project.serve_metadata(listener, &metadata).await;
                }
                sleep(Duration::from_secs(1)).await;
            }
        });
        let tcp_project = project.clone();
        let tcp_dns = dns.clone();
        let tcp = tokio::spawn(async move {
            loop {
                if let Ok(listener) = tcp_project.tcp(53).await {
                    tcp_project.serve_dns_tcp(listener, &tcp_dns).await;
                }
                sleep(Duration::from_secs(1)).await;
            }
        });
        let udp = tokio::spawn(async move {
            loop {
                let address = SocketAddrV4::new(project.address, 53);
                if let Ok(bound) = project
                    .bind(address, |address| {
                        let socket = std::net::UdpSocket::bind(address)?;
                        socket.set_nonblocking(true)?;
                        Ok(socket)
                    })
                    .await
                    .and_then(UdpSocket::from_std)
                {
                    project.serve_udp(bound, address, &dns).await;
                }
                sleep(Duration::from_secs(1)).await;
            }
        });
        Self([http, tcp, udp])
    }
}

impl Drop for ProjectGuestListeners {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

impl Project {
    async fn tcp(&self, port: u16) -> io::Result<TcpListener> {
        self.bind(SocketAddrV4::new(self.address, port), |address| {
            let socket = std::net::TcpListener::bind(address)?;
            socket.set_nonblocking(true)?;
            Ok(socket)
        })
        .await
        .and_then(TcpListener::from_std)
    }

    async fn bind<T: Send + 'static>(
        &self,
        address: SocketAddrV4,
        bind: impl FnOnce(SocketAddrV4) -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        let namespace = self.namespace.clone();
        let (send, recv) = oneshot::channel();
        // A dedicated thread exits in the project namespace. Runtime workers
        // and upstream socket creation stay in the original namespace.
        std::thread::Builder::new()
            .name("cv-guest-bind".into())
            .spawn(move || {
                use rustix::thread::{move_into_link_name_space, LinkNameSpaceType};
                let result =
                    move_into_link_name_space(namespace.as_fd(), Some(LinkNameSpaceType::Network))
                        .map_err(io::Error::from)
                        .and_then(|()| bind(address));
                let _ = send.send(result);
            })?;
        recv.await.map_err(io::Error::other)?
    }

    async fn serve_tcp<F: std::future::Future<Output = ()> + Send + 'static>(
        &self,
        listener: TcpListener,
        transport: GuestTransport,
        serve: impl Fn(super::GuestSession, tokio::net::TcpStream) -> F,
    ) {
        let Ok(SocketAddr::V4(destination)) = listener.local_addr() else {
            return;
        };
        let mut sessions = JoinSet::new();
        let limit = Arc::new(Semaphore::new(128));
        loop {
            tokio::select! {
                _ = sessions.join_next(), if !sessions.is_empty() => {},
                accepted = listener.accept() => {
                    let Ok((stream, peer)) = accepted else { return };
                    let SocketAddr::V4(peer) = peer else { continue };
                    let Ok(permit) = limit.clone().try_acquire_owned() else { continue };
                    if let Some(session) = self.services.accept(&self.id, &*self.ingress, transport, peer, destination) {
                        let work = serve(session, stream);
                        sessions.spawn(async move { let _permit = permit; work.await });
                    }
                }
            }
        }
    }

    async fn serve_metadata(&self, listener: TcpListener, metadata: &Arc<Metadata>) {
        self.serve_tcp(listener, GuestTransport::Metadata, |session, stream| {
            let metadata = metadata.clone();
            async move {
                if stream.set_ttl(METADATA_TTL).is_ok() {
                    metadata.serve(session, stream).await;
                }
            }
        })
        .await;
    }

    async fn serve_dns_tcp(&self, listener: TcpListener, dns: &Arc<Dns>) {
        self.serve_tcp(listener, GuestTransport::DnsTcp, |session, stream| {
            let dns = dns.clone();
            let mut stream = session.stream(stream);
            let project = self.id.clone();
            async move {
                let _ = session
                    .until_closed(timeout(Duration::from_secs(15), async {
                        loop {
                            let wire = read_frame(&mut stream).await?;
                            let Some(reply) = dns.reply(&project, &wire, true).await else {
                                return Ok::<_, io::Error>(());
                            };
                            write_frame(&mut stream, &reply).await?;
                        }
                    }))
                    .await;
            }
        })
        .await;
    }

    async fn serve_udp(&self, socket: UdpSocket, destination: SocketAddrV4, dns: &Arc<Dns>) {
        let socket = Arc::new(socket);
        let mut sessions = JoinSet::new();
        let mut wire = vec![0; u16::MAX as usize];
        let limit = Arc::new(Semaphore::new(128));
        loop {
            tokio::select! {
                _ = sessions.join_next(), if !sessions.is_empty() => {},
                received = socket.recv_from(&mut wire) => {
                    let Ok((len, peer)) = received else { return };
                    let SocketAddr::V4(peer) = peer else { continue };
                    let Ok(permit) = limit.clone().try_acquire_owned() else { continue };
                    if let Some(session) = self.services.accept(&self.id, &*self.ingress, GuestTransport::DnsUdp, peer, destination) {
                        let socket = socket.clone();
                        let project = self.id.clone();
                        let dns = dns.clone();
                        let query = wire[..len].to_vec();
                        sessions.spawn(async move {
                            let _permit = permit;
                            let _ = session.until_closed(timeout(Duration::from_secs(15), async {
                                if let Some(reply) = dns.reply(&project, &query, false).await {
                                    while socket.writable().await.is_ok() {
                                        match session.deliver(|| socket.try_send_to(&reply, peer.into())) {
                                            Ok(Err(err)) if err.kind() == io::ErrorKind::WouldBlock => continue,
                                            _ => break,
                                        }
                                    }
                                }
                            })).await;
                        });
                    }
                }
            }
        }
    }
}

fn bind_metadata(address: SocketAddrV4) -> io::Result<std::net::TcpListener> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_ttl_v4(METADATA_TTL)?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::V4(address).into())?;
    socket.listen(128)?;
    Ok(socket.into())
}

#[cfg(test)]
mod tests;
