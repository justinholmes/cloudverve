//! Attachment-bound DNS forwarding and per-project caching.

use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, SocketAddrV4},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpSocket, UdpSocket},
    time::timeout,
};

use crate::metadata::lock;

mod wire;
use wire::{Answer, Query, SERVFAIL};

const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_CACHE_ENTRIES: usize = 1024;

#[async_trait]
pub trait DnsUpstream: Send + Sync {
    async fn exchange(&self, project: &str, query: &[u8], tcp: bool) -> io::Result<Vec<u8>>;
}

/// Create upstream sockets from the infrastructure network namespace. The
/// configured source must be assigned to the infrastructure egress path.
pub struct InfrastructureDns {
    pub source: Ipv4Addr,
    pub resolvers: Vec<SocketAddrV4>,
}

#[async_trait]
impl DnsUpstream for InfrastructureDns {
    async fn exchange(&self, _project: &str, query: &[u8], tcp: bool) -> io::Result<Vec<u8>> {
        if self.source.is_unspecified() {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        let source = SocketAddrV4::new(self.source, 0);
        for upstream in &self.resolvers {
            let result = timeout(UPSTREAM_TIMEOUT, async {
                if tcp {
                    let socket = TcpSocket::new_v4()?;
                    socket.bind(source.into())?;
                    let mut stream = socket.connect((*upstream).into()).await?;
                    write_frame(&mut stream, query).await?;
                    read_frame(&mut stream).await
                } else {
                    let socket = UdpSocket::bind(source).await?;
                    socket.connect(upstream).await?;
                    socket.send(query).await?;
                    let mut response = vec![0; u16::MAX as usize];
                    let len = socket.recv(&mut response).await?;
                    response.truncate(len);
                    Ok(response)
                }
            })
            .await;
            if let Ok(Ok(response)) = result {
                return Ok(response);
            }
        }
        Err(io::ErrorKind::TimedOut.into())
    }
}

type CacheKey = (String, Vec<u8>);

struct CachedAnswer {
    answer: Answer,
    stored: Instant,
}

pub struct Dns {
    upstream: Arc<dyn DnsUpstream>,
    cache: Mutex<HashMap<CacheKey, CachedAnswer>>,
}

impl Dns {
    pub fn new(upstream: Arc<dyn DnsUpstream>) -> Self {
        Self {
            upstream,
            cache: Mutex::default(),
        }
    }

    pub(crate) async fn reply(&self, project: &str, wire: &[u8], tcp: bool) -> Option<Vec<u8>> {
        let query = Query::parse(wire)?;
        let mut forwarded = query.wire.to_vec();
        forwarded[..2].fill(0);
        let key = (!query.edns).then(|| (project.to_owned(), forwarded.clone()));
        let cached = key.as_ref().and_then(|key| self.cached(key));
        let (mut reply, code) = match cached {
            Some(hit) => hit,
            None => {
                let mut id = [0; 2];
                if aws_lc_rs::rand::fill(&mut id).is_err() {
                    return Some(query.reply(SERVFAIL, false));
                }
                forwarded[..2].copy_from_slice(&id);
                let Some(answer) = self
                    .exchange(project, &query, &forwarded, u16::from_be_bytes(id), tcp)
                    .await
                else {
                    return Some(query.reply(SERVFAIL, false));
                };
                let reply = (answer.wire.clone(), answer.code);
                if let Some(key) = key {
                    self.cache_answer(key, answer);
                }
                reply
            }
        };
        if !tcp && reply.len() > query.udp_limit {
            return Some(query.reply(code, true));
        }
        reply[..2].copy_from_slice(&query.id.to_be_bytes());
        Some(reply)
    }

    async fn exchange(
        &self,
        project: &str,
        query: &Query<'_>,
        wire: &[u8],
        id: u16,
        tcp: bool,
    ) -> Option<Answer> {
        let exchange = |tcp| async move {
            let response = self.upstream.exchange(project, wire, tcp).await.ok()?;
            Answer::parse(response, query, id)
        };
        let response = exchange(tcp).await?;
        if response.truncated && !tcp {
            return exchange(true).await.or(Some(response));
        }
        Some(response)
    }

    fn cached(&self, key: &CacheKey) -> Option<(Vec<u8>, u16)> {
        let mut cache = lock(&self.cache);
        let entry = cache.get(key)?;
        let age = entry.stored.elapsed().as_secs();
        if age >= u64::from(entry.answer.ttl) {
            cache.remove(key);
            return None;
        }
        let mut wire = entry.answer.wire.clone();
        for offset in &entry.answer.ttl_offsets {
            let ttl =
                u32::from_be_bytes(wire[offset.clone()].try_into().expect("validated DNS TTL"));
            wire[offset.clone()].copy_from_slice(&(ttl - age as u32).to_be_bytes());
        }
        Some((wire, entry.answer.code))
    }

    fn cache_answer(&self, key: CacheKey, answer: Answer) {
        if answer.ttl == 0 {
            return;
        }
        let mut cache = lock(&self.cache);
        if cache.len() >= MAX_CACHE_ENTRIES {
            cache.retain(|_, entry| entry.stored.elapsed().as_secs() < u64::from(entry.answer.ttl));
            if cache.len() >= MAX_CACHE_ENTRIES {
                return;
            }
        }
        cache.insert(
            key,
            CachedAnswer {
                answer,
                stored: Instant::now(),
            },
        );
    }
}

pub(crate) async fn read_frame(io: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let len = io.read_u16().await?;
    let mut message = vec![0; usize::from(len)];
    io.read_exact(&mut message).await?;
    Ok(message)
}

pub(crate) async fn write_frame(io: &mut (impl AsyncWrite + Unpin), wire: &[u8]) -> io::Result<()> {
    let len = u16::try_from(wire.len()).map_err(|_| io::ErrorKind::InvalidData)?;
    io.write_u16(len).await?;
    io.write_all(wire).await
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;
    use wire::word;

    fn query(id: u16, name: &str) -> Vec<u8> {
        let mut wire = id.to_be_bytes().to_vec();
        wire.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        for label in name.trim_end_matches('.').split('.') {
            wire.push(label.len() as u8);
            wire.extend_from_slice(label.as_bytes());
        }
        wire.extend_from_slice(&[0, 0, 1, 0, 1]);
        wire
    }

    fn answer(query: &[u8], ip: Ipv4Addr) -> Vec<u8> {
        let mut response = Query::parse(query).unwrap().reply(0, false);
        response[7] = 1;
        response.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        response.extend_from_slice(&ip.octets());
        response
    }

    fn rcode(wire: &[u8]) -> u16 {
        word(wire, 2).unwrap() & 15
    }

    struct FixtureUpstream(AtomicBool);

    #[async_trait]
    impl DnsUpstream for FixtureUpstream {
        async fn exchange(&self, project: &str, query: &[u8], tcp: bool) -> io::Result<Vec<u8>> {
            if self.0.load(Ordering::Relaxed) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Ok(answer(
                query,
                Ipv4Addr::new(192, 0, u8::from(tcp), if project == "one" { 1 } else { 2 }),
            ))
        }
    }

    #[tokio::test]
    async fn project_cache_and_upstream_failure() {
        let upstream = Arc::new(FixtureUpstream(AtomicBool::new(false)));
        let dns = Dns::new(upstream.clone());
        let question = query(99, "worker.example.");
        let first = dns.reply("one", &question, false).await.unwrap();
        let second = dns.reply("two", &question, true).await.unwrap();
        assert_ne!(first, second);
        assert_eq!(word(&first, 0), Some(99));
        upstream.0.store(true, Ordering::Relaxed);
        let cached = dns
            .reply("one", &query(100, "worker.example."), true)
            .await
            .unwrap();
        assert_eq!(word(&cached, 0), Some(100));
        assert_eq!(cached[cached.len() - 4..], first[first.len() - 4..]);
        let failed = dns.reply("three", &question, true).await.unwrap();
        assert_eq!(rcode(&failed), SERVFAIL);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "Controller: requires Linux TCP and UDP loopback sockets"]
    async fn dns_resolves_over_udp_and_tcp_with_project_cache_scope() {
        let tcp = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let std::net::SocketAddr::V4(address) = tcp.local_addr().unwrap() else {
            panic!("IPv4 listener required")
        };
        let udp = UdpSocket::bind(address).await.unwrap();
        let server = tokio::spawn(async move {
            let mut wire = [0; 512];
            let (len, peer) = udp.recv_from(&mut wire).await.unwrap();
            udp.send_to(&answer(&wire[..len], Ipv4Addr::new(192, 0, 2, 1)), peer)
                .await
                .unwrap();
            let (mut stream, _) = tcp.accept().await.unwrap();
            let wire = read_frame(&mut stream).await.unwrap();
            write_frame(&mut stream, &answer(&wire, Ipv4Addr::new(192, 0, 2, 2)))
                .await
                .unwrap();
        });
        let dns = Dns::new(Arc::new(InfrastructureDns {
            source: Ipv4Addr::LOCALHOST,
            resolvers: vec![address],
        }));
        let question = query(77, "worker.example.");
        let first = dns.reply("one", &question, false).await.unwrap();
        let second = dns.reply("two", &question, true).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
        assert_ne!(first, second);
        let cached = dns.reply("one", &question, true).await.unwrap();
        assert_eq!(cached[cached.len() - 4..], first[first.len() - 4..]);
        let failed = dns.reply("three", &question, true).await.unwrap();
        assert_eq!(rcode(&failed), SERVFAIL);
    }
}
