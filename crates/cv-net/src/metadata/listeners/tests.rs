use tokio::net::TcpSocket;

use super::*;
use crate::{
    dns::DnsUpstream,
    metadata::{
        tests::{fixture_delegation, guest},
        GuestPayload, GuestServices, LiveBinding,
    },
};

struct LocalTap(LiveBinding);

impl CheckedIngress for LocalTap {
    fn local_tap(
        &self,
        project: &str,
        _: GuestTransport,
        peer: SocketAddrV4,
        _: SocketAddrV4,
    ) -> Option<LiveBinding> {
        (project == self.0.project && *peer.ip() == self.0.ip).then(|| self.0.clone())
    }
}

struct FixtureResolver;

#[async_trait::async_trait]
impl DnsUpstream for FixtureResolver {
    async fn exchange(&self, _: &str, query: &[u8], _: bool) -> io::Result<Vec<u8>> {
        let mut response = query.to_vec();
        response[2] |= 0x80;
        response[3] |= 0x80;
        Ok(response)
    }
}

#[tokio::test]
#[ignore = "Controller: requires Linux TCP and UDP loopback sockets"]
async fn linux_guest_dns_withdrawal_closes_tcp_and_blocks_udp() {
    let (mut binding, snapshot) = guest();
    let mut snapshot = snapshot.as_ref().clone();
    snapshot.metadata_ip = Ipv4Addr::LOCALHOST;
    binding.ip = Ipv4Addr::new(127, 0, 0, 2);
    snapshot.nics[0].ip = binding.ip;
    let mut services = GuestServices::default();
    services
        .publish(binding.clone(), Arc::new(snapshot))
        .unwrap();
    let project = Project {
        id: binding.project.clone(),
        address: Ipv4Addr::LOCALHOST,
        namespace: Arc::new(File::open("/proc/self/ns/net").unwrap()),
        services: services.reader(),
        ingress: Arc::new(LocalTap(binding.clone())),
    };
    let tcp = TcpListener::bind((project.address, 0)).await.unwrap();
    let SocketAddr::V4(address) = tcp.local_addr().unwrap() else {
        panic!("IPv4 listener required")
    };
    let udp = UdpSocket::bind(address).await.unwrap();
    let dns = Arc::new(Dns::new(Arc::new(FixtureResolver)));
    let tcp_task = tokio::spawn({
        let project = project.clone();
        let dns = dns.clone();
        async move { project.serve_dns_tcp(tcp, &dns).await }
    });
    let udp_task = tokio::spawn(async move { project.serve_udp(udp, address, &dns).await });
    let tcp = TcpSocket::new_v4().unwrap();
    tcp.bind(SocketAddrV4::new(binding.ip, 0).into()).unwrap();
    let mut tcp = tcp.connect(address.into()).await.unwrap();
    let udp = UdpSocket::bind((binding.ip, 0)).await.unwrap();
    udp.connect(address).await.unwrap();
    let query = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x03www\x07example\0\0\x01\0\x01";
    let budget = Duration::from_secs(2);
    write_frame(&mut tcp, query).await.unwrap();
    let tcp_answer = timeout(budget, read_frame(&mut tcp))
        .await
        .unwrap()
        .unwrap();
    udp.send(query).await.unwrap();
    let mut read = [0; 512];
    let len = timeout(budget, udp.recv(&mut read)).await.unwrap().unwrap();
    assert_eq!(tcp_answer, read[..len]);
    services.withdraw(binding.attachment).unwrap();
    assert!(timeout(budget, read_frame(&mut tcp))
        .await
        .unwrap()
        .is_err());
    udp.send(query).await.unwrap();
    assert!(timeout(Duration::from_millis(200), udp.recv(&mut read))
        .await
        .is_err());
    tcp_task.abort();
    udp_task.abort();
}

struct PausedMint {
    started: tokio::sync::Notify,
    resume: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl crate::metadata::GuestIdentityClient for PausedMint {
    async fn mint(
        &self,
        _: &LiveBinding,
        _: &str,
        _: &crate::metadata::MintDelegation,
    ) -> Result<String, crate::kernel::NetError> {
        self.started.notify_one();
        self.resume.notified().await;
        Ok("must-not-be-replied".into())
    }
}

struct TwoTaps([LiveBinding; 2]);

impl CheckedIngress for TwoTaps {
    fn local_tap(
        &self,
        project: &str,
        _: GuestTransport,
        source: SocketAddrV4,
        _: SocketAddrV4,
    ) -> Option<LiveBinding> {
        self.0
            .iter()
            .find(|tap| tap.project == project && tap.ip == *source.ip())
            .cloned()
    }
}

async fn connect(source: Ipv4Addr, address: SocketAddrV4) -> tokio::net::TcpStream {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind(SocketAddrV4::new(source, 0).into()).unwrap();
    socket.connect(address.into()).await.unwrap()
}

async fn write_http(stream: &mut tokio::net::TcpStream, path: &str) {
    use tokio::io::AsyncWriteExt;
    stream.write_all(format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nMetadata-Request: true\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
}

#[tokio::test]
#[ignore = "Controller: requires Linux IPv4 TCP loopback sockets"]
async fn metadata_http_two_vms_exact_fields_ttl_and_withdrawal_race() {
    use tokio::io::AsyncReadExt;
    use uuid::Uuid;
    let (mut first, original) = guest();
    first.ip = Ipv4Addr::new(127, 0, 0, 2);
    let mut snapshot = original.as_ref().clone();
    snapshot.metadata_ip = Ipv4Addr::LOCALHOST;
    snapshot.nics[0].ip = first.ip;
    let mut second = first.clone();
    second.ip = Ipv4Addr::new(127, 0, 0, 3);
    second.attachment.id = Uuid::from_u128(3);
    second.tap_ifindex += 1;
    second.mac[5] = 3;
    let mut other = snapshot.clone();
    other.vm = "projects/sample-project/zones/zone-a/vms/second".into();
    other.instance_id = Uuid::from_u128(28);
    other.nics.truncate(1);
    other.nics[0].attachment = second.attachment;
    other.nics[0].ip = second.ip;
    other.nics[0].mac = second.mac;
    let mut services = GuestServices::default();
    services
        .publish_with_payload(
            first.clone(),
            Arc::new(snapshot.clone()),
            GuestPayload {
                delegation: Some(fixture_delegation()),
                ..GuestPayload::default()
            },
        )
        .unwrap();
    services
        .publish(second.clone(), Arc::new(other.clone()))
        .unwrap();
    let project = Project {
        id: first.project.clone(),
        address: Ipv4Addr::LOCALHOST,
        namespace: Arc::new(File::open("/proc/self/ns/net").unwrap()),
        services: services.reader(),
        ingress: Arc::new(TwoTaps([first.clone(), second.clone()])),
    };
    let listener = bind_metadata(SocketAddrV4::new(project.address, 0)).unwrap();
    assert_eq!(listener.ttl().unwrap(), 1);
    let listener = TcpListener::from_std(listener).unwrap();
    let SocketAddr::V4(address) = listener.local_addr().unwrap() else {
        panic!("IPv4 listener")
    };
    let ttl_probe = connect(first.ip, address).await;
    let (server_stream, _) = listener.accept().await.unwrap();
    assert_eq!(server_stream.ttl().unwrap(), 1);
    drop((ttl_probe, server_stream));
    let mint = Arc::new(PausedMint {
        started: tokio::sync::Notify::new(),
        resume: tokio::sync::Notify::new(),
    });
    let metadata = Arc::new(Metadata::new("127.0.0.1".parse().unwrap(), mint.clone()).unwrap());
    let server = tokio::spawn(async move { project.serve_metadata(listener, &metadata).await });
    let budget = Duration::from_secs(3);
    for (binding, snapshot) in [(&first, &snapshot), (&second, &other)] {
        let mut stream = connect(binding.ip, address).await;
        write_http(&mut stream, "/v1/instance").await;
        let mut response = String::new();
        timeout(budget, stream.read_to_string(&mut response))
            .await
            .unwrap()
            .unwrap();
        let (headers, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(headers.starts_with("HTTP/1.1 200") && headers.contains("cache-control: no-store"));
        let body: serde_json::Value = serde_json::from_str(body).unwrap();
        let nics = snapshot.nics.iter().map(|nic| serde_json::json!({
            "mac": nic.mac, "ip": nic.ip, "prefix_len": nic.prefix_len, "gateway": nic.gateway, "mtu": nic.mtu, "primary": nic.primary,
        })).collect::<Vec<_>>();
        assert_eq!(
            body,
            serde_json::json!({"vm": snapshot.vm, "instance_id": snapshot.instance_id, "zone": snapshot.zone, "nics": nics})
        );
    }
    let mut racing = connect(first.ip, address).await;
    write_http(&mut racing, "/v1/identity-token?audience=allowed").await;
    timeout(budget, mint.started.notified()).await.unwrap();
    services.withdraw(first.attachment).unwrap();
    mint.resume.notify_one();
    let mut response = Vec::new();
    timeout(budget, racing.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.is_empty());
    let mut unaffected = connect(second.ip, address).await;
    write_http(&mut unaffected, "/v1/instance").await;
    let mut response = String::new();
    timeout(budget, unaffected.read_to_string(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.contains(other.vm.as_str()));
    server.abort();
}
