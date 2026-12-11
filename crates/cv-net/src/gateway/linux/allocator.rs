//! Allocate from all owned intervals before admitting a new fragmented-pool flow.
//! Once confirmed, mappings and reply validation remain entirely in the kernel.

use std::{
    collections::{BTreeSet, VecDeque},
    net::Ipv4Addr,
    ops::RangeInclusive,
    os::fd::OwnedFd,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use rustix::{
    event::{poll, PollFd, PollFlags, Timespec},
    net::{
        bind, netlink, netlink::SocketAddrNetlink, recvfrom, sendto, socket_with, sockopt,
        AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType,
    },
};

use cv_hostcmd::{args, HostCommand, Tool};

use super::{checked, kernel_error, OwnedMutexGuard, COMMAND_TIMEOUT};
use crate::{
    kernel::NetError,
    model::{GatewaySnapshot, NatSpace},
    nat::ranges,
};

pub(super) const SPACES: [NatSpace; 3] = [NatSpace::Tcp, NatSpace::Udp, NatSpace::IcmpEcho];

// The lower bits and the accompanying verdict flag are reserved only between
// the gateway's postrouting queue and its post-SNAT guard.
pub(super) const ALLOCATED: u32 = 0x10000;
pub(super) const ALLOCATION_MASK: u32 = 0x1ffff;

pub(super) fn needed(gateway: &GatewaySnapshot) -> bool {
    SPACES
        .iter()
        .any(|&space| ranges(space, &gateway.blocks).len() > 1)
}

pub(super) struct Allocator {
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    live: Arc<Mutex<bool>>,
}

struct LiveQueue {
    queue: Queue,
    live: Arc<Mutex<bool>>,
}

impl Drop for LiveQueue {
    fn drop(&mut self) {
        // Serialize queue teardown with the transaction that opens transit.
        *self.live.lock().unwrap_or_else(|error| error.into_inner()) = false;
    }
}

impl Allocator {
    pub(super) fn start(
        gateway: GatewaySnapshot,
        zone: u16,
        path_writer: Arc<OwnedMutexGuard<()>>,
    ) -> Result<Self, NetError> {
        let live = Arc::new(Mutex::new(true));
        let queue = LiveQueue {
            queue: Queue::bind(zone)?,
            live: live.clone(),
        };
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let worker = thread::Builder::new()
            .name(format!("nat-allocation-{zone}"))
            .spawn(move || {
                let _path_writer = path_writer;
                let mut queue = queue;
                let queue = &mut queue.queue;
                while !stopping.load(Ordering::Relaxed) {
                    let packet = match queue.next_packet() {
                        Ok(Some(packet)) => packet,
                        Ok(None) => continue,
                        Err(_) => return,
                    };
                    let mark = classify(&gateway, zone, &packet.payload)
                        .ok()
                        .flatten()
                        .map(|identifier| {
                            (packet.mark & !ALLOCATION_MASK) | ALLOCATED | u32::from(identifier)
                        });
                    if stopping.load(Ordering::Relaxed) || queue.verdict(packet.id, mark).is_err() {
                        return;
                    }
                }
            })
            .map_err(kernel_error)?;
        Ok(Self {
            stop,
            worker: Some(worker),
            live,
        })
    }

    pub(super) fn with_live_queue<T>(
        &self,
        work: impl FnOnce() -> Result<T, NetError>,
    ) -> Result<T, NetError> {
        let live = self.live.lock().map_err(kernel_error)?;
        if !*live || self.stop.load(Ordering::Relaxed) {
            return Err(kernel_error(
                "NAT allocator stopped before transit gate release",
            ));
        }
        work()
    }

    pub(super) fn running(&self) -> bool {
        self.worker
            .as_ref()
            .is_some_and(|worker| !worker.is_finished())
    }

    pub(super) fn shutdown(&mut self) -> Result<(), NetError> {
        // The worker can already be in a bounded conntrack query or waiting
        // for a verdict ACK.
        self.shutdown_with_timeout(Duration::from_secs(8))
    }

    fn shutdown_with_timeout(&mut self, wait: Duration) -> Result<(), NetError> {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = &self.worker {
            let deadline = Instant::now() + wait;
            while !worker.is_finished() {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(NetError::AllocatorShutdownTimeout);
                }
                thread::sleep(remaining.min(Duration::from_millis(10)));
            }
        }
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| kernel_error("NAT allocator worker panicked"))?;
        }
        Ok(())
    }
}

impl Drop for Allocator {
    fn drop(&mut self) {
        // Drop may run on an executor. The worker keeps ownership of the path
        // until its netlink socket is closed, even when explicit shutdown fails.
        self.stop.store(true, Ordering::Relaxed);
    }
}

#[derive(Debug, Eq, PartialEq)]
struct Tuple {
    space: NatSpace,
    remote: Ipv4Addr,
    remote_port: u16,
    original: u16,
}

fn classify(gateway: &GatewaySnapshot, zone: u16, payload: &[u8]) -> Result<Option<u16>, NetError> {
    let Some(tuple) = tuple(payload, gateway.transit) else {
        return Ok(None);
    };
    let spans = ranges(tuple.space, &gateway.blocks);
    if spans.len() < 2 {
        return Ok(None);
    }
    let protocol = match tuple.space {
        NatSpace::Tcp => "tcp",
        NatSpace::Udp => "udp",
        NatSpace::IcmpEcho => "icmp",
    };
    let output = HostCommand::new(Tool::Conntrack)
        .args(args![
            "-L",
            "-f",
            "ipv4",
            "-w",
            &zone.to_string(),
            "--orig-src",
            &gateway.transit.to_string(),
            "--orig-dst",
            &tuple.remote.to_string(),
            "-p",
            protocol,
        ])
        .output(COMMAND_TIMEOUT)
        .map_err(kernel_error)?;
    let output = checked(Tool::Conntrack, output)?;
    choose_identifier(&tuple, gateway.uplink, &spans, &output)
}

fn tuple(payload: &[u8], transit: Ipv4Addr) -> Option<Tuple> {
    let ip = payload.get(..20)?;
    let header = usize::from(ip[0] & 15) * 4;
    if ip[0] >> 4 != 4
        || header < 20
        || ip[12..16] != transit.octets()
        || u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff != 0
    {
        return None;
    }
    let transport = payload.get(header..header + 8)?;
    let port = |offset| u16::from_be_bytes([transport[offset], transport[offset + 1]]);
    let (space, remote_port, original) = match ip[9] {
        6 => (NatSpace::Tcp, port(2), port(0)),
        17 => (NatSpace::Udp, port(2), port(0)),
        1 if transport[..2] == [8, 0] => (NatSpace::IcmpEcho, 0, port(4)),
        _ => return None,
    };
    Some(Tuple {
        space,
        remote: Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]),
        remote_port,
        original,
    })
}

fn choose_identifier(
    tuple: &Tuple,
    uplink: Ipv4Addr,
    spans: &[RangeInclusive<u16>],
    dump: &[u8],
) -> Result<Option<u16>, NetError> {
    let mut occupied = BTreeSet::new();
    let uplink = uplink.to_string();
    for line in std::str::from_utf8(dump).map_err(kernel_error)?.lines() {
        let fields = || line.split_ascii_whitespace();
        let field = |prefix| fields().filter_map(move |word| word.strip_prefix(prefix));
        if field("dst=").nth(1) != Some(&uplink) {
            continue;
        }
        let (original, translated) = if tuple.space == NatSpace::IcmpEcho {
            let mut ids = field("id=");
            (port(ids.next())?, port(ids.next())?)
        } else {
            let mut ports = field("dport=");
            if port(ports.next())? != tuple.remote_port {
                continue;
            }
            (port(field("sport=").next())?, port(ports.next())?)
        };
        if original == tuple.original && spans.iter().any(|range| range.contains(&translated)) {
            return Ok(Some(translated));
        }
        occupied.insert(translated);
    }
    if !occupied.contains(&tuple.original)
        && spans.iter().any(|range| range.contains(&tuple.original))
    {
        return Ok(Some(tuple.original));
    }
    Ok(spans
        .iter()
        .cloned()
        .flatten()
        .find(|id| !occupied.contains(id)))
}

fn port(field: Option<&str>) -> Result<u16, NetError> {
    field
        .and_then(|word| word.parse().ok())
        .ok_or_else(|| kernel_error("invalid NAT conntrack tuple"))
}

const QUEUE: u16 = 3 << 8;
const PACKET: u16 = QUEUE;
const VERDICT: u16 = QUEUE | 1;
const CONFIG: u16 = QUEUE | 2;
const NLMSG_ERROR: u16 = 2;
const REQUEST_ACK: u16 = 1 | 4;
const KERNEL: SocketAddrNetlink = SocketAddrNetlink::new(0, 0);

struct Packet {
    id: u32,
    mark: u32,
    payload: Vec<u8>,
}

struct Queue {
    fd: OwnedFd,
    zone: u16,
    sequence: u32,
    pending: VecDeque<Packet>,
}

impl Queue {
    fn socket() -> Result<OwnedFd, NetError> {
        let fd = socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC,
            Some(netlink::NETFILTER),
        )
        .map_err(kernel_error)?;
        sockopt::set_socket_timeout(&fd, sockopt::Timeout::Send, Some(Duration::from_secs(1)))
            .map_err(kernel_error)?;
        Ok(fd)
    }

    fn bind(zone: u16) -> Result<Self, NetError> {
        let fd = Self::socket()?;
        bind(&fd, &KERNEL).map_err(kernel_error)?;
        let mut queue = Self {
            fd,
            zone,
            sequence: 0,
            pending: VecDeque::new(),
        };
        queue.request(
            CONFIG,
            &[
                (1, &[1, 0, 0, 0]),
                (2, &[0, 0, 0, 96, 2]),
                // Let GSO skb retain exclusive ownership of unconfirmed ct state.
                (4, &4u32.to_be_bytes()),
                (5, &4u32.to_be_bytes()),
            ],
        )?;
        Ok(queue)
    }

    fn verdict(&mut self, id: u32, mark: Option<u32>) -> Result<(), NetError> {
        let mut header = [0; 8];
        header[..4].copy_from_slice(&u32::from(mark.is_some()).to_be_bytes());
        header[4..].copy_from_slice(&id.to_be_bytes());
        if let Some(mark) = mark {
            self.request(VERDICT, &[(2, &header), (3, &mark.to_be_bytes())])
        } else {
            self.request(VERDICT, &[(2, &header)])
        }
    }

    fn request(&mut self, kind: u16, attributes: &[(u16, &[u8])]) -> Result<(), NetError> {
        self.sequence = self.sequence.wrapping_add(1);
        let data = message(kind, self.zone, self.sequence, attributes);
        if sendto(&self.fd, &data, SendFlags::empty(), &KERNEL).map_err(kernel_error)? != data.len()
        {
            return Err(kernel_error("incomplete NAT queue request"));
        }
        // Wait for reinjection/confirmation before allocating for the next
        // packet. Queue deliveries may be interleaved with the verdict ACK.
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if let Some((_, code)) = self.receive()?.filter(|(seq, _)| *seq == self.sequence) {
                return if code == 0 {
                    Ok(())
                } else {
                    Err(kernel_error(std::io::Error::from_raw_os_error(
                        code.saturating_neg(),
                    )))
                };
            }
        }
        Err(kernel_error("NAT queue acknowledgement timed out"))
    }

    fn next_packet(&mut self) -> Result<Option<Packet>, NetError> {
        if self.pending.is_empty() {
            self.receive()?;
        }
        Ok(self.pending.pop_front())
    }

    fn receive(&mut self) -> Result<Option<(u32, i32)>, NetError> {
        let mut fds = [PollFd::new(&self.fd, PollFlags::IN)];
        let timeout = Timespec {
            tv_sec: 0,
            tv_nsec: 100_000_000,
        };
        if poll(&mut fds, Some(&timeout)).map_err(kernel_error)? == 0 {
            return Ok(None);
        }
        let mut buffer = [0; 8192];
        let (_, size, peer) = match recvfrom(
            &self.fd,
            &mut buffer[..],
            RecvFlags::TRUNC | RecvFlags::DONTWAIT,
        ) {
            Ok(received) => received,
            Err(rustix::io::Errno::AGAIN) => return Ok(None),
            Err(error) => return Err(kernel_error(error)),
        };
        if peer.and_then(|peer| SocketAddrNetlink::try_from(peer).ok()) != Some(KERNEL) {
            return Err(kernel_error("unexpected NAT queue sender"));
        }
        let data = buffer
            .get(..size)
            .ok_or_else(|| kernel_error("truncated NAT queue message"))?;
        let mut ack = None;
        for (header, payload) in frames(data, 16) {
            let message_type = u16::from_ne_bytes(header[4..6].try_into().expect("netlink header"));
            let sequence = u32::from_ne_bytes(header[8..12].try_into().expect("netlink header"));
            match message_type {
                NLMSG_ERROR => {
                    if let Some(code) = payload.get(..4) {
                        ack = Some((
                            sequence,
                            i32::from_ne_bytes(code.try_into().expect("errno")),
                        ));
                    }
                }
                PACKET => {
                    if let Some(packet) = decode_packet(payload, self.zone) {
                        self.pending.push_back(packet);
                    }
                }
                _ => {}
            }
        }
        Ok(ack)
    }
}

fn message(kind: u16, zone: u16, sequence: u32, attributes: &[(u16, &[u8])]) -> Vec<u8> {
    let mut data = vec![0; 16];
    data[4..6].copy_from_slice(&kind.to_ne_bytes());
    data[6..8].copy_from_slice(&REQUEST_ACK.to_ne_bytes());
    data[8..12].copy_from_slice(&sequence.to_ne_bytes());
    data.extend_from_slice(&[0, 0]);
    data.extend_from_slice(&zone.to_be_bytes());
    for &(kind, value) in attributes {
        let size = u16::try_from(value.len() + 4).expect("fixed queue attribute");
        data.extend_from_slice(&size.to_ne_bytes());
        data.extend_from_slice(&kind.to_ne_bytes());
        data.extend_from_slice(value);
        data.resize(data.len().next_multiple_of(4), 0);
    }
    let size = u32::try_from(data.len()).expect("fixed queue request");
    data[..4].copy_from_slice(&size.to_ne_bytes());
    data
}

fn frames(mut bytes: &[u8], header: usize) -> impl Iterator<Item = (&[u8], &[u8])> {
    std::iter::from_fn(move || {
        let size = if header == 16 {
            u32::from_ne_bytes(bytes.get(..4)?.try_into().ok()?) as usize
        } else {
            usize::from(u16::from_ne_bytes(bytes.get(..2)?.try_into().ok()?))
        };
        let frame = bytes.get(..size)?;
        let (prefix, payload) = frame.split_at_checked(header)?;
        bytes = bytes.get(size.next_multiple_of(4)..).unwrap_or_default();
        Some((prefix, payload))
    })
}

fn decode_packet(bytes: &[u8], zone: u16) -> Option<Packet> {
    if bytes.get(..2)? != [2, 0] || bytes.get(2..4)? != zone.to_be_bytes() {
        return None;
    }
    let mut id = None;
    let mut mark = 0;
    let mut payload = Vec::new();
    for (header, value) in frames(&bytes[4..], 4) {
        match u16::from_ne_bytes(header[2..4].try_into().ok()?) & 0x3fff {
            1 => id = Some(u32::from_be_bytes(value.get(..4)?.try_into().ok()?)),
            3 => mark = u32::from_be_bytes(value.try_into().ok()?),
            10 => payload = value.to_vec(),
            _ => {}
        }
    }
    Some(Packet {
        id: id?,
        mark,
        payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netfilter_socket_bounds_send_wait() {
        let socket = Queue::socket().unwrap();
        assert_eq!(
            sockopt::socket_timeout(&socket, sockopt::Timeout::Send).unwrap(),
            Some(Duration::from_secs(1))
        );
    }

    #[test]
    fn shutdown_times_out_and_the_worker_retains_path_ownership() {
        use std::sync::mpsc;
        use tokio::sync::Mutex;

        let path = Arc::new(Mutex::new(()));
        let writer = Arc::new(path.clone().try_lock_owned().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let (release, released) = mpsc::channel::<()>();
        let worker = thread::spawn(move || {
            let _writer = writer;
            released.recv().unwrap();
        });
        let mut allocator = Allocator {
            stop: stop.clone(),
            worker: Some(worker),
            live: Arc::new(std::sync::Mutex::new(true)),
        };
        assert!(matches!(
            allocator.shutdown_with_timeout(Duration::from_millis(10)),
            Err(NetError::AllocatorShutdownTimeout)
        ));
        assert!(stop.load(Ordering::Relaxed));
        assert!(path.clone().try_lock_owned().is_err());
        release.send(()).unwrap();
        allocator.shutdown().unwrap();
        assert!(path.try_lock_owned().is_ok());
    }

    #[test]
    fn skips_full_ranges_and_reuses_existing_bindings() {
        let uplink = Ipv4Addr::new(192, 0, 2, 1);
        let mut tuple = Tuple {
            space: NatSpace::Udp,
            remote: Ipv4Addr::new(198, 51, 100, 2),
            remote_port: 4444,
            original: 9000,
        };
        let spans = [1024..=2047, 3072..=4095];
        let dump: String = (1024..=2047).chain(3072..4095).map(|id| format!(
            "udp 17 100 src=100.64.0.2 dst=198.51.100.2 sport={id} dport=4444 src=198.51.100.2 dst={uplink} sport=4444 dport={id}\n"
        )).collect();
        assert_eq!(
            choose_identifier(&tuple, uplink, &spans, dump.as_bytes()).unwrap(),
            Some(4095)
        );
        tuple.original = 1024;
        assert_eq!(
            choose_identifier(&tuple, uplink, &spans, dump.as_bytes()).unwrap(),
            Some(1024)
        );
        let full = dump + "udp 17 100 src=100.64.0.2 dst=198.51.100.2 sport=4095 dport=4444 src=198.51.100.2 dst=192.0.2.1 sport=4444 dport=4095\n";
        tuple.original = 9000;
        assert_eq!(
            choose_identifier(&tuple, uplink, &spans, full.as_bytes()).unwrap(),
            None
        );
    }
}
