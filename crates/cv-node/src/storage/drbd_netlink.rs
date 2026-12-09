//! DRBD 9 generic netlink, derived from the LINBIT kernel UAPI headers
//! drbd_genl.h, drbd_genl_api.h, drbd.h and genl_magic_{struct,func}.h.

use std::time::Duration;

use cv_storage_model::drbd::MAX_DRBD_PEER_SECRET_LEN;
use rustix::{
    fd::OwnedFd,
    io::Errno,
    net::{
        self,
        netlink::{SocketAddrNetlink, GENERIC},
        sockopt::{set_socket_timeout, Timeout},
        AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType,
    },
};
use tonic::Status;
use zeroize::Zeroizing;

use super::{before_mutation, expired, sync_deadline};

const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_NEWFAMILY: u8 = 1;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const CTRL_ATTR_VERSION: u16 = 3;
const CTRL_ATTR_HDRSIZE: u16 = 4;

const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NLM_F_CAPPED: u16 = 0x100;
const NLA_F_NESTED: u16 = 1 << 15;
const NLMSG_HDR_LEN: usize = 16;
const GENL_HDR_LEN: usize = 4;
const NLA_HDR_LEN: usize = 4;
const KERNEL: SocketAddrNetlink = SocketAddrNetlink::new(0, 0);

const DRBD_VERSION: u8 = 2;
const DRBD_HDR_LEN: usize = 8;
const NO_MINOR: u32 = u32::MAX; // Resource/connection scope.
const DRBD_GENL_F_SET_DEFAULTS: u32 = 1;
const DRBD_NLA_CFG_CONTEXT: u16 = 2;
const DRBD_NLA_NET_CONF: u16 = 5;
const CTX_RESOURCE_NAME: u16 = 2;
const CTX_PEER_NODE_ID: u16 = 6;
const SHARED_SECRET: u16 = 1;
const CRAM_HMAC_ALG: u16 = 2;
const WIRE_PROTOCOL: u16 = 6;
const TWO_PRIMARIES: u16 = 24;
const CONNECTION_NAME: u16 = 31;
const DRBD_PROT_C: u32 = 3;
#[derive(Clone, Copy)]
pub(super) enum PeerCommand {
    New = 44,
    Update = 29,
}

pub(super) struct Client {
    socket: OwnedFd,
    port: u32,
    family: u16,
    seq: u32,
}

#[allow(clippy::result_large_err)]
impl Client {
    pub(super) fn open() -> Result<Self, Status> {
        before_mutation()?;
        let socket = net::socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC,
            Some(GENERIC),
        )
        .map_err(socket_error)?;
        net::bind(&socket, &KERNEL).map_err(socket_error)?;
        let port = SocketAddrNetlink::try_from(net::getsockname(&socket).map_err(socket_error)?)
            .map_err(socket_error)?
            .pid();
        let mut client = Self {
            socket,
            port,
            family: 0,
            seq: 0,
        };
        let mut request = Message::new(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, 2, client.next_seq());
        request.string(CTRL_ATTR_FAMILY_NAME, b"drbd");
        client.family = client.exchange(request, GENL_ID_CTRL, family_id)?;
        Ok(client)
    }

    pub(super) fn configure_peer(
        &mut self,
        operation: PeerCommand,
        resource: &str,
        peer_id: u8,
        name: Option<&str>,
        secret: &[u8],
    ) -> Result<(), Status> {
        if secret.is_empty() || secret.len() > MAX_DRBD_PEER_SECRET_LEN || secret.contains(&0) {
            return Err(Status::invalid_argument(
                "invalid DRBD peer credential length",
            ));
        }
        // Build directly into one preallocated, zeroizing buffer. No temporary
        // strings or reallocations can leave a copy of the credential behind.
        let request = peer_request(
            self.family,
            self.next_seq(),
            operation,
            resource,
            peer_id,
            name,
            secret,
        );
        self.exchange(request, self.family, |reply| drbd_result(reply, operation))
    }

    fn next_seq(&mut self) -> u32 {
        self.seq += 1;
        self.seq
    }

    fn exchange<T>(
        &self,
        request: Message,
        family: u16,
        decode: impl FnOnce(&[u8]) -> Result<T, Status>,
    ) -> Result<T, Status> {
        let request = request.finish();
        let header: [u8; NLMSG_HDR_LEN] = request[..NLMSG_HDR_LEN].try_into().unwrap();
        self.set_timeout(Timeout::Send)?;
        if net::sendto(&self.socket, &request, SendFlags::empty(), &KERNEL).map_err(socket_error)?
            != request.len()
        {
            return Err(invalid_reply());
        }
        drop(request);

        // NLMSG_ERROR can echo the request. Discard all reply text and wipe
        // the full receive buffer, including padding and any echoed secret.
        let mut reply = Zeroizing::new(vec![0; 64 * 1024]);
        let len = self.receive(&mut reply)?;
        let result = decode(family_payload(&reply[..len], self.seq, self.port, family)?)?;
        if u16::from_ne_bytes(header[6..8].try_into().unwrap()) & NLM_F_ACK != 0 {
            // The DRBD handler sends its result before netlink sends the ACK.
            let len = self.receive(&mut reply)?;
            validate_ack(&reply[..len], self.seq, self.port, &header)?;
        }
        Ok(result)
    }

    fn receive(&self, reply: &mut [u8]) -> Result<usize, Status> {
        self.set_timeout(Timeout::Recv)?;
        let (_, len, source) =
            net::recvfrom(&self.socket, &mut *reply, RecvFlags::TRUNC).map_err(socket_error)?;
        before_mutation()?;
        if source.and_then(|addr| SocketAddrNetlink::try_from(addr).ok()) != Some(KERNEL)
            || len > reply.len()
        {
            return Err(invalid_reply());
        }
        Ok(len)
    }

    fn set_timeout(&self, direction: Timeout) -> Result<(), Status> {
        let budget = match sync_deadline() {
            Some(deadline) => deadline
                .checked_duration_since(std::time::Instant::now())
                .filter(|duration| !duration.is_zero())
                .ok_or_else(expired)?,
            None => Duration::from_secs(120),
        };
        set_socket_timeout(&self.socket, direction, Some(budget)).map_err(socket_error)?;
        before_mutation()
    }
}

fn peer_request(
    family: u16,
    seq: u32,
    operation: PeerCommand,
    resource: &str,
    peer_id: u8,
    name: Option<&str>,
    secret: &[u8],
) -> Message {
    let mut request = Message::new(family, operation as u8, DRBD_VERSION, seq);
    request.bytes[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    request.bytes.extend(NO_MINOR.to_ne_bytes());
    request.bytes.extend(DRBD_GENL_F_SET_DEFAULTS.to_ne_bytes());
    request.nested(DRBD_NLA_CFG_CONTEXT, |request| {
        request.string(CTX_RESOURCE_NAME, resource.as_bytes());
        request.attr(CTX_PEER_NODE_ID, &u32::from(peer_id).to_ne_bytes());
    });
    request.nested(DRBD_NLA_NET_CONF, |request| {
        request.string(CRAM_HMAC_ALG, b"sha256");
        request.attr(WIRE_PROTOCOL, &DRBD_PROT_C.to_ne_bytes());
        request.attr(TWO_PRIMARIES, &[0]);
        if let Some(name) = name {
            request.string(CONNECTION_NAME, name.as_bytes());
        }
        request.string(SHARED_SECRET, secret);
    });
    request
}

struct Message {
    bytes: Zeroizing<Vec<u8>>,
}

impl Message {
    fn new(family: u16, command: u8, version: u8, seq: u32) -> Self {
        let mut bytes = Zeroizing::new(Vec::with_capacity(512));
        bytes.extend([0; 4]);
        bytes.extend(family.to_ne_bytes());
        // DRBD replies with a result in its own header. A generic ACK alone
        // would not establish that the peer options were accepted.
        bytes.extend(NLM_F_REQUEST.to_ne_bytes());
        bytes.extend(seq.to_ne_bytes());
        bytes.extend([0; 4]); // Kernel destination.
        bytes.extend([command, version, 0, 0]);
        Self { bytes }
    }

    fn attr(&mut self, kind: u16, payload: &[u8]) {
        self.attribute(kind, |bytes| bytes.extend_from_slice(payload));
    }

    fn string(&mut self, kind: u16, payload: &[u8]) {
        self.attribute(kind, |bytes| {
            bytes.extend_from_slice(payload);
            bytes.push(0);
        });
    }

    fn nested(&mut self, kind: u16, attrs: impl FnOnce(&mut Self)) {
        let start = self.start_attr(kind | NLA_F_NESTED);
        attrs(self);
        self.end_attr(start);
    }

    fn attribute(&mut self, kind: u16, payload: impl FnOnce(&mut Vec<u8>)) {
        let start = self.start_attr(kind);
        payload(&mut self.bytes);
        self.end_attr(start);
    }

    fn start_attr(&mut self, kind: u16) -> usize {
        let start = self.bytes.len();
        self.bytes.extend([0; 2]);
        self.bytes.extend(kind.to_ne_bytes());
        start
    }

    fn end_attr(&mut self, start: usize) {
        let len = self.bytes.len() - start;
        self.bytes[start..start + 2].copy_from_slice(&(len as u16).to_ne_bytes());
        self.bytes.resize(start + len.next_multiple_of(4), 0);
    }

    fn finish(mut self) -> Zeroizing<Vec<u8>> {
        let len = self.bytes.len() as u32;
        self.bytes[..4].copy_from_slice(&len.to_ne_bytes());
        self.bytes
    }
}

fn invalid_reply() -> Status {
    Status::unavailable("invalid DRBD generic netlink reply")
}

fn socket_error(error: Errno) -> Status {
    match error {
        Errno::PERM | Errno::ACCESS => {
            Status::permission_denied("DRBD generic netlink access denied")
        }
        Errno::NOENT | Errno::OPNOTSUPP | Errno::PROTONOSUPPORT => {
            Status::failed_precondition("DRBD generic netlink operation is unavailable")
        }
        Errno::AGAIN | Errno::TIMEDOUT => expired(),
        _ => Status::unavailable("DRBD generic netlink I/O failed"),
    }
}

#[allow(clippy::result_large_err)]
fn reply_payload(reply: &[u8], seq: u32, port: u32) -> Result<(u16, u16, &[u8]), Status> {
    let header = reply.get(..NLMSG_HDR_LEN).ok_or_else(invalid_reply)?;
    let len = u32::from_ne_bytes(header[..4].try_into().unwrap()) as usize;
    let kind = u16::from_ne_bytes(header[4..6].try_into().unwrap());
    let flags = u16::from_ne_bytes(header[6..8].try_into().unwrap());
    if seq.to_ne_bytes() != header[8..12]
        || port.to_ne_bytes() != header[12..16]
        || len.checked_next_multiple_of(4) != Some(reply.len())
    {
        return Err(invalid_reply());
    }
    let payload = reply.get(NLMSG_HDR_LEN..len).ok_or_else(invalid_reply)?;
    Ok((kind, flags, payload))
}

#[allow(clippy::result_large_err)]
fn family_payload(reply: &[u8], seq: u32, port: u32, family: u16) -> Result<&[u8], Status> {
    let (kind, flags, payload) = reply_payload(reply, seq, port)?;
    if kind == NLMSG_ERROR && matches!(flags, 0 | NLM_F_CAPPED) {
        netlink_error_code(payload)?;
        // A standalone ACK does not establish that DRBD accepted the change.
        return Err(invalid_reply());
    }
    if kind != family || flags != 0 || payload.len() < GENL_HDR_LEN {
        return Err(invalid_reply());
    }
    Ok(payload)
}

#[allow(clippy::result_large_err)]
fn netlink_error_code(payload: &[u8]) -> Result<(), Status> {
    let code = payload
        .get(..4)
        .map(|code| i32::from_ne_bytes(code.try_into().unwrap()))
        .ok_or_else(invalid_reply)?;
    match code {
        0 => Ok(()),
        code => Err(match code.checked_neg().filter(|errno| *errno > 0) {
            Some(errno) => socket_error(Errno::from_raw_os_error(errno)),
            None => invalid_reply(),
        }),
    }
}

#[allow(clippy::result_large_err)]
fn validate_ack(
    reply: &[u8],
    seq: u32,
    port: u32,
    request: &[u8; NLMSG_HDR_LEN],
) -> Result<(), Status> {
    let (kind, flags, payload) = reply_payload(reply, seq, port)?;
    if kind != NLMSG_ERROR
        || !matches!(flags, 0 | NLM_F_CAPPED)
        || payload.get(4..4 + NLMSG_HDR_LEN) != Some(request.as_slice())
    {
        return Err(invalid_reply());
    }
    netlink_error_code(payload)?;
    if flags != NLM_F_CAPPED || payload.len() != 4 + NLMSG_HDR_LEN {
        return Err(invalid_reply());
    }
    Ok(())
}

#[allow(clippy::result_large_err)]
fn family_id(reply: &[u8]) -> Result<u16, Status> {
    if reply.first() != Some(&CTRL_CMD_NEWFAMILY) {
        return Err(invalid_reply());
    }
    let mut attrs = reply.get(GENL_HDR_LEN..).ok_or_else(invalid_reply)?;
    let mut id = None;
    let mut name = None;
    let mut version = None;
    let mut header = None;
    while !attrs.is_empty() {
        let prefix = attrs.get(..NLA_HDR_LEN).ok_or_else(invalid_reply)?;
        let len = usize::from(u16::from_ne_bytes(prefix[..2].try_into().unwrap()));
        let kind = u16::from_ne_bytes(prefix[2..].try_into().unwrap());
        let data = attrs.get(NLA_HDR_LEN..len).ok_or_else(invalid_reply)?;
        match kind {
            CTRL_ATTR_FAMILY_ID => id = data.try_into().ok().map(u16::from_ne_bytes),
            CTRL_ATTR_FAMILY_NAME => name = Some(data),
            CTRL_ATTR_VERSION => version = data.try_into().ok().map(u32::from_ne_bytes),
            CTRL_ATTR_HDRSIZE => header = data.try_into().ok().map(u32::from_ne_bytes),
            _ => {}
        }
        attrs = attrs
            .get(len.next_multiple_of(4)..)
            .ok_or_else(invalid_reply)?;
    }
    if name != Some(b"drbd\0")
        || version != Some(u32::from(DRBD_VERSION))
        || header != Some(DRBD_HDR_LEN as u32)
    {
        return Err(Status::failed_precondition(
            "unsupported DRBD generic netlink ABI",
        ));
    }
    id.filter(|id| *id > GENL_ID_CTRL).ok_or_else(invalid_reply)
}

#[allow(clippy::result_large_err)]
fn drbd_result(reply: &[u8], operation: PeerCommand) -> Result<(), Status> {
    let header = reply
        .get(GENL_HDR_LEN..GENL_HDR_LEN + DRBD_HDR_LEN)
        .ok_or_else(invalid_reply)?;
    if reply[..GENL_HDR_LEN] != [operation as u8, DRBD_VERSION, 0, 0]
        || header[..4] != NO_MINOR.to_ne_bytes()
    {
        return Err(invalid_reply());
    }
    match i32::from_ne_bytes(header[4..].try_into().unwrap()) {
        101 => Ok(()), // NO_ERROR
        120 | 121 => Err(Status::failed_precondition(
            "DRBD could not configure peer authentication",
        )),
        152 => Err(Status::permission_denied(
            "DRBD rejected peer configuration permission",
        )),
        158 => Err(Status::failed_precondition("DRBD resource is missing")),
        162 | 171 => Err(Status::failed_precondition(
            "DRBD rejected the peer configuration request",
        )),
        122 => Err(Status::resource_exhausted(
            "DRBD could not allocate peer configuration",
        )),
        code => Err(Status::failed_precondition(format!(
            "DRBD rejected peer configuration (code {code})"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tonic::Code;

    const TEST_PORT: u32 = 4321;

    fn reply_message(kind: u16, flags: u16, command: u8, version: u8, seq: u32) -> Message {
        let mut reply = Message::new(kind, command, version, seq);
        reply.bytes[6..8].copy_from_slice(&flags.to_ne_bytes());
        reply.bytes[12..16].copy_from_slice(&TEST_PORT.to_ne_bytes());
        reply
    }

    #[test]
    #[cfg(target_endian = "little")]
    fn authenticated_peer_request_matches_uapi_bytes() {
        let request = peer_request(
            0x34,
            7,
            PeerCommand::Update,
            "cv-test",
            2,
            Some("peer-b"),
            b"s3cret",
        )
        .finish();
        let golden = [
            108, 0, 0, 0, 0x34, 0, 5, 0, 7, 0, 0, 0, 0, 0, 0, 0, // netlink header
            29, 2, 0, 0, // CHG_NET_OPTS, DRBD family version 2
            255, 255, 255, 255, 1, 0, 0, 0, // no minor, set defaults
            24, 0, 2, 0x80, // nested CFG_CONTEXT
            12, 0, 2, 0, b'c', b'v', b'-', b't', b'e', b's', b't', 0, // resource
            8, 0, 6, 0, 2, 0, 0, 0, // peer node ID
            56, 0, 5, 0x80, // nested NET_CONF
            11, 0, 2, 0, b's', b'h', b'a', b'2', b'5', b'6', 0, 0, // CRAM HMAC
            8, 0, 6, 0, 3, 0, 0, 0, // protocol C
            5, 0, 24, 0, 0, 0, 0, 0, // allow-two-primaries=no (u8)
            11, 0, 31, 0, b'p', b'e', b'e', b'r', b'-', b'b', 0, 0, // peer name
            11, 0, 1, 0, b's', b'3', b'c', b'r', b'e', b't', 0, 0, // secret and padding
        ];
        assert_eq!(request.as_slice(), golden);

        let new = peer_request(
            0x34,
            7,
            PeerCommand::New,
            "cv-test",
            2,
            Some("peer-b"),
            b"s3cret",
        )
        .finish();
        assert_eq!(new[NLMSG_HDR_LEN], 44);
        assert_eq!(new[NLMSG_HDR_LEN + 1..], golden[NLMSG_HDR_LEN + 1..]);
    }

    #[test]
    fn resolves_family_id_and_checks_abi() {
        let mut reply = reply_message(GENL_ID_CTRL, 0, CTRL_CMD_NEWFAMILY, 2, 1);
        reply.string(CTRL_ATTR_FAMILY_NAME, b"drbd");
        reply.attr(CTRL_ATTR_FAMILY_ID, &0x34u16.to_ne_bytes());
        reply.attr(CTRL_ATTR_HDRSIZE, &8u32.to_ne_bytes());
        reply.attr(CTRL_ATTR_VERSION, &2u32.to_ne_bytes());
        let mut bytes = reply.finish();
        assert_eq!(
            family_id(family_payload(&bytes, 1, TEST_PORT, GENL_ID_CTRL).unwrap()).unwrap(),
            0x34
        );
        let version = bytes.len() - 4;
        bytes[version..].copy_from_slice(&1u32.to_ne_bytes());
        let status =
            family_id(family_payload(&bytes, 1, TEST_PORT, GENL_ID_CTRL).unwrap()).unwrap_err();
        assert_eq!(status.code(), Code::FailedPrecondition);
    }

    #[test]
    fn maps_drbd_and_netlink_errors_without_reply_text() {
        let family = 0x34;
        let seq = 3;
        for (code, expected) in [
            (101i32, Code::Ok),
            (120, Code::FailedPrecondition),
            (121, Code::FailedPrecondition),
            (122, Code::ResourceExhausted),
            (152, Code::PermissionDenied),
            (158, Code::FailedPrecondition),
            (171, Code::FailedPrecondition),
            (999, Code::FailedPrecondition),
        ] {
            let mut reply = reply_message(family, 0, 29, 2, seq);
            reply.bytes.extend(NO_MINOR.to_ne_bytes());
            reply.bytes.extend(code.to_ne_bytes());
            reply.attr(1, b"do-not-report-this\0");
            let reply = reply.finish();
            let result = drbd_result(
                family_payload(&reply, seq, TEST_PORT, family).unwrap(),
                PeerCommand::Update,
            );
            if expected == Code::Ok {
                result.unwrap();
            } else {
                let error = result.unwrap_err();
                assert_eq!(error.code(), expected);
                assert!(!error.message().contains("do-not-report-this"));
            }
        }

        for (code, expected) in [
            (-Errno::PERM.raw_os_error(), Code::PermissionDenied),
            (-Errno::NOENT.raw_os_error(), Code::FailedPrecondition),
            (-Errno::OPNOTSUPP.raw_os_error(), Code::FailedPrecondition),
            (-Errno::TIMEDOUT.raw_os_error(), Code::DeadlineExceeded),
            (-Errno::INVAL.raw_os_error(), Code::Unavailable),
            (0, Code::Unavailable), // ACK alone does not prove a DRBD change.
        ] {
            let mut reply = reply_message(NLMSG_ERROR, 0, 0, 0, seq);
            reply.bytes[NLMSG_HDR_LEN..].copy_from_slice(&code.to_ne_bytes());
            reply.bytes.extend([0; NLMSG_HDR_LEN]); // Echoed request header.
            reply.bytes.extend(b"do-not-report-this\0\0");
            let error = family_payload(&reply.finish(), seq, TEST_PORT, family).unwrap_err();
            assert_eq!(error.code(), expected);
            assert!(!error.message().contains("do-not-report-this"));
        }
    }

    #[test]
    fn rejects_truncated_mismatched_and_missing_drbd_replies() {
        let family = 0x34;
        let mut reply = reply_message(family, 0, 29, 2, 7);
        reply.bytes.extend(NO_MINOR.to_ne_bytes());
        reply.bytes.extend(101i32.to_ne_bytes());
        let mut reply = reply.finish();
        let decode = |reply: &[u8]| {
            drbd_result(
                family_payload(reply, 7, TEST_PORT, family)?,
                PeerCommand::Update,
            )
        };
        assert!(decode(&reply).is_ok());
        assert!(decode(&reply[..18]).is_err());
        let mut short = reply[..20].to_vec();
        short[..4].copy_from_slice(&20u32.to_ne_bytes());
        assert!(decode(&short).is_err());
        for (field, offset, bit) in [
            ("type", 4, 1),
            ("multipart flag", 6, 2),
            ("request flag", 6, 1),
            ("sequence", 8, 1),
            ("destination port", 12, 1),
            ("command", 16, 1),
            ("version", 17, 1),
            ("generic netlink reserved field", 18, 1),
            ("minor", 20, 1),
        ] {
            reply[offset] ^= bit;
            assert!(decode(&reply).is_err(), "accepted mismatched {field}");
            reply[offset] ^= bit;
        }
    }

    #[test]
    fn validates_zero_code_ack_and_its_request_header() {
        let request = peer_request(0x34, 7, PeerCommand::New, "cv-test", 2, None, b"test").finish();
        let header = request[..NLMSG_HDR_LEN].try_into().unwrap();
        let mut ack = reply_message(NLMSG_ERROR, NLM_F_CAPPED, 0, 0, 7);
        ack.bytes.extend(header);
        let mut ack = ack.finish();
        let decode = |ack: &[u8]| validate_ack(ack, 7, TEST_PORT, &header);
        assert!(decode(&ack).is_ok());
        for (field, offset, bit) in [
            ("type", 4, 1),
            ("multipart flag", 6, 2),
            ("capped flag", 7, 1),
            ("sequence", 8, 1),
            ("destination port", 12, 1),
            ("error code", 16, 1),
            ("echoed request header", 20, 1),
        ] {
            ack[offset] ^= bit;
            assert!(decode(&ack).is_err(), "accepted mismatched ACK {field}");
            ack[offset] ^= bit;
        }
        ack[NLMSG_HDR_LEN..NLMSG_HDR_LEN + 4].copy_from_slice(&(-1i32).to_ne_bytes());
        assert_eq!(decode(&ack).unwrap_err().code(), Code::PermissionDenied);
    }
}
