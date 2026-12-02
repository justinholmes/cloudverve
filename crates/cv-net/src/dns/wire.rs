//! DNS framing for a transparent forwarder. Resource data stays opaque so
//! forwarding can preserve compressed names and records of any type.

use std::ops::Range;

const HEADER_LEN: usize = 12;
const RESPONSE: u16 = 0x8000;
const TRUNCATED: u16 = 0x0200;
const RECURSION_DESIRED: u16 = 0x0100;
const RECURSION_AVAILABLE: u16 = 0x0080;
const OPT: u16 = 41;

pub(super) const SERVFAIL: u16 = 2;

pub(super) struct Query<'a> {
    pub wire: &'a [u8],
    pub question: &'a [u8],
    pub id: u16,
    pub udp_limit: usize,
    pub edns: bool,
}

impl<'a> Query<'a> {
    pub fn parse(wire: &'a [u8]) -> Option<Self> {
        let flags = word(wire, 2)?;
        if flags & !(RECURSION_DESIRED | 0x0030) != 0
            || word(wire, 4)? != 1
            || word(wire, 6)? != 0
            || word(wire, 8)? != 0
        {
            return None;
        }
        let end = question_end(wire)?;
        let (edns, udp_limit) = match word(wire, 10)? {
            0 if end == wire.len() => (false, 512),
            1 if wire.get(end) == Some(&0) => {
                let record = record(wire, end)?;
                if record.kind != OPT || record.end != wire.len() {
                    return None;
                }
                (true, usize::from(record.class.clamp(512, 1232)))
            }
            _ => return None,
        };
        Some(Self {
            wire,
            question: &wire[HEADER_LEN..end],
            id: word(wire, 0)?,
            udp_limit,
            edns,
        })
    }

    pub fn reply(&self, code: u16, truncated: bool) -> Vec<u8> {
        let request_flags = word(self.wire, 2).expect("parsed header");
        let mut flags = RESPONSE | RECURSION_AVAILABLE | (request_flags & RECURSION_DESIRED) | code;
        if truncated {
            flags |= TRUNCATED;
        }
        let mut response = self.id.to_be_bytes().to_vec();
        response.extend_from_slice(&flags.to_be_bytes());
        response.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
        response.extend_from_slice(self.question);
        response
    }
}

pub(super) struct Answer {
    pub wire: Vec<u8>,
    pub truncated: bool,
    pub code: u16,
    pub ttl_offsets: Vec<Range<usize>>,
    pub ttl: u32,
}

impl Answer {
    pub fn parse(wire: Vec<u8>, query: &Query<'_>, request_id: u16) -> Option<Self> {
        let flags = word(&wire, 2)?;
        let truncated = flags & TRUNCATED != 0;
        let code = flags & 0x000f;
        let answers = word(&wire, 6)?;
        if flags & 0xf800 != RESPONSE || word(&wire, 0)? != request_id || word(&wire, 4)? != 1 {
            return None;
        }
        let mut offset = question_end(&wire)?;
        if !wire[HEADER_LEN..offset].eq_ignore_ascii_case(query.question) {
            return None;
        }
        let mut cacheable =
            !query.edns && !truncated && code == 0 && answers != 0 && wire.len() <= 4096;
        let records =
            usize::from(answers) + usize::from(word(&wire, 8)?) + usize::from(word(&wire, 10)?);
        let mut ttl_offsets = Vec::new();
        let mut ttl = 300;
        for _ in 0..records {
            let record = record(&wire, offset)?;
            if matches!(record.kind, OPT | 249 | 250) {
                cacheable = false;
            }
            if cacheable {
                ttl = ttl.min(u32::from_be_bytes(
                    wire[record.ttl.clone()].try_into().ok()?,
                ));
                ttl_offsets.push(record.ttl);
            }
            offset = record.end;
        }
        if offset != wire.len() {
            return None;
        }
        Some(Self {
            wire,
            truncated,
            code,
            ttl_offsets,
            ttl: if cacheable { ttl } else { 0 },
        })
    }
}

struct Record {
    kind: u16,
    class: u16,
    ttl: Range<usize>,
    end: usize,
}

fn record(wire: &[u8], start: usize) -> Option<Record> {
    let offset = name_end(wire, start, true)?;
    let end = offset + 10 + usize::from(word(wire, offset + 8)?);
    (end <= wire.len()).then_some(Record {
        kind: word(wire, offset)?,
        class: word(wire, offset + 2)?,
        ttl: offset + 4..offset + 8,
        end,
    })
}

fn question_end(wire: &[u8]) -> Option<usize> {
    let end = name_end(wire, HEADER_LEN, false)? + 4;
    (end <= wire.len()).then_some(end)
}

fn name_end(wire: &[u8], start: usize, allow_pointer: bool) -> Option<usize> {
    let mut offset = start;
    while offset - start < 255 {
        match *wire.get(offset)? {
            0 => return Some(offset + 1),
            len @ 1..=63 => offset += 1 + usize::from(len),
            192..=255 if allow_pointer => {
                let pointer = usize::from(word(wire, offset)? & 0x3fff);
                return (HEADER_LEN..offset)
                    .contains(&pointer)
                    .then_some(offset + 2);
            }
            _ => return None,
        }
    }
    None
}

pub(super) fn word(wire: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        wire.get(offset..offset + 2)?.try_into().ok()?,
    ))
}
