use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
};

use crate::{
    kernel::NetError,
    model::{GatewaySnapshot, NatSpace},
    nat::ranges,
};

use super::kernel_error;

/// NAT may reuse an identifier for different remotes. Count pressure in each
/// actual collision domain, and signal expansion before the owned pool fills.
pub(super) fn pressure(
    gateway: &GatewaySnapshot,
    dump: &[u8],
) -> Result<BTreeSet<NatSpace>, NetError> {
    let spans: BTreeMap<_, _> = [NatSpace::Tcp, NatSpace::Udp, NatSpace::IcmpEcho]
        .into_iter()
        .map(|space| (space, ranges(space, &gateway.blocks)))
        .collect();
    let mut pressured: BTreeSet<_> = spans
        .iter()
        .filter_map(|(&space, ranges)| ranges.is_empty().then_some(space))
        .collect();
    let capacity: BTreeMap<_, u32> = spans
        .iter()
        .map(|(&space, ranges)| {
            let identifiers = ranges
                .iter()
                .map(|range| u32::from(*range.end()) - u32::from(*range.start()) + 1)
                .sum();
            (space, identifiers)
        })
        .collect();
    let uplink = gateway.uplink.to_string();
    let mut used = BTreeMap::new();
    for line in std::str::from_utf8(dump).map_err(kernel_error)?.lines() {
        let mut fields = line.split_ascii_whitespace();
        let (space, selector) = match fields.next() {
            Some("tcp") => (NatSpace::Tcp, "dport="),
            Some("udp") => (NatSpace::Udp, "dport="),
            Some("icmp") => (NatSpace::IcmpEcho, "id="),
            _ => continue,
        };
        let mut destinations = line
            .split_ascii_whitespace()
            .filter_map(|field| field.strip_prefix("dst="));
        let remote: Ipv4Addr = read(destinations.next())?;
        if destinations.next() != Some(uplink.as_str()) {
            continue;
        }
        let mut identifiers = fields.filter_map(|field| field.strip_prefix(selector));
        let destination = read(identifiers.next())?;
        let identifier = read(identifiers.next())?;
        let remote_port = if space == NatSpace::IcmpEcho {
            0
        } else {
            destination
        };
        if !spans[&space]
            .iter()
            .any(|range| range.contains(&identifier))
        {
            return Err(kernel_error(
                "uplink conntrack mapping is outside committed blocks",
            ));
        }
        let entries = used.entry((space, remote, remote_port)).or_insert(0);
        *entries += 1;
        // The kernel bounds its search for a free tuple. Expand before a
        // nearly full range starts losing new attempts to that bound.
        if *entries * 8 >= capacity[&space] * 7 {
            pressured.insert(space);
        }
    }
    Ok(pressured)
}

fn read<T: std::str::FromStr>(value: Option<&str>) -> Result<T, NetError> {
    value
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| kernel_error("incomplete uplink conntrack tuple"))
}

#[cfg(test)]
mod tests {
    use crate::model::NatBlock;

    use super::*;

    #[test]
    fn counts_pressure_per_remote_and_reports_missing_spaces() {
        let uplink = Ipv4Addr::new(192, 0, 2, 1);
        let gateway = GatewaySnapshot {
            project: "project-alpha".into(),
            transit: Ipv4Addr::new(100, 64, 0, 1),
            uplink,
            blocks: vec![NatBlock {
                gateway: uplink,
                space: NatSpace::Udp,
                index: 1,
            }],
            revision: 1,
        };
        let dump: String = (1024..1920).map(|id| format!(
            "udp 17 179 src=100.64.0.1 dst=198.51.100.1 sport={id} dport=5555 src=198.51.100.1 dst={uplink} sport=5555 dport={id} mark=0 use=1\n"
        )).collect();
        assert_eq!(
            pressure(&gateway, dump.as_bytes()).unwrap(),
            BTreeSet::from([NatSpace::Tcp, NatSpace::Udp, NatSpace::IcmpEcho])
        );
        let fragmented = dump.replacen("dport=5555", "dport=5556", 1);
        assert_eq!(
            pressure(&gateway, fragmented.as_bytes()).unwrap(),
            BTreeSet::from([NatSpace::Tcp, NatSpace::IcmpEcho])
        );
    }
}
