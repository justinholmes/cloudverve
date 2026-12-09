use std::{collections::BTreeSet, fmt::Write, net::Ipv4Addr, ops::RangeInclusive};

use super::{
    allocator::{ALLOCATED, ALLOCATION_MASK},
    GatewayPlan, LinuxGatewayConfig,
};
use crate::{
    gateway::contains,
    model::{GatewaySnapshot, Ipv4Cidr, NatSpace},
    nat::ranges,
};

const RELATED: &str = "icmp type { destination-unreachable, time-exceeded, parameter-problem }";
const CLASSIFIED: &str = "0x80000000";
const CLEAR_CLASSIFIED: &str = "0x7fffffff";

// Offsets are relative to the outer ICMP header. The quote starts at
// byte 8, and its minimal IPv4 header occupies another 20 bytes.
const QUOTED_TRANSPORT: u16 = (8 + 20) * 8;
const QUOTED_ECHO_ID: u16 = QUOTED_TRANSPORT + 32;

/// One guard shared by every project using this uplink address and ingress.
/// Check classification before conntrack and require an active mapping before DNAT.
pub(super) fn ingress(config: &LinuxGatewayConfig, table: &str) -> String {
    let link = quoted(&config.uplink_link);
    let address = config.uplink;
    let inbound = format!("iifname {link} ip daddr {address}");
    format!(
        "table ip {table} {{\n\
         chain reset_mark {{ type filter hook prerouting priority -310; policy accept;\n\
         {inbound} meta mark set meta mark & {CLEAR_CLASSIFIED}\n}}\n\
         chain unclassified {{ type filter hook prerouting priority -290; policy accept;\n\
         {inbound} meta mark & {CLASSIFIED} != 0 return\n\
         {inbound} counter drop\n}}\n\
         chain verify {{ type filter hook prerouting priority -190; policy accept;\n\
         {inbound} meta mark & {CLASSIFIED} != 0 ct direction reply ct state {{ established, related }} ct status snat meta mark set meta mark & {CLEAR_CLASSIFIED} return\n\
         {inbound} counter drop\n}}\n}}\n"
    )
}

pub(super) fn namespace(
    config: &LinuxGatewayConfig,
    table: &str,
    plan: Option<&GatewayPlan>,
    gateway: &GatewaySnapshot,
    zone: u16,
    closed: bool,
) -> String {
    let tenant = quoted(&config.tenant_link);
    let transit = quoted(&config.project_transit_link);
    let mut rules = format!(
        "table ip {table} {{\n\
         chain raw_in {{ type filter hook prerouting priority -300; policy accept;\n"
    );
    if closed {
        writeln!(rules, "iifname {transit} drop").unwrap();
    } else {
        writeln!(
            rules,
            "iifname {transit} ip daddr {} ct zone set {zone} return\niifname {transit} drop",
            gateway.transit
        )
        .unwrap();
    }
    // Leave other local services to their own attachment gates.
    write!(
        rules,
        "}}\nchain input {{ type filter hook input priority 0; policy accept;\n\
        iifname {transit} drop\niifname {tenant} ip daddr {} counter drop\n}}\n\
        chain forward {{ type filter hook forward priority 0; policy accept;\n",
        gateway.transit
    )
    .unwrap();
    if let Some(plan) = plan {
        let locals = ipv4_set(&plan.local_sources);
        if !closed {
            if let Some(locals) = locals {
                writeln!(rules, "iifname {transit} oifname {tenant} ip daddr {locals} ct zone {zone} ct direction reply ct state {{ established, related }} ct status snat accept").unwrap();
                let protected = destination_exclusions(config, Some(plan), gateway);
                writeln!(
                    rules,
                    "iifname {tenant} oifname {transit} ip daddr {protected} drop"
                )
                .unwrap();
                for subnet in &plan.subnets {
                    writeln!(
                        rules,
                        "iifname {tenant} oifname {transit} ip daddr {}/{} drop",
                        subnet.cidr.network, subnet.cidr.prefix_len
                    )
                    .unwrap();
                }
                for space in [NatSpace::Tcp, NatSpace::Udp, NatSpace::IcmpEcho] {
                    if !ranges(space, &gateway.blocks).is_empty() {
                        writeln!(rules, "iifname {tenant} oifname {transit} ip saddr {locals} {} ct zone {zone} ct direction original ct state {{ new, established }} accept", outbound(space)).unwrap();
                    }
                }
            }
        }
    }
    writeln!(rules, "iifname {transit} drop\noifname {transit} drop\n}}").unwrap();
    if !closed {
        writeln!(
            rules,
            "chain dstnat {{ type nat hook prerouting priority -100; policy accept; }}\n\
            chain srcnat {{ type nat hook postrouting priority 100; policy accept;\n\
            oifname {transit} ct zone {zone} snat to {}\n}}",
            gateway.transit
        )
        .unwrap();
    }
    writeln!(rules, "}}").unwrap();
    rules
}

pub(super) fn local_routes(config: &LinuxGatewayConfig, table: &str, plan: &GatewayPlan) -> String {
    let tenant = quoted(&config.tenant_link);
    let transit = quoted(&config.project_transit_link);
    let zone = plan.zone;
    let mut rules = format!(
        "table ip {table} {{\n\
         chain raw_in {{ type filter hook prerouting priority -300; policy accept;\n\
         iifname {tenant} ct zone set {zone}\n}}\n\
         chain forward {{ type filter hook forward priority 0; policy drop;\n\
         iifname {tenant} oifname {transit} accept\niifname {transit} oifname {tenant} accept\n"
    );
    if let (Some(locals), Some(guests)) =
        (ipv4_set(&plan.local_sources), ipv4_set(&plan.destinations))
    {
        for subnet in &plan.subnets {
            let cidr = format!("{}/{}", subnet.cidr.network, subnet.cidr.prefix_len);
            writeln!(rules, "iifname {tenant} oifname {tenant} ip saddr {locals} ip saddr {cidr} ip daddr != {cidr} ip daddr {guests} ct state {{ new, established, related }} accept").unwrap();
        }
    }
    writeln!(rules, "}}\n}}").unwrap();
    rules
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum PathState {
    Active,
    Closed,
    Withdrawn,
}

pub(super) fn host(
    config: &LinuxGatewayConfig,
    table: &str,
    plan: Option<&GatewayPlan>,
    gateway: &GatewaySnapshot,
    zone: u16,
    state: PathState,
) -> String {
    let closed = state != PathState::Active;
    let host = quoted(&config.host_transit_link);
    let uplink_link = quoted(&config.uplink_link);
    let uplink = gateway.uplink;
    let transit = gateway.transit;
    let inbound = format!("iifname {uplink_link} ip daddr {uplink}");
    let fragment = "ip frag-off & 0x3fff != 0";
    let host_fragments = if state == PathState::Withdrawn {
        String::new()
    } else {
        format!("iifname {host} {fragment} drop\n")
    };
    let mut rules = format!(
        "table ip {table} {{\n\
         chain fragments {{ type filter hook prerouting priority -450; policy accept;\n\
         {host_fragments}{inbound} {fragment} drop\n}}\n\
         chain raw_in {{ type filter hook prerouting priority -300; policy accept;\n"
    );
    if !closed {
        let protected = destination_exclusions(config, plan, gateway);
        writeln!(rules, "iifname {host} ip daddr {protected} drop\niifname {host} fib daddr type {{ local, broadcast, multicast }} drop\n\
            iifname {host} ip saddr {transit} ct zone set {zone} return").unwrap();
    }
    if state != PathState::Withdrawn {
        writeln!(rules, "iifname {host} drop").unwrap();
    }
    let decision = if closed {
        "counter drop".into()
    } else {
        format!(
            "fib daddr type local ct zone set {zone} meta mark set meta mark | {CLASSIFIED} return"
        )
    };
    for space in [NatSpace::Tcp, NatSpace::Udp, NatSpace::IcmpEcho] {
        let spans = ranges(space, &gateway.blocks);
        if spans.is_empty() {
            continue;
        }
        let set = range_set(&spans);
        writeln!(rules, "{inbound} {} {set} {decision}", reply_field(space)).unwrap();
        // The quoted IPv4 packet starts eight bytes into the ICMP error.
        // Options and truncated selectors cannot safely choose an uplink zone.
        let quoted_protocol = match space {
            NatSpace::Tcp => format!("6 @th,{QUOTED_TRANSPORT},16"),
            NatSpace::Udp => format!("17 @th,{QUOTED_TRANSPORT},16"),
            NatSpace::IcmpEcho => format!("1 @th,{QUOTED_TRANSPORT},8 8 @th,{QUOTED_ECHO_ID},16"),
        };
        writeln!(
            rules,
            "{inbound} {RELATED} @th,64,8 0x45 @th,112,16 & 0x3fff == 0 @th,160,32 0x{:08x} @th,136,8 {quoted_protocol} {set} {decision}",
            u32::from(uplink)
        )
        .unwrap();
    }
    if state == PathState::Withdrawn {
        writeln!(rules, "}}\n}}").unwrap();
        return rules;
    }
    write!(
        rules,
        "}}\nchain input {{ type filter hook input priority 0; policy accept;\n\
        iifname {host} drop\n{inbound} drop\n}}\n\
        chain output {{ type filter hook output priority 0; policy accept;\n\
        oifname {host} drop\n}}\n\
        chain forward {{ type filter hook forward priority 0; policy accept;\n"
    )
    .unwrap();
    if !closed {
        writeln!(rules, "iifname {uplink_link} oifname {host} ip daddr {transit} ct zone {zone} ct direction reply ct state {{ established, related }} ct status snat accept\n\
            iifname {host} oifname {uplink_link} ip saddr {transit} ct zone {zone} ct direction original ct state {{ new, established }} accept").unwrap();
    }
    writeln!(rules, "iifname {host} drop\noifname {host} drop\n}}").unwrap();
    if !closed {
        nat_rules(&mut rules, gateway, &uplink_link, zone);
    }
    writeln!(rules, "}}").unwrap();
    rules
}

fn nat_rules(rules: &mut String, gateway: &GatewaySnapshot, uplink_link: &str, zone: u16) {
    let uplink = gateway.uplink;
    // The forward gate has already checked ingress provenance. Postrouting
    // can use that scope without depending on input-device metadata there.
    let original = format!(
        "ct zone {zone} ct direction original ct original ip saddr {}",
        gateway.transit
    );
    let is_outbound = format!("oifname {uplink_link} {original}");
    writeln!(
        rules,
        "chain dstnat {{ type nat hook prerouting priority -100; policy accept; }}"
    )
    .unwrap();
    let mut translations = vec![];
    let mut admission = vec![];
    let mut queue = vec![];
    let mut identifiers = BTreeSet::new();
    for space in [NatSpace::Tcp, NatSpace::Udp, NatSpace::IcmpEcho] {
        let ranges = ranges(space, &gateway.blocks);
        let selector = outbound(space);
        if let [range] = ranges.as_slice() {
            let range = display_range(range);
            translations.push(format!("{is_outbound} {selector} snat to {uplink}:{range}"));
        } else if !ranges.is_empty() {
            identifiers.extend(ranges.iter().cloned().flatten());
            queue.push(format!(
                "{is_outbound} {selector} ct status & confirmed == 0 queue num {zone}"
            ));
            translations.push(format!(
                "{is_outbound} {selector} snat to {uplink} : (meta mark & {ALLOCATION_MASK:#x}) map @allocated_ports"
            ));
        }
        if !ranges.is_empty() {
            let field = match space {
                NatSpace::Tcp => "tcp sport",
                NatSpace::Udp => "udp sport",
                NatSpace::IcmpEcho => "icmp type echo-request icmp id",
            };
            let set = range_set(&ranges);
            if ranges.len() > 1 {
                let clear = !ALLOCATION_MASK;
                admission.push(format!(
                    "{is_outbound} ip saddr {uplink} fib saddr type local ct status snat {field} {set} meta mark & {ALLOCATED:#x} != 0 meta mark set meta mark & {clear:#x} accept"
                ));
            }
            admission.push(format!(
                "{is_outbound} ip saddr {uplink} fib saddr type local ct status snat {field} {set} accept"
            ));
        }
    }
    if !queue.is_empty() {
        let entries = identifiers
            .into_iter()
            .map(|id| format!("{:#x} : {id}", ALLOCATED | u32::from(id)))
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(
            rules,
            "map allocated_ports {{ type mark : inet_service; elements = {{ {entries} }}; }}"
        )
        .unwrap();
        writeln!(
            rules,
            "chain allocate {{ type filter hook postrouting priority 99; policy accept;\n{}\n}}",
            queue.join("\n")
        )
        .unwrap();
    }
    writeln!(
        rules,
        "chain srcnat {{ type nat hook postrouting priority 100; policy accept;\n{}\n}}",
        translations.join("\n")
    )
    .unwrap();
    writeln!(
        rules,
        "chain postnat {{ type filter hook postrouting priority 110; policy accept;\n{}\n\
        {original} counter drop\n}}",
        admission.join("\n")
    )
    .unwrap();
}

fn outbound(space: NatSpace) -> &'static str {
    match space {
        NatSpace::Tcp => "ip protocol tcp",
        NatSpace::Udp => "ip protocol udp",
        NatSpace::IcmpEcho => "icmp type echo-request",
    }
}

fn reply_field(space: NatSpace) -> &'static str {
    match space {
        NatSpace::Tcp => "tcp dport",
        NatSpace::Udp => "udp dport",
        NatSpace::IcmpEcho => "icmp type echo-reply icmp id",
    }
}

fn destination_exclusions(
    config: &LinuxGatewayConfig,
    plan: Option<&GatewayPlan>,
    gateway: &GatewaySnapshot,
) -> String {
    let mut prefixes = BTreeSet::from([
        (8, Ipv4Addr::new(0, 0, 0, 0)),
        (8, Ipv4Addr::new(127, 0, 0, 0)),
        (16, Ipv4Addr::new(169, 254, 0, 0)),
        (3, Ipv4Addr::new(224, 0, 0, 0)),
        (32, config.transit_peer),
        (32, gateway.transit),
        (32, gateway.uplink),
    ]);
    prefixes.extend(
        config
            .protected_ranges
            .iter()
            .map(|range| (range.prefix_len, range.network)),
    );
    if let Some(plan) = plan {
        prefixes.extend(plan.protected.iter().map(|&ip| (32, ip)));
    }
    let mut disjoint = Vec::new();
    for (prefix_len, network) in prefixes {
        if !disjoint.iter().any(|&prefix| contains(prefix, network)) {
            disjoint.push(Ipv4Cidr {
                network,
                prefix_len,
            });
        }
    }
    let entries = disjoint
        .into_iter()
        .map(|range| format!("{}/{}", range.network, range.prefix_len))
        .collect::<Vec<_>>();
    format!("{{ {} }}", entries.join(", "))
}

fn ipv4_set(values: &BTreeSet<Ipv4Addr>) -> Option<String> {
    (!values.is_empty()).then(|| {
        format!(
            "{{ {} }}",
            values
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        )
    })
}

fn range_set(ranges: &[RangeInclusive<u16>]) -> String {
    format!(
        "{{ {} }}",
        ranges
            .iter()
            .map(display_range)
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn display_range(range: &RangeInclusive<u16>) -> String {
    format!("{}-{}", range.start(), range.end())
}

fn quoted(name: &str) -> String {
    format!("\"{name}\"")
}
