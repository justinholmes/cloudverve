use std::net::Ipv4Addr;

use cv_net::{
    model::{NatBlock, NatSpace},
    nat::{canonical_blocks, identifiers, NAT_BLOCK_COUNT},
};

#[test]
fn nat_identifier_ranges_are_protocol_scoped_and_bounded() {
    let gateway = Ipv4Addr::new(192, 0, 2, 1);
    let tcp = NatBlock {
        gateway,
        space: NatSpace::Tcp,
        index: 0,
    };
    let echo = NatBlock {
        space: NatSpace::IcmpEcho,
        ..tcp
    };
    assert_eq!(identifiers(tcp.space, 0), Some(1..=1023));
    assert_eq!(identifiers(echo.space, 0), Some(0..=1023));
    assert_eq!(
        identifiers(tcp.space, NAT_BLOCK_COUNT - 1),
        Some(64512..=65535)
    );
    assert_eq!(identifiers(tcp.space, NAT_BLOCK_COUNT), None);
    assert!(canonical_blocks(gateway, &[tcp, echo]).is_some());
    assert!(canonical_blocks(gateway, &[tcp, tcp]).is_none());
    assert!(canonical_blocks(Ipv4Addr::LOCALHOST, &[tcp]).is_none());
}
