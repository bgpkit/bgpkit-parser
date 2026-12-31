//! Wire-level tests for RFC 2545 IPv6 Multiprotocol BGP next-hop encoding.

use super::common::*;
use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::*;

fn ipv6_update(next_hop: &[u8]) -> BgpUpdateMessage {
    let attrs = [
        mp_reach_attr(2, 1, next_hop, &[32, 0x20, 0x01, 0x0d, 0xb8]),
        origin_as_path_attrs(),
    ]
    .concat();
    parse_update_attrs(&attrs)
}

#[test]
fn rfc2545_3_5_ipv6_unicast_next_hop_length() {
    // 16 octets: global IPv6 address only.
    let update = ipv6_update(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    assert!(update.attributes.validation_warnings().is_empty());

    // 32 octets: global address followed by link-local.
    let mut next_hop = vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    next_hop.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let update = ipv6_update(&next_hop);
    assert!(update.attributes.validation_warnings().is_empty());

    // 24 octets decodes as a VPN-IPv6 next hop, which is not a valid <2/1>
    // encoding.
    let mut vpn_next_hop = vec![0u8; 8];
    vpn_next_hop.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let update = ipv6_update(&vpn_next_hop);
    let warnings = update.attributes.validation_warnings();
    assert_eq!(
        warnings,
        [BgpValidationWarning::InvalidMpReachNextHop {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
            next_hop_length: 24,
        }]
    );
    assert_eq!(warnings[0].action(), ValidationAction::AfiSafiDisable);

    // 4 octets decodes as an IPv4 next hop, also not valid for <2/1>.
    let update = ipv6_update(&[192, 0, 2, 1]);
    let warnings = update.attributes.validation_warnings();
    assert_eq!(
        warnings,
        [BgpValidationWarning::InvalidMpReachNextHop {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
            next_hop_length: 4,
        }]
    );

    // 0 octets also violates the 16/32-octet requirement.
    let update = ipv6_update(&[]);
    let warnings = update.attributes.validation_warnings();
    assert_eq!(
        warnings,
        [BgpValidationWarning::InvalidMpReachNextHop {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
            next_hop_length: 0,
        }]
    );

    // Undefined length 8 is a next-hop length mismatch (session reset).
    let update = ipv6_update(&[0x0a; 8]);
    let warnings = update.attributes.validation_warnings();
    assert!(
        warnings.contains(&BgpValidationWarning::MpReachNextHopLengthMismatch {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
            next_hop_length: 8,
        })
    );
}
