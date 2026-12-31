//! Wire-level tests for RFC 10005 BGP Link Bandwidth Extended Community.

use super::common::*;
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::messages::parse_bgp_update_message;
use bytes::Bytes;

fn next_hop_attr() -> Vec<u8> {
    vec![0x40, 0x03, 0x04, 192, 0, 2, 254]
}

fn link_bandwidth(global_admin: u16, bandwidth: f32) -> [u8; 8] {
    let mut bytes = [0u8; 8];
    bytes[0] = 0x00; // Transitive Two-Octet AS specific
    bytes[1] = 0x04; // BGP Link Bandwidth
    bytes[2..4].copy_from_slice(&global_admin.to_be_bytes());
    bytes[4..8].copy_from_slice(&bandwidth.to_bits().to_be_bytes());
    bytes
}

fn parse_extended_communities(value: &[u8]) -> BgpUpdateMessage {
    let mut attrs = origin_as_path_attrs();
    attrs.extend_from_slice(&next_hop_attr());
    attrs.extend_from_slice(&attr(0xc0, 16, value));
    parse_bgp_update_message(
        Bytes::from(update_body(&[], &attrs, &[24, 203, 0, 113])),
        false,
        &AsnLength::Bits32,
    )
    .expect("UPDATE parses")
}

fn extended_communities(update: &BgpUpdateMessage) -> Vec<ExtendedCommunity> {
    update
        .attributes
        .get_attr(AttrType::EXTENDED_COMMUNITIES)
        .and_then(|attr| match attr.value {
            AttributeValue::ExtendedCommunities(communities) => Some(communities),
            _ => None,
        })
        .expect("EXTENDED_COMMUNITIES decoded")
}

#[test]
fn rfc10005_4_28_negative_link_bandwidth_is_ignored() {
    let negative = link_bandwidth(1, -1.0);
    let positive = link_bandwidth(1, 12500000.0);
    let mut value = Vec::new();
    value.extend_from_slice(&negative);
    value.extend_from_slice(&positive);
    let update = parse_extended_communities(&value);
    assert!(update.attributes.validation_warnings().is_empty());
    let communities = extended_communities(&update);
    assert_eq!(communities.len(), 1);
    match &communities[0] {
        ExtendedCommunity::LinkBandwidth(bw) => {
            assert_eq!(bw.global_admin, 1);
            assert!(bw.bandwidth > 0.0);
        }
        other => panic!("expected LinkBandwidth, got {other:?}"),
    }

    // A negative community alone is dropped entirely, with no malformed finding.
    let update = parse_extended_communities(&negative);
    assert!(update.attributes.validation_warnings().is_empty());
    assert!(extended_communities(&update).is_empty());

    // Control: a positive Link Bandwidth community is retained.
    let update = parse_extended_communities(&positive);
    assert_eq!(extended_communities(&update).len(), 1);
}
