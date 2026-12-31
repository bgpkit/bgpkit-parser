//! Wire-level tests for RFC 9832 BGP Classful Transport (SAFI 76) and the
//! Transport Class Route Target extended community.

use super::common::*;
use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::messages::parse_bgp_update_message;
use bytes::Bytes;
use std::str::FromStr;

fn parse_update(attrs: &[u8]) -> BgpUpdateMessage {
    parse_bgp_update_message(
        Bytes::from(update_body(&[], attrs, &[])),
        false,
        &AsnLength::Bits32,
    )
    .expect("UPDATE parses")
}

fn parse_ipv4_update(attrs: &[u8]) -> BgpUpdateMessage {
    parse_bgp_update_message(
        Bytes::from(update_body(&[], attrs, &[24, 203, 0, 113])),
        false,
        &AsnLength::Bits32,
    )
    .expect("UPDATE parses")
}

fn base_attrs() -> Vec<u8> {
    let mut attrs = origin_as_path_attrs();
    attrs.extend_from_slice(&[0x40, 0x03, 0x04, 192, 0, 2, 254]);
    attrs
}

fn extended_communities(update: &BgpUpdateMessage) -> Vec<ExtendedCommunity> {
    update
        .attributes
        .extended_communities()
        .expect("EXTENDED_COMMUNITIES decoded")
        .to_vec()
}

/// One RFC 9832 §6.1 NLRI with the given label stack, RD and /32 endpoint.
fn ct_nlri(labels: &[u32], rd: [u8; 8], prefix: [u8; 4]) -> Vec<u8> {
    let mut out = Vec::new();
    let total_bits = labels.len() * 24 + 64 + 32;
    out.push(total_bits as u8);
    for (index, label) in labels.iter().enumerate() {
        let bos = index + 1 == labels.len();
        let raw = (*label << 4) | u32::from(bos);
        out.push((raw >> 16) as u8);
        out.push((raw >> 8) as u8);
        out.push(raw as u8);
    }
    out.extend_from_slice(&rd);
    out.extend_from_slice(&prefix);
    out
}

fn ct_reach_update(nlris: &[Vec<u8>], attrs: &[u8]) -> BgpUpdateMessage {
    let wire_nlris: Vec<u8> = nlris.concat();
    // MP_REACH_NLRI must be the first path attribute (RFC 4271bis).
    let mut all = mp_reach_attr(1, 76, &[192, 0, 2, 1], &wire_nlris);
    all.extend_from_slice(attrs);
    parse_update(&all)
}

fn reach_nlri(update: &BgpUpdateMessage) -> Nlri {
    update
        .attributes
        .get_reachable_nlri()
        .expect("MP_REACH_NLRI decoded")
        .clone()
}

#[test]
fn rfc9832_4_3_1_transport_class_rt_is_decoded() {
    let mut attrs = base_attrs();
    let mut value = vec![0x0a, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64];
    attrs.extend_from_slice(&attr(0xc0, 16, &value));
    let update = parse_ipv4_update(&attrs);
    assert!(update
        .attributes
        .validation_warnings()
        .iter()
        .all(|w| !matches!(
            w,
            BgpValidationWarning::TransportClassInvalidExtendedCommunity { .. }
        )));
    let communities = extended_communities(&update);
    assert_eq!(communities.len(), 1);
    match &communities[0] {
        ExtendedCommunity::TransportClassRouteTarget(tc) => {
            assert_eq!(tc.tc_id, 100);
            assert_eq!(tc.reserved, 0);
            assert!(tc.transitive);
        }
        other => panic!("expected TransportClassRouteTarget, got {other:?}"),
    }
    assert_eq!(update.attributes.effective_transport_class_id(), Some(100));

    // Control: a Two-Octet AS Route Target (type 0x00) is not a Transport
    // Class RT.
    value = vec![0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x64];
    let mut attrs = base_attrs();
    attrs.extend_from_slice(&attr(0xc0, 16, &value));
    let update = parse_ipv4_update(&attrs);
    assert!(matches!(
        extended_communities(&update)[0],
        ExtendedCommunity::TransitiveTwoOctetAs(_)
    ));
    assert_eq!(update.attributes.effective_transport_class_id(), None);
}

#[test]
fn rfc9832_4_3_2_transport_class_subtype_must_be_02() {
    // Subtype 0x02 decodes as a Transport Class Route Target.
    let mut attrs = base_attrs();
    attrs.extend_from_slice(&attr(
        0xc0,
        16,
        &[0x0a, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64],
    ));
    let update = parse_ipv4_update(&attrs);
    assert!(matches!(
        extended_communities(&update)[0],
        ExtendedCommunity::TransportClassRouteTarget(TransportClassRouteTarget { tc_id: 100, .. })
    ));

    // Subtype 0x03 must not decode as a Transport Class RT.
    let mut attrs = base_attrs();
    attrs.extend_from_slice(&attr(
        0xc0,
        16,
        &[0x0a, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64],
    ));
    let update = parse_ipv4_update(&attrs);
    let communities = extended_communities(&update);
    assert!(matches!(communities[0], ExtendedCommunity::Raw(_)));
    assert_eq!(update.attributes.effective_transport_class_id(), None);

    // The non-transitive type 0x4a with subtype 0x02 decodes with
    // transitive=false.
    let mut attrs = base_attrs();
    attrs.extend_from_slice(&attr(
        0xc0,
        16,
        &[0x4a, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc8],
    ));
    let update = parse_ipv4_update(&attrs);
    match &extended_communities(&update)[0] {
        ExtendedCommunity::TransportClassRouteTarget(tc) => {
            assert_eq!(tc.tc_id, 200);
            assert!(!tc.transitive);
        }
        other => panic!("expected TransportClassRouteTarget, got {other:?}"),
    }
}

#[test]
fn rfc9832_4_3_3_transport_class_reserved_zero_on_transmit() {
    let community =
        ExtendedCommunity::TransportClassRouteTarget(TransportClassRouteTarget::new(100));
    let attribute = Attribute::from(AttributeValue::ExtendedCommunities(vec![community]));
    let wire = attribute.encode(AsnLength::Bits32).unwrap();
    assert_eq!(
        &wire[..],
        &[0xc0, 16, 8, 0x0a, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64]
    );

    // Non-transitive encoding uses type 0x4a with the same Reserved layout.
    let non_transitive = ExtendedCommunity::TransportClassRouteTarget(
        TransportClassRouteTarget::new_non_transitive(200),
    );
    let attribute = Attribute::from(AttributeValue::ExtendedCommunities(vec![non_transitive]));
    let wire = attribute.encode(AsnLength::Bits32).unwrap();
    assert_eq!(
        &wire[3..],
        &[0x4a, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc8]
    );
}

#[test]
fn rfc9832_4_3_4_transport_class_reserved_preserved_on_receipt() {
    let mut attrs = base_attrs();
    let wire_value = [0x0a, 0x02, 0xff, 0xff, 0x00, 0x00, 0x00, 0x64];
    attrs.extend_from_slice(&attr(0xc0, 16, &wire_value));
    let update = parse_ipv4_update(&attrs);
    let communities = extended_communities(&update);
    match &communities[0] {
        ExtendedCommunity::TransportClassRouteTarget(tc) => {
            assert_eq!(tc.reserved, 0xffff);
            assert_eq!(tc.tc_id, 100);
        }
        other => panic!("expected TransportClassRouteTarget, got {other:?}"),
    }
    // The Reserved bytes are left unaltered on re-encode.
    let encoded = update.attributes.encode(AsnLength::Bits32).unwrap();
    let position = encoded
        .windows(8)
        .position(|window| window == wire_value)
        .expect("community bytes found in re-encoded attributes");
    assert_eq!(&encoded[position..position + 8], &wire_value);
}

#[test]
fn rfc9832_6_1_9_classful_transport_multiple_labels() {
    let rd = [0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01];
    let nlri = ct_nlri(&[100, 200], rd, [192, 0, 2, 1]);
    let update = ct_reach_update(&[nlri], &origin_as_path_attrs());
    assert!(update.attributes.validation_warnings().is_empty());
    let nlri = reach_nlri(&update);
    assert_eq!(nlri.safi, Safi::ClassfulTransport);
    assert!(nlri.is_classful_transport());
    let entries = nlri.ct_nlris.as_ref().expect("Classful Transport NLRI");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].labels.len(), 2);
    assert_eq!(entries[0].labels[0].value(), 100);
    assert_eq!(entries[0].labels[1].value(), 200);
    assert_eq!(entries[0].route_distinguisher.0, rd);
    assert_eq!(entries[0].prefix, "192.0.2.1/32".parse().unwrap());

    // Control: a single-label NLRI parses and re-encodes byte-identically.
    let single = ct_nlri(&[100], rd, [192, 0, 2, 1]);
    let update = ct_reach_update(std::slice::from_ref(&single), &origin_as_path_attrs());
    let parsed = reach_nlri(&update);
    let attribute = Attribute::from(AttributeValue::MpReachNlri(parsed));
    let encoded = attribute.encode(AsnLength::Bits32).unwrap();
    let expected = mp_reach_attr(1, 76, &[192, 0, 2, 1], &single);
    assert_eq!(&encoded[..], &expected[..]);
}

#[test]
fn rfc9832_6_2_10_next_hop_length_error_requires_session_reset() {
    // AFI 1 / SAFI 76 with a next-hop length of 8 is not a defined encoding.
    let attrs = [
        mp_reach_attr(1, 76, &[0x0a; 8], &[]),
        origin_as_path_attrs(),
    ]
    .concat();
    let update = parse_update(&attrs);
    let warnings = update.attributes.validation_warnings();
    assert!(
        warnings.contains(&BgpValidationWarning::MpReachNextHopLengthMismatch {
            afi: Afi::Ipv4,
            safi: Safi::ClassfulTransport,
            next_hop_length: 8,
        }),
        "unexpected warnings: {warnings:?}"
    );
    let warning = warnings
        .iter()
        .find(|w| matches!(w, BgpValidationWarning::MpReachNextHopLengthMismatch { .. }))
        .unwrap();
    assert_eq!(warning.action(), ValidationAction::SessionReset);
    // Lossless: the attribute stays raw.
    let attr = update
        .attributes
        .get_attr(AttrType::MP_REACHABLE_NLRI)
        .expect("raw MP_REACH retained");
    assert!(matches!(attr.value, AttributeValue::Raw(_)));

    // Control: a 4-octet IPv4 next hop and a 12-octet VPN-IPv4 next hop are
    // both defined for BGP CT and parse without a mismatch finding.
    let rd = [0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01];
    let nlri = ct_nlri(&[100], rd, [192, 0, 2, 1]);
    let attrs = [
        mp_reach_attr(1, 76, &[192, 0, 2, 1], &nlri),
        origin_as_path_attrs(),
    ]
    .concat();
    let update = parse_update(&attrs);
    assert!(!update
        .attributes
        .validation_warnings()
        .iter()
        .any(|w| matches!(w, BgpValidationWarning::MpReachNextHopLengthMismatch { .. })));
    assert_eq!(
        reach_nlri(&update).next_hop,
        Some(NextHopAddress::Ipv4(std::net::Ipv4Addr::new(192, 0, 2, 1)))
    );

    let mut next_hop = vec![0u8; 8];
    next_hop.extend_from_slice(&[192, 0, 2, 1]);
    let attrs = [
        mp_reach_attr(1, 76, &next_hop, &nlri),
        origin_as_path_attrs(),
    ]
    .concat();
    let update = parse_update(&attrs);
    assert!(!update
        .attributes
        .validation_warnings()
        .iter()
        .any(|w| matches!(w, BgpValidationWarning::MpReachNextHopLengthMismatch { .. })));
    let parsed = reach_nlri(&update);
    assert!(matches!(
        parsed.next_hop,
        Some(NextHopAddress::VpnIpv4(_, addr)) if addr == std::net::Ipv4Addr::new(192, 0, 2, 1)
    ));
}

#[test]
fn rfc9832_7_2_12_distinct_rds_retained_for_same_endpoint() {
    let rd1 = [0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01];
    let rd2 = [0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02];
    let update = ct_reach_update(
        &[
            ct_nlri(&[100], rd1, [192, 0, 2, 1]),
            ct_nlri(&[100], rd2, [192, 0, 2, 1]),
        ],
        &origin_as_path_attrs(),
    );
    let nlri = reach_nlri(&update);
    let entries = nlri.ct_nlris.as_ref().expect("Classful Transport NLRI");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].route_distinguisher.0, rd1);
    assert_eq!(entries[1].route_distinguisher.0, rd2);
    assert_eq!(entries[0].prefix, entries[1].prefix);
    assert_ne!(
        entries[0].route_distinguisher,
        entries[1].route_distinguisher
    );
}

#[test]
fn rfc9832_7_11_22_flowspec_route_carries_mapping_community() {
    // RFC 8955 §4.3.1 example 1 Flow-Spec NLRI.
    const EXAMPLE_1_NLRI: &[u8] = &[
        0x0b, 0x01, 0x18, 0xc0, 0x00, 0x02, 0x03, 0x81, 0x06, 0x04, 0x81, 0x19,
    ];
    let mut attrs = mp_reach_attr(1, u8::from(Safi::FlowSpec), &[], EXAMPLE_1_NLRI);
    attrs.extend_from_slice(&origin_as_path_attrs());
    let mut communities = vec![0x03, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64];
    communities.extend_from_slice(&[0x01, 0x0c, 192, 0, 2, 1, 0x00, 0x00]);
    attrs.extend_from_slice(&attr(0xc0, 16, &communities));
    let update = parse_update(&attrs);

    let nlri = reach_nlri(&update);
    assert!(
        nlri.flowspec_nlris
            .as_ref()
            .is_some_and(|nlris| nlris.len() == 1),
        "Flow-Spec NLRI decoded: {nlri:?}"
    );
    assert_eq!(update.attributes.color(), Some(100));
    let decoded = extended_communities(&update);
    assert!(matches!(decoded[0], ExtendedCommunity::Color(_)));
    match &decoded[0] {
        ExtendedCommunity::Color(color) => assert_eq!(color.color, 100),
        other => panic!("expected Color, got {other:?}"),
    }
    assert!(matches!(
        decoded[1],
        ExtendedCommunity::FlowSpecRedirectToIpv4(FlowSpecRedirectToIpv4 { copy: false, .. })
    ));
}

#[test]
fn rfc9832_7_14_23_transitive_transport_class_wins() {
    let mut attrs = base_attrs();
    let mut value = vec![0x0a, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64];
    value.extend_from_slice(&[0x4a, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc8]);
    attrs.extend_from_slice(&attr(0xc0, 16, &value));
    let update = parse_ipv4_update(&attrs);
    let communities = extended_communities(&update);
    assert_eq!(communities.len(), 2);
    assert_eq!(update.attributes.effective_transport_class_id(), Some(100));

    // Order does not matter: the transitive one still wins.
    let mut attrs = base_attrs();
    let mut value = vec![0x4a, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc8];
    value.extend_from_slice(&[0x0a, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64]);
    attrs.extend_from_slice(&attr(0xc0, 16, &value));
    let update = parse_ipv4_update(&attrs);
    assert_eq!(update.attributes.effective_transport_class_id(), Some(100));

    // Control: a non-transitive community alone is used.
    let mut attrs = base_attrs();
    attrs.extend_from_slice(&attr(
        0xc0,
        16,
        &[0x4a, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc8],
    ));
    let update = parse_ipv4_update(&attrs);
    assert_eq!(update.attributes.effective_transport_class_id(), Some(200));
}

#[test]
fn rfc9832_7_14_24_invalid_transport_class_community_treat_as_withdraw() {
    let mut attrs = base_attrs();
    let wire_value = [0x0a, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64];
    attrs.extend_from_slice(&attr(0xc0, 16, &wire_value));
    let update = parse_ipv4_update(&attrs);
    let warnings = update.attributes.validation_warnings();
    let warning = warnings
        .iter()
        .find(|w| {
            matches!(
                w,
                BgpValidationWarning::TransportClassInvalidExtendedCommunity { .. }
            )
        })
        .expect("invalid Transport Class community finding");
    assert!(matches!(
        warning,
        BgpValidationWarning::TransportClassInvalidExtendedCommunity {
            subtype: 3,
            transitive: true
        }
    ));
    assert_eq!(warning.action(), ValidationAction::TreatAsWithdraw);
    assert_eq!(warning.code(), "transport_class_invalid_extended_community");
    // The community is retained raw and re-encodes unchanged.
    assert_eq!(
        extended_communities(&update)[0],
        ExtendedCommunity::Raw(wire_value)
    );

    // Control: a valid subtype has no such finding.
    let mut attrs = base_attrs();
    attrs.extend_from_slice(&attr(
        0xc0,
        16,
        &[0x0a, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64],
    ));
    let update = parse_ipv4_update(&attrs);
    assert!(!update
        .attributes
        .validation_warnings()
        .iter()
        .any(|w| matches!(
            w,
            BgpValidationWarning::TransportClassInvalidExtendedCommunity { .. }
        )));
}

fn tlv(tlv_type: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tlv_type];
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    out
}

/// SRv6 L3 Service TLV (type 5) with one SID Information and a SID Structure
/// carrying the given transposition length and offset.
fn srv6_l3_service_tlv(transposition_length: u8, transposition_offset: u8) -> Vec<u8> {
    let mut sid_value = vec![0u8]; // RESERVED1
    sid_value.extend_from_slice(&[0u8; 16]); // SID
    sid_value.push(0); // Svc SID Flags
    sid_value.extend_from_slice(&0x0013u16.to_be_bytes()); // Endpoint Behavior
    sid_value.push(0); // RESERVED2
                       // SID Structure sub-sub-TLV: LBL, LNL, FL, AL, Transposition Length, Offset
    sid_value.extend_from_slice(&tlv(
        1,
        &[32, 16, 16, 0, transposition_length, transposition_offset],
    ));
    let mut service_value = vec![0u8]; // RESERVED
    service_value.extend_from_slice(&tlv(1, &sid_value));
    tlv(5, &service_value)
}

#[test]
fn rfc9832_11_3_2_1_26_prefix_sid_transposition_flagged_for_bgp_ct() {
    let rd = [0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01];
    let nlri = ct_nlri(&[100], rd, [192, 0, 2, 1]);
    let mut attrs = origin_as_path_attrs();
    attrs.extend_from_slice(&mp_reach_attr(1, 76, &[192, 0, 2, 1], &nlri));
    attrs.extend_from_slice(&attr(0xc0, 40, &srv6_l3_service_tlv(16, 64)));
    let update = parse_update(&attrs);
    let warnings = update.attributes.validation_warnings();
    let warning = warnings
        .iter()
        .find(|w| w.code() == "classful_transport_prefix_sid_transposition")
        .unwrap_or_else(|| panic!("missing finding: {warnings:?}"));
    assert!(matches!(
        warning,
        BgpValidationWarning::ClassfulTransportPrefixSidTransposition
    ));

    // Control: zero transposition offset and length is clean for BGP CT.
    let mut attrs = mp_reach_attr(1, 76, &[192, 0, 2, 1], &nlri);
    attrs.extend_from_slice(&origin_as_path_attrs());
    attrs.extend_from_slice(&attr(0xc0, 40, &srv6_l3_service_tlv(0, 0)));
    let update = parse_update(&attrs);
    assert!(
        update.attributes.validation_warnings().is_empty(),
        "unexpected warnings: {:?}",
        update.attributes.validation_warnings()
    );
}

#[test]
fn rfc9832_a_2_29_peer_route_with_transport_class_mapping_community() {
    let rd = [0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01];
    let nlri = ct_nlri(&[100], rd, [192, 0, 2, 1]);
    let mut attrs = origin_as_path_attrs();
    attrs.extend_from_slice(&attr(
        0xc0,
        16,
        &[0x0a, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64],
    ));
    attrs.extend_from_slice(&mp_reach_attr(1, 76, &[192, 0, 2, 1], &nlri));
    let update = parse_update(&attrs);
    let parsed = reach_nlri(&update);
    let entries = parsed.ct_nlris.as_ref().expect("Classful Transport NLRI");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].route_distinguisher, RouteDistinguisher(rd));
    assert_eq!(
        entries[0].prefix,
        ipnet::IpNet::from_str("192.0.2.1/32").unwrap()
    );
    assert_eq!(update.attributes.effective_transport_class_id(), Some(100));
}

#[test]
fn rfc9832_6_1_ct_mp_unreach_withdrawal_decodes_and_round_trips() {
    // RFC 8277 §2.4 / RFC 9832 §6.1 withdrawal: compatibility field 0x800000,
    // 8-octet RD, /24 prefix; total bits = 24 + 64 + 24 = 112.
    let rd = [0, 0, 0, 0, 0, 0, 0, 1];
    let mut nlri = vec![0x70, 0x80, 0x00, 0x00];
    nlri.extend_from_slice(&rd);
    nlri.extend_from_slice(&[203, 0, 113]);
    let attrs = mp_unreach_attr(1, 76, &nlri);
    let update = parse_update(&attrs);
    let unreach = update
        .attributes
        .get_unreachable_nlri()
        .expect("MP_UNREACH_NLRI decoded");
    let entries = unreach
        .ct_nlris
        .as_ref()
        .expect("Classful Transport entries");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].route_distinguisher, RouteDistinguisher(rd));
    assert_eq!(
        entries[0].prefix,
        ipnet::IpNet::from_str("203.0.113.0/24").unwrap()
    );
    assert_eq!(entries[0].withdrawal_compat, Some([0x80, 0x00, 0x00]));
    assert!(entries[0].labels.is_empty());
    assert_eq!(update.attributes.encode(AsnLength::Bits32).unwrap(), attrs);
}

#[test]
fn rfc9832_6_1_ct_addpath_entry_round_trips_through_encode() {
    let rd = [0, 0, 0, 0, 0, 0, 0, 1];
    let mut nlri = 7u32.to_be_bytes().to_vec(); // ADD-PATH path id
    nlri.extend_from_slice(&ct_nlri(&[100], rd, [192, 0, 2, 1]));
    let mut attrs = mp_reach_attr(1, 76, &[192, 0, 2, 1], &nlri);
    attrs.extend_from_slice(&origin_as_path_attrs());
    let update = parse_bgp_update_message(
        Bytes::from(update_body(&[], &attrs, &[])),
        true,
        &AsnLength::Bits32,
    )
    .expect("ADD-PATH CT UPDATE parses");
    let reach = reach_nlri(&update);
    let entries = reach.ct_nlris.as_ref().expect("Classful Transport entries");
    assert_eq!(entries[0].path_id, Some(7));
    // has_path_id now sees CT NLRI, so the attribute re-encodes with its path id.
    assert_eq!(update.attributes.encode(AsnLength::Bits32).unwrap(), attrs);
}

#[test]
fn rfc9832_6_2_ct_next_hop_with_nonzero_rd_is_flagged() {
    let rd = [0, 0, 0, 0, 0, 0, 0, 1];
    let nlri = ct_nlri(&[100], rd, [192, 0, 2, 1]);
    // 12-octet next hop: non-zero RD + IPv4 address.
    let mut next_hop = vec![0u8; 8];
    next_hop[7] = 1;
    next_hop.extend_from_slice(&[192, 0, 2, 1]);
    let mut attrs = mp_reach_attr(1, 76, &next_hop, &nlri);
    attrs.extend_from_slice(&origin_as_path_attrs());
    let update = parse_update(&attrs);
    assert!(
        update.attributes.validation_warnings().contains(
            &BgpValidationWarning::VpnNextHopNonZeroRd {
                afi: Afi::Ipv4,
                safi: Safi::ClassfulTransport,
                link_local: false,
            }
        ),
        "unexpected warnings: {:?}",
        update.attributes.validation_warnings()
    );

    // Control: a zero RD in the 12-octet next hop is clean.
    let mut zero_rd_next_hop = vec![0u8; 8];
    zero_rd_next_hop.extend_from_slice(&[192, 0, 2, 1]);
    let mut attrs = mp_reach_attr(1, 76, &zero_rd_next_hop, &nlri);
    attrs.extend_from_slice(&origin_as_path_attrs());
    let update = parse_update(&attrs);
    assert!(!update.attributes.validation_warnings().contains(
        &BgpValidationWarning::VpnNextHopNonZeroRd {
            afi: Afi::Ipv4,
            safi: Safi::ClassfulTransport,
            link_local: false,
        }
    ));
}

#[test]
fn rfc9832_6_1_ct_encode_rejects_prefix_family_mismatch() {
    // Parsed CT NLRI mutated to a mismatched AFI must not encode raw octets.
    let rd = [0, 0, 0, 0, 0, 0, 0, 1];
    let nlri = ct_nlri(&[100], rd, [192, 0, 2, 1]);
    let update = ct_reach_update(&[nlri], &origin_as_path_attrs());
    let mut reach = reach_nlri(&update);
    reach.afi = Afi::Ipv6; // prefix stays IpNet::V4
    let attribute = Attribute::from(AttributeValue::MpReachNlri(reach));
    assert!(attribute.encode(AsnLength::Bits32).is_err());
}
