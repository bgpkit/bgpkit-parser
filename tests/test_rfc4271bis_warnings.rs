//! Wire-level tests for RFC 4271bis / RFC 7606 / RFC 7607 / RFC 9774
//! validation warning codes, receiver actions, and AS_PATH/NLRI findings.

use bgpkit_parser::error::{validation_rules, BgpValidationWarning, RuleAction, ValidationAction};
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::messages::parse_bgp_update_message;
use bgpkit_parser::{BgpkitParser, DissectedDiagnosticEvent};
use bytes::Bytes;
use std::collections::HashSet;
use std::io::Cursor;

fn build_update(withdrawn: &[u8], attrs: &[u8], announced: &[u8]) -> Bytes {
    let mut msg = Vec::new();
    msg.extend_from_slice(&(withdrawn.len() as u16).to_be_bytes());
    msg.extend_from_slice(withdrawn);
    msg.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    msg.extend_from_slice(attrs);
    msg.extend_from_slice(announced);
    Bytes::from(msg)
}

fn bgp4mp_update_wire(withdrawn: &[u8], attrs: &[u8], announced: &[u8]) -> Vec<u8> {
    let update_body = build_update(withdrawn, attrs, announced);
    let mut bgp_message = vec![0xff; 16];
    bgp_message.extend_from_slice(&((19 + update_body.len()) as u16).to_be_bytes());
    bgp_message.push(BgpMessageType::UPDATE as u8);
    bgp_message.extend_from_slice(&update_body);

    let mut body = Vec::new();
    body.extend_from_slice(&64496u32.to_be_bytes());
    body.extend_from_slice(&64497u32.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&1u16.to_be_bytes());
    body.extend_from_slice(&[192, 0, 2, 1]);
    body.extend_from_slice(&[192, 0, 2, 2]);
    body.extend_from_slice(&bgp_message);

    let header = CommonHeader {
        timestamp: 1_700_000_000,
        microsecond_timestamp: None,
        entry_type: EntryType::BGP4MP,
        entry_subtype: Bgp4MpType::MessageAs4 as u16,
        length: body.len() as u32,
    };
    let mut wire = header.encode().to_vec();
    wire.extend_from_slice(&body);
    wire
}

fn clean_ipv4_attrs() -> Vec<u8> {
    vec![
        0x40, 0x01, 0x01, 0x00, // ORIGIN = IGP
        0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfb, 0xf0, // AS_PATH = [64496]
        0x40, 0x03, 0x04, 192, 0, 2, 254, // NEXT_HOP = 192.0.2.254
    ]
}

fn mp_reach_ipv6_attr(prefix_bytes: &[u8]) -> Vec<u8> {
    // AFI=2 (IPv6), SAFI=1 (Unicast), NH len=16, NH=2001:db8::1, reserved=0, NLRI
    let mut val = vec![
        0x00, 0x02, 0x01, 0x10, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x00,
    ];
    val.extend_from_slice(prefix_bytes);
    let mut attr = vec![0x80, 0x0e, val.len() as u8];
    attr.extend_from_slice(&val);
    attr
}

fn mp_unreach_ipv6_attr(prefix_bytes: &[u8]) -> Vec<u8> {
    let mut val = vec![0x00, 0x02, 0x01];
    val.extend_from_slice(prefix_bytes);
    let mut attr = vec![0x80, 0x0f, val.len() as u8];
    attr.extend_from_slice(&val);
    attr
}

#[test]
fn clean_updates_produce_no_warnings() {
    // Clean IPv4 UPDATE
    let ipv4_msg = build_update(&[], &clean_ipv4_attrs(), &[24, 203, 0, 113]);
    let ipv4 = parse_bgp_update_message(ipv4_msg, false, &AsnLength::Bits32).unwrap();
    assert!(
        ipv4.attributes.validation_warnings().is_empty(),
        "unexpected warnings on clean IPv4 UPDATE: {:?}",
        ipv4.attributes.validation_warnings()
    );

    // Clean IPv6 UPDATE with MP_REACH_NLRI first
    let mut ipv6_attrs = mp_reach_ipv6_attr(&[32, 0x20, 0x01, 0x0d, 0xb8]);
    ipv6_attrs.extend_from_slice(&[
        0x40, 0x01, 0x01, 0x00, // ORIGIN = IGP
        0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfb, 0xf0, // AS_PATH = [64496]
    ]);
    let ipv6_msg = build_update(&[], &ipv6_attrs, &[]);
    let ipv6 = parse_bgp_update_message(ipv6_msg, false, &AsnLength::Bits32).unwrap();
    assert!(
        ipv6.attributes.validation_warnings().is_empty(),
        "unexpected warnings on clean IPv6 UPDATE: {:?}",
        ipv6.attributes.validation_warnings()
    );
}

#[test]
fn wire_as_path_contains_as0() {
    let attrs = vec![
        0x40, 0x01, 0x01, 0x00, // ORIGIN
        // AS_PATH: AS_SEQUENCE [64496, 0]
        0x40, 0x02, 0x0a, 0x02, 0x02, 0x00, 0x00, 0xfb, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x40, 0x03,
        0x04, 192, 0, 2, 254, // NEXT_HOP
    ];
    let msg = build_update(&[], &attrs, &[24, 203, 0, 113]);
    let update = parse_bgp_update_message(msg, false, &AsnLength::Bits32).unwrap();

    // Path is still decoded losslessly.
    let path = update.attributes.as_path().expect("AS_PATH decoded");
    assert_eq!(path.segments.len(), 1);
    assert_eq!(
        update.attributes.validation_warnings(),
        &[BgpValidationWarning::AsPathContainsAs0]
    );
    assert_eq!(
        update.attributes.validation_warnings()[0].code(),
        "as_path_contains_as0"
    );
    assert_eq!(
        update.attributes.validation_warnings()[0].action(),
        ValidationAction::TreatAsWithdraw
    );
}

#[test]
fn wire_as4_path_contains_as0() {
    let attrs = vec![
        0x40, 0x01, 0x01, 0x00, // ORIGIN
        // 2-octet AS_PATH: AS_SEQUENCE [23456]
        0x40, 0x02, 0x04, 0x02, 0x01, 0x5b, 0xa0, 0x40, 0x03, 0x04, 192, 0, 2, 254, // NEXT_HOP
        // AS4_PATH (optional transitive, type 17): AS_SEQUENCE [0]
        0xc0, 0x11, 0x06, 0x02, 0x01, 0x00, 0x00, 0x00, 0x00,
    ];
    let msg = build_update(&[], &attrs, &[24, 203, 0, 113]);
    let update = parse_bgp_update_message(msg, false, &AsnLength::Bits16).unwrap();

    assert!(update.attributes.get_attr(AttrType::AS4_PATH).is_some());
    assert_eq!(
        update.attributes.validation_warnings(),
        &[BgpValidationWarning::As4PathContainsAs0]
    );
    assert_eq!(
        update.attributes.validation_warnings()[0].code(),
        "as4_path_contains_as0"
    );
    assert_eq!(
        update.attributes.validation_warnings()[0].action(),
        ValidationAction::AttributeDiscard
    );
}

#[test]
fn wire_aggregator_and_as4_aggregator_contain_as0() {
    // AGGREGATOR (type 7) with AS 0
    let mut attrs = clean_ipv4_attrs();
    attrs.extend_from_slice(&[0xc0, 0x07, 0x08, 0, 0, 0, 0, 192, 0, 2, 1]);
    let msg = build_update(&[], &attrs, &[24, 203, 0, 113]);
    let update = parse_bgp_update_message(msg, false, &AsnLength::Bits32).unwrap();
    assert_eq!(
        update.attributes.validation_warnings(),
        &[BgpValidationWarning::AggregatorContainsAs0 {
            attr_type: AttrType::AGGREGATOR
        }]
    );
    assert_eq!(
        update.attributes.validation_warnings()[0].action(),
        ValidationAction::AttributeDiscard
    );

    // AS4_AGGREGATOR (type 18) with AS 0
    let mut attrs4 = clean_ipv4_attrs();
    attrs4.extend_from_slice(&[0xc0, 0x12, 0x08, 0, 0, 0, 0, 192, 0, 2, 1]);
    let msg4 = build_update(&[], &attrs4, &[24, 203, 0, 113]);
    let update4 = parse_bgp_update_message(msg4, false, &AsnLength::Bits32).unwrap();
    assert_eq!(
        update4.attributes.validation_warnings(),
        &[BgpValidationWarning::AggregatorContainsAs0 {
            attr_type: AttrType::AS4_AGGREGATOR
        }]
    );
    assert_eq!(
        update4.attributes.validation_warnings()[0].code(),
        "aggregator_contains_as0"
    );
    assert_eq!(
        update4.attributes.validation_warnings()[0].action(),
        ValidationAction::AttributeDiscard
    );
}

#[test]
fn wire_as_path_contains_as_set_and_confed_set() {
    // AS_SET in AS_PATH
    let attrs_set = vec![
        0x40, 0x01, 0x01, 0x00, // ORIGIN
        // AS_PATH: AS_SET [64496]
        0x40, 0x02, 0x06, 0x01, 0x01, 0x00, 0x00, 0xfb, 0xf0, 0x40, 0x03, 0x04, 192, 0, 2, 254,
    ];
    let msg = build_update(&[], &attrs_set, &[24, 203, 0, 113]);
    let update = parse_bgp_update_message(msg, false, &AsnLength::Bits32).unwrap();
    assert!(update.attributes.as_path().is_some());
    assert_eq!(
        update.attributes.validation_warnings(),
        &[BgpValidationWarning::AsPathContainsAsSet {
            attr_type: AttrType::AS_PATH
        }]
    );
    assert_eq!(
        update.attributes.validation_warnings()[0].action(),
        ValidationAction::TreatAsWithdraw
    );

    // AS_CONFED_SET in AS_PATH
    let attrs_confed = vec![
        0x40, 0x01, 0x01, 0x00, // ORIGIN
        // AS_PATH: AS_CONFED_SET [64496]
        0x40, 0x02, 0x06, 0x04, 0x01, 0x00, 0x00, 0xfb, 0xf0, 0x40, 0x03, 0x04, 192, 0, 2, 254,
    ];
    let msg_c = build_update(&[], &attrs_confed, &[24, 203, 0, 113]);
    let update_c = parse_bgp_update_message(msg_c, false, &AsnLength::Bits32).unwrap();
    assert!(update_c.attributes.as_path().is_some());
    assert_eq!(
        update_c.attributes.validation_warnings(),
        &[BgpValidationWarning::AsPathContainsConfedSet {
            attr_type: AttrType::AS_PATH
        }]
    );
    assert_eq!(
        update_c.attributes.validation_warnings()[0].action(),
        ValidationAction::TreatAsWithdraw
    );

    // AS_SET and AS_CONFED_SET in AS4_PATH
    let mut attrs_as4 = vec![
        0x40, 0x01, 0x01, 0x00, // ORIGIN
        0x40, 0x02, 0x04, 0x02, 0x01, 0x5b, 0xa0, // 2-octet AS_PATH [23456]
        0x40, 0x03, 0x04, 192, 0, 2, 254,
    ];
    // AS4_PATH: AS_SET [64496] + AS_CONFED_SET [64497]
    attrs_as4.extend_from_slice(&[
        0xc0, 0x11, 0x0c, 0x01, 0x01, 0x00, 0x00, 0xfb, 0xf0, 0x04, 0x01, 0x00, 0x00, 0xfb, 0xf1,
    ]);
    let msg_as4 = build_update(&[], &attrs_as4, &[24, 203, 0, 113]);
    let update_as4 = parse_bgp_update_message(msg_as4, false, &AsnLength::Bits16).unwrap();
    assert_eq!(
        update_as4.attributes.validation_warnings(),
        &[
            BgpValidationWarning::AsPathContainsAsSet {
                attr_type: AttrType::AS4_PATH
            },
            BgpValidationWarning::As4PathConfedSegmentsDiscarded { removed: 1 },
        ]
    );
    // RFC 6793 §6: the AS_CONFED_SET segment is removed at merge time, while
    // the stored AS4_PATH attribute stays lossless.
    let as4_path = update_as4.attributes.as4_path().expect("AS4_PATH decoded");
    assert_eq!(as4_path.segments.len(), 2);
    assert!(matches!(as4_path.segments[0], AsPathSegment::AsSet(_)));
    assert!(matches!(as4_path.segments[1], AsPathSegment::ConfedSet(_)));
    assert_eq!(
        update_as4.attributes.effective_as_path(),
        Some(AsPath::from_segments(vec![AsPathSegment::AsSet(
            smallvec::smallvec![Asn::new_32bit(64496)]
        )]))
    );
}

#[test]
fn wire_unknown_attribute_optional_bit_clear() {
    let mut attrs = clean_ipv4_attrs();
    // Unknown attribute type 250 with the Optional bit clear (flags 0x40).
    attrs.extend_from_slice(&[0x40, 250, 1, 0xaa]);
    let msg = build_update(&[], &attrs, &[24, 203, 0, 113]);
    let update = parse_bgp_update_message(msg, false, &AsnLength::Bits32).unwrap();
    assert_eq!(
        update.attributes.validation_warnings(),
        &[BgpValidationWarning::UnrecognizedWellKnownAttribute {
            attr_type_code: 250
        }]
    );
    assert_eq!(
        update.attributes.validation_warnings()[0].action(),
        ValidationAction::TreatAsWithdraw
    );

    // With the Optional bit set the same unknown attribute is valid.
    let mut attrs = clean_ipv4_attrs();
    attrs.extend_from_slice(&[0xc0, 250, 1, 0xaa]);
    let msg = build_update(&[], &attrs, &[24, 203, 0, 113]);
    let update = parse_bgp_update_message(msg, false, &AsnLength::Bits32).unwrap();
    assert!(update.attributes.validation_warnings().is_empty());
}

#[test]
fn wire_as4_aggregator_length_six() {
    let mut attrs = clean_ipv4_attrs();
    // AS4_AGGREGATOR must be 8 octets: 4-octet ASN + 4-octet identifier.
    attrs.extend_from_slice(&[0xc0, 18, 6, 0, 0, 0, 1, 192, 0]);
    let msg = build_update(&[], &attrs, &[24, 203, 0, 113]);
    let update = parse_bgp_update_message(msg, false, &AsnLength::Bits32).unwrap();
    assert_eq!(
        update.attributes.validation_warnings().len(),
        1,
        "warnings: {:?}",
        update.attributes.validation_warnings()
    );
    assert!(
        matches!(
            &update.attributes.validation_warnings()[0],
            BgpValidationWarning::OptionalAttributeError {
                attr_type: AttrType::AS4_AGGREGATOR,
                ..
            }
        ),
        "warnings: {:?}",
        update.attributes.validation_warnings()
    );
    assert_eq!(
        update.attributes.validation_warnings()[0].action(),
        ValidationAction::AttributeDiscard
    );
    assert_eq!(
        update.attributes.aggregate_validation_action(),
        ValidationAction::AttributeDiscard
    );
    assert!(update.attributes.aggregator().is_none());
    let raw = update
        .attributes
        .get_attr(AttrType::AS4_AGGREGATOR)
        .unwrap();
    assert!(matches!(&raw.value, AttributeValue::Raw(r) if r.code == 18 && r.bytes.len() == 6));
    let encoded = update.attributes.encode(AsnLength::Bits32).unwrap();
    assert!(
        encoded.windows(3).any(|w| w == [0xc0, 18, 6]),
        "the 6-octet attribute must re-encode losslessly"
    );
}

#[test]
fn wire_reserved_attribute_type_zero_optional_bit_clear() {
    let mut attrs = clean_ipv4_attrs();
    attrs.extend_from_slice(&[0x40, 0, 1, 0x01]);
    let msg = build_update(&[], &attrs, &[24, 203, 0, 113]);
    let update = parse_bgp_update_message(msg, false, &AsnLength::Bits32).unwrap();
    assert_eq!(
        update.attributes.validation_warnings(),
        &[BgpValidationWarning::UnrecognizedWellKnownAttribute { attr_type_code: 0 }]
    );
    assert_eq!(
        update.attributes.validation_warnings()[0].action(),
        ValidationAction::TreatAsWithdraw
    );
}

#[test]
fn wire_mp_attribute_not_first() {
    let mut attrs = vec![
        0x40, 0x01, 0x01, 0x00, // ORIGIN first
        0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfb, 0xf0, // AS_PATH
    ];
    attrs.extend_from_slice(&mp_reach_ipv6_attr(&[32, 0x20, 0x01, 0x0d, 0xb8]));
    let msg = build_update(&[], &attrs, &[]);
    let update = parse_bgp_update_message(msg, false, &AsnLength::Bits32).unwrap();

    assert_eq!(
        update.attributes.validation_warnings(),
        &[BgpValidationWarning::MpAttributeNotFirst {
            attr_type: AttrType::MP_REACHABLE_NLRI
        }]
    );
    assert_eq!(
        update.attributes.validation_warnings()[0].action(),
        ValidationAction::None
    );

    // MP_UNREACH_NLRI after ORIGIN
    let mut unreach_attrs = vec![0x40, 0x01, 0x01, 0x00];
    unreach_attrs.extend_from_slice(&mp_unreach_ipv6_attr(&[32, 0x20, 0x01, 0x0d, 0xb8]));
    let msg_u = build_update(&[], &unreach_attrs, &[]);
    let update_u = parse_bgp_update_message(msg_u, false, &AsnLength::Bits32).unwrap();
    assert_eq!(
        update_u.attributes.validation_warnings(),
        &[BgpValidationWarning::MpAttributeNotFirst {
            attr_type: AttrType::MP_UNREACHABLE_NLRI
        }]
    );
}

#[test]
fn wire_multiple_nlri_carriers() {
    // Classic WITHDRAWN ROUTES + classic NLRI
    let msg = build_update(&[24, 198, 51, 100], &clean_ipv4_attrs(), &[24, 203, 0, 113]);
    let update = parse_bgp_update_message(msg, false, &AsnLength::Bits32).unwrap();
    assert_eq!(
        update.attributes.validation_warnings(),
        &[BgpValidationWarning::MultipleNlriCarriers { carrier_count: 2 }]
    );
    assert_eq!(
        update.attributes.validation_warnings()[0].action(),
        ValidationAction::None
    );

    // MP_REACH_NLRI + MP_UNREACH_NLRI
    let mut mp_attrs = mp_reach_ipv6_attr(&[32, 0x20, 0x01, 0x0d, 0xb8]);
    mp_attrs.extend_from_slice(&mp_unreach_ipv6_attr(&[32, 0x20, 0x01, 0x0d, 0xb9]));
    mp_attrs.extend_from_slice(&[
        0x40, 0x01, 0x01, 0x00, // ORIGIN
        0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfb, 0xf0, // AS_PATH
    ]);
    let msg_mp = build_update(&[], &mp_attrs, &[]);
    let update_mp = parse_bgp_update_message(msg_mp, false, &AsnLength::Bits32).unwrap();
    assert!(update_mp
        .attributes
        .validation_warnings()
        .contains(&BgpValidationWarning::MultipleNlriCarriers { carrier_count: 2 }));
}

#[test]
fn wire_reserved_attribute_flags() {
    // Low reserved bit set on ORIGIN (0x41 instead of 0x40) and on unknown attr 200 (0xc2)
    let attrs = vec![
        0x41, 0x01, 0x01, 0x00, // ORIGIN with reserved bit 0x01
        0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfb, 0xf0, // AS_PATH
        0x40, 0x03, 0x04, 192, 0, 2, 254, // NEXT_HOP
        0xc2, 200, 0x01, 0xaa, // Unknown optional transitive attr with reserved bit 0x02
    ];
    let msg = build_update(&[], &attrs, &[24, 203, 0, 113]);
    let update = parse_bgp_update_message(msg, false, &AsnLength::Bits32).unwrap();

    assert_eq!(
        update.attributes.validation_warnings(),
        &[
            BgpValidationWarning::ReservedAttributeFlags {
                attr_type: AttrType::ORIGIN,
                flags: 0x41,
            },
            BgpValidationWarning::ReservedAttributeFlags {
                attr_type: AttrType::Unknown(200),
                flags: 0xc2,
            },
        ]
    );
    for w in update.attributes.validation_warnings() {
        assert_eq!(w.code(), "reserved_attribute_flags");
        assert_eq!(w.action(), ValidationAction::None);
    }
}

#[test]
fn wire_trailing_bits_nonzero_emitted_per_section() {
    // Two classic prefixes with non-zero trailing bits (10.0.15.0/20 and 10.1.7.0/20) plus one clean prefix
    let announced = [
        20, 10, 0, 0x0f, // non-zero trailing bits
        24, 203, 0, 113, // clean
        20, 10, 1, 0x07, // non-zero trailing bits
    ];
    let msg = build_update(&[], &clean_ipv4_attrs(), &announced);
    let update = parse_bgp_update_message(msg, false, &AsnLength::Bits32).unwrap();

    assert_eq!(update.announced_prefixes.len(), 3);
    assert_eq!(
        update.attributes.validation_warnings(),
        &[BgpValidationWarning::TrailingBitsNonZero {
            nlri_type: "announced",
            attr_occurrence: 0,
            affected_prefixes: 2,
        }]
    );
    assert_eq!(
        update.attributes.validation_warnings()[0].code(),
        "trailing_bits_nonzero"
    );
    assert_eq!(
        update.attributes.validation_warnings()[0].action(),
        ValidationAction::None
    );

    // Classic withdrawn prefix with non-zero trailing bits (198.51.100.15/28 -> 0x0f host bits)
    let withdrawn_msg = build_update(&[28, 198, 51, 100, 0x0f], &[], &[]);
    let withdrawn = parse_bgp_update_message(withdrawn_msg, false, &AsnLength::Bits32).unwrap();
    assert_eq!(withdrawn.withdrawn_prefixes.len(), 1);
    assert_eq!(
        withdrawn.attributes.validation_warnings(),
        &[BgpValidationWarning::TrailingBitsNonZero {
            nlri_type: "withdrawn",
            attr_occurrence: 0,
            affected_prefixes: 1,
        }]
    );

    // MP_REACH_NLRI IPv6 prefix with non-zero trailing bits (2001:db8:f00::/36)
    let mut ipv6_attrs = mp_reach_ipv6_attr(&[36, 0x20, 0x01, 0x0d, 0xb8, 0x0f]);
    ipv6_attrs.extend_from_slice(&[
        0x40, 0x01, 0x01, 0x00, // ORIGIN
        0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfb, 0xf0, // AS_PATH
    ]);
    let ipv6_msg = build_update(&[], &ipv6_attrs, &[]);
    let ipv6 = parse_bgp_update_message(ipv6_msg, false, &AsnLength::Bits32).unwrap();
    assert_eq!(
        ipv6.attributes.validation_warnings(),
        &[BgpValidationWarning::TrailingBitsNonZero {
            nlri_type: "mp_reach",
            attr_occurrence: 0,
            affected_prefixes: 1,
        }]
    );

    // MP_UNREACH_NLRI IPv6 prefix with non-zero trailing bits (2001:db8:f00::/36)
    let ipv6_unreach_attrs = mp_unreach_ipv6_attr(&[36, 0x20, 0x01, 0x0d, 0xb8, 0x0f]);
    let ipv6_unreach_msg = build_update(&[], &ipv6_unreach_attrs, &[]);
    let ipv6_unreach =
        parse_bgp_update_message(ipv6_unreach_msg, false, &AsnLength::Bits32).unwrap();
    assert_eq!(
        ipv6_unreach.attributes.validation_warnings(),
        &[BgpValidationWarning::TrailingBitsNonZero {
            nlri_type: "mp_unreach",
            attr_occurrence: 0,
            affected_prefixes: 1,
        }]
    );
}

#[test]
fn table_dump_v2_rib_entry_does_not_emit_mp_attribute_not_first() {
    // TABLE_DUMP_V2 RIB_IPV6_UNICAST record with ORIGIN and AS_PATH before MP_REACH_NLRI.
    // RIB entries are not BGP UPDATE wire messages, so MpAttributeNotFirst must not fire.
    let mut attrs = vec![
        0x40, 0x01, 0x01, 0x00, // ORIGIN = IGP
        0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfb, 0xf0, // AS_PATH = [64496]
    ];
    // RFC 6396 §4.3.4 compact MP_REACH_NLRI (NH len=16, NH=2001:db8::1)
    attrs.extend_from_slice(&[
        0x80, 0x0e, 0x11, 0x10, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    ]);

    let mut body = Vec::new();
    body.extend_from_slice(&1u32.to_be_bytes()); // sequence_number
    body.extend_from_slice(&[32, 0x20, 0x01, 0x0d, 0xb8]); // prefix 2001:db8::/32
    body.extend_from_slice(&1u16.to_be_bytes()); // entry_count = 1
    body.extend_from_slice(&0u16.to_be_bytes()); // peer_index
    body.extend_from_slice(&1_700_000_000u32.to_be_bytes()); // originated_time
    body.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    body.extend_from_slice(&attrs);

    let header = CommonHeader {
        timestamp: 1_700_000_000,
        microsecond_timestamp: None,
        entry_type: EntryType::TABLE_DUMP_V2,
        entry_subtype: TableDumpV2Type::RibIpv6Unicast as u16,
        length: body.len() as u32,
    };
    let mut wire = header.encode().to_vec();
    wire.extend_from_slice(&body);

    let record = BgpkitParser::from_reader(Cursor::new(wire))
        .into_record_iter()
        .next()
        .expect("expected TABLE_DUMP_V2 record");
    let rib = match record.message {
        MrtMessage::TableDumpV2Message(TableDumpV2Message::RibAfi(rib)) => rib,
        other => panic!("expected RibAfi, got {other:?}"),
    };
    assert_eq!(rib.rib_entries.len(), 1);
    assert!(
        !rib.rib_entries[0]
            .attributes
            .validation_warnings()
            .iter()
            .any(|w| matches!(w, BgpValidationWarning::MpAttributeNotFirst { .. })),
        "TABLE_DUMP_V2 RIB entry must not emit MpAttributeNotFirst, got {:?}",
        rib.rib_entries[0].attributes.validation_warnings()
    );
}

#[test]
fn attribute_length_overrun_maps_to_treat_as_withdraw() {
    // RFC 7606 §4: an attribute whose declared length exceeds remaining Total Path
    // Attribute Length is Treat-as-Withdraw, even for optional attributes like AGGREGATOR
    // or unknown attributes whose ordinary parse errors are AttributeDiscard.
    let mut attrs = clean_ipv4_attrs();
    // AGGREGATOR (type 7, optional transitive) claiming 8 bytes with only 3 bytes remaining
    attrs.extend_from_slice(&[0xc0, 0x07, 0x08, 0x00, 0x01, 0x02]);
    let msg = build_update(&[], &attrs, &[24, 203, 0, 113]);
    let update = parse_bgp_update_message(msg, false, &AsnLength::Bits32).unwrap();

    let overrun = update
        .attributes
        .validation_warnings()
        .iter()
        .find(|w| matches!(w, BgpValidationWarning::MalformedAttributeList { .. }))
        .expect("expected MalformedAttributeList on attribute length overrun");
    assert_eq!(overrun.action(), ValidationAction::TreatAsWithdraw);
}

#[test]
fn end_of_rib_tolerates_reserved_attribute_flags() {
    // Valid IPv6 unicast EoR: empty MP_UNREACH_NLRI with a low reserved flag bit set (0x81).
    // RFC 4271 §4.3 says receivers must ignore reserved flag bits, so this is still a valid EoR.
    let eor_attrs = [0x81, 0x0f, 0x03, 0x00, 0x02, 0x01];
    let msg = build_update(&[], &eor_attrs, &[]);
    let update = parse_bgp_update_message(msg, false, &AsnLength::Bits32).unwrap();

    assert_eq!(
        update.attributes.validation_warnings(),
        &[BgpValidationWarning::ReservedAttributeFlags {
            attr_type: AttrType::MP_UNREACHABLE_NLRI,
            flags: 0x81,
        }]
    );
    assert!(
        update.is_end_of_rib(),
        "valid EoR with ignored reserved flag bit must still be recognized as EoR"
    );

    // By contrast, an actionable warning (AttributeFlagsError: transitive bit set on MP_UNREACH_NLRI)
    // must still prevent EoR recognition.
    let bad_eor_attrs = [0xc0, 0x0f, 0x03, 0x00, 0x02, 0x01];
    let bad_msg = build_update(&[], &bad_eor_attrs, &[]);
    let bad_update = parse_bgp_update_message(bad_msg, false, &AsnLength::Bits32).unwrap();
    assert!(!bad_update.is_end_of_rib());
}

#[test]
fn diagnostic_dissection_spans_new_warnings() {
    // Wire UPDATE carrying AS 0 + AS_SET in AS_PATH and reserved flag bit on ORIGIN.
    let attrs = vec![
        0x41, 0x01, 0x01, 0x00, // ORIGIN with reserved bit
        0x40, 0x02, 0x0a, 0x01, 0x02, 0, 0, 0, 0, 0, 0, 0xfb, 0xf0, // AS_SET [0, 64496]
        0x40, 0x03, 0x04, 192, 0, 2, 254,
    ];
    let wire = bgp4mp_update_wire(&[], &attrs, &[20, 10, 0, 0x0f]);
    let mut iter = BgpkitParser::from_reader(Cursor::new(wire))
        .into_diagnostic_iter()
        .with_dissection();
    match iter.next().unwrap() {
        DissectedDiagnosticEvent::Record { warnings, tree, .. } => {
            let origin_span = tree.find("bgp.attr.1").unwrap().span();
            let as_path_span = tree.find("bgp.attr.2").unwrap().span();
            let nlri_span = tree.find("bgp.update.nlri").unwrap().span();

            assert!(warnings.iter().any(|sw| {
                matches!(
                    sw.warning,
                    BgpValidationWarning::ReservedAttributeFlags {
                        attr_type: AttrType::ORIGIN,
                        flags: 0x41
                    }
                ) && sw.span == origin_span
            }));
            assert!(warnings.iter().any(|sw| {
                matches!(sw.warning, BgpValidationWarning::AsPathContainsAs0)
                    && sw.span == as_path_span
            }));
            assert!(warnings.iter().any(|sw| {
                matches!(
                    sw.warning,
                    BgpValidationWarning::AsPathContainsAsSet {
                        attr_type: AttrType::AS_PATH
                    }
                ) && sw.span == as_path_span
            }));
            assert!(warnings.iter().any(|sw| {
                matches!(
                    sw.warning,
                    BgpValidationWarning::TrailingBitsNonZero {
                        nlri_type: "announced",
                        attr_occurrence: 0,
                        affected_prefixes: 1,
                    }
                ) && sw.span == nlri_span
            }));
        }
        event => panic!("expected dissected record, got {event:?}"),
    }
}

#[test]
fn diagnostic_dissection_spans_duplicate_mp_and_trailing_bits_source() {
    // 1. Duplicate MP_REACH_NLRI: first is valid at index 0, second appears after ORIGIN.
    // MpAttributeNotFirst must attach to the second bgp.attr.14, not the first.
    let mut dup_attrs = mp_reach_ipv6_attr(&[32, 0x20, 0x01, 0x0d, 0xb8]);
    dup_attrs.extend_from_slice(&[
        0x40, 0x01, 0x01, 0x00, // ORIGIN
        0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfb, 0xf0, // AS_PATH
    ]);
    dup_attrs.extend_from_slice(&mp_reach_ipv6_attr(&[32, 0x20, 0x01, 0x0d, 0xb9]));
    let dup_wire = bgp4mp_update_wire(&[], &dup_attrs, &[]);
    let mut iter = BgpkitParser::from_reader(Cursor::new(dup_wire))
        .into_diagnostic_iter()
        .with_dissection();
    match iter.next().unwrap() {
        DissectedDiagnosticEvent::Record { warnings, tree, .. } => {
            let mut mp_nodes = Vec::new();
            tree.find_all("bgp.attr.14", &mut mp_nodes);
            assert_eq!(mp_nodes.len(), 2);
            let first_span = mp_nodes[0].span();
            let second_span = mp_nodes[1].span();
            assert_ne!(first_span, second_span);

            let mp_not_first = warnings
                .iter()
                .find(|sw| {
                    matches!(
                        sw.warning,
                        BgpValidationWarning::MpAttributeNotFirst {
                            attr_type: AttrType::MP_REACHABLE_NLRI
                        }
                    )
                })
                .expect("expected MpAttributeNotFirst warning");
            assert_eq!(
                mp_not_first.span, second_span,
                "MpAttributeNotFirst must anchor to the duplicate MP_REACH_NLRI, not the first"
            );
        }
        event => panic!("expected dissected record, got {event:?}"),
    }

    // 2. TrailingBitsNonZero in withdrawn_routes while classic announced NLRI is clean:
    // must anchor to bgp.update.withdrawn_routes, not bgp.update.nlri.
    let wd_wire = bgp4mp_update_wire(
        &[28, 198, 51, 100, 0x0f],
        &clean_ipv4_attrs(),
        &[24, 203, 0, 113],
    );
    let mut iter = BgpkitParser::from_reader(Cursor::new(wd_wire))
        .into_diagnostic_iter()
        .with_dissection();
    match iter.next().unwrap() {
        DissectedDiagnosticEvent::Record { warnings, tree, .. } => {
            let withdrawn_span = tree.find("bgp.update.withdrawn_routes").unwrap().span();
            let nlri_span = tree.find("bgp.update.nlri").unwrap().span();
            assert_ne!(withdrawn_span, nlri_span);

            let trailing = warnings
                .iter()
                .find(|sw| {
                    matches!(
                        sw.warning,
                        BgpValidationWarning::TrailingBitsNonZero {
                            nlri_type: "withdrawn",
                            attr_occurrence: 0,
                            affected_prefixes: 1,
                        }
                    )
                })
                .expect("expected TrailingBitsNonZero for withdrawn");
            assert_eq!(trailing.span, withdrawn_span);
        }
        event => panic!("expected dissected record, got {event:?}"),
    }

    // 3. TrailingBitsNonZero in MP_UNREACH_NLRI anchors to bgp.attr.15. A clean
    // classic announced NLRI is present so the assertion cannot pass by picking
    // whichever NLRI section happens to come first.
    let unreach_attrs = mp_unreach_ipv6_attr(&[36, 0x20, 0x01, 0x0d, 0xb8, 0x0f]);
    let unreach_wire = bgp4mp_update_wire(&[], &unreach_attrs, &[24, 203, 0, 113]);
    let mut iter = BgpkitParser::from_reader(Cursor::new(unreach_wire))
        .into_diagnostic_iter()
        .with_dissection();
    match iter.next().unwrap() {
        DissectedDiagnosticEvent::Record { warnings, tree, .. } => {
            let nlri_span = tree.find("bgp.update.nlri").unwrap().span();
            let mp_unreach_span = tree.find("bgp.attr.15").unwrap().span();
            assert_ne!(nlri_span, mp_unreach_span);
            let trailing = warnings
                .iter()
                .find(|sw| {
                    matches!(
                        sw.warning,
                        BgpValidationWarning::TrailingBitsNonZero {
                            nlri_type: "mp_unreach",
                            attr_occurrence: 0,
                            affected_prefixes: 1,
                        }
                    )
                })
                .expect("expected TrailingBitsNonZero for mp_unreach");
            assert_eq!(trailing.span, mp_unreach_span);
        }
        event => panic!("expected dissected record, got {event:?}"),
    }

    // 4. Duplicate MP_REACH_NLRI: trailing-bits warning anchors to the occurrence
    // that carried the offending prefix, not unconditionally to the last duplicate.
    for (first_bad, expected_index) in [(true, 0usize), (false, 1usize)] {
        let first: &[u8] = if first_bad {
            &[36, 0x20, 0x01, 0x0d, 0xb8, 0x0f]
        } else {
            &[32, 0x20, 0x01, 0x0d, 0xb8]
        };
        let second: &[u8] = if first_bad {
            &[32, 0x20, 0x01, 0x0d, 0xb9]
        } else {
            &[36, 0x20, 0x01, 0x0d, 0xb9, 0x0f]
        };
        let mut attrs = mp_reach_ipv6_attr(first);
        attrs.extend_from_slice(&[
            0x40, 0x01, 0x01, 0x00, // ORIGIN
            0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfb, 0xf0, // AS_PATH
        ]);
        attrs.extend_from_slice(&mp_reach_ipv6_attr(second));
        let wire = bgp4mp_update_wire(&[], &attrs, &[]);
        let mut iter = BgpkitParser::from_reader(Cursor::new(wire))
            .into_diagnostic_iter()
            .with_dissection();
        match iter.next().unwrap() {
            DissectedDiagnosticEvent::Record { warnings, tree, .. } => {
                let mut mp_nodes = Vec::new();
                tree.find_all("bgp.attr.14", &mut mp_nodes);
                assert_eq!(mp_nodes.len(), 2);
                let trailing = warnings
                    .iter()
                    .find(|sw| {
                        matches!(
                            sw.warning,
                            BgpValidationWarning::TrailingBitsNonZero {
                                nlri_type: "mp_reach",
                                ..
                            }
                        )
                    })
                    .expect("expected TrailingBitsNonZero for mp_reach");
                match trailing.warning {
                    BgpValidationWarning::TrailingBitsNonZero {
                        attr_occurrence,
                        affected_prefixes,
                        ..
                    } => {
                        assert_eq!(attr_occurrence, expected_index);
                        assert_eq!(affected_prefixes, 1);
                    }
                    _ => unreachable!("filtered to TrailingBitsNonZero"),
                }
                assert_eq!(trailing.span, mp_nodes[expected_index].span());
            }
            event => panic!("expected dissected record, got {event:?}"),
        }
    }

    // 5. Duplicate MP_UNREACH_NLRI: same anchoring guarantee as MP_REACH_NLRI.
    for (first_bad, expected_index) in [(true, 0usize), (false, 1usize)] {
        let first: &[u8] = if first_bad {
            &[36, 0x20, 0x01, 0x0d, 0xb8, 0x0f]
        } else {
            &[32, 0x20, 0x01, 0x0d, 0xb8]
        };
        let second: &[u8] = if first_bad {
            &[32, 0x20, 0x01, 0x0d, 0xb9]
        } else {
            &[36, 0x20, 0x01, 0x0d, 0xb9, 0x0f]
        };
        let mut attrs = mp_unreach_ipv6_attr(first);
        attrs.extend_from_slice(&[
            0x40, 0x01, 0x01, 0x00, // ORIGIN
            0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfb, 0xf0, // AS_PATH
        ]);
        attrs.extend_from_slice(&mp_unreach_ipv6_attr(second));
        let wire = bgp4mp_update_wire(&[], &attrs, &[]);
        let mut iter = BgpkitParser::from_reader(Cursor::new(wire))
            .into_diagnostic_iter()
            .with_dissection();
        match iter.next().unwrap() {
            DissectedDiagnosticEvent::Record { warnings, tree, .. } => {
                let mut unreach_nodes = Vec::new();
                tree.find_all("bgp.attr.15", &mut unreach_nodes);
                assert_eq!(unreach_nodes.len(), 2);
                let trailing = warnings
                    .iter()
                    .find(|sw| {
                        matches!(
                            sw.warning,
                            BgpValidationWarning::TrailingBitsNonZero {
                                nlri_type: "mp_unreach",
                                ..
                            }
                        )
                    })
                    .expect("expected TrailingBitsNonZero for mp_unreach");
                match trailing.warning {
                    BgpValidationWarning::TrailingBitsNonZero {
                        attr_occurrence,
                        affected_prefixes,
                        ..
                    } => {
                        assert_eq!(attr_occurrence, expected_index);
                        assert_eq!(affected_prefixes, 1);
                    }
                    _ => unreachable!("filtered to TrailingBitsNonZero"),
                }
                assert_eq!(trailing.span, unreach_nodes[expected_index].span());
            }
            event => panic!("expected dissected record, got {event:?}"),
        }
    }

    // 6. A raw-fallback MP_REACH_NLRI (parse error retained as Raw) still consumes
    // an occurrence slot: the valid MP_REACH_NLRI after it is occurrence 1.
    let mut raw_attrs = vec![0x80, 0x0e, 0x00]; // MP_REACH_NLRI with empty value
    raw_attrs.extend_from_slice(&[
        0x40, 0x01, 0x01, 0x00, // ORIGIN
        0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfb, 0xf0, // AS_PATH
    ]);
    raw_attrs.extend_from_slice(&mp_reach_ipv6_attr(&[36, 0x20, 0x01, 0x0d, 0xb8, 0x0f]));
    let raw_wire = bgp4mp_update_wire(&[], &raw_attrs, &[]);
    let mut iter = BgpkitParser::from_reader(Cursor::new(raw_wire))
        .into_diagnostic_iter()
        .with_dissection();
    match iter.next().unwrap() {
        DissectedDiagnosticEvent::Record { warnings, tree, .. } => {
            let mut mp_nodes = Vec::new();
            tree.find_all("bgp.attr.14", &mut mp_nodes);
            assert_eq!(mp_nodes.len(), 2);
            let trailing = warnings
                .iter()
                .find(|sw| {
                    matches!(
                        sw.warning,
                        BgpValidationWarning::TrailingBitsNonZero {
                            nlri_type: "mp_reach",
                            ..
                        }
                    )
                })
                .expect("expected TrailingBitsNonZero for mp_reach after raw fallback");
            match trailing.warning {
                BgpValidationWarning::TrailingBitsNonZero {
                    attr_occurrence,
                    affected_prefixes,
                    ..
                } => {
                    assert_eq!(attr_occurrence, 1);
                    assert_eq!(affected_prefixes, 1);
                }
                _ => unreachable!("filtered to TrailingBitsNonZero"),
            }
            assert_eq!(trailing.span, mp_nodes[1].span());
        }
        event => panic!("expected dissected record, got {event:?}"),
    }
}

#[test]
fn trailing_bits_reports_each_offending_mp_occurrence() {
    // Two offending MP_REACH_NLRI attributes emit one warning each, with their
    // occurrence indexes, instead of one aggregated warning.
    let mut attrs = mp_reach_ipv6_attr(&[36, 0x20, 0x01, 0x0d, 0xb8, 0x0f]);
    attrs.extend_from_slice(&[
        0x40, 0x01, 0x01, 0x00, // ORIGIN
        0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfb, 0xf0, // AS_PATH
    ]);
    attrs.extend_from_slice(&mp_reach_ipv6_attr(&[36, 0x20, 0x01, 0x0d, 0xb9, 0x0f]));
    let update =
        parse_bgp_update_message(build_update(&[], &attrs, &[]), false, &AsnLength::Bits32)
            .unwrap();
    let occurrences: Vec<(usize, usize)> = update
        .attributes
        .validation_warnings()
        .iter()
        .filter_map(|warning| match warning {
            BgpValidationWarning::TrailingBitsNonZero {
                nlri_type: "mp_reach",
                attr_occurrence,
                affected_prefixes,
            } => Some((*attr_occurrence, *affected_prefixes)),
            _ => None,
        })
        .collect();
    assert_eq!(occurrences, vec![(0, 1), (1, 1)]);

    // A raw-fallback MP_REACH_NLRI before the offending one shifts its occurrence.
    let mut raw_attrs = vec![0x80, 0x0e, 0x00];
    raw_attrs.extend_from_slice(&[
        0x40, 0x01, 0x01, 0x00, // ORIGIN
        0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfb, 0xf0, // AS_PATH
    ]);
    raw_attrs.extend_from_slice(&mp_reach_ipv6_attr(&[36, 0x20, 0x01, 0x0d, 0xb8, 0x0f]));
    let raw_update = parse_bgp_update_message(
        build_update(&[], &raw_attrs, &[]),
        false,
        &AsnLength::Bits32,
    )
    .unwrap();
    let raw_occurrences: Vec<(usize, usize)> = raw_update
        .attributes
        .validation_warnings()
        .iter()
        .filter_map(|warning| match warning {
            BgpValidationWarning::TrailingBitsNonZero {
                nlri_type: "mp_reach",
                attr_occurrence,
                affected_prefixes,
            } => Some((*attr_occurrence, *affected_prefixes)),
            _ => None,
        })
        .collect();
    assert_eq!(raw_occurrences, vec![(1, 1)]);
}

#[test]
fn warning_codes_and_actions_are_locked_and_exhaustive() {
    let cases: Vec<(BgpValidationWarning, &'static str, ValidationAction)> = vec![
        (
            BgpValidationWarning::AttributeFlagsError {
                attr_type: AttrType::ORIGIN,
                expected_flags: 0x40,
                actual_flags: 0xc0,
            },
            "attribute_flags_error",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::AttributeFlagsError {
                attr_type: AttrType::MP_REACHABLE_NLRI,
                expected_flags: 0x80,
                actual_flags: 0xc0,
            },
            "attribute_flags_error",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::AttributeFlagsError {
                attr_type: AttrType::AGGREGATOR,
                expected_flags: 0xc0,
                actual_flags: 0x40,
            },
            "attribute_flags_error",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::AttributeLengthError {
                attr_type: AttrType::ORIGIN,
                expected_length: Some(1),
                actual_length: 2,
            },
            "attribute_length_error",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::AttributeLengthError {
                attr_type: AttrType::ATOMIC_AGGREGATE,
                expected_length: Some(0),
                actual_length: 1,
            },
            "attribute_length_error",
            ValidationAction::AttributeDiscard,
        ),
        (
            BgpValidationWarning::MissingWellKnownAttribute {
                attr_type: AttrType::ORIGIN,
            },
            "missing_well_known_attribute",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::UnrecognizedWellKnownAttribute {
                attr_type_code: 200,
            },
            "unrecognized_well_known_attribute",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::InvalidOriginAttribute { value: 9 },
            "invalid_origin_attribute",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::InvalidNextHopAttribute {
                reason: "bad".into(),
            },
            "invalid_next_hop_attribute",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::MalformedAsPath {
                reason: "bad".into(),
            },
            "malformed_as_path",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::OptionalAttributeError {
                attr_type: AttrType::MP_UNREACHABLE_NLRI,
                reason: "bad".into(),
            },
            "optional_attribute_error",
            ValidationAction::AfiSafiDisable,
        ),
        (
            BgpValidationWarning::OptionalAttributeError {
                attr_type: AttrType::COMMUNITIES,
                reason: "bad".into(),
            },
            "optional_attribute_error",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::OptionalAttributeError {
                attr_type: AttrType::TRAFFIC_ENGINEERING,
                reason: "bad".into(),
            },
            "optional_attribute_error",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::OptionalAttributeError {
                attr_type: AttrType::TUNNEL_ENCAPSULATION,
                reason: "bad".into(),
            },
            "optional_attribute_error",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::OptionalAttributeError {
                attr_type: AttrType::BGPSEC_PATH,
                reason: "bad".into(),
            },
            "optional_attribute_error",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::OptionalAttributeError {
                attr_type: AttrType::SFP_ATTRIBUTE,
                reason: "bad".into(),
            },
            "optional_attribute_error",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::OptionalAttributeError {
                attr_type: AttrType::PE_DISTINGUISHER_LABELS,
                reason: "bad".into(),
            },
            "optional_attribute_error",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::OptionalAttributeError {
                attr_type: AttrType::AGGREGATOR,
                reason: "bad".into(),
            },
            "optional_attribute_error",
            ValidationAction::AttributeDiscard,
        ),
        (
            BgpValidationWarning::DuplicateAttribute {
                attr_type: AttrType::COMMUNITIES,
            },
            "duplicate_attribute",
            ValidationAction::AttributeDiscard,
        ),
        (
            BgpValidationWarning::DuplicateAttribute {
                attr_type: AttrType::MP_REACHABLE_NLRI,
            },
            "duplicate_attribute",
            ValidationAction::SessionReset,
        ),
        (
            BgpValidationWarning::InvalidNetworkField {
                reason: "bad".into(),
            },
            "invalid_network_field",
            ValidationAction::SessionReset,
        ),
        (
            BgpValidationWarning::MalformedAttributeList {
                reason: "bad".into(),
            },
            "malformed_attribute_list",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::PartialAttributeError {
                attr_type: AttrType::EXTENDED_COMMUNITIES,
                reason: "bad".into(),
            },
            "partial_attribute_error",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::PartialAttributeError {
                attr_type: AttrType::AS4_PATH,
                reason: "bad".into(),
            },
            "partial_attribute_error",
            ValidationAction::AttributeDiscard,
        ),
        (
            BgpValidationWarning::MalformedNlri {
                nlri_type: "announced",
                reason: "bad".into(),
                raw_bytes: vec![0xff],
            },
            "malformed_nlri",
            ValidationAction::SessionReset,
        ),
        (
            BgpValidationWarning::MalformedNlri {
                nlri_type: "withdrawn",
                reason: "bad".into(),
                raw_bytes: vec![0xff],
            },
            "malformed_nlri",
            ValidationAction::SessionReset,
        ),
        (
            BgpValidationWarning::MalformedNlri {
                nlri_type: "mp_reach",
                reason: "bad".into(),
                raw_bytes: vec![0xff],
            },
            "malformed_nlri",
            ValidationAction::AfiSafiDisable,
        ),
        (
            BgpValidationWarning::MalformedNlri {
                nlri_type: "mp_unreach",
                reason: "bad".into(),
                raw_bytes: vec![0xff],
            },
            "malformed_nlri",
            ValidationAction::AfiSafiDisable,
        ),
        (
            BgpValidationWarning::UnknownRouteRefreshSubtype { subtype: 9 },
            "unknown_route_refresh_subtype",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::InvalidRouteRefreshLength {
                subtype: 1,
                length: 6,
            },
            "invalid_route_refresh_length",
            ValidationAction::SessionReset,
        ),
        (
            BgpValidationWarning::OpenMyAsZero,
            "open_my_as_zero",
            ValidationAction::SessionReset,
        ),
        (
            BgpValidationWarning::OpenHoldTimeUnacceptable { hold_time: 1 },
            "open_hold_time_unacceptable",
            ValidationAction::SessionReset,
        ),
        (
            BgpValidationWarning::OpenUnsupportedVersion { version: 5 },
            "open_unsupported_version",
            ValidationAction::SessionReset,
        ),
        (
            BgpValidationWarning::OpenBgpIdentifierZero,
            "open_bgp_identifier_zero",
            ValidationAction::SessionReset,
        ),
        (
            BgpValidationWarning::AsPathContainsAs0,
            "as_path_contains_as0",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::As4PathContainsAs0,
            "as4_path_contains_as0",
            ValidationAction::AttributeDiscard,
        ),
        (
            BgpValidationWarning::AggregatorContainsAs0 {
                attr_type: AttrType::AGGREGATOR,
            },
            "aggregator_contains_as0",
            ValidationAction::AttributeDiscard,
        ),
        (
            BgpValidationWarning::AsPathContainsAsSet {
                attr_type: AttrType::AS_PATH,
            },
            "as_path_contains_as_set",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::AsPathContainsConfedSet {
                attr_type: AttrType::AS_PATH,
            },
            "as_path_contains_confed_set",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::MpAttributeNotFirst {
                attr_type: AttrType::MP_REACHABLE_NLRI,
            },
            "mp_attribute_not_first",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::MultipleNlriCarriers { carrier_count: 2 },
            "multiple_nlri_carriers",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::MultipleAddPathCapabilities {
                capability_count: 2,
            },
            "multiple_add_path_capabilities",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::ReservedAttributeFlags {
                attr_type: AttrType::ORIGIN,
                flags: 0x41,
            },
            "reserved_attribute_flags",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::TrailingBitsNonZero {
                nlri_type: "announced",
                attr_occurrence: 0,
                affected_prefixes: 1,
            },
            "trailing_bits_nonzero",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::DuplicateRoleCapability { role: 3 },
            "duplicate_role_capability",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::ConflictingRoleCapabilities { roles: vec![0, 3] },
            "conflicting_role_capabilities",
            ValidationAction::SessionReset,
        ),
        (
            BgpValidationWarning::NextHopWithOnlyMpReach,
            "next_hop_with_only_mp_reach",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::InvalidMpReachNextHop {
                afi: Afi::Ipv4,
                safi: Safi::MplsVpn,
                next_hop_length: 16,
            },
            "invalid_mp_reach_next_hop",
            ValidationAction::AfiSafiDisable,
        ),
        (
            BgpValidationWarning::MpReachNextHopLengthMismatch {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                next_hop_length: 5,
            },
            "mp_reach_next_hop_length_mismatch",
            ValidationAction::SessionReset,
        ),
        (
            BgpValidationWarning::VpnNextHopNonZeroRd {
                afi: Afi::Ipv4,
                safi: Safi::MplsVpn,
                link_local: false,
            },
            "vpn_next_hop_nonzero_rd",
            ValidationAction::AfiSafiDisable,
        ),
        (
            BgpValidationWarning::TunnelEncapMalformedAttribute {
                reason: "2 trailing octets".to_string(),
            },
            "tunnel_encap_malformed_attribute",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::TunnelEncapMalformedTlv {
                tunnel_type: 8,
                reason: "dangling octet".to_string(),
            },
            "tunnel_encap_malformed_tlv",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::TunnelEncapNoValidTlvs {
                reason: "no TLV".to_string(),
            },
            "tunnel_encap_no_valid_tlvs",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::TunnelEncapMalformedEgressEndpoint {
                tunnel_type: 8,
                reason: "length 8".to_string(),
            },
            "tunnel_encap_malformed_egress_endpoint",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::TunnelEncapMalformedSubTlv {
                tunnel_type: 8,
                sub_tlv_type: 8,
                reason: "port 0".to_string(),
            },
            "tunnel_encap_malformed_sub_tlv",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::TunnelEncapDuplicateSubTlv {
                tunnel_type: 8,
                sub_tlv_type: 7,
            },
            "tunnel_encap_duplicate_sub_tlv",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::TunnelEncapDisregardedSubTlv {
                tunnel_type: 2,
                sub_tlv_type: 8,
                reason: "no outer UDP".to_string(),
            },
            "tunnel_encap_disregarded_sub_tlv",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::FlowSpecNextHopLengthNonZero {
                afi: Afi::Ipv4,
                safi: Safi::FlowSpec,
                next_hop_length: 4,
            },
            "flowspec_next_hop_length_nonzero",
            ValidationAction::AfiSafiDisable,
        ),
        (
            BgpValidationWarning::MalformedFlowSpecNlri {
                afi: Afi::Ipv4,
                safi: Safi::FlowSpec,
                nlri_type: "mp_reach",
                reason: "bad".into(),
            },
            "malformed_flow_spec_nlri",
            ValidationAction::AfiSafiDisable,
        ),
        (
            BgpValidationWarning::FlowSpecNonRecommendedValueLength {
                afi: Afi::Ipv4,
                safi: Safi::FlowSpec,
                nlri_type: "mp_reach",
                component_type: 3,
                value_length: 2,
            },
            "flowspec_non_recommended_value_length",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::PrefixSidMissingLabelIndex,
            "prefix_sid_missing_label_index",
            ValidationAction::AttributeDiscard,
        ),
        (
            BgpValidationWarning::PrefixSidMalformedTlv {
                tlv_type: 1,
                reason: "length 6".to_string(),
            },
            "prefix_sid_malformed_tlv",
            ValidationAction::AttributeDiscard,
        ),
        (
            BgpValidationWarning::PrefixSidTlvIgnoredForFamily {
                tlv_type: 1,
                afi: 1,
                safi: 1,
            },
            "prefix_sid_tlv_ignored_for_family",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::PrefixSidDuplicateTlv { tlv_type: 1 },
            "prefix_sid_duplicate_tlv",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::PrefixSidMalformedSrv6ServiceTlv {
                tlv_type: 5,
                reason: "length 0".to_string(),
            },
            "prefix_sid_malformed_srv6_service_tlv",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::PrefixSidInvalidSidStructure {
                reason: "transposition length 24 exceeds 20".to_string(),
            },
            "prefix_sid_invalid_sid_structure",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::PrefixSidIgnoredSidWithArguments {
                endpoint_behavior: 0x1234,
                argument_length: 16,
            },
            "prefix_sid_ignored_sid_with_arguments",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::BierDuplicateSubDomain { sub_domain: 0 },
            "bier_duplicate_sub_domain",
            ValidationAction::AttributeDiscard,
        ),
        (
            BgpValidationWarning::BierEncapSubTlvIgnored {
                sub_domain: 0,
                sub_tlv_type: 2,
                reason: "label 1048575 + Max SI 1 exceeds the 20-bit range".into(),
            },
            "bier_encap_sub_tlv_ignored",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::BierEncapSubTlvsIgnored {
                sub_domain: None,
                sub_tlv_type: 2,
                reason: "label ranges overlap".into(),
            },
            "bier_encap_sub_tlvs_ignored",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::BierTlvIgnored {
                sub_domain: 0,
                reason: "BitString length 1 is repeated".into(),
            },
            "bier_tlv_ignored",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::BierDuplicateNexthopSubTlv { sub_domain: 0 },
            "bier_duplicate_nexthop_sub_tlv",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::BierMissingEncapsulationSubTlv { sub_domain: 0 },
            "bier_missing_encapsulation_sub_tlv",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::AigpMaxMetricValue,
            "aigp_max_metric_value",
            ValidationAction::AttributeDiscard,
        ),
        (
            BgpValidationWarning::NhcDuplicateCharacteristic { code: 100 },
            "nhc_duplicate_characteristic",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::NhcCharacteristicsOutOfOrder,
            "nhc_characteristics_out_of_order",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::NhcNextHopLessNlri { afi: 1, safi: 133 },
            "nhc_next_hop_less_nlri",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::NhcLinkLocalNextHopWithoutBgpId,
            "nhc_link_local_next_hop_without_bgp_id",
            ValidationAction::AttributeDiscard,
        ),
        (
            BgpValidationWarning::NhcNextHopMismatch {
                update_next_hop: vec![192, 0, 2, 2],
                nhc_next_hop: vec![192, 0, 2, 1],
            },
            "nhc_next_hop_mismatch",
            ValidationAction::AttributeDiscard,
        ),
        (
            BgpValidationWarning::NhcMalformedCharacteristic {
                code: 3,
                reason: "BGPID characteristic length is 4, expected 8".into(),
            },
            "nhc_malformed_characteristic",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::NhcDuplicateBgpId,
            "nhc_duplicate_bgp_id",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::MessageHeaderConnectionNotSynchronized,
            "message_header_connection_not_synchronized",
            ValidationAction::SessionReset,
        ),
        (
            BgpValidationWarning::MessageHeaderLengthTooLarge { length: 4097 },
            "message_header_length_too_large",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::MessageHeaderLengthMismatch {
                declared: 5,
                actual: 9,
            },
            "message_header_length_mismatch",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::DuplicateCapability { capability_code: 2 },
            "duplicate_capability",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::MultipleCapabilitiesParameters { parameter_count: 2 },
            "multiple_capabilities_parameters",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::MultipleGracefulRestartCapabilities {
                capability_count: 2,
            },
            "multiple_graceful_restart_capabilities",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::UnsupportedOptionalParameter { parameter_type: 99 },
            "unsupported_optional_parameter",
            ValidationAction::SessionReset,
        ),
        (
            BgpValidationWarning::MalformedCapabilityValue { capability_code: 1 },
            "malformed_capability_value",
            ValidationAction::SessionReset,
        ),
        (
            BgpValidationWarning::As4PathConfedSegmentsDiscarded { removed: 1 },
            "as4_path_confed_segments_discarded",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::NextHopWithMpReach,
            "next_hop_with_mp_reach",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::NextHopWithoutLegacyNlri,
            "next_hop_without_legacy_nlri",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::BmpMissingRequiredTlv {
                message: "initiation",
                tlv_type: 1,
            },
            "bmp_missing_required_tlv",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::BmpRouteMirroringNoTlvs,
            "bmp_route_mirroring_no_tlvs",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::BmpRouteMirroringErroredPduWithoutBgpMessage,
            "bmp_route_mirroring_errored_pdu_without_bgp_message",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::BmpStatsReportEmpty,
            "bmp_stats_report_empty",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::BgpsecPathMalformed {
                reason: "bad".into(),
            },
            "bgpsec_path_malformed",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::BgpsecPathWithAsPath,
            "bgpsec_path_with_as_path",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::BgpsecUpdateMultiplePrefixes { prefix_count: 2 },
            "bgpsec_update_multiple_prefixes",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::BgpsecPrefixNotInMpReach,
            "bgpsec_prefix_not_in_mp_reach",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::BgpsecSignatureSegmentCountMismatch {
                algorithm_suite: 1,
                secure_path_segments: 2,
                signature_segments: 1,
            },
            "bgpsec_signature_segment_count_mismatch",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::BgpsecSecurePathUnassignedFlags { flags: 0x02 },
            "bgpsec_secure_path_unassigned_flags",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::LlgrWithoutGracefulRestart,
            "llgr_without_graceful_restart",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::InvalidShutdownCommunicationSubcode { subcode: 3 },
            "invalid_shutdown_communication_subcode",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::ShutdownCommunicationMalformedLength {
                declared: 4,
                actual: 2,
            },
            "shutdown_communication_malformed_length",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::ShutdownCommunicationInvalidUtf8 {
                reason: "invalid".into(),
            },
            "shutdown_communication_invalid_utf8",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::UnexpectedMessageTypeDataLength {
                subcode: 3,
                length: 0,
            },
            "unexpected_message_type_data_length",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::TransportClassInvalidExtendedCommunity {
                subtype: 3,
                transitive: true,
            },
            "transport_class_invalid_extended_community",
            ValidationAction::TreatAsWithdraw,
        ),
        (
            BgpValidationWarning::FlowSpecRedirectToIpv4Ignored,
            "flowspec_redirect_to_ipv4_ignored",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::FlowSpecRedirectToIpv6Ignored,
            "flowspec_redirect_to_ipv6_ignored",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::ClassfulTransportPrefixSidTransposition,
            "classful_transport_prefix_sid_transposition",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::BmpStatsInvalidLength {
                stat_type: 18,
                stat_len: 4,
                expected: 8,
            },
            "bmp_stats_invalid_length",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::BmpStatsDuplicateGlobal { stat_type: 20 },
            "bmp_stats_duplicate_global",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::BmpStatsDuplicateAfiSafi {
                stat_type: 21,
                afi: 1,
                safi: 1,
            },
            "bmp_stats_duplicate_afi_safi",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::BmpStatsPeerTypeMismatch { stat_type: 18 },
            "bmp_stats_peer_type_mismatch",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::BmpStatsCountDiscrepancy {
                global_stat_type: 18,
                global_value: 100,
                per_afi_sum: 50,
            },
            "bmp_stats_count_discrepancy",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::BmpPeerUpInvalidVrTableNameLength { info_len: 0 },
            "bmp_peer_up_invalid_vr_table_name_length",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::BmpPeerUpInvalidVrTableNameUtf8 { info_len: 1 },
            "bmp_peer_up_invalid_vr_table_name_utf8",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::BmpLocalRibPeerUpMissingFourOctetAs,
            "bmp_local_rib_peer_up_missing_four_octet_as",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::BmpLocalRibPeerUpMissingAddressFamily,
            "bmp_local_rib_peer_up_missing_address_family",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::BmpLocalRibPeerDownInvalidReason { reason: 1 },
            "bmp_local_rib_peer_down_invalid_reason",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::BmpLocallySourcedRouteNotLocalRib,
            "bmp_locally_sourced_route_not_local_rib",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::RouteRefreshOrfInvalidMaxLen {
                orf_type: 64,
                max_len: 33,
                max_afi_len: 32,
            },
            "route_refresh_orf_invalid_max_len",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::RouteRefreshOrfMalformed {
                reason: "bad".to_string(),
            },
            "route_refresh_orf_malformed",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::GeoPeerTableMixedNanCoordinates {
                peer_index: Some(0),
            },
            "geo_peer_table_mixed_nan_coordinates",
            ValidationAction::None,
        ),
    ];

    let mut seen_codes = HashSet::new();
    for (warning, expected_code, expected_action) in &cases {
        assert_eq!(warning.code(), *expected_code);
        assert_eq!(warning.action(), *expected_action);
        assert!(!warning.to_string().is_empty());
        seen_codes.insert(warning.code());
    }
    // 15 original variants + conformance additions (RFC 7606/7607/7911/8950/9234/4760/4271bis/8955/8956/9012/8669/9252/9793/7311/10093/8205/9832/9494/9003/9972/9069/8050).
    assert_eq!(seen_codes.len(), 110);

    // Every rule carries unique code and at least one RFC reference; the
    // warning's own code()/action() must agree with its static metadata.
    let rules = validation_rules();
    assert_eq!(rules.len(), 110);
    let mut rule_codes = HashSet::new();
    for rule in rules {
        assert!(
            rule_codes.insert(rule.code),
            "duplicate rule code {}",
            rule.code
        );
        assert!(
            !rule.rfc_refs.is_empty(),
            "rule {} has no RFC reference",
            rule.code
        );
        for r in rule.rfc_refs {
            assert!(
                !r.rfc.is_empty() && !r.section.is_empty(),
                "rule {} has an empty RFC ref",
                rule.code
            );
        }
    }
    assert_eq!(rule_codes, seen_codes);
    for (warning, expected_code, expected_action) in &cases {
        let rule = warning.rule();
        assert_eq!(rule.code, *expected_code);
        match rule.action {
            RuleAction::Fixed(action) => assert_eq!(action, *expected_action, "rule {}", rule.code),
            RuleAction::ByPayload(allowed) => assert!(
                allowed.contains(expected_action),
                "rule {} action {:?} not in {:?}",
                rule.code,
                expected_action,
                allowed
            ),
        }
    }

    // Ordering: most severe to least severe.
    assert!(ValidationAction::SessionReset < ValidationAction::AfiSafiDisable);
    assert!(ValidationAction::AfiSafiDisable < ValidationAction::TreatAsWithdraw);
    assert!(ValidationAction::TreatAsWithdraw < ValidationAction::AttributeDiscard);
    assert!(ValidationAction::AttributeDiscard < ValidationAction::None);
}
