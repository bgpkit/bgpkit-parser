//! Wire-level tests for RFC 4271bis / RFC 7606 / RFC 7607 / RFC 9774
//! validation warning codes, receiver actions, and AS_PATH/NLRI findings.

use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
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
            BgpValidationWarning::AsPathContainsConfedSet {
                attr_type: AttrType::AS4_PATH
            },
        ]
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
fn wire_trailing_bits_nonzero_emitted_once_per_update() {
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
            affected_prefixes: 2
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
            affected_prefixes: 1
        }]
    );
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
                        affected_prefixes: 1
                    }
                ) && sw.span == nlri_span
            }));
        }
        event => panic!("expected dissected record, got {event:?}"),
    }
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
            ValidationAction::AfiSafiDisable,
        ),
        (
            BgpValidationWarning::AttributeFlagsError {
                attr_type: AttrType::AGGREGATOR,
                expected_flags: 0xc0,
                actual_flags: 0x40,
            },
            "attribute_flags_error",
            ValidationAction::AttributeDiscard,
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
            ValidationAction::SessionReset,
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
            BgpValidationWarning::ReservedAttributeFlags {
                attr_type: AttrType::ORIGIN,
                flags: 0x41,
            },
            "reserved_attribute_flags",
            ValidationAction::None,
        ),
        (
            BgpValidationWarning::TrailingBitsNonZero {
                affected_prefixes: 1,
            },
            "trailing_bits_nonzero",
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
    // 15 original variants + 9 new variants = 24 distinct codes.
    assert_eq!(seen_codes.len(), 24);

    // Ordering: most severe to least severe.
    assert!(ValidationAction::SessionReset < ValidationAction::AfiSafiDisable);
    assert!(ValidationAction::AfiSafiDisable < ValidationAction::TreatAsWithdraw);
    assert!(ValidationAction::TreatAsWithdraw < ValidationAction::AttributeDiscard);
    assert!(ValidationAction::AttributeDiscard < ValidationAction::None);
}
