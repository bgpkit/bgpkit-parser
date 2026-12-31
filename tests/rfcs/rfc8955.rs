//! Wire-level tests for RFC 8955 Flow-Spec NLRI encoding and validation.

use super::common::*;
use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::attributes::parse_attributes;
use bgpkit_parser::{BgpkitParser, DiagnosticEvent};
use bytes::Bytes;
use std::io::Cursor;
use std::net::Ipv4Addr;
use std::str::FromStr;

/// RFC 8955 §4.3.1 example 1 NLRI: packets to 192.0.2.0/24 and TCP port 25.
const EXAMPLE_1_NLRI: &[u8] = &[
    0x0b, 0x01, 0x18, 0xc0, 0x00, 0x02, 0x03, 0x81, 0x06, 0x04, 0x81, 0x19,
];

fn reach_update(nlri: &[u8]) -> BgpUpdateMessage {
    reach_update_with_nh(nlri, &[])
}

fn reach_update_with_nh(nlri: &[u8], next_hop: &[u8]) -> BgpUpdateMessage {
    let mut attrs = mp_reach_attr(1, u8::from(Safi::FlowSpec), next_hop, nlri);
    attrs.extend_from_slice(&origin_as_path_attrs());
    parse_update_attrs(&attrs)
}

fn mp_reach_attr_from_update(update: &BgpUpdateMessage) -> Attribute {
    update
        .attributes
        .get_attr(AttrType::MP_REACHABLE_NLRI)
        .expect("MP_REACH_NLRI attribute")
}

fn reach_nlri(update: &BgpUpdateMessage) -> Nlri {
    match &mp_reach_attr_from_update(update).value {
        AttributeValue::MpReachNlri(nlri) => nlri.clone(),
        other => panic!("expected MP_REACH_NLRI, got {other:?}"),
    }
}

fn unreach_nlri(update: &BgpUpdateMessage) -> Nlri {
    match &update
        .attributes
        .get_attr(AttrType::MP_UNREACHABLE_NLRI)
        .expect("MP_UNREACH_NLRI attribute")
        .value
    {
        AttributeValue::MpUnreachNlri(nlri) => nlri.clone(),
        other => panic!("expected MP_UNREACH_NLRI, got {other:?}"),
    }
}

fn flowspec_components(update: &BgpUpdateMessage) -> Vec<FlowSpecComponent> {
    let nlri = reach_nlri(update);
    assert!(
        nlri.prefixes.is_empty(),
        "Flow-Spec NLRI must not populate IP prefixes"
    );
    assert!(nlri.is_flowspec());
    nlri.flowspec_nlris
        .expect("Flow-Spec NLRI list")
        .into_iter()
        .next()
        .expect("one Flow-Spec NLRI")
        .components
}

fn assert_malformed_flowspec(
    update: &BgpUpdateMessage,
    nlri_type: &'static str,
    expected_attrs: &[u8],
) {
    let warnings = update.attributes.validation_warnings();
    assert_eq!(warnings.len(), 1, "warnings: {warnings:?}");
    assert!(
        matches!(
            &warnings[0],
            BgpValidationWarning::MalformedFlowSpecNlri {
                afi: Afi::Ipv4,
                safi: Safi::FlowSpec,
                nlri_type: ty,
                ..
            } if *ty == nlri_type
        ),
        "warnings: {warnings:?}"
    );
    assert_eq!(warnings[0].code(), "malformed_flow_spec_nlri");
    assert_eq!(warnings[0].action(), ValidationAction::AfiSafiDisable);
    assert_eq!(
        update.attributes.aggregate_validation_action(),
        ValidationAction::AfiSafiDisable
    );
    // The malformed attribute stays raw and re-encodes byte-for-byte.
    let attr = mp_reach_attr_from_update(update);
    assert!(matches!(&attr.value, AttributeValue::Raw(r) if r.code == 14));
    assert_eq!(
        update
            .attributes
            .encode(AsnLength::Bits32)
            .unwrap()
            .as_ref(),
        expected_attrs
    );
}

fn assert_non_recommended_length(
    nlri: &[u8],
    expected_component_type: u8,
    expected_value_length: u8,
) -> Vec<FlowSpecComponent> {
    let update = reach_update(nlri);
    let warnings = update.attributes.validation_warnings();
    assert_eq!(warnings.len(), 1, "warnings: {warnings:?}");
    assert!(
        matches!(
            &warnings[0],
            BgpValidationWarning::FlowSpecNonRecommendedValueLength {
                afi: Afi::Ipv4,
                safi: Safi::FlowSpec,
                nlri_type: "mp_reach",
                component_type,
                value_length,
            } if *component_type == expected_component_type
                && *value_length == expected_value_length
        ),
        "warnings: {warnings:?}"
    );
    assert_eq!(warnings[0].code(), "flowspec_non_recommended_value_length");
    assert_eq!(warnings[0].action(), ValidationAction::None);

    // Decoding is lossless and the component re-encodes as received.
    let mut attrs = mp_reach_attr(1, u8::from(Safi::FlowSpec), &[], nlri);
    attrs.extend_from_slice(&origin_as_path_attrs());
    assert_eq!(
        update
            .attributes
            .encode(AsnLength::Bits32)
            .unwrap()
            .as_ref(),
        attrs.as_slice()
    );
    flowspec_components(&update)
}

#[test]
fn rfc8955_4_1_flowspec_mp_reach_next_hop_length_must_be_zero() {
    let update = reach_update_with_nh(EXAMPLE_1_NLRI, &[1, 2, 3, 4]);
    let warnings = update.attributes.validation_warnings();
    assert_eq!(
        warnings,
        &[BgpValidationWarning::FlowSpecNextHopLengthNonZero {
            afi: Afi::Ipv4,
            safi: Safi::FlowSpec,
            next_hop_length: 4,
        }]
    );
    assert_eq!(warnings[0].code(), "flowspec_next_hop_length_nonzero");
    assert_eq!(warnings[0].action(), ValidationAction::AfiSafiDisable);

    // The NLRI is still decoded as Flow-Spec (never as IPv4 prefixes).
    let nlri = reach_nlri(&update);
    assert!(nlri.prefixes.is_empty());
    assert_eq!(
        nlri.next_hop,
        Some(NextHopAddress::Ipv4(Ipv4Addr::new(1, 2, 3, 4)))
    );
    let components = flowspec_components(&update);
    assert_eq!(components.len(), 3);

    // A well-formed next-hop encoding round-trips byte-for-byte.
    let mut attrs = mp_reach_attr(1, u8::from(Safi::FlowSpec), &[1, 2, 3, 4], EXAMPLE_1_NLRI);
    attrs.extend_from_slice(&origin_as_path_attrs());
    assert_eq!(
        update
            .attributes
            .encode(AsnLength::Bits32)
            .unwrap()
            .as_ref(),
        attrs.as_slice()
    );

    // Control: the RFC-conformant zero-length next hop has no findings.
    let clean = reach_update(EXAMPLE_1_NLRI);
    assert!(clean.attributes.validation_warnings().is_empty());
    assert_eq!(reach_nlri(&clean).next_hop, None);
    assert_eq!(flowspec_components(&clean).len(), 3);
}

#[test]
fn rfc8955_4_3_1_flowspec_nlri_dispatched_for_safi_133() {
    // MP_REACH_NLRI AFI=1/SAFI=133, zero next hop, RFC 8955 §4.3.1 example 1.
    let update = reach_update(EXAMPLE_1_NLRI);
    assert!(update.attributes.validation_warnings().is_empty());
    let components = flowspec_components(&update);
    assert_eq!(
        components,
        vec![
            FlowSpecComponent::DestinationPrefix(NetworkPrefix::from_str("192.0.2.0/24").unwrap()),
            FlowSpecComponent::IpProtocol(vec![NumericOperator::equal_to(6)]),
            FlowSpecComponent::Port(vec![NumericOperator::equal_to(25)]),
        ]
    );

    // The attribute re-encodes exactly as received.
    let mut attrs = mp_reach_attr(1, u8::from(Safi::FlowSpec), &[], EXAMPLE_1_NLRI);
    attrs.extend_from_slice(&origin_as_path_attrs());
    assert_eq!(
        update
            .attributes
            .encode(AsnLength::Bits32)
            .unwrap()
            .as_ref(),
        attrs.as_slice()
    );

    // Flow-Spec NLRI produce no BgpElem / route-iterator entries, as before.
    let wire = bgp4mp_update_wire(&[], &attrs, &[]);
    assert_eq!(
        BgpkitParser::from_reader(Cursor::new(wire.clone()))
            .into_elem_iter()
            .count(),
        0
    );
    assert_eq!(
        BgpkitParser::from_reader(Cursor::new(wire))
            .into_route_iter()
            .count(),
        0
    );

    // Same result through the public attribute parser.
    let mp_reach = mp_reach_attr(1, u8::from(Safi::FlowSpec), &[], EXAMPLE_1_NLRI);
    let parsed = parse_attributes(
        Bytes::from(mp_reach.clone()),
        &AsnLength::Bits32,
        false,
        None,
        None,
        None,
    )
    .unwrap();
    assert!(parsed.validation_warnings().is_empty());
    let decoded = parsed
        .iter()
        .find_map(|value| match value {
            AttributeValue::MpReachNlri(nlri) => Some(nlri.clone()),
            _ => None,
        })
        .expect("MP_REACH_NLRI decoded");
    assert_eq!(
        decoded.flowspec_nlris.expect("Flow-Spec list")[0].components,
        components
    );

    // MP_UNREACH_NLRI uses the same length-prefixed Flow-Spec NLRI encoding.
    let unreach_attr = mp_unreach_attr(1, u8::from(Safi::FlowSpec), EXAMPLE_1_NLRI);
    let withdraw = parse_update_attrs(&unreach_attr);
    assert!(withdraw.attributes.validation_warnings().is_empty());
    let withdrawn = unreach_nlri(&withdraw);
    assert!(withdrawn.prefixes.is_empty());
    assert_eq!(
        withdrawn.flowspec_nlris.expect("Flow-Spec list")[0].components,
        components
    );
    assert_eq!(
        withdraw
            .attributes
            .encode(AsnLength::Bits32)
            .unwrap()
            .as_ref(),
        unreach_attr.as_slice()
    );
}

#[test]
fn rfc8955_4_2_5_flowspec_component_order_decreasing_is_malformed() {
    // Component type 4 followed by type 3 violates strict increasing order.
    let nlri = [0x06, 0x04, 0x81, 0x50, 0x03, 0x81, 0x06];
    let mut attrs = mp_reach_attr(1, u8::from(Safi::FlowSpec), &[], &nlri);
    attrs.extend_from_slice(&origin_as_path_attrs());
    let update = parse_update_attrs(&attrs);
    assert_malformed_flowspec(&update, "mp_reach", &attrs);

    // Control: the same components in increasing order decode cleanly.
    let clean_nlri = [0x06, 0x03, 0x81, 0x06, 0x04, 0x81, 0x50];
    let clean = reach_update(&clean_nlri);
    assert!(clean.attributes.validation_warnings().is_empty());
    assert_eq!(
        flowspec_components(&clean),
        vec![
            FlowSpecComponent::IpProtocol(vec![NumericOperator::equal_to(6)]),
            FlowSpecComponent::Port(vec![NumericOperator::equal_to(80)]),
        ]
    );
}

#[test]
fn rfc8955_4_2_6_duplicate_component_type_is_malformed() {
    // Type 3 repeated.
    let nlri = [0x06, 0x03, 0x81, 0x06, 0x03, 0x81, 0x11];
    let mut attrs = mp_reach_attr(1, u8::from(Safi::FlowSpec), &[], &nlri);
    attrs.extend_from_slice(&origin_as_path_attrs());
    let update = parse_update_attrs(&attrs);
    assert_malformed_flowspec(&update, "mp_reach", &attrs);

    // Control: a single type 3 component decodes cleanly.
    let clean = reach_update(&[0x03, 0x03, 0x81, 0x06]);
    assert!(clean.attributes.validation_warnings().is_empty());
    assert_eq!(
        flowspec_components(&clean),
        vec![FlowSpecComponent::IpProtocol(vec![
            NumericOperator::equal_to(6)
        ])]
    );
}

#[test]
fn rfc8955_4_2_7_flowspec_component_order_decreasing_type_5_then_3_is_malformed() {
    let nlri = [0x06, 0x05, 0x81, 0x50, 0x03, 0x81, 0x06];
    let mut attrs = mp_reach_attr(1, u8::from(Safi::FlowSpec), &[], &nlri);
    attrs.extend_from_slice(&origin_as_path_attrs());
    let update = parse_update_attrs(&attrs);
    assert_malformed_flowspec(&update, "mp_reach", &attrs);

    // Control: type 3 followed by type 5 decodes cleanly.
    let clean = reach_update(&[0x06, 0x03, 0x81, 0x06, 0x05, 0x81, 0x50]);
    assert!(clean.attributes.validation_warnings().is_empty());
    assert_eq!(
        flowspec_components(&clean),
        vec![
            FlowSpecComponent::IpProtocol(vec![NumericOperator::equal_to(6)]),
            FlowSpecComponent::DestinationPort(vec![NumericOperator::equal_to(80)]),
        ]
    );
}

#[test]
fn rfc8955_4_2_9_unknown_component_type_is_malformed() {
    // Unknown component type 0x0E.
    let nlri = [0x03, 0x0e, 0x81, 0x06];
    let mut attrs = mp_reach_attr(1, u8::from(Safi::FlowSpec), &[], &nlri);
    attrs.extend_from_slice(&origin_as_path_attrs());
    let update = parse_update_attrs(&attrs);
    assert_malformed_flowspec(&update, "mp_reach", &attrs);

    // Control: a known component type of the same length decodes cleanly.
    let clean = reach_update(&[0x03, 0x03, 0x81, 0x06]);
    assert!(clean.attributes.validation_warnings().is_empty());
}

#[test]
fn rfc8955_4_2_1_1_10_first_operator_and_bit_is_treated_as_unset() {
    // 0xC1: end=1, AND=1, len=00, eq=1 — AND must be ignored on the first
    // operator of a sequence.
    let nlri = [0x03, 0x03, 0xc1, 0x06];
    let update = reach_update(&nlri);
    assert!(update.attributes.validation_warnings().is_empty());
    assert_eq!(
        flowspec_components(&update),
        vec![FlowSpecComponent::IpProtocol(vec![
            NumericOperator::equal_to(6)
        ])]
    );

    // Re-encoding writes the canonical operator without the AND bit.
    let mut attrs = mp_reach_attr(1, u8::from(Safi::FlowSpec), &[], &[0x03, 0x03, 0x81, 0x06]);
    attrs.extend_from_slice(&origin_as_path_attrs());
    assert_eq!(
        update
            .attributes
            .encode(AsnLength::Bits32)
            .unwrap()
            .as_ref(),
        attrs.as_slice()
    );

    // Control: 0x81 already has AND clear and decodes identically.
    let clean = reach_update(&[0x03, 0x03, 0x81, 0x06]);
    assert!(clean.attributes.validation_warnings().is_empty());
    assert_eq!(flowspec_components(&clean), flowspec_components(&update));
}

#[test]
fn rfc8955_4_2_1_1_11_numeric_operator_reserved_bit_is_ignored() {
    // 0x89: end=1, len=00, reserved bit 3 set, eq=1.
    let nlri = [0x03, 0x03, 0x89, 0x06];
    let update = reach_update(&nlri);
    assert!(update.attributes.validation_warnings().is_empty());
    assert_eq!(
        flowspec_components(&update),
        vec![FlowSpecComponent::IpProtocol(vec![
            NumericOperator::equal_to(6)
        ])]
    );

    // Control: 0x81 without the reserved bit decodes identically and both
    // re-encode without the reserved bit.
    let clean = reach_update(&[0x03, 0x03, 0x81, 0x06]);
    assert!(clean.attributes.validation_warnings().is_empty());
    assert_eq!(flowspec_components(&clean), flowspec_components(&update));
    assert_eq!(
        update.attributes.encode(AsnLength::Bits32).unwrap(),
        clean.attributes.encode(AsnLength::Bits32).unwrap()
    );
}

#[test]
fn rfc8955_4_2_1_2_12_bitmask_operator_reserved_bits_are_ignored() {
    // 0x84: end=1, len=00, reserved bit 2 set, match=0, bitmask 0x02.
    let nlri = [0x03, 0x09, 0x84, 0x02];
    let update = reach_update(&nlri);
    assert!(update.attributes.validation_warnings().is_empty());
    assert_eq!(
        flowspec_components(&update),
        vec![FlowSpecComponent::TcpFlags(vec![BitmaskOperator {
            end_of_list: true,
            and_with_next: false,
            value_length: 1,
            not: false,
            match_flag: false,
            bitmask: 0x02,
        }])]
    );

    // Control: 0x80 has the reserved bit clear and decodes identically.
    let clean = reach_update(&[0x03, 0x09, 0x80, 0x02]);
    assert!(clean.attributes.validation_warnings().is_empty());
    assert_eq!(flowspec_components(&clean), flowspec_components(&update));
    assert_eq!(
        update.attributes.encode(AsnLength::Bits32).unwrap(),
        clean.attributes.encode(AsnLength::Bits32).unwrap()
    );
}

#[test]
fn rfc8955_4_2_2_3_13_ip_protocol_non_recommended_value_length() {
    // Type 3, len=01 (2-octet value 6).
    let components = assert_non_recommended_length(&[0x04, 0x03, 0x91, 0x00, 0x06], 3, 2);
    assert_eq!(
        components,
        vec![FlowSpecComponent::IpProtocol(vec![NumericOperator {
            end_of_list: true,
            and_with_next: false,
            value_length: 2,
            less_than: false,
            greater_than: false,
            equal: true,
            value: 6,
        }])]
    );

    // Control: single-octet value is recommended and silent.
    let clean = reach_update(&[0x03, 0x03, 0x81, 0x06]);
    assert!(clean.attributes.validation_warnings().is_empty());
    assert_eq!(
        flowspec_components(&clean),
        vec![FlowSpecComponent::IpProtocol(vec![
            NumericOperator::equal_to(6)
        ])]
    );
}

#[test]
fn rfc8955_4_2_2_4_14_port_non_recommended_value_length() {
    // Type 4, len=10 (4-octet value 80).
    let components =
        assert_non_recommended_length(&[0x06, 0x04, 0xa1, 0x00, 0x00, 0x00, 0x50], 4, 4);
    match &components[0] {
        FlowSpecComponent::Port(ops) => {
            assert_eq!(ops.len(), 1);
            assert_eq!(ops[0].value, 80);
            assert_eq!(ops[0].value_length, 4);
        }
        other => panic!("expected Port, got {other:?}"),
    }

    // Control: 1-octet value is recommended and silent.
    let clean = reach_update(&[0x03, 0x04, 0x81, 0x50]);
    assert!(clean.attributes.validation_warnings().is_empty());
}

#[test]
fn rfc8955_4_2_2_5_15_destination_port_non_recommended_value_length() {
    // Type 5, len=11 (8-octet value 443).
    let components = assert_non_recommended_length(
        &[
            0x0a, 0x05, 0xb1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xbb,
        ],
        5,
        8,
    );
    match &components[0] {
        FlowSpecComponent::DestinationPort(ops) => {
            assert_eq!(ops[0].value, 443);
            assert_eq!(ops[0].value_length, 8);
        }
        other => panic!("expected DestinationPort, got {other:?}"),
    }

    // Control: 2-octet value is recommended and silent.
    let clean = reach_update(&[0x04, 0x05, 0x91, 0x01, 0xbb]);
    assert!(clean.attributes.validation_warnings().is_empty());
}

#[test]
fn rfc8955_4_2_2_6_16_source_port_non_recommended_value_length() {
    // Type 6, len=10 (4-octet value 1024).
    let components =
        assert_non_recommended_length(&[0x06, 0x06, 0xa1, 0x00, 0x00, 0x04, 0x00], 6, 4);
    match &components[0] {
        FlowSpecComponent::SourcePort(ops) => assert_eq!(ops[0].value, 1024),
        other => panic!("expected SourcePort, got {other:?}"),
    }

    // Control: 2-octet value is recommended and silent.
    let clean = reach_update(&[0x04, 0x06, 0x91, 0x04, 0x00]);
    assert!(clean.attributes.validation_warnings().is_empty());
}

#[test]
fn rfc8955_4_2_2_7_17_icmp_type_non_recommended_value_length() {
    // Type 7, len=01 (2-octet value 8).
    let components = assert_non_recommended_length(&[0x04, 0x07, 0x91, 0x00, 0x08], 7, 2);
    match &components[0] {
        FlowSpecComponent::IcmpType(ops) => assert_eq!(ops[0].value, 8),
        other => panic!("expected IcmpType, got {other:?}"),
    }

    // Control: single-octet value is recommended and silent.
    let clean = reach_update(&[0x03, 0x07, 0x81, 0x08]);
    assert!(clean.attributes.validation_warnings().is_empty());
}

#[test]
fn rfc8955_4_2_2_8_18_icmp_code_non_recommended_value_length() {
    // Type 8, len=01 (2-octet value 0).
    let components = assert_non_recommended_length(&[0x04, 0x08, 0x91, 0x00, 0x00], 8, 2);
    match &components[0] {
        FlowSpecComponent::IcmpCode(ops) => assert_eq!(ops[0].value, 0),
        other => panic!("expected IcmpCode, got {other:?}"),
    }

    // Control: single-octet value is recommended and silent.
    let clean = reach_update(&[0x03, 0x08, 0x81, 0x00]);
    assert!(clean.attributes.validation_warnings().is_empty());
}

#[test]
fn rfc8955_4_2_2_9_19_tcp_flags_multi_octet_must_violation_is_malformed() {
    // Type 9, bitmask len=10 (4-octet bitmask 0x00000002) violates the
    // 1- or 2-octet MUST.
    let nlri = [0x06, 0x09, 0xa1, 0x00, 0x00, 0x00, 0x02];
    let mut attrs = mp_reach_attr(1, u8::from(Safi::FlowSpec), &[], &nlri);
    attrs.extend_from_slice(&origin_as_path_attrs());
    let update = parse_update_attrs(&attrs);
    assert_malformed_flowspec(&update, "mp_reach", &attrs);

    // Control: 2-octet bitmask (len=01) is allowed and silent.
    let clean = reach_update(&[0x04, 0x09, 0x90, 0x00, 0x02]);
    assert!(clean.attributes.validation_warnings().is_empty());
    match &flowspec_components(&clean)[0] {
        FlowSpecComponent::TcpFlags(ops) => {
            assert_eq!(ops[0].bitmask, 0x0002);
            assert_eq!(ops[0].value_length, 2);
        }
        other => panic!("expected TcpFlags, got {other:?}"),
    }
}

#[test]
fn rfc8955_4_2_2_10_20_packet_length_non_recommended_value_length() {
    // Type 10, len=11 (8-octet value 1500).
    let components = assert_non_recommended_length(
        &[
            0x0a, 0x0a, 0xb1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0xdc,
        ],
        10,
        8,
    );
    match &components[0] {
        FlowSpecComponent::PacketLength(ops) => assert_eq!(ops[0].value, 1500),
        other => panic!("expected PacketLength, got {other:?}"),
    }

    // Control: 2-octet value is recommended and silent.
    let clean = reach_update(&[0x04, 0x0a, 0x91, 0x05, 0xdc]);
    assert!(clean.attributes.validation_warnings().is_empty());
}

#[test]
fn rfc8955_4_2_2_11_21_dscp_multi_octet_must_violation_is_malformed() {
    // Type 11, len=01 (2-octet value 46) violates the single-octet MUST.
    let nlri = [0x04, 0x0b, 0x91, 0x00, 0x2e];
    let mut attrs = mp_reach_attr(1, u8::from(Safi::FlowSpec), &[], &nlri);
    attrs.extend_from_slice(&origin_as_path_attrs());
    let update = parse_update_attrs(&attrs);
    assert_malformed_flowspec(&update, "mp_reach", &attrs);

    // Control: single-octet DSCP decodes cleanly.
    let clean = reach_update(&[0x03, 0x0b, 0x81, 0x2e]);
    assert!(clean.attributes.validation_warnings().is_empty());
    match &flowspec_components(&clean)[0] {
        FlowSpecComponent::Dscp(ops) => assert_eq!(ops[0].value, 46),
        other => panic!("expected Dscp, got {other:?}"),
    }
}

#[test]
fn rfc8955_4_2_2_11_22_dscp_upper_bits_are_treated_as_zero() {
    // 0xFF has 0x3F in the low six bits; the other two bits are treated as 0.
    let update = reach_update(&[0x03, 0x0b, 0x81, 0xff]);
    assert!(update.attributes.validation_warnings().is_empty());
    match &flowspec_components(&update)[0] {
        FlowSpecComponent::Dscp(ops) => {
            assert_eq!(ops[0].value, 0x3f);
            assert_eq!(ops[0].value_length, 1);
        }
        other => panic!("expected Dscp, got {other:?}"),
    }

    // Control: a value within the 6-bit field decodes unchanged.
    let clean = reach_update(&[0x03, 0x0b, 0x81, 0x2e]);
    assert!(clean.attributes.validation_warnings().is_empty());
    assert_eq!(
        flowspec_components(&clean),
        vec![FlowSpecComponent::Dscp(vec![NumericOperator::equal_to(46)])]
    );
}

#[test]
fn rfc8955_4_2_2_12_23_fragment_multi_octet_must_violation_is_malformed() {
    // Type 12, bitmask len=01 (2-octet bitmask 0x0001) violates the
    // single-octet MUST.
    let nlri = [0x04, 0x0c, 0x91, 0x00, 0x01];
    let mut attrs = mp_reach_attr(1, u8::from(Safi::FlowSpec), &[], &nlri);
    attrs.extend_from_slice(&origin_as_path_attrs());
    let update = parse_update_attrs(&attrs);
    assert_malformed_flowspec(&update, "mp_reach", &attrs);

    // Control: single-octet bitmask decodes cleanly.
    let clean = reach_update(&[0x03, 0x0c, 0x81, 0x01]);
    assert!(clean.attributes.validation_warnings().is_empty());
    match &flowspec_components(&clean)[0] {
        FlowSpecComponent::Fragment(ops) => {
            assert_eq!(ops[0].bitmask, 0x01);
            assert_eq!(ops[0].value_length, 1);
        }
        other => panic!("expected Fragment, got {other:?}"),
    }
}

#[test]
fn rfc8955_8_39_flowspec_l3vpn_nlri_carries_route_distinguisher() {
    // MP_UNREACH_NLRI AFI=1/SAFI=134, length 11 = 8-octet RD + type 3 proto ==6.
    let nlri = [
        0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x03, 0x81, 0x06,
    ];
    let attr = mp_unreach_attr(1, u8::from(Safi::FlowSpecL3Vpn), &nlri);
    let update = parse_update_attrs(&attr);
    assert!(update.attributes.validation_warnings().is_empty());
    let decoded = unreach_nlri(&update);
    assert_eq!(decoded.afi, Afi::Ipv4);
    assert_eq!(decoded.safi, Safi::FlowSpecL3Vpn);
    assert!(decoded.is_flowspec());
    assert!(decoded.prefixes.is_empty());
    let flowspecs = decoded.flowspec_nlris.expect("Flow-Spec list");
    assert_eq!(flowspecs.len(), 1);
    assert_eq!(
        flowspecs[0].route_distinguisher,
        Some(RouteDistinguisher([0, 0, 0, 0, 0, 0, 0, 1]))
    );
    assert_eq!(
        flowspecs[0].components,
        vec![FlowSpecComponent::IpProtocol(vec![
            NumericOperator::equal_to(6)
        ])]
    );
    assert_eq!(
        update
            .attributes
            .encode(AsnLength::Bits32)
            .unwrap()
            .as_ref(),
        attr.as_slice()
    );

    // The same NLRI through the public attribute parser.
    let parsed = parse_attributes(
        Bytes::from(attr.clone()),
        &AsnLength::Bits32,
        false,
        None,
        None,
        None,
    )
    .unwrap();
    let nlri = parsed
        .iter()
        .find_map(|value| match value {
            AttributeValue::MpUnreachNlri(nlri) => Some(nlri.clone()),
            _ => None,
        })
        .expect("MP_UNREACH_NLRI decoded");
    assert_eq!(
        nlri.flowspec_nlris.expect("Flow-Spec list")[0].route_distinguisher,
        Some(RouteDistinguisher([0, 0, 0, 0, 0, 0, 0, 1]))
    );

    // Malformed case: the length claims 11 octets but only 10 are present.
    let short_nlri = [
        0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x03, 0x81,
    ];
    let short_attr = mp_unreach_attr(1, u8::from(Safi::FlowSpecL3Vpn), &short_nlri);
    let malformed = parse_update_attrs(&short_attr);
    let warnings = malformed.attributes.validation_warnings();
    assert_eq!(warnings.len(), 1, "warnings: {warnings:?}");
    assert!(matches!(
        &warnings[0],
        BgpValidationWarning::MalformedFlowSpecNlri {
            afi: Afi::Ipv4,
            safi: Safi::FlowSpecL3Vpn,
            nlri_type: "mp_unreach",
            ..
        }
    ));
    assert_eq!(warnings[0].action(), ValidationAction::AfiSafiDisable);
    assert!(matches!(
        &malformed
            .attributes
            .get_attr(AttrType::MP_UNREACHABLE_NLRI)
            .expect("raw attribute")
            .value,
        AttributeValue::Raw(r) if r.code == 15
    ));
    assert_eq!(
        malformed
            .attributes
            .encode(AsnLength::Bits32)
            .unwrap()
            .as_ref(),
        short_attr.as_slice()
    );
}

#[test]
fn rfc8955_10_41_malformed_flowspec_nlri_action_is_afi_safi_disable() {
    // Unknown component type 0x0E in MP_REACH_NLRI: malformed Flow-Spec
    // NLRI, RFC 7606 §7.11 action AFI/SAFI disable.
    let nlri = [0x03, 0x0e, 0x81, 0x06];
    let mut attrs = mp_reach_attr(1, u8::from(Safi::FlowSpec), &[], &nlri);
    attrs.extend_from_slice(&origin_as_path_attrs());
    let update = parse_update_attrs(&attrs);
    assert_malformed_flowspec(&update, "mp_reach", &attrs);

    // The diagnostic iterator surfaces the same warning and keeps the record.
    let wire = bgp4mp_update_wire(&[], &attrs, &[]);
    let mut iter = BgpkitParser::from_reader(Cursor::new(wire)).into_diagnostic_iter();
    match iter.next().expect("record event") {
        DiagnosticEvent::Record { warnings, .. } => {
            assert_eq!(warnings.len(), 1, "warnings: {warnings:?}");
            assert_eq!(warnings[0].code(), "malformed_flow_spec_nlri");
            assert_eq!(warnings[0].action(), ValidationAction::AfiSafiDisable);
            assert!(matches!(
                &warnings[0],
                BgpValidationWarning::MalformedFlowSpecNlri {
                    nlri_type: "mp_reach",
                    ..
                }
            ));
        }
        event => panic!("expected record event, got {event:?}"),
    }

    // Control: a well-formed Flow-Spec UPDATE yields no warnings.
    let mut clean_attrs = mp_reach_attr(1, u8::from(Safi::FlowSpec), &[], EXAMPLE_1_NLRI);
    clean_attrs.extend_from_slice(&origin_as_path_attrs());
    let clean_wire = bgp4mp_update_wire(&[], &clean_attrs, &[]);
    let mut clean_iter = BgpkitParser::from_reader(Cursor::new(clean_wire)).into_diagnostic_iter();
    match clean_iter.next().expect("record event") {
        DiagnosticEvent::Record { warnings, .. } => assert!(warnings.is_empty()),
        event => panic!("expected record event, got {event:?}"),
    }
}

// ---------------------------------------------------------------------------
// Review regressions: Flow-Spec family rules, operator encode validation.
// ---------------------------------------------------------------------------

#[test]
fn rfc8955_4_2_11_ipv4_flow_label_component_is_malformed() {
    // Type 13 (Flow Label) is IPv6-only; in IPv4 Flow-Spec it is unassigned.
    let update = reach_update(&[0x03, 0x0d, 0x81, 0x06]);
    let warnings = update.attributes.validation_warnings();
    assert!(
        warnings.iter().any(|w| matches!(
            w,
            BgpValidationWarning::MalformedFlowSpecNlri { afi: Afi::Ipv4, .. }
        )),
        "unexpected warnings: {warnings:?}"
    );
}

#[test]
fn rfc8955_4_2_12_zero_component_flowspec_is_malformed() {
    // Length 0: no component at all (RFC 8955 §4.2 grammar requires one).
    let update = reach_update(&[0x00]);
    let warnings = update.attributes.validation_warnings();
    assert!(
        warnings.iter().any(|w| matches!(
            w,
            BgpValidationWarning::MalformedFlowSpecNlri { afi: Afi::Ipv4, .. }
        )),
        "unexpected warnings: {warnings:?}"
    );
}

#[test]
fn rfc8955_4_2_13_nonzero_flowspec_next_hop_is_ignored_without_nh_warnings() {
    // Non-zero Flow-Spec next-hop bytes: the length finding is reported, but
    // the bytes are not validated as an IP next hop (RFC 8955 §4).
    let update = reach_update_with_nh(EXAMPLE_1_NLRI, &[192, 0, 2, 1]);
    let warnings = update.attributes.validation_warnings();
    assert!(
        warnings.contains(&BgpValidationWarning::FlowSpecNextHopLengthNonZero {
            afi: Afi::Ipv4,
            safi: Safi::FlowSpec,
            next_hop_length: 4,
        })
    );
    assert!(
        !warnings.iter().any(|w| matches!(
            w,
            BgpValidationWarning::InvalidMpReachNextHop { .. }
                | BgpValidationWarning::VpnNextHopNonZeroRd { .. }
        )),
        "unexpected next-hop warnings: {warnings:?}"
    );
}

#[test]
fn rfc8955_4_2_14_flowspec_encode_rejects_bad_operator_lengths_and_families() {
    use bgpkit_parser::models::flowspec::{encode_flowspec_nlri_for_family, FlowSpecNlri};
    let mut op = NumericOperator::equal_to(6);
    op.value_length = 9;
    let nlri = FlowSpecNlri::new(vec![FlowSpecComponent::Port(vec![op])]);
    assert!(
        encode_flowspec_nlri(&nlri).is_err(),
        "value_length 9 must not panic or encode"
    );
    let mut op = NumericOperator::equal_to(6);
    op.value_length = 3;
    let nlri = FlowSpecNlri::new(vec![FlowSpecComponent::Port(vec![op])]);
    assert!(encode_flowspec_nlri(&nlri).is_err());

    // Operator value wider than its declared length is rejected.
    let mut op = NumericOperator::equal_to(300);
    op.value_length = 1;
    let nlri = FlowSpecNlri::new(vec![FlowSpecComponent::Port(vec![op])]);
    assert!(encode_flowspec_nlri(&nlri).is_err());

    // Empty component list and family mismatches.
    let empty = FlowSpecNlri::new(vec![]);
    assert!(encode_flowspec_nlri(&empty).is_err());
    let port = FlowSpecNlri::new(vec![FlowSpecComponent::Port(vec![
        NumericOperator::equal_to(6),
    ])]);
    assert!(encode_flowspec_nlri_for_family(&port, Afi::Ipv4, Safi::FlowSpecL3Vpn).is_err());
    let flow_label = FlowSpecNlri::new(vec![FlowSpecComponent::FlowLabel(vec![
        NumericOperator::equal_to(1),
    ])]);
    assert!(encode_flowspec_nlri_for_family(&flow_label, Afi::Ipv4, Safi::FlowSpec).is_err());
    assert!(encode_flowspec_nlri_for_family(&flow_label, Afi::Ipv6, Safi::FlowSpec).is_ok());
}

#[test]
fn rfc8955_4_2_15_malformed_second_entry_is_not_suppressed_by_first_warning() {
    // Entry 1: IP protocol equal 6 with 2-octet value -> SHOULD warning (None).
    // Entry 2: length 0 -> malformed (AfiSafiDisable). The malformed finding
    // must still be emitted after the earlier non-fatal warning.
    let nlri = [0x04, 0x03, 0x91, 0x00, 0x06, 0x00];
    let update = reach_update(&nlri);
    let warnings = update.attributes.validation_warnings();
    assert!(
        warnings
            .iter()
            .any(|w| matches!(w, BgpValidationWarning::MalformedFlowSpecNlri { .. })),
        "unexpected warnings: {warnings:?}"
    );
    assert!(warnings
        .iter()
        .any(|w| w.code() == "flowspec_non_recommended_value_length"));
}

#[test]
fn rfc8955_4_1_flowspec_mp_unreach_add_path_consumes_path_id() {
    let nlri = [0x03, 0x03, 0x81, 0x06, 0x03, 0x03, 0x81, 0x11];
    let mut attrs = mp_unreach_attr(1, u8::from(Safi::FlowSpec), &nlri);
    attrs.extend_from_slice(&origin_as_path_attrs());

    // ADD-PATH: 03038106 is the Path Identifier, 03 03 81 11 is one
    // protocol-17 rule.
    let update = bgpkit_parser::parser::bgp::messages::parse_bgp_update_message(
        Bytes::from(update_body(&[], &attrs, &[])),
        true,
        &AsnLength::Bits32,
    )
    .unwrap();
    let nlri = unreach_nlri(&update);
    let rules = nlri.flowspec_nlris.expect("FlowSpec rules");
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].path_id, Some(0x0303_8106));
    assert_eq!(
        rules[0].components,
        vec![FlowSpecComponent::IpProtocol(vec![
            NumericOperator::equal_to(17)
        ])]
    );

    // Without ADD-PATH the same bytes encode two rules (protocol 6, 17).
    let update = bgpkit_parser::parser::bgp::messages::parse_bgp_update_message(
        Bytes::from(update_body(&[], &attrs, &[])),
        false,
        &AsnLength::Bits32,
    )
    .unwrap();
    let nlri = unreach_nlri(&update);
    let rules = nlri.flowspec_nlris.expect("FlowSpec rules");
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0].path_id, None);
    assert_eq!(
        rules[0].components,
        vec![FlowSpecComponent::IpProtocol(vec![
            NumericOperator::equal_to(6)
        ])]
    );
    assert_eq!(
        rules[1].components,
        vec![FlowSpecComponent::IpProtocol(vec![
            NumericOperator::equal_to(17)
        ])]
    );
}

#[test]
fn rfc8955_4_1_flowspec_undefined_next_hop_width_roundtrips_raw() {
    let mut attrs = mp_reach_attr(1, u8::from(Safi::FlowSpec), &[1, 2, 3], EXAMPLE_1_NLRI);
    attrs.extend_from_slice(&origin_as_path_attrs());
    let update = parse_update_attrs(&attrs);
    let warnings = update.attributes.validation_warnings();
    assert_eq!(warnings.len(), 1, "warnings: {warnings:?}");
    assert!(matches!(
        warnings[0],
        BgpValidationWarning::FlowSpecNextHopLengthNonZero {
            afi: Afi::Ipv4,
            safi: Safi::FlowSpec,
            next_hop_length: 3
        }
    ));
    assert_eq!(warnings[0].action(), ValidationAction::AfiSafiDisable);
    let attr = update
        .attributes
        .get_attr(AttrType::MP_REACHABLE_NLRI)
        .expect("MP_REACH attribute");
    assert!(matches!(&attr.value, AttributeValue::Raw(raw) if raw.code == 14));
    assert_eq!(
        update.attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(attrs)
    );
}

#[test]
fn rfc8955_4_2_4_flowspec_unreach_warning_span_anchors_attr15() {
    use bgpkit_parser::models::DissectionNode;
    use bgpkit_parser::{BgpkitParser, DissectedDiagnosticEvent};
    use std::io::Cursor;

    fn find_node<'a>(node: &'a DissectionNode, field: &str) -> Option<&'a DissectionNode> {
        if node.field == field {
            return Some(node);
        }
        node.children
            .iter()
            .find_map(|child| find_node(child, field))
    }

    let mut attrs = mp_reach_attr(1, u8::from(Safi::FlowSpec), &[], EXAMPLE_1_NLRI);
    attrs.extend_from_slice(&mp_unreach_attr(
        1,
        u8::from(Safi::FlowSpec),
        &[0x04, 0x03, 0x91, 0x00, 0x06],
    ));
    attrs.extend_from_slice(&origin_as_path_attrs());
    let wire = bgp4mp_update_wire(&[], &attrs, &[]);
    let mut iter = BgpkitParser::from_reader(Cursor::new(wire))
        .into_diagnostic_iter()
        .with_dissection();
    match iter.next().expect("record event") {
        DissectedDiagnosticEvent::Record { tree, warnings, .. } => {
            let attr15 = find_node(&tree, "bgp.attr.15").expect("bgp.attr.15 node");
            let warning = warnings
                .iter()
                .find(|w| w.warning.code() == "flowspec_non_recommended_value_length")
                .expect("value-length warning");
            assert_eq!(warning.span.offset, attr15.offset);
            assert_eq!(warning.span.length, attr15.length);
        }
        other => panic!("expected record event, got {other:?}"),
    }
}

#[test]
fn rfc8955_4_1_flowspec_add_path_encoding_keeps_path_id() {
    use bgpkit_parser::models::flowspec::{
        encode_flowspec_nlri_for_family, parse_flowspec_nlri_for_family_with_path,
    };
    let data = [0x03, 0x03, 0x81, 0x06, 0x03, 0x03, 0x81, 0x11];
    let decoded = parse_flowspec_nlri_for_family_with_path(&data, Afi::Ipv4, Safi::FlowSpec, true)
        .expect("ADD-PATH FlowSpec parses");
    assert_eq!(decoded.nlri.path_id, Some(0x0303_8106));
    assert_eq!(decoded.consumed, data.len());
    assert_eq!(
        encode_flowspec_nlri_for_family(&decoded.nlri, Afi::Ipv4, Safi::FlowSpec).unwrap(),
        data.to_vec()
    );

    // Direct parse warnings use the documented unknown-context sentinel.
    let decoded = parse_flowspec_nlri_for_family_with_path(
        &[0x04, 0x03, 0x91, 0x00, 0x06],
        Afi::Ipv4,
        Safi::FlowSpec,
        false,
    )
    .unwrap();
    assert!(matches!(
        decoded.warnings.as_slice(),
        [BgpValidationWarning::FlowSpecNonRecommendedValueLength {
            nlri_type: "unknown",
            component_type: 3,
            value_length: 2,
            ..
        }]
    ));
}

#[test]
fn rfc8955_4_1_flowspec_nonzero_next_hop_and_malformed_nlri_both_reported() {
    let update = reach_update_with_nh(&[0x00], &[192, 0, 2, 1]);
    let warnings = update.attributes.validation_warnings();
    assert_eq!(warnings.len(), 2, "warnings: {warnings:?}");
    assert!(matches!(
        warnings[0],
        BgpValidationWarning::FlowSpecNextHopLengthNonZero {
            next_hop_length: 4,
            ..
        }
    ));
    assert!(matches!(
        warnings[1],
        BgpValidationWarning::MalformedFlowSpecNlri {
            nlri_type: "mp_reach",
            ..
        }
    ));
    let attr = update
        .attributes
        .get_attr(AttrType::MP_REACHABLE_NLRI)
        .expect("MP_REACH attribute");
    assert!(matches!(&attr.value, AttributeValue::Raw(raw) if raw.code == 14));
}

#[test]
fn rfc8955_4_2_flow_spec_bgp4mp_add_path_subtype_tracks_flow_spec_path_ids() {
    use bgpkit_parser::models::Bgp4MpMessage;
    use bgpkit_parser::parse_mrt_record;
    use bgpkit_parser::parser::bgp::messages::parse_bgp_update_message;

    let nlri = [0x03, 0x03, 0x81, 0x06, 0x03, 0x03, 0x81, 0x11];
    let mut attrs = mp_unreach_attr(1, u8::from(Safi::FlowSpec), &nlri);
    attrs.extend_from_slice(&origin_as_path_attrs());
    let update = parse_bgp_update_message(
        Bytes::from(update_body(&[], &attrs, &[])),
        true,
        &AsnLength::Bits32,
    )
    .unwrap();

    let record_with = |msg_type: Bgp4MpType| MrtRecord {
        common_header: CommonHeader {
            timestamp: 1_700_000_000,
            microsecond_timestamp: None,
            entry_type: EntryType::BGP4MP,
            entry_subtype: msg_type as u16,
            length: 0,
        },
        message: MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(Bgp4MpMessage {
            msg_type,
            peer_asn: Asn::new_32bit(65000),
            local_asn: Asn::new_32bit(65001),
            interface_index: 0,
            peer_ip: "10.0.0.1".parse().unwrap(),
            local_ip: "10.0.0.2".parse().unwrap(),
            bgp_message: BgpMessage::Update(update.clone()),
        })),
    };

    // MessageAs4 must reject a FlowSpec withdrawal carrying path IDs.
    assert!(record_with(Bgp4MpType::MessageAs4).encode().is_err());

    // The framed entry subtype and the embedded message subtype must agree.
    let mut mismatch = record_with(Bgp4MpType::MessageAs4Addpath);
    mismatch.common_header.entry_subtype = Bgp4MpType::MessageAs4 as u16;
    assert!(mismatch.encode().is_err());
    let mut mismatch = record_with(Bgp4MpType::MessageAs4Addpath);
    mismatch.message = match mismatch.message {
        MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(mut m)) => {
            m.msg_type = Bgp4MpType::MessageAs4;
            MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(m))
        }
        other => other,
    };
    assert!(mismatch.encode().is_err());

    // MessageAs4Addpath encodes and re-parses to one protocol-17 rule with
    // the original Path Identifier.
    let encoded = record_with(Bgp4MpType::MessageAs4Addpath)
        .encode()
        .expect("ADD-PATH FlowSpec BGP4MP encodes");
    let parsed = parse_mrt_record(&mut std::io::Cursor::new(encoded)).unwrap();
    let MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(message)) = parsed.message else {
        panic!("expected BGP4MP message");
    };
    let BgpMessage::Update(update) = message.bgp_message else {
        panic!("expected UPDATE");
    };
    let nlri = unreach_nlri(&update);
    let rules = nlri.flowspec_nlris.expect("FlowSpec rules");
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].path_id, Some(0x0303_8106));
    assert_eq!(
        rules[0].components,
        vec![FlowSpecComponent::IpProtocol(vec![
            NumericOperator::equal_to(17)
        ])]
    );
}

#[test]
fn rfc8955_4_1_encoder_rejects_invalid_component_order_and_operator_lists() {
    use bgpkit_parser::models::flowspec::encode_flowspec_nlri_for_family;
    use bgpkit_parser::models::flowspec::FlowSpecComponent;
    use bgpkit_parser::models::flowspec::FlowSpecNlri;
    use bgpkit_parser::models::flowspec::NumericOperator;
    let base = FlowSpecNlri {
        path_id: None,
        route_distinguisher: None,
        components: vec![
            FlowSpecComponent::Port(vec![]),
            FlowSpecComponent::IpProtocol(vec![NumericOperator::equal_to(6)]),
        ],
    };
    assert!(encode_flowspec_nlri_for_family(&base, Afi::Ipv4, Safi::FlowSpec).is_err());
}
