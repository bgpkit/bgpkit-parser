//! Wire-level tests for RFC 8956 IPv6 Flow-Spec components.

use super::common::*;
use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::*;
use std::net::IpAddr;
use std::str::FromStr;

fn reach_v6(nlri: &[u8]) -> BgpUpdateMessage {
    let mut attrs = mp_reach_attr(2, u8::from(Safi::FlowSpec), &[], nlri);
    attrs.extend_from_slice(&origin_as_path_attrs());
    parse_update_attrs(&attrs)
}

fn reach_v6_attrs(nlri: &[u8]) -> Vec<u8> {
    let mut attrs = mp_reach_attr(2, u8::from(Safi::FlowSpec), &[], nlri);
    attrs.extend_from_slice(&origin_as_path_attrs());
    attrs
}

fn reach_nlri(update: &BgpUpdateMessage) -> Nlri {
    update
        .attributes
        .iter()
        .find_map(|value| match value {
            AttributeValue::MpReachNlri(nlri) => Some(nlri.clone()),
            _ => None,
        })
        .expect("MP_REACH_NLRI decoded")
}

fn flowspec_components(update: &BgpUpdateMessage) -> Vec<FlowSpecComponent> {
    let nlri = reach_nlri(update);
    assert!(nlri.prefixes.is_empty());
    assert!(nlri.is_flowspec());
    nlri.flowspec_nlris
        .expect("Flow-Spec NLRI list")
        .into_iter()
        .next()
        .expect("one Flow-Spec NLRI")
        .components
}

fn assert_malformed_v6(update: &BgpUpdateMessage, expected_attrs: &[u8]) {
    let warnings = update.attributes.validation_warnings();
    assert_eq!(warnings.len(), 1, "warnings: {warnings:?}");
    assert!(
        matches!(
            &warnings[0],
            BgpValidationWarning::MalformedFlowSpecNlri {
                afi: Afi::Ipv6,
                safi: Safi::FlowSpec,
                nlri_type: "mp_reach",
                ..
            }
        ),
        "warnings: {warnings:?}"
    );
    assert_eq!(warnings[0].code(), "malformed_flow_spec_nlri");
    assert_eq!(warnings[0].action(), ValidationAction::AfiSafiDisable);
    let attr = update
        .attributes
        .get_attr(AttrType::MP_REACHABLE_NLRI)
        .expect("MP_REACH_NLRI attribute");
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

fn assert_non_recommended_length_v6(
    nlri: &[u8],
    expected_component_type: u8,
    expected_value_length: u8,
) -> Vec<FlowSpecComponent> {
    let update = reach_v6(nlri);
    let warnings = update.attributes.validation_warnings();
    assert_eq!(warnings.len(), 1, "warnings: {warnings:?}");
    assert!(
        matches!(
            &warnings[0],
            BgpValidationWarning::FlowSpecNonRecommendedValueLength {
                afi: Afi::Ipv6,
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
    assert_eq!(
        update
            .attributes
            .encode(AsnLength::Bits32)
            .unwrap()
            .as_ref(),
        reach_v6_attrs(nlri).as_slice()
    );
    flowspec_components(&update)
}

/// RFC 8956 §3.8.1 example 1: destination 2001:db8::/32, source
/// ::1234:5678:9a00:0/64-104, upper-layer protocol tcp.
/// (The table in the RFC prints the fourth destination pattern octet as 0xbb,
/// while the prose and the §3.8.2 table give 2001:db8::/32 / 0xb8.)
const EXAMPLE_1_V6_NLRI: &[u8] = &[
    0x12, 0x01, 0x20, 0x00, 0x20, 0x01, 0x0d, 0xb8, // dst 2001:db8::/32
    0x02, 0x68, 0x40, 0x12, 0x34, 0x56, 0x78, 0x9a, // src /104 offset 64
    0x03, 0x81, 0x06, // upper-layer protocol == 6
];

#[test]
fn rfc8956_3_1_3_ipv6_prefix_components_decode_offset_and_padding() {
    let update = reach_v6(EXAMPLE_1_V6_NLRI);
    assert!(update.attributes.validation_warnings().is_empty());
    let components = flowspec_components(&update);
    assert_eq!(components.len(), 3);
    match &components[0] {
        FlowSpecComponent::DestinationIpv6Prefix { offset, prefix } => {
            assert_eq!(*offset, 0);
            assert_eq!(prefix.prefix.prefix_len(), 32);
            assert_eq!(
                prefix.prefix.addr(),
                "2001:db8::".parse::<IpAddr>().unwrap()
            );
        }
        other => panic!("expected DestinationIpv6Prefix, got {other:?}"),
    }
    match &components[1] {
        FlowSpecComponent::SourceIpv6Prefix { offset, prefix } => {
            assert_eq!(*offset, 64);
            assert_eq!(prefix.prefix.prefix_len(), 104);
            assert_eq!(
                prefix.prefix.addr(),
                "::1234:5678:9a00:0".parse::<IpAddr>().unwrap()
            );
        }
        other => panic!("expected SourceIpv6Prefix, got {other:?}"),
    }
    assert_eq!(
        components[2],
        FlowSpecComponent::IpProtocol(vec![NumericOperator::equal_to(6)])
    );

    // Lossless re-encoding reproduces the wire NLRI.
    assert_eq!(
        update
            .attributes
            .encode(AsnLength::Bits32)
            .unwrap()
            .as_ref(),
        reach_v6_attrs(EXAMPLE_1_V6_NLRI).as_slice()
    );

    // §3.8.2: source ::1234:5678:9a00:0/65-104 (39-bit pattern + 1 pad bit).
    let example_2_nlri: &[u8] = &[
        0x0f, 0x01, 0x20, 0x00, 0x20, 0x01, 0x0d, 0xb8, // dst 2001:db8::/32
        0x02, 0x68, 0x41, 0x24, 0x68, 0xac, 0xf1, 0x34, // src /104 offset 65
    ];
    let example_2 = reach_v6(example_2_nlri);
    assert!(example_2.attributes.validation_warnings().is_empty());
    let components = flowspec_components(&example_2);
    match &components[1] {
        FlowSpecComponent::SourceIpv6Prefix { offset, prefix } => {
            assert_eq!(*offset, 65);
            assert_eq!(prefix.prefix.prefix_len(), 104);
            assert_eq!(
                prefix.prefix.addr(),
                "::1234:5678:9a00:0".parse::<IpAddr>().unwrap()
            );
        }
        other => panic!("expected SourceIpv6Prefix, got {other:?}"),
    }
    assert_eq!(
        example_2
            .attributes
            .encode(AsnLength::Bits32)
            .unwrap()
            .as_ref(),
        reach_v6_attrs(example_2_nlri).as_slice()
    );

    // The same NLRI with the padding bit set decodes to the same prefix and
    // re-encodes with the padding bit cleared.
    let padded_nlri: &[u8] = &[
        0x0f, 0x01, 0x20, 0x00, 0x20, 0x01, 0x0d, 0xb8, // dst 2001:db8::/32
        0x02, 0x68, 0x41, 0x24, 0x68, 0xac, 0xf1, 0x35, // padding bit set
    ];
    let padded = reach_v6(padded_nlri);
    assert!(padded.attributes.validation_warnings().is_empty());
    assert_eq!(flowspec_components(&padded), components);
    assert_eq!(
        padded
            .attributes
            .encode(AsnLength::Bits32)
            .unwrap()
            .as_ref(),
        reach_v6_attrs(example_2_nlri).as_slice()
    );

    // A multi-entry NLRI section decodes each entry in turn.
    let mut two_entries = EXAMPLE_1_V6_NLRI.to_vec();
    two_entries.extend_from_slice(example_2_nlri);
    let two = reach_v6(&two_entries);
    assert!(two.attributes.validation_warnings().is_empty());
    assert_eq!(
        reach_nlri(&two)
            .flowspec_nlris
            .expect("Flow-Spec list")
            .len(),
        2
    );
}

#[test]
fn rfc8956_3_1_4_ipv6_prefix_offset_and_length_validation() {
    // length=32, offset=32: offset == length is malformed.
    let malformed_nlri = [0x07, 0x01, 0x20, 0x20, 0xc0, 0x00, 0x02, 0x03];
    let attrs = reach_v6_attrs(&malformed_nlri);
    let update = parse_update_attrs(&attrs);
    assert_malformed_v6(&update, &attrs);

    // length=0, offset=0 is the match-all component and decodes cleanly.
    let match_all_nlri = [0x03, 0x01, 0x00, 0x00];
    let clean = reach_v6(&match_all_nlri);
    assert!(clean.attributes.validation_warnings().is_empty());
    assert_eq!(
        flowspec_components(&clean),
        vec![FlowSpecComponent::DestinationIpv6Prefix {
            offset: 0,
            prefix: NetworkPrefix::from_str("::/0").unwrap(),
        }]
    );
    assert_eq!(
        clean.attributes.encode(AsnLength::Bits32).unwrap().as_ref(),
        reach_v6_attrs(&match_all_nlri).as_slice()
    );

    // length=129 with offset=0 is out of range and malformed.
    let too_long_nlri = [0x03, 0x01, 0x81, 0x00];
    let attrs = reach_v6_attrs(&too_long_nlri);
    let update = parse_update_attrs(&attrs);
    assert_malformed_v6(&update, &attrs);

    // Control: a valid non-zero offset (0 < offset < length < 129).
    let valid_nlri = [0x07, 0x01, 0x20, 0x00, 0x20, 0x01, 0x0d, 0xb8];
    let valid = reach_v6(&valid_nlri);
    assert!(valid.attributes.validation_warnings().is_empty());
    match &flowspec_components(&valid)[0] {
        FlowSpecComponent::DestinationIpv6Prefix { offset, prefix } => {
            assert_eq!(*offset, 0);
            assert_eq!(prefix.prefix.prefix_len(), 32);
            assert_eq!(
                prefix.prefix.addr(),
                "2001:db8::".parse::<IpAddr>().unwrap()
            );
        }
        other => panic!("expected DestinationIpv6Prefix, got {other:?}"),
    }
}

#[test]
fn rfc8956_3_3_5_upper_layer_protocol_non_recommended_value_length() {
    // IPv6 type 3, len=01 (2-octet value 6).
    let components = assert_non_recommended_length_v6(&[0x04, 0x03, 0x91, 0x00, 0x06], 3, 2);
    match &components[0] {
        FlowSpecComponent::IpProtocol(ops) => {
            assert_eq!(ops[0].value, 6);
            assert_eq!(ops[0].value_length, 2);
        }
        other => panic!("expected IpProtocol, got {other:?}"),
    }

    // Control: single-octet value is recommended and silent.
    let clean = reach_v6(&[0x03, 0x03, 0x81, 0x06]);
    assert!(clean.attributes.validation_warnings().is_empty());
}

#[test]
fn rfc8956_3_4_6_icmpv6_type_non_recommended_value_length() {
    // IPv6 type 7, len=01 (2-octet value 128).
    let components = assert_non_recommended_length_v6(&[0x04, 0x07, 0x91, 0x00, 0x80], 7, 2);
    match &components[0] {
        FlowSpecComponent::IcmpType(ops) => assert_eq!(ops[0].value, 128),
        other => panic!("expected IcmpType, got {other:?}"),
    }

    // Control: single-octet value is recommended and silent.
    let clean = reach_v6(&[0x03, 0x07, 0x81, 0x80]);
    assert!(clean.attributes.validation_warnings().is_empty());
}

#[test]
fn rfc8956_3_5_7_icmpv6_code_non_recommended_value_length() {
    // IPv6 type 8, len=01 (2-octet value 0).
    let components = assert_non_recommended_length_v6(&[0x04, 0x08, 0x91, 0x00, 0x00], 8, 2);
    match &components[0] {
        FlowSpecComponent::IcmpCode(ops) => assert_eq!(ops[0].value, 0),
        other => panic!("expected IcmpCode, got {other:?}"),
    }

    // Control: single-octet value is recommended and silent.
    let clean = reach_v6(&[0x03, 0x08, 0x81, 0x00]);
    assert!(clean.attributes.validation_warnings().is_empty());
}

#[test]
fn rfc8956_3_6_8_ipv6_fragment_multi_octet_must_violation_is_malformed() {
    // IPv6 type 12, bitmask len=01 (2-octet bitmask 0x0004) violates the
    // single-octet MUST.
    let nlri = [0x04, 0x0c, 0x91, 0x00, 0x04];
    let attrs = reach_v6_attrs(&nlri);
    let update = parse_update_attrs(&attrs);
    assert_malformed_v6(&update, &attrs);

    // Control: single-octet bitmask decodes cleanly.
    let clean = reach_v6(&[0x03, 0x0c, 0x81, 0x04]);
    assert!(clean.attributes.validation_warnings().is_empty());
    match &flowspec_components(&clean)[0] {
        FlowSpecComponent::Fragment(ops) => {
            assert_eq!(ops[0].bitmask, 0x04);
            assert_eq!(ops[0].value_length, 1);
        }
        other => panic!("expected Fragment, got {other:?}"),
    }
}

#[test]
fn rfc8956_3_6_9_ipv6_fragment_reserved_bit_is_ignored() {
    // 0x01 is the reserved trailing bit of the IPv6 fragment operand; it is
    // ignored on decoding, so the result matches bitmask 0x00.
    let update = reach_v6(&[0x03, 0x0c, 0x81, 0x01]);
    assert!(update.attributes.validation_warnings().is_empty());
    let components = flowspec_components(&update);
    assert_eq!(
        components,
        vec![FlowSpecComponent::Fragment(vec![BitmaskOperator {
            end_of_list: true,
            and_with_next: false,
            value_length: 1,
            not: false,
            match_flag: true,
            bitmask: 0x00,
        }])]
    );

    // Control: bitmask 0x00 decodes identically and both re-encode as 0x00.
    let clean = reach_v6(&[0x03, 0x0c, 0x81, 0x00]);
    assert!(clean.attributes.validation_warnings().is_empty());
    assert_eq!(flowspec_components(&clean), components);
    assert_eq!(
        update.attributes.encode(AsnLength::Bits32).unwrap(),
        clean.attributes.encode(AsnLength::Bits32).unwrap()
    );
}

#[test]
fn rfc8956_3_7_10_flow_label_should_be_four_octets() {
    // IPv6 type 13, 1-octet value 5 is accepted with a SHOULD warning.
    let components = assert_non_recommended_length_v6(&[0x03, 0x0d, 0x81, 0x05], 13, 1);
    match &components[0] {
        FlowSpecComponent::FlowLabel(ops) => {
            assert_eq!(ops[0].value, 5);
            assert_eq!(ops[0].value_length, 1);
        }
        other => panic!("expected FlowLabel, got {other:?}"),
    }

    // Control: 4-octet value is recommended and silent.
    let clean = reach_v6(&[0x06, 0x0d, 0xa1, 0x00, 0x01, 0x23, 0x45]);
    assert!(clean.attributes.validation_warnings().is_empty());
    match &flowspec_components(&clean)[0] {
        FlowSpecComponent::FlowLabel(ops) => {
            assert_eq!(ops[0].value, 0x12345);
            assert_eq!(ops[0].value_length, 4);
        }
        other => panic!("expected FlowLabel, got {other:?}"),
    }
}
