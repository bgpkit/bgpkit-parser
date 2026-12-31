//! Wire-level tests for RFC 4271bis message-header, OPEN/capability,
//! AS_PATH/AS4_PATH, NEXT_HOP and missing-NLRI handling.

use super::common::*;
use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::messages::{
    parse_bgp_message_with_warnings, parse_bgp_update_message,
};
use bytes::Bytes;

fn parse_open_body(body: &[u8]) -> BgpOpenMessage {
    let wire = bgp_message_wire(BgpMessageType::OPEN, body);
    let mut bytes = Bytes::from(wire);
    match bgpkit_parser::parser::bgp::messages::parse_bgp_message(
        &mut bytes,
        false,
        &AsnLength::Bits16,
    )
    .unwrap()
    {
        BgpMessage::Open(open) => open,
        other => panic!("expected OPEN, got {other:?}"),
    }
}

fn message_wire(marker: [u8; 16], length: u16, msg_type: u8, body: &[u8]) -> Vec<u8> {
    let mut wire = marker.to_vec();
    wire.extend_from_slice(&length.to_be_bytes());
    wire.push(msg_type);
    wire.extend_from_slice(body);
    wire
}

fn update_with_attrs(attrs: &[u8], announced: &[u8]) -> BgpUpdateMessage {
    parse_bgp_update_message(
        Bytes::from(update_body(&[], attrs, announced)),
        false,
        &AsnLength::Bits32,
    )
    .expect("UPDATE parses")
}

fn next_hop_attr(ip: [u8; 4]) -> Vec<u8> {
    let mut attr = vec![0x40, 0x03, 0x04];
    attr.extend_from_slice(&ip);
    attr
}

fn update_with_as4_path(as4_path_value: &[u8]) -> BgpUpdateMessage {
    let mut attrs = vec![
        0x40, 0x01, 0x01, 0x00, // ORIGIN = IGP
        0x40, 0x02, 0x04, 0x02, 0x01, 0x5b, 0xa0, // AS_PATH (2-octet) = [23456]
    ];
    attrs.extend_from_slice(&next_hop_attr([192, 0, 2, 254]));
    attrs.extend_from_slice(&attr(0xc0, 0x11, as4_path_value));
    parse_bgp_update_message(
        Bytes::from(update_body(&[], &attrs, &[24, 203, 0, 113])),
        false,
        &AsnLength::Bits16,
    )
    .expect("UPDATE parses")
}

// ---------------------------------------------------------------------------
// RFC 4271bis §5.1 message header
// ---------------------------------------------------------------------------

#[test]
fn rfc4271bis_5_1_4_bad_marker_reports_connection_not_synchronized() {
    let wire = message_wire([0x00; 16], 19, BgpMessageType::KEEPALIVE as u8, &[]);
    let mut bytes = Bytes::from(wire);
    let result = parse_bgp_message_with_warnings(&mut bytes, false, &AsnLength::Bits32).unwrap();
    assert_eq!(result.value, BgpMessage::KeepAlive);
    assert_eq!(
        result.warnings,
        vec![BgpValidationWarning::MessageHeaderConnectionNotSynchronized]
    );
    assert_eq!(
        result.warnings[0].code(),
        "message_header_connection_not_synchronized"
    );
    assert_eq!(result.warnings[0].action(), ValidationAction::SessionReset);

    // Control: the standard all-0xFF marker is clean.
    let wire = message_wire([0xFF; 16], 19, BgpMessageType::KEEPALIVE as u8, &[]);
    let mut bytes = Bytes::from(wire);
    let result = parse_bgp_message_with_warnings(&mut bytes, false, &AsnLength::Bits32).unwrap();
    assert!(result.warnings.is_empty());
}

#[test]
fn rfc4271bis_5_1_5_message_length_above_4096_is_flagged() {
    let body = update_body(&[], &[], &[]);
    let wire = message_wire([0xFF; 16], 4097, BgpMessageType::UPDATE as u8, &body);
    let mut bytes = Bytes::from(wire);
    let result = parse_bgp_message_with_warnings(&mut bytes, false, &AsnLength::Bits32).unwrap();
    assert!(matches!(result.value, BgpMessage::Update(_)));
    assert!(result
        .warnings
        .contains(&BgpValidationWarning::MessageHeaderLengthTooLarge { length: 4097 }));
    assert!(result
        .warnings
        .iter()
        .any(|w| matches!(w, BgpValidationWarning::MessageHeaderLengthMismatch { .. })));

    // Control: a 4096-octet message is within the base limit. Build a real
    // 4096-octet UPDATE: header (19) + withdrawn length (2) + attribute length
    // (2) + one 4-octet-header unknown attribute carrying 4069 octets.
    let mut attrs = vec![0xd0, 250]; // optional transitive, extended length
    attrs.extend_from_slice(&4069u16.to_be_bytes());
    attrs.extend(std::iter::repeat_n(0u8, 4069));
    let body = update_body(&[], &attrs, &[]);
    assert_eq!(body.len() + 19, 4096);
    let wire = message_wire([0xFF; 16], 4096, BgpMessageType::UPDATE as u8, &body);
    let mut bytes = Bytes::from(wire);
    let result = parse_bgp_message_with_warnings(&mut bytes, false, &AsnLength::Bits32).unwrap();
    assert!(matches!(result.value, BgpMessage::Update(_)));
    assert!(
        result.warnings.is_empty(),
        "unexpected warnings: {:?}",
        result.warnings
    );
}

#[test]
fn rfc4271bis_5_1_6_length_mismatch_is_flagged() {
    let body = update_body(&[], &[], &[]);
    // Declared length (24) is 1 octet larger than the 23-octet message present.
    let wire = message_wire([0xFF; 16], 24, BgpMessageType::UPDATE as u8, &body);
    let mut bytes = Bytes::from(wire);
    let result = parse_bgp_message_with_warnings(&mut bytes, false, &AsnLength::Bits32).unwrap();
    assert!(matches!(result.value, BgpMessage::Update(_)));
    assert_eq!(
        result.warnings,
        vec![BgpValidationWarning::MessageHeaderLengthMismatch {
            declared: 5,
            actual: 4
        }]
    );

    // Control: matching length produces no finding.
    let wire = update_message_wire(&[], &[], &[]);
    let mut bytes = Bytes::from(wire);
    let result = parse_bgp_message_with_warnings(&mut bytes, false, &AsnLength::Bits32).unwrap();
    assert!(result.warnings.is_empty());
}

#[test]
fn rfc4271bis_5_2_2_1_16_duplicate_capability_is_flagged() {
    let params = capabilities_param(&[&[65, 4, 0, 0, 0xfd, 0xe8], &[2, 0], &[2, 0]]);
    let open = parse_open_body(&open_body_with(4, 65000, 180, [192, 0, 2, 1], &params));
    assert_eq!(
        open.validation_warnings(),
        vec![BgpValidationWarning::DuplicateCapability { capability_code: 2 }]
    );
    assert_eq!(
        open.validation_warnings()[0].action(),
        ValidationAction::None
    );

    // Control: a single Route Refresh capability is clean.
    let params = capabilities_param(&[&[65, 4, 0, 0, 0xfd, 0xe8], &[2, 0]]);
    let open = parse_open_body(&open_body_with(4, 65000, 180, [192, 0, 2, 1], &params));
    assert!(open.validation_warnings().is_empty());
}

#[test]
fn rfc4271bis_5_2_2_1_18_multiple_capabilities_parameters_are_flagged() {
    let mut params = capabilities_param(&[&[65, 4, 0, 0, 0xfd, 0xe8]]);
    params.extend_from_slice(&capabilities_param(&[&[2, 0]]));
    let open = parse_open_body(&open_body_with(4, 65000, 180, [192, 0, 2, 1], &params));
    assert_eq!(
        open.validation_warnings(),
        vec![BgpValidationWarning::MultipleCapabilitiesParameters { parameter_count: 2 }]
    );

    // Control: a single Capabilities parameter is clean.
    let params = capabilities_param(&[&[65, 4, 0, 0, 0xfd, 0xe8], &[2, 0]]);
    let open = parse_open_body(&open_body_with(4, 65000, 180, [192, 0, 2, 1], &params));
    assert!(open.validation_warnings().is_empty());
}

// ---------------------------------------------------------------------------
// RFC 4271bis §7 / §8 error handling
// ---------------------------------------------------------------------------

#[test]
fn rfc4271bis_7_1_1_43_next_hop_with_mp_reach_is_flagged() {
    let mut attrs = mp_reach_attr(
        2,
        1,
        &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        &[32, 0x20, 0x01, 0x0d, 0xb8],
    );
    attrs.extend_from_slice(&origin_as_path_attrs());
    attrs.extend_from_slice(&next_hop_attr([192, 0, 2, 254]));
    let update = update_with_attrs(&attrs, &[24, 203, 0, 113]);
    let warnings = update.attributes.validation_warnings();
    assert!(warnings.contains(&BgpValidationWarning::NextHopWithMpReach));

    // Control: MP_REACH + classic NLRI without NEXT_HOP has no such finding.
    let mut attrs = mp_reach_attr(
        2,
        1,
        &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        &[32, 0x20, 0x01, 0x0d, 0xb8],
    );
    attrs.extend_from_slice(&origin_as_path_attrs());
    let update = update_with_attrs(&attrs, &[24, 203, 0, 113]);
    assert!(!update
        .attributes
        .validation_warnings()
        .contains(&BgpValidationWarning::NextHopWithMpReach));
}

#[test]
fn rfc4271bis_8_3_79_unknown_optional_parameter_is_flagged() {
    let params = [0x63, 0x01, 0x00];
    let open = parse_open_body(&open_body_with(4, 65000, 180, [192, 0, 2, 1], &params));
    assert_eq!(
        open.validation_warnings(),
        vec![BgpValidationWarning::UnsupportedOptionalParameter { parameter_type: 99 }]
    );
    assert_eq!(
        open.validation_warnings()[0].action(),
        ValidationAction::SessionReset
    );
    // Preserved for round-trip.
    let ParamValue::Raw(raw) = &open.opt_params[0].param_value else {
        panic!("expected raw parameter");
    };
    assert_eq!(raw, &vec![0x00]);

    // Control: a Capabilities parameter is recognized.
    let params = capabilities_param(&[&[2, 0]]);
    let open = parse_open_body(&open_body_with(4, 65000, 180, [192, 0, 2, 1], &params));
    assert!(open.validation_warnings().is_empty());
}

#[test]
fn rfc4271bis_8_3_80_later_type_255_parameter_is_unrecognized() {
    let mut params = capabilities_param(&[&[2, 0]]);
    params.extend_from_slice(&[0xff, 0x01, 0x00]);
    let open = parse_open_body(&open_body_with(4, 65000, 180, [192, 0, 2, 1], &params));
    assert_eq!(
        open.validation_warnings(),
        vec![BgpValidationWarning::UnsupportedOptionalParameter {
            parameter_type: 255
        }]
    );
}

#[test]
fn rfc4271bis_8_3_81_malformed_recognized_capability_is_flagged() {
    let params = capabilities_param(&[&[1, 3, 0x00, 0x01, 0x01]]);
    let body = open_body_with(4, 65000, 180, [192, 0, 2, 1], &params);
    let open = parse_open_body(&body);
    assert_eq!(
        open.validation_warnings(),
        vec![BgpValidationWarning::MalformedCapabilityValue { capability_code: 1 }]
    );
    assert_eq!(
        open.validation_warnings()[0].action(),
        ValidationAction::SessionReset
    );
    let ParamValue::Capacities(caps) = &open.opt_params[0].param_value else {
        panic!("expected capabilities");
    };
    assert!(matches!(caps[0].value, CapabilityValue::Raw(_)));
    // Lossless: raw bytes round-trip.
    assert_eq!(open.encode().unwrap(), Bytes::from(body));

    // Control: valid Multiprotocol Extensions capability is clean.
    let params = capabilities_param(&[&[1, 4, 0x00, 0x02, 0x00, 0x01]]);
    let open = parse_open_body(&open_body_with(4, 65000, 180, [192, 0, 2, 1], &params));
    assert!(open.validation_warnings().is_empty());
}

#[test]
fn rfc4271bis_8_4_3_2_91_missing_nlri_escalates_to_session_reset() {
    // ORIGIN + AS_PATH + malformed MED (length 3), no reachable NLRI.
    let mut attrs = origin_as_path_attrs();
    attrs.extend_from_slice(&[0x80, 0x04, 0x03, 0x00, 0x00, 0x01]);
    let update = update_with_attrs(&attrs, &[]);
    assert!(update
        .attributes
        .validation_warnings()
        .iter()
        .any(|w| w.action() == ValidationAction::TreatAsWithdraw));
    assert_eq!(
        update.aggregate_validation_action(),
        ValidationAction::SessionReset
    );

    // Control: the same malformed MED with reachable NLRI stays treat-as-withdraw.
    let mut attrs = origin_as_path_attrs();
    attrs.extend_from_slice(&next_hop_attr([192, 0, 2, 254]));
    attrs.extend_from_slice(&[0x80, 0x04, 0x03, 0x00, 0x00, 0x01]);
    let update = update_with_attrs(&attrs, &[24, 203, 0, 113]);
    assert_eq!(
        update.aggregate_validation_action(),
        ValidationAction::TreatAsWithdraw
    );

    // An empty MP_REACH_NLRI encodes no reachable NLRI, so the missing-NLRI
    // escalation still applies; adding a prefix turns it into an announcement.
    let mut attrs = origin_as_path_attrs();
    attrs.extend_from_slice(&mp_reach_attr(1, 1, &[], &[]));
    attrs.extend_from_slice(&[0x80, 0x04, 0x03, 0x00, 0x00, 0x01]);
    let update = update_with_attrs(&attrs, &[]);
    assert_eq!(
        update.aggregate_validation_action(),
        ValidationAction::SessionReset
    );
    let mut attrs = origin_as_path_attrs();
    attrs.extend_from_slice(&mp_reach_attr(1, 1, &[192, 0, 2, 254], &[24, 203, 0, 113]));
    attrs.extend_from_slice(&[0x80, 0x04, 0x03, 0x00, 0x00, 0x01]);
    let update = update_with_attrs(&attrs, &[]);
    assert_eq!(
        update.aggregate_validation_action(),
        ValidationAction::TreatAsWithdraw
    );
}

#[test]
fn rfc4271bis_8_4_5_4_105_zero_count_as_path_segment_is_malformed() {
    let mut attrs = vec![0x40, 0x01, 0x01, 0x00];
    attrs.extend_from_slice(&[0x40, 0x02, 0x02, 0x02, 0x00]);
    attrs.extend_from_slice(&next_hop_attr([192, 0, 2, 254]));
    let update = update_with_attrs(&attrs, &[24, 203, 0, 113]);
    let warning = update
        .attributes
        .validation_warnings()
        .iter()
        .find(|w| matches!(w, BgpValidationWarning::MalformedAsPath { .. }))
        .expect("MalformedAsPath warning");
    assert_eq!(warning.action(), ValidationAction::TreatAsWithdraw);
    assert!(matches!(
        update.attributes.get_attr(AttrType::AS_PATH).unwrap().value,
        AttributeValue::Raw(_)
    ));

    // Control: a one-ASN AS_SEQUENCE is clean.
    let mut attrs = vec![0x40, 0x01, 0x01, 0x00];
    attrs.extend_from_slice(&[0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfb, 0xf0]);
    attrs.extend_from_slice(&next_hop_attr([192, 0, 2, 254]));
    let update = update_with_attrs(&attrs, &[24, 203, 0, 113]);
    assert!(update.attributes.validation_warnings().is_empty());
}

#[test]
fn rfc4271bis_8_4_5_8_112_aggregator_width_must_match_session() {
    // 6-octet AGGREGATOR parsed with a 4-octet-capability session.
    let mut attrs = vec![0x40, 0x01, 0x01, 0x00];
    attrs.extend_from_slice(&[0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfb, 0xf0]);
    attrs.extend_from_slice(&next_hop_attr([192, 0, 2, 254]));
    attrs.extend_from_slice(&[0xc0, 0x07, 0x06, 0x00, 0x01, 192, 0, 2, 1]);
    let update = update_with_attrs(&attrs, &[24, 203, 0, 113]);
    let warning = update
        .attributes
        .validation_warnings()
        .iter()
        .find(|w| {
            matches!(
                w,
                BgpValidationWarning::OptionalAttributeError {
                    attr_type: AttrType::AGGREGATOR,
                    ..
                }
            )
        })
        .expect("OptionalAttributeError for AGGREGATOR");
    assert_eq!(warning.action(), ValidationAction::AttributeDiscard);
    assert!(update.attributes.aggregator().is_none());
    assert!(matches!(
        update
            .attributes
            .get_attr(AttrType::AGGREGATOR)
            .unwrap()
            .value,
        AttributeValue::Raw(_)
    ));

    // Control: 8-octet AGGREGATOR in a 4-octet-capability session is clean.
    let mut attrs = vec![0x40, 0x01, 0x01, 0x00];
    attrs.extend_from_slice(&[0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfb, 0xf0]);
    attrs.extend_from_slice(&next_hop_attr([192, 0, 2, 254]));
    attrs.extend_from_slice(&[0xc0, 0x07, 0x08, 0x00, 0x00, 0x00, 0x01, 192, 0, 2, 1]);
    let update = update_with_attrs(&attrs, &[24, 203, 0, 113]);
    assert!(update.attributes.validation_warnings().is_empty());
}

#[test]
fn rfc4271bis_13_2_2_1_168_confed_segment_in_as4_path_is_flagged() {
    // AS_CONFED_SET [64497]
    let update = update_with_as4_path(&[0x04, 0x01, 0x00, 0x00, 0xfb, 0xf1]);
    let warnings = update.attributes.validation_warnings();
    assert!(
        !warnings.contains(&BgpValidationWarning::AsPathContainsConfedSet {
            attr_type: AttrType::AS4_PATH
        })
    );
    let warning = warnings
        .iter()
        .find(|w| {
            matches!(
                w,
                BgpValidationWarning::As4PathConfedSegmentsDiscarded { .. }
            )
        })
        .expect("As4PathConfedSegmentsDiscarded");
    assert_eq!(
        warning,
        &BgpValidationWarning::As4PathConfedSegmentsDiscarded { removed: 1 }
    );
    assert_eq!(warning.action(), ValidationAction::None);
    assert_eq!(
        update.attributes.as4_path().unwrap().segments.len(),
        1,
        "AS4_PATH is kept lossless; confederation removal happens at merge time"
    );
}

#[test]
fn rfc4271bis_13_2_2_1_169_confed_segments_are_removed_from_as4_path() {
    // AS_CONFED_SEQUENCE [65010] + AS_SEQUENCE [126976]
    let value = [
        0x03, 0x01, 0x00, 0x00, 0xfd, 0xf2, // ConfedSequence 65010
        0x02, 0x01, 0x00, 0x01, 0xf0, 0x00, // AsSequence 126976
    ];
    let update = update_with_as4_path(&value);
    assert!(update
        .attributes
        .validation_warnings()
        .contains(&BgpValidationWarning::As4PathConfedSegmentsDiscarded { removed: 1 }));
    assert_eq!(
        update.attributes.as4_path().unwrap().segments.len(),
        2,
        "AS4_PATH attribute bytes preserved"
    );
    assert_eq!(
        update.attributes.effective_as_path(),
        Some(AsPath::from_segments(vec![AsPathSegment::sequence([
            126976
        ])]))
    );
}

#[test]
fn rfc4271bis_13_2_2_1_170_malformed_as4_path_is_attribute_discarded() {
    let update = update_with_as4_path(&[0x02, 0x00, 0x02, 0x00]);
    let warning = update
        .attributes
        .validation_warnings()
        .iter()
        .find(|w| {
            matches!(
                w,
                BgpValidationWarning::OptionalAttributeError {
                    attr_type: AttrType::AS4_PATH,
                    ..
                }
            )
        })
        .expect("OptionalAttributeError for AS4_PATH");
    assert_eq!(warning.action(), ValidationAction::AttributeDiscard);
    assert!(update.attributes.as4_path().is_none());
}

#[test]
fn rfc4271bis_13_3_3_177_next_hop_without_legacy_nlri_is_flagged() {
    let mut attrs = origin_as_path_attrs();
    attrs.extend_from_slice(&next_hop_attr([192, 0, 2, 254]));
    let update = parse_bgp_update_message(
        Bytes::from(update_body(&[24, 198, 51, 100], &attrs, &[])),
        false,
        &AsnLength::Bits32,
    )
    .unwrap();
    assert!(update
        .attributes
        .validation_warnings()
        .contains(&BgpValidationWarning::NextHopWithoutLegacyNlri));

    // Control: classic IPv4 NLRI with NEXT_HOP is clean.
    let update = update_with_attrs(&attrs, &[24, 203, 0, 113]);
    assert!(!update
        .attributes
        .validation_warnings()
        .contains(&BgpValidationWarning::NextHopWithoutLegacyNlri));
}

#[test]
fn rfc4271bis_13_3_3_1_179_invalid_next_hop_host_address() {
    let mut attrs = origin_as_path_attrs();
    attrs.extend_from_slice(&next_hop_attr([0, 0, 0, 0]));
    let update = update_with_attrs(&attrs, &[24, 203, 0, 113]);
    let warning = update
        .attributes
        .validation_warnings()
        .iter()
        .find(|w| matches!(w, BgpValidationWarning::InvalidNextHopAttribute { .. }))
        .expect("InvalidNextHopAttribute warning");
    assert_eq!(warning.action(), ValidationAction::TreatAsWithdraw);

    // Multicast is also not a valid IPv4 host address.
    let mut attrs = origin_as_path_attrs();
    attrs.extend_from_slice(&next_hop_attr([224, 0, 0, 1]));
    let update = update_with_attrs(&attrs, &[24, 203, 0, 113]);
    assert!(update
        .attributes
        .validation_warnings()
        .iter()
        .any(|w| matches!(w, BgpValidationWarning::InvalidNextHopAttribute { .. })));

    // Control: a unicast host address is clean.
    let mut attrs = origin_as_path_attrs();
    attrs.extend_from_slice(&next_hop_attr([192, 0, 2, 254]));
    let update = update_with_attrs(&attrs, &[24, 203, 0, 113]);
    assert!(update.attributes.validation_warnings().is_empty());
}

// ---------------------------------------------------------------------------
// Review regressions: OPEN capability values outside the modeled enums, and
// header findings through the diagnostic iterator.
// ---------------------------------------------------------------------------

#[test]
fn rfc4271bis_8_3_unknown_safi_capability_is_not_malformed() {
    // Multiprotocol Extensions capability for <1/132> (RTC): a valid, widely
    // deployed family the Safi enum does not model. It stays Raw and is NOT
    // reported as a malformed capability (no SessionReset).
    let cap = [1u8, 4, 0, 1, 0, 132];
    let params = capabilities_param(&[&cap]);
    let open = parse_open_body(&open_body_with(4, 65000, 180, [192, 0, 2, 1], &params));
    assert!(
        !open
            .validation_warnings()
            .iter()
            .any(|w| matches!(w, BgpValidationWarning::MalformedCapabilityValue { .. })),
        "unexpected warnings: {:?}",
        open.validation_warnings()
    );

    // Extended Next Hop with a non-zero high octet of the 2-octet NLRI SAFI
    // (0x0101) is structurally malformed, not an unknown SAFI.
    let bad_ext = [5u8, 6, 0, 1, 0x01, 0x01, 0, 2];
    let params = capabilities_param(&[&bad_ext]);
    let open = parse_open_body(&open_body_with(4, 65000, 180, [192, 0, 2, 1], &params));
    assert_eq!(
        open.validation_warnings(),
        vec![BgpValidationWarning::MalformedCapabilityValue { capability_code: 5 }]
    );

    // BGP Role capability (code 9) with a non-1 length is malformed.
    let bad_role = [9u8, 0];
    let params = capabilities_param(&[&bad_role]);
    let open = parse_open_body(&open_body_with(4, 65000, 180, [192, 0, 2, 1], &params));
    assert_eq!(
        open.validation_warnings(),
        vec![BgpValidationWarning::MalformedCapabilityValue { capability_code: 9 }]
    );
}

#[test]
fn rfc4271bis_5_1_3_header_warnings_reach_the_diagnostic_iterator() {
    use bgpkit_parser::{BgpkitParser, DiagnosticEvent};
    use std::io::Cursor;

    // KEEPALIVE with a non-0xFF Marker: parse_bgp_message drops the header
    // finding, but the diagnostic iterator must report it on the record.
    let keepalive = message_wire([0x00; 16], 19, BgpMessageType::KEEPALIVE as u8, &[]);
    let wire = bgp4mp_message_wire(&keepalive);
    let mut iter = BgpkitParser::from_reader(Cursor::new(wire)).into_diagnostic_iter();
    match iter.next().unwrap() {
        DiagnosticEvent::Record { warnings, .. } => assert!(
            warnings.contains(&BgpValidationWarning::MessageHeaderConnectionNotSynchronized),
            "unexpected warnings: {warnings:?}"
        ),
        other => panic!("expected record, got {other:?}"),
    }

    // UPDATE: the header finding comes first in record traversal order.
    let body = update_body(&[], &[], &[24, 203, 0, 113]);
    let update = message_wire(
        [0x00; 16],
        (19 + body.len()) as u16,
        BgpMessageType::UPDATE as u8,
        &body,
    );
    let wire = bgp4mp_message_wire(&update);
    let mut iter = BgpkitParser::from_reader(Cursor::new(wire)).into_diagnostic_iter();
    match iter.next().unwrap() {
        DiagnosticEvent::Record { warnings, .. } => {
            assert_eq!(
                warnings.first(),
                Some(&BgpValidationWarning::MessageHeaderConnectionNotSynchronized),
                "header warning must precede body warnings: {warnings:?}"
            );
        }
        other => panic!("expected record, got {other:?}"),
    }
}

#[test]
fn rfc4271bis_8_3_multi_tuple_capability_structure_checked_before_unsupported() {
    // ADD-PATH: AFI 1, unmodeled SAFI 132, invalid Send/Receive 0 -> ignored capability.
    let addpath_bad_sr = [69u8, 4, 0, 1, 132, 0];
    let params = capabilities_param(&[&addpath_bad_sr]);
    // RFC 7911 §4: an unrecognized Send/Receive value (0) means the capability
    // is treated as not understood and ignored (Raw), not malformed.
    let open = parse_open_body(&open_body_with(4, 65000, 180, [192, 0, 2, 1], &params));
    assert!(
        open.validation_warnings().is_empty(),
        "warnings: {:?}",
        open.validation_warnings()
    );

    // Second tuple has an invalid Send/Receive 0 while the first is valid; the
    // whole capability is still ignored.
    let addpath_second_bad = [69u8, 8, 0, 1, 132, 3, 0, 1, 1, 0];
    let params = capabilities_param(&[&addpath_second_bad]);
    let open = parse_open_body(&open_body_with(4, 65000, 180, [192, 0, 2, 1], &params));
    assert!(
        open.validation_warnings().is_empty(),
        "warnings: {:?}",
        open.validation_warnings()
    );

    // Extended Next Hop: first tuple has an unmodeled NLRI AFI (unmodeled = ok),
    // second tuple has a non-zero high SAFI octet -> malformed.
    let ext_bad_second = [
        5u8, 12, 0x01, 0x00, 0x00, 0x01, 0, 2, 0x01, 0x00, 0x01, 0x01, 0, 2,
    ];
    let params = capabilities_param(&[&ext_bad_second]);
    let open = parse_open_body(&open_body_with(4, 65000, 180, [192, 0, 2, 1], &params));
    assert_eq!(
        open.validation_warnings(),
        vec![BgpValidationWarning::MalformedCapabilityValue { capability_code: 5 }]
    );
}

#[test]
fn rfc4271bis_5_1_3_bgp4mp_et_header_findings_reach_the_diagnostic_iterator() {
    use bgpkit_parser::{BgpkitParser, DiagnosticEvent};
    use std::io::Cursor;

    let keepalive = message_wire([0x00; 16], 19, BgpMessageType::KEEPALIVE as u8, &[]);
    // BGP4MP record for an AS4 message carrying the KEEPALIVE.
    let mut wire = bgp4mp_message_wire(&keepalive);
    // Convert the BGP4MP (16) record into BGP4MP_ET (17): the 12-octet common
    // header (timestamp, type, subtype, length) is followed by the 4-octet
    // microsecond field, then the identical BGP4MP body.
    wire[5] = 17; // entry type low byte
    let old_len = u32::from_be_bytes([wire[8], wire[9], wire[10], wire[11]]);
    let new_len = old_len + 4;
    wire[8..12].copy_from_slice(&new_len.to_be_bytes());
    wire.splice(12..12, [0u8, 0, 0x01, 0xE2]); // 0.482 ms

    let mut iter = BgpkitParser::from_reader(Cursor::new(wire)).into_diagnostic_iter();
    match iter.next().expect("record event") {
        DiagnosticEvent::Record { warnings, .. } => assert!(
            warnings.contains(&BgpValidationWarning::MessageHeaderConnectionNotSynchronized),
            "unexpected warnings: {warnings:?}"
        ),
        other => panic!("expected record, got {other:?}"),
    }
}

#[test]
fn rfc4271bis_5_1_3_record_validation_warnings_with_raw_is_public() {
    // The helper must be reachable through the crate root.
    let _: fn(
        &bgpkit_parser::models::MrtRecord,
        &bgpkit_parser::parser::mrt::RawMrtRecord,
    ) -> Vec<BgpValidationWarning> = bgpkit_parser::record_validation_warnings_with_raw;
}

#[test]
fn rfc4271bis_8_4_3_2_classic_domain_path_warning_keeps_order_and_reason() {
    // ORIGIN only (missing AS_PATH/NEXT_HOP) plus D-PATH and classic IPv4 NLRI.
    let mut attrs = vec![0x40, 0x01, 0x01, 0x00];
    attrs.extend_from_slice(&attr(
        0xc0,
        36,
        &[0x01, 0x00, 0x00, 0xfd, 0xe8, 0x00, 0x01, 0x46],
    ));
    let update = update_with_attrs(&attrs, &[24, 203, 0, 113]);
    let warnings = update.attributes.validation_warnings();
    let missing = warnings
        .iter()
        .position(|w| matches!(w, BgpValidationWarning::MissingWellKnownAttribute { .. }))
        .expect("missing mandatory attribute warning");
    let dpath = warnings
        .iter()
        .position(|w| {
            matches!(
                w,
                BgpValidationWarning::OptionalAttributeError { attr_type, .. }
                    if *attr_type == AttrType::BGP_DOMAIN_PATH
            )
        })
        .expect("D-PATH warning");
    assert!(dpath > missing, "warnings: {warnings:?}");
    assert!(
        matches!(
            &warnings[dpath],
            BgpValidationWarning::OptionalAttributeError { reason, .. }
                if reason.contains("classic IPv4 unicast NLRI")
        ),
        "warnings: {warnings:?}"
    );
}

#[test]
fn rfc4271bis_5_1_6_concatenated_stream_messages_do_not_warn_length_mismatch() {
    let first = update_message_wire(&[], &origin_as_path_attrs(), &[24, 203, 0, 113]);
    let second = update_message_wire(&[], &origin_as_path_attrs(), &[24, 198, 51, 100]);
    let mut raw = first.to_vec();
    raw.extend_from_slice(&second);
    let mut stream = Bytes::from(raw);
    let result = parse_bgp_message_with_warnings(&mut stream, false, &AsnLength::Bits32).unwrap();
    assert!(
        !result
            .warnings
            .iter()
            .any(|w| matches!(w, BgpValidationWarning::MessageHeaderLengthMismatch { .. })),
        "streaming parse must not flag the next message as a length mismatch: {:?}",
        result.warnings
    );
}
