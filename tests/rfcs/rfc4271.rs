//! Wire-level tests for RFC 4271 message header, OPEN and UPDATE error handling.

use super::common::*;
use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::messages::{
    parse_bgp_message, parse_bgp_message_with_warnings, parse_bgp_update_message,
};
use bytes::Bytes;

fn parse_open_body(body: &[u8]) -> BgpOpenMessage {
    let mut bytes = Bytes::from(bgp_message_wire(BgpMessageType::OPEN, body));
    match parse_bgp_message(&mut bytes, false, &AsnLength::Bits16).unwrap() {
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

#[test]
fn rfc4271_4_1_2_bad_marker_reports_connection_not_synchronized() {
    let wire = message_wire([0x00; 16], 19, BgpMessageType::KEEPALIVE as u8, &[]);
    let mut bytes = Bytes::from(wire);
    let result = parse_bgp_message_with_warnings(&mut bytes, false, &AsnLength::Bits16).unwrap();
    assert_eq!(result.value, BgpMessage::KeepAlive);
    assert_eq!(
        result.warnings,
        vec![BgpValidationWarning::MessageHeaderConnectionNotSynchronized]
    );

    // Control: all-0xFF marker is clean.
    let wire = message_wire([0xFF; 16], 19, BgpMessageType::KEEPALIVE as u8, &[]);
    let mut bytes = Bytes::from(wire);
    let result = parse_bgp_message_with_warnings(&mut bytes, false, &AsnLength::Bits16).unwrap();
    assert!(result.warnings.is_empty());
}

#[test]
fn rfc4271_4_1_3_message_length_above_4096_is_flagged() {
    let body = update_body(&[], &[], &[]);
    let wire = message_wire([0xFF; 16], 4097, BgpMessageType::UPDATE as u8, &body);
    let mut bytes = Bytes::from(wire);
    let result = parse_bgp_message_with_warnings(&mut bytes, false, &AsnLength::Bits16).unwrap();
    assert!(result
        .warnings
        .contains(&BgpValidationWarning::MessageHeaderLengthTooLarge { length: 4097 }));
    // The same finding reaches the existing UPDATE warning sink.
    match &result.value {
        BgpMessage::Update(update) => assert!(update
            .attributes
            .validation_warnings()
            .contains(&BgpValidationWarning::MessageHeaderLengthTooLarge { length: 4097 })),
        other => panic!("expected UPDATE, got {other:?}"),
    }
}

#[test]
fn rfc4271_6_30_notification_without_subcode_uses_zero() {
    let notification = BgpNotificationMessage {
        error: BgpError::OpenError(OpenError::UNSPECIFIC),
        data: Vec::new(),
    };
    assert_eq!(notification.encode(), Bytes::from_static(&[2, 0]));

    let hold_timer = BgpNotificationMessage {
        error: BgpError::HoldTimerExpired(0),
        data: Vec::new(),
    };
    assert_eq!(hold_timer.encode(), Bytes::from_static(&[4, 0]));
}

#[test]
fn rfc4271_6_1_31_header_framing_errors_remain_fatal() {
    // Length below 19 (RFC 4271 §6.1 Bad Message Length).
    let wire = message_wire([0xFF; 16], 18, BgpMessageType::OPEN as u8, &[]);
    let mut bytes = Bytes::from(wire);
    assert!(parse_bgp_message(&mut bytes, false, &AsnLength::Bits16).is_err());

    // Unrecognized message type (RFC 4271 §6.1 Bad Message Type).
    let wire = message_wire([0xFF; 16], 19, 6, &[]);
    let mut bytes = Bytes::from(wire);
    assert!(parse_bgp_message(&mut bytes, false, &AsnLength::Bits16).is_err());
}

#[test]
fn rfc4271_6_2_39_unknown_optional_parameter_is_flagged() {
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
}

#[test]
fn rfc4271_6_2_40_malformed_recognized_capability_is_flagged() {
    let params = capabilities_param(&[&[1, 3, 0x00, 0x01, 0x01]]);
    let open = parse_open_body(&open_body_with(4, 65000, 180, [192, 0, 2, 1], &params));
    assert_eq!(
        open.validation_warnings(),
        vec![BgpValidationWarning::MalformedCapabilityValue { capability_code: 1 }]
    );
    assert_eq!(
        open.validation_warnings()[0].action(),
        ValidationAction::SessionReset
    );
}

#[test]
fn rfc4271_6_3_41_finding_maps_to_update_error_notification() {
    // Wrong ORIGIN flags (optional instead of transitive) on the wire ->
    // AttributeFlagsError -> UPDATE Message Error subcode 4.
    let mut attrs = vec![0x80, 0x01, 0x01, 0x00];
    attrs.extend_from_slice(&[0x40, 0x02, 0x00]); // empty AS_PATH
    attrs.extend_from_slice(&[0x40, 0x03, 0x04, 192, 0, 2, 254]);
    let update = parse_bgp_update_message(
        Bytes::from(update_body(&[], &attrs, &[24, 203, 0, 113])),
        false,
        &AsnLength::Bits32,
    )
    .unwrap();
    let flags_error = update
        .attributes
        .validation_warnings()
        .iter()
        .find(|w| matches!(w, BgpValidationWarning::AttributeFlagsError { attr_type, .. } if *attr_type == AttrType::ORIGIN))
        .expect("AttributeFlagsError from parsing");
    assert_eq!(
        flags_error.update_error(),
        Some(UpdateError::ATTRIBUTE_FLAGS_ERROR)
    );
    let notification = flags_error
        .update_notification()
        .expect("flags error maps to UPDATE Message Error");
    assert_eq!(notification.error.get_codes(), (3, 4));
    assert_eq!(notification.encode(), Bytes::from_static(&[3, 4]));

    // Zero-count AS_PATH segment on the wire -> MalformedAsPath -> subcode 11.
    let mut attrs = vec![0x40, 0x01, 0x01, 0x00];
    attrs.extend_from_slice(&[0x40, 0x02, 0x02, 0x02, 0x00]); // AS_SEQUENCE count 0
    attrs.extend_from_slice(&[0x40, 0x03, 0x04, 192, 0, 2, 254]);
    let update = parse_bgp_update_message(
        Bytes::from(update_body(&[], &attrs, &[24, 203, 0, 113])),
        false,
        &AsnLength::Bits32,
    )
    .unwrap();
    let malformed = update
        .attributes
        .validation_warnings()
        .iter()
        .find(|w| matches!(w, BgpValidationWarning::MalformedAsPath { .. }))
        .expect("MalformedAsPath from parsing");
    assert_eq!(
        malformed.update_error(),
        Some(UpdateError::MALFORMED_AS_PATH)
    );
    assert_eq!(
        malformed.update_notification().unwrap().error.get_codes(),
        (3, 11)
    );

    // NEXT_HOP next to MP_REACH_NLRI on the wire: a sender-side finding
    // outside RFC 4271 §6.3 has no UPDATE error subcode.
    let mut attrs = mp_reach_attr(1, 1, &[192, 0, 2, 254], &[24, 203, 0, 113]);
    attrs.extend_from_slice(&origin_as_path_attrs());
    attrs.extend_from_slice(&[0x40, 0x03, 0x04, 192, 0, 2, 254]);
    let update = parse_bgp_update_message(
        Bytes::from(update_body(&[], &attrs, &[24, 203, 0, 113])),
        false,
        &AsnLength::Bits32,
    )
    .unwrap();
    let next_hop = update
        .attributes
        .validation_warnings()
        .iter()
        .find(|w| matches!(w, BgpValidationWarning::NextHopWithMpReach))
        .expect("NextHopWithMpReach from parsing");
    assert_eq!(next_hop.update_error(), None);
    assert!(next_hop.update_notification().is_none());
}

#[test]
fn rfc4271_6_3_42_section_length_overrun_remains_fatal() {
    // Withdrawn Routes Length = 5 with only 2 bytes present.
    let body = [0x00, 0x05, 0x18, 0xcb];
    let result = parse_bgp_update_message(Bytes::from(body.to_vec()), false, &AsnLength::Bits32);
    assert!(result.is_err());
}

#[test]
fn rfc4271_6_3_48_invalid_next_hop_length_is_invalid_next_hop_attribute() {
    let mut attrs = origin_as_path_attrs();
    attrs.extend_from_slice(&[0x40, 0x03, 0x03, 192, 0, 2]);
    let update = update_with_attrs(&attrs, &[24, 203, 0, 113]);
    let warning = update
        .attributes
        .validation_warnings()
        .iter()
        .find(|w| matches!(w, BgpValidationWarning::InvalidNextHopAttribute { .. }))
        .expect("InvalidNextHopAttribute warning");
    assert_eq!(warning.action(), ValidationAction::TreatAsWithdraw);
    assert!(matches!(
        update
            .attributes
            .get_attr(AttrType::NEXT_HOP)
            .unwrap()
            .value,
        AttributeValue::Raw(_)
    ));

    // Control: a 4-octet valid NEXT_HOP is clean.
    let mut attrs = origin_as_path_attrs();
    attrs.extend_from_slice(&next_hop_attr([192, 0, 2, 254]));
    let update = update_with_attrs(&attrs, &[24, 203, 0, 113]);
    assert!(update.attributes.validation_warnings().is_empty());
}

#[test]
fn rfc4271_6_3_50_malformed_as_path_is_malformed_as_path() {
    // Segment type 9 (undefined) with count 0.
    let mut attrs = vec![0x40, 0x01, 0x01, 0x00];
    attrs.extend_from_slice(&[0x40, 0x02, 0x02, 0x09, 0x00]);
    attrs.extend_from_slice(&next_hop_attr([192, 0, 2, 254]));
    let update = update_with_attrs(&attrs, &[24, 203, 0, 113]);
    let warning = update
        .attributes
        .validation_warnings()
        .iter()
        .find(|w| matches!(w, BgpValidationWarning::MalformedAsPath { .. }))
        .expect("MalformedAsPath warning");
    assert_eq!(warning.action(), ValidationAction::TreatAsWithdraw);
    assert_eq!(warning.update_error(), Some(UpdateError::MALFORMED_AS_PATH));

    // Control: a valid AS_PATH segment is clean.
    let mut attrs = vec![0x40, 0x01, 0x01, 0x00];
    attrs.extend_from_slice(&[0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfb, 0xf0]);
    attrs.extend_from_slice(&next_hop_attr([192, 0, 2, 254]));
    let update = update_with_attrs(&attrs, &[24, 203, 0, 113]);
    assert!(update.attributes.validation_warnings().is_empty());
}
