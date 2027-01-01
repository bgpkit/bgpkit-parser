//! Wire-level tests for RFC 7607 Section 2 OPEN My AS 0 validation.

use super::common::*;
use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::messages::parse_bgp_message;
use bgpkit_parser::{BgpkitParser, DiagnosticEvent, DissectedDiagnosticEvent};
use bytes::Bytes;
use std::io::Cursor;

fn parse_open(wire: &[u8]) -> BgpOpenMessage {
    let mut bytes = Bytes::copy_from_slice(wire);
    match parse_bgp_message(&mut bytes, false, &AsnLength::Bits16).unwrap() {
        BgpMessage::Open(open) => {
            assert!(bytes.is_empty());
            open
        }
        other => panic!("expected OPEN, got {other:?}"),
    }
}

#[test]
fn rfc7607_2_4_parse_open_with_my_as_zero_succeeds_with_session_reset_warning() {
    let wire = open_message_wire(0);
    let open = parse_open(&wire);

    assert_eq!(open.version, 4);
    assert_eq!(open.asn, Asn::new_16bit(0));
    let warnings = open.validation_warnings();
    assert_eq!(warnings, vec![BgpValidationWarning::OpenMyAsZero]);
    assert_eq!(warnings[0].code(), "open_my_as_zero");
    assert_eq!(warnings[0].action(), ValidationAction::SessionReset);
    assert!(!warnings[0].to_string().is_empty());

    // Permissive and lossless: the message re-encodes byte-for-byte.
    assert_eq!(open.encode().unwrap(), Bytes::from(open_body(0)));
}

#[test]
fn rfc7607_2_4_parse_valid_open_has_no_validation_warnings() {
    let wire = open_message_wire(VALID_AS);
    let open = parse_open(&wire);

    assert_eq!(open.asn, Asn::new_16bit(VALID_AS));
    assert!(open.validation_warnings().is_empty());
}

#[test]
fn rfc7607_2_4_diagnostic_iterator_flags_open_my_as_zero_and_keeps_raw_bytes() {
    let wire = bgp4mp_open_wire(0);
    let mut iter = BgpkitParser::from_reader(Cursor::new(wire.clone())).into_diagnostic_iter();

    match iter.next().unwrap() {
        DiagnosticEvent::Record {
            record,
            raw,
            warnings,
            ..
        } => {
            assert_eq!(warnings, vec![BgpValidationWarning::OpenMyAsZero]);
            assert_eq!(warnings[0].action(), ValidationAction::SessionReset);
            assert_eq!(raw.raw_bytes().as_ref(), wire.as_slice());
            match record.message {
                MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(message)) => match message.bgp_message {
                    BgpMessage::Open(open) => assert_eq!(open.asn, Asn::new_16bit(0)),
                    other => panic!("expected OPEN, got {other:?}"),
                },
                other => panic!("expected BGP4MP message, got {other:?}"),
            }
        }
        event => panic!("expected record event, got {event:?}"),
    }
    assert!(iter.next().is_none());
}

#[test]
fn rfc7607_2_4_diagnostic_iterator_accepts_valid_open_without_warnings() {
    let wire = bgp4mp_open_wire(VALID_AS);
    let mut iter = BgpkitParser::from_reader(Cursor::new(wire)).into_diagnostic_iter();

    match iter.next().unwrap() {
        DiagnosticEvent::Record { warnings, .. } => assert!(warnings.is_empty()),
        event => panic!("expected record event, got {event:?}"),
    }
    assert!(iter.next().is_none());
}

#[test]
fn rfc7607_2_4_dissected_diagnostic_anchors_open_warning_to_my_as() {
    let wire = bgp4mp_open_wire(0);
    let mut iter = BgpkitParser::from_reader(Cursor::new(wire))
        .into_diagnostic_iter()
        .with_dissection();

    match iter.next().unwrap() {
        DissectedDiagnosticEvent::Record { warnings, tree, .. } => {
            assert_eq!(warnings.len(), 1);
            assert_eq!(warnings[0].warning, BgpValidationWarning::OpenMyAsZero);
            let asn_node = tree.find("bgp.open.asn").expect("bgp.open.asn node");
            assert_eq!(warnings[0].span, asn_node.span());
        }
        event => panic!("expected record event, got {event:?}"),
    }
    assert!(iter.next().is_none());
}

#[test]
fn rfc7607_2_4_open_capability_four_octet_as_zero_is_flagged() {
    // My AS = AS_TRANS (23456) with a 4-octet AS capability whose value is 0:
    // the capability supplies the effective peer AS (RFC 6793 §4.1), so this
    // is an OPEN with effective My AS 0 (RFC 7607 §2).
    let params = capabilities_param(&[&[65u8, 4, 0, 0, 0, 0]]);
    let body = open_body_with(4, 23456, 180, [192, 0, 2, 1], &params);
    let wire = bgp_message_wire(BgpMessageType::OPEN, &body);
    let mut bytes = Bytes::from(wire);
    let open = match parse_bgp_message(&mut bytes, false, &AsnLength::Bits16).unwrap() {
        BgpMessage::Open(open) => open,
        other => panic!("expected OPEN, got {other:?}"),
    };
    assert!(open
        .validation_warnings()
        .contains(&BgpValidationWarning::OpenMyAsZero));
}
