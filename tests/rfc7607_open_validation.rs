//! Wire-level tests for RFC 7607 Section 2 OPEN My AS 0 validation.

use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::messages::parse_bgp_message;
use bgpkit_parser::{BgpkitParser, DiagnosticEvent, DissectedDiagnosticEvent};
use bytes::Bytes;
use std::io::Cursor;

const VALID_AS: u16 = 64512;

fn open_body(asn: u16) -> Vec<u8> {
    let mut body = Vec::with_capacity(10);
    body.push(4); // Version
    body.extend_from_slice(&asn.to_be_bytes()); // My AS
    body.extend_from_slice(&180u16.to_be_bytes()); // Hold Time
    body.extend_from_slice(&[192, 0, 2, 1]); // BGP Identifier
    body.push(0); // Optional Parameters Length
    body
}

fn open_message_wire(asn: u16) -> Vec<u8> {
    let body = open_body(asn);
    let mut wire = vec![0xff; 16];
    wire.extend_from_slice(&((19 + body.len()) as u16).to_be_bytes());
    wire.push(BgpMessageType::OPEN as u8);
    wire.extend_from_slice(&body);
    wire
}

fn bgp4mp_open_wire(asn: u16) -> Vec<u8> {
    let bgp_message = open_message_wire(asn);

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
fn parse_open_with_my_as_zero_succeeds_with_session_reset_warning() {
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
fn parse_valid_open_has_no_validation_warnings() {
    let wire = open_message_wire(VALID_AS);
    let open = parse_open(&wire);

    assert_eq!(open.asn, Asn::new_16bit(VALID_AS));
    assert!(open.validation_warnings().is_empty());
}

#[test]
fn diagnostic_iterator_flags_open_my_as_zero_and_keeps_raw_bytes() {
    let wire = bgp4mp_open_wire(0);
    let mut iter = BgpkitParser::from_reader(Cursor::new(wire.clone())).into_diagnostic_iter();

    match iter.next().unwrap() {
        DiagnosticEvent::Record {
            record,
            raw,
            warnings,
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
fn diagnostic_iterator_accepts_valid_open_without_warnings() {
    let wire = bgp4mp_open_wire(VALID_AS);
    let mut iter = BgpkitParser::from_reader(Cursor::new(wire)).into_diagnostic_iter();

    match iter.next().unwrap() {
        DiagnosticEvent::Record { warnings, .. } => assert!(warnings.is_empty()),
        event => panic!("expected record event, got {event:?}"),
    }
    assert!(iter.next().is_none());
}

#[test]
fn dissected_diagnostic_anchors_open_warning_to_my_as() {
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
fn open_capability_four_octet_as_zero_is_flagged() {
    // My AS = AS_TRANS (23456) with a 4-octet AS capability whose value is 0:
    // the capability supplies the effective peer AS (RFC 6793 §4.1), so this
    // is an OPEN with effective My AS 0 (RFC 7607 §2).
    let cap = [65u8, 4, 0, 0, 0, 0];
    let mut params = Vec::new();
    params.push(2);
    params.push(cap.len() as u8);
    params.extend_from_slice(&cap);
    let mut body = open_body(23456);
    body[9] = params.len() as u8; // Optional Parameters Length
    let mut wire = vec![0xff; 16];
    wire.extend_from_slice(&((19 + body.len() + params.len()) as u16).to_be_bytes());
    wire.push(BgpMessageType::OPEN as u8);
    wire.extend_from_slice(&body);
    wire.extend_from_slice(&params);
    let mut bytes = Bytes::from(wire);
    let open = match parse_bgp_message(&mut bytes, false, &AsnLength::Bits16).unwrap() {
        BgpMessage::Open(open) => open,
        other => panic!("expected OPEN, got {other:?}"),
    };
    assert!(open
        .validation_warnings()
        .contains(&BgpValidationWarning::OpenMyAsZero));
}
