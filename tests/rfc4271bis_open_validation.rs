//! Wire-level tests for RFC 4271bis OPEN Hold Time validation.

use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::messages::parse_bgp_message;
use bgpkit_parser::{BgpkitParser, DissectedDiagnosticEvent};
use bytes::Bytes;
use std::io::Cursor;

fn open_body(hold_time: u16) -> Vec<u8> {
    let mut body = Vec::with_capacity(10);
    body.push(4); // Version
    body.extend_from_slice(&64512u16.to_be_bytes()); // My AS
    body.extend_from_slice(&hold_time.to_be_bytes());
    body.extend_from_slice(&[192, 0, 2, 1]); // BGP Identifier
    body.push(0); // Optional Parameters Length
    body
}

fn open_message_wire(hold_time: u16) -> Vec<u8> {
    let body = open_body(hold_time);
    let mut wire = vec![0xff; 16];
    wire.extend_from_slice(&((19 + body.len()) as u16).to_be_bytes());
    wire.push(BgpMessageType::OPEN as u8);
    wire.extend_from_slice(&body);
    wire
}

fn parse_open(hold_time: u16) -> BgpOpenMessage {
    let mut bytes = Bytes::from(open_message_wire(hold_time));
    match parse_bgp_message(&mut bytes, false, &AsnLength::Bits16).unwrap() {
        BgpMessage::Open(open) => open,
        other => panic!("expected OPEN, got {other:?}"),
    }
}

#[test]
fn hold_time_one_and_two_are_rejected_by_validation() {
    for hold_time in [1u16, 2] {
        let open = parse_open(hold_time);
        assert_eq!(open.hold_time, hold_time);
        let warnings = open.validation_warnings();
        assert_eq!(
            warnings,
            vec![BgpValidationWarning::OpenHoldTimeUnacceptable { hold_time }]
        );
        assert_eq!(warnings[0].code(), "open_hold_time_unacceptable");
        assert_eq!(warnings[0].action(), ValidationAction::SessionReset);
        // Permissive and lossless: the message re-encodes byte-for-byte.
        assert_eq!(open.encode().unwrap(), Bytes::from(open_body(hold_time)));
    }
}

#[test]
fn hold_time_zero_and_three_or_more_are_accepted() {
    for hold_time in [0u16, 3, 180] {
        let open = parse_open(hold_time);
        assert_eq!(open.hold_time, hold_time);
        assert!(open.validation_warnings().is_empty());
    }
}

fn bgp4mp_open_wire(hold_time: u16) -> Vec<u8> {
    let bgp_message = open_message_wire(hold_time);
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

#[test]
fn hold_time_warning_span_points_at_open_hold_time() {
    let wire = bgp4mp_open_wire(1);
    let mut iter = BgpkitParser::from_reader(Cursor::new(wire))
        .into_diagnostic_iter()
        .with_dissection();
    match iter.next().unwrap() {
        DissectedDiagnosticEvent::Record { warnings, tree, .. } => {
            assert_eq!(warnings.len(), 1);
            assert_eq!(
                warnings[0].warning,
                BgpValidationWarning::OpenHoldTimeUnacceptable { hold_time: 1 }
            );
            let node = tree
                .find("bgp.open.hold_time")
                .expect("bgp.open.hold_time node");
            assert_eq!(warnings[0].span, node.span());
        }
        event => panic!("expected record event, got {event:?}"),
    }
    assert!(iter.next().is_none());
}
