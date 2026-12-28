//! OPEN header validation: Version (RFC 4271 §4.2 / §6.2), BGP Identifier
//! (RFC 4271 §6.2, RFC 6286 §2.2), and the Optional Parameters length bounds
//! (RFC 4271 §4.2).

use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::messages::parse_bgp_message;
use bgpkit_parser::{BgpkitParser, DissectedDiagnosticEvent};
use bytes::Bytes;
use std::io::Cursor;

fn open_header(version: u8, identifier: [u8; 4], opt_len: u8) -> Vec<u8> {
    let mut body = Vec::with_capacity(10);
    body.push(version);
    body.extend_from_slice(&64512u16.to_be_bytes()); // My AS
    body.extend_from_slice(&180u16.to_be_bytes()); // Hold Time
    body.extend_from_slice(&identifier);
    body.push(opt_len);
    body
}

fn open_message(body: &[u8]) -> Vec<u8> {
    let mut wire = vec![0xff; 16];
    wire.extend_from_slice(&((19 + body.len()) as u16).to_be_bytes());
    wire.push(BgpMessageType::OPEN as u8);
    wire.extend_from_slice(body);
    wire
}

fn parse_open_body(body: &[u8]) -> BgpOpenMessage {
    let mut bytes = Bytes::from(open_message(body));
    match parse_bgp_message(&mut bytes, false, &AsnLength::Bits16).unwrap() {
        BgpMessage::Open(open) => open,
        other => panic!("expected OPEN, got {other:?}"),
    }
}

fn parse_open_error(body: &[u8]) -> String {
    let mut bytes = Bytes::from(open_message(body));
    match parse_bgp_message(&mut bytes, false, &AsnLength::Bits16) {
        Err(error) => error.to_string(),
        Ok(other) => panic!("expected error, got {other:?}"),
    }
}

#[test]
fn version_other_than_4_is_reported() {
    for version in [0u8, 3, 5] {
        let body = open_header(version, [192, 0, 2, 1], 0);
        let open = parse_open_body(&body);
        assert_eq!(open.version, version);

        let warnings = open.validation_warnings();
        assert_eq!(
            warnings,
            vec![BgpValidationWarning::OpenUnsupportedVersion { version }]
        );
        assert_eq!(warnings[0].code(), "open_unsupported_version");
        assert_eq!(warnings[0].action(), ValidationAction::SessionReset);
        assert!(warnings[0].to_string().contains(&version.to_string()));

        // Permissive and lossless: the message re-encodes byte-for-byte.
        assert_eq!(open.encode().unwrap(), Bytes::from(body));
    }
}

#[test]
fn zero_bgp_identifier_is_reported() {
    let body = open_header(4, [0, 0, 0, 0], 0);
    let open = parse_open_body(&body);

    let warnings = open.validation_warnings();
    assert_eq!(warnings, vec![BgpValidationWarning::OpenBgpIdentifierZero]);
    assert_eq!(warnings[0].code(), "open_bgp_identifier_zero");
    assert_eq!(warnings[0].action(), ValidationAction::SessionReset);
    assert_eq!(open.encode().unwrap(), Bytes::from(body));
}

#[test]
fn non_zero_non_unicast_identifier_is_accepted() {
    // RFC 6286 §2.2 relaxes the BGP Identifier to a non-zero 4-octet value;
    // only zero is a Bad BGP Identifier.
    let open = parse_open_body(&open_header(4, [224, 0, 0, 1], 0));
    assert!(open.validation_warnings().is_empty());
}

#[test]
fn nonextended_opt_params_len_must_match_remaining_bytes() {
    // Declared 0, but a capability parameter follows the header.
    let mut body = open_header(4, [192, 0, 2, 1], 0);
    body.extend_from_slice(&[0x02, 0x02, 0x00, 0x00]);
    let error = parse_open_error(&body);
    assert!(
        error.contains("optional parameters length 0 does not match the remaining 4 bytes"),
        "unexpected error: {error}"
    );

    // Declared length exceeds the bytes present.
    let body = open_header(4, [192, 0, 2, 1], 8);
    let error = parse_open_error(&body);
    assert!(
        error.contains("optional parameters length 8 does not match the remaining 0 bytes"),
        "unexpected error: {error}"
    );
}

#[test]
fn extended_format_with_zero_nonextended_length_is_rejected() {
    // RFC 9072: Non-Extended Opt Parm Len 0 with a type-255 first octet.
    let mut body = open_header(4, [192, 0, 2, 1], 0);
    body.extend_from_slice(&[0xff, 0x00, 0x00]);
    let error = parse_open_error(&body);
    assert!(
        error.contains("RFC 9072 violation"),
        "unexpected error: {error}"
    );
}

#[test]
fn trailing_byte_in_optional_parameters_is_rejected() {
    let mut body = open_header(4, [192, 0, 2, 1], 1);
    body.push(0x02);
    let error = parse_open_error(&body);
    assert!(
        error.contains("BGP OPEN has 1 trailing byte(s) after the optional parameters"),
        "unexpected error: {error}"
    );
}

#[test]
fn trailing_byte_in_capability_parameter_is_rejected() {
    // One capabilities parameter (type 2, length 1) whose single byte cannot
    // form a capability TLV.
    let mut body = open_header(4, [192, 0, 2, 1], 3);
    body.extend_from_slice(&[0x02, 0x01, 0x41]);
    let error = parse_open_error(&body);
    assert!(
        error.contains("BGP OPEN capability parameter has 1 trailing byte(s)"),
        "unexpected error: {error}"
    );
}

#[test]
fn open_warnings_are_anchored_to_their_fields() {
    let body = open_header(3, [0, 0, 0, 0], 0);
    let bgp_message = open_message(&body);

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

    let mut iter = BgpkitParser::from_reader(Cursor::new(wire))
        .into_diagnostic_iter()
        .with_dissection();
    match iter.next().expect("record") {
        DissectedDiagnosticEvent::Record { warnings, tree, .. } => {
            assert_eq!(warnings.len(), 2);
            let version_span = tree.find("bgp.open.version").expect("version node").span();
            let id_span = tree
                .find("bgp.open.bgp_identifier")
                .expect("identifier node")
                .span();
            assert_eq!(
                warnings[0].warning,
                BgpValidationWarning::OpenUnsupportedVersion { version: 3 }
            );
            assert_eq!(warnings[0].span, version_span);
            assert_eq!(
                warnings[1].warning,
                BgpValidationWarning::OpenBgpIdentifierZero
            );
            assert_eq!(warnings[1].span, id_span);
        }
        other => panic!("expected dissected record, got {other:?}"),
    }
}
