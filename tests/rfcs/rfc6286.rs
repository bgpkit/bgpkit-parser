//! Wire-level tests for RFC 6286 AS-wide unique BGP Identifier validation
//! decidable from a single OPEN message.

use super::common::*;
use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::messages::parse_bgp_message;
use bytes::Bytes;

fn parse_open_body(body: &[u8]) -> BgpOpenMessage {
    let mut bytes = Bytes::from(bgp_message_wire(BgpMessageType::OPEN, body));
    match parse_bgp_message(&mut bytes, false, &AsnLength::Bits16).unwrap() {
        BgpMessage::Open(open) => open,
        other => panic!("expected OPEN, got {other:?}"),
    }
}

#[test]
fn rfc6286_2_2_3_zero_bgp_identifier_is_bad_bgp_identifier() {
    let body = open_body_with(4, 65000, 180, [0, 0, 0, 0], &[]);
    let open = parse_open_body(&body);
    assert_eq!(
        open.validation_warnings(),
        vec![BgpValidationWarning::OpenBgpIdentifierZero]
    );
    assert_eq!(
        open.validation_warnings()[0].action(),
        ValidationAction::SessionReset
    );
    assert_eq!(
        open.validation_warnings()[0].code(),
        "open_bgp_identifier_zero"
    );

    // Control: any non-zero 4-octet identifier is accepted; the same-as-local
    // iBGP condition needs local speaker/session context and is not a
    // single-message wire check.
    let body = open_body_with(4, 65000, 180, [192, 0, 2, 1], &[]);
    assert!(parse_open_body(&body).validation_warnings().is_empty());
}
