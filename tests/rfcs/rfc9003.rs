//! Wire-level tests for RFC 9003 BGP Administrative Shutdown Communication.

use super::common::*;
use bgpkit_parser::error::BgpValidationWarning;
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::messages::parse_bgp_message;
use bytes::Bytes;

fn notification(code: u8, subcode: u8, data: &[u8]) -> BgpNotificationMessage {
    let mut body = vec![code, subcode];
    body.extend_from_slice(data);
    let mut bytes = Bytes::from(bgp_message_wire(BgpMessageType::NOTIFICATION, &body));
    match parse_bgp_message(&mut bytes, false, &AsnLength::Bits32).unwrap() {
        BgpMessage::Notification(notification) => notification,
        other => panic!("expected NOTIFICATION, got {other:?}"),
    }
}

#[test]
fn rfc9003_2_1_shutdown_communication_is_decoded() {
    let message = notification(6, 2, b"\x05hello");
    let communication = message
        .shutdown_communication()
        .expect("Shutdown Communication decoded");
    assert_eq!(communication.text.as_deref(), Some("hello"));
    assert_eq!(communication.raw, b"hello");
    assert!(message.validation_warnings().is_empty());

    // No Data after the subcode: a valid Cease with no Shutdown Communication.
    let empty = notification(6, 2, &[]);
    assert!(empty.shutdown_communication().is_none());
    assert!(empty.validation_warnings().is_empty());

    // Control: the Administrative Reset subcode carries it too, with UTF-8 text.
    let reset = notification(6, 4, b"\x05caf\xc3\xa9");
    assert_eq!(
        reset.shutdown_communication().unwrap().text.as_deref(),
        Some("café")
    );
    assert!(reset.validation_warnings().is_empty());
}

#[test]
fn rfc9003_2_2_shutdown_communication_subcode_must_be_2_or_4() {
    let message = notification(6, 3, b"\x04test");
    assert_eq!(
        message.validation_warnings(),
        vec![BgpValidationWarning::InvalidShutdownCommunicationSubcode { subcode: 3 }]
    );
    assert_eq!(
        message.validation_warnings()[0].code(),
        "invalid_shutdown_communication_subcode"
    );
    assert!(message.shutdown_communication().is_none());

    // Control: subcodes 2 and 4 are the valid Shutdown Communication subcodes.
    assert!(notification(6, 2, b"\x04test")
        .validation_warnings()
        .is_empty());
    assert!(notification(6, 4, b"\x04test")
        .validation_warnings()
        .is_empty());
}

#[test]
fn rfc9003_2_3_shutdown_communication_must_be_utf8() {
    let message = notification(6, 2, &[4, 0xc3, 0x28, 0xa0, 0xa1]);
    let warnings = message.validation_warnings();
    assert_eq!(warnings.len(), 1);
    assert!(matches!(
        warnings[0],
        BgpValidationWarning::ShutdownCommunicationInvalidUtf8 { .. }
    ));
    assert_eq!(warnings[0].code(), "shutdown_communication_invalid_utf8");
    // Invalid UTF-8 is not interpreted as text, but the raw bytes stay visible.
    let communication = message.shutdown_communication().unwrap();
    assert!(communication.text.is_none());
    assert_eq!(communication.raw, vec![0xc3, 0x28, 0xa0, 0xa1]);

    // Control: valid UTF-8, including multi-byte characters.
    let valid = notification(6, 2, b"\x05caf\xc3\xa9");
    assert!(valid.validation_warnings().is_empty());
    assert_eq!(
        valid.shutdown_communication().unwrap().text.as_deref(),
        Some("café")
    );
}

#[test]
fn rfc9003_2_5_overlong_utf8_is_rejected() {
    let message = notification(6, 2, &[2, 0xc0, 0xaf]);
    let warnings = message.validation_warnings();
    assert_eq!(warnings.len(), 1);
    assert!(matches!(
        warnings[0],
        BgpValidationWarning::ShutdownCommunicationInvalidUtf8 { .. }
    ));
    assert!(message.shutdown_communication().unwrap().text.is_none());

    // Control: the shortest-form encoding of '/' (0x2F) is accepted.
    let valid = notification(6, 2, &[1, 0x2f]);
    assert!(valid.validation_warnings().is_empty());
    assert_eq!(
        valid.shutdown_communication().unwrap().text.as_deref(),
        Some("/")
    );
}

#[test]
fn rfc9003_4_9_invalid_utf8_finding_is_available_to_operators() {
    let message = notification(6, 2, &[2, 0xc3, 0x28]);
    let warning = message
        .validation_warnings()
        .into_iter()
        .find(|w| {
            matches!(
                w,
                BgpValidationWarning::ShutdownCommunicationInvalidUtf8 { .. }
            )
        })
        .expect("invalid UTF-8 finding");
    let text = warning.to_string();
    assert!(text.contains("UTF-8"), "unexpected message: {text}");

    // Control: a valid communication produces no finding.
    assert!(notification(6, 2, b"\x02ok")
        .validation_warnings()
        .is_empty());
}

#[test]
fn rfc9003_4_10_malformed_payload_keeps_raw_bytes() {
    // Length octet 255 with only one payload octet, which is also not UTF-8.
    let message = notification(6, 2, &[0xff, 0xff]);
    let warnings = message.validation_warnings();
    assert!(warnings.iter().any(|w| matches!(
        w,
        BgpValidationWarning::ShutdownCommunicationMalformedLength {
            declared: 255,
            actual: 1
        }
    )));
    assert!(warnings.iter().any(|w| matches!(
        w,
        BgpValidationWarning::ShutdownCommunicationInvalidUtf8 { .. }
    )));
    // The raw NOTIFICATION Data and the clamped payload remain available.
    assert_eq!(message.data, vec![0xff, 0xff]);
    assert_eq!(message.shutdown_communication().unwrap().raw, vec![0xff]);

    // Control: a well-formed payload has neither finding.
    let clean = notification(6, 2, &[1, 0xff]);
    // 0xFF alone is not valid UTF-8, so only the UTF-8 finding applies.
    assert!(!clean.validation_warnings().iter().any(|w| matches!(
        w,
        BgpValidationWarning::ShutdownCommunicationMalformedLength { .. }
    )));
}
