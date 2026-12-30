//! Wire-level tests for RFC 6608 BGP Finite State Machine Error Subcodes.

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
fn rfc6608_4_5_unexpected_message_type_is_decoded() {
    // Subcode 3 (Established state) with OPEN (1).
    let message = notification(5, 3, &[0x01]);
    assert_eq!(
        message.error,
        BgpError::FiniteStateMachineError(
            FiniteStateMachineError::RECEIVE_UNEXPECTED_MESSAGE_IN_ESTABLISHED_STATE
        )
    );
    assert_eq!(
        message.unexpected_message_type(),
        Some(BgpMessageType::OPEN)
    );
    assert!(message.validation_warnings().is_empty());

    // Subcode 1 (OpenSent state) with KEEPALIVE (4).
    let message = notification(5, 1, &[0x04]);
    assert_eq!(
        message.unexpected_message_type(),
        Some(BgpMessageType::KEEPALIVE)
    );
    assert!(message.validation_warnings().is_empty());

    // Malformed: the Data field must be a single octet.
    let malformed = notification(5, 3, &[0x01, 0x02]);
    assert!(malformed.unexpected_message_type().is_none());
    assert_eq!(
        malformed.validation_warnings(),
        vec![BgpValidationWarning::UnexpectedMessageTypeDataLength {
            subcode: 3,
            length: 2
        }]
    );

    // Control: other error codes do not decode an unexpected message type.
    assert!(notification(3, 3, &[0x01])
        .unexpected_message_type()
        .is_none());
}
