//! Wire-level tests for RFC 9384 BGP Cease Notification BFD Down subcode.

use super::common::*;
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
fn rfc9384_4_3_hard_reset_encapsulates_bfd_down() {
    // Cease/Hard Reset whose Data encapsulates Cease/BFD Down (0x06, 0x0A).
    let message = notification(6, 9, &[0x06, 0x0a]);
    assert!(matches!(
        message.error,
        BgpError::CeaseNotification(CeaseNotification::HARD_RESET)
    ));
    assert_eq!(message.data, vec![0x06, 0x0a]);
    let inner = message
        .encapsulated_notification()
        .expect("nested Cease notification decoded");
    assert_eq!(
        inner.error,
        BgpError::CeaseNotification(CeaseNotification::BFD_DOWN)
    );
    assert!(inner.data.is_empty());

    // Control: a plain Cease/BFD Down has no encapsulated notification, and a
    // Hard Reset without the encapsulation still decodes its outer subcode.
    let plain = notification(6, 10, &[]);
    assert!(plain.encapsulated_notification().is_none());
    assert!(matches!(
        plain.error,
        BgpError::CeaseNotification(CeaseNotification::BFD_DOWN)
    ));
    // Ledger vector: Data = [0x0A] is short of the RFC 8538 ErrCode+Subcode
    // framing, so it stays raw with no inner notification.
    assert!(notification(6, 9, &[0x0a])
        .encapsulated_notification()
        .is_none());
}
