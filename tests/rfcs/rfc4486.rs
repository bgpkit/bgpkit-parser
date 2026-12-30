//! Wire-level tests for RFC 4486 BGP Cease NOTIFICATION Message Subcodes.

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
fn rfc4486_4_2_max_prefixes_reached_data_is_decoded() {
    // AFI 1, SAFI 1, upper bound 4096.
    let message = notification(6, 1, &[0x00, 0x01, 0x01, 0x00, 0x00, 0x10, 0x00]);
    assert_eq!(
        message.error,
        BgpError::CeaseNotification(CeaseNotification::MAXIMUM_NUMBER_OF_PREFIXES_REACHED)
    );
    let data = message
        .max_prefixes_reached()
        .expect("prefix-limit data decoded");
    assert_eq!(data.afi, 1);
    assert_eq!(data.safi, 1);
    assert_eq!(data.prefix_upper_bound, 4096);
    assert!(message.validation_warnings().is_empty());

    // Control: the Data field is optional; an empty Data field decodes cleanly
    // and exposes no structured fields.
    let no_data = notification(6, 1, &[]);
    assert!(no_data.max_prefixes_reached().is_none());
    assert!(no_data.validation_warnings().is_empty());

    // Other Cease subcodes do not interpret their Data as prefix-limit data.
    assert!(
        notification(6, 2, &[0x00, 0x01, 0x01, 0x00, 0x00, 0x10, 0x00])
            .max_prefixes_reached()
            .is_none()
    );
}
