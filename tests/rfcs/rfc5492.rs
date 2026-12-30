//! Wire-level tests for RFC 5492 capabilities in OPEN and NOTIFICATION data.

use super::common::*;
use bgpkit_parser::models::capabilities::{
    AddPathAddressFamily, AddPathSendReceive, BgpCapabilityType, FourOctetAsCapability,
};
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::messages::parse_bgp_message;
use bytes::Bytes;

fn parse_notification(data: &[u8]) -> BgpNotificationMessage {
    let mut body = vec![0x02, 0x07];
    body.extend_from_slice(data);
    let wire = bgp_message_wire(BgpMessageType::NOTIFICATION, &body);
    let mut bytes = Bytes::from(wire);
    match parse_bgp_message(&mut bytes, false, &AsnLength::Bits32).unwrap() {
        BgpMessage::Notification(notification) => notification,
        other => panic!("expected NOTIFICATION, got {other:?}"),
    }
}

#[test]
fn rfc5492_3_4_notification_data_decodes_unsupported_capability() {
    let data = [65, 4, 0x00, 0x01, 0xf0, 0x00];
    let notification = parse_notification(&data);
    assert_eq!(
        notification.error,
        BgpError::OpenError(OpenError::UNSUPPORTED_CAPACITY)
    );
    assert_eq!(notification.data, data.to_vec());

    let capabilities = notification
        .unsupported_capabilities()
        .unwrap()
        .expect("Unsupported Capability notification");
    assert_eq!(capabilities.len(), 1);
    assert_eq!(
        capabilities[0].ty,
        BgpCapabilityType::SUPPORT_FOR_4_OCTET_AS_NUMBER_CAPABILITY
    );
    assert_eq!(
        capabilities[0].value,
        CapabilityValue::FourOctetAs(FourOctetAsCapability { asn: 126976 })
    );

    // Control: another OPEN error subcode is not decoded as capabilities.
    let other = BgpNotificationMessage {
        error: BgpError::OpenError(OpenError::UNSUPPORTED_OPTIONAL_PARAMETER),
        data: data.to_vec(),
    };
    assert_eq!(other.unsupported_capabilities().unwrap(), None);
}

#[test]
fn rfc5492_5_14_notification_data_decodes_multiple_capabilities() {
    let data = [
        65, 4, 0x00, 0x01, 0xf0, 0x00, // 4-octet AS capability
        69, 4, 0x00, 0x01, 0x01, 0x03, // ADD-PATH IPv4 unicast send/receive
    ];
    let notification = parse_notification(&data);
    let capabilities = notification
        .unsupported_capabilities()
        .unwrap()
        .expect("Unsupported Capability notification");
    assert_eq!(capabilities.len(), 2);
    assert_eq!(
        capabilities[0].value,
        CapabilityValue::FourOctetAs(FourOctetAsCapability { asn: 126976 })
    );
    assert_eq!(capabilities[1].ty, BgpCapabilityType::ADD_PATH_CAPABILITY);
    let CapabilityValue::AddPath(add_path) = &capabilities[1].value else {
        panic!("expected ADD-PATH capability");
    };
    assert_eq!(
        add_path.address_families,
        vec![AddPathAddressFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            send_receive: AddPathSendReceive::SendReceive,
        }]
    );

    // Malformed trailing byte in the Data field is reported, not dropped.
    let mut malformed = data.to_vec();
    malformed.push(0x00);
    let notification = parse_notification(&malformed);
    assert!(notification.unsupported_capabilities().is_err());
}
