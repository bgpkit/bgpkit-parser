//! Wire-level tests for RFC 9736 BMP Peer Up Message Namespace.

use super::common::*;
use bgpkit_parser::error::BgpValidationWarning;
use bgpkit_parser::models::*;
use bgpkit_parser::parse_bmp_msg;
use bgpkit_parser::parser::bmp::messages::{
    BmpMessage, BmpMessageBody, BmpMsgType, BmpPeerType, PeerUpNotification,
};

fn cap(code: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![code, value.len() as u8];
    out.extend_from_slice(value);
    out
}

fn open_with_caps(caps: &[Vec<u8>]) -> Vec<u8> {
    let refs: Vec<&[u8]> = caps.iter().map(|c| c.as_slice()).collect();
    let params = capabilities_param(&refs);
    bgp_message_wire(
        BgpMessageType::OPEN,
        &open_body_with(4, 65000, 180, [192, 0, 2, 1], &params),
    )
}

fn vr_table_tlv(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&3u16.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    out
}

fn peer_up(peer_type: BmpPeerType, tlvs: &[u8]) -> BmpMessage {
    let open = open_with_caps(&[cap(65, &65000u32.to_be_bytes())]);
    let mut body = vec![0u8; 16];
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&open);
    body.extend_from_slice(&open);
    body.extend_from_slice(tlvs);
    let mut bytes = bmp_v3_message(
        u8::from(BmpMsgType::PeerUpNotification),
        u8::from(peer_type),
        &body,
    );
    parse_bmp_msg(&mut bytes).expect("Peer Up parses")
}

fn peer_up_notification(message: &BmpMessage) -> &PeerUpNotification {
    match &message.message_body {
        BmpMessageBody::PeerUpNotification(up) => up,
        other => panic!("expected PeerUpNotification, got {other:?}"),
    }
}

#[test]
fn rfc9736_3_3_6_vr_table_name_is_utf8() {
    // "café" encoded as UTF-8: 63 61 66 C3 A9.
    let message = peer_up(
        BmpPeerType::Global,
        &vr_table_tlv(&[0x63, 0x61, 0x66, 0xc3, 0xa9]),
    );
    let tlv = &peer_up_notification(&message).tlvs[0];
    assert_eq!(
        tlv.info_type,
        bgpkit_parser::parser::bmp::messages::PeerUpTlvType::VrTableName
    );
    assert_eq!(tlv.info_len, 5);
    assert_eq!(tlv.info_value, "café");
    assert!(message.validation_warnings().is_empty());
}

#[test]
fn rfc9736_3_3_7_vr_table_name_length_range() {
    // Length 0 and length 256 are invalid for a non-LocalRib Peer Up.
    let message = peer_up(BmpPeerType::Global, &vr_table_tlv(b""));
    assert!(message
        .validation_warnings()
        .contains(&BgpValidationWarning::BmpPeerUpInvalidVrTableNameLength { info_len: 0 }));
    let oversized = vec![b'a'; 256];
    let message = peer_up(BmpPeerType::Global, &vr_table_tlv(&oversized));
    assert!(message
        .validation_warnings()
        .contains(&BgpValidationWarning::BmpPeerUpInvalidVrTableNameLength { info_len: 256 }));

    // Length 1 and length 255 are accepted.
    for name in [b"a".to_vec(), vec![b'a'; 255]] {
        let message = peer_up(BmpPeerType::Global, &vr_table_tlv(&name));
        assert!(
            message.validation_warnings().is_empty(),
            "unexpected warnings for length {}: {:?}",
            name.len(),
            message.validation_warnings()
        );
    }
}
