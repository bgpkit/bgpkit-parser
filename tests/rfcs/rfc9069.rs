//! Wire-level tests for RFC 9069 BMP Support for Local RIB.

use super::common::*;
use bgpkit_parser::error::BgpValidationWarning;
use bgpkit_parser::models::*;
use bgpkit_parser::parse_bmp_msg;
use bgpkit_parser::parser::bmp::messages::{
    BmpMessage, BmpMessageBody, BmpMsgType, BmpPeerType, PeerDownInformationTlv,
    PeerDownNotification, PeerUpNotification,
};

fn cap(code: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![code, value.len() as u8];
    out.extend_from_slice(value);
    out
}

fn mp_cap(afi: u16, safi: u8) -> Vec<u8> {
    let mut value = afi.to_be_bytes().to_vec();
    value.push(0);
    value.push(safi);
    cap(1, &value)
}

fn as4_cap() -> Vec<u8> {
    cap(65, &65000u32.to_be_bytes())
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

fn peer_up_body(sent_open: &[u8], received_open: &[u8], tlvs: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8; 16]; // zero-filled Local Address
    body.extend_from_slice(&0u16.to_be_bytes()); // Local Port
    body.extend_from_slice(&0u16.to_be_bytes()); // Remote Port
    body.extend_from_slice(sent_open);
    body.extend_from_slice(received_open);
    body.extend_from_slice(tlvs);
    body
}

fn peer_up_message(
    peer_type: BmpPeerType,
    sent: &[u8],
    received: &[u8],
    tlvs: &[u8],
) -> BmpMessage {
    let mut bytes = bmp_v3_message(
        u8::from(BmpMsgType::PeerUpNotification),
        u8::from(peer_type),
        &peer_up_body(sent, received, tlvs),
    );
    parse_bmp_msg(&mut bytes).expect("Peer Up parses")
}

fn peer_up(message: &BmpMessage) -> &PeerUpNotification {
    match &message.message_body {
        BmpMessageBody::PeerUpNotification(up) => up,
        other => panic!("expected PeerUpNotification, got {other:?}"),
    }
}

#[test]
fn rfc9069_4_2_2_locally_sourced_routes_need_local_rib_peer_type() {
    // Locally originated route (RFC 7854 §8.2 signature): L flag set, O clear,
    // zero-filled Peer Address, empty AS_PATH, Global Instance Peer Type.
    let mut attrs = vec![0x40, 0x01, 0x01, 0x00]; // ORIGIN = IGP
    attrs.extend_from_slice(&[0x40, 0x02, 0x00]); // AS_PATH (empty)
    attrs.extend_from_slice(&[0x40, 0x03, 0x04, 192, 0, 2, 254]); // NEXT_HOP
    let update = bgp_message_wire(
        BgpMessageType::UPDATE,
        &update_body(&[], &attrs, &[24, 203, 0, 113]),
    );

    let mut bytes =
        bmp_v3_local_origin_message(u8::from(BmpMsgType::RouteMonitoring), 0x40, &update);
    let message = parse_bmp_msg(&mut bytes).expect("Route Monitoring parses");
    assert_eq!(
        message.validation_warnings(),
        vec![BgpValidationWarning::BmpLocallySourcedRouteNotLocalRib]
    );
    assert_eq!(
        message.validation_warnings()[0].code(),
        "bmp_locally_sourced_route_not_local_rib"
    );

    // Control: an ordinary post-policy Adj-RIB-In message (L flag 0x40, real
    // peer address) is NOT locally sourced and stays clean.
    let mut post_policy_attrs = vec![0x40, 0x01, 0x01, 0x00];
    post_policy_attrs.extend_from_slice(&[0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfb, 0xf0]);
    post_policy_attrs.extend_from_slice(&[0x40, 0x03, 0x04, 192, 0, 2, 254]);
    let post_policy_update = bgp_message_wire(
        BgpMessageType::UPDATE,
        &update_body(&[], &post_policy_attrs, &[24, 203, 0, 113]),
    );
    let mut bytes = bmp_v3_message_with_flags(
        u8::from(BmpMsgType::RouteMonitoring),
        u8::from(BmpPeerType::Global),
        0x40,
        &post_policy_update,
    );
    let message = parse_bmp_msg(&mut bytes).expect("post-policy Route Monitoring parses");
    assert!(message.validation_warnings().is_empty());

    // Control: the same locally originated route with the Loc-RIB Peer Type is clean.
    let mut bytes = bmp_v3_message_with_flags(
        u8::from(BmpMsgType::RouteMonitoring),
        u8::from(BmpPeerType::LocalRib),
        0x00,
        &update,
    );
    let message = parse_bmp_msg(&mut bytes).expect("Loc-RIB Route Monitoring parses");
    assert!(message.validation_warnings().is_empty());

    // Control: an iBGP route with an empty AS_PATH and no L flag is legitimate.
    let mut bytes = bmp_v3_message(
        u8::from(BmpMsgType::RouteMonitoring),
        u8::from(BmpPeerType::Global),
        &update,
    );
    let message = parse_bmp_msg(&mut bytes).expect("iBGP Route Monitoring parses");
    assert!(message.validation_warnings().is_empty());
}

#[test]
fn rfc9069_5_2_7_local_rib_peer_up_requires_four_octet_asn_capability() {
    // OPEN with the Multiprotocol capability but no 4-octet ASN capability.
    let open = open_with_caps(&[mp_cap(2, 1)]);
    let message = peer_up_message(BmpPeerType::LocalRib, &open, &open, &[]);
    assert!(
        message
            .validation_warnings()
            .contains(&BgpValidationWarning::BmpLocalRibPeerUpMissingFourOctetAs),
        "unexpected warnings: {:?}",
        message.validation_warnings()
    );
    assert_eq!(
        message.validation_warnings()[0].code(),
        "bmp_local_rib_peer_up_missing_four_octet_as"
    );

    // Received OPEN must repeat the Sent OPEN; a missing 4-octet ASN
    // capability there is flagged as well.
    let sent = open_with_caps(&[mp_cap(2, 1), as4_cap()]);
    let received = open_with_caps(&[mp_cap(2, 1)]);
    let message = peer_up_message(BmpPeerType::LocalRib, &sent, &received, &[]);
    assert!(
        message
            .validation_warnings()
            .contains(&BgpValidationWarning::BmpLocalRibPeerUpMissingFourOctetAs),
        "unexpected warnings: {:?}",
        message.validation_warnings()
    );

    // Control: adding the 4-octet AS capability clears the finding.
    let open = open_with_caps(&[mp_cap(2, 1), as4_cap()]);
    let message = peer_up_message(BmpPeerType::LocalRib, &open, &open, &[]);
    assert!(!message
        .validation_warnings()
        .iter()
        .any(|w| matches!(w, BgpValidationWarning::BmpLocalRibPeerUpMissingFourOctetAs)));
}

#[test]
fn rfc9069_5_2_1_8_vr_table_name_tlv_bounds() {
    let open = open_with_caps(&[mp_cap(2, 1), as4_cap()]);

    // Length 0 and length 256 are outside 1-255 bytes.
    let message = peer_up_message(BmpPeerType::LocalRib, &open, &open, &vr_table_tlv(b""));
    assert!(message
        .validation_warnings()
        .contains(&BgpValidationWarning::BmpPeerUpInvalidVrTableNameLength { info_len: 0 }));
    let oversized = vec![b'a'; 256];
    let message = peer_up_message(
        BmpPeerType::LocalRib,
        &open,
        &open,
        &vr_table_tlv(&oversized),
    );
    assert!(message
        .validation_warnings()
        .contains(&BgpValidationWarning::BmpPeerUpInvalidVrTableNameLength { info_len: 256 }));

    // A single non-UTF-8 byte is flagged.
    let message = peer_up_message(BmpPeerType::LocalRib, &open, &open, &vr_table_tlv(&[0xff]));
    assert!(message
        .validation_warnings()
        .contains(&BgpValidationWarning::BmpPeerUpInvalidVrTableNameUtf8 { info_len: 1 }));

    // Control: valid UTF-8 names of 1 and 255 bytes are accepted.
    for name in [b"a".to_vec(), vec![b'a'; 255]] {
        let message = peer_up_message(BmpPeerType::LocalRib, &open, &open, &vr_table_tlv(&name));
        assert!(
            message.validation_warnings().is_empty(),
            "unexpected warnings for length {}: {:?}",
            name.len(),
            message.validation_warnings()
        );
    }
}

#[test]
fn rfc9069_5_3_13_local_rib_peer_down_reason_must_be_6() {
    let mut bytes = bmp_v3_message(
        u8::from(BmpMsgType::PeerDownNotification),
        u8::from(BmpPeerType::LocalRib),
        &[1, 0, 0],
    );
    let message = parse_bmp_msg(&mut bytes).expect("Peer Down parses");
    assert_eq!(
        message.validation_warnings(),
        vec![BgpValidationWarning::BmpLocalRibPeerDownInvalidReason { reason: 1 }]
    );
    assert_eq!(
        message.validation_warnings()[0].code(),
        "bmp_local_rib_peer_down_invalid_reason"
    );

    // Control: reason 6 with TLV data is clean.
    let mut body = vec![6u8];
    body.extend_from_slice(&vr_table_tlv(b"VRF-A"));
    let mut bytes = bmp_v3_message(
        u8::from(BmpMsgType::PeerDownNotification),
        u8::from(BmpPeerType::LocalRib),
        &body,
    );
    let message = parse_bmp_msg(&mut bytes).expect("Peer Down parses");
    assert!(message.validation_warnings().is_empty());
}

#[test]
fn rfc9069_5_3_14_peer_down_vr_table_name_tlv_is_decoded() {
    let mut body = vec![6u8];
    body.extend_from_slice(&vr_table_tlv(b"VRF-A"));
    let mut bytes = bmp_v3_message(
        u8::from(BmpMsgType::PeerDownNotification),
        u8::from(BmpPeerType::LocalRib),
        &body,
    );
    let message = parse_bmp_msg(&mut bytes).expect("Peer Down parses");
    let BmpMessageBody::PeerDownNotification(down) = &message.message_body else {
        panic!("expected PeerDownNotification");
    };
    assert_eq!(
        down.information_tlvs(),
        vec![PeerDownInformationTlv {
            info_type: 3,
            info_len: 5,
            info_value: "VRF-A".to_string(),
        }]
    );

    // Control: other reasons carry no TLV list.
    let down = PeerDownNotification {
        reason: bgpkit_parser::parser::bmp::messages::PeerDownReason::LocalSystemClosedNotificationPduFollows,
        data: Some(vr_table_tlv(b"VRF-A")),
    };
    assert!(down.information_tlvs().is_empty());
}

#[test]
fn rfc9069_6_1_1_19_local_rib_peer_up_needs_address_family_capabilities() {
    // Sent OPEN has the IPv6 unicast MP capability, received OPEN does not.
    let sent = open_with_caps(&[mp_cap(2, 1), as4_cap()]);
    let received = open_with_caps(&[as4_cap()]);
    let message = peer_up_message(BmpPeerType::LocalRib, &sent, &received, &[]);
    assert!(
        message
            .validation_warnings()
            .contains(&BgpValidationWarning::BmpLocalRibPeerUpMissingAddressFamily),
        "unexpected warnings: {:?}",
        message.validation_warnings()
    );
    assert_eq!(
        peer_up(&message).address_families(),
        vec![(Afi::Ipv6, Safi::Unicast)]
    );

    // Control: both OPENs carry the same MP capability.
    let open = open_with_caps(&[mp_cap(2, 1), as4_cap()]);
    let message = peer_up_message(BmpPeerType::LocalRib, &open, &open, &[]);
    assert!(!message.validation_warnings().iter().any(|w| matches!(
        w,
        BgpValidationWarning::BmpLocalRibPeerUpMissingAddressFamily
    )));
}

#[test]
fn rfc9069_6_1_1_20_peer_up_exposes_address_families() {
    // Two Peer Up messages for the same distinguisher/BGP ID, one advertising
    // IPv4 unicast and one IPv6 unicast.
    let v4_open = open_with_caps(&[mp_cap(1, 1), as4_cap()]);
    let v4 = peer_up_message(BmpPeerType::LocalRib, &v4_open, &v4_open, &[]);
    assert_eq!(
        peer_up(&v4).address_families(),
        vec![(Afi::Ipv4, Safi::Unicast)]
    );

    let v6_open = open_with_caps(&[mp_cap(2, 1), as4_cap()]);
    let v6 = peer_up_message(BmpPeerType::LocalRib, &v6_open, &v6_open, &[]);
    assert_eq!(
        peer_up(&v6).address_families(),
        vec![(Afi::Ipv6, Safi::Unicast)]
    );

    assert_eq!(
        v4.per_peer_header.as_ref().unwrap().peer_bgp_id,
        v6.per_peer_header.as_ref().unwrap().peer_bgp_id
    );
}
