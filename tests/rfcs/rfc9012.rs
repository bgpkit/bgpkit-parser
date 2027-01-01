//! Wire-level tests for RFC 9012 BGP Tunnel Encapsulation attribute handling.

use super::common::*;
use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::attributes::parse_attributes;
use bgpkit_parser::parser::bgp::messages::parse_bgp_update_message;
use bgpkit_parser::{BgpkitParser, DiagnosticEvent};
use bytes::Bytes;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

// ---------------------------------------------------------------------------
// Wire builders
// ---------------------------------------------------------------------------

fn sub_tlv(sub_tlv_type: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![sub_tlv_type];
    if sub_tlv_type < 128 {
        out.push(value.len() as u8);
    } else {
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(value);
    out
}

fn tunnel_tlv_raw(tunnel_type: u16, body: &[u8]) -> Vec<u8> {
    let mut out = tunnel_type.to_be_bytes().to_vec();
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn tunnel_tlv(tunnel_type: u16, sub_tlvs: &[Vec<u8>]) -> Vec<u8> {
    tunnel_tlv_raw(tunnel_type, &sub_tlvs.concat())
}

fn tunnel_attr_wire(tlvs: &[Vec<u8>]) -> Vec<u8> {
    attr(0xC0, 23, &tlvs.concat())
}

fn egress_value(reserved: u32, afi: u16, address: &[u8]) -> Vec<u8> {
    let mut value = reserved.to_be_bytes().to_vec();
    value.extend_from_slice(&afi.to_be_bytes());
    value.extend_from_slice(address);
    value
}

fn egress_ipv4(reserved: u32, address: Ipv4Addr) -> Vec<u8> {
    sub_tlv(6, &egress_value(reserved, 1, &address.octets()))
}

fn egress_ipv6(reserved: u32, address: Ipv6Addr) -> Vec<u8> {
    sub_tlv(6, &egress_value(reserved, 2, &address.octets()))
}

fn egress_next_hop(reserved: u32) -> Vec<u8> {
    sub_tlv(6, &egress_value(reserved, 0, &[]))
}

fn color_value(color: u32) -> Vec<u8> {
    let mut value = vec![0x03, 0x0b, 0x00, 0x00];
    value.extend_from_slice(&color.to_be_bytes());
    value
}

fn color_sub_tlv(color: u32) -> Vec<u8> {
    sub_tlv(4, &color_value(color))
}

fn vxlan_encap_value(flags: u8, vni: u32, mac: [u8; 6], reserved: u16) -> Vec<u8> {
    let mut value = vec![
        flags,
        ((vni >> 16) & 0xFF) as u8,
        ((vni >> 8) & 0xFF) as u8,
        (vni & 0xFF) as u8,
    ];
    value.extend_from_slice(&mac);
    value.extend_from_slice(&reserved.to_be_bytes());
    value
}

fn mpls_entry(label: u32, tc: u8, bottom: bool, ttl: u8) -> u32 {
    ((label & 0xFFFFF) << 12)
        | (((tc & 0x7) as u32) << 9)
        | ((u32::from(bottom)) << 8)
        | u32::from(ttl)
}

fn label_index_tlv(label_index: u32) -> Vec<u8> {
    let mut tlv = vec![1, 0, 7, 0x00, 0x00, 0x00];
    tlv.extend_from_slice(&label_index.to_be_bytes());
    tlv
}

fn originator_srgb_tlv(ranges: &[(u32, u32)]) -> Vec<u8> {
    let length = 2 + 6 * ranges.len();
    let mut tlv = vec![3, (length >> 8) as u8, length as u8, 0x00, 0x00];
    for (first, count) in ranges {
        tlv.extend_from_slice(&[
            ((first >> 16) & 0xFF) as u8,
            ((first >> 8) & 0xFF) as u8,
            (first & 0xFF) as u8,
            ((count >> 16) & 0xFF) as u8,
            ((count >> 8) & 0xFF) as u8,
            (count & 0xFF) as u8,
        ]);
    }
    tlv
}

// ---------------------------------------------------------------------------
// Parse helpers
// ---------------------------------------------------------------------------

fn parse_attrs(wire: &[u8], afi: Option<Afi>, safi: Option<Safi>) -> Attributes {
    parse_attributes(
        Bytes::copy_from_slice(wire),
        &AsnLength::Bits32,
        false,
        afi,
        safi,
        None,
    )
    .expect("parse attributes")
}

fn tunnel_attr(attributes: &Attributes) -> &TunnelEncapAttribute {
    attributes
        .iter()
        .find_map(|v| match v {
            AttributeValue::TunnelEncapsulation(t) => Some(t),
            _ => None,
        })
        .expect("TunnelEncapsulation attribute")
}

fn assert_raw_tunnel(attributes: &Attributes) {
    match attributes.iter().next().unwrap() {
        AttributeValue::Raw(raw) => assert_eq!(raw.code, 23),
        other => panic!("expected Raw fallback for Tunnel Encapsulation, got {other:?}"),
    }
}

fn warning<'a>(attributes: &'a Attributes, code: &str) -> Option<&'a BgpValidationWarning> {
    attributes
        .validation_warnings()
        .iter()
        .find(|w| w.code() == code)
}

fn assert_warning(attributes: &Attributes, code: &str, action: ValidationAction) {
    let w = warning(attributes, code).unwrap_or_else(|| {
        panic!(
            "missing warning {code}; got {:?}",
            attributes.validation_warnings()
        )
    });
    assert_eq!(w.action(), action, "action for {code}");
}

fn tunnel_warnings(attributes: &Attributes) -> Vec<&BgpValidationWarning> {
    attributes
        .validation_warnings()
        .iter()
        .filter(|w| w.code().starts_with("tunnel_encap_"))
        .collect()
}

fn clean_ipv4_attrs() -> Vec<u8> {
    vec![
        0x40, 0x01, 0x01, 0x00, // ORIGIN = IGP
        0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xFB, 0xF0, // AS_PATH = [64512]
        0x40, 0x03, 0x04, 192, 0, 2, 254, // NEXT_HOP = 192.0.2.254
    ]
}

fn parse_update(attrs: &[u8]) -> BgpUpdateMessage {
    let body = update_body(&[], attrs, &[24, 203, 0, 113]);
    parse_bgp_update_message(Bytes::from(body), false, &AsnLength::Bits16)
        .expect("parse UPDATE message")
}

// ---------------------------------------------------------------------------
// §3.1 Tunnel Egress Endpoint
// ---------------------------------------------------------------------------

#[test]
fn rfc9012_3_1_1_tunnel_egress_endpoint_reserved() {
    let tlv = tunnel_tlv(8, &[egress_ipv4(0, Ipv4Addr::new(192, 0, 2, 1))]);
    let wire = tunnel_attr_wire(std::slice::from_ref(&tlv));
    let attributes = parse_attrs(&wire, None, None);
    let tunnel = &tunnel_attr(&attributes).tunnel_tlvs[0];
    assert_eq!(
        tunnel.get_tunnel_egress_endpoint_typed(),
        Some(TunnelEgressEndpoint::Ipv4 {
            reserved: 0,
            address: Ipv4Addr::new(192, 0, 2, 1),
        })
    );
    assert!(tunnel_warnings(&attributes).is_empty());

    // A non-zero Reserved subfield is disregarded but propagated unchanged.
    let nonzero = tunnel_tlv(8, &[egress_ipv4(0x0102_0304, Ipv4Addr::new(192, 0, 2, 1))]);
    let wire_nonzero = tunnel_attr_wire(&[nonzero]);
    let attributes = parse_attrs(&wire_nonzero, None, None);
    let tunnel = &tunnel_attr(&attributes).tunnel_tlvs[0];
    assert!(matches!(
        tunnel.get_tunnel_egress_endpoint_typed(),
        Some(TunnelEgressEndpoint::Ipv4 {
            reserved: 0x0102_0304,
            ..
        })
    ));
    assert_eq!(
        attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(wire_nonzero)
    );
}

#[test]
fn rfc9012_3_1_3_tunnel_egress_endpoint_ipv4() {
    let tlv = tunnel_tlv(8, &[egress_ipv4(0, Ipv4Addr::new(192, 0, 2, 1))]);
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    let tunnel = &tunnel_attr(&attributes).tunnel_tlvs[0];
    assert_eq!(
        tunnel.get_tunnel_egress_endpoint(),
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
    );
    assert!(tunnel_warnings(&attributes).is_empty());
}

#[test]
fn rfc9012_3_1_4_tunnel_egress_endpoint_ipv6() {
    let tlv = tunnel_tlv(
        8,
        &[egress_ipv6(0, "2001:db8::1".parse::<Ipv6Addr>().unwrap())],
    );
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    let tunnel = &tunnel_attr(&attributes).tunnel_tlvs[0];
    assert_eq!(
        tunnel.get_tunnel_egress_endpoint(),
        Some(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()))
    );
    assert_eq!(
        tunnel.get_tunnel_egress_endpoint_typed(),
        Some(TunnelEgressEndpoint::Ipv6 {
            reserved: 0,
            address: "2001:db8::1".parse::<Ipv6Addr>().unwrap(),
        })
    );
    assert!(tunnel_warnings(&attributes).is_empty());
}

#[test]
fn rfc9012_3_1_5_tunnel_egress_endpoint_next_hop() {
    let tlv = tunnel_tlv(8, &[egress_next_hop(0)]);
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    let tunnel = &tunnel_attr(&attributes).tunnel_tlvs[0];
    assert_eq!(
        tunnel.get_tunnel_egress_endpoint_typed(),
        Some(TunnelEgressEndpoint::NextHop { reserved: 0 })
    );
    assert_eq!(tunnel.get_tunnel_egress_endpoint(), None);
    assert!(tunnel_warnings(&attributes).is_empty());
}

#[test]
fn rfc9012_3_1_6_malformed_egress_endpoint() {
    let malformed = [
        // AFI 0 with one extra octet (length 7)
        sub_tlv(6, &[0, 0, 0, 0, 0, 0, 0]),
        // AFI 1 with a 2-octet address (length 8)
        sub_tlv(6, &egress_value(0, 1, &[192, 0])),
        // AFI 2 with a 4-octet address (length 10)
        sub_tlv(6, &egress_value(0, 2, &[0x20, 0x01, 0x0d, 0xb8])),
        // Shorter than Reserved(4) + AFI(2)
        sub_tlv(6, &[0, 0, 0, 0]),
    ];
    for sub in malformed {
        let tlv = tunnel_tlv(8, &[sub]);
        let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
        assert_warning(
            &attributes,
            "tunnel_encap_malformed_egress_endpoint",
            ValidationAction::None,
        );
        assert_warning(
            &attributes,
            "tunnel_encap_no_valid_tlvs",
            ValidationAction::TreatAsWithdraw,
        );
        assert_raw_tunnel(&attributes);
        assert_eq!(
            attributes.aggregate_validation_action(),
            ValidationAction::TreatAsWithdraw
        );
    }

    // Clean control: a 10-octet IPv4 endpoint TLV stays accepted.
    let control = tunnel_tlv(8, &[egress_ipv4(0, Ipv4Addr::new(192, 0, 2, 1))]);
    let attributes = parse_attrs(&tunnel_attr_wire(&[control]), None, None);
    assert_eq!(tunnel_attr(&attributes).tunnel_tlvs.len(), 1);
    assert!(tunnel_warnings(&attributes).is_empty());
}

#[test]
fn rfc9012_3_1_7_exactly_one_egress_endpoint() {
    // Context 1/1 (IPv4 Unicast) requires exactly one Tunnel Egress Endpoint.
    let duplicate = tunnel_tlv(
        8,
        &[
            egress_ipv4(0, Ipv4Addr::new(192, 0, 2, 1)),
            egress_ipv4(0, Ipv4Addr::new(192, 0, 2, 2)),
        ],
    );
    let attributes = parse_attrs(
        &tunnel_attr_wire(&[duplicate]),
        Some(Afi::Ipv4),
        Some(Safi::Unicast),
    );
    assert_warning(
        &attributes,
        "tunnel_encap_malformed_egress_endpoint",
        ValidationAction::None,
    );
    assert_warning(
        &attributes,
        "tunnel_encap_no_valid_tlvs",
        ValidationAction::TreatAsWithdraw,
    );
    assert_raw_tunnel(&attributes);

    // Clean control: exactly one endpoint on 1/1.
    let control = tunnel_tlv(
        8,
        &[
            color_sub_tlv(100),
            egress_ipv4(0, Ipv4Addr::new(192, 0, 2, 1)),
        ],
    );
    let attributes = parse_attrs(
        &tunnel_attr_wire(&[control]),
        Some(Afi::Ipv4),
        Some(Safi::Unicast),
    );
    assert_eq!(tunnel_attr(&attributes).tunnel_tlvs.len(), 1);
    assert!(tunnel_warnings(&attributes).is_empty());
}

// ---------------------------------------------------------------------------
// §3.2.1 VXLAN Encapsulation sub-TLV
// ---------------------------------------------------------------------------

#[test]
fn rfc9012_3_2_1_11_vxlan_flags() {
    let mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
    let tlv = tunnel_tlv(
        8,
        &[sub_tlv(1, &vxlan_encap_value(0xC0, 0x12_34_56, mac, 0))],
    );
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    let tunnel = &tunnel_attr(&attributes).tunnel_tlvs[0];
    let encap = tunnel
        .get_vxlan_encapsulation()
        .expect("VXLAN encapsulation");
    assert_eq!(encap.flags, 0xC0);
    assert!(encap.v);
    assert!(encap.m);
    assert_eq!(encap.reserved_flags, 0);
    assert_eq!(encap.vni, Some(0x12_34_56));
    assert_eq!(encap.mac, Some(mac));
    assert_eq!(encap.reserved, 0);
    assert!(tunnel_warnings(&attributes).is_empty());
}

#[test]
fn rfc9012_3_2_1_13_vxlan_reserved_flags_ignored() {
    // Flags with only the reserved bits set (V=0, M=0, R bits all 1) are accepted.
    let tlv = tunnel_tlv(
        8,
        &[sub_tlv(1, &vxlan_encap_value(0x3F, 0x00_00_00, [0; 6], 0))],
    );
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    let tunnel = &tunnel_attr(&attributes).tunnel_tlvs[0];
    let encap = tunnel
        .get_vxlan_encapsulation()
        .expect("VXLAN encapsulation");
    assert!(!encap.v);
    assert!(!encap.m);
    assert_eq!(encap.reserved_flags, 0x3F);
    assert!(tunnel_warnings(&attributes).is_empty());

    // Reserved bits alongside V and M do not alter their meaning.
    let tlv = tunnel_tlv(
        8,
        &[sub_tlv(1, &vxlan_encap_value(0xFF, 0x00_00_01, [1; 6], 0))],
    );
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    let tunnel = &tunnel_attr(&attributes).tunnel_tlvs[0];
    let encap = tunnel
        .get_vxlan_encapsulation()
        .expect("VXLAN encapsulation");
    assert!(encap.v);
    assert!(encap.m);
    assert_eq!(encap.reserved_flags, 0x3F);
}

#[test]
fn rfc9012_3_2_1_14_vxlan_vni_ignored_when_v_clear() {
    let tlv = tunnel_tlv(
        8,
        &[sub_tlv(1, &vxlan_encap_value(0x00, 0x12_34_56, [0; 6], 0))],
    );
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    let tunnel = &tunnel_attr(&attributes).tunnel_tlvs[0];
    let encap = tunnel
        .get_vxlan_encapsulation()
        .expect("VXLAN encapsulation");
    assert!(!encap.v);
    assert_eq!(encap.vni, None);

    // Control: V=1 exposes the VN-ID.
    let tlv = tunnel_tlv(
        8,
        &[sub_tlv(1, &vxlan_encap_value(0x80, 0x12_34_56, [0; 6], 0))],
    );
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    let tunnel = &tunnel_attr(&attributes).tunnel_tlvs[0];
    let encap = tunnel
        .get_vxlan_encapsulation()
        .expect("VXLAN encapsulation");
    assert_eq!(encap.vni, Some(0x12_34_56));
}

#[test]
fn rfc9012_3_2_1_15_vxlan_mac_ignored_when_m_clear() {
    let mac = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
    let tlv = tunnel_tlv(
        8,
        &[sub_tlv(1, &vxlan_encap_value(0x00, 0x00_00_00, mac, 0))],
    );
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    let tunnel = &tunnel_attr(&attributes).tunnel_tlvs[0];
    let encap = tunnel
        .get_vxlan_encapsulation()
        .expect("VXLAN encapsulation");
    assert!(!encap.m);
    assert_eq!(encap.mac, None);

    // Control: M=1 exposes the MAC address.
    let tlv = tunnel_tlv(
        8,
        &[sub_tlv(1, &vxlan_encap_value(0x40, 0x00_00_00, mac, 0))],
    );
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    let tunnel = &tunnel_attr(&attributes).tunnel_tlvs[0];
    let encap = tunnel
        .get_vxlan_encapsulation()
        .expect("VXLAN encapsulation");
    assert_eq!(encap.mac, Some(mac));
}

// ---------------------------------------------------------------------------
// §3.2.4 / §3.2.5 GRE key
// ---------------------------------------------------------------------------

#[test]
fn rfc9012_3_2_4_23_gre_key() {
    let tlv = tunnel_tlv(2, &[sub_tlv(1, &0x0000_ABCDu32.to_be_bytes())]);
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    let tunnel = &tunnel_attr(&attributes).tunnel_tlvs[0];
    assert_eq!(tunnel.get_gre_key(), Some(0xABCD));
    assert!(tunnel_warnings(&attributes).is_empty());

    // A non-GRE tunnel does not interpret the Encapsulation sub-TLV as a GRE key.
    let tlv = tunnel_tlv(8, &[sub_tlv(1, &0x0000_ABCDu32.to_be_bytes())]);
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    assert_eq!(tunnel_attr(&attributes).tunnel_tlvs[0].get_gre_key(), None);
}

#[test]
fn rfc9012_3_2_5_24_mpls_in_gre_key() {
    let tlv = tunnel_tlv(11, &[sub_tlv(1, &0x0000_ABCDu32.to_be_bytes())]);
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    let tunnel = &tunnel_attr(&attributes).tunnel_tlvs[0];
    assert_eq!(tunnel.get_gre_key(), Some(0xABCD));
    assert!(tunnel_warnings(&attributes).is_empty());
}

// ---------------------------------------------------------------------------
// §3.3 Outer encapsulation sub-TLVs
// ---------------------------------------------------------------------------

#[test]
fn rfc9012_3_3_25_udp_port_on_non_udp_tunnel() {
    // GRE does not use an outer UDP encapsulation, so the UDP port sub-TLV is unrecognized.
    let tlv = tunnel_tlv(2, &[sub_tlv(8, &4789u16.to_be_bytes())]);
    let wire = tunnel_attr_wire(&[tlv]);
    let attributes = parse_attrs(&wire, None, None);
    assert_warning(
        &attributes,
        "tunnel_encap_disregarded_sub_tlv",
        ValidationAction::None,
    );
    let tunnel = &tunnel_attr(&attributes).tunnel_tlvs[0];
    assert_eq!(tunnel.get_udp_destination_port(), None);
    // Retained on the wire.
    assert_eq!(
        attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(wire)
    );

    // Clean control: VXLAN uses outer UDP.
    let tlv = tunnel_tlv(8, &[sub_tlv(8, &4789u16.to_be_bytes())]);
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    assert!(tunnel_warnings(&attributes).is_empty());
    assert_eq!(
        tunnel_attr(&attributes).tunnel_tlvs[0].get_udp_destination_port(),
        Some(4789)
    );
}

#[test]
fn rfc9012_3_3_2_27_udp_port_zero_malformed() {
    let tlv = tunnel_tlv(8, &[sub_tlv(8, &0u16.to_be_bytes())]);
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    assert_warning(
        &attributes,
        "tunnel_encap_malformed_sub_tlv",
        ValidationAction::None,
    );
    let tunnel = &tunnel_attr(&attributes).tunnel_tlvs[0];
    assert_eq!(tunnel.get_udp_destination_port(), None);
    assert_eq!(tunnel.sub_tlvs.len(), 1, "malformed sub-TLV is retained");

    // Clean control.
    let tlv = tunnel_tlv(8, &[sub_tlv(8, &4789u16.to_be_bytes())]);
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    assert!(tunnel_warnings(&attributes).is_empty());
}

// ---------------------------------------------------------------------------
// §3.4.1 Protocol Type
// ---------------------------------------------------------------------------

#[test]
fn rfc9012_3_4_1_28_protocol_type() {
    let tlv = tunnel_tlv(8, &[sub_tlv(2, &0x0800u16.to_be_bytes())]);
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    let tunnel = &tunnel_attr(&attributes).tunnel_tlvs[0];
    assert_eq!(tunnel.get_protocol_type(), Some(0x0800));
    assert!(tunnel_warnings(&attributes).is_empty());
}

#[test]
fn rfc9012_3_4_1_30_protocol_type_ffff_malformed() {
    let tlv = tunnel_tlv(8, &[sub_tlv(2, &0xFFFFu16.to_be_bytes())]);
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    assert_warning(
        &attributes,
        "tunnel_encap_malformed_sub_tlv",
        ValidationAction::None,
    );
    assert_eq!(
        tunnel_attr(&attributes).tunnel_tlvs[0].get_protocol_type(),
        None
    );

    // Clean control.
    let tlv = tunnel_tlv(8, &[sub_tlv(2, &0x0800u16.to_be_bytes())]);
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    assert!(tunnel_warnings(&attributes).is_empty());
}

#[test]
fn rfc9012_3_4_1_31_protocol_type_x_in_y_ignored() {
    // MPLS-in-GRE expects MPLS (0x8847); IPv4 (0x0800) is ignored.
    let tlv = tunnel_tlv(11, &[sub_tlv(2, &0x0800u16.to_be_bytes())]);
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    assert_warning(
        &attributes,
        "tunnel_encap_disregarded_sub_tlv",
        ValidationAction::None,
    );
    assert_eq!(
        tunnel_attr(&attributes).tunnel_tlvs[0].get_protocol_type(),
        None
    );

    // Clean control: specifying X (MPLS) is harmless.
    let tlv = tunnel_tlv(11, &[sub_tlv(2, &0x8847u16.to_be_bytes())]);
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    assert!(tunnel_warnings(&attributes).is_empty());
    assert_eq!(
        tunnel_attr(&attributes).tunnel_tlvs[0].get_protocol_type(),
        Some(0x8847)
    );
}

// ---------------------------------------------------------------------------
// §3.4.2 Color
// ---------------------------------------------------------------------------

#[test]
fn rfc9012_3_4_2_32_color_extended_community() {
    let tlv = tunnel_tlv(8, &[sub_tlv(4, &color_value(100))]);
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    let tunnel = &tunnel_attr(&attributes).tunnel_tlvs[0];
    assert_eq!(tunnel.get_color(), Some(100));
    assert!(tunnel_warnings(&attributes).is_empty());

    // Non-zero Flags octet (2 octets) is ignored; the Color Value is the last 4 octets.
    let value = vec![0x03, 0x0b, 0x00, 0x05, 0x00, 0x00, 0x00, 0x2A];
    let tlv = tunnel_tlv(8, &[sub_tlv(4, &value)]);
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    assert_eq!(
        tunnel_attr(&attributes).tunnel_tlvs[0].get_color(),
        Some(42)
    );
}

#[test]
fn rfc9012_3_4_2_33_color_wrong_length_or_prefix() {
    let wrong_cases = [
        // Length 7
        vec![0x03, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x64],
        // 8 octets but wrong first two octets (0x030c instead of 0x030b)
        vec![0x03, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64],
        // Pre-RFC 9012 4-octet color value
        vec![0x00, 0x00, 0x00, 0x64],
    ];
    for value in wrong_cases {
        let tlv = tunnel_tlv(8, &[sub_tlv(4, &value)]);
        let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
        assert_eq!(tunnel_attr(&attributes).tunnel_tlvs[0].get_color(), None);
        assert!(
            tunnel_warnings(&attributes).is_empty(),
            "unrecognized Color must not be reported malformed: {:?}",
            attributes.validation_warnings()
        );
        // The sub-TLV itself is retained unchanged.
        assert_eq!(
            tunnel_attr(&attributes).tunnel_tlvs[0].sub_tlvs[0].value,
            value
        );
    }

    // Clean control.
    let tlv = tunnel_tlv(8, &[color_sub_tlv(100)]);
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    assert_eq!(
        tunnel_attr(&attributes).tunnel_tlvs[0].get_color(),
        Some(100)
    );
}

// ---------------------------------------------------------------------------
// §3.5 Embedded Label Handling
// ---------------------------------------------------------------------------

#[test]
fn rfc9012_3_5_34_elh_non_labeled_family_disregarded() {
    let tlv = tunnel_tlv(
        8,
        &[
            egress_ipv4(0, Ipv4Addr::new(192, 0, 2, 1)),
            sub_tlv(9, &[1]),
        ],
    );
    let wire = tunnel_attr_wire(std::slice::from_ref(&tlv));

    // 1/1 is not a labeled address family: ELH is disregarded but retained.
    let attributes = parse_attrs(&wire, Some(Afi::Ipv4), Some(Safi::Unicast));
    assert_warning(
        &attributes,
        "tunnel_encap_disregarded_sub_tlv",
        ValidationAction::None,
    );
    let tunnel = &tunnel_attr(&attributes).tunnel_tlvs[0];
    assert_eq!(tunnel.sub_tlvs.len(), 2);
    assert_eq!(tunnel.get_embedded_label_handling(), Some(1));

    // Control: 1/4 is a labeled address family.
    let attributes = parse_attrs(&wire, Some(Afi::Ipv4), Some(Safi::MplsLabel));
    assert!(tunnel_warnings(&attributes).is_empty());
}

#[test]
fn rfc9012_3_5_35_elh_non_vni_tunnel_disregarded() {
    let tlv = tunnel_tlv(2, &[sub_tlv(9, &[1])]);
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    assert_warning(
        &attributes,
        "tunnel_encap_disregarded_sub_tlv",
        ValidationAction::None,
    );
    assert_eq!(
        tunnel_attr(&attributes).tunnel_tlvs[0].get_embedded_label_handling(),
        None
    );

    // Clean control: VXLAN has a VNI in its encapsulation header.
    let tlv = tunnel_tlv(8, &[sub_tlv(9, &[1])]);
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    assert!(tunnel_warnings(&attributes).is_empty());
    assert_eq!(
        tunnel_attr(&attributes).tunnel_tlvs[0].get_embedded_label_handling(),
        Some(1)
    );
}

#[test]
fn rfc9012_3_5_37_elh_invalid_value_malformed() {
    let tlv = tunnel_tlv(8, &[sub_tlv(9, &[3])]);
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    assert_warning(
        &attributes,
        "tunnel_encap_malformed_sub_tlv",
        ValidationAction::None,
    );
    assert_eq!(
        tunnel_attr(&attributes).tunnel_tlvs[0].get_embedded_label_handling(),
        None
    );

    // Clean control.
    let tlv = tunnel_tlv(8, &[sub_tlv(9, &[2])]);
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    assert!(tunnel_warnings(&attributes).is_empty());
    assert_eq!(
        tunnel_attr(&attributes).tunnel_tlvs[0].get_embedded_label_handling(),
        Some(2)
    );
}

// ---------------------------------------------------------------------------
// §3.6 MPLS Label Stack
// ---------------------------------------------------------------------------

#[test]
fn rfc9012_3_6_38_mpls_label_stack_order() {
    let mut entries = Vec::new();
    entries.extend_from_slice(&mpls_entry(100, 0, false, 255).to_be_bytes());
    entries.extend_from_slice(&mpls_entry(200, 0, true, 255).to_be_bytes());
    let tlv = tunnel_tlv(8, &[sub_tlv(10, &entries)]);
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    let stack = tunnel_attr(&attributes).tunnel_tlvs[0]
        .get_mpls_label_stack()
        .expect("label stack");
    assert_eq!(
        stack.iter().map(|e| e.label).collect::<Vec<_>>(),
        vec![100, 200]
    );
    assert!(tunnel_warnings(&attributes).is_empty());
}

#[test]
fn rfc9012_3_6_40_mpls_label_stack_entry_count() {
    // Two entries both with S=0: the count comes from the sub-TLV length.
    let mut entries = Vec::new();
    entries.extend_from_slice(&mpls_entry(16, 0, false, 255).to_be_bytes());
    entries.extend_from_slice(&mpls_entry(17, 0, false, 255).to_be_bytes());
    let tlv = tunnel_tlv(8, &[sub_tlv(10, &entries)]);
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    let stack = tunnel_attr(&attributes).tunnel_tlvs[0]
        .get_mpls_label_stack()
        .expect("label stack");
    assert_eq!(stack.len(), 2);

    // A length that is not a multiple of 4 octets cannot be decoded as entries.
    let tlv = tunnel_tlv(8, &[sub_tlv(10, &[0u8; 6])]);
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    assert_eq!(
        tunnel_attr(&attributes).tunnel_tlvs[0].get_mpls_label_stack(),
        None
    );
}

#[test]
fn rfc9012_3_6_43_mpls_label_stack_tc() {
    let tlv = tunnel_tlv(
        8,
        &[sub_tlv(10, &mpls_entry(100, 3, false, 255).to_be_bytes())],
    );
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    let stack = tunnel_attr(&attributes).tunnel_tlvs[0]
        .get_mpls_label_stack()
        .expect("label stack");
    assert_eq!(stack[0].tc, 3);

    // Control: TC=0.
    let tlv = tunnel_tlv(
        8,
        &[sub_tlv(10, &mpls_entry(100, 0, false, 255).to_be_bytes())],
    );
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    let stack = tunnel_attr(&attributes).tunnel_tlvs[0]
        .get_mpls_label_stack()
        .expect("label stack");
    assert_eq!(stack[0].tc, 0);
}

#[test]
fn rfc9012_3_6_45_mpls_label_stack_ttl() {
    let tlv = tunnel_tlv(
        8,
        &[sub_tlv(10, &mpls_entry(100, 0, true, 255).to_be_bytes())],
    );
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    let stack = tunnel_attr(&attributes).tunnel_tlvs[0]
        .get_mpls_label_stack()
        .expect("label stack");
    assert_eq!(stack[0].ttl, 255);
    assert!(stack[0].bottom_of_stack);

    // A non-zero policy TTL is preserved.
    let tlv = tunnel_tlv(
        8,
        &[sub_tlv(10, &mpls_entry(100, 0, true, 64).to_be_bytes())],
    );
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    let stack = tunnel_attr(&attributes).tunnel_tlvs[0]
        .get_mpls_label_stack()
        .expect("label stack");
    assert_eq!(stack[0].ttl, 64);
}

// ---------------------------------------------------------------------------
// §3.7 Prefix-SID
// ---------------------------------------------------------------------------

#[test]
fn rfc9012_3_7_50_prefix_sid_other_family_ignored() {
    let prefix_sid = label_index_tlv(42);
    let tlv = tunnel_tlv(
        8,
        &[
            egress_ipv4(0, Ipv4Addr::new(192, 0, 2, 1)),
            sub_tlv(11, &prefix_sid),
        ],
    );
    let wire = tunnel_attr_wire(&[tlv]);

    // 1/1 is not IPv4/IPv6 Labeled Unicast: Prefix-SID is ignored.
    let attributes = parse_attrs(&wire, Some(Afi::Ipv4), Some(Safi::Unicast));
    assert_warning(
        &attributes,
        "tunnel_encap_disregarded_sub_tlv",
        ValidationAction::None,
    );
    assert_eq!(
        tunnel_attr(&attributes).tunnel_tlvs[0].sub_tlvs.len(),
        2,
        "ignored Prefix-SID stays in the attribute"
    );

    // Control: 1/4 Labeled Unicast.
    let attributes = parse_attrs(&wire, Some(Afi::Ipv4), Some(Safi::MplsLabel));
    assert!(tunnel_warnings(&attributes).is_empty());
    assert_eq!(
        tunnel_attr(&attributes).tunnel_tlvs[0]
            .get_prefix_sid()
            .and_then(|p| p.label_index),
        Some(42)
    );
}

#[test]
fn rfc9012_3_7_51_prefix_sid_originator_srgb() {
    let mut value = label_index_tlv(42);
    value.extend_from_slice(&originator_srgb_tlv(&[(16000, 512)]));
    let tlv = tunnel_tlv(
        8,
        &[
            egress_ipv4(0, Ipv4Addr::new(192, 0, 2, 1)),
            sub_tlv(11, &value),
        ],
    );
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    let tunnel = &tunnel_attr(&attributes).tunnel_tlvs[0];
    assert_eq!(
        tunnel.get_tunnel_egress_endpoint(),
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
    );
    assert_eq!(
        tunnel.get_prefix_sid(),
        Some(PrefixSid {
            label_index: Some(42),
            srgb: vec![SrgbRange {
                first_label: 16000,
                label_count: 512,
            }],
        })
    );
    assert!(tunnel_warnings(&attributes).is_empty());
}

// ---------------------------------------------------------------------------
// §4.2 Router's MAC Extended Community precedence
// ---------------------------------------------------------------------------

#[test]
fn rfc9012_4_2_56_router_mac_extended_community_precedence() {
    let router_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
    let vxlan_mac = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
    let mut router_mac_ec = vec![0x06, 0x03];
    router_mac_ec.extend_from_slice(&router_mac);

    let tunnel = tunnel_tlv(
        8,
        &[
            egress_ipv4(0, Ipv4Addr::new(192, 0, 2, 1)),
            sub_tlv(1, &vxlan_encap_value(0x40, 0, vxlan_mac, 0)),
        ],
    );
    let mut attrs = clean_ipv4_attrs();
    attrs.extend_from_slice(&attr(0xC0, 16, &router_mac_ec));
    attrs.extend_from_slice(&tunnel_attr_wire(&[tunnel]));

    let update = parse_update(&attrs);
    let attributes = &update.attributes;
    let communities: Vec<ExtendedCommunity> = attributes
        .iter()
        .find_map(|v| match v {
            AttributeValue::ExtendedCommunities(c) => Some(c.clone()),
            _ => None,
        })
        .expect("extended communities");
    assert_eq!(communities[0].router_mac(), Some(router_mac));

    let tunnel = &tunnel_attr(attributes).tunnel_tlvs[0];
    assert_eq!(
        tunnel.get_vxlan_encapsulation().unwrap().mac,
        Some(vxlan_mac)
    );
    assert_eq!(tunnel.get_effective_mac(&communities), Some(router_mac));

    // Without the Router's MAC extended community, the encapsulation MAC applies.
    let mut attrs = clean_ipv4_attrs();
    attrs.extend_from_slice(&tunnel_attr_wire(&[tunnel_tlv(
        8,
        &[
            egress_ipv4(0, Ipv4Addr::new(192, 0, 2, 1)),
            sub_tlv(1, &vxlan_encap_value(0x40, 0, vxlan_mac, 0)),
        ],
    )]));
    let update = parse_update(&attrs);
    let tunnel = &tunnel_attr(&update.attributes).tunnel_tlvs[0];
    assert_eq!(tunnel.get_effective_mac(&[]), Some(vxlan_mac));
}

// ---------------------------------------------------------------------------
// §13 Validation and Error Handling
// ---------------------------------------------------------------------------

#[test]
fn rfc9012_13_76_trailing_bytes_in_tlv() {
    // One dangling octet after the final sub-TLV: the TLV boundary and the
    // final sub-TLV boundary do not coincide.
    let mut body = color_sub_tlv(100);
    body.push(0x00);
    let dangling = tunnel_tlv_raw(8, &body);
    let wire = tunnel_attr_wire(&[dangling]);
    let attributes = parse_attrs(&wire, None, None);
    assert_warning(
        &attributes,
        "tunnel_encap_malformed_tlv",
        ValidationAction::TreatAsWithdraw,
    );
    assert_eq!(
        attributes.aggregate_validation_action(),
        ValidationAction::TreatAsWithdraw
    );
    // The attribute falls back to its raw bytes, preserving the wire evidence.
    match attributes.iter().next().unwrap() {
        AttributeValue::Raw(raw) => {
            assert_eq!(raw.code, 23);
            assert_eq!(raw.bytes.as_ref(), &wire[3..]);
        }
        other => panic!("expected Raw fallback, got {other:?}"),
    }

    // A sub-TLV whose declared length overruns the Tunnel TLV.
    let body = vec![4, 8, 0x03, 0x0b, 0x00, 0x00];
    let overrun = tunnel_tlv_raw(8, &body);
    let attributes = parse_attrs(&tunnel_attr_wire(&[overrun]), None, None);
    assert_warning(
        &attributes,
        "tunnel_encap_malformed_tlv",
        ValidationAction::TreatAsWithdraw,
    );
    assert_eq!(
        attributes.aggregate_validation_action(),
        ValidationAction::TreatAsWithdraw
    );

    // Stray octets after the final TLV at the attribute level.
    let mut value = tunnel_tlv(8, &[color_sub_tlv(100)]);
    value.extend_from_slice(&[0x00, 0x00]);
    let attributes = parse_attrs(&attr(0xC0, 23, &value), None, None);
    assert_warning(
        &attributes,
        "tunnel_encap_malformed_attribute",
        ValidationAction::TreatAsWithdraw,
    );
    // The trailing bytes keep the attribute raw and lossless.
    assert_raw_tunnel(&attributes);
    assert_eq!(
        attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(attr(0xC0, 23, &value))
    );
    assert_eq!(
        attributes.aggregate_validation_action(),
        ValidationAction::TreatAsWithdraw
    );

    // Clean control: no trailing bytes.
    let tlv = tunnel_tlv(8, &[color_sub_tlv(100)]);
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    assert!(tunnel_warnings(&attributes).is_empty());
    assert_eq!(
        attributes.aggregate_validation_action(),
        ValidationAction::None
    );
}

#[test]
fn rfc9012_13_78_no_valid_tlvs() {
    // Non-empty attribute value with fewer than 4 octets: no parseable TLV.
    let attributes = parse_attrs(&attr(0xC0, 23, &[0x00]), None, None);
    assert_warning(
        &attributes,
        "tunnel_encap_no_valid_tlvs",
        ValidationAction::TreatAsWithdraw,
    );
    assert_raw_tunnel(&attributes);
    assert_eq!(
        attributes.aggregate_validation_action(),
        ValidationAction::TreatAsWithdraw
    );

    // Transitive bit cleared: AttributeFlagsError carries Treat-as-withdraw.
    let tlv = tunnel_tlv(8, &[color_sub_tlv(100)]);
    let attributes = parse_attrs(&attr(0x80, 23, &tlv), None, None);
    assert_warning(
        &attributes,
        "attribute_flags_error",
        ValidationAction::TreatAsWithdraw,
    );
    assert_eq!(
        attributes.aggregate_validation_action(),
        ValidationAction::TreatAsWithdraw
    );

    // Clean control: optional transitive attribute with one valid TLV.
    let tlv = tunnel_tlv(8, &[color_sub_tlv(100)]);
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    assert!(attributes.validation_warnings().is_empty());
    assert_eq!(tunnel_attr(&attributes).tunnel_tlvs.len(), 1);
}

#[test]
fn rfc9012_13_81_unknown_tunnel_type_roundtrip() {
    let tlv = tunnel_tlv(9999, &[color_sub_tlv(7)]);
    let wire = tunnel_attr_wire(&[tlv]);
    let attributes = parse_attrs(&wire, None, None);
    let tunnel = &tunnel_attr(&attributes).tunnel_tlvs[0];
    assert_eq!(tunnel.tunnel_type, TunnelType::Unknown(9999));
    assert_eq!(tunnel.get_color(), Some(7));
    assert!(attributes.validation_warnings().is_empty());
    assert_eq!(
        attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(wire)
    );
}

#[test]
fn rfc9012_13_82_duplicate_sub_tlv_reported() {
    let tlv = tunnel_tlv(8, &[sub_tlv(7, &[0x10]), sub_tlv(7, &[0x20])]);
    let wire = tunnel_attr_wire(&[tlv]);
    let attributes = parse_attrs(&wire, None, None);
    assert_warning(
        &attributes,
        "tunnel_encap_duplicate_sub_tlv",
        ValidationAction::None,
    );
    let tunnel = &tunnel_attr(&attributes).tunnel_tlvs[0];
    assert_eq!(
        tunnel.sub_tlvs.len(),
        2,
        "TLV is kept with both occurrences"
    );
    assert_eq!(
        attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(wire)
    );

    // Control: Protocol Type and Color may appear more than once without a finding.
    let tlv = tunnel_tlv(
        8,
        &[
            color_sub_tlv(1),
            color_sub_tlv(2),
            sub_tlv(2, &0x0800u16.to_be_bytes()),
            sub_tlv(2, &0x86DDu16.to_be_bytes()),
        ],
    );
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    assert!(tunnel_warnings(&attributes).is_empty());
}

#[test]
fn rfc9012_13_83_duplicate_sub_tlv_first_wins() {
    let tlv = tunnel_tlv(8, &[sub_tlv(7, &[0x10]), sub_tlv(7, &[0x20])]);
    let wire = tunnel_attr_wire(&[tlv]);
    let attributes = parse_attrs(&wire, None, None);
    let tunnel = &tunnel_attr(&attributes).tunnel_tlvs[0];
    assert_eq!(tunnel.get_ds_field(), Some(0x10));
    assert_eq!(
        attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(wire)
    );

    // Clean control: single DS sub-TLV.
    let tlv = tunnel_tlv(8, &[sub_tlv(7, &[0x20])]);
    let attributes = parse_attrs(&tunnel_attr_wire(&[tlv]), None, None);
    assert_eq!(
        tunnel_attr(&attributes).tunnel_tlvs[0].get_ds_field(),
        Some(0x20)
    );
}

#[test]
fn rfc9012_13_85_unrecognized_sub_tlv_ignored() {
    let tlv = tunnel_tlv(8, &[color_sub_tlv(100), sub_tlv(100, &[0x01, 0x02])]);
    let wire = tunnel_attr_wire(&[tlv]);
    let attributes = parse_attrs(&wire, None, None);
    let tunnel = &tunnel_attr(&attributes).tunnel_tlvs[0];
    assert_eq!(tunnel.get_color(), Some(100));
    assert_eq!(tunnel.sub_tlvs.len(), 2);
    assert_eq!(tunnel.sub_tlvs[1].sub_tlv_type, SubTlvType::Unknown(100));
    assert_eq!(tunnel.sub_tlvs[1].value, vec![0x01, 0x02]);
    assert!(tunnel_warnings(&attributes).is_empty());
    assert_eq!(
        attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(wire)
    );
}

#[test]
fn rfc9012_13_86_unknown_sub_tlv_roundtrip() {
    let tlv = tunnel_tlv(
        8,
        &[sub_tlv(100, &[0xAA, 0xBB]), sub_tlv(130, &[0xCC, 0xDD])],
    );
    let wire = tunnel_attr_wire(&[tlv]);
    let attributes = parse_attrs(&wire, None, None);
    let tunnel = &tunnel_attr(&attributes).tunnel_tlvs[0];
    assert_eq!(tunnel.sub_tlvs[0].sub_tlv_type, SubTlvType::Unknown(100));
    assert_eq!(tunnel.sub_tlvs[1].sub_tlv_type, SubTlvType::Unknown(130));
    assert_eq!(
        attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(wire)
    );
}

#[test]
fn rfc9012_13_88_malformed_egress_endpoint_removes_tlv() {
    let bad_tlv = tunnel_tlv(
        8,
        &[
            // AFI 1 with a 2-octet address: malformed (expected length 10)
            sub_tlv(6, &egress_value(0, 1, &[192, 0])),
            color_sub_tlv(100),
        ],
    );
    let good_tlv = tunnel_tlv(
        8,
        &[
            egress_ipv4(0, Ipv4Addr::new(192, 0, 2, 1)),
            color_sub_tlv(200),
        ],
    );

    let wire = tunnel_attr_wire(&[bad_tlv.clone(), good_tlv.clone()]);
    let attributes = parse_attrs(&wire, None, None);
    assert_warning(
        &attributes,
        "tunnel_encap_malformed_egress_endpoint",
        ValidationAction::None,
    );
    let parsed = tunnel_attr(&attributes);
    assert_eq!(parsed.tunnel_tlvs.len(), 1);
    assert_eq!(parsed.tunnel_tlvs[0].get_color(), Some(200));
    assert_eq!(
        attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(tunnel_attr_wire(&[good_tlv]))
    );

    // Single malformed TLV leaves no valid TLV: treat-as-withdraw and raw.
    let attributes = parse_attrs(&tunnel_attr_wire(&[bad_tlv]), None, None);
    assert_raw_tunnel(&attributes);
    assert_warning(
        &attributes,
        "tunnel_encap_no_valid_tlvs",
        ValidationAction::TreatAsWithdraw,
    );
    assert_eq!(
        attributes.aggregate_validation_action(),
        ValidationAction::TreatAsWithdraw
    );

    // Clean control: two well-formed TLVs both remain.
    let second = tunnel_tlv(8, &[egress_ipv4(0, Ipv4Addr::new(192, 0, 2, 2))]);
    let attributes = parse_attrs(
        &tunnel_attr_wire(&[
            tunnel_tlv(8, &[egress_ipv4(0, Ipv4Addr::new(192, 0, 2, 1))]),
            second,
        ]),
        None,
        None,
    );
    assert_eq!(tunnel_attr(&attributes).tunnel_tlvs.len(), 2);
    assert!(tunnel_warnings(&attributes).is_empty());
}

#[test]
fn rfc9012_13_89_missing_egress_endpoint_removes_tlv() {
    let no_endpoint = tunnel_tlv(8, &[color_sub_tlv(100)]);

    // 1/1 requires exactly one Tunnel Egress Endpoint.
    let attributes = parse_attrs(
        &tunnel_attr_wire(std::slice::from_ref(&no_endpoint)),
        Some(Afi::Ipv4),
        Some(Safi::Unicast),
    );
    assert_warning(
        &attributes,
        "tunnel_encap_malformed_egress_endpoint",
        ValidationAction::None,
    );
    assert_warning(
        &attributes,
        "tunnel_encap_no_valid_tlvs",
        ValidationAction::TreatAsWithdraw,
    );
    assert_raw_tunnel(&attributes);

    // Control: the same TLV with one endpoint on 1/1 is accepted.
    let with_endpoint = tunnel_tlv(
        8,
        &[
            egress_ipv4(0, Ipv4Addr::new(192, 0, 2, 1)),
            color_sub_tlv(100),
        ],
    );
    let attributes = parse_attrs(
        &tunnel_attr_wire(&[with_endpoint]),
        Some(Afi::Ipv4),
        Some(Safi::Unicast),
    );
    assert_eq!(tunnel_attr(&attributes).tunnel_tlvs.len(), 1);
    assert!(tunnel_warnings(&attributes).is_empty());

    // Gated rule: 1/2 is not in the RFC 9012 §6 family list.
    let attributes = parse_attrs(
        &tunnel_attr_wire(&[no_endpoint]),
        Some(Afi::Ipv4),
        Some(Safi::Multicast),
    );
    assert_eq!(tunnel_attr(&attributes).tunnel_tlvs.len(), 1);
    assert!(tunnel_warnings(&attributes).is_empty());
}

#[test]
fn rfc9012_13_90_sub_tlv_meaningless_for_tunnel_type() {
    // GRE + UDP Destination Port: disregarded, not malformed, not removed.
    let tlv = tunnel_tlv(2, &[sub_tlv(8, &4789u16.to_be_bytes())]);
    let wire = tunnel_attr_wire(&[tlv]);
    let attributes = parse_attrs(&wire, None, None);
    assert_warning(
        &attributes,
        "tunnel_encap_disregarded_sub_tlv",
        ValidationAction::None,
    );
    let tunnel = &tunnel_attr(&attributes).tunnel_tlvs[0];
    assert_eq!(tunnel.get_udp_destination_port(), None);
    assert_eq!(
        attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(wire)
    );
    assert_eq!(
        attributes.aggregate_validation_action(),
        ValidationAction::None
    );
}

// ---------------------------------------------------------------------------
// UPDATE and diagnostic iterator paths
// ---------------------------------------------------------------------------

#[test]
fn rfc9012_13_81_update_path_keeps_unknown_tunnel_type() {
    // Through the BGP UPDATE parser the route family comes from the UPDATE's
    // NLRI; unknown tunnel types still survive parse -> encode.
    let tlv = tunnel_tlv(
        9999,
        &[
            egress_ipv4(0, Ipv4Addr::new(192, 0, 2, 1)),
            color_sub_tlv(100),
        ],
    );
    let mut attrs = clean_ipv4_attrs();
    attrs.extend_from_slice(&tunnel_attr_wire(&[tlv]));
    let update = parse_update(&attrs);
    let tunnel = &tunnel_attr(&update.attributes).tunnel_tlvs[0];
    assert_eq!(tunnel.tunnel_type, TunnelType::Unknown(9999));
    assert_eq!(
        update.attributes.encode(AsnLength::Bits16).unwrap(),
        Bytes::from(attrs)
    );
}

#[test]
fn rfc9012_3_3_2_27_diagnostic_iterator_reports_tunnel_finding_and_keeps_raw() {
    let tlv = tunnel_tlv(
        8,
        &[
            egress_ipv4(0, Ipv4Addr::new(192, 0, 2, 1)),
            sub_tlv(8, &0u16.to_be_bytes()),
        ],
    );
    let mut attrs = clean_ipv4_attrs();
    attrs.extend_from_slice(&tunnel_attr_wire(&[tlv]));
    let wire = bgp4mp_update_wire(&[], &attrs, &[24, 203, 0, 113]);
    let mut iter = BgpkitParser::from_reader(Cursor::new(wire.clone())).into_diagnostic_iter();

    match iter.next().unwrap() {
        DiagnosticEvent::Record {
            record,
            raw,
            warnings,
            ..
        } => {
            let tunnel_warning = warnings
                .iter()
                .find(|w| w.code() == "tunnel_encap_malformed_sub_tlv")
                .expect("tunnel warning in diagnostic record");
            assert_eq!(tunnel_warning.action(), ValidationAction::None);
            assert_eq!(raw.raw_bytes().as_ref(), wire.as_slice());
            match record.message {
                MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(message)) => match message.bgp_message {
                    BgpMessage::Update(update) => {
                        let parsed: Vec<&TunnelEncapAttribute> = update
                            .attributes
                            .iter()
                            .filter_map(|v| match v {
                                AttributeValue::TunnelEncapsulation(t) => Some(t),
                                _ => None,
                            })
                            .collect();
                        assert_eq!(parsed.len(), 1);
                    }
                    other => panic!("expected UPDATE, got {other:?}"),
                },
                other => panic!("expected BGP4MP message, got {other:?}"),
            }
        }
        event => panic!("expected record event, got {event:?}"),
    }
    assert!(iter.next().is_none());
}

#[test]
fn rfc9012_13_83_diagnostic_iterator_clean_tunnel_attribute_has_no_warnings() {
    let tlv = tunnel_tlv(
        8,
        &[
            egress_ipv4(0, Ipv4Addr::new(192, 0, 2, 1)),
            color_sub_tlv(100),
        ],
    );
    let mut attrs = clean_ipv4_attrs();
    attrs.extend_from_slice(&tunnel_attr_wire(&[tlv]));
    let wire = bgp4mp_update_wire(&[], &attrs, &[24, 203, 0, 113]);
    let mut iter = BgpkitParser::from_reader(Cursor::new(wire)).into_diagnostic_iter();

    match iter.next().unwrap() {
        DiagnosticEvent::Record { warnings, .. } => {
            assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        }
        event => panic!("expected record event, got {event:?}"),
    }
    assert!(iter.next().is_none());
}

#[test]
fn rfc9012_1_1_zero_length_tunnel_tlv_is_malformed() {
    // A Tunnel TLV with a zero-length value carries no sub-TLV (RFC 9012 §1.1).
    let wire = attr(0xC0, 23, &tunnel_tlv_raw(8, &[]));
    let attributes = parse_attrs(&wire, None, None);
    assert_warning(
        &attributes,
        "tunnel_encap_malformed_tlv",
        ValidationAction::TreatAsWithdraw,
    );
    assert_raw_tunnel(&attributes);
    assert_eq!(
        attributes.aggregate_validation_action(),
        ValidationAction::TreatAsWithdraw
    );
}

#[test]
fn rfc9012_13_tunnel_finding_spans_the_tunnel_attribute_node() {
    use bgpkit_parser::models::DissectionNode;
    use bgpkit_parser::DissectedDiagnosticEvent;

    fn find_node<'a>(node: &'a DissectionNode, field: &str) -> Option<&'a DissectionNode> {
        if node.field == field {
            return Some(node);
        }
        node.children
            .iter()
            .find_map(|child| find_node(child, field))
    }

    // Prefix-SID (attr 40) first, then Tunnel Encapsulation (attr 23) with a
    // malformed UDP destination port: the finding must anchor at bgp.attr.23.
    let mut attrs = origin_as_path_attrs();
    attrs.extend_from_slice(&[0x40, 0x03, 0x04, 192, 0, 2, 254]);
    attrs.extend_from_slice(&attr(
        0xC0,
        40,
        &[0x01, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a],
    ));
    let bad_port = tunnel_tlv(8, &[sub_tlv(8, &[0x00, 0x00])]);
    attrs.extend_from_slice(&attr(0xC0, 23, &bad_port));
    let wire = bgp4mp_update_wire(&[], &attrs, &[24, 203, 0, 113]);
    let mut iter = BgpkitParser::from_reader(Cursor::new(wire))
        .into_diagnostic_iter()
        .with_dissection();
    match iter.next().expect("record event") {
        DissectedDiagnosticEvent::Record { tree, warnings, .. } => {
            let attr23 = find_node(&tree, "bgp.attr.23").expect("bgp.attr.23 node");
            let attr40 = find_node(&tree, "bgp.attr.40").expect("bgp.attr.40 node");
            let tunnel = warnings
                .iter()
                .find(|w| w.warning.code() == "tunnel_encap_malformed_sub_tlv")
                .expect("tunnel sub-TLV warning");
            assert_eq!(tunnel.span.offset, attr23.offset);
            assert_eq!(tunnel.span.length, attr23.length);
            assert_ne!(tunnel.span.offset, attr40.offset);
        }
        other => panic!("expected record, got {other:?}"),
    }
}

#[test]
fn rfc9012_3_1_0_ipv4_update_requires_exactly_one_egress_endpoint() {
    // Missing endpoint: the TLV is removed and the sole-TLV attribute falls
    // back to raw with TreatAsWithdraw.
    let tlv = tunnel_tlv(8, &[color_sub_tlv(100)]);
    let mut attrs = clean_ipv4_attrs();
    attrs.extend_from_slice(&tunnel_attr_wire(&[tlv]));
    let update = parse_bgp_update_message(
        Bytes::from(update_body(&[], &attrs, &[24, 203, 0, 113])),
        false,
        &AsnLength::Bits32,
    )
    .unwrap();
    assert!(
        update
            .attributes
            .validation_warnings()
            .iter()
            .any(|w| w.code() == "tunnel_encap_no_valid_tlvs"
                && w.action() == ValidationAction::TreatAsWithdraw),
        "warnings: {:?}",
        update.attributes.validation_warnings()
    );

    // Two endpoints: also a violation.
    let tlv = tunnel_tlv(
        8,
        &[
            egress_ipv4(0, Ipv4Addr::new(192, 0, 2, 1)),
            egress_ipv4(0, Ipv4Addr::new(192, 0, 2, 2)),
            color_sub_tlv(100),
        ],
    );
    let mut attrs = clean_ipv4_attrs();
    attrs.extend_from_slice(&tunnel_attr_wire(&[tlv]));
    let update = parse_bgp_update_message(
        Bytes::from(update_body(&[], &attrs, &[24, 203, 0, 113])),
        false,
        &AsnLength::Bits32,
    )
    .unwrap();
    assert!(
        update
            .attributes
            .validation_warnings()
            .iter()
            .any(|w| w.code() == "tunnel_encap_no_valid_tlvs"
                && w.action() == ValidationAction::TreatAsWithdraw),
        "warnings: {:?}",
        update.attributes.validation_warnings()
    );

    // Exactly one endpoint: clean and decoded.
    let tlv = tunnel_tlv(
        8,
        &[
            egress_ipv4(0, Ipv4Addr::new(192, 0, 2, 1)),
            color_sub_tlv(100),
        ],
    );
    let mut attrs = clean_ipv4_attrs();
    attrs.extend_from_slice(&tunnel_attr_wire(&[tlv]));
    let update = parse_bgp_update_message(
        Bytes::from(update_body(&[], &attrs, &[24, 203, 0, 113])),
        false,
        &AsnLength::Bits32,
    )
    .unwrap();
    assert!(
        update.attributes.validation_warnings().is_empty(),
        "warnings: {:?}",
        update.attributes.validation_warnings()
    );
    assert_eq!(tunnel_attr(&update.attributes).tunnel_tlvs.len(), 1);
}

#[test]
fn rfc9012_3_1_0_trailing_overrun_does_not_hide_classic_ipv4_family() {
    let tlv = tunnel_tlv(8, &[color_sub_tlv(100)]);
    let mut attrs = clean_ipv4_attrs();
    attrs.extend_from_slice(&tunnel_attr_wire(&[tlv]));
    // Extended-length attribute 4 (MED) declaring 4 octets but carrying 1.
    attrs.extend_from_slice(&[0x90, 0x04, 0x00, 0x04, 0x00]);
    let update = parse_bgp_update_message(
        Bytes::from(update_body(&[], &attrs, &[24, 203, 0, 113])),
        false,
        &AsnLength::Bits32,
    )
    .unwrap();
    assert!(
        update
            .attributes
            .validation_warnings()
            .iter()
            .any(|w| w.code() == "tunnel_encap_no_valid_tlvs"),
        "warnings: {:?}",
        update.attributes.validation_warnings()
    );
    assert!(matches!(
        update
            .attributes
            .get_attr(AttrType::TUNNEL_ENCAPSULATION)
            .map(|a| a.value),
        Some(AttributeValue::Raw(raw)) if raw.code == 23
    ));
}

#[test]
fn rfc9012_3_1_0_borrowed_update_keeps_missing_endpoint_attribute_raw() {
    let tlv = tunnel_tlv(8, &[color_sub_tlv(100)]);
    let mut attrs = clean_ipv4_attrs();
    attrs.extend_from_slice(&tunnel_attr_wire(&[tlv]));
    let wire = bgp4mp_update_wire(&[], &attrs, &[24, 203, 0, 113]);
    let owned: Vec<BgpElem> = BgpkitParser::from_reader(Cursor::new(wire.clone()))
        .into_elem_iter()
        .collect();
    assert_eq!(owned.len(), 1);
    let owned_unknown = owned[0].unknown.as_ref().expect("owned unknown attrs");
    assert!(owned_unknown.iter().any(|raw| raw.code == 23));
    let mut parser = BgpkitParser::from_reader(Cursor::new(wire));
    let mut checked = 0;
    while let Some(batch) = parser.next_record_elems() {
        for view in &batch {
            let elem = view.to_bgp_elem();
            let unknown = elem.unknown.as_ref().expect("borrowed unknown attrs");
            assert!(unknown.iter().any(|raw| raw.code == 23));
            checked += 1;
        }
    }
    assert_eq!(checked, 1);
}

#[test]
fn rfc9012_3_1_0_classic_and_multicast_elements_agree_on_tunnel_attribute() {
    // Same UPDATE carries a classic IPv4 element and a multicast (1,2) MP_REACH
    // element; the record family is (1,2), so attribute 23 is decoded without
    // the IPv4-unicast egress-endpoint requirement on both element paths.
    let tlv = tunnel_tlv(8, &[color_sub_tlv(100)]);
    let mut attrs = clean_ipv4_attrs();
    attrs.extend_from_slice(&tunnel_attr_wire(&[tlv]));
    attrs.extend_from_slice(&mp_reach_attr(1, 2, &[192, 0, 2, 1], &[24, 203, 1, 1]));
    let attrs_stripped = attrs.clone();
    let wire = bgp4mp_update_wire(&[], &attrs_stripped, &[24, 203, 0, 113]);
    let owned: Vec<BgpElem> = BgpkitParser::from_reader(Cursor::new(wire.clone()))
        .into_elem_iter()
        .collect();
    assert!(!owned.is_empty());
    for elem in &owned {
        assert!(
            elem.unknown
                .as_ref()
                .is_none_or(|unknown| !unknown.iter().any(|raw| raw.code == 23)),
            "owned element kept attribute 23 raw: {:?}",
            elem.unknown
        );
    }
    let mut parser = BgpkitParser::from_reader(Cursor::new(wire));
    let mut checked = 0;
    while let Some(batch) = parser.next_record_elems() {
        for view in &batch {
            let elem = view.to_bgp_elem();
            assert!(
                elem.unknown
                    .as_ref()
                    .is_none_or(|unknown| !unknown.iter().any(|raw| raw.code == 23)),
                "borrowed element kept attribute 23 raw: {:?}",
                elem.unknown
            );
            assert_eq!(elem.unknown, owned[checked].unknown);
            checked += 1;
        }
    }
    assert_eq!(checked, owned.len());
}

#[test]
fn rfc9012_13_unknown_tunnel_type_is_preserved_without_endpoint_rule() {
    // Unrecognized tunnel type with only a Color sub-TLV: RFC 9012 §13 leaves it
    // intact; the §6 egress-endpoint requirement applies only to known types.
    let tlv = tunnel_tlv(9999, &[color_sub_tlv(100)]);
    let attrs_wire = tunnel_attr_wire(std::slice::from_ref(&tlv));
    let attributes = parse_attrs(&attrs_wire, Some(Afi::Ipv4), Some(Safi::Unicast));
    assert!(
        tunnel_warnings(&attributes).is_empty(),
        "unknown tunnel type must not warn: {:?}",
        tunnel_warnings(&attributes)
    );
    assert_eq!(
        attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(attrs_wire)
    );

    // UDP Destination Port on an unknown tunnel type is likewise preserved.
    let tlv = tunnel_tlv(9999, &[sub_tlv(8, &4789u16.to_be_bytes())]);
    let attrs_wire = tunnel_attr_wire(&[tlv]);
    let attributes = parse_attrs(&attrs_wire, Some(Afi::Ipv4), Some(Safi::Unicast));
    assert!(tunnel_warnings(&attributes).is_empty());
    assert_eq!(
        attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(attrs_wire)
    );
}

#[test]
fn rfc9012_3_5_embedded_label_handling_is_valid_on_evpn() {
    let tlv = tunnel_tlv(
        8,
        &[
            sub_tlv(6, &egress_value(0, 1, &[192, 0, 2, 1])),
            sub_tlv(9, &[2]),
        ],
    );
    let attributes = parse_attrs(
        &tunnel_attr_wire(&[tlv]),
        Some(Afi::L2vpn),
        Some(Safi::Evpn),
    );
    assert!(
        tunnel_warnings(&attributes).is_empty(),
        "EVPN is a labeled family: {:?}",
        tunnel_warnings(&attributes)
    );
}
