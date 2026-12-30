//! Wire-building helpers shared by the per-RFC test modules.
//!
//! These build minimal BGP messages (and BGP4MP/MRT wrappers around them) from
//! hand-selected field values so a test shows exactly which wire condition it
//! exercises. The production parser is the only decoder under test; nothing
//! here re-implements parsing.

#![allow(dead_code)]

use bgpkit_parser::models::*;
use bytes::Bytes;

/// A valid 2-octet ASN used as the control value in wire fixtures.
pub const VALID_AS: u16 = 64512;

/// 16-octet BGP marker followed by length, type and body.
pub fn bgp_message_wire(msg_type: BgpMessageType, body: &[u8]) -> Vec<u8> {
    let mut wire = vec![0xff; 16];
    wire.extend_from_slice(&((19 + body.len()) as u16).to_be_bytes());
    wire.push(msg_type as u8);
    wire.extend_from_slice(body);
    wire
}

/// OPEN body with version 4, the given My AS, Hold Time 180, identifier
/// 192.0.2.1 and no optional parameters.
pub fn open_body(asn: u16) -> Vec<u8> {
    open_body_with(4, asn, 180, [192, 0, 2, 1], &[])
}

/// OPEN body with explicit fields; `optional_params` starts with the
/// Optional Parameters Length octet in the returned body.
pub fn open_body_with(
    version: u8,
    asn: u16,
    hold_time: u16,
    bgp_id: [u8; 4],
    optional_params: &[u8],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(10 + optional_params.len());
    body.push(version);
    body.extend_from_slice(&asn.to_be_bytes());
    body.extend_from_slice(&hold_time.to_be_bytes());
    body.extend_from_slice(&bgp_id);
    body.push(optional_params.len() as u8);
    body.extend_from_slice(optional_params);
    body
}

/// OPEN message wire bytes with the given My AS.
pub fn open_message_wire(asn: u16) -> Vec<u8> {
    bgp_message_wire(BgpMessageType::OPEN, &open_body(asn))
}

/// One OPTIONAL PARAMETER (type 2, Capabilities) carrying the given capabilities.
pub fn capabilities_param(caps: &[&[u8]]) -> Vec<u8> {
    let mut inner = Vec::new();
    for cap in caps {
        inner.extend_from_slice(cap);
    }
    let mut param = Vec::with_capacity(2 + inner.len());
    param.push(2); // Optional Parameter Type: Capabilities
    param.push(inner.len() as u8);
    param.extend_from_slice(&inner);
    param
}

/// One path attribute with a 1-octet length field.
pub fn attr(flags: u8, type_code: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + value.len());
    out.push(flags);
    out.push(type_code);
    out.push(value.len() as u8);
    out.extend_from_slice(value);
    out
}

/// One path attribute with an extended (2-octet) length field; sets the
/// Extended Length flag on the flags octet.
pub fn attr_ext(flags: u8, type_code: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + value.len());
    out.push(flags | 0x10);
    out.push(type_code);
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    out
}

/// BGP UPDATE body from withdrawn bytes, attribute bytes and NLRI bytes.
pub fn update_body(withdrawn: &[u8], attrs: &[u8], announced: &[u8]) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&(withdrawn.len() as u16).to_be_bytes());
    msg.extend_from_slice(withdrawn);
    msg.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    msg.extend_from_slice(attrs);
    msg.extend_from_slice(announced);
    msg
}

/// BGP UPDATE message wire bytes.
pub fn update_message_wire(withdrawn: &[u8], attrs: &[u8], announced: &[u8]) -> Vec<u8> {
    bgp_message_wire(
        BgpMessageType::UPDATE,
        &update_body(withdrawn, attrs, announced),
    )
}

/// Wrap one BGP message in a BGP4MP MessageAs4 MRT record.
pub fn bgp4mp_message_wire(bgp_message: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&64496u32.to_be_bytes());
    body.extend_from_slice(&64497u32.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&1u16.to_be_bytes());
    body.extend_from_slice(&[192, 0, 2, 1]);
    body.extend_from_slice(&[192, 0, 2, 2]);
    body.extend_from_slice(bgp_message);

    let header = CommonHeader {
        timestamp: 1_700_000_000,
        microsecond_timestamp: None,
        entry_type: EntryType::BGP4MP,
        entry_subtype: Bgp4MpType::MessageAs4 as u16,
        length: body.len() as u32,
    };
    let mut wire = header.encode().to_vec();
    wire.extend_from_slice(&body);
    wire
}

/// Wrap an OPEN message with the given My AS in a BGP4MP MessageAs4 record.
pub fn bgp4mp_open_wire(asn: u16) -> Vec<u8> {
    bgp4mp_message_wire(&open_message_wire(asn))
}

/// Wrap an UPDATE message in a BGP4MP MessageAs4 record.
pub fn bgp4mp_update_wire(withdrawn: &[u8], attrs: &[u8], announced: &[u8]) -> Vec<u8> {
    bgp4mp_message_wire(&update_message_wire(withdrawn, attrs, announced))
}

/// ORIGIN = IGP and AS_PATH = [64496], the mandatory attributes a valid
/// announcement carries next to an MP_REACH_NLRI attribute.
pub fn origin_as_path_attrs() -> Vec<u8> {
    vec![
        0x40, 0x01, 0x01, 0x00, // ORIGIN = IGP
        0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfb, 0xf0, // AS_PATH = [64496]
    ]
}

/// MP_REACH_NLRI (type 14) attribute bytes for the given family, next hop and
/// reserved octet (0) followed by the NLRI bytes.
pub fn mp_reach_attr(afi: u16, safi: u8, next_hop: &[u8], nlri: &[u8]) -> Vec<u8> {
    let mut value = Vec::new();
    value.extend_from_slice(&afi.to_be_bytes());
    value.push(safi);
    value.push(next_hop.len() as u8);
    value.extend_from_slice(next_hop);
    value.push(0); // reserved
    value.extend_from_slice(nlri);
    let mut attr = vec![0x80, 0x0e, value.len() as u8];
    attr.extend_from_slice(&value);
    attr
}

/// MP_UNREACH_NLRI (type 15) attribute bytes for the given family and NLRI.
pub fn mp_unreach_attr(afi: u16, safi: u8, nlri: &[u8]) -> Vec<u8> {
    let mut value = Vec::new();
    value.extend_from_slice(&afi.to_be_bytes());
    value.push(safi);
    value.extend_from_slice(nlri);
    let mut attr = vec![0x80, 0x0f, value.len() as u8];
    attr.extend_from_slice(&value);
    attr
}

/// Parse a BGP UPDATE body carrying `attrs` and no classic NLRI.
pub fn parse_update_attrs(attrs: &[u8]) -> BgpUpdateMessage {
    bgpkit_parser::parser::bgp::messages::parse_bgp_update_message(
        Bytes::from(update_body(&[], attrs, &[])),
        false,
        &AsnLength::Bits32,
    )
    .expect("UPDATE parses")
}

/// A BMP version 3 Route Monitoring frame for the deprecated RFC 7854 §8.2
/// locally-originated signature: Global Instance Peer Type, L flag set, O
/// clear, zero-filled Peer Address, Peer AS 65000.
pub fn bmp_v3_local_origin_message(msg_type: u8, peer_flags: u8, body: &[u8]) -> Bytes {
    let mut content = Vec::new();
    content.push(0); // Global Instance Peer Type
    content.push(peer_flags);
    content.extend_from_slice(&0u64.to_be_bytes()); // Peer Distinguisher
    content.extend_from_slice(&[0u8; 16]); // zero-filled Peer Address
    content.extend_from_slice(&65000u32.to_be_bytes()); // Peer AS
    content.extend_from_slice(&[192, 0, 2, 1]); // Peer BGP ID
    content.extend_from_slice(&0u32.to_be_bytes());
    content.extend_from_slice(&0u32.to_be_bytes());
    content.extend_from_slice(body);
    let length = 6 + content.len();
    let mut wire = vec![3u8];
    wire.extend_from_slice(&(length as u32).to_be_bytes());
    wire.push(msg_type);
    wire.extend_from_slice(&content);
    Bytes::from(wire)
}

/// A BMP version 3 message with a 42-octet Per-Peer Header and the given body.
///
/// `peer_type` uses the RFC 7854 §4.2 values (0 Global, 1 RD, 2 Local,
/// 3 Loc-RIB); the peer flags octet is zero (IPv4, 4-octet ASN). Loc-RIB
/// messages carry the zero-filled Peer Address RFC 9069 requires.
pub fn bmp_v3_message(msg_type: u8, peer_type: u8, body: &[u8]) -> Bytes {
    bmp_v3_message_with_flags(msg_type, peer_type, 0, body)
}

/// Like [`bmp_v3_message`] with an explicit one-octet Peer Flags field
/// (RFC 7854 §4.2: 0x40 is the L flag / post-policy and locally sourced bit).
pub fn bmp_v3_message_with_flags(
    msg_type: u8,
    peer_type: u8,
    peer_flags: u8,
    body: &[u8],
) -> Bytes {
    let mut content = Vec::new();
    content.push(peer_type);
    content.push(peer_flags); // Peer Flags (or Loc-RIB Instance Peer Flags)
    content.extend_from_slice(&0u64.to_be_bytes()); // Peer Distinguisher
    let mut peer_addr = [0u8; 16];
    if peer_type != 3 {
        peer_addr[12..16].copy_from_slice(&[192, 0, 2, 1]);
    }
    content.extend_from_slice(&peer_addr);
    content.extend_from_slice(&65000u32.to_be_bytes()); // Peer AS
    content.extend_from_slice(&[192, 0, 2, 1]); // Peer BGP ID
    content.extend_from_slice(&0u32.to_be_bytes()); // Timestamp seconds
    content.extend_from_slice(&0u32.to_be_bytes()); // Timestamp microseconds
    content.extend_from_slice(body);

    let length = 6 + content.len();
    let mut wire = vec![3u8];
    wire.extend_from_slice(&(length as u32).to_be_bytes());
    wire.push(msg_type);
    wire.extend_from_slice(&content);
    Bytes::from(wire)
}
