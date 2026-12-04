//! RFC 9552 BGP-LS NLRI wire-format regression tests.
//!
//! The four base NLRI fixtures, the repeated-address vectors, and the RFC 2545
//! next-hop pair were generated with GoBGP v3.37.0 (`LsAddrPrefix.Serialize`)
//! from independently constructed Node, Link, IPv4 Prefix, and IPv6 Prefix
//! NLRIs. The full MP_REACH/MP_UNREACH and BGP UPDATE wrappers are assembled
//! from RFC 4760 and RFC 4271 fields in this test, not by BGPKIT. See
//! `tests/fixtures/bgp_ls/README.md` for provenance and regeneration steps.
//!
//! Test categories:
//! - original defect reproducers: descriptor framing and non-placeholder NLRI
//!   encoding;
//! - correction-specific regressions: complete IPv6 next-hop pairs, repeated
//!   address descriptors, descriptor multiplicity/encoder invariants, bounded
//!   semantic validation, and empty-NLRI/End-of-RIB behavior;
//! - existing-behavior guards: unsupported/unknown NLRI types, SAFI 72,
//!   ADD-PATH fallback, malformed nesting, and serialization.
//!
//! The guards are expected to pass against the pre-correction parser as well;
//! they pin behavior that must not regress while the defect tests change.

use bgpkit_parser::error::{BgpValidationWarning, EncodingError};
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::messages::parse_bgp_message;
use bytes::Bytes;
use std::net::{IpAddr, Ipv6Addr};

const GOBGP_NODE: &str = include_str!("fixtures/bgp_ls/node.hex");
const GOBGP_LINK: &str = include_str!("fixtures/bgp_ls/link.hex");
const GOBGP_PREFIX4: &str = include_str!("fixtures/bgp_ls/prefix4.hex");
const GOBGP_PREFIX6: &str = include_str!("fixtures/bgp_ls/prefix6.hex");
const GOBGP_LINK_REPEATED4: &str = include_str!("fixtures/bgp_ls/link_repeated4.hex");
const GOBGP_LINK_REPEATED6: &str = include_str!("fixtures/bgp_ls/link_repeated6.hex");
const NEXT_HOP_PAIR: &str = include_str!("fixtures/bgp_ls/next_hop_pair.hex");

fn bytes(hex_str: &str) -> Bytes {
    Bytes::from(hex::decode(hex_str.trim()).expect("valid fixture hex"))
}

fn attribute(flags: u8, code: u8, value: &[u8]) -> Vec<u8> {
    assert!(
        value.len() <= u8::MAX as usize,
        "fixture attribute fits one-byte length"
    );
    let mut out = vec![flags, code, value.len() as u8];
    out.extend_from_slice(value);
    out
}

fn mp_reach_afi_safi(afi: Afi, safi: Safi, next_hop: &[u8], nlri: &[u8]) -> Vec<u8> {
    let mut value = Vec::new();
    value.extend_from_slice(&(afi as u16).to_be_bytes());
    value.push(safi as u8);
    value.push(next_hop.len() as u8);
    value.extend_from_slice(next_hop);
    value.push(0); // RFC 4760 reserved octet
    value.extend_from_slice(nlri);
    attribute(0x80, u8::from(AttrType::MP_REACHABLE_NLRI), &value)
}

fn mp_reach_safi(safi: Safi, next_hop: &[u8], nlri: &[u8]) -> Vec<u8> {
    mp_reach_afi_safi(Afi::LinkState, safi, next_hop, nlri)
}

fn mp_reach(next_hop: &[u8], nlri: &[u8]) -> Vec<u8> {
    mp_reach_safi(Safi::LinkState, next_hop, nlri)
}

fn mp_unreach(nlri: &[u8]) -> Vec<u8> {
    let mut value = Vec::new();
    value.extend_from_slice(&(Afi::LinkState as u16).to_be_bytes());
    value.push(Safi::LinkState as u8);
    value.extend_from_slice(nlri);
    attribute(0x80, u8::from(AttrType::MP_UNREACHABLE_NLRI), &value)
}

/// Wrap path attributes in a minimal, valid BGP UPDATE.
fn update(attrs: &[u8]) -> Bytes {
    let mut origin = attribute(0x40, u8::from(AttrType::ORIGIN), &[0]);
    let mut as_path = attribute(0x40, u8::from(AttrType::AS_PATH), &[2, 1, 0, 0, 0xfd, 0xe8]);
    let mut all = Vec::new();
    all.append(&mut origin);
    all.append(&mut as_path);
    all.extend_from_slice(attrs);

    let mut body = Vec::new();
    body.extend_from_slice(&0u16.to_be_bytes()); // withdrawn routes length
    body.extend_from_slice(&(all.len() as u16).to_be_bytes());
    body.extend_from_slice(&all);

    let mut message = Vec::new();
    message.extend_from_slice(&[0xff; 16]);
    message.extend_from_slice(&((19 + body.len()) as u16).to_be_bytes());
    message.push(u8::from(BgpMessageType::UPDATE));
    message.extend_from_slice(&body);
    Bytes::from(message)
}

fn parse_update(attrs: &[u8], add_path: bool) -> BgpUpdateMessage {
    let mut message = update(attrs);
    match parse_bgp_message(&mut message, add_path, &AsnLength::Bits32).expect("BGP UPDATE parses")
    {
        BgpMessage::Update(update) => update,
        other => panic!("expected UPDATE, got {other:?}"),
    }
}

fn reach_nlri(update: &BgpUpdateMessage) -> &Nlri {
    update
        .attributes
        .iter()
        .find_map(|value| match value {
            AttributeValue::MpReachNlri(nlri) => Some(nlri),
            _ => None,
        })
        .unwrap_or_else(|| {
            panic!(
                "MP_REACH was not typed; attributes: {:?}",
                update.attributes
            )
        })
}

fn unreach_nlri(update: &BgpUpdateMessage) -> &Nlri {
    update
        .attributes
        .iter()
        .find_map(|value| match value {
            AttributeValue::MpUnreachNlri(nlri) => Some(nlri),
            _ => None,
        })
        .unwrap_or_else(|| {
            panic!(
                "MP_UNREACH was not typed; attributes: {:?}",
                update.attributes
            )
        })
}

fn ls_nlris(nlri: &Nlri) -> &[LinkStateNlri] {
    nlri.link_state_nlris
        .as_deref()
        .expect("BGP-LS NLRI list present")
}

fn node_model() -> LinkStateNlri {
    LinkStateNlri::new_node_nlri(
        ProtocolId::Ospfv2,
        0x0102_0304_0506_0708,
        NodeDescriptor {
            autonomous_system: Some(65000),
            bgp_ls_identifier: Some(0),
            ospf_area_id: Some(1),
            igp_router_id: Some(vec![10, 0, 0, 1]),
            unknown_tlvs: Vec::new(),
        },
    )
}

fn link_model() -> LinkStateNlri {
    LinkStateNlri::new_link_nlri(
        ProtocolId::Ospfv2,
        0x1112_1314_1516_1718,
        NodeDescriptor {
            autonomous_system: Some(65000),
            bgp_ls_identifier: Some(0),
            ospf_area_id: Some(1),
            igp_router_id: Some(vec![10, 0, 0, 1]),
            unknown_tlvs: Vec::new(),
        },
        NodeDescriptor {
            autonomous_system: Some(65001),
            bgp_ls_identifier: Some(0),
            ospf_area_id: Some(2),
            igp_router_id: Some(vec![10, 0, 0, 2]),
            unknown_tlvs: Vec::new(),
        },
        LinkDescriptor {
            ipv4_interface_address: Some("10.0.0.1".parse().unwrap()),
            ipv4_neighbor_address: Some("10.0.0.2".parse().unwrap()),
            ..Default::default()
        },
    )
}

fn prefix4_model() -> LinkStateNlri {
    prefix_nlri_with(
        NlriType::Ipv4TopologyPrefix,
        "192.0.2.0/24".parse().unwrap(),
    )
}

fn prefix6_model() -> LinkStateNlri {
    LinkStateNlri::new_prefix_nlri(
        NlriType::Ipv6TopologyPrefix,
        ProtocolId::Ospfv2,
        0x3132_3334_3536_3738,
        NodeDescriptor {
            autonomous_system: Some(65000),
            bgp_ls_identifier: Some(0),
            ospf_area_id: Some(1),
            igp_router_id: Some(vec![10, 0, 0, 1]),
            unknown_tlvs: Vec::new(),
        },
        PrefixDescriptor {
            ospf_route_type: Some(1),
            ip_reachability_information: Some("2001:db8::/32".parse().unwrap()),
            ..Default::default()
        },
    )
}

fn encode_reach(nlri: Nlri) -> Bytes {
    Attribute::from(AttributeValue::MpReachNlri(nlri))
        .encode(AsnLength::Bits32)
        .expect("MP_REACH encodes")
}

fn prefix_nlri_with(nlri_type: NlriType, prefix: NetworkPrefix) -> LinkStateNlri {
    LinkStateNlri::new_prefix_nlri(
        nlri_type,
        ProtocolId::Ospfv2,
        0x2122_2324_2526_2728,
        NodeDescriptor {
            autonomous_system: Some(65000),
            bgp_ls_identifier: Some(0),
            ospf_area_id: Some(1),
            igp_router_id: Some(vec![10, 0, 0, 1]),
            unknown_tlvs: Vec::new(),
        },
        PrefixDescriptor {
            ospf_route_type: Some(1),
            ip_reachability_information: Some(prefix),
            ..Default::default()
        },
    )
}

fn tlv(type_code: u16, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + value.len());
    out.extend_from_slice(&type_code.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    out
}

fn ospf_node_descriptors(asn: u32, area: u32, router_id: &[u8]) -> Vec<u8> {
    let mut out = tlv(512, &asn.to_be_bytes());
    out.extend_from_slice(&tlv(514, &area.to_be_bytes()));
    out.extend_from_slice(&tlv(515, router_id));
    out
}

/// Assemble a Link NLRI body from wire descriptor TLVs.
fn link_wire(local: &[u8], remote: &[u8], link_descriptors: &[u8]) -> Vec<u8> {
    let mut payload = vec![3]; // OSPFv2 Protocol-ID
    payload.extend_from_slice(&0u64.to_be_bytes());
    payload.extend_from_slice(&tlv(256, local));
    payload.extend_from_slice(&tlv(257, remote));
    payload.extend_from_slice(link_descriptors);
    nlri(2, &payload)
}

/// Assemble an IPv4 or IPv6 Prefix NLRI body from wire descriptor TLVs.
fn prefix_wire(nlri_type: u16, local: &[u8], prefix_descriptors: &[u8]) -> Vec<u8> {
    let mut payload = vec![3]; // OSPFv2 Protocol-ID
    payload.extend_from_slice(&0u64.to_be_bytes());
    payload.extend_from_slice(&tlv(256, local));
    payload.extend_from_slice(prefix_descriptors);
    nlri(nlri_type, &payload)
}

fn link_nlri_with(link_descriptors: LinkDescriptor) -> LinkStateNlri {
    LinkStateNlri::new_link_nlri(
        ProtocolId::Ospfv2,
        0x1112_1314_1516_1718,
        NodeDescriptor {
            autonomous_system: Some(65000),
            bgp_ls_identifier: Some(0),
            ospf_area_id: Some(1),
            igp_router_id: Some(vec![10, 0, 0, 1]),
            unknown_tlvs: Vec::new(),
        },
        NodeDescriptor {
            autonomous_system: Some(65001),
            bgp_ls_identifier: Some(0),
            ospf_area_id: Some(2),
            igp_router_id: Some(vec![10, 0, 0, 2]),
            unknown_tlvs: Vec::new(),
        },
        link_descriptors,
    )
}

fn node_nlri_with(protocol_id: ProtocolId, router_id: Option<Vec<u8>>) -> LinkStateNlri {
    LinkStateNlri::new_node_nlri(
        protocol_id,
        0x0102_0304_0506_0708,
        NodeDescriptor {
            autonomous_system: Some(65000),
            igp_router_id: router_id,
            ..Default::default()
        },
    )
}

fn bare_update(attrs: &[u8]) -> Bytes {
    let mut body = Vec::new();
    body.extend_from_slice(&0u16.to_be_bytes()); // withdrawn routes length
    body.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    body.extend_from_slice(attrs);

    let mut message = Vec::new();
    message.extend_from_slice(&[0xff; 16]);
    message.extend_from_slice(&((19 + body.len()) as u16).to_be_bytes());
    message.push(u8::from(BgpMessageType::UPDATE));
    message.extend_from_slice(&body);
    Bytes::from(message)
}

fn parse_bare_update(attrs: &[u8]) -> BgpUpdateMessage {
    let mut message = bare_update(attrs);
    match parse_bgp_message(&mut message, false, &AsnLength::Bits32).expect("BGP UPDATE parses") {
        BgpMessage::Update(update) => update,
        other => panic!("expected UPDATE, got {other:?}"),
    }
}

/// Wrap a BGP UPDATE in an RFC 7854 version 3 BMP Route Monitoring frame.
fn bmp_route_monitoring(update_wire: &[u8]) -> Bytes {
    let mut body = vec![0u8, 0u8]; // peer type Global, 4-octet ASN flags
    body.extend_from_slice(&0u64.to_be_bytes()); // distinguisher
    body.extend_from_slice(&[0u8; 12]); // IPv4 peer address padding
    body.extend_from_slice(&[10, 0, 0, 1]); // peer address
    body.extend_from_slice(&65000u32.to_be_bytes()); // peer ASN
    body.extend_from_slice(&[10, 0, 0, 2]); // peer BGP ID
    body.extend_from_slice(&1_700_000_000u32.to_be_bytes()); // seconds
    body.extend_from_slice(&0u32.to_be_bytes()); // microseconds
    body.extend_from_slice(update_wire);

    let mut frame = vec![3u8];
    frame.extend_from_slice(&((6 + body.len()) as u32).to_be_bytes());
    frame.push(0); // Route Monitoring
    frame.extend_from_slice(&body);
    Bytes::from(frame)
}

#[test]
fn parses_independently_generated_node_nlri() {
    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &bytes(GOBGP_NODE)), false);
    let nlri = reach_nlri(&update);
    let ls = ls_nlris(nlri);

    assert_eq!(ls.len(), 1);
    assert_eq!(ls[0].nlri_type, NlriType::Node);
    assert_eq!(ls[0].protocol_id, ProtocolId::Ospfv2);
    assert_eq!(ls[0].identifier, 0x0102_0304_0506_0708);
    assert_eq!(ls[0].local_node_descriptors.autonomous_system, Some(65000));
    assert_eq!(ls[0].local_node_descriptors.bgp_ls_identifier, Some(0));
    assert_eq!(ls[0].local_node_descriptors.ospf_area_id, Some(1));
    assert_eq!(
        ls[0].local_node_descriptors.igp_router_id.as_deref(),
        Some(&[10, 0, 0, 1][..])
    );
    assert_eq!(
        nlri.next_hop,
        Some(NextHopAddress::Ipv4("10.0.0.1".parse().unwrap()))
    );
}

#[test]
fn parses_independently_generated_link_nlri() {
    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &bytes(GOBGP_LINK)), false);
    let ls = ls_nlris(reach_nlri(&update));

    assert_eq!(ls.len(), 1);
    assert_eq!(ls[0].nlri_type, NlriType::Link);
    assert_eq!(ls[0].identifier, 0x1112_1314_1516_1718);
    assert_eq!(ls[0].local_node_descriptors.autonomous_system, Some(65000));
    assert_eq!(
        ls[0]
            .remote_node_descriptors
            .as_ref()
            .and_then(|n| n.autonomous_system),
        Some(65001)
    );
    let link = ls[0].link_descriptors.as_ref().expect("link descriptors");
    assert_eq!(
        link.ipv4_interface_address,
        Some("10.0.0.1".parse().unwrap())
    );
    assert_eq!(
        link.ipv4_neighbor_address,
        Some("10.0.0.2".parse().unwrap())
    );
}

#[test]
fn parses_independently_generated_ipv4_prefix_nlri() {
    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &bytes(GOBGP_PREFIX4)), false);
    let ls = ls_nlris(reach_nlri(&update));

    assert_eq!(ls.len(), 1);
    assert_eq!(ls[0].nlri_type, NlriType::Ipv4TopologyPrefix);
    let prefix = ls[0]
        .prefix_descriptors
        .as_ref()
        .expect("prefix descriptors");
    assert_eq!(prefix.ospf_route_type, Some(1));
    assert_eq!(
        prefix
            .ip_reachability_information
            .as_ref()
            .map(|p| p.prefix),
        Some("192.0.2.0/24".parse().unwrap())
    );
}

#[test]
fn parses_independently_generated_ipv6_slash_32_prefix_nlri() {
    // The prefix length is 32, so a decoder that infers the family from the
    // prefix length alone would incorrectly produce an IPv4 prefix.
    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &bytes(GOBGP_PREFIX6)), false);
    let ls = ls_nlris(reach_nlri(&update));

    assert_eq!(ls.len(), 1);
    assert_eq!(ls[0].nlri_type, NlriType::Ipv6TopologyPrefix);
    let prefix = ls[0]
        .prefix_descriptors
        .as_ref()
        .expect("prefix descriptors");
    let advertised = prefix
        .ip_reachability_information
        .as_ref()
        .expect("IP reachability");
    assert!(matches!(advertised.prefix, ipnet::IpNet::V6(_)));
    assert_eq!(advertised.prefix, "2001:db8::/32".parse().unwrap());
}

#[test]
fn parses_multiple_nlris_in_one_mp_reach() {
    let mut nlris = bytes(GOBGP_NODE).to_vec();
    nlris.extend_from_slice(&bytes(GOBGP_LINK));
    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &nlris), false);
    let ls = ls_nlris(reach_nlri(&update));

    assert_eq!(ls.len(), 2);
    assert_eq!(ls[0].nlri_type, NlriType::Node);
    assert_eq!(ls[1].nlri_type, NlriType::Link);
}

#[test]
fn parses_ipv4_next_hop_and_round_trips_exactly() {
    let wire = update(&mp_reach(&[10, 0, 0, 1], &bytes(GOBGP_NODE)));
    let mut input = wire.clone();
    let parsed = parse_bgp_message(&mut input, false, &AsnLength::Bits32).unwrap();
    let BgpMessage::Update(update) = &parsed else {
        panic!("expected UPDATE");
    };
    let nlri = reach_nlri(update);

    assert_eq!(
        nlri.next_hop,
        Some(NextHopAddress::Ipv4("10.0.0.1".parse().unwrap()))
    );
    assert_eq!(nlri.next_hop_addr(), "10.0.0.1".parse::<IpAddr>().unwrap());
    assert_eq!(
        nlri.next_hop.expect("next hop").link_local_addr(),
        None,
        "an IPv4 next hop has no link-local half"
    );
    assert_eq!(
        parsed.encode(AsnLength::Bits32).unwrap().as_ref(),
        wire.as_ref(),
        "the UPDATE must decode and re-encode byte-for-byte"
    );
}

#[test]
fn parses_single_global_ipv6_next_hop_and_round_trips_exactly() {
    let global = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
    let wire = update(&mp_reach(&global.octets(), &bytes(GOBGP_NODE)));
    let mut input = wire.clone();
    let parsed = parse_bgp_message(&mut input, false, &AsnLength::Bits32).unwrap();
    let BgpMessage::Update(update) = &parsed else {
        panic!("expected UPDATE");
    };
    let nlri = reach_nlri(update);

    assert_eq!(
        nlri.next_hop,
        Some(NextHopAddress::Ipv6(global)),
        "a 16-octet next hop must stay a single global IPv6 address"
    );
    assert_eq!(nlri.next_hop_addr(), IpAddr::V6(global));
    assert_eq!(nlri.next_hop.expect("next hop").link_local_addr(), None);
    assert_eq!(
        parsed.encode(AsnLength::Bits32).unwrap().as_ref(),
        wire.as_ref()
    );
}

#[test]
fn parses_global_link_local_pair_and_preserves_32_octet_next_hop() {
    let global = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
    let link_local = "fe80::1".parse::<Ipv6Addr>().unwrap();
    let mut pair = global.octets().to_vec();
    pair.extend_from_slice(&link_local.octets());

    let wire = update(&mp_reach(&pair, &bytes(GOBGP_NODE)));
    let mut input = wire.clone();
    let parsed = parse_bgp_message(&mut input, false, &AsnLength::Bits32).unwrap();
    let BgpMessage::Update(update) = &parsed else {
        panic!("expected UPDATE");
    };
    let nlri = reach_nlri(update);

    assert_eq!(
        nlri.next_hop,
        Some(NextHopAddress::Ipv6LinkLocal(global, link_local)),
        "both halves of the RFC 2545 pair must survive decoding"
    );
    assert_eq!(nlri.next_hop_addr(), IpAddr::V6(global));
    assert_eq!(
        nlri.next_hop.expect("next hop").link_local_addr(),
        Some(link_local)
    );

    // The MP_REACH next-hop length is the octet after AFI/SAFI in the
    // attribute value; it must remain 32, not collapse to 16.
    let mp_reach = update
        .attributes
        .get_attr(AttrType::MP_REACHABLE_NLRI)
        .expect("MP_REACH present");
    let AttributeValue::MpReachNlri(nlri) = &mp_reach.value else {
        panic!("MP_REACH was raw-retained: {:?}", mp_reach.value);
    };
    assert_eq!(
        nlri.next_hop,
        Some(NextHopAddress::Ipv6LinkLocal(global, link_local))
    );
    assert_eq!(
        parsed.encode(AsnLength::Bits32).unwrap().as_ref(),
        wire.as_ref(),
        "the 32-octet next hop must re-encode byte-for-byte"
    );
}

#[test]
fn reversed_scope_pair_preserves_both_addresses_and_wire_order() {
    let global = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
    let link_local = "fe80::1".parse::<Ipv6Addr>().unwrap();
    // Noncanonical wire order: link-local first. It is tolerated as typed and
    // kept in wire order rather than normalized to the canonical ordering.
    let pair = [link_local.octets(), global.octets()].concat();
    let wire = update(&mp_reach(&pair, &bytes(GOBGP_NODE)));
    let mut input = wire.clone();
    let parsed = parse_bgp_message(&mut input, false, &AsnLength::Bits32).unwrap();
    let BgpMessage::Update(update) = &parsed else {
        panic!("expected UPDATE");
    };
    let nlri = reach_nlri(update);

    assert_eq!(
        nlri.next_hop,
        Some(NextHopAddress::Ipv6LinkLocal(link_local, global))
    );
    assert_eq!(
        nlri.next_hop_addr(),
        IpAddr::V6(global),
        "scope resolves the global half regardless of wire position"
    );
    assert_eq!(
        nlri.next_hop.expect("next hop").link_local_addr(),
        Some(link_local)
    );
    assert_eq!(
        parsed.encode(AsnLength::Bits32).unwrap().as_ref(),
        wire.as_ref(),
        "tolerated noncanonical input must not be rewritten"
    );
}

#[test]
#[cfg(feature = "serde")]
fn next_hop_pair_survives_serde() {
    let global = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
    let link_local = "fe80::1".parse::<Ipv6Addr>().unwrap();
    let pair = [global.octets(), link_local.octets()].concat();
    let update = parse_update(&mp_reach(&pair, &bytes(GOBGP_NODE)), false);
    let nlri = reach_nlri(&update);

    let json = serde_json::to_string(nlri).expect("NLRI serializes");
    let decoded: Nlri = serde_json::from_str(&json).expect("NLRI deserializes");
    assert_eq!(decoded, *nlri);
    assert_eq!(
        decoded.next_hop,
        Some(NextHopAddress::Ipv6LinkLocal(global, link_local))
    );
    assert_eq!(decoded.next_hop_addr(), IpAddr::V6(global));
    assert_eq!(
        decoded.next_hop.expect("next hop").link_local_addr(),
        Some(link_local)
    );
}

#[test]
fn bmp_route_monitoring_preserves_global_link_local_pair() {
    use bgpkit_parser::parser::bmp::messages::BmpMessageBody;
    use bgpkit_parser::parser::bmp::parse_bmp_msg;

    let global = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
    let link_local = "fe80::1".parse::<Ipv6Addr>().unwrap();
    let pair = [global.octets(), link_local.octets()].concat();
    let update_wire = update(&mp_reach(&pair, &bytes(GOBGP_NODE)));
    let mut bytes = bmp_route_monitoring(&update_wire);
    let bmp = parse_bmp_msg(&mut bytes).expect("BMP Route Monitoring parses");
    let BmpMessageBody::RouteMonitoring(monitoring) = bmp.message_body else {
        panic!("expected Route Monitoring");
    };
    let BgpMessage::Update(update) = monitoring.bgp_message else {
        panic!("expected UPDATE");
    };
    let nlri = reach_nlri(&update);
    assert_eq!(
        nlri.next_hop,
        Some(NextHopAddress::Ipv6LinkLocal(global, link_local))
    );
    assert_eq!(nlri.next_hop_addr(), IpAddr::V6(global));
}

#[test]
fn parses_mp_unreach_without_next_hop() {
    let update = parse_update(&mp_unreach(&bytes(GOBGP_NODE)), false);
    let nlri = unreach_nlri(&update);

    assert_eq!(nlri.next_hop, None);
    let ls = ls_nlris(nlri);
    assert_eq!(ls.len(), 1);
    assert_eq!(ls[0].nlri_type, NlriType::Node);
}

#[test]
fn encoder_round_trips_node_nlri() {
    let model = node_model();
    let expected = mp_reach(&[10, 0, 0, 1], &bytes(GOBGP_NODE));
    let nlri = Nlri::new_link_state_reachable(
        Some("10.0.0.1".parse().unwrap()),
        Safi::LinkState,
        vec![model],
    );
    assert_eq!(encode_reach(nlri).as_ref(), expected.as_slice());
}

#[test]
fn encoder_round_trips_link_nlri() {
    let model = link_model();
    let expected = mp_reach(&[10, 0, 0, 1], &bytes(GOBGP_LINK));
    let nlri = Nlri::new_link_state_reachable(
        Some("10.0.0.1".parse().unwrap()),
        Safi::LinkState,
        vec![model],
    );
    assert_eq!(encode_reach(nlri).as_ref(), expected.as_slice());
}

#[test]
fn encoder_round_trips_ipv4_prefix_nlri() {
    let model = prefix4_model();
    let expected = mp_reach(&[10, 0, 0, 1], &bytes(GOBGP_PREFIX4));
    let nlri = Nlri::new_link_state_reachable(
        Some("10.0.0.1".parse().unwrap()),
        Safi::LinkState,
        vec![model],
    );
    assert_eq!(encode_reach(nlri).as_ref(), expected.as_slice());
}

#[test]
fn encoder_round_trips_ipv6_prefix_nlri() {
    let model = prefix6_model();
    let expected = mp_reach(&[10, 0, 0, 1], &bytes(GOBGP_PREFIX6));
    let nlri = Nlri::new_link_state_reachable(
        Some("10.0.0.1".parse().unwrap()),
        Safi::LinkState,
        vec![model],
    );
    assert_eq!(encode_reach(nlri).as_ref(), expected.as_slice());
}

#[test]
fn encoder_round_trips_withdrawal() {
    let nlri = Nlri::new_link_state_unreachable(Safi::LinkState, vec![node_model()]);
    let encoded = Attribute::from(AttributeValue::MpUnreachNlri(nlri))
        .encode(AsnLength::Bits32)
        .expect("MP_UNREACH encodes");
    assert_eq!(encoded.as_ref(), mp_unreach(&bytes(GOBGP_NODE)).as_slice());
}

#[test]
fn encoder_round_trips_ipv6_next_hops() {
    let global = "2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap();
    let link_local = "fe80::1".parse::<std::net::Ipv6Addr>().unwrap();

    let mut nlri = Nlri::new_link_state_reachable(
        Some(std::net::IpAddr::V6(global)),
        Safi::LinkState,
        vec![node_model()],
    );
    let encoded = Attribute::from(AttributeValue::MpReachNlri(nlri.clone()))
        .encode(AsnLength::Bits32)
        .expect("IPv6 next-hop MP_REACH encodes");
    assert_eq!(
        encoded.as_ref(),
        mp_reach(&global.octets(), &bytes(GOBGP_NODE)).as_slice()
    );

    nlri.next_hop = Some(NextHopAddress::Ipv6LinkLocal(global, link_local));
    let mut pair = global.octets().to_vec();
    pair.extend_from_slice(&link_local.octets());
    let encoded = Attribute::from(AttributeValue::MpReachNlri(nlri))
        .encode(AsnLength::Bits32)
        .expect("global+link-local next-hop MP_REACH encodes");
    assert_eq!(
        encoded.as_ref(),
        mp_reach(&pair, &bytes(GOBGP_NODE)).as_slice()
    );
}

#[test]
fn encoder_round_trips_multiple_nlris() {
    let mut nlris = bytes(GOBGP_NODE).to_vec();
    nlris.extend_from_slice(&bytes(GOBGP_LINK));
    let nlri = Nlri::new_link_state_reachable(
        Some("10.0.0.1".parse().unwrap()),
        Safi::LinkState,
        vec![node_model(), link_model()],
    );
    let encoded = Attribute::from(AttributeValue::MpReachNlri(nlri))
        .encode(AsnLength::Bits32)
        .expect("multiple NLRI MP_REACH encodes");
    assert_eq!(
        encoded.as_ref(),
        mp_reach(&[10, 0, 0, 1], &nlris).as_slice()
    );
}

#[test]
fn unsupported_nlri_type_is_raw_retained() {
    // NLRI type 8 is not part of the base RFC 9552 set. The whole MP_REACH
    // must be retained raw rather than normalized into a typed object.
    let unknown = [0x00, 0x08, 0x00, 0x09, 0x03, 0, 0, 0, 0, 0, 0, 0, 0];
    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &unknown), false);
    let attr = update
        .attributes
        .get_attr(AttrType::MP_REACHABLE_NLRI)
        .expect("MP_REACH present");
    assert!(
        matches!(attr.value, AttributeValue::Raw(_)),
        "unknown NLRI type must not become a typed BGP-LS NLRI: {:?}",
        attr.value
    );
}

#[test]
fn safi_72_is_not_accepted_as_safi_71() {
    let update = parse_update(
        &mp_reach_safi(Safi::LinkStateVpn, &[10, 0, 0, 1], &bytes(GOBGP_NODE)),
        false,
    );
    let attr = update
        .attributes
        .get_attr(AttrType::MP_REACHABLE_NLRI)
        .expect("MP_REACH present");
    assert!(
        matches!(attr.value, AttributeValue::Raw(_)),
        "SAFI 72 must be raw-retained until RD handling exists: {:?}",
        attr.value
    );
}

fn assert_mp_raw(update: &BgpUpdateMessage, ty: AttrType) {
    let value = update
        .attributes
        .iter()
        .find(|value| value.attr_type() == ty)
        .unwrap_or_else(|| panic!("{ty:?} present"));
    assert!(
        matches!(value, AttributeValue::Raw(_)),
        "{ty:?} must be raw-retained, got {value:?}"
    );
    assert!(
        !update.attributes.validation_warnings().is_empty(),
        "raw fallback should carry an RFC 7606-style diagnostic"
    );
}

fn nlri(type_code: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&type_code.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn node_payload_with_local_descriptors(descriptor_value: &[u8]) -> Vec<u8> {
    let mut payload = vec![3]; // OSPFv2
    payload.extend_from_slice(&0u64.to_be_bytes());
    payload.extend_from_slice(&256u16.to_be_bytes());
    payload.extend_from_slice(&(descriptor_value.len() as u16).to_be_bytes());
    payload.extend_from_slice(descriptor_value);
    payload
}

#[test]
fn wrong_local_node_descriptor_container_type_is_raw_retained() {
    let mut nlri = bytes(GOBGP_NODE).to_vec();
    // The Local Node Descriptors TLV type starts after Type+Length+Protocol-ID+Identifier.
    nlri[13..15].copy_from_slice(&257u16.to_be_bytes());
    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &nlri), false);
    assert_mp_raw(&update, AttrType::MP_REACHABLE_NLRI);
}

#[test]
fn missing_local_node_descriptor_is_raw_retained() {
    let nlri = nlri(1, &[3, 0, 0, 0, 0, 0, 0, 0, 0]);
    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &nlri), false);
    assert_mp_raw(&update, AttrType::MP_REACHABLE_NLRI);
}

#[test]
fn duplicate_node_descriptor_subtlv_is_raw_retained() {
    let mut descriptor = Vec::new();
    for _ in 0..2 {
        descriptor.extend_from_slice(&512u16.to_be_bytes()); // Autonomous System
        descriptor.extend_from_slice(&4u16.to_be_bytes());
        descriptor.extend_from_slice(&65000u32.to_be_bytes());
    }
    let nlri = nlri(1, &node_payload_with_local_descriptors(&descriptor));
    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &nlri), false);
    assert_mp_raw(&update, AttrType::MP_REACHABLE_NLRI);
}

#[test]
fn prefix_trailing_bits_are_raw_retained() {
    let mut nlri = bytes(GOBGP_PREFIX4).to_vec();
    // Replace the /24 IP Reachability TLV with a /25 whose final octet has
    // non-zero bits after the prefix length.
    assert_eq!(&nlri[nlri.len() - 8..nlri.len() - 6], &[0x01, 0x09]);
    nlri.truncate(nlri.len() - 8);
    nlri.extend_from_slice(&[0x01, 0x09, 0x00, 0x05, 25, 192, 0, 2, 0x01]);
    let payload_len = (nlri.len() - 4) as u16;
    nlri[2..4].copy_from_slice(&payload_len.to_be_bytes());
    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &nlri), false);
    assert_mp_raw(&update, AttrType::MP_REACHABLE_NLRI);
}

#[test]
fn prefix_reachability_length_mismatch_is_raw_retained() {
    let mut nlri = bytes(GOBGP_PREFIX4).to_vec();
    assert_eq!(&nlri[nlri.len() - 8..nlri.len() - 6], &[0x01, 0x09]);
    nlri.truncate(nlri.len() - 8);
    // /24 needs three prefix octets; this TLV carries four.
    nlri.extend_from_slice(&[0x01, 0x09, 0x00, 0x05, 24, 192, 0, 2, 0]);
    let payload_len = (nlri.len() - 4) as u16;
    nlri[2..4].copy_from_slice(&payload_len.to_be_bytes());
    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &nlri), false);
    assert_mp_raw(&update, AttrType::MP_REACHABLE_NLRI);
}

#[test]
fn missing_ip_reachability_is_raw_retained() {
    let mut nlri = bytes(GOBGP_PREFIX4).to_vec();
    // Drop the final IP Reachability TLV (type 265, length 4, 4 value bytes).
    nlri.truncate(nlri.len() - 8);
    let payload_len = (nlri.len() - 4) as u16;
    nlri[2..4].copy_from_slice(&payload_len.to_be_bytes());
    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &nlri), false);
    assert_mp_raw(&update, AttrType::MP_REACHABLE_NLRI);
}

#[test]
fn truncated_nlri_is_raw_retained() {
    let mut nlri = bytes(GOBGP_NODE).to_vec();
    nlri.pop();
    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &nlri), false);
    assert_mp_raw(&update, AttrType::MP_REACHABLE_NLRI);
}

#[test]
fn malformed_second_nlri_is_raw_retained() {
    let mut nlri = bytes(GOBGP_NODE).to_vec();
    nlri.extend_from_slice(&[0, 0]); // fewer than a type/length header
    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &nlri), false);
    assert_mp_raw(&update, AttrType::MP_REACHABLE_NLRI);
}

#[test]
fn mp_reach_without_next_hop_is_raw_retained() {
    let update = parse_update(&mp_reach(&[], &bytes(GOBGP_NODE)), false);
    assert_mp_raw(&update, AttrType::MP_REACHABLE_NLRI);
}

#[test]
fn multi_topology_id_with_multiple_values_is_raw_retained() {
    // RFC 9552 §5.2.2.1 allows only a single MT-ID TLV carrying one MT-ID in
    // a Link Descriptor; multiple IDs require multiple NLRIs.
    let mut nlri = bytes(GOBGP_LINK).to_vec();
    nlri.extend_from_slice(&263u16.to_be_bytes()); // Multi-Topology ID
    nlri.extend_from_slice(&4u16.to_be_bytes()); // two MT-IDs
    nlri.extend_from_slice(&[0, 1, 0, 2]);
    let payload_len = (nlri.len() - 4) as u16;
    nlri[2..4].copy_from_slice(&payload_len.to_be_bytes());

    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &nlri), false);
    assert_mp_raw(&update, AttrType::MP_REACHABLE_NLRI);
}

#[test]
fn unknown_node_descriptor_subtlv_is_preserved() {
    let mut descriptor = Vec::new();
    descriptor.extend_from_slice(&512u16.to_be_bytes()); // Autonomous System
    descriptor.extend_from_slice(&4u16.to_be_bytes());
    descriptor.extend_from_slice(&65000u32.to_be_bytes());
    descriptor.extend_from_slice(&999u16.to_be_bytes()); // unknown sub-TLV
    descriptor.extend_from_slice(&2u16.to_be_bytes());
    descriptor.extend_from_slice(&[0xab, 0xcd]);

    let nlri = nlri(1, &node_payload_with_local_descriptors(&descriptor));
    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &nlri), false);
    let ls = ls_nlris(reach_nlri(&update));
    assert!(ls[0]
        .local_node_descriptors
        .unknown_tlvs
        .iter()
        .any(|tlv| tlv.tlv_type == 999 && tlv.value == vec![0xab, 0xcd]));
}

#[test]
fn unknown_protocol_id_is_raw_retained() {
    let mut nlri = bytes(GOBGP_NODE).to_vec();
    nlri[4] = 99; // Protocol-ID
    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &nlri), false);
    assert_mp_raw(&update, AttrType::MP_REACHABLE_NLRI);
}

#[test]
fn unsupported_known_nlri_types_are_raw_retained() {
    for type_code in [5u16, 6, 7] {
        let mut nlri = bytes(GOBGP_NODE).to_vec();
        nlri[0..2].copy_from_slice(&type_code.to_be_bytes());
        let update = parse_update(&mp_reach(&[10, 0, 0, 1], &nlri), false);
        assert_mp_raw(&update, AttrType::MP_REACHABLE_NLRI);
    }
}

#[test]
fn private_use_nlri_type_is_raw_retained() {
    let mut nlri = bytes(GOBGP_NODE).to_vec();
    nlri[0..2].copy_from_slice(&65000u16.to_be_bytes());
    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &nlri), false);
    assert_mp_raw(&update, AttrType::MP_REACHABLE_NLRI);
}

#[test]
fn legacy_length_only_node_layout_is_raw_retained() {
    // The pre-fix parser accepted a Node Descriptor that started with the
    // length instead of the mandatory TLV type 256. It must not parse now.
    let mut payload = vec![3];
    payload.extend_from_slice(&0u64.to_be_bytes());
    let mut descriptor = Vec::new();
    descriptor.extend_from_slice(&512u16.to_be_bytes());
    descriptor.extend_from_slice(&4u16.to_be_bytes());
    descriptor.extend_from_slice(&65000u32.to_be_bytes());
    payload.extend_from_slice(&(descriptor.len() as u16).to_be_bytes());
    payload.extend_from_slice(&descriptor);
    let nlri = nlri(1, &payload);
    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &nlri), false);
    assert_mp_raw(&update, AttrType::MP_REACHABLE_NLRI);
}

#[test]
fn missing_remote_node_descriptor_is_raw_retained() {
    let mut nlri = bytes(GOBGP_LINK).to_vec();
    // Keep Type+Length+Protocol-ID+Identifier+Local Node Descriptors only.
    nlri.truncate(4 + 9 + 4 + 32);
    let payload_len = (nlri.len() - 4) as u16;
    nlri[2..4].copy_from_slice(&payload_len.to_be_bytes());
    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &nlri), false);
    assert_mp_raw(&update, AttrType::MP_REACHABLE_NLRI);
}

#[test]
fn truncated_nested_subtlv_is_raw_retained() {
    let mut descriptor = Vec::new();
    descriptor.extend_from_slice(&512u16.to_be_bytes());
    descriptor.extend_from_slice(&8u16.to_be_bytes()); // claims 8, only 4 follow
    descriptor.extend_from_slice(&65000u32.to_be_bytes());
    let mut payload = vec![3];
    payload.extend_from_slice(&0u64.to_be_bytes());
    payload.extend_from_slice(&256u16.to_be_bytes());
    payload.extend_from_slice(&(descriptor.len() as u16).to_be_bytes());
    payload.extend_from_slice(&descriptor);
    let nlri = nlri(1, &payload);
    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &nlri), false);
    assert_mp_raw(&update, AttrType::MP_REACHABLE_NLRI);
}

#[test]
fn empty_node_descriptor_is_raw_retained() {
    let mut payload = vec![3];
    payload.extend_from_slice(&0u64.to_be_bytes());
    payload.extend_from_slice(&256u16.to_be_bytes());
    payload.extend_from_slice(&0u16.to_be_bytes());
    let nlri = nlri(1, &payload);
    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &nlri), false);
    assert_mp_raw(&update, AttrType::MP_REACHABLE_NLRI);
}

#[test]
fn add_path_link_state_is_not_misread_as_nlri() {
    // With ADD-PATH, a 4-octet path identifier precedes each NLRI. The model
    // has no path-id field for BGP-LS, so the attribute must stay raw.
    let mut add_path_nlri = vec![0, 0, 0, 1];
    add_path_nlri.extend_from_slice(&bytes(GOBGP_NODE));
    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &add_path_nlri), true);
    let attr = update
        .attributes
        .get_attr(AttrType::MP_REACHABLE_NLRI)
        .expect("MP_REACH present");
    assert!(
        matches!(attr.value, AttributeValue::Raw(_)),
        "ADD-PATH BGP-LS must be raw-retained, not decoded as a normal NLRI: {:?}",
        attr.value
    );
}

fn encode_error(value: AttributeValue) -> EncodingError {
    Attribute::from(value)
        .encode(AsnLength::Bits32)
        .expect_err("encoding should reject this BGP-LS NLRI")
}

#[test]
fn encoder_requires_a_bgp_ls_next_hop() {
    let nlri = Nlri::new_link_state_reachable(None, Safi::LinkState, vec![node_model()]);
    let err = encode_error(AttributeValue::MpReachNlri(nlri));
    assert!(
        matches!(err, EncodingError::Unencodable { field, .. } if field == "BGP-LS NLRI next hop"),
        "{err:?}"
    );
}

#[test]
fn encoder_rejects_a_withdrawal_next_hop() {
    let mut nlri = Nlri::new_link_state_unreachable(Safi::LinkState, vec![node_model()]);
    nlri.next_hop = Some(NextHopAddress::Ipv4("10.0.0.1".parse().unwrap()));
    let err = encode_error(AttributeValue::MpUnreachNlri(nlri));
    assert!(
        matches!(err, EncodingError::Unencodable { field, .. } if field == "BGP-LS NLRI next hop"),
        "{err:?}"
    );
}

#[test]
fn encoder_rejects_unmodeled_nlri_types() {
    let mut model = node_model();
    model.nlri_type = NlriType::SrPolicyCandidatePath;
    let nlri = Nlri::new_link_state_reachable(
        Some("10.0.0.1".parse().unwrap()),
        Safi::LinkState,
        vec![model],
    );
    let err = encode_error(AttributeValue::MpReachNlri(nlri));
    assert!(
        matches!(err, EncodingError::Unencodable { field, .. } if field == "BGP-LS NLRI type"),
        "{err:?}"
    );
}

#[test]
fn encoder_rejects_prefix_family_mismatch() {
    let mut model = prefix4_model();
    model.nlri_type = NlriType::Ipv6TopologyPrefix;
    let nlri = Nlri::new_link_state_reachable(
        Some("10.0.0.1".parse().unwrap()),
        Safi::LinkState,
        vec![model],
    );
    let err = encode_error(AttributeValue::MpReachNlri(nlri));
    assert!(
        matches!(err, EncodingError::Unencodable { field, .. } if field == "BGP-LS IP Reachability"),
        "{err:?}"
    );
}

#[test]
fn encoder_rejects_non_zero_trailing_bits_in_ip_reachability() {
    // RFC 9552 §5.2.3.2: the IP Prefix field is padded to an octet boundary
    // and "any trailing bits MUST be set to 0". A directly constructed typed
    // prefix can carry host bits set, so the encoder must reject what its own
    // decoder raw-retains instead of emitting nonconforming wire bytes.
    let cases = [
        (NlriType::Ipv4TopologyPrefix, "192.0.2.129/25"),
        (NlriType::Ipv4TopologyPrefix, "192.0.2.1/1"),
        (NlriType::Ipv4TopologyPrefix, "10.1.0.0/15"),
        (NlriType::Ipv4TopologyPrefix, "10.0.0.17/28"),
        (NlriType::Ipv6TopologyPrefix, "2001:db8:8100::/33"),
        (NlriType::Ipv6TopologyPrefix, "2001:db8:1::/25"),
        (NlriType::Ipv6TopologyPrefix, "2001:db8::3/126"),
    ];
    for (nlri_type, prefix) in cases {
        let model = prefix_nlri_with(nlri_type, prefix.parse().expect("valid prefix"));
        let nlri = Nlri::new_link_state_reachable(
            Some("10.0.0.1".parse().unwrap()),
            Safi::LinkState,
            vec![model],
        );
        let err = encode_error(AttributeValue::MpReachNlri(nlri));
        assert!(
            matches!(
                &err,
                EncodingError::Unencodable { field, reason }
                    if *field == "BGP-LS IP Reachability"
                        && reason.contains("non-zero trailing bits")
            ),
            "{prefix}: {err:?}"
        );
    }
}

#[test]
fn encoder_round_trips_canonical_non_octet_aligned_prefixes() {
    // Canonical prefixes, including prefix-length boundaries, keep the bits in
    // the last serialized octet clear and must encode, decode, and re-encode
    // unchanged.
    let cases = [
        (NlriType::Ipv4TopologyPrefix, "0.0.0.0/0"),
        (NlriType::Ipv4TopologyPrefix, "128.0.0.0/1"),
        (NlriType::Ipv4TopologyPrefix, "192.0.2.128/25"),
        (NlriType::Ipv4TopologyPrefix, "192.0.2.2/31"),
        (NlriType::Ipv4TopologyPrefix, "192.0.2.129/32"),
        (NlriType::Ipv6TopologyPrefix, "::/0"),
        (NlriType::Ipv6TopologyPrefix, "2001:db8:8000::/33"),
        (NlriType::Ipv6TopologyPrefix, "2001:db8::2/127"),
        (NlriType::Ipv6TopologyPrefix, "2001:db8::1/128"),
    ];
    for (nlri_type, prefix) in cases {
        let model = prefix_nlri_with(nlri_type, prefix.parse().expect("valid prefix"));
        let nlri = Nlri::new_link_state_reachable(
            Some("10.0.0.1".parse().unwrap()),
            Safi::LinkState,
            vec![model.clone()],
        );
        let wire = update(&encode_reach(nlri));
        let mut input = wire.clone();
        let parsed = parse_bgp_message(&mut input, false, &AsnLength::Bits32).unwrap();
        let BgpMessage::Update(update) = &parsed else {
            panic!("expected UPDATE");
        };
        assert_eq!(
            reach_nlri(update).link_state_nlris.as_deref(),
            Some(&[model][..]),
            "{prefix} must decode back to the same typed NLRI"
        );
        assert_eq!(
            parsed.encode(AsnLength::Bits32).unwrap().as_ref(),
            wire.as_ref(),
            "{prefix} must re-encode byte-for-byte"
        );
    }
}

#[test]
fn encoder_ignores_host_bits_outside_the_serialized_prefix_octets() {
    // A /24 IPv4 prefix emits three octets and a /32 IPv6 prefix emits four.
    // Host bits beyond those octets are outside the IP Prefix field, so
    // RFC 9552 §5.2.3.2 does not constrain them; the encoder accepts them and
    // decoding yields the canonical network address.
    let cases = [
        (
            NlriType::Ipv4TopologyPrefix,
            "192.0.2.129/24",
            "192.0.2.0/24",
        ),
        (
            NlriType::Ipv6TopologyPrefix,
            "2001:db8::1/32",
            "2001:db8::/32",
        ),
    ];
    for (nlri_type, prefix, canonical) in cases {
        let model = prefix_nlri_with(nlri_type, prefix.parse().unwrap());
        let nlri = Nlri::new_link_state_reachable(
            Some("10.0.0.1".parse().unwrap()),
            Safi::LinkState,
            vec![model],
        );
        let mut input = update(&encode_reach(nlri));
        let parsed = parse_bgp_message(&mut input, false, &AsnLength::Bits32).unwrap();
        let BgpMessage::Update(update) = &parsed else {
            panic!("expected UPDATE");
        };
        assert_eq!(
            reach_nlri(update).link_state_nlris.as_deref().unwrap()[0]
                .prefix_descriptors
                .as_ref()
                .unwrap()
                .ip_reachability_information,
            Some(canonical.parse().unwrap()),
            "{prefix} must decode as its canonical network"
        );
    }
}

#[test]
fn encoder_writes_independent_wire_vectors_for_non_octet_aligned_prefixes() {
    // Expected IP Reachability TLV values (type 265), independent of the
    // decoder and of the encoder's own output used by the round-trip test.
    let cases = [
        (
            NlriType::Ipv4TopologyPrefix,
            "128.0.0.0/1",
            &[0x01, 0x80][..],
        ),
        (
            NlriType::Ipv6TopologyPrefix,
            "2001:db8:8000::/33",
            &[0x21, 0x20, 0x01, 0x0d, 0xb8, 0x80][..],
        ),
    ];
    for (nlri_type, prefix, value) in cases {
        let model = prefix_nlri_with(nlri_type, prefix.parse().unwrap());
        let nlri = Nlri::new_link_state_reachable(
            Some("10.0.0.1".parse().unwrap()),
            Safi::LinkState,
            vec![model],
        );
        let encoded = encode_reach(nlri);
        let mut expected_tlv = vec![0x01, 0x09, 0x00, value.len() as u8];
        expected_tlv.extend_from_slice(value);
        assert!(
            encoded
                .windows(expected_tlv.len())
                .any(|window| window == expected_tlv.as_slice()),
            "{prefix}: {encoded:02x?}"
        );
    }
}

#[test]
fn encoder_rejects_missing_ip_reachability() {
    let mut model = prefix4_model();
    model
        .prefix_descriptors
        .as_mut()
        .expect("prefix descriptors")
        .ip_reachability_information = None;
    let nlri = Nlri::new_link_state_reachable(
        Some("10.0.0.1".parse().unwrap()),
        Safi::LinkState,
        vec![model],
    );
    let err = encode_error(AttributeValue::MpReachNlri(nlri));
    assert!(
        matches!(err, EncodingError::Unencodable { field, .. } if field == "BGP-LS Prefix NLRI"),
        "{err:?}"
    );
}

#[test]
fn encoder_round_trips_empty_reachable_nlri() {
    let nlri = Nlri::new_link_state_reachable(
        Some("10.0.0.1".parse().unwrap()),
        Safi::LinkState,
        Vec::new(),
    );
    let encoded = Attribute::from(AttributeValue::MpReachNlri(nlri.clone()))
        .encode(AsnLength::Bits32)
        .expect("an empty BGP-LS MP_REACH round-trips");
    assert_eq!(
        encoded.as_ref(),
        mp_reach(&[10, 0, 0, 1], &[]).as_slice(),
        "an empty MP_REACH is written back as the same wire object"
    );

    let mut input = update(&encoded);
    let parsed = parse_bgp_message(&mut input, false, &AsnLength::Bits32).unwrap();
    let BgpMessage::Update(update) = &parsed else {
        panic!("expected UPDATE");
    };
    let parsed_nlri = reach_nlri(update);
    assert_eq!(parsed_nlri, &nlri);
    assert_eq!(
        parsed_nlri.link_state_nlris.as_deref(),
        Some(&[][..]),
        "an empty reachable list is retained, not dropped"
    );
    assert!(!update.is_end_of_rib(), "empty MP_REACH is not End-of-RIB");
}

#[test]
fn encoder_rejects_mixed_nlri_fields() {
    let mut nlri = Nlri::new_link_state_reachable(
        Some("10.0.0.1".parse().unwrap()),
        Safi::LinkState,
        vec![node_model()],
    );
    nlri.prefixes.push("192.0.2.0/24".parse().unwrap());
    let err = encode_error(AttributeValue::MpReachNlri(nlri));
    assert!(
        matches!(err, EncodingError::Unencodable { field, .. } if field == "BGP-LS MP NLRI"),
        "{err:?}"
    );
}

#[test]
fn encoder_rejects_empty_node_descriptor() {
    let mut model = node_model();
    model.local_node_descriptors = NodeDescriptor::default();
    let nlri = Nlri::new_link_state_reachable(
        Some("10.0.0.1".parse().unwrap()),
        Safi::LinkState,
        vec![model],
    );
    let err = encode_error(AttributeValue::MpReachNlri(nlri));
    assert!(
        matches!(err, EncodingError::Unencodable { field, .. } if field == "BGP-LS Node Descriptor"),
        "{err:?}"
    );
}

#[test]
fn record_level_bgp4mp_and_text_render_preserve_bgp_ls_nlri() {
    use bgpkit_parser::parse_mrt_record;
    use bgpkit_parser::render::text::format_record;
    use std::io::Cursor;

    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &bytes(GOBGP_NODE)), false);
    let record = MrtRecord {
        common_header: CommonHeader {
            timestamp: 1_700_000_000,
            microsecond_timestamp: None,
            entry_type: EntryType::BGP4MP,
            entry_subtype: Bgp4MpType::MessageAs4 as u16,
            length: 0,
        },
        message: MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(Bgp4MpMessage {
            msg_type: Bgp4MpType::MessageAs4,
            peer_asn: Asn::new_32bit(65000),
            local_asn: Asn::new_32bit(65001),
            interface_index: 0,
            peer_ip: "10.0.0.1".parse().unwrap(),
            local_ip: "10.0.0.2".parse().unwrap(),
            bgp_message: BgpMessage::Update(update),
        })),
    };
    let encoded = record.encode().expect("MRT record encodes");
    let parsed = parse_mrt_record(&mut Cursor::new(encoded)).expect("MRT record parses");
    let text = format_record(&parsed);
    assert!(
        text.contains("LINK_STATE_NLRI: 1 entries (BGP-LS)"),
        "text output did not expose the decoded BGP-LS NLRI:\n{text}"
    );

    let MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(message)) = parsed.message else {
        panic!("expected a BGP4MP message record");
    };
    let BgpMessage::Update(update) = message.bgp_message else {
        panic!("expected a BGP UPDATE");
    };
    assert_eq!(ls_nlris(reach_nlri(&update)).len(), 1);
}

// ---------------------------------------------------------------------------
// Repeated interface/neighbor address descriptors (RFC 5305, RFC 6119)
// ---------------------------------------------------------------------------

#[test]
fn repeated_ipv4_address_descriptors_are_preserved_and_round_trip() {
    let local = ospf_node_descriptors(65000, 1, &[10, 0, 0, 1]);
    let remote = ospf_node_descriptors(65001, 2, &[10, 0, 0, 2]);
    let mut descriptors = tlv(259, &[10, 0, 0, 1]);
    descriptors.extend_from_slice(&tlv(259, &[10, 0, 0, 2]));
    descriptors.extend_from_slice(&tlv(260, &[10, 0, 0, 3]));
    descriptors.extend_from_slice(&tlv(260, &[10, 0, 0, 4]));

    let wire = update(&mp_reach(
        &[10, 0, 0, 1],
        &link_wire(&local, &remote, &descriptors),
    ));
    let mut input = wire.clone();
    let parsed = parse_bgp_message(&mut input, false, &AsnLength::Bits32).unwrap();
    let BgpMessage::Update(update) = &parsed else {
        panic!("expected UPDATE");
    };
    let nlri = reach_nlri(update);
    let link = nlri.link_state_nlris.as_ref().expect("BGP-LS NLRI")[0]
        .link_descriptors
        .as_ref()
        .expect("link descriptors");

    assert_eq!(
        link.ipv4_interface_address,
        Some("10.0.0.1".parse().unwrap())
    );
    assert_eq!(
        link.ipv4_neighbor_address,
        Some("10.0.0.3".parse().unwrap())
    );
    assert_eq!(
        link.unknown_tlvs,
        vec![
            Tlv::new(259, vec![10, 0, 0, 2]),
            Tlv::new(260, vec![10, 0, 0, 4]),
        ],
        "additional address instances are retained under their original type"
    );
    assert_eq!(
        parsed.encode(AsnLength::Bits32).unwrap().as_ref(),
        wire.as_ref(),
        "canonical repeated addresses must round-trip byte-for-byte"
    );

    let mut encoded = parsed.encode(AsnLength::Bits32).unwrap();
    let reparsed = parse_bgp_message(&mut encoded, false, &AsnLength::Bits32).unwrap();
    let BgpMessage::Update(reparsed) = &reparsed else {
        panic!("expected UPDATE");
    };
    assert_eq!(reach_nlri(reparsed), nlri);
}

#[test]
fn repeated_ipv6_address_descriptors_are_preserved_and_round_trip() {
    let local = ospf_node_descriptors(65000, 1, &[10, 0, 0, 1]);
    let remote = ospf_node_descriptors(65001, 2, &[10, 0, 0, 2]);
    let first = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
    let second = "2001:db8::2".parse::<Ipv6Addr>().unwrap();
    let third = "2001:db8::3".parse::<Ipv6Addr>().unwrap();
    let fourth = "2001:db8::4".parse::<Ipv6Addr>().unwrap();
    let mut descriptors = tlv(261, &first.octets());
    descriptors.extend_from_slice(&tlv(261, &second.octets()));
    descriptors.extend_from_slice(&tlv(262, &third.octets()));
    descriptors.extend_from_slice(&tlv(262, &fourth.octets()));

    let wire = update(&mp_reach(
        &[10, 0, 0, 1],
        &link_wire(&local, &remote, &descriptors),
    ));
    let mut input = wire.clone();
    let parsed = parse_bgp_message(&mut input, false, &AsnLength::Bits32).unwrap();
    let BgpMessage::Update(update) = &parsed else {
        panic!("expected UPDATE");
    };
    let nlri = reach_nlri(update);
    let link = nlri.link_state_nlris.as_ref().expect("BGP-LS NLRI")[0]
        .link_descriptors
        .as_ref()
        .expect("link descriptors");

    assert_eq!(link.ipv6_interface_address, Some(first));
    assert_eq!(link.ipv6_neighbor_address, Some(third));
    assert_eq!(
        link.unknown_tlvs,
        vec![
            Tlv::new(261, second.octets().to_vec()),
            Tlv::new(262, fourth.octets().to_vec()),
        ]
    );
    assert_eq!(
        parsed.encode(AsnLength::Bits32).unwrap().as_ref(),
        wire.as_ref()
    );
}

#[test]
fn noncanonical_repeated_address_order_is_canonicalized_without_loss() {
    let local = ospf_node_descriptors(65000, 1, &[10, 0, 0, 1]);
    let remote = ospf_node_descriptors(65001, 2, &[10, 0, 0, 2]);
    let mut descriptors = tlv(259, &[10, 0, 0, 2]);
    descriptors.extend_from_slice(&tlv(259, &[10, 0, 0, 1]));

    let original = update(&mp_reach(
        &[10, 0, 0, 1],
        &link_wire(&local, &remote, &descriptors),
    ));
    let mut input = original.clone();
    let parsed = parse_bgp_message(&mut input, false, &AsnLength::Bits32).unwrap();
    let BgpMessage::Update(update) = &parsed else {
        panic!("expected UPDATE");
    };
    let nlri = reach_nlri(update);
    let link = nlri.link_state_nlris.as_ref().expect("BGP-LS NLRI")[0]
        .link_descriptors
        .as_ref()
        .expect("link descriptors");
    assert_eq!(
        link.ipv4_interface_address,
        Some("10.0.0.2".parse().unwrap()),
        "the first instance in wire order is the typed value"
    );
    assert_eq!(link.unknown_tlvs, vec![Tlv::new(259, vec![10, 0, 0, 1])]);

    let encoded = parsed.encode(AsnLength::Bits32).unwrap();
    assert_ne!(
        encoded.as_ref(),
        original.as_ref(),
        "noncanonical input is normalized, not claimed as byte-identical"
    );
    let mut reparsed_input = encoded.clone();
    let reparsed = parse_bgp_message(&mut reparsed_input, false, &AsnLength::Bits32).unwrap();
    let BgpMessage::Update(reparsed_update) = &reparsed else {
        panic!("expected UPDATE");
    };
    let reparsed_link = reach_nlri(reparsed_update)
        .link_state_nlris
        .as_ref()
        .expect("BGP-LS NLRI")[0]
        .link_descriptors
        .as_ref()
        .expect("link descriptors");
    assert_eq!(
        reparsed_link.ipv4_interface_address,
        Some("10.0.0.1".parse().unwrap()),
        "canonical ordering puts the lowest address first"
    );
    assert_eq!(
        reparsed_link.unknown_tlvs,
        vec![Tlv::new(259, vec![10, 0, 0, 2])]
    );
    assert_eq!(
        BgpMessage::Update(reparsed_update.clone())
            .encode(AsnLength::Bits32)
            .unwrap(),
        encoded,
        "encoding the canonical form is idempotent"
    );
}

#[test]
fn malformed_additional_address_descriptor_is_raw_retained() {
    let local = ospf_node_descriptors(65000, 1, &[10, 0, 0, 1]);
    let remote = ospf_node_descriptors(65001, 2, &[10, 0, 0, 2]);
    let mut descriptors = tlv(259, &[10, 0, 0, 1]);
    descriptors.extend_from_slice(&tlv(259, &[10, 0, 0])); // wrong length
    let update = parse_update(
        &mp_reach(&[10, 0, 0, 1], &link_wire(&local, &remote, &descriptors)),
        false,
    );
    assert_mp_raw(&update, AttrType::MP_REACHABLE_NLRI);
}

#[test]
fn link_local_address_descriptor_is_raw_retained() {
    let local = ospf_node_descriptors(65000, 1, &[10, 0, 0, 1]);
    let remote = ospf_node_descriptors(65001, 2, &[10, 0, 0, 2]);
    let descriptors = tlv(259, &[169, 254, 1, 1]); // IPv4 link-local
    let update = parse_update(
        &mp_reach(&[10, 0, 0, 1], &link_wire(&local, &remote, &descriptors)),
        false,
    );
    assert_mp_raw(&update, AttrType::MP_REACHABLE_NLRI);
}

fn encode_link_model(link_descriptors: LinkDescriptor) -> Attribute {
    Attribute::from(AttributeValue::MpReachNlri(Nlri {
        afi: Afi::LinkState,
        safi: Safi::LinkState,
        next_hop: Some(NextHopAddress::Ipv4("10.0.0.1".parse().unwrap())),
        prefixes: Vec::new(),
        labeled_prefixes: None,
        link_state_nlris: Some(vec![link_nlri_with(link_descriptors)]),
        flowspec_nlris: None,
        evpn_nlris: None,
    }))
}

#[test]
fn direct_model_with_additional_addresses_encodes_all_instances() {
    let attribute = encode_link_model(LinkDescriptor {
        ipv4_interface_address: Some("10.0.0.1".parse().unwrap()),
        unknown_tlvs: vec![Tlv::new(259, vec![10, 0, 0, 2])],
        ..Default::default()
    });
    let encoded = attribute.encode(AsnLength::Bits32).unwrap();
    let mut message = update(&encoded);
    let parsed = parse_bgp_message(&mut message, false, &AsnLength::Bits32).unwrap();
    let BgpMessage::Update(update) = &parsed else {
        panic!("expected UPDATE");
    };
    let link = reach_nlri(update)
        .link_state_nlris
        .as_ref()
        .expect("BGP-LS NLRI")[0]
        .link_descriptors
        .as_ref()
        .expect("link descriptors");
    assert_eq!(
        link.ipv4_interface_address,
        Some("10.0.0.1".parse().unwrap())
    );
    assert_eq!(link.unknown_tlvs, vec![Tlv::new(259, vec![10, 0, 0, 2])]);
}

#[test]
fn encoder_rejects_invalid_additional_address_descriptors() {
    let cases = [
        Tlv::new(259, vec![10, 0, 0]),       // wrong length
        Tlv::new(260, vec![169, 254, 1, 1]), // link-local IPv4
        Tlv::new(261, vec![0u8; 15]),        // wrong length
        Tlv::new(
            262,
            "fe80::1".parse::<Ipv6Addr>().unwrap().octets().to_vec(),
        ),
    ];
    for tlv in cases {
        let attribute = encode_link_model(LinkDescriptor {
            unknown_tlvs: vec![tlv.clone()],
            ..Default::default()
        });
        let error = attribute
            .encode(AsnLength::Bits32)
            .expect_err("invalid raw address descriptor must not encode");
        assert!(
            matches!(error, EncodingError::Unencodable { field, .. } if field == "BGP-LS Link Descriptor"),
            "{tlv:?}: {error:?}"
        );
    }
}

#[test]
#[cfg(feature = "serde")]
fn serde_preserves_additional_addresses() {
    let local = ospf_node_descriptors(65000, 1, &[10, 0, 0, 1]);
    let remote = ospf_node_descriptors(65001, 2, &[10, 0, 0, 2]);
    let mut descriptors = tlv(259, &[10, 0, 0, 1]);
    descriptors.extend_from_slice(&tlv(259, &[10, 0, 0, 2]));
    let update = parse_update(
        &mp_reach(&[10, 0, 0, 1], &link_wire(&local, &remote, &descriptors)),
        false,
    );
    let nlri = reach_nlri(&update);

    let json = serde_json::to_string(nlri).expect("NLRI serializes");
    let decoded: Nlri = serde_json::from_str(&json).expect("NLRI deserializes");
    assert_eq!(&decoded, nlri);
    let link = decoded.link_state_nlris.as_ref().expect("BGP-LS NLRI")[0]
        .link_descriptors
        .as_ref()
        .expect("link descriptors");
    assert_eq!(link.unknown_tlvs, vec![Tlv::new(259, vec![10, 0, 0, 2])]);
}

// ---------------------------------------------------------------------------
// Descriptor multiplicity and encoder invariants
// ---------------------------------------------------------------------------

fn encode_node_model(descriptor: NodeDescriptor) -> Attribute {
    Attribute::from(AttributeValue::MpReachNlri(Nlri {
        afi: Afi::LinkState,
        safi: Safi::LinkState,
        next_hop: Some(NextHopAddress::Ipv4("10.0.0.1".parse().unwrap())),
        prefixes: Vec::new(),
        labeled_prefixes: None,
        link_state_nlris: Some(vec![LinkStateNlri::new_node_nlri(
            ProtocolId::Ospfv2,
            0x0102_0304_0506_0708,
            descriptor,
        )]),
        flowspec_nlris: None,
        evpn_nlris: None,
    }))
}

fn encode_prefix_model(prefix_descriptors: PrefixDescriptor) -> Attribute {
    Attribute::from(AttributeValue::MpReachNlri(Nlri {
        afi: Afi::LinkState,
        safi: Safi::LinkState,
        next_hop: Some(NextHopAddress::Ipv4("10.0.0.1".parse().unwrap())),
        prefixes: Vec::new(),
        labeled_prefixes: None,
        link_state_nlris: Some(vec![LinkStateNlri::new_prefix_nlri(
            NlriType::Ipv4TopologyPrefix,
            ProtocolId::Ospfv2,
            0x2122_2324_2526_2728,
            NodeDescriptor {
                autonomous_system: Some(65000),
                ospf_area_id: Some(1),
                igp_router_id: Some(vec![10, 0, 0, 1]),
                ..Default::default()
            },
            prefix_descriptors,
        )]),
        flowspec_nlris: None,
        evpn_nlris: None,
    }))
}

fn expect_unencodable(attribute: Attribute, field: &str) {
    let error = attribute
        .encode(AsnLength::Bits32)
        .expect_err("encoding should reject the invalid descriptor set");
    assert!(
        matches!(&error, EncodingError::Unencodable { field: actual, .. } if *actual == field),
        "expected {field:?}, got {error:?}"
    );
}

#[test]
fn encoder_rejects_typed_raw_node_descriptor_collision() {
    let mut descriptor = node_model().local_node_descriptors;
    descriptor
        .unknown_tlvs
        .push(Tlv::new(512, 65001u32.to_be_bytes().to_vec()));
    expect_unencodable(encode_node_model(descriptor), "BGP-LS Node Descriptor");
}

#[test]
fn encoder_rejects_duplicate_unknown_node_descriptor_types() {
    let mut descriptor = node_model().local_node_descriptors;
    descriptor.unknown_tlvs.push(Tlv::new(999, vec![1, 2]));
    descriptor.unknown_tlvs.push(Tlv::new(999, vec![3, 4]));
    expect_unencodable(encode_node_model(descriptor), "BGP-LS Node Descriptor");
}

#[test]
fn encoder_rejects_duplicate_raw_known_node_descriptor_types() {
    let mut descriptor = node_model().local_node_descriptors;
    descriptor.autonomous_system = None;
    descriptor
        .unknown_tlvs
        .push(Tlv::new(512, 65000u32.to_be_bytes().to_vec()));
    descriptor
        .unknown_tlvs
        .push(Tlv::new(512, 65001u32.to_be_bytes().to_vec()));
    expect_unencodable(encode_node_model(descriptor), "BGP-LS Node Descriptor");
}

#[test]
fn parser_rejects_duplicate_unknown_node_descriptor_types() {
    let mut descriptor = tlv(512, &65000u32.to_be_bytes());
    descriptor.extend_from_slice(&tlv(999, &[1, 2]));
    descriptor.extend_from_slice(&tlv(999, &[3, 4]));
    let nlri = nlri(1, &node_payload_with_local_descriptors(&descriptor));
    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &nlri), false);
    assert_mp_raw(&update, AttrType::MP_REACHABLE_NLRI);
}

#[test]
fn encoder_rejects_duplicate_singleton_link_descriptor() {
    let mut raw_identifiers = Vec::new();
    raw_identifiers.extend_from_slice(&1u32.to_be_bytes());
    raw_identifiers.extend_from_slice(&2u32.to_be_bytes());
    let attribute = encode_link_model(LinkDescriptor {
        link_local_remote_identifiers: Some((1, 2)),
        unknown_tlvs: vec![Tlv::new(258, raw_identifiers)],
        ..Default::default()
    });
    expect_unencodable(attribute, "BGP-LS Link Descriptor");
}

#[test]
fn encoder_rejects_duplicate_singleton_prefix_descriptor() {
    let mut prefix = prefix4_model();
    let descriptor = prefix
        .prefix_descriptors
        .as_mut()
        .expect("prefix descriptors");
    descriptor.ospf_route_type = Some(1);
    descriptor.unknown_tlvs.push(Tlv::new(264, vec![2]));
    expect_unencodable(
        encode_prefix_model(descriptor.clone()),
        "BGP-LS Prefix Descriptor",
    );
}

#[test]
fn encoder_rejects_duplicate_mandatory_ip_reachability_descriptor() {
    let mut prefix = prefix4_model();
    let descriptor = prefix
        .prefix_descriptors
        .as_mut()
        .expect("prefix descriptors");
    descriptor
        .unknown_tlvs
        .push(Tlv::new(265, vec![24, 192, 0, 2]));
    expect_unencodable(
        encode_prefix_model(descriptor.clone()),
        "BGP-LS Prefix Descriptor",
    );
}

#[test]
fn parser_rejects_duplicate_mt_id_descriptor() {
    let local = ospf_node_descriptors(65000, 1, &[10, 0, 0, 1]);
    let remote = ospf_node_descriptors(65001, 2, &[10, 0, 0, 2]);
    let mut descriptors = tlv(263, &1u16.to_be_bytes());
    descriptors.extend_from_slice(&tlv(263, &2u16.to_be_bytes()));
    let update = parse_update(
        &mp_reach(&[10, 0, 0, 1], &link_wire(&local, &remote, &descriptors)),
        false,
    );
    assert_mp_raw(&update, AttrType::MP_REACHABLE_NLRI);
}

#[test]
fn encoder_rejects_duplicate_and_multi_value_mt_id_descriptors() {
    let typed_and_raw = encode_link_model(LinkDescriptor {
        multi_topology_id: Some(1),
        unknown_tlvs: vec![Tlv::new(263, 2u16.to_be_bytes().to_vec())],
        ..Default::default()
    });
    expect_unencodable(typed_and_raw, "BGP-LS Link Descriptor");

    let multi_value = encode_link_model(LinkDescriptor {
        unknown_tlvs: vec![Tlv::new(263, vec![0, 1, 0, 2])],
        ..Default::default()
    });
    expect_unencodable(multi_value, "BGP-LS Link Descriptor");

    let mut prefix = prefix4_model();
    let descriptor = prefix
        .prefix_descriptors
        .as_mut()
        .expect("prefix descriptors");
    descriptor.multi_topology_id = Some(1);
    descriptor
        .unknown_tlvs
        .push(Tlv::new(263, 2u16.to_be_bytes().to_vec()));
    expect_unencodable(
        encode_prefix_model(descriptor.clone()),
        "BGP-LS Prefix Descriptor",
    );
}

#[test]
fn encoder_accepts_and_preserves_valid_unknown_descriptors() {
    // Node Descriptor: one unknown type is valid.
    let mut descriptor = node_model().local_node_descriptors;
    descriptor
        .unknown_tlvs
        .push(Tlv::new(999, vec![0xab, 0xcd]));
    let attribute = encode_node_model(descriptor);
    let encoded = attribute.encode(AsnLength::Bits32).unwrap();
    let mut message = update(&encoded);
    let parsed = parse_bgp_message(&mut message, false, &AsnLength::Bits32).unwrap();
    let BgpMessage::Update(parsed_update) = &parsed else {
        panic!("expected UPDATE");
    };
    assert!(reach_nlri(parsed_update)
        .link_state_nlris
        .as_ref()
        .expect("BGP-LS NLRI")[0]
        .local_node_descriptors
        .unknown_tlvs
        .iter()
        .any(|tlv| tlv.tlv_type == 999 && tlv.value == vec![0xab, 0xcd]));

    // Link Descriptor: RFC 9552 does not declare unknown types singleton.
    let attribute = encode_link_model(LinkDescriptor {
        unknown_tlvs: vec![Tlv::new(999, vec![1]), Tlv::new(999, vec![2])],
        ..Default::default()
    });
    let encoded = attribute
        .encode(AsnLength::Bits32)
        .expect("repeated unknown Link Descriptor types are not rejected");
    let mut message = update(&encoded);
    let parsed = parse_bgp_message(&mut message, false, &AsnLength::Bits32).unwrap();
    let BgpMessage::Update(parsed_update) = &parsed else {
        panic!("expected UPDATE");
    };
    let link = reach_nlri(parsed_update)
        .link_state_nlris
        .as_ref()
        .expect("BGP-LS NLRI")[0]
        .link_descriptors
        .as_ref()
        .expect("link descriptors");
    assert_eq!(
        link.unknown_tlvs,
        vec![Tlv::new(999, vec![1]), Tlv::new(999, vec![2])]
    );
}

#[test]
fn encoder_output_for_base_types_is_accepted_by_the_decoder() {
    for model in [node_model(), link_model(), prefix4_model(), prefix6_model()] {
        let nlri = Nlri::new_link_state_reachable(
            Some("10.0.0.1".parse().unwrap()),
            Safi::LinkState,
            vec![model.clone()],
        );
        let encoded = encode_reach(nlri);
        let mut message = update(&encoded);
        let parsed = parse_bgp_message(&mut message, false, &AsnLength::Bits32).unwrap();
        let BgpMessage::Update(update) = &parsed else {
            panic!("expected UPDATE");
        };
        assert_eq!(
            reach_nlri(update).link_state_nlris.as_deref(),
            Some(&[model][..])
        );
    }
}

// ---------------------------------------------------------------------------
// Bounded, specification-backed Node/Link encoder validation
// ---------------------------------------------------------------------------

fn encode_node_with(protocol_id: ProtocolId, router_id: Option<Vec<u8>>) -> Attribute {
    Attribute::from(AttributeValue::MpReachNlri(Nlri {
        afi: Afi::LinkState,
        safi: Safi::LinkState,
        next_hop: Some(NextHopAddress::Ipv4("10.0.0.1".parse().unwrap())),
        prefixes: Vec::new(),
        labeled_prefixes: None,
        link_state_nlris: Some(vec![node_nlri_with(protocol_id, router_id)]),
        flowspec_nlris: None,
        evpn_nlris: None,
    }))
}

#[test]
fn encoder_requires_igp_router_id_for_igp_protocols() {
    for protocol in [
        ProtocolId::IsisL1,
        ProtocolId::IsisL2,
        ProtocolId::Ospfv2,
        ProtocolId::Ospfv3,
        ProtocolId::Direct,
        ProtocolId::Static,
    ] {
        expect_unencodable(encode_node_with(protocol, None), "BGP-LS Node Descriptor");
    }
}

#[test]
fn encoder_accepts_specification_backed_igp_router_id_shapes() {
    let mut isis_pseudonode = vec![0u8; 7];
    isis_pseudonode[6] = 1;
    let valid = [
        (ProtocolId::IsisL1, vec![0u8; 6]),
        (ProtocolId::IsisL2, isis_pseudonode),
        (ProtocolId::Ospfv2, vec![0u8; 4]),
        (ProtocolId::Ospfv2, vec![0u8; 8]),
        (ProtocolId::Ospfv3, vec![0u8; 4]),
        (ProtocolId::Ospfv3, vec![0u8; 8]),
        (ProtocolId::Direct, vec![0u8; 4]),
        (ProtocolId::Direct, vec![0u8; 6]), // MAY be an IS-IS Router-ID
        (ProtocolId::Direct, vec![0u8; 7]), // opaque 7-octet value with zero final byte
        (ProtocolId::Direct, vec![0u8; 8]), // MAY be an OSPF Router-ID
        (ProtocolId::Direct, vec![0u8; 10]), // opaque non-empty value
        (ProtocolId::Direct, {
            let mut id = vec![0u8; 7];
            id[6] = 1;
            id
        }),
        (ProtocolId::Direct, vec![0u8; 16]),
        (ProtocolId::Static, vec![0u8; 4]),
        (ProtocolId::Static, vec![0u8; 5]), // opaque non-empty value
        (ProtocolId::Static, vec![0u8; 7]), // opaque 7-octet value with zero final byte
        (ProtocolId::Static, vec![0u8; 8]),
        (ProtocolId::Static, vec![0u8; 16]),
    ];
    for (protocol, router_id) in valid {
        let encoded_attr = encode_node_with(protocol, Some(router_id.clone()))
            .encode(AsnLength::Bits32)
            .unwrap_or_else(|error| panic!("{protocol:?} should encode: {error:?}"));
        let wire = update(&encoded_attr);
        let mut input = wire.clone();
        let parsed = parse_bgp_message(&mut input, false, &AsnLength::Bits32).unwrap();
        let BgpMessage::Update(parsed_update) = &parsed else {
            panic!("expected UPDATE");
        };
        let decoded = &ls_nlris(reach_nlri(parsed_update))[0];
        assert_eq!(decoded.protocol_id, protocol);
        assert_eq!(
            decoded.local_node_descriptors.igp_router_id.as_deref(),
            Some(router_id.as_slice())
        );
        assert_eq!(
            parsed.encode(AsnLength::Bits32).unwrap().as_ref(),
            wire.as_ref(),
            "{protocol:?} with {router_id:?} must round-trip byte-for-byte"
        );
    }
}

#[test]
fn encoder_rejects_invalid_protocol_dependent_router_id_shapes() {
    let mut zero_psn = vec![0u8; 7];
    zero_psn[6] = 0;
    let invalid = [
        (ProtocolId::IsisL1, vec![0u8; 5]),
        (ProtocolId::IsisL1, vec![0u8; 8]),
        (ProtocolId::IsisL1, zero_psn),
        (ProtocolId::Ospfv2, vec![0u8; 6]),
        (ProtocolId::Ospfv3, vec![0u8; 16]),
    ];
    for (protocol, router_id) in invalid {
        expect_unencodable(
            encode_node_with(protocol, Some(router_id)),
            "BGP-LS Node Descriptor",
        );
    }

    // Direct and Static accept an opaque TLV 515, but not an absent value.
    for protocol in [ProtocolId::Direct, ProtocolId::Static] {
        let error = encode_node_with(protocol, Some(Vec::new()))
            .encode(AsnLength::Bits32)
            .expect_err("an empty Router-ID must be rejected");
        assert_eq!(
            error,
            EncodingError::Unencodable {
                field: "BGP-LS Node Descriptor",
                reason: format!("{protocol:?} IGP Router-ID must not be empty"),
            }
        );
    }
}

#[test]
fn encoder_does_not_require_an_ospf_area_id_without_origination_context() {
    let descriptor = NodeDescriptor {
        autonomous_system: Some(65000),
        ospf_area_id: None,
        igp_router_id: Some(vec![10, 0, 0, 1]),
        ..Default::default()
    };
    encode_node_model(descriptor)
        .encode(AsnLength::Bits32)
        .expect("OSPF Area-ID is not unconditional");
}

#[test]
fn encoder_accepts_valid_link_descriptor_subsets() {
    // Unnumbered link: identifiers only.
    encode_link_model(LinkDescriptor {
        link_local_remote_identifiers: Some((1, 2)),
        ..Default::default()
    })
    .encode(AsnLength::Bits32)
    .expect("identifiers-only link is valid");

    // Numbered link: interface and neighbor addresses.
    encode_link_model(LinkDescriptor {
        ipv4_interface_address: Some("10.0.0.1".parse().unwrap()),
        ipv4_neighbor_address: Some("10.0.0.2".parse().unwrap()),
        ..Default::default()
    })
    .encode(AsnLength::Bits32)
    .expect("numbered link is valid");

    // RFC 9552 §5.2.2: a Link NLRI may carry neither form.
    encode_link_model(LinkDescriptor::default())
        .encode(AsnLength::Bits32)
        .expect("a descriptor with none of the identifiers is valid");

    // One address is not completed by the encoder; the underlying link may
    // omit the neighbor address.
    encode_link_model(LinkDescriptor {
        ipv6_interface_address: Some("2001:db8::1".parse().unwrap()),
        ..Default::default()
    })
    .encode(AsnLength::Bits32)
    .expect("an optional address subset is valid");
}

#[test]
fn encoder_rejects_address_identifier_combinations() {
    expect_unencodable(
        encode_link_model(LinkDescriptor {
            link_local_remote_identifiers: Some((1, 2)),
            ipv4_interface_address: Some("10.0.0.1".parse().unwrap()),
            ..Default::default()
        }),
        "BGP-LS Link Descriptor",
    );

    let mut raw_identifiers = Vec::new();
    raw_identifiers.extend_from_slice(&1u32.to_be_bytes());
    raw_identifiers.extend_from_slice(&2u32.to_be_bytes());
    expect_unencodable(
        encode_link_model(LinkDescriptor {
            unknown_tlvs: vec![
                Tlv::new(258, raw_identifiers),
                Tlv::new(259, vec![10, 0, 0, 1]),
            ],
            ..Default::default()
        }),
        "BGP-LS Link Descriptor",
    );
}

#[test]
fn encoder_rejects_link_local_typed_addresses() {
    expect_unencodable(
        encode_link_model(LinkDescriptor {
            ipv4_interface_address: Some("169.254.1.1".parse().unwrap()),
            ..Default::default()
        }),
        "BGP-LS Link Descriptor",
    );
    expect_unencodable(
        encode_link_model(LinkDescriptor {
            ipv6_neighbor_address: Some("fe80::1".parse().unwrap()),
            ..Default::default()
        }),
        "BGP-LS Link Descriptor",
    );
}

#[test]
fn encoder_rejects_invalid_mt_id_values() {
    let mut prefix = prefix4_model();
    let descriptor = prefix
        .prefix_descriptors
        .as_mut()
        .expect("prefix descriptors");
    descriptor.multi_topology_id = Some(128); // OSPF limit is 127
    expect_unencodable(
        encode_prefix_model(descriptor.clone()),
        "BGP-LS MT-ID Descriptor",
    );

    expect_unencodable(
        encode_link_model(LinkDescriptor {
            multi_topology_id: Some(0x1000), // reserved R bits
            ..Default::default()
        }),
        "BGP-LS MT-ID Descriptor",
    );
}

#[test]
fn parser_masks_isis_mt_id_reserved_bits() {
    let local = ospf_node_descriptors(65000, 1, &[10, 0, 0, 1]);
    let remote = ospf_node_descriptors(65001, 2, &[10, 0, 0, 2]);
    let mut wire = link_wire(&local, &remote, &tlv(263, &0x1001u16.to_be_bytes()));
    wire[4] = ProtocolId::IsisL1 as u8; // NLRI Type + Length, then Protocol-ID

    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &wire), false);
    let link = reach_nlri(&update)
        .link_state_nlris
        .as_ref()
        .expect("BGP-LS NLRI")[0]
        .link_descriptors
        .as_ref()
        .expect("link descriptors");
    assert_eq!(
        link.multi_topology_id,
        Some(1),
        "IS-IS reserved R bits are ignored on receipt"
    );
}

#[test]
fn parser_rejects_ospf_mt_id_above_127() {
    let local = ospf_node_descriptors(65000, 1, &[10, 0, 0, 1]);
    let remote = ospf_node_descriptors(65001, 2, &[10, 0, 0, 2]);
    let update = parse_update(
        &mp_reach(
            &[10, 0, 0, 1],
            &link_wire(&local, &remote, &tlv(263, &128u16.to_be_bytes())),
        ),
        false,
    );
    assert_mp_raw(&update, AttrType::MP_REACHABLE_NLRI);
}

#[test]
fn encoder_rejects_invalid_ospf_route_types() {
    for route_type in [0u8, 7] {
        let mut prefix = prefix4_model();
        prefix
            .prefix_descriptors
            .as_mut()
            .expect("prefix descriptors")
            .ospf_route_type = Some(route_type);
        expect_unencodable(
            encode_prefix_model(prefix.prefix_descriptors.expect("prefix descriptors")),
            "BGP-LS OSPF Route Type",
        );
    }
}

// ---------------------------------------------------------------------------
// Empty MP_REACH/MP_UNREACH and End-of-RIB
// ---------------------------------------------------------------------------

#[test]
fn bare_update_with_empty_bgp_ls_mp_unreach_is_end_of_rib() {
    let wire = bare_update(&mp_unreach(&[]));
    let mut input = wire.clone();
    let parsed = parse_bgp_message(&mut input, false, &AsnLength::Bits32).unwrap();
    let BgpMessage::Update(update) = &parsed else {
        panic!("expected UPDATE");
    };

    assert!(update.is_end_of_rib());
    let nlri = unreach_nlri(update);
    assert_eq!(nlri.next_hop, None, "MP_UNREACH carries no next hop");
    assert_eq!(nlri.link_state_nlris.as_deref(), Some(&[][..]));
    assert_eq!(
        parsed.encode(AsnLength::Bits32).unwrap().as_ref(),
        wire.as_ref(),
        "the End-of-RIB marker must round-trip exactly"
    );
}

#[test]
fn empty_mp_reach_preservation_is_not_an_announcement_or_end_of_rib() {
    // RFC 7606 §5.2 qualifies this preservation: keeping the empty MP_REACH
    // for analysis or byte-exact round-trip does not make it a valid route
    // announcement.
    let wire = update(&mp_reach(&[10, 0, 0, 1], &[]));
    let mut input = wire.clone();
    let parsed = parse_bgp_message(&mut input, false, &AsnLength::Bits32).unwrap();
    let BgpMessage::Update(update) = &parsed else {
        panic!("expected UPDATE");
    };

    assert!(!update.is_end_of_rib());
    let nlri = reach_nlri(update);
    assert_eq!(
        nlri.next_hop,
        Some(NextHopAddress::Ipv4("10.0.0.1".parse().unwrap())),
        "an empty MP_REACH still carries its next hop"
    );
    assert_eq!(nlri.link_state_nlris.as_deref(), Some(&[][..]));
    assert_eq!(
        parsed.encode(AsnLength::Bits32).unwrap().as_ref(),
        wire.as_ref(),
        "an empty MP_REACH round-trips exactly"
    );
}

#[test]
fn nonempty_bgp_ls_withdrawal_is_not_end_of_rib() {
    let wire = update(&mp_unreach(&bytes(GOBGP_NODE)));
    let mut input = wire.clone();
    let parsed = parse_bgp_message(&mut input, false, &AsnLength::Bits32).unwrap();
    let BgpMessage::Update(update) = &parsed else {
        panic!("expected UPDATE");
    };

    assert!(!update.is_end_of_rib());
    let nlri = unreach_nlri(update);
    assert_eq!(nlri.next_hop, None);
    assert_eq!(ls_nlris(nlri).len(), 1);
    assert_eq!(
        parsed.encode(AsnLength::Bits32).unwrap().as_ref(),
        wire.as_ref()
    );
}

#[test]
fn empty_mp_unreach_with_another_attribute_is_not_end_of_rib() {
    let mut attrs = mp_unreach(&[]);
    attrs.extend_from_slice(&attribute(0x40, u8::from(AttrType::ORIGIN), &[0]));
    let update = parse_bare_update(&attrs);
    assert!(!update.is_end_of_rib());
}

#[test]
fn empty_unreach_and_empty_reach_are_distinct_wire_objects() {
    let unreach = parse_bare_update(&mp_unreach(&[]));
    let reach = parse_update(&mp_reach(&[10, 0, 0, 1], &[]), false);

    assert!(unreach.is_end_of_rib());
    assert!(!reach.is_end_of_rib());
    assert_eq!(unreach_nlri(&unreach).next_hop, None);
    assert_eq!(
        reach_nlri(&reach).next_hop,
        Some(NextHopAddress::Ipv4("10.0.0.1".parse().unwrap()))
    );
    assert!(unreach_nlri(&unreach).is_empty());
    assert!(reach_nlri(&reach).is_empty());
}

// ---------------------------------------------------------------------------
// Independent GoBGP v3.37.0 fixtures: repeated addresses and next-hop pair
// ---------------------------------------------------------------------------

#[test]
fn parses_independently_generated_repeated_ipv4_addresses() {
    let wire = update(&mp_reach(&[10, 0, 0, 1], &bytes(GOBGP_LINK_REPEATED4)));
    let mut input = wire.clone();
    let parsed = parse_bgp_message(&mut input, false, &AsnLength::Bits32).unwrap();
    let BgpMessage::Update(update) = &parsed else {
        panic!("expected UPDATE");
    };
    let nlri = reach_nlri(update);
    let link = ls_nlris(nlri)[0]
        .link_descriptors
        .as_ref()
        .expect("link descriptors");
    assert_eq!(
        link.ipv4_interface_address,
        Some("10.0.0.1".parse().unwrap())
    );
    assert_eq!(
        link.ipv4_neighbor_address,
        Some("10.0.0.3".parse().unwrap())
    );
    assert_eq!(
        link.unknown_tlvs,
        vec![
            Tlv::new(259, vec![10, 0, 0, 2]),
            Tlv::new(260, vec![10, 0, 0, 4]),
        ]
    );
    assert_eq!(
        parsed.encode(AsnLength::Bits32).unwrap().as_ref(),
        wire.as_ref()
    );
}

#[test]
fn parses_independently_generated_repeated_ipv6_addresses() {
    let wire = update(&mp_reach(&[10, 0, 0, 1], &bytes(GOBGP_LINK_REPEATED6)));
    let mut input = wire.clone();
    let parsed = parse_bgp_message(&mut input, false, &AsnLength::Bits32).unwrap();
    let BgpMessage::Update(update) = &parsed else {
        panic!("expected UPDATE");
    };
    let nlri = reach_nlri(update);
    let link = ls_nlris(nlri)[0]
        .link_descriptors
        .as_ref()
        .expect("link descriptors");
    assert_eq!(
        link.ipv6_interface_address,
        Some("2001:db8::1".parse().unwrap())
    );
    assert_eq!(
        link.ipv6_neighbor_address,
        Some("2001:db8::3".parse().unwrap())
    );
    assert_eq!(
        link.unknown_tlvs,
        vec![
            Tlv::new(
                261,
                "2001:db8::2".parse::<Ipv6Addr>().unwrap().octets().to_vec()
            ),
            Tlv::new(
                262,
                "2001:db8::4".parse::<Ipv6Addr>().unwrap().octets().to_vec()
            ),
        ]
    );
    assert_eq!(
        parsed.encode(AsnLength::Bits32).unwrap().as_ref(),
        wire.as_ref()
    );
}

#[test]
fn independent_next_hop_pair_vector_matches_the_encoder() {
    let pair = bytes(NEXT_HOP_PAIR);
    assert_eq!(pair.len(), 32, "RFC 2545 pair is 32 octets");
    let wire = update(&mp_reach(&pair, &bytes(GOBGP_NODE)));
    let mut input = wire.clone();
    let parsed = parse_bgp_message(&mut input, false, &AsnLength::Bits32).unwrap();
    let BgpMessage::Update(update) = &parsed else {
        panic!("expected UPDATE");
    };
    let nlri = reach_nlri(update);
    let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let link_local: Ipv6Addr = "fe80::1".parse().unwrap();
    assert_eq!(
        nlri.next_hop,
        Some(NextHopAddress::Ipv6LinkLocal(global, link_local))
    );
    assert_eq!(nlri.next_hop_addr(), IpAddr::V6(global));
    assert_eq!(
        nlri.next_hop.expect("next hop").link_local_addr(),
        Some(link_local)
    );
    assert_eq!(
        parsed.encode(AsnLength::Bits32).unwrap().as_ref(),
        wire.as_ref()
    );
}

// ---------------------------------------------------------------------------
// ADD-PATH containment, raw retention, and integration paths
// ---------------------------------------------------------------------------

#[test]
fn raw_retained_mp_attribute_re_encodes_byte_exactly() {
    let unknown = [0x00, 0x08, 0x00, 0x09, 0x03, 0, 0, 0, 0, 0, 0, 0, 0];
    let wire = update(&mp_reach(&[10, 0, 0, 1], &unknown));
    let mut input = wire.clone();
    let parsed = parse_bgp_message(&mut input, false, &AsnLength::Bits32).unwrap();
    let BgpMessage::Update(update) = &parsed else {
        panic!("expected UPDATE");
    };
    assert_mp_raw(update, AttrType::MP_REACHABLE_NLRI);
    assert_eq!(
        parsed.encode(AsnLength::Bits32).unwrap().as_ref(),
        wire.as_ref(),
        "the raw-retained attribute must be written back unchanged"
    );
}

#[test]
fn bgp4mp_add_path_subtype_conservatively_raw_retains_bgp_ls() {
    use bgpkit_parser::parse_mrt_record;
    use std::io::Cursor;

    // The message itself has no path identifiers, but the BGP4MP subtype says
    // ADD-PATH. The decoder cannot tell which family negotiated it, so it must
    // not reinterpret BGP-LS bytes as a path id + NLRI.
    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &bytes(GOBGP_NODE)), true);
    assert_mp_raw(&update, AttrType::MP_REACHABLE_NLRI);

    let record = MrtRecord {
        common_header: CommonHeader {
            timestamp: 1_700_000_000,
            microsecond_timestamp: None,
            entry_type: EntryType::BGP4MP,
            entry_subtype: Bgp4MpType::MessageAs4Addpath as u16,
            length: 0,
        },
        message: MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(Bgp4MpMessage {
            msg_type: Bgp4MpType::MessageAs4Addpath,
            peer_asn: Asn::new_32bit(65000),
            local_asn: Asn::new_32bit(65001),
            interface_index: 0,
            peer_ip: "10.0.0.1".parse().unwrap(),
            local_ip: "10.0.0.2".parse().unwrap(),
            bgp_message: BgpMessage::Update(update),
        })),
    };
    let encoded = record.encode().expect("MRT record with raw NLRI encodes");
    let parsed = parse_mrt_record(&mut Cursor::new(encoded.clone())).expect("MRT record parses");
    let MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(message)) = &parsed.message else {
        panic!("expected a BGP4MP message record");
    };
    let BgpMessage::Update(update) = &message.bgp_message else {
        panic!("expected a BGP UPDATE");
    };
    assert_mp_raw(update, AttrType::MP_REACHABLE_NLRI);
    assert_eq!(
        parsed.encode().expect("MRT record re-encodes"),
        encoded,
        "the raw attribute survives the MRT decode-encode path"
    );
}

#[test]
fn bmp_session_add_path_for_an_unrelated_family_raw_retains_bgp_ls() {
    use bgpkit_parser::models::capabilities::{
        AddPathAddressFamily, AddPathCapability, AddPathSendReceive, BgpCapabilityType,
    };
    use bgpkit_parser::parser::bmp::messages::{
        BmpMessageBody, BmpPerPeerHeader, PeerFlags, PeerUpNotification, PerPeerFlags,
    };
    use bgpkit_parser::parser::bmp::{parse_bmp_msg_with_session, BmpSession};

    fn add_path_open(direction: AddPathSendReceive) -> BgpMessage {
        BgpMessage::Open(BgpOpenMessage {
            version: 4,
            asn: Asn::new_32bit(65000),
            hold_time: 90,
            bgp_identifier: "10.0.0.1".parse().unwrap(),
            extended_length: false,
            opt_params: vec![OptParam {
                param_type: 2,
                param_value: ParamValue::Capacities(vec![Capability {
                    ty: BgpCapabilityType::ADD_PATH_CAPABILITY,
                    value: CapabilityValue::AddPath(AddPathCapability::new(vec![
                        AddPathAddressFamily {
                            afi: Afi::Ipv4,
                            safi: Safi::Unicast,
                            send_receive: direction,
                        },
                    ])),
                }]),
            }],
        })
    }

    let header = BmpPerPeerHeader {
        peer_type: bgpkit_parser::parser::bmp::messages::BmpPeerType::Global,
        peer_flags: PerPeerFlags::PeerFlags(PeerFlags::empty()),
        peer_distinguisher: 0,
        peer_ip: "10.0.0.1".parse().unwrap(),
        peer_asn: Asn::new_32bit(65000),
        peer_bgp_id: "10.0.0.2".parse().unwrap(),
        timestamp: 1_700_000_000.0,
    };
    let peer_up = PeerUpNotification {
        local_addr: "10.0.0.2".parse().unwrap(),
        local_port: 179,
        remote_port: 12345,
        sent_open: add_path_open(AddPathSendReceive::Receive),
        received_open: add_path_open(AddPathSendReceive::Send),
        tlvs: Vec::new(),
    };
    let mut session = BmpSession::new();
    session.observe_peer_up(&header, &peer_up);
    assert!(session.uses_add_path(&header));
    assert_eq!(
        session.add_path_families(&header),
        &[(Afi::Ipv4, Safi::Unicast)],
        "only an unrelated family negotiated ADD-PATH"
    );

    let update_wire = update(&mp_reach(&[10, 0, 0, 1], &bytes(GOBGP_NODE)));
    let mut frame = bmp_route_monitoring(&update_wire);
    let bmp = parse_bmp_msg_with_session(&mut frame, &mut session)
        .expect("BMP Route Monitoring parses with session state");
    let BmpMessageBody::RouteMonitoring(monitoring) = bmp.message_body else {
        panic!("expected Route Monitoring");
    };
    let BgpMessage::Update(update) = monitoring.bgp_message else {
        panic!("expected UPDATE");
    };
    assert_mp_raw(&update, AttrType::MP_REACHABLE_NLRI);
}

// ---------------------------------------------------------------------------
// Decoder tolerance and parser/encoder symmetry for nonconforming input
// ---------------------------------------------------------------------------

#[test]
fn link_identifier_and_address_combination_is_raw_retained() {
    let local = ospf_node_descriptors(65000, 1, &[10, 0, 0, 1]);
    let remote = ospf_node_descriptors(65001, 2, &[10, 0, 0, 2]);
    let mut descriptors = tlv(258, &[0, 0, 0, 1, 0, 0, 0, 2]);
    descriptors.extend_from_slice(&tlv(259, &[10, 0, 0, 1]));
    let update = parse_update(
        &mp_reach(&[10, 0, 0, 1], &link_wire(&local, &remote, &descriptors)),
        false,
    );
    assert_mp_raw(&update, AttrType::MP_REACHABLE_NLRI);
}

#[test]
fn parser_rejects_invalid_ospf_route_types() {
    let local = ospf_node_descriptors(65000, 1, &[10, 0, 0, 1]);
    for route_type in [0u8, 7] {
        let mut descriptors = tlv(264, &[route_type]);
        descriptors.extend_from_slice(&tlv(265, &[24, 192, 0, 2]));
        let update = parse_update(
            &mp_reach(&[10, 0, 0, 1], &prefix_wire(3, &local, &descriptors)),
            false,
        );
        assert_mp_raw(&update, AttrType::MP_REACHABLE_NLRI);
    }
}

#[test]
fn decoder_preserves_nonconforming_router_id_but_encoder_refuses_it() {
    // Missing IGP Router-ID for OSPF: useful for analysis, not encodable.
    let descriptor = tlv(512, &65000u32.to_be_bytes());
    let raw_nlri = nlri(1, &node_payload_with_local_descriptors(&descriptor));
    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &raw_nlri), false);
    let parsed = reach_nlri(&update);
    assert_eq!(
        ls_nlris(parsed)[0].local_node_descriptors.igp_router_id,
        None,
        "the decoder keeps the nonconforming object for analysis"
    );
    let error = encode_error(AttributeValue::MpReachNlri(parsed.clone()));
    assert!(
        matches!(error, EncodingError::Unencodable { field, .. } if field == "BGP-LS Node Descriptor"),
        "{error:?}"
    );

    // Protocol-inappropriate Router-ID length: also retained on decode.
    let mut descriptor = tlv(512, &65000u32.to_be_bytes());
    descriptor.extend_from_slice(&tlv(515, &[1, 2, 3, 4, 5]));
    let raw_nlri = nlri(1, &node_payload_with_local_descriptors(&descriptor));
    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &raw_nlri), false);
    let parsed = reach_nlri(&update);
    assert_eq!(
        ls_nlris(parsed)[0]
            .local_node_descriptors
            .igp_router_id
            .as_deref(),
        Some(&[1, 2, 3, 4, 5][..])
    );
    let error = encode_error(AttributeValue::MpReachNlri(parsed.clone()));
    assert!(
        matches!(error, EncodingError::Unencodable { field, .. } if field == "BGP-LS Node Descriptor"),
        "{error:?}"
    );
}

// ---------------------------------------------------------------------------
// Follow-up #383: RFC 9552 Table 2 Protocol-ID scope (Protocol-IDs 1-6)
// ---------------------------------------------------------------------------

fn assert_mp_reach_raw_exact(attr_wire: &[u8], case_name: &str) -> BgpUpdateMessage {
    assert_eq!(
        attr_wire[0] & 0x10,
        0,
        "{case_name}: helper expects one-octet attribute length"
    );
    let expected_value = &attr_wire[3..];
    let wire = update(attr_wire);
    let mut input = wire.clone();
    let parsed = parse_bgp_message(&mut input, false, &AsnLength::Bits32).expect("UPDATE parses");
    let BgpMessage::Update(parsed_update) = parsed else {
        panic!("{case_name}: expected UPDATE");
    };
    assert_mp_raw(&parsed_update, AttrType::MP_REACHABLE_NLRI);
    let attr = parsed_update
        .attributes
        .get_attr(AttrType::MP_REACHABLE_NLRI)
        .unwrap_or_else(|| panic!("{case_name}: MP_REACHABLE_NLRI present"));
    let AttributeValue::Raw(raw) = &attr.value else {
        panic!("{case_name}: expected Raw, got {:?}", attr.value);
    };
    assert_eq!(
        raw.bytes.as_ref(),
        expected_value,
        "{case_name}: raw attribute bytes must match input attribute value"
    );
    assert_eq!(
        BgpMessage::Update(parsed_update.clone())
            .encode(AsnLength::Bits32)
            .unwrap()
            .as_ref(),
        wire.as_ref(),
        "{case_name}: raw-retained MP_REACH must re-encode unchanged"
    );
    parsed_update
}

fn mp_reach_warning_reason(update: &BgpUpdateMessage) -> &str {
    update
        .attributes
        .validation_warnings()
        .iter()
        .find_map(|warning| match warning {
            BgpValidationWarning::OptionalAttributeError {
                attr_type: AttrType::MP_REACHABLE_NLRI,
                reason,
            } => Some(reason.as_str()),
            _ => None,
        })
        .unwrap_or_else(|| {
            panic!(
                "expected OptionalAttributeError for MP_REACHABLE_NLRI, got {:?}",
                update.attributes.validation_warnings()
            )
        })
}

#[test]
fn non_table_2_protocol_ids_are_raw_retained_on_decode() {
    for protocol_raw in [7u8, 8, 9] {
        let mut link = bytes(GOBGP_LINK).to_vec();
        link[4] = protocol_raw;
        let parsed_update = assert_mp_reach_raw_exact(
            &mp_reach(&[10, 0, 0, 1], &link),
            &format!("Link NLRI with Protocol-ID {protocol_raw}"),
        );
        let reason = mp_reach_warning_reason(&parsed_update);
        assert!(
            reason.contains(&format!("Protocol-ID {protocol_raw}")),
            "expected Protocol-ID {protocol_raw} rejection, got {reason:?}"
        );
    }

    // Well-formed RFC 9086 §5.2 BGP-EPE PeerAdj Link NLRI: AS (512) + BGP
    // Router-ID (516) at both local and remote endpoints, Link Local/Remote
    // Identifiers (258), and link-local IPv6 session addresses (261/262).
    let mut epe_local = tlv(512, &65000u32.to_be_bytes());
    epe_local.extend_from_slice(&tlv(516, &[192, 0, 2, 1]));
    let mut epe_remote = tlv(512, &65001u32.to_be_bytes());
    epe_remote.extend_from_slice(&tlv(516, &[192, 0, 2, 2]));
    let local_session_v6 = "fe80::1".parse::<Ipv6Addr>().unwrap();
    let peer_session_v6 = "fe80::2".parse::<Ipv6Addr>().unwrap();
    let mut epe_descriptors = tlv(258, &[0, 0, 0, 1, 0, 0, 0, 2]);
    epe_descriptors.extend_from_slice(&tlv(261, &local_session_v6.octets()));
    epe_descriptors.extend_from_slice(&tlv(262, &peer_session_v6.octets()));
    let mut epe_link = link_wire(&epe_local, &epe_remote, &epe_descriptors);
    epe_link[4] = ProtocolId::Bgp as u8;

    let parsed_epe = assert_mp_reach_raw_exact(
        &mp_reach(&[10, 0, 0, 1], &epe_link),
        "BGP-EPE PeerAdj Link NLRI",
    );
    let reason = mp_reach_warning_reason(&parsed_epe);
    assert!(
        reason.contains("Protocol-ID 7"),
        "retention reason must name Protocol-ID 7, got {reason:?}"
    );
    assert!(
        !reason.contains("link-local"),
        "PeerAdj must be retained at the Protocol-ID gate, not under RFC 9552 link-local rules: {reason:?}"
    );
}

#[test]
fn encoder_rejects_non_table_2_protocol_ids() {
    let cases = [
        (ProtocolId::Reserved, "Reserved is not a valid Protocol-ID"),
        (
            ProtocolId::Bgp,
            "Bgp is not encoded by the base NLRI encoder",
        ),
        (
            ProtocolId::RsvpTe,
            "RsvpTe is not encoded by the base NLRI encoder",
        ),
        (
            ProtocolId::SegmentRouting,
            "SegmentRouting is not encoded by the base NLRI encoder",
        ),
    ];
    for (protocol_id, expected_reason) in cases {
        let mut link = link_model();
        link.protocol_id = protocol_id;
        let nlri = Nlri::new_link_state_reachable(
            Some("10.0.0.1".parse().unwrap()),
            Safi::LinkState,
            vec![link],
        );
        let error = encode_error(AttributeValue::MpReachNlri(nlri));
        assert_eq!(
            error,
            EncodingError::Unencodable {
                field: "BGP-LS Protocol-ID",
                reason: expected_reason.to_string(),
            }
        );
        assert_eq!(
            error.to_string(),
            format!("encoding error: BGP-LS Protocol-ID cannot be encoded: {expected_reason}")
        );
    }
}

#[test]
fn table_2_identifier_and_address_combination_is_raw_retained() {
    let local = ospf_node_descriptors(65000, 1, &[10, 0, 0, 1]);
    let remote = ospf_node_descriptors(65001, 2, &[10, 0, 0, 2]);

    // 258 + non-link-local 259 for Protocol-ID 3 (OSPFv2) and Protocol-ID 6 (OSPFv3).
    let mut combined = tlv(258, &[0, 0, 0, 1, 0, 0, 0, 2]);
    combined.extend_from_slice(&tlv(259, &[10, 0, 0, 1]));
    for protocol_id in [ProtocolId::Ospfv2, ProtocolId::Ospfv3] {
        let mut wire = link_wire(&local, &remote, &combined);
        wire[4] = protocol_id as u8;
        let parsed = assert_mp_reach_raw_exact(
            &mp_reach(&[10, 0, 0, 1], &wire),
            &format!("258 + 259 for {protocol_id:?}"),
        );
        assert!(
            mp_reach_warning_reason(&parsed).contains("Link Local/Remote Identifiers"),
            "expected 258 + address prohibition for {protocol_id:?}"
        );
    }
}

#[test]
fn table_2_link_local_address_descriptors_are_raw_retained() {
    let local = ospf_node_descriptors(65000, 1, &[10, 0, 0, 1]);
    let remote = ospf_node_descriptors(65001, 2, &[10, 0, 0, 2]);

    // fe80::1 in TLV 261 with no TLV 258, and 169.254.0.1 in TLV 260 with no TLV 258.
    let link_local_v6 = "fe80::1".parse::<Ipv6Addr>().unwrap();
    let wire_261 = link_wire(&local, &remote, &tlv(261, &link_local_v6.octets()));
    let parsed_261 =
        assert_mp_reach_raw_exact(&mp_reach(&[10, 0, 0, 1], &wire_261), "fe80::1 in 261");
    assert!(
        mp_reach_warning_reason(&parsed_261).contains("is link-local"),
        "expected link-local prohibition for TLV 261"
    );

    let wire_260 = link_wire(&local, &remote, &tlv(260, &[169, 254, 0, 1]));
    let parsed_260 =
        assert_mp_reach_raw_exact(&mp_reach(&[10, 0, 0, 1], &wire_260), "169.254.0.1 in 260");
    assert!(
        mp_reach_warning_reason(&parsed_260).contains("is link-local"),
        "expected link-local prohibition for TLV 260"
    );
}

// ---------------------------------------------------------------------------
// Follow-up #384: Malformed-descriptor and framing guards
// ---------------------------------------------------------------------------

#[test]
fn malformed_bgp_ls_descriptors_and_framing_are_raw_retained() {
    let local = ospf_node_descriptors(65000, 1, &[10, 0, 0, 1]);
    let remote = ospf_node_descriptors(65001, 2, &[10, 0, 0, 2]);
    let valid_subtlv = tlv(512, &65000u32.to_be_bytes());

    let container_256_overrun = {
        let mut payload = vec![3]; // OSPFv2
        payload.extend_from_slice(&0u64.to_be_bytes());
        payload.extend_from_slice(&256u16.to_be_bytes());
        payload.extend_from_slice(&20u16.to_be_bytes()); // claims 20, only 8 follow
        payload.extend_from_slice(&valid_subtlv);
        mp_reach(&[10, 0, 0, 1], &nlri(1, &payload))
    };

    let node_subtlv_overrun = {
        let mut bad_subtlv = Vec::new();
        bad_subtlv.extend_from_slice(&515u16.to_be_bytes());
        bad_subtlv.extend_from_slice(&8u16.to_be_bytes()); // claims 8, only 4 follow
        bad_subtlv.extend_from_slice(&[10, 0, 0, 1]);
        mp_reach(
            &[10, 0, 0, 1],
            &nlri(1, &node_payload_with_local_descriptors(&bad_subtlv)),
        )
    };

    let trailing_tlv_after_node_local = {
        let mut payload = node_payload_with_local_descriptors(&local);
        payload.extend_from_slice(&tlv(999, &[1, 2]));
        mp_reach(&[10, 0, 0, 1], &nlri(1, &payload))
    };

    let proto_0 = {
        let mut wire = bytes(GOBGP_NODE).to_vec();
        wire[4] = 0;
        mp_reach(&[10, 0, 0, 1], &wire)
    };
    let proto_10 = {
        let mut wire = bytes(GOBGP_NODE).to_vec();
        wire[4] = 10;
        mp_reach(&[10, 0, 0, 1], &wire)
    };

    // Valid Link-State Node NLRI whose octets also frame cleanly as classic
    // IPv4 prefixes if AFI 1 / SAFI 71 or 72 ever falls through to
    // `parse_nlri_list`.
    let ls_shaped_nlri = nlri(
        1,
        &node_payload_with_local_descriptors(&tlv(515, &[10, 0, 0, 0])),
    );

    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("256 container length past NLRI body", container_256_overrun),
        (
            "Node sub-TLV length past 256 container",
            node_subtlv_overrun,
        ),
        (
            "Node sub-TLV 512 with length 2",
            mp_reach(
                &[10, 0, 0, 1],
                &nlri(
                    1,
                    &node_payload_with_local_descriptors(&tlv(512, &[0x00, 0x01])),
                ),
            ),
        ),
        (
            "Node sub-TLV 513 with length 2",
            mp_reach(
                &[10, 0, 0, 1],
                &nlri(
                    1,
                    &node_payload_with_local_descriptors(&tlv(513, &[0x00, 0x01])),
                ),
            ),
        ),
        (
            "Node sub-TLV 514 with length 2",
            mp_reach(
                &[10, 0, 0, 1],
                &nlri(
                    1,
                    &node_payload_with_local_descriptors(&tlv(514, &[0x00, 0x01])),
                ),
            ),
        ),
        (
            "Link identifiers 258 with length 4",
            mp_reach(
                &[10, 0, 0, 1],
                &link_wire(&local, &remote, &tlv(258, &[0, 0, 0, 1])),
            ),
        ),
        (
            "IPv4 neighbor address 260 with length 3",
            mp_reach(
                &[10, 0, 0, 1],
                &link_wire(&local, &remote, &tlv(260, &[10, 0, 0])),
            ),
        ),
        (
            "IPv6 interface address 261 with length 4",
            mp_reach(
                &[10, 0, 0, 1],
                &link_wire(&local, &remote, &tlv(261, &[0x20, 0x01, 0x0d, 0xb8])),
            ),
        ),
        (
            "IPv6 neighbor address 262 with length 4",
            mp_reach(
                &[10, 0, 0, 1],
                &link_wire(&local, &remote, &tlv(262, &[0x20, 0x01, 0x0d, 0xb8])),
            ),
        ),
        (
            "Link Descriptor TLV length overrun",
            mp_reach(
                &[10, 0, 0, 1],
                &link_wire(&local, &remote, &[0x01, 0x03, 0x00, 0x08, 10, 0, 0, 1]),
            ),
        ),
        (
            "Prefix Descriptor TLV length overrun",
            mp_reach(
                &[10, 0, 0, 1],
                &prefix_wire(3, &local, &[0x01, 0x09, 0x00, 0x08, 24, 192, 0, 2]),
            ),
        ),
        (
            "Link MT-ID 263 with length 1",
            mp_reach(
                &[10, 0, 0, 1],
                &link_wire(&local, &remote, &tlv(263, &[0x01])),
            ),
        ),
        (
            "Prefix MT-ID 263 with length 1",
            mp_reach(
                &[10, 0, 0, 1],
                &prefix_wire(
                    3,
                    &local,
                    &[tlv(263, &[0x01]), tlv(265, &[24, 192, 0, 2])].concat(),
                ),
            ),
        ),
        (
            "OSPF route type 264 with length 0",
            mp_reach(
                &[10, 0, 0, 1],
                &prefix_wire(
                    3,
                    &local,
                    &[tlv(264, &[]), tlv(265, &[24, 192, 0, 2])].concat(),
                ),
            ),
        ),
        (
            "IP Reachability 265 with length 0",
            mp_reach(&[10, 0, 0, 1], &prefix_wire(3, &local, &tlv(265, &[]))),
        ),
        (
            "Prefix length 33 on NLRI type 3",
            mp_reach(
                &[10, 0, 0, 1],
                &prefix_wire(3, &local, &tlv(265, &[33, 192, 0, 2, 0, 0])),
            ),
        ),
        (
            "Prefix length 129 on NLRI type 4",
            mp_reach(
                &[10, 0, 0, 1],
                &prefix_wire(
                    4,
                    &local,
                    &tlv(
                        265,
                        &[
                            129, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        ],
                    ),
                ),
            ),
        ),
        (
            "IPv4 /25 with first host bit set",
            mp_reach(
                &[10, 0, 0, 1],
                &prefix_wire(3, &local, &tlv(265, &[25, 192, 0, 2, 0x40])),
            ),
        ),
        ("Protocol-ID 0", proto_0),
        ("Protocol-ID 10", proto_10),
        (
            "24-octet VPN next hop in MP_REACH",
            mp_reach(&[0u8; 24], &bytes(GOBGP_NODE)),
        ),
        (
            "TLV after Node local descriptors outside 256 container",
            trailing_tlv_after_node_local,
        ),
        (
            "AFI 1 / SAFI 71 carrying Link-State-shaped NLRI",
            mp_reach_afi_safi(Afi::Ipv4, Safi::LinkState, &[10, 0, 0, 1], &ls_shaped_nlri),
        ),
        (
            "AFI 1 / SAFI 72 carrying Link-State-shaped NLRI",
            mp_reach_afi_safi(
                Afi::Ipv4,
                Safi::LinkStateVpn,
                &[10, 0, 0, 1],
                &ls_shaped_nlri,
            ),
        ),
    ];

    for (name, attr_wire) in &cases {
        assert_mp_reach_raw_exact(attr_wire, name);
    }
}

// ---------------------------------------------------------------------------
// Follow-up #385: Direct/Static Router-ID tolerance and MT-ID error classes
// ---------------------------------------------------------------------------

#[test]
fn direct_node_nlri_with_ten_octet_router_id_round_trips_exactly() {
    let router_id = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    let mut local = tlv(512, &65000u32.to_be_bytes());
    local.extend_from_slice(&tlv(515, &router_id));

    let mut payload = vec![ProtocolId::Direct as u8];
    payload.extend_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
    payload.extend_from_slice(&tlv(256, &local));
    let wire = update(&mp_reach(&[10, 0, 0, 1], &nlri(1, &payload)));

    let mut input = wire.clone();
    let parsed = parse_bgp_message(&mut input, false, &AsnLength::Bits32).unwrap();
    let BgpMessage::Update(parsed_update) = &parsed else {
        panic!("expected UPDATE");
    };
    let decoded = &ls_nlris(reach_nlri(parsed_update))[0];
    assert_eq!(decoded.protocol_id, ProtocolId::Direct);
    assert_eq!(
        decoded.local_node_descriptors.igp_router_id.as_deref(),
        Some(&router_id[..])
    );
    assert_eq!(
        parsed.encode(AsnLength::Bits32).unwrap().as_ref(),
        wire.as_ref(),
        "a Direct Node NLRI with a 10-octet TLV 515 must decode and re-encode byte-exactly"
    );
}

#[test]
fn direct_link_nlri_with_reserved_mt_id_bits_is_raw_retained() {
    let local = ospf_node_descriptors(65000, 1, &[10, 0, 0, 1]);
    let remote = ospf_node_descriptors(65001, 2, &[10, 0, 0, 2]);
    let mut wire = link_wire(&local, &remote, &tlv(263, &0x1001u16.to_be_bytes()));
    wire[4] = ProtocolId::Direct as u8;
    assert_mp_reach_raw_exact(
        &mp_reach(&[10, 0, 0, 1], &wire),
        "Direct Link NLRI with MT-ID 0x1001",
    );
}
