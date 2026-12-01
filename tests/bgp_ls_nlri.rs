//! RFC 9552 BGP-LS NLRI wire-format regression tests.
//!
//! The NLRI byte vectors in this file were generated with GoBGP v3.37.0
//! (`LsAddrPrefix.Serialize`) from independently constructed Node, Link,
//! IPv4 Prefix, and IPv6 Prefix NLRIs. The full MP_REACH/MP_UNREACH and BGP
//! UPDATE wrappers are assembled from RFC 4760 and RFC 4271 fields in this
//! test, not by BGPKIT. See `tests/fixtures/bgp_ls/README.md` for provenance.
//!
//! At the time this test was added, the parser read the Local Node
//! Descriptors TLV *type* (256) as a length, so every conforming NLRI below
//! was rejected and the MP_REACH attribute was raw-retained. The encoder also
//! wrote a zero-length NLRI placeholder. These tests are expected to fail
//! against that baseline.

use bgpkit_parser::error::EncodingError;
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::messages::parse_bgp_message;
use bytes::Bytes;

const GOBGP_NODE: &str = include_str!("fixtures/bgp_ls/node.hex");
const GOBGP_LINK: &str = include_str!("fixtures/bgp_ls/link.hex");
const GOBGP_PREFIX4: &str = include_str!("fixtures/bgp_ls/prefix4.hex");
const GOBGP_PREFIX6: &str = include_str!("fixtures/bgp_ls/prefix6.hex");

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

fn mp_reach(next_hop: &[u8], nlri: &[u8]) -> Vec<u8> {
    let mut value = Vec::new();
    value.extend_from_slice(&(Afi::LinkState as u16).to_be_bytes());
    value.push(Safi::LinkState as u8);
    value.push(next_hop.len() as u8);
    value.extend_from_slice(next_hop);
    value.push(0); // RFC 4760 reserved octet
    value.extend_from_slice(nlri);
    attribute(0x80, u8::from(AttrType::MP_REACHABLE_NLRI), &value)
}

fn mp_reach_safi(safi: Safi, next_hop: &[u8], nlri: &[u8]) -> Vec<u8> {
    let mut value = Vec::new();
    value.extend_from_slice(&(Afi::LinkState as u16).to_be_bytes());
    value.push(safi as u8);
    value.push(next_hop.len() as u8);
    value.extend_from_slice(next_hop);
    value.push(0); // RFC 4760 reserved octet
    value.extend_from_slice(nlri);
    attribute(0x80, u8::from(AttrType::MP_REACHABLE_NLRI), &value)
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
    LinkStateNlri::new_prefix_nlri(
        NlriType::Ipv4TopologyPrefix,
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
            ip_reachability_information: Some("192.0.2.0/24".parse().unwrap()),
            ..Default::default()
        },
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
fn parses_ipv6_and_global_link_local_next_hops() {
    let ipv6_next_hop = "2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap();
    let link_local = "fe80::1".parse::<std::net::Ipv6Addr>().unwrap();

    let update = parse_update(
        &mp_reach(&ipv6_next_hop.octets(), &bytes(GOBGP_NODE)),
        false,
    );
    assert_eq!(
        reach_nlri(&update).next_hop,
        Some(NextHopAddress::Ipv6(ipv6_next_hop))
    );

    let mut pair = ipv6_next_hop.octets().to_vec();
    pair.extend_from_slice(&link_local.octets());
    let update = parse_update(&mp_reach(&pair, &bytes(GOBGP_NODE)), false);
    assert_eq!(
        reach_nlri(&update).next_hop,
        Some(NextHopAddress::Ipv6(ipv6_next_hop)),
        "the NLRI keeps the global half of an RFC 2545 pair"
    );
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
fn multi_topology_id_is_preserved_as_raw_tlv() {
    let mut nlri = bytes(GOBGP_LINK).to_vec();
    nlri.extend_from_slice(&263u16.to_be_bytes()); // Multi-Topology ID
    nlri.extend_from_slice(&4u16.to_be_bytes()); // two MT-IDs
    nlri.extend_from_slice(&[0, 1, 0, 2]);
    let payload_len = (nlri.len() - 4) as u16;
    nlri[2..4].copy_from_slice(&payload_len.to_be_bytes());

    let update = parse_update(&mp_reach(&[10, 0, 0, 1], &nlri), false);
    let ls = ls_nlris(reach_nlri(&update));
    assert_eq!(ls.len(), 1);
    let link = ls[0].link_descriptors.as_ref().expect("link descriptors");
    assert_eq!(link.multi_topology_id, None);
    assert!(link
        .unknown_tlvs
        .iter()
        .any(|tlv| tlv.tlv_type == 263 && tlv.value == vec![0, 1, 0, 2]));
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
fn encoder_rejects_empty_reachable_nlri() {
    let nlri = Nlri::new_link_state_reachable(
        Some("10.0.0.1".parse().unwrap()),
        Safi::LinkState,
        Vec::new(),
    );
    let err = encode_error(AttributeValue::MpReachNlri(nlri));
    assert!(
        matches!(err, EncodingError::Unencodable { field, .. } if field == "BGP-LS NLRI"),
        "{err:?}"
    );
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
