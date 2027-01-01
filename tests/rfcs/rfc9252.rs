//! Wire-level tests for RFC 9252 SRv6 Services TLVs in the BGP Prefix-SID
//! attribute (type 40).
//!
//! Covers SRv6 L3/L2 Service TLVs (§2), SID Information Sub-TLVs (§3.1),
//! SID Structure validation (§3.2.1), EVPN transposition and ESI Label
//! reconstruction (§4, §6.1), L3VPN behavior decoding (§5.1, §5.2), EVPN
//! route behavior decoding (§6.1-§6.5), duplicate Service TLV handling and
//! error handling (§7).

use super::common::*;
use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::attributes::parse_attributes;
use bgpkit_parser::parser::bgp::messages::parse_bgp_update_message;
use bgpkit_parser::{BgpkitParser, DiagnosticEvent};
use bytes::Bytes;
use std::io::Cursor;
use std::net::Ipv6Addr;

// ---------------------------------------------------------------------------
// Wire builders
// ---------------------------------------------------------------------------

fn tlv(tlv_type: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tlv_type];
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    out
}

fn sub_tlv(sub_tlv_type: u8, value: &[u8]) -> Vec<u8> {
    tlv(sub_tlv_type, value)
}

fn sub_sub_tlv(sub_sub_tlv_type: u8, value: &[u8]) -> Vec<u8> {
    tlv(sub_sub_tlv_type, value)
}

fn sid_structure_tlv(
    lbl: u8,
    lnl: u8,
    fl: u8,
    al: u8,
    transposition_length: u8,
    transposition_offset: u8,
) -> Vec<u8> {
    sub_sub_tlv(
        1,
        &[lbl, lnl, fl, al, transposition_length, transposition_offset],
    )
}

fn sid_information_sub_tlv(sid: Ipv6Addr, behavior: u16, structure: Option<Vec<u8>>) -> Vec<u8> {
    let mut value = vec![0u8]; // RESERVED1
    value.extend_from_slice(&sid.octets());
    value.push(0); // Svc SID Flags
    value.extend_from_slice(&behavior.to_be_bytes());
    value.push(0); // RESERVED2
    if let Some(structure) = structure {
        value.extend_from_slice(&structure);
    }
    sub_tlv(1, &value)
}

fn service_tlv(tlv_type: u8, sub_tlvs: &[Vec<u8>]) -> Vec<u8> {
    let mut value = vec![0u8]; // RESERVED
    for sub in sub_tlvs {
        value.extend_from_slice(sub);
    }
    tlv(tlv_type, &value)
}

fn service_tlv_raw(tlv_type: u8, value: &[u8]) -> Vec<u8> {
    tlv(tlv_type, value)
}

fn prefix_sid_attr(tlvs: &[Vec<u8>]) -> Vec<u8> {
    attr(0xC0, 40, &tlvs.concat())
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

fn prefix_sid(attributes: &Attributes) -> &BgpPrefixSidAttribute {
    attributes
        .iter()
        .find_map(|v| match v {
            AttributeValue::BgpPrefixSid(attr) => Some(attr),
            _ => None,
        })
        .expect("BgpPrefixSid attribute")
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

fn prefix_sid_warnings(attributes: &Attributes) -> Vec<&BgpValidationWarning> {
    attributes
        .validation_warnings()
        .iter()
        .filter(|w| w.code().starts_with("prefix_sid_"))
        .collect()
}

fn clean_origin_path() -> Vec<u8> {
    vec![
        0x40, 0x01, 0x01, 0x00, // ORIGIN = IGP
        0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xFB, 0xF0, // AS_PATH = [64496]
    ]
}

fn mp_reach_attr(afi: u16, safi: u8, next_hop: &[u8], nlri: &[u8]) -> Vec<u8> {
    let mut value = afi.to_be_bytes().to_vec();
    value.push(safi);
    value.push(next_hop.len() as u8);
    value.extend_from_slice(next_hop);
    value.push(0); // reserved
    value.extend_from_slice(nlri);
    attr(0x80, 14, &value)
}

fn evpn_nlri(route_type: u8, body: &[u8]) -> Vec<u8> {
    let mut nlri = vec![route_type, (8 + body.len()) as u8];
    nlri.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]); // RD
    nlri.extend_from_slice(body);
    nlri
}

fn evpn_update(nlri: &[u8], extra_attrs: &[u8]) -> BgpUpdateMessage {
    let next_hop = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let mut attrs = mp_reach_attr(25, 70, &next_hop, nlri);
    attrs.extend_from_slice(&clean_origin_path());
    attrs.extend_from_slice(extra_attrs);
    let body = update_body(&[], &attrs, &[]);
    parse_bgp_update_message(Bytes::from(body), false, &AsnLength::Bits32)
        .expect("parse EVPN UPDATE")
}

/// EVPN Route Type 1 per-ES body after the RD: non-zero ESI.
fn evpn_rt1_per_es_body() -> Vec<u8> {
    let mut body = vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 1]; // ESI
    body.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]); // Ethernet Tag ID = MAX-ET (per-ES)
    body.extend_from_slice(&[0, 0, 0x30]); // MPLS Label
    body
}

/// EVPN Route Type 1 per-EVI body after the RD: zero ESI, non-zero tag.
fn evpn_rt1_per_evi_body() -> Vec<u8> {
    let mut body = vec![0u8; 10]; // ESI = 0
    body.extend_from_slice(&[0, 0, 0, 1]); // Ethernet Tag ID = 1
    body.extend_from_slice(&[0, 0, 0]); // MPLS Label
    body
}

/// EVPN Route Type 1 per-EVI body with a multihomed non-zero ESI and a
/// non-MAX-ET tag (per-EVI per RFC 7432 §7.1).
fn evpn_rt1_per_evi_multihomed_body() -> Vec<u8> {
    let mut body = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9]; // non-zero ESI
    body.extend_from_slice(&[0, 0, 0, 100]); // Ethernet Tag ID = 100 (not MAX-ET)
    body.extend_from_slice(&[0, 0, 0x30]); // MPLS Label
    body
}

/// EVPN Route Type 4 (Ethernet Segment) body after the RD:
/// ESI (10) | IP Address Length (1) | Originating Router's IP (4).
fn evpn_rt4_body() -> Vec<u8> {
    let mut body = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9]; // ESI
    body.push(32); // IP Address Length
    body.extend_from_slice(&[192, 0, 2, 1]);
    body
}

/// EVPN Route Type 2 MAC-only body after the RD.
fn evpn_rt2_mac_only_body() -> Vec<u8> {
    let mut body = vec![0u8; 10]; // ESI
    body.extend_from_slice(&[0, 0, 0, 0]); // Ethernet Tag ID
    body.push(48); // MAC address length
    body.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    body.push(0); // IP address length = 0
    body.extend_from_slice(&[0, 0, 0x30]); // Label1
    body
}

/// EVPN Route Type 2 MAC+IP body after the RD (Label1 and Label2).
fn evpn_rt2_mac_ip_body() -> Vec<u8> {
    let mut body = vec![0u8; 10]; // ESI
    body.extend_from_slice(&[0, 0, 0, 0]); // Ethernet Tag ID
    body.push(48); // MAC address length
    body.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    body.push(32); // IP address length
    body.extend_from_slice(&[10, 0, 0, 1]);
    body.extend_from_slice(&[0, 0, 0x30]); // Label1 (L2 Service TLV)
    body.extend_from_slice(&[0, 0, 0x30]); // Label2 (L3 Service TLV)
    body
}

/// EVPN Route Type 5 IPv4 prefix body after the RD.
fn evpn_rt5_body() -> Vec<u8> {
    let mut body = vec![0u8; 10]; // ESI
    body.extend_from_slice(&[0, 0, 0, 0]); // Ethernet Tag ID
    body.push(24); // IP prefix length
    body.extend_from_slice(&[10, 0, 0, 0]);
    body.extend_from_slice(&[0, 0, 0, 0]); // GW IP
    body.extend_from_slice(&[0, 0, 0x30]); // MPLS Label
    body
}

fn valid_structure() -> Vec<u8> {
    sid_structure_tlv(32, 16, 16, 0, 0, 0)
}

fn clean_l3_update(nlri: &[u8], attr40: &[u8]) -> BgpUpdateMessage {
    let mut attrs = mp_reach_attr(
        25,
        70,
        &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        nlri,
    );
    attrs.extend_from_slice(&clean_origin_path());
    attrs.extend_from_slice(attr40);
    let body = update_body(&[], &attrs, &[]);
    parse_bgp_update_message(Bytes::from(body), false, &AsnLength::Bits32)
        .expect("parse EVPN UPDATE")
}

// ---------------------------------------------------------------------------
// §3.1 SRv6 SID Information Sub-TLV
// ---------------------------------------------------------------------------

#[test]
fn rfc9252_3_1_9_opaque_endpoint_behavior() {
    let sid = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
    let wire = prefix_sid_attr(&[service_tlv(
        5,
        &[sid_information_sub_tlv(
            sid,
            0xFFFF,
            Some(valid_structure()),
        )],
    )]);
    let attributes = parse_attrs(&wire, None, None);
    let service = prefix_sid(&attributes).srv6_l3_service().expect("L3 TLV");
    let info = service.sid_information().expect("SID Information");
    assert_eq!(info.endpoint_behavior, Srv6EndpointBehavior::Opaque);
    assert_eq!(info.endpoint_behavior_code(), 0xFFFF);
    assert_eq!(info.sid, sid);
    assert!(!info.is_ignored());
    assert!(prefix_sid_warnings(&attributes).is_empty());
}

#[test]
fn rfc9252_3_1_13_first_sid_information_used() {
    let sid_a = "2001:db8::a".parse::<Ipv6Addr>().unwrap();
    let sid_b = "2001:db8::b".parse::<Ipv6Addr>().unwrap();
    let wire = prefix_sid_attr(&[service_tlv(
        5,
        &[
            sid_information_sub_tlv(sid_a, 19, Some(valid_structure())),
            sid_information_sub_tlv(sid_b, 19, Some(valid_structure())),
        ],
    )]);
    let attributes = parse_attrs(&wire, None, None);
    let service = prefix_sid(&attributes).srv6_l3_service().expect("L3 TLV");
    let infos = service.sid_informations();
    assert_eq!(infos.len(), 2);
    assert_eq!(infos[0].sid, sid_a);
    assert_eq!(infos[1].sid, sid_b);
    assert_eq!(service.sid_information().expect("first SID").sid, sid_a);
    assert_eq!(
        service
            .effective_sid_information()
            .expect("effective SID")
            .sid,
        sid_a
    );
    assert!(prefix_sid_warnings(&attributes).is_empty());
}

#[test]
fn rfc9252_3_2_unknown_sub_tlv_preserved() {
    let unknown_sub = sub_tlv(0x42, &[1, 2, 3]);
    let unknown_sub_sub = sub_sub_tlv(0x43, &[9, 9]);
    let sid = "2001:db8::2".parse::<Ipv6Addr>().unwrap();
    let mut info_value = vec![0u8];
    info_value.extend_from_slice(&sid.octets());
    info_value.push(0);
    info_value.extend_from_slice(&19u16.to_be_bytes());
    info_value.push(0);
    info_value.extend_from_slice(&unknown_sub_sub);
    let info_with_unknown = sub_tlv(1, &info_value);
    let wire = prefix_sid_attr(&[service_tlv(5, &[unknown_sub.clone(), info_with_unknown])]);
    let attributes = parse_attrs(&wire, None, None);
    let attr = prefix_sid(&attributes);
    let service = attr.srv6_l3_service().expect("L3 TLV");
    assert!(service.sub_tlvs.iter().any(|sub| matches!(
        sub,
        Srv6ServiceSubTlv::Unknown { sub_tlv_type: 0x42, value } if value == &[1, 2, 3]
    )));
    let info = service.sid_information().expect("SID Information");
    assert!(info.sub_sub_tlvs.iter().any(|sub| matches!(
        sub,
        Srv6ServiceDataSubSubTlv::Unknown { sub_sub_tlv_type: 0x43, value } if value == &[9, 9]
    )));
    assert_eq!(
        attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(wire)
    );
    assert!(prefix_sid_warnings(&attributes).is_empty());
}

// ---------------------------------------------------------------------------
// §3.2.1 SRv6 SID Structure Sub-Sub-TLV validation
// ---------------------------------------------------------------------------

#[test]
fn rfc9252_3_2_1_15_transposed_bits_must_be_zero() {
    // Valid structure: LBL=32,LNL=32,FL=16,AL=16 (sum 96 >= 64+16), TL=16, TO=64.
    let structure = sid_structure_tlv(32, 32, 16, 16, 16, 64);
    let nonzero_sid = Ipv6Addr::from(1u128 << 48); // bit inside [64, 80)
    let wire = prefix_sid_attr(&[service_tlv(
        5,
        &[sid_information_sub_tlv(
            nonzero_sid,
            24,
            Some(structure.clone()),
        )],
    )]);
    let attributes = parse_attrs(&wire, None, None);
    assert_warning(
        &attributes,
        "prefix_sid_invalid_sid_structure",
        ValidationAction::None,
    );
    assert!(warning(&attributes, "prefix_sid_invalid_sid_structure")
        .unwrap()
        .to_string()
        .contains("non-zero bits"));

    // Clean control: SID bits in the transposed range are zero.
    let wire = prefix_sid_attr(&[service_tlv(
        5,
        &[sid_information_sub_tlv(
            Ipv6Addr::UNSPECIFIED,
            24,
            Some(structure),
        )],
    )]);
    let attributes = parse_attrs(&wire, None, None);
    assert!(prefix_sid_warnings(&attributes).is_empty());
}

#[test]
fn rfc9252_3_2_1_16_zero_transposition_length_offset() {
    // TL=0 with TO=8 is invalid.
    let structure = sid_structure_tlv(32, 16, 16, 0, 0, 8);
    let wire = prefix_sid_attr(&[service_tlv(
        5,
        &[sid_information_sub_tlv(
            Ipv6Addr::UNSPECIFIED,
            19,
            Some(structure),
        )],
    )]);
    let attributes = parse_attrs(&wire, None, None);
    assert_warning(
        &attributes,
        "prefix_sid_invalid_sid_structure",
        ValidationAction::None,
    );
    assert!(warning(&attributes, "prefix_sid_invalid_sid_structure")
        .unwrap()
        .to_string()
        .contains("Transposition Offset 8"));

    // Clean control: TL=0 and TO=0.
    let structure = sid_structure_tlv(32, 16, 16, 0, 0, 0);
    let wire = prefix_sid_attr(&[service_tlv(
        5,
        &[sid_information_sub_tlv(
            Ipv6Addr::UNSPECIFIED,
            19,
            Some(structure),
        )],
    )]);
    let attributes = parse_attrs(&wire, None, None);
    assert!(prefix_sid_warnings(&attributes).is_empty());
}

#[test]
fn rfc9252_3_2_1_17_structure_length_bounds() {
    // sum LBL+LNL+FL+AL = 64+32+40+0 = 136 > 128: invalid.
    let over = sid_structure_tlv(64, 32, 40, 0, 0, 0);
    let wire = prefix_sid_attr(&[service_tlv(
        5,
        &[sid_information_sub_tlv(
            Ipv6Addr::UNSPECIFIED,
            19,
            Some(over),
        )],
    )]);
    let attributes = parse_attrs(&wire, None, None);
    assert_warning(
        &attributes,
        "prefix_sid_invalid_sid_structure",
        ValidationAction::None,
    );

    // sum 64 < TO+TL 64+16=80: invalid.
    let short = sid_structure_tlv(32, 16, 16, 0, 16, 64);
    let wire = prefix_sid_attr(&[service_tlv(
        5,
        &[sid_information_sub_tlv(
            Ipv6Addr::UNSPECIFIED,
            19,
            Some(short),
        )],
    )]);
    let attributes = parse_attrs(&wire, None, None);
    assert_warning(
        &attributes,
        "prefix_sid_invalid_sid_structure",
        ValidationAction::None,
    );

    // Clean control: sum 64 == TO+TL 48+16 (RFC 9252 errata 7817 allows equality).
    let boundary = sid_structure_tlv(32, 16, 16, 0, 16, 48);
    let wire = prefix_sid_attr(&[service_tlv(
        5,
        &[sid_information_sub_tlv(
            Ipv6Addr::UNSPECIFIED,
            19,
            Some(boundary),
        )],
    )]);
    let attributes = parse_attrs(&wire, None, None);
    assert!(prefix_sid_warnings(&attributes).is_empty());
}

#[test]
fn rfc9252_3_2_1_19_argument_length_zero_for_no_argument_behavior() {
    // End.DX2 has no argument: AL=16 is invalid.
    let structure = sid_structure_tlv(32, 16, 16, 16, 0, 0);
    let wire = prefix_sid_attr(&[service_tlv(
        5,
        &[sid_information_sub_tlv(
            Ipv6Addr::UNSPECIFIED,
            21,
            Some(structure),
        )],
    )]);
    let attributes = parse_attrs(&wire, None, None);
    assert_warning(
        &attributes,
        "prefix_sid_invalid_sid_structure",
        ValidationAction::None,
    );

    // Clean control: End.DX2 with AL=0.
    let structure = sid_structure_tlv(32, 16, 16, 0, 0, 0);
    let wire = prefix_sid_attr(&[service_tlv(
        5,
        &[sid_information_sub_tlv(
            Ipv6Addr::UNSPECIFIED,
            21,
            Some(structure),
        )],
    )]);
    let attributes = parse_attrs(&wire, None, None);
    assert!(prefix_sid_warnings(&attributes).is_empty());
}

#[test]
fn rfc9252_3_2_1_20_unknown_behavior_with_arguments_ignored() {
    let structure = sid_structure_tlv(32, 16, 16, 16, 0, 0);
    let wire = prefix_sid_attr(&[service_tlv(
        5,
        &[sid_information_sub_tlv(
            Ipv6Addr::UNSPECIFIED,
            0x1234,
            Some(structure),
        )],
    )]);
    let attributes = parse_attrs(&wire, None, None);
    assert_warning(
        &attributes,
        "prefix_sid_ignored_sid_with_arguments",
        ValidationAction::None,
    );
    match warning(&attributes, "prefix_sid_ignored_sid_with_arguments") {
        Some(BgpValidationWarning::PrefixSidIgnoredSidWithArguments {
            endpoint_behavior,
            argument_length,
        }) => {
            assert_eq!(*endpoint_behavior, 0x1234);
            assert_eq!(*argument_length, 16);
        }
        other => panic!("unexpected warning: {other:?}"),
    }
    let service = prefix_sid(&attributes).srv6_l3_service().expect("L3 TLV");
    let info = service.sid_information().expect("SID Information");
    assert_eq!(
        info.endpoint_behavior,
        Srv6EndpointBehavior::Unknown(0x1234)
    );
    assert!(info.is_ignored());
    assert!(service.effective_sid_information().is_none());

    // Clean control: unknown behavior with AL=0 is not invalid and not ignored.
    let structure = sid_structure_tlv(32, 16, 16, 0, 0, 0);
    let wire = prefix_sid_attr(&[service_tlv(
        5,
        &[sid_information_sub_tlv(
            Ipv6Addr::UNSPECIFIED,
            0x1234,
            Some(structure),
        )],
    )]);
    let attributes = parse_attrs(&wire, None, None);
    assert!(prefix_sid_warnings(&attributes).is_empty());
    let service = prefix_sid(&attributes).srv6_l3_service().expect("L3 TLV");
    assert!(!service.sid_information().expect("SID").is_ignored());
    assert!(service.effective_sid_information().is_some());
}

#[test]
fn rfc9252_3_2_1_21_known_behavior_argument_consistency() {
    let cases = [
        // (behavior code, AL, expect_invalid)
        (19u16, 16u8, true), // End.DT4 has no argument
        (24, 16, false),     // End.DT2M takes Arg.FE2
        (24, 0, false),      // End.DT2M with no ARG (RFC 9819 §3.2)
    ];
    for (behavior, al, expect_invalid) in cases {
        let lbl_lnl_fl = 32u16 + 16 + 16;
        let sum = lbl_lnl_fl + u16::from(al);
        let structure = sid_structure_tlv(32, 16, 16, al, 0, 0);
        assert!(sum <= 128);
        let wire = prefix_sid_attr(&[service_tlv(
            5,
            &[sid_information_sub_tlv(
                Ipv6Addr::UNSPECIFIED,
                behavior,
                Some(structure),
            )],
        )]);
        let attributes = parse_attrs(&wire, None, None);
        let has_invalid = warning(&attributes, "prefix_sid_invalid_sid_structure").is_some();
        assert_eq!(
            has_invalid,
            expect_invalid,
            "behavior {behavior} AL {al} warnings: {:?}",
            attributes.validation_warnings()
        );
    }
}

// ---------------------------------------------------------------------------
// §4 / §6.1.1 EVPN ESI Label transposition reconstruction
// ---------------------------------------------------------------------------

#[test]
fn rfc9252_4_23_evpn_esi_label_transposition_reconstruction() {
    // SID Structure for per-ES transposition of the 24-bit Arg.FE2:
    // LBL=32, LNL=16, FL=16, AL=24, TL=24, TO=64 (sum 88 == TO+TL).
    let structure = sid_structure_tlv(32, 16, 16, 24, 24, 64);
    let attr40 = prefix_sid_attr(&[service_tlv(
        6,
        &[sid_information_sub_tlv(
            Ipv6Addr::UNSPECIFIED,
            24,
            Some(structure),
        )],
    )]);
    // ESI Label extended community (type 0x06, subtype 0x01), ESI Label = 0x00ABCD.
    let esi_label_ec = [0x06, 0x01, 0x00, 0x00, 0x00, 0x00, 0xab, 0xcd];
    let mut extra = attr(0xC0, 16, &esi_label_ec);
    extra.extend_from_slice(&attr40);
    let update = evpn_update(&evpn_nlri(1, &evpn_rt1_per_es_body()), &extra);

    assert!(prefix_sid_warnings(&update.attributes).is_empty());
    let communities = update
        .attributes
        .iter()
        .find_map(|v| match v {
            AttributeValue::ExtendedCommunities(c) => Some(c),
            _ => None,
        })
        .expect("Extended Communities attribute");
    let label = communities
        .iter()
        .find_map(|c| c.evpn_esi_label())
        .expect("ESI Label extended community");
    assert_eq!(label, 0x0000_ABCD);

    let service = prefix_sid(&update.attributes)
        .srv6_l2_service()
        .expect("L2 Service TLV");
    let info = service.sid_information().expect("SID Information");
    assert_eq!(info.sid, Ipv6Addr::UNSPECIFIED);
    let reconstructed = info
        .reconstruct_sid_with_label(label)
        .expect("reconstructed SID");
    assert_eq!(
        reconstructed,
        Ipv6Addr::from(u128::from(0x0000_ABCDu32) << 40)
    );
}

// ---------------------------------------------------------------------------
// §5.1 / §5.2 L3VPN over SRv6
// ---------------------------------------------------------------------------

#[test]
fn rfc9252_5_1_29_vpn_transposition_length_limit() {
    // TL=24 with FL=24: total 64 >= 32+24, but VPN label field limits TL to 20.
    let structure = sid_structure_tlv(32, 8, 24, 0, 24, 32);
    let sid = Ipv6Addr::UNSPECIFIED;
    let wire = prefix_sid_attr(&[service_tlv(
        5,
        &[sid_information_sub_tlv(sid, 19, Some(structure))],
    )]);
    let attributes = parse_attrs(&wire, Some(Afi::Ipv4), Some(Safi::MplsVpn));
    assert_warning(
        &attributes,
        "prefix_sid_invalid_sid_structure",
        ValidationAction::None,
    );
    assert!(warning(&attributes, "prefix_sid_invalid_sid_structure")
        .unwrap()
        .to_string()
        .contains("<= 20"));

    // Clean control: TL=20 <= 20 and <= FL=24.
    let structure = sid_structure_tlv(32, 8, 24, 0, 20, 32);
    let wire = prefix_sid_attr(&[service_tlv(
        5,
        &[sid_information_sub_tlv(sid, 19, Some(structure))],
    )]);
    let attributes = parse_attrs(&wire, Some(Afi::Ipv4), Some(Safi::MplsVpn));
    assert!(prefix_sid_warnings(&attributes).is_empty());
}

#[test]
fn rfc9252_5_1_30_ipv4_vpn_endpoint_behaviors() {
    let cases = [
        (17u16, Srv6EndpointBehavior::EndDx4),
        (19, Srv6EndpointBehavior::EndDt4),
        (20, Srv6EndpointBehavior::EndDt46),
    ];
    for (code, expected) in cases {
        let wire = prefix_sid_attr(&[service_tlv(
            5,
            &[sid_information_sub_tlv(
                "2001:db8::10".parse().unwrap(),
                code,
                Some(valid_structure()),
            )],
        )]);
        let attributes = parse_attrs(&wire, Some(Afi::Ipv4), Some(Safi::MplsVpn));
        let info = prefix_sid(&attributes)
            .srv6_l3_service()
            .expect("L3 Service TLV")
            .sid_information()
            .expect("SID Information")
            .endpoint_behavior;
        assert_eq!(info, expected);
        assert!(prefix_sid_warnings(&attributes).is_empty());
    }
}

#[test]
fn rfc9252_5_2_32_ipv6_vpn_endpoint_behaviors() {
    let cases = [
        (16u16, Srv6EndpointBehavior::EndDx6),
        (18, Srv6EndpointBehavior::EndDt6),
        (20, Srv6EndpointBehavior::EndDt46),
    ];
    for (code, expected) in cases {
        let wire = prefix_sid_attr(&[service_tlv(
            5,
            &[sid_information_sub_tlv(
                "2001:db8::20".parse().unwrap(),
                code,
                Some(valid_structure()),
            )],
        )]);
        let attributes = parse_attrs(&wire, Some(Afi::Ipv6), Some(Safi::MplsVpn));
        let info = prefix_sid(&attributes)
            .srv6_l3_service()
            .expect("L3 Service TLV")
            .sid_information()
            .expect("SID Information")
            .endpoint_behavior;
        assert_eq!(info, expected);
        assert!(prefix_sid_warnings(&attributes).is_empty());
    }
}

// ---------------------------------------------------------------------------
// §6.1 EVPN Ethernet A-D per ES / per EVI
// ---------------------------------------------------------------------------

#[test]
fn rfc9252_6_1_1_40_evpn_ad_per_es_transposition_limit() {
    // Per-ES: TL=32 > 24 (AL=32, FL=16, sum 96 >= 32+32).
    let structure = sid_structure_tlv(32, 16, 16, 32, 32, 32);
    let attr40 = prefix_sid_attr(&[service_tlv(
        6,
        &[sid_information_sub_tlv(
            Ipv6Addr::UNSPECIFIED,
            24,
            Some(structure),
        )],
    )]);
    let update = evpn_update(&evpn_nlri(1, &evpn_rt1_per_es_body()), &attr40);
    assert_warning(
        &update.attributes,
        "prefix_sid_invalid_sid_structure",
        ValidationAction::None,
    );
    assert!(
        warning(&update.attributes, "prefix_sid_invalid_sid_structure")
            .unwrap()
            .to_string()
            .contains("<= 24")
    );

    // Clean control: TL=24 <= 24 and <= AL=24.
    let structure = sid_structure_tlv(32, 16, 16, 24, 24, 32);
    let attr40 = prefix_sid_attr(&[service_tlv(
        6,
        &[sid_information_sub_tlv(
            Ipv6Addr::UNSPECIFIED,
            24,
            Some(structure),
        )],
    )]);
    let update = evpn_update(&evpn_nlri(1, &evpn_rt1_per_es_body()), &attr40);
    assert!(prefix_sid_warnings(&update.attributes).is_empty());
}

#[test]
fn rfc9252_6_1_1_41_evpn_ad_per_es_end_dt2m() {
    let attr40 = prefix_sid_attr(&[service_tlv(
        6,
        &[sid_information_sub_tlv(
            "2001:db8::30".parse().unwrap(),
            24,
            Some(sid_structure_tlv(32, 16, 16, 0, 0, 0)),
        )],
    )]);
    let update = evpn_update(&evpn_nlri(1, &evpn_rt1_per_es_body()), &attr40);
    let service = prefix_sid(&update.attributes)
        .srv6_l2_service()
        .expect("L2 Service TLV");
    let info = service.sid_information().expect("SID Information");
    assert_eq!(info.endpoint_behavior, Srv6EndpointBehavior::EndDt2M);
    assert!(prefix_sid_warnings(&update.attributes).is_empty());
}

#[test]
fn rfc9252_6_1_2_43_evpn_ad_per_evi_transposition_limit() {
    // Per-EVI: TL=32 > 24 and > FL=16.
    let structure = sid_structure_tlv(32, 32, 16, 0, 32, 16);
    let attr40 = prefix_sid_attr(&[service_tlv(
        6,
        &[sid_information_sub_tlv(
            Ipv6Addr::UNSPECIFIED,
            21,
            Some(structure),
        )],
    )]);
    let update = evpn_update(&evpn_nlri(1, &evpn_rt1_per_evi_body()), &attr40);
    assert_warning(
        &update.attributes,
        "prefix_sid_invalid_sid_structure",
        ValidationAction::None,
    );

    // Clean control: TL=16 <= 24 and <= FL=16.
    let structure = sid_structure_tlv(32, 32, 16, 0, 16, 32);
    let attr40 = prefix_sid_attr(&[service_tlv(
        6,
        &[sid_information_sub_tlv(
            Ipv6Addr::UNSPECIFIED,
            21,
            Some(structure),
        )],
    )]);
    let update = evpn_update(&evpn_nlri(1, &evpn_rt1_per_evi_body()), &attr40);
    assert!(prefix_sid_warnings(&update.attributes).is_empty());
}

#[test]
fn rfc9252_6_1_2_44_evpn_ad_per_evi_endpoint_behaviors() {
    let cases = [
        (21u16, Srv6EndpointBehavior::EndDx2),
        (22, Srv6EndpointBehavior::EndDx2V),
        (23, Srv6EndpointBehavior::EndDt2U),
    ];
    for (code, expected) in cases {
        let wire = prefix_sid_attr(&[service_tlv(
            6,
            &[sid_information_sub_tlv(
                "2001:db8::31".parse().unwrap(),
                code,
                Some(valid_structure()),
            )],
        )]);
        let attributes = parse_attrs(&wire, Some(Afi::L2vpn), Some(Safi::Evpn));
        let info = prefix_sid(&attributes)
            .srv6_l2_service()
            .expect("L2 Service TLV")
            .sid_information()
            .expect("SID Information")
            .endpoint_behavior;
        assert_eq!(info, expected);
        assert!(prefix_sid_warnings(&attributes).is_empty());
    }
}

// ---------------------------------------------------------------------------
// §6.2 MAC/IP Advertisement route
// ---------------------------------------------------------------------------

#[test]
fn rfc9252_6_2_1_48_evpn_mac_only_l2_behaviors() {
    let cases = [
        (21u16, Srv6EndpointBehavior::EndDx2),
        (23, Srv6EndpointBehavior::EndDt2U),
    ];
    for (code, expected) in cases {
        let attr40 = prefix_sid_attr(&[service_tlv(
            6,
            &[sid_information_sub_tlv(
                "2001:db8::40".parse().unwrap(),
                code,
                Some(valid_structure()),
            )],
        )]);
        let update = evpn_update(&evpn_nlri(2, &evpn_rt2_mac_only_body()), &attr40);
        let service = prefix_sid(&update.attributes)
            .srv6_l2_service()
            .expect("L2 Service TLV");
        let info = service.sid_information().expect("SID Information");
        assert_eq!(info.endpoint_behavior, expected);
        assert!(prefix_sid_warnings(&update.attributes).is_empty());
    }
}

#[test]
fn rfc9252_6_2_2_51_52_evpn_mac_ip_l2_and_l3_sids() {
    let l2_sid = "2001:db8::50".parse::<Ipv6Addr>().unwrap();
    let l3_sid = "2001:db8::51".parse::<Ipv6Addr>().unwrap();
    let attr40 = prefix_sid_attr(&[
        service_tlv(
            6,
            &[sid_information_sub_tlv(l2_sid, 23, Some(valid_structure()))],
        ),
        service_tlv(
            5,
            &[sid_information_sub_tlv(l3_sid, 20, Some(valid_structure()))],
        ),
    ]);
    let update = evpn_update(&evpn_nlri(2, &evpn_rt2_mac_ip_body()), &attr40);

    let attr = prefix_sid(&update.attributes);
    let l2 = attr.srv6_l2_service().expect("L2 Service TLV");
    assert_eq!(l2.sid_information().expect("L2 SID").sid, l2_sid);
    assert_eq!(
        l2.sid_information().expect("L2 SID").endpoint_behavior,
        Srv6EndpointBehavior::EndDt2U
    );
    let l3 = attr.srv6_l3_service().expect("L3 Service TLV");
    assert_eq!(l3.sid_information().expect("L3 SID").sid, l3_sid);
    assert_eq!(
        l3.sid_information().expect("L3 SID").endpoint_behavior,
        Srv6EndpointBehavior::EndDt46
    );
    assert!(prefix_sid_warnings(&update.attributes).is_empty());
    assert_eq!(
        update
            .attributes
            .get_attr(AttrType::BGP_PREFIX_SID)
            .expect("Prefix-SID attribute")
            .encode(AsnLength::Bits32)
            .unwrap(),
        Bytes::from(attr40)
    );
}

// ---------------------------------------------------------------------------
// §6.5 IP Prefix route
// ---------------------------------------------------------------------------

#[test]
fn rfc9252_6_5_58_evpn_ip_prefix_l3_behaviors() {
    let cases = [
        (19u16, Srv6EndpointBehavior::EndDt4),
        (18, Srv6EndpointBehavior::EndDt6),
        (20, Srv6EndpointBehavior::EndDt46),
        (17, Srv6EndpointBehavior::EndDx4),
        (16, Srv6EndpointBehavior::EndDx6),
    ];
    for (code, expected) in cases {
        let attr40 = prefix_sid_attr(&[service_tlv(
            5,
            &[sid_information_sub_tlv(
                "2001:db8::60".parse().unwrap(),
                code,
                Some(valid_structure()),
            )],
        )]);
        let update = clean_l3_update(&evpn_nlri(5, &evpn_rt5_body()), &attr40);
        let service = prefix_sid(&update.attributes)
            .srv6_l3_service()
            .expect("L3 Service TLV");
        let info = service.sid_information().expect("SID Information");
        assert_eq!(info.endpoint_behavior, expected);
        assert!(prefix_sid_warnings(&update.attributes).is_empty());
    }
}

// ---------------------------------------------------------------------------
// §7 Error Handling
// ---------------------------------------------------------------------------

#[test]
fn rfc9252_7_60_61_duplicate_service_tlvs_use_first() {
    let sid_a = "2001:db8::70".parse::<Ipv6Addr>().unwrap();
    let sid_b = "2001:db8::71".parse::<Ipv6Addr>().unwrap();

    // Duplicate SRv6 L3 Service TLV (type 5).
    let wire = prefix_sid_attr(&[
        service_tlv(
            5,
            &[sid_information_sub_tlv(sid_a, 19, Some(valid_structure()))],
        ),
        service_tlv(
            5,
            &[sid_information_sub_tlv(sid_b, 19, Some(valid_structure()))],
        ),
    ]);
    let attributes = parse_attrs(&wire, Some(Afi::Ipv4), Some(Safi::MplsVpn));
    assert_warning(
        &attributes,
        "prefix_sid_duplicate_tlv",
        ValidationAction::None,
    );
    match warning(&attributes, "prefix_sid_duplicate_tlv") {
        Some(BgpValidationWarning::PrefixSidDuplicateTlv { tlv_type }) => {
            assert_eq!(*tlv_type, 5);
        }
        other => panic!("unexpected warning: {other:?}"),
    }
    assert_eq!(
        prefix_sid(&attributes)
            .srv6_l3_service()
            .expect("L3 Service TLV")
            .sid_information()
            .expect("SID Information")
            .sid,
        sid_a
    );
    assert_eq!(prefix_sid(&attributes).srv6_service_tlvs().len(), 2);
    assert_eq!(
        attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(wire)
    );

    // Duplicate SRv6 L2 Service TLV (type 6).
    let wire = prefix_sid_attr(&[
        service_tlv(
            6,
            &[sid_information_sub_tlv(sid_a, 21, Some(valid_structure()))],
        ),
        service_tlv(
            6,
            &[sid_information_sub_tlv(sid_b, 21, Some(valid_structure()))],
        ),
    ]);
    let attributes = parse_attrs(&wire, Some(Afi::L2vpn), Some(Safi::Evpn));
    assert_warning(
        &attributes,
        "prefix_sid_duplicate_tlv",
        ValidationAction::None,
    );
    match warning(&attributes, "prefix_sid_duplicate_tlv") {
        Some(BgpValidationWarning::PrefixSidDuplicateTlv { tlv_type }) => {
            assert_eq!(*tlv_type, 6);
        }
        other => panic!("unexpected warning: {other:?}"),
    }
    assert_eq!(
        prefix_sid(&attributes)
            .srv6_l2_service()
            .expect("L2 Service TLV")
            .sid_information()
            .expect("SID Information")
            .sid,
        sid_a
    );

    // Clean control: one L3 and one L2 Service TLV produce no duplicate finding.
    let control = prefix_sid_attr(&[
        service_tlv(
            5,
            &[sid_information_sub_tlv(sid_a, 19, Some(valid_structure()))],
        ),
        service_tlv(
            6,
            &[sid_information_sub_tlv(sid_b, 21, Some(valid_structure()))],
        ),
    ]);
    let attributes = parse_attrs(&control, Some(Afi::L2vpn), Some(Safi::Evpn));
    assert!(prefix_sid_warnings(&attributes).is_empty());
}

#[test]
fn rfc9252_7_62_malformed_srv6_service_tlv_treat_as_withdraw() {
    let mut malformed = Vec::new();
    // TLV Length 0 (< 1).
    malformed.push(service_tlv_raw(5, &[]));
    // Dangling two octets after RESERVED cannot form a Sub-TLV header.
    malformed.push(service_tlv_raw(5, &[0x00, 0x01, 0x02]));
    // Sub-TLV length overruns the enclosing SRv6 Service TLV.
    malformed.push(service_tlv_raw(5, &[0x00, 0x01, 0x00, 0x05, 0xaa, 0xbb]));
    // SRv6 SID Information Sub-TLV length 20 is less than the minimum 21.
    let mut short_info = vec![0x00, 0x01, 0x00, 20];
    short_info.extend_from_slice(&[0u8; 20]);
    malformed.push(service_tlv_raw(5, &short_info));
    // Sub-Sub-TLV length overruns the SID Information Sub-TLV.
    let mut sid_info_value = vec![0u8];
    sid_info_value.extend_from_slice(&Ipv6Addr::UNSPECIFIED.octets());
    sid_info_value.extend_from_slice(&[0, 0, 19, 0]); // flags, behavior, reserved
    sid_info_value.extend_from_slice(&[1, 0, 6, 0xaa, 0xbb]); // needs 6, only 2
    let sid_info = sub_tlv(1, &sid_info_value);
    let mut service_value = vec![0u8];
    service_value.extend_from_slice(&sid_info);
    malformed.push(service_tlv_raw(5, &service_value));

    for tlv in malformed {
        let wire = prefix_sid_attr(std::slice::from_ref(&tlv));
        let attributes = parse_attrs(&wire, None, None);
        assert_warning(
            &attributes,
            "prefix_sid_malformed_srv6_service_tlv",
            ValidationAction::TreatAsWithdraw,
        );
        assert_eq!(
            attributes.aggregate_validation_action(),
            ValidationAction::TreatAsWithdraw
        );
        let attr = prefix_sid(&attributes);
        assert_eq!(attr.tlvs.len(), 1);
        assert_eq!(attr.tlvs[0].tlv_type, 5);
        assert!(attr.srv6_l3_service().is_none());
    }

    // Clean control: valid L3 Service TLV produces no malformed finding.
    let clean = prefix_sid_attr(&[service_tlv(
        5,
        &[sid_information_sub_tlv(
            "2001:db8::80".parse().unwrap(),
            19,
            Some(valid_structure()),
        )],
    )]);
    let attributes = parse_attrs(&clean, None, None);
    assert!(prefix_sid_warnings(&attributes).is_empty());
    assert!(prefix_sid(&attributes).srv6_l3_service().is_some());
}

#[test]
fn rfc9252_7_63_global_route_transposition_must_be_zero() {
    // Global IPv6 (RFC 2545, AFI 2 / SAFI 1): no label field.
    let structure = sid_structure_tlv(32, 16, 16, 0, 16, 32);
    let wire = prefix_sid_attr(&[service_tlv(
        5,
        &[sid_information_sub_tlv(
            Ipv6Addr::UNSPECIFIED,
            18,
            Some(structure),
        )],
    )]);
    let attributes = parse_attrs(&wire, Some(Afi::Ipv6), Some(Safi::Unicast));
    assert_warning(
        &attributes,
        "prefix_sid_invalid_sid_structure",
        ValidationAction::None,
    );
    assert!(warning(&attributes, "prefix_sid_invalid_sid_structure")
        .unwrap()
        .to_string()
        .contains("must be 0"));

    // Clean control: TO=0 and TL=0 on the global family.
    let structure = sid_structure_tlv(32, 16, 16, 0, 0, 0);
    let wire = prefix_sid_attr(&[service_tlv(
        5,
        &[sid_information_sub_tlv(
            Ipv6Addr::UNSPECIFIED,
            18,
            Some(structure),
        )],
    )]);
    let attributes = parse_attrs(&wire, Some(Afi::Ipv6), Some(Safi::Unicast));
    assert!(prefix_sid_warnings(&attributes).is_empty());
}

// ---------------------------------------------------------------------------
// Diagnostic iterator path
// ---------------------------------------------------------------------------

#[test]
fn rfc9252_7_62_diagnostic_iterator_reports_malformed_srv6_tlv() {
    let mut attrs = vec![
        0x40, 0x01, 0x01, 0x00, // ORIGIN = IGP
        0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xFB, 0xF0, // AS_PATH = [64496]
        0x40, 0x03, 0x04, 192, 0, 2, 254, // NEXT_HOP
    ];
    attrs.extend_from_slice(&prefix_sid_attr(&[service_tlv_raw(5, &[])]));
    let wire = bgp4mp_update_wire(&[], &attrs, &[24, 203, 0, 113]);
    let mut iter = BgpkitParser::from_reader(Cursor::new(wire.clone())).into_diagnostic_iter();

    match iter.next().unwrap() {
        DiagnosticEvent::Record {
            record,
            raw,
            warnings,
            ..
        } => {
            let w = warnings
                .iter()
                .find(|w| w.code() == "prefix_sid_malformed_srv6_service_tlv")
                .expect("prefix-sid warning in diagnostic record");
            assert_eq!(w.action(), ValidationAction::TreatAsWithdraw);
            assert_eq!(raw.raw_bytes().as_ref(), wire.as_slice());
            match record.message {
                MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(message)) => match message.bgp_message {
                    BgpMessage::Update(update) => {
                        let attr = prefix_sid(&update.attributes);
                        assert_eq!(attr.tlvs.len(), 1);
                        assert!(attr.srv6_l3_service().is_none());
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
fn rfc9252_3_1_9_diagnostic_iterator_classic_ipv4_prefix_sid_is_family_gated() {
    let attrs = vec![
        0x40, 0x01, 0x01, 0x00, 0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xFB, 0xF0, 0x40, 0x03,
        0x04, 192, 0, 2, 254,
    ];
    let mut attrs = attrs;
    attrs.extend_from_slice(&prefix_sid_attr(&[
        tlv(1, &[0, 0, 0, 0, 0, 0, 10]),
        service_tlv(
            5,
            &[sid_information_sub_tlv(
                "2001:db8::90".parse().unwrap(),
                0xFFFF,
                Some(valid_structure()),
            )],
        ),
    ]));
    let wire = bgp4mp_update_wire(&[], &attrs, &[24, 203, 0, 113]);
    let mut iter = BgpkitParser::from_reader(Cursor::new(wire)).into_diagnostic_iter();
    match iter.next().unwrap() {
        DiagnosticEvent::Record { warnings, .. } => {
            // Classic IPv4 unicast NLRI is family (1, 1): Label-Index is
            // ignored for that family (RFC 8669 §3.1/§3.2).
            assert!(
                warnings.iter().any(|w| matches!(
                    w,
                    BgpValidationWarning::PrefixSidTlvIgnoredForFamily {
                        tlv_type: 1,
                        afi: 1,
                        safi: 1
                    }
                )),
                "unexpected warnings: {warnings:?}"
            );
        }
        event => panic!("expected record event, got {event:?}"),
    }
    assert!(iter.next().is_none());
}

#[test]
fn rfc9252_7_evpn_rt1_per_evi_multihomed_is_not_per_es() {
    // Multihomed non-zero ESI with a non-MAX-ET tag is a per-EVI route:
    // the per-ES `TL <= AL` rule does not apply (AL=0, TL=16 <= FL=16).
    let structure = sid_structure_tlv(32, 16, 16, 0, 16, 0);
    let attr40 = prefix_sid_attr(&[service_tlv(
        6,
        &[sid_information_sub_tlv(
            Ipv6Addr::UNSPECIFIED,
            10,
            Some(structure),
        )],
    )]);
    let update = evpn_update(&evpn_nlri(1, &evpn_rt1_per_evi_multihomed_body()), &attr40);
    assert!(prefix_sid_warnings(&update.attributes).is_empty());
}

#[test]
fn rfc9252_7_evpn_rt4_rejects_transposition() {
    // Route Type 4 has no label field: TO/TL must be 0 (RFC 9252 §7).
    let structure = sid_structure_tlv(32, 16, 16, 0, 16, 0);
    let attr40 = prefix_sid_attr(&[service_tlv(
        6,
        &[sid_information_sub_tlv(
            Ipv6Addr::UNSPECIFIED,
            0,
            Some(structure),
        )],
    )]);
    let update = evpn_update(&evpn_nlri(4, &evpn_rt4_body()), &attr40);
    assert_warning(
        &update.attributes,
        "prefix_sid_invalid_sid_structure",
        ValidationAction::None,
    );

    // Control: TO/TL = 0 is accepted.
    let structure = sid_structure_tlv(32, 16, 16, 0, 0, 0);
    let attr40 = prefix_sid_attr(&[service_tlv(
        6,
        &[sid_information_sub_tlv(
            Ipv6Addr::UNSPECIFIED,
            0,
            Some(structure),
        )],
    )]);
    let update = evpn_update(&evpn_nlri(4, &evpn_rt4_body()), &attr40);
    assert!(prefix_sid_warnings(&update.attributes).is_empty());
}

#[test]
fn rfc9252_6_1_2_evpn_rt1_tag_zero_is_per_evi_function_length_bound() {
    // VLAN-based / VLAN-bundle per-EVI Route Type 1 sets Ethernet Tag ID 0.
    // TL=16 > FL=8 must be flagged by the per-EVI FL bound.
    let mut body = vec![0u8; 10]; // ESI
    body.extend_from_slice(&[0, 0, 0, 0]); // Ethernet Tag ID = 0
    body.extend_from_slice(&[0, 0, 0x30]); // MPLS Label
    let structure = sid_structure_tlv(32, 16, 8, 0, 16, 40);
    let attr40 = prefix_sid_attr(&[service_tlv(
        6,
        &[sid_information_sub_tlv(
            Ipv6Addr::UNSPECIFIED,
            21,
            Some(structure),
        )],
    )]);
    let update = evpn_update(&evpn_nlri(1, &body), &attr40);
    assert_warning(
        &update.attributes,
        "prefix_sid_invalid_sid_structure",
        ValidationAction::None,
    );

    // Control: TL=8 <= FL=8 is clean.
    let structure = sid_structure_tlv(32, 16, 8, 0, 8, 48);
    let attr40 = prefix_sid_attr(&[service_tlv(
        6,
        &[sid_information_sub_tlv(
            Ipv6Addr::UNSPECIFIED,
            21,
            Some(structure),
        )],
    )]);
    let update = evpn_update(&evpn_nlri(1, &body), &attr40);
    assert!(prefix_sid_warnings(&update.attributes).is_empty());
}
