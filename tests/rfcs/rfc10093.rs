//! Wire-level tests for RFC 10093 Next Hop-Dependent Characteristics attribute
//! validation.

use super::common::*;
use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::attributes::parse_attributes;
use bgpkit_parser::parser::bgp::messages::parse_bgp_update_message;
use bgpkit_parser::{BgpkitParser, DiagnosticEvent};
use bytes::Bytes;
use std::io::Cursor;

/// RFC 8955 §4.3.1 example 1 Flow-Spec NLRI.
const FLOWSPEC_NLRI: &[u8] = &[
    0x0b, 0x01, 0x18, 0xc0, 0x00, 0x02, 0x03, 0x81, 0x06, 0x04, 0x81, 0x19,
];

/// ORIGIN = IGP, AS_PATH = [64512] (4-octet), NEXT_HOP = 192.0.2.2.
fn clean_ipv4_attrs() -> Vec<u8> {
    vec![
        0x40, 0x01, 0x01, 0x00, // ORIGIN = IGP
        0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xFB, 0xF0, // AS_PATH = [64512]
        0x40, 0x03, 0x04, 192, 0, 2, 2, // NEXT_HOP = 192.0.2.2
    ]
}

fn nhc_tlv(code: u16, value: &[u8]) -> Vec<u8> {
    let mut out = code.to_be_bytes().to_vec();
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    out
}

fn bgp_id_tlv(identifier: [u8; 4], asn: u32) -> Vec<u8> {
    let mut value = identifier.to_vec();
    value.extend_from_slice(&asn.to_be_bytes());
    nhc_tlv(3, &value)
}

fn nhc_value(afi: u16, safi: u8, next_hop: &[u8], tlvs: &[Vec<u8>]) -> Vec<u8> {
    let mut value = Vec::new();
    value.extend_from_slice(&afi.to_be_bytes());
    value.push(safi);
    value.push(next_hop.len() as u8);
    value.extend_from_slice(next_hop);
    for tlv in tlvs {
        value.extend_from_slice(tlv);
    }
    value
}

fn nhc_attr(value: &[u8]) -> Vec<u8> {
    attr(0xC0, 39, value)
}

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

fn parse_update(attrs: &[u8]) -> BgpUpdateMessage {
    let body = update_body(&[], attrs, &[24, 203, 0, 113]);
    parse_bgp_update_message(Bytes::from(body), false, &AsnLength::Bits32)
        .expect("parse UPDATE message")
}

fn nhc(attributes: &Attributes) -> &NhcAttribute {
    attributes
        .iter()
        .find_map(|v| match v {
            AttributeValue::Nhc(nhc) => Some(nhc),
            _ => None,
        })
        .expect("Nhc attribute")
}

fn warning<'a>(attributes: &'a Attributes, code: &str) -> Option<&'a BgpValidationWarning> {
    attributes
        .validation_warnings()
        .iter()
        .find(|w| w.code() == code)
}

// ---------------------------------------------------------------------------
// §2.1 Encoding
// ---------------------------------------------------------------------------

#[test]
fn rfc10093_2_1_1_duplicate_identical_characteristic_flagged() {
    let tlv = nhc_tlv(100, &[0x01, 0x02]);
    let cases: Vec<(Vec<Vec<u8>>, bool)> =
        vec![(vec![tlv.clone()], false), (vec![tlv.clone(), tlv], true)];

    for (tlvs, duplicate) in cases {
        let value = nhc_value(1, 1, &[192, 0, 2, 1], &tlvs);
        let wire = nhc_attr(&value);
        let attributes = parse_attrs(&wire, None, None);

        // Receivers must accept repeated instances and preserve them in order.
        assert_eq!(nhc(&attributes).characteristics.len(), tlvs.len());
        assert_eq!(
            attributes.encode(AsnLength::Bits32).unwrap(),
            Bytes::from(wire)
        );
        if duplicate {
            let w = warning(&attributes, "nhc_duplicate_characteristic")
                .expect("NhcDuplicateCharacteristic warning");
            assert!(matches!(
                w,
                BgpValidationWarning::NhcDuplicateCharacteristic { code: 100 }
            ));
            assert_eq!(w.action(), ValidationAction::None);
        } else {
            assert!(
                attributes.validation_warnings().is_empty(),
                "{:?}",
                attributes.validation_warnings()
            );
        }
    }
}

#[test]
fn rfc10093_2_1_4_out_of_order_characteristics_flagged() {
    let cases: Vec<(Vec<Vec<u8>>, bool)> = vec![
        // Ascending codes: clean.
        (
            vec![bgp_id_tlv([192, 0, 2, 9], 65000), nhc_tlv(5, &[0xaa])],
            false,
        ),
        // Equal codes are allowed by the ordering rule.
        (vec![nhc_tlv(5, &[0xaa]), nhc_tlv(5, &[0xbb])], false),
        // Descending codes: sender-side violation, receiver still accepts.
        (
            vec![nhc_tlv(5, &[0xaa]), bgp_id_tlv([192, 0, 2, 9], 65000)],
            true,
        ),
    ];

    for (tlvs, out_of_order) in cases {
        let value = nhc_value(1, 1, &[192, 0, 2, 1], &tlvs);
        let wire = nhc_attr(&value);
        let attributes = parse_attrs(&wire, None, None);

        assert_eq!(nhc(&attributes).characteristics.len(), tlvs.len());
        assert_eq!(
            attributes.encode(AsnLength::Bits32).unwrap(),
            Bytes::from(wire)
        );
        if out_of_order {
            let w = warning(&attributes, "nhc_characteristics_out_of_order")
                .expect("NhcCharacteristicsOutOfOrder warning");
            assert!(matches!(
                w,
                BgpValidationWarning::NhcCharacteristicsOutOfOrder
            ));
            assert_eq!(w.action(), ValidationAction::None);
        } else {
            assert!(
                attributes.validation_warnings().is_empty(),
                "{:?}",
                attributes.validation_warnings()
            );
        }
    }
}

// ---------------------------------------------------------------------------
// §2.2 Sending the NHC
// ---------------------------------------------------------------------------

#[test]
fn rfc10093_2_2_14_nhc_with_next_hop_less_nlri_flagged() {
    let value = nhc_value(1, 1, &[192, 0, 2, 1], &[bgp_id_tlv([192, 0, 2, 9], 65000)]);
    let nhc_wire = nhc_attr(&value);

    // Flow-Spec (AFI 1, SAFI 133) carries no next hop: NHC MUST NOT be sent with it.
    let mut fs_attrs = mp_reach_attr(1, u8::from(Safi::FlowSpec), &[], FLOWSPEC_NLRI);
    fs_attrs.extend_from_slice(&origin_as_path_attrs());
    fs_attrs.extend_from_slice(&nhc_wire);
    let update = parse_update_attrs(&fs_attrs);
    assert_eq!(
        update.attributes.validation_warnings(),
        &[BgpValidationWarning::NhcNextHopLessNlri { afi: 1, safi: 133 }]
    );
    assert_eq!(
        update.attributes.validation_warnings()[0].code(),
        "nhc_next_hop_less_nlri"
    );
    assert_eq!(
        update.attributes.validation_warnings()[0].action(),
        ValidationAction::None
    );
    assert_eq!(
        update
            .attributes
            .get_attr(AttrType::NEXT_HOP_DEPENDENT_CHARACTERISTIC)
            .expect("NHC attribute")
            .value
            .attr_code(),
        39
    );

    // The same declared family through parse_attributes (RIB entry context).
    let attributes = parse_attrs(&nhc_wire, Some(Afi::Ipv4), Some(Safi::FlowSpecL3Vpn));
    // SAFI 134 is not declared in the wire attribute; no MP_REACH is present,
    // so the declared family is used.
    assert!(matches!(
        attributes.validation_warnings(),
        [BgpValidationWarning::NhcNextHopLessNlri { afi: 1, safi: 134 }]
    ));

    // Control: a unicast MP_REACH whose next hop matches the NHC header.
    let mut unicast_attrs = mp_reach_attr(
        1,
        u8::from(Safi::Unicast),
        &[192, 0, 2, 1],
        &[24, 203, 0, 113],
    );
    unicast_attrs.extend_from_slice(&origin_as_path_attrs());
    unicast_attrs.extend_from_slice(&nhc_wire);
    let update = parse_update_attrs(&unicast_attrs);
    assert!(
        update.attributes.validation_warnings().is_empty(),
        "{:?}",
        update.attributes.validation_warnings()
    );
}

#[test]
fn rfc10093_2_2_1_15_link_local_next_hop_requires_bgp_id() {
    let link_local = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let cases: Vec<(Vec<Vec<u8>>, bool)> = vec![
        (vec![nhc_tlv(5, &[0xaa])], true),
        (
            vec![bgp_id_tlv([192, 0, 2, 9], 65000), nhc_tlv(5, &[0xaa])],
            false,
        ),
    ];

    for (tlvs, missing_bgp_id) in cases {
        let value = nhc_value(2, 1, &link_local, &tlvs);
        let wire = nhc_attr(&value);
        let attributes = parse_attrs(&wire, None, None);

        if missing_bgp_id {
            let w = warning(&attributes, "nhc_link_local_next_hop_without_bgp_id")
                .expect("NhcLinkLocalNextHopWithoutBgpId warning");
            assert!(matches!(
                w,
                BgpValidationWarning::NhcLinkLocalNextHopWithoutBgpId
            ));
            assert_eq!(w.action(), ValidationAction::AttributeDiscard);
            assert_eq!(nhc(&attributes).bgp_id(), None);
        } else {
            assert!(
                attributes.validation_warnings().is_empty(),
                "{:?}",
                attributes.validation_warnings()
            );
            assert!(nhc(&attributes).bgp_id().is_some());
        }
        assert_eq!(
            attributes.encode(AsnLength::Bits32).unwrap(),
            Bytes::from(wire)
        );
    }
}

// ---------------------------------------------------------------------------
// §2.3 Receiving the NHC
// ---------------------------------------------------------------------------

#[test]
fn rfc10093_2_3_23_nhc_next_hop_mismatch_flagged() {
    // UPDATE NEXT_HOP 192.0.2.2, NHC header next hop 192.0.2.1: mismatch.
    let value = nhc_value(1, 1, &[192, 0, 2, 1], &[bgp_id_tlv([192, 0, 2, 9], 65000)]);
    let mut mismatch_attrs = clean_ipv4_attrs();
    mismatch_attrs.extend_from_slice(&nhc_attr(&value));
    let update = parse_update(&mismatch_attrs);

    let w =
        warning(&update.attributes, "nhc_next_hop_mismatch").expect("NhcNextHopMismatch warning");
    assert!(matches!(
        w,
        BgpValidationWarning::NhcNextHopMismatch {
            update_next_hop,
            nhc_next_hop,
        } if update_next_hop == &vec![192, 0, 2, 2] && nhc_next_hop == &vec![192, 0, 2, 1]
    ));
    assert_eq!(w.action(), ValidationAction::AttributeDiscard);
    // The decoded NHC stays available for auditing and re-encodes losslessly.
    assert_eq!(nhc(&update.attributes).next_hop, vec![192, 0, 2, 1]);
    assert_eq!(
        update.attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(mismatch_attrs)
    );

    // Control: matching NHC header next hop produces no finding.
    let value = nhc_value(1, 1, &[192, 0, 2, 2], &[bgp_id_tlv([192, 0, 2, 9], 65000)]);
    let mut match_attrs = clean_ipv4_attrs();
    match_attrs.extend_from_slice(&nhc_attr(&value));
    let update = parse_update(&match_attrs);
    assert!(
        update.attributes.validation_warnings().is_empty(),
        "{:?}",
        update.attributes.validation_warnings()
    );

    // Control: an MP_REACH 32-octet next hop (global + link-local) matches an
    // NHC that carries only the global IPv6 address (semantic match).
    let mut next_hop = Vec::new();
    next_hop.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    next_hop.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let value = nhc_value(
        2,
        1,
        &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        &[bgp_id_tlv([192, 0, 2, 9], 65000)],
    );
    let mut ipv6_attrs = mp_reach_attr(
        2,
        u8::from(Safi::Unicast),
        &next_hop,
        &[32, 0x20, 0x01, 0x0d, 0xb8],
    );
    ipv6_attrs.extend_from_slice(&origin_as_path_attrs());
    ipv6_attrs.extend_from_slice(&nhc_attr(&value));
    let update = parse_update_attrs(&ipv6_attrs);
    assert!(
        update.attributes.validation_warnings().is_empty(),
        "{:?}",
        update.attributes.validation_warnings()
    );
}

#[test]
fn rfc10093_2_3_24_nhc_next_hop_mismatch_discards_nhc() {
    let value = nhc_value(1, 1, &[192, 0, 2, 1], &[bgp_id_tlv([192, 0, 2, 9], 65000)]);
    let mut attrs = clean_ipv4_attrs();
    attrs.extend_from_slice(&nhc_attr(&value));
    let update = parse_update(&attrs);

    let w =
        warning(&update.attributes, "nhc_next_hop_mismatch").expect("NhcNextHopMismatch warning");
    assert_eq!(w.action(), ValidationAction::AttributeDiscard);
    assert_eq!(
        update.attributes.aggregate_validation_action(),
        ValidationAction::AttributeDiscard
    );
    // The route is still announced.
    assert_eq!(update.announced_prefixes.len(), 1);
    assert_eq!(
        update
            .announced_prefixes
            .iter()
            .map(|p| p.prefix.to_string())
            .collect::<Vec<_>>(),
        vec!["203.0.113.0/24"]
    );
}

// ---------------------------------------------------------------------------
// §2.4 Attribute Error Handling
// ---------------------------------------------------------------------------

#[test]
fn rfc10093_2_4_35_malformed_characteristic_removed() {
    // Malformed BGPID TLV (length 4) alongside a valid unknown TLV.
    let malformed = nhc_tlv(3, &[0xaa, 0xbb, 0xcc, 0xdd]);
    let valid = nhc_tlv(5, &[0x01]);
    let value = nhc_value(1, 1, &[192, 0, 2, 1], &[malformed, valid.clone()]);
    let wire = nhc_attr(&value);
    let attributes = parse_attrs(&wire, None, None);

    let parsed = nhc(&attributes);
    assert_eq!(parsed.characteristics.len(), 1);
    assert_eq!(
        parsed.characteristics[0],
        NhcCharacteristic::Unknown {
            code: 5,
            value: vec![0x01],
        }
    );
    let w = warning(&attributes, "nhc_malformed_characteristic")
        .expect("NhcMalformedCharacteristic warning");
    assert!(matches!(
        w,
        BgpValidationWarning::NhcMalformedCharacteristic { code: 3, .. }
    ));
    assert_eq!(w.action(), ValidationAction::None);
    // Re-encoding drops the malformed TLV.
    let expected = nhc_attr(&nhc_value(
        1,
        1,
        &[192, 0, 2, 1],
        std::slice::from_ref(&valid),
    ));
    assert_eq!(
        attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(expected)
    );

    // Control: a well-formed BGPID TLV is kept.
    let value = nhc_value(
        1,
        1,
        &[192, 0, 2, 1],
        &[bgp_id_tlv([192, 0, 2, 9], 65000), valid],
    );
    let wire = nhc_attr(&value);
    let attributes = parse_attrs(&wire, None, None);
    assert_eq!(nhc(&attributes).characteristics.len(), 2);
    assert!(attributes.validation_warnings().is_empty());
    assert_eq!(
        attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(wire)
    );
}

// ---------------------------------------------------------------------------
// §3.3.1 Not Receiving the BGPID
// ---------------------------------------------------------------------------

#[test]
fn rfc10093_3_3_1_39_link_local_without_bgp_id_fails_match() {
    let link_local = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let value = nhc_value(2, 1, &link_local, &[nhc_tlv(5, &[0xaa])]);
    let wire = nhc_attr(&value);
    let attributes = parse_attrs(&wire, None, None);

    let w = warning(&attributes, "nhc_link_local_next_hop_without_bgp_id")
        .expect("NhcLinkLocalNextHopWithoutBgpId warning");
    assert_eq!(w.action(), ValidationAction::AttributeDiscard);
    assert_eq!(
        attributes.aggregate_validation_action(),
        ValidationAction::AttributeDiscard
    );
    assert_eq!(nhc(&attributes).bgp_id(), None);
}

// ---------------------------------------------------------------------------
// §3.4 BGPID Error Handling
// ---------------------------------------------------------------------------

#[test]
fn rfc10093_3_4_41_duplicate_bgp_id_disregarded() {
    let first = bgp_id_tlv([192, 0, 2, 9], 65000);
    let second = bgp_id_tlv([192, 0, 2, 10], 65001);

    let value = nhc_value(1, 1, &[192, 0, 2, 1], &[first.clone(), second]);
    let wire = nhc_attr(&value);
    let attributes = parse_attrs(&wire, None, None);

    let parsed = nhc(&attributes);
    assert_eq!(parsed.characteristics.len(), 1);
    assert_eq!(
        parsed.bgp_id(),
        Some((BgpIdentifier::from([192, 0, 2, 9]), Asn::new_32bit(65000)))
    );
    let w = warning(&attributes, "nhc_duplicate_bgp_id").expect("NhcDuplicateBgpId warning");
    assert!(matches!(w, BgpValidationWarning::NhcDuplicateBgpId));
    assert_eq!(w.action(), ValidationAction::None);
    // Only the first BGPID is propagated on re-encode.
    let expected = nhc_attr(&nhc_value(
        1,
        1,
        &[192, 0, 2, 1],
        std::slice::from_ref(&first),
    ));
    assert_eq!(
        attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(expected)
    );

    // Control: one BGPID round-trips byte-identically with no finding.
    let wire = nhc_attr(&nhc_value(1, 1, &[192, 0, 2, 1], &[first]));
    let attributes = parse_attrs(&wire, None, None);
    assert!(attributes.validation_warnings().is_empty());
    assert_eq!(
        attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(wire)
    );
}

#[test]
fn rfc10093_2_3_23_diagnostic_iterator_reports_nhc_mismatch() {
    let value = nhc_value(1, 1, &[192, 0, 2, 1], &[bgp_id_tlv([192, 0, 2, 9], 65000)]);
    let mut attrs = clean_ipv4_attrs();
    attrs.extend_from_slice(&nhc_attr(&value));
    let wire = bgp4mp_update_wire(&[], &attrs, &[24, 203, 0, 113]);
    let mut iter = BgpkitParser::from_reader(Cursor::new(wire.clone())).into_diagnostic_iter();

    match iter.next().expect("record event") {
        DiagnosticEvent::Record { warnings, raw, .. } => {
            let w = warnings
                .iter()
                .find(|w| w.code() == "nhc_next_hop_mismatch")
                .expect("nhc_next_hop_mismatch warning");
            assert_eq!(w.action(), ValidationAction::AttributeDiscard);
            assert_eq!(raw.raw_bytes().as_ref(), wire.as_slice());
        }
        event => panic!("expected record event, got {event:?}"),
    }
    assert!(iter.next().is_none());
}

#[test]
fn rfc10093_2_3_vpnv4_nhc_next_hop_match_is_clean() {
    // VPNv4 route next hop: 8-octet zero RD + IPv4; the NHC header repeats the
    // same 12-octet next hop. The global address matches.
    let mut nh = vec![0u8; 8];
    nh.extend_from_slice(&[192, 0, 2, 1]);
    let mut wire = nhc_attr(&nhc_value(
        1,
        128,
        &nh,
        &[bgp_id_tlv([192, 0, 2, 1], 65000)],
    ));
    wire.extend_from_slice(&mp_reach_attr(1, 128, &nh, &[]));
    let attributes = parse_attrs(&wire, Some(Afi::Ipv4), Some(Safi::MplsVpn));
    assert!(
        !attributes
            .validation_warnings()
            .iter()
            .any(|w| matches!(w, BgpValidationWarning::NhcNextHopMismatch { .. })),
        "unexpected warnings: {:?}",
        attributes.validation_warnings()
    );
}

#[test]
fn rfc10093_3_4_malformed_bgp_id_only_still_reports_attribute_error() {
    // A BGPID TLV with a zero BGP Identifier is discarded and leaves the NHC
    // with no characteristics: the generic attribute error must be emitted.
    let mut attrs = clean_ipv4_attrs();
    attrs.extend_from_slice(&nhc_attr(&nhc_value(
        1,
        1,
        &[192, 0, 2, 254],
        &[bgp_id_tlv([0, 0, 0, 0], 65000)],
    )));
    let update = parse_update(&attrs);
    let warnings = update.attributes.validation_warnings();
    assert!(warnings
        .iter()
        .any(|w| w.code() == "nhc_malformed_characteristic"));
    assert!(
        warnings.iter().any(|w| matches!(
            w,
            BgpValidationWarning::OptionalAttributeError {
                attr_type: AttrType::NEXT_HOP_DEPENDENT_CHARACTERISTIC,
                ..
            }
        )),
        "unexpected warnings: {warnings:?}"
    );
}

#[test]
fn rfc10093_2_3_link_local_only_nhc_mismatches_global_route_next_hop() {
    // Route next hop is global 2001:db8::1; the NHC header carries a
    // link-local-only next hop (with a BGPID TLV). The global parts differ.
    let mut fe80 = vec![0u8; 16];
    fe80[0] = 0xfe;
    fe80[1] = 0x80;
    fe80[15] = 1;
    let mut global = vec![0u8; 16];
    global[0] = 0x20;
    global[1] = 0x01;
    global[2] = 0x0d;
    global[3] = 0xb8;
    global[15] = 1;
    let wire = {
        let mut w = nhc_attr(&nhc_value(
            2,
            1,
            &fe80,
            &[bgp_id_tlv([192, 0, 2, 1], 65000)],
        ));
        w.extend_from_slice(&mp_reach_attr(2, 1, &global, &[]));
        w
    };
    let attributes = parse_attrs(&wire, Some(Afi::Ipv6), Some(Safi::Unicast));
    assert!(
        attributes
            .validation_warnings()
            .iter()
            .any(|w| matches!(w, BgpValidationWarning::NhcNextHopMismatch { .. })),
        "unexpected warnings: {:?}",
        attributes.validation_warnings()
    );
}

#[test]
fn rfc10093_2_3_matching_link_local_only_next_hops_are_clean() {
    let mut ll = vec![0u8; 16];
    ll[0] = 0xfe;
    ll[1] = 0x80;
    ll[15] = 1;

    // 32-octet [::] || fe80::1 on both the route and the NHC header.
    let mut nh32 = vec![0u8; 16];
    nh32.extend_from_slice(&ll);
    let mut wire = nhc_attr(&nhc_value(
        2,
        1,
        &nh32,
        &[bgp_id_tlv([192, 0, 2, 1], 65000)],
    ));
    wire.extend_from_slice(&mp_reach_attr(2, 1, &nh32, &[]));
    let attributes = parse_attrs(&wire, Some(Afi::Ipv6), Some(Safi::Unicast));
    assert!(
        attributes.validation_warnings().is_empty(),
        "unexpected warnings: {:?}",
        attributes.validation_warnings()
    );

    // 48-octet VPNv6 form: RD || :: || RD || fe80::1.
    let mut nh48 = vec![0u8; 8];
    nh48.extend_from_slice(&[0u8; 16]);
    nh48.extend_from_slice(&[0u8; 8]);
    nh48.extend_from_slice(&ll);
    let mut wire = nhc_attr(&nhc_value(
        2,
        128,
        &nh48,
        &[bgp_id_tlv([192, 0, 2, 1], 65000)],
    ));
    wire.extend_from_slice(&mp_reach_attr(2, 128, &nh48, &[]));
    let attributes = parse_attrs(&wire, Some(Afi::Ipv6), Some(Safi::MplsVpn));
    assert!(
        attributes.validation_warnings().is_empty(),
        "unexpected warnings: {:?}",
        attributes.validation_warnings()
    );
}

#[test]
fn rfc10093_2_3_different_link_local_only_next_hops_mismatch() {
    let mut ll_route = vec![0u8; 16];
    ll_route[0] = 0xfe;
    ll_route[1] = 0x80;
    ll_route[15] = 1;
    let mut ll_nhc = vec![0u8; 16];
    ll_nhc[0] = 0xfe;
    ll_nhc[1] = 0x80;
    ll_nhc[15] = 2;
    let mut wire = nhc_attr(&nhc_value(
        2,
        1,
        &ll_nhc,
        &[bgp_id_tlv([192, 0, 2, 1], 65000)],
    ));
    wire.extend_from_slice(&mp_reach_attr(2, 1, &ll_route, &[]));
    let attributes = parse_attrs(&wire, Some(Afi::Ipv6), Some(Safi::Unicast));
    assert!(
        attributes
            .validation_warnings()
            .iter()
            .any(|w| matches!(w, BgpValidationWarning::NhcNextHopMismatch { .. })),
        "unexpected warnings: {:?}",
        attributes.validation_warnings()
    );
}

#[test]
fn rfc10093_2_3_link_local_only_nhc_must_not_match_global_route_next_hop() {
    let mut fe80_1 = vec![0u8; 16];
    fe80_1[0] = 0xfe;
    fe80_1[1] = 0x80;
    fe80_1[15] = 1;
    let mut global = vec![0u8; 16];
    global[0] = 0x20;
    global[1] = 0x01;
    global[2] = 0x0d;
    global[3] = 0xb8;
    global[15] = 1;

    // (a) 32-octet route next hop global || fe80::1 vs 16-octet NHC fe80::1.
    let mut route32 = global.clone();
    route32.extend_from_slice(&fe80_1);
    let mut wire = nhc_attr(&nhc_value(
        2,
        1,
        &fe80_1,
        &[bgp_id_tlv([192, 0, 2, 1], 65000)],
    ));
    wire.extend_from_slice(&mp_reach_attr(2, 1, &route32, &[]));
    let attributes = parse_attrs(&wire, Some(Afi::Ipv6), Some(Safi::Unicast));
    assert!(
        attributes
            .validation_warnings()
            .iter()
            .any(|w| matches!(w, BgpValidationWarning::NhcNextHopMismatch { .. })),
        "unexpected warnings: {:?}",
        attributes.validation_warnings()
    );

    // (a2) 48-octet VPNv6 global || fe80::1 vs 16-octet NHC fe80::1.
    let mut route48 = vec![0u8; 8];
    route48.extend_from_slice(&global);
    route48.extend_from_slice(&[0u8; 8]);
    route48.extend_from_slice(&fe80_1);
    let mut wire = nhc_attr(&nhc_value(
        2,
        1,
        &fe80_1,
        &[bgp_id_tlv([192, 0, 2, 1], 65000)],
    ));
    wire.extend_from_slice(&mp_reach_attr(2, 128, &route48, &[]));
    let attributes = parse_attrs(&wire, Some(Afi::Ipv6), Some(Safi::MplsVpn));
    assert!(
        attributes
            .validation_warnings()
            .iter()
            .any(|w| matches!(w, BgpValidationWarning::NhcNextHopMismatch { .. })),
        "unexpected warnings: {:?}",
        attributes.validation_warnings()
    );
}

#[test]
fn rfc10093_2_3_link_local_route_must_not_match_unspecified_nhc() {
    let mut fe80_1 = vec![0u8; 16];
    fe80_1[0] = 0xfe;
    fe80_1[1] = 0x80;
    fe80_1[15] = 1;
    let zero16 = vec![0u8; 16];
    let mut wire = nhc_attr(&nhc_value(
        2,
        1,
        &zero16,
        &[bgp_id_tlv([192, 0, 2, 1], 65000)],
    ));
    wire.extend_from_slice(&mp_reach_attr(2, 1, &fe80_1, &[]));
    let attributes = parse_attrs(&wire, Some(Afi::Ipv6), Some(Safi::Unicast));
    assert!(
        attributes
            .validation_warnings()
            .iter()
            .any(|w| matches!(w, BgpValidationWarning::NhcNextHopMismatch { .. })),
        "unexpected warnings: {:?}",
        attributes.validation_warnings()
    );
}

#[test]
fn rfc10093_2_3_first_slot_link_local_route_matches_link_local_nhc() {
    // 32-octet route next hop fe80::1 || fe80::1 vs 16-octet NHC fe80::1.
    let mut fe80_1 = vec![0u8; 16];
    fe80_1[0] = 0xfe;
    fe80_1[1] = 0x80;
    fe80_1[15] = 1;
    let mut route32 = fe80_1.clone();
    route32.extend_from_slice(&fe80_1);
    let mut wire = nhc_attr(&nhc_value(
        2,
        1,
        &fe80_1,
        &[bgp_id_tlv([192, 0, 2, 1], 65000)],
    ));
    wire.extend_from_slice(&mp_reach_attr(2, 1, &route32, &[]));
    let attributes = parse_attrs(&wire, Some(Afi::Ipv6), Some(Safi::Unicast));
    assert!(
        attributes.validation_warnings().is_empty(),
        "unexpected warnings: {:?}",
        attributes.validation_warnings()
    );
}

#[test]
fn rfc10093_2_3_reversed_unspecified_link_local_pair_matches() {
    let mut ll = vec![0u8; 16];
    ll[0] = 0xfe;
    ll[1] = 0x80;
    ll[15] = 1;
    let mut pair = ll.clone();
    pair.extend_from_slice(&[0u8; 16]);
    let mut wire = nhc_attr(&nhc_value(
        2,
        1,
        &pair,
        &[bgp_id_tlv([192, 0, 2, 1], 65000)],
    ));
    wire.extend_from_slice(&mp_reach_attr(2, 1, &pair, &[]));
    let attributes = parse_attrs(&wire, Some(Afi::Ipv6), Some(Safi::Unicast));
    assert!(
        attributes.validation_warnings().is_empty(),
        "unexpected warnings: {:?}",
        attributes.validation_warnings()
    );
}
