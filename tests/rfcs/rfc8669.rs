//! Wire-level tests for RFC 8669 BGP Prefix-SID attribute handling.
//!
//! Covers the Label-Index TLV (§3.1), Originator SRGB TLV (§3.2), the
//! Labeled Unicast requirements and AFI/SAFI gating (§3.1, §4.1), error
//! handling (§6), duplicate TLV reduction and unknown-TLV preservation.

use super::common::*;
use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::attributes::parse_attributes;
use bgpkit_parser::parser::bgp::messages::parse_bgp_update_message;
use bytes::Bytes;

// ---------------------------------------------------------------------------
// Wire builders
// ---------------------------------------------------------------------------

fn tlv(tlv_type: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tlv_type];
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    out
}

fn label_index_tlv_raw(reserved: u8, flags: u16, label_index: u32) -> Vec<u8> {
    let mut value = vec![reserved];
    value.extend_from_slice(&flags.to_be_bytes());
    value.extend_from_slice(&label_index.to_be_bytes());
    tlv(1, &value)
}

fn label_index_tlv(label_index: u32) -> Vec<u8> {
    label_index_tlv_raw(0, 0, label_index)
}

fn originator_srgb_tlv(flags: u16, ranges: &[(u32, u32)]) -> Vec<u8> {
    let mut value = flags.to_be_bytes().to_vec();
    for (first, count) in ranges {
        value.extend_from_slice(&first.to_be_bytes()[1..]);
        value.extend_from_slice(&count.to_be_bytes()[1..]);
    }
    tlv(3, &value)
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

fn clean_ipv4_attrs() -> Vec<u8> {
    vec![
        0x40, 0x01, 0x01, 0x00, // ORIGIN = IGP
        0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xFB, 0xF0, // AS_PATH = [64496]
        0x40, 0x03, 0x04, 192, 0, 2, 254, // NEXT_HOP = 192.0.2.254
    ]
}

/// A labeled IPv4 NLRI with label 100 and prefix 10.0.0.0/24.
fn labeled_ipv4_nlri() -> Vec<u8> {
    // Total length bits = 24 (label) + 24 (prefix) = 48.
    // Label 100 (20 bits) with BoS set: word = (100 << 4) | 1.
    let word: u32 = (100 << 4) | 1;
    let label = [(word >> 16) as u8, (word >> 8) as u8, word as u8];
    let mut nlri = vec![48];
    nlri.extend_from_slice(&label);
    nlri.extend_from_slice(&[10, 0, 0]);
    nlri
}

fn mp_reach_ipv4(afi: u16, safi: u8, nlri: &[u8]) -> Vec<u8> {
    let mut value = afi.to_be_bytes().to_vec();
    value.push(safi);
    value.push(4); // next hop length
    value.extend_from_slice(&[192, 0, 2, 1]);
    value.push(0); // reserved
    value.extend_from_slice(nlri);
    attr(0x80, 14, &value)
}

fn update_with_mp_reach(afi: u16, safi: u8, nlri: &[u8], extra: &[u8]) -> BgpUpdateMessage {
    let mut attrs = mp_reach_ipv4(afi, safi, nlri);
    attrs.extend_from_slice(&clean_ipv4_attrs()[..13]); // ORIGIN + AS_PATH, no NEXT_HOP
    attrs.extend_from_slice(extra);
    let body = update_body(&[], &attrs, &[]);
    parse_bgp_update_message(Bytes::from(body), false, &AsnLength::Bits32)
        .expect("parse UPDATE message")
}

// ---------------------------------------------------------------------------
// RFC 8669 §3.1 / §4.1 Label-Index TLV
// ---------------------------------------------------------------------------

#[test]
fn rfc8669_3_1_3_missing_label_index_on_labeled_unicast() {
    // IPv4 Labeled Unicast (AFI 1 / SAFI 4): Label-Index TLV MUST be present.
    let wire = prefix_sid_attr(&[originator_srgb_tlv(0, &[(1, 6)])]);
    let attributes = parse_attrs(&wire, Some(Afi::Ipv4), Some(Safi::MplsLabel));
    assert_warning(
        &attributes,
        "prefix_sid_missing_label_index",
        ValidationAction::AttributeDiscard,
    );
    assert_eq!(
        attributes.aggregate_validation_action(),
        ValidationAction::AttributeDiscard
    );
    assert_eq!(prefix_sid(&attributes).get_label_index(), None);

    // Clean control: Label-Index TLV present.
    let control = prefix_sid_attr(&[label_index_tlv(10), originator_srgb_tlv(0, &[(1, 6)])]);
    let attributes = parse_attrs(&control, Some(Afi::Ipv4), Some(Safi::MplsLabel));
    assert!(prefix_sid_warnings(&attributes).is_empty());
    assert_eq!(prefix_sid(&attributes).get_label_index(), Some(10));
}

#[test]
fn rfc8669_3_1_4_label_index_ignored_for_other_family() {
    // IPv4 Unicast (AFI 1 / SAFI 1): the Label-Index TLV MUST be ignored.
    let wire = prefix_sid_attr(&[label_index_tlv(10)]);
    let attributes = parse_attrs(&wire, Some(Afi::Ipv4), Some(Safi::Unicast));
    assert_warning(
        &attributes,
        "prefix_sid_tlv_ignored_for_family",
        ValidationAction::None,
    );
    match warning(&attributes, "prefix_sid_tlv_ignored_for_family") {
        Some(BgpValidationWarning::PrefixSidTlvIgnoredForFamily {
            tlv_type,
            afi,
            safi,
        }) => {
            assert_eq!((*tlv_type, *afi, *safi), (1, 1, 1));
        }
        other => panic!("unexpected warning: {other:?}"),
    }
    // The TLV stays in the lossless wire representation and re-encodes identically.
    assert_eq!(
        attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(wire.clone())
    );

    // Same finding through an UPDATE whose MP_REACH_NLRI declares 1/1.
    let update = update_with_mp_reach(
        1,
        1,
        &[24, 203, 0, 113],
        &prefix_sid_attr(&[label_index_tlv(10)]),
    );
    assert_warning(
        &update.attributes,
        "prefix_sid_tlv_ignored_for_family",
        ValidationAction::None,
    );

    // Clean control: same TLV on IPv4 Labeled Unicast is not ignored.
    let attributes = parse_attrs(&wire, Some(Afi::Ipv4), Some(Safi::MplsLabel));
    assert!(prefix_sid_warnings(&attributes).is_empty());
}

#[test]
fn rfc8669_4_1_14_invalid_without_label_index_on_update() {
    // Labeled Unicast UPDATE carrying only Originator SRGB: invalid attribute,
    // Section 6 attribute-discard action, route NLRI still decoded.
    let wire_attr = prefix_sid_attr(&[originator_srgb_tlv(0, &[(1, 6)])]);
    let update = update_with_mp_reach(1, 4, &labeled_ipv4_nlri(), &wire_attr);
    assert_warning(
        &update.attributes,
        "prefix_sid_missing_label_index",
        ValidationAction::AttributeDiscard,
    );
    assert_eq!(
        update.attributes.aggregate_validation_action(),
        ValidationAction::AttributeDiscard,
        "warnings: {:?}",
        update.attributes.validation_warnings()
    );
    // Route is still emitted/decoded.
    let announced = update
        .attributes
        .iter()
        .find_map(|v| match v {
            AttributeValue::MpReachNlri(nlri) => nlri.labeled_prefixes.clone(),
            _ => None,
        })
        .expect("MP_REACH_NLRI labeled prefixes");
    assert_eq!(announced.len(), 1);
}

#[test]
fn rfc8669_4_1_18_invalid_prefix_sid_ignored_route_emitted() {
    // Attribute without Label-Index is invalid: the receiver ignores the
    // attribute (finding carries AttributeDiscard) while the route is kept.
    let update = update_with_mp_reach(
        1,
        4,
        &labeled_ipv4_nlri(),
        &prefix_sid_attr(&[originator_srgb_tlv(0, &[(1, 6)])]),
    );
    let w = warning(&update.attributes, "prefix_sid_missing_label_index")
        .expect("missing-label-index finding");
    assert_eq!(w.action(), ValidationAction::AttributeDiscard);
    assert_eq!(prefix_sid(&update.attributes).get_label_index(), None);
    // Attribute is retained losslessly for inspection; the finding says a
    // conformant receiver ignores it.
    assert!(update
        .attributes
        .get_attr(AttrType::BGP_PREFIX_SID)
        .is_some());

    // Clean control: with the Label-Index TLV the attribute is valid.
    let update = update_with_mp_reach(
        1,
        4,
        &labeled_ipv4_nlri(),
        &prefix_sid_attr(&[label_index_tlv(10), originator_srgb_tlv(0, &[(1, 6)])]),
    );
    assert!(prefix_sid_warnings(&update.attributes).is_empty());
    assert_eq!(prefix_sid(&update.attributes).get_label_index(), Some(10));
}

#[test]
fn rfc8669_4_1_20_error_handling_attribute_discard() {
    // Malformed recognized TLV length (Label-Index length 6) makes the
    // attribute malformed; Section 6 requires attribute discard.
    let malformed_label_index = tlv(1, &[0, 0, 0, 0, 0, 10]);
    let wire = prefix_sid_attr(&[malformed_label_index]);
    let attributes = parse_attrs(&wire, Some(Afi::Ipv4), Some(Safi::MplsLabel));
    assert_warning(
        &attributes,
        "prefix_sid_malformed_tlv",
        ValidationAction::AttributeDiscard,
    );
    assert_eq!(
        attributes.aggregate_validation_action(),
        ValidationAction::AttributeDiscard
    );
    assert_eq!(prefix_sid(&attributes).get_label_index(), None);

    // Malformed Originator SRGB (length 2, no 6-octet entry) is also caught.
    let malformed_srgb = tlv(3, &[0, 0]);
    let wire = prefix_sid_attr(&[label_index_tlv(10), malformed_srgb]);
    let attributes = parse_attrs(&wire, Some(Afi::Ipv4), Some(Safi::MplsLabel));
    assert_warning(
        &attributes,
        "prefix_sid_malformed_tlv",
        ValidationAction::AttributeDiscard,
    );
    assert_eq!(prefix_sid(&attributes).originator_srgb(), None);

    // Clean control: valid TLVs produce no finding.
    let control = prefix_sid_attr(&[label_index_tlv(10), originator_srgb_tlv(0, &[(1, 6)])]);
    let attributes = parse_attrs(&control, Some(Afi::Ipv4), Some(Safi::MplsLabel));
    assert!(prefix_sid_warnings(&attributes).is_empty());
}

#[test]
fn rfc8669_5_1_31_label_index_and_originator_srgb() {
    let wire = prefix_sid_attr(&[
        label_index_tlv_raw(0, 0, 10),
        originator_srgb_tlv(0, &[(1, 6), (100, 50)]),
    ]);
    let attributes = parse_attrs(&wire, Some(Afi::Ipv4), Some(Safi::MplsLabel));
    let attr = prefix_sid(&attributes);

    assert_eq!(attr.get_label_index(), Some(10));
    let label_tlv = attr.get_label_index_tlv().expect("Label-Index TLV");
    assert_eq!(label_tlv.reserved, 0);
    assert_eq!(label_tlv.flags, 0);
    assert_eq!(label_tlv.label_index, 10);

    let srgb = attr.originator_srgb().expect("Originator SRGB TLV");
    assert_eq!(
        srgb,
        vec![
            SrgbRange {
                first_label: 1,
                label_count: 6,
            },
            SrgbRange {
                first_label: 100,
                label_count: 50,
            },
        ]
    );
    let srgb_tlv = attr.get_originator_srgb_tlv().expect("Originator SRGB TLV");
    assert_eq!(srgb_tlv.flags, 0);
    assert_eq!(srgb_tlv.ranges, srgb);
    assert!(prefix_sid_warnings(&attributes).is_empty());
    assert_eq!(
        attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(wire)
    );
}

#[test]
fn rfc8669_6_37_duplicate_recognized_tlv() {
    // Duplicate Label-Index: first retained/used, second ignored, attribute valid.
    let wire = prefix_sid_attr(&[label_index_tlv(10), label_index_tlv(20)]);
    let attributes = parse_attrs(&wire, Some(Afi::Ipv4), Some(Safi::MplsLabel));
    assert_warning(
        &attributes,
        "prefix_sid_duplicate_tlv",
        ValidationAction::None,
    );
    match warning(&attributes, "prefix_sid_duplicate_tlv") {
        Some(BgpValidationWarning::PrefixSidDuplicateTlv { tlv_type }) => {
            assert_eq!(*tlv_type, 1);
        }
        other => panic!("unexpected warning: {other:?}"),
    }
    assert_eq!(prefix_sid(&attributes).get_label_index(), Some(10));
    assert!(warning(&attributes, "prefix_sid_missing_label_index").is_none());
    // Wire-faithful: both TLVs remain in the lossless representation.
    assert_eq!(prefix_sid(&attributes).tlvs.len(), 2);
    assert_eq!(
        attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(wire)
    );

    // Duplicate Originator SRGB: first retained/used.
    let wire = prefix_sid_attr(&[
        label_index_tlv(10),
        originator_srgb_tlv(0, &[(1, 6)]),
        originator_srgb_tlv(0, &[(100, 50)]),
    ]);
    let attributes = parse_attrs(&wire, Some(Afi::Ipv4), Some(Safi::MplsLabel));
    assert_warning(
        &attributes,
        "prefix_sid_duplicate_tlv",
        ValidationAction::None,
    );
    match warning(&attributes, "prefix_sid_duplicate_tlv") {
        Some(BgpValidationWarning::PrefixSidDuplicateTlv { tlv_type }) => {
            assert_eq!(*tlv_type, 3);
        }
        other => panic!("unexpected warning: {other:?}"),
    }
    assert_eq!(
        prefix_sid(&attributes).originator_srgb(),
        Some(vec![SrgbRange {
            first_label: 1,
            label_count: 6,
        }])
    );

    // Clean control: single occurrences produce no duplicate finding.
    let control = prefix_sid_attr(&[label_index_tlv(10), originator_srgb_tlv(0, &[(1, 6)])]);
    let attributes = parse_attrs(&control, Some(Afi::Ipv4), Some(Safi::MplsLabel));
    assert!(prefix_sid_warnings(&attributes).is_empty());
}

#[test]
fn rfc8669_3_2_unknown_tlv_round_trip() {
    let unknown = tlv(0x7f, &[0xaa, 0xbb, 0xcc]);
    let wire = prefix_sid_attr(&[label_index_tlv(10), unknown.clone()]);
    let attributes = parse_attrs(&wire, Some(Afi::Ipv4), Some(Safi::MplsLabel));
    let attr = prefix_sid(&attributes);
    let raw = attr.get_tlv(0x7f).expect("unknown TLV preserved raw");
    assert_eq!(raw.value, Bytes::from_static(&[0xaa, 0xbb, 0xcc]));
    assert_eq!(
        attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(wire)
    );
    assert!(prefix_sid_warnings(&attributes).is_empty());
}

#[test]
fn rfc8669_3_1_4_classic_ipv4_update_prefix_sid_family_finding_once() {
    let mut attrs = origin_as_path_attrs();
    attrs.extend_from_slice(&[0x40, 0x03, 0x04, 192, 0, 2, 254]);
    attrs.extend_from_slice(&prefix_sid_attr(&[label_index_tlv(10)]));
    let update = parse_bgp_update_message(
        Bytes::from(update_body(&[], &attrs, &[24, 203, 0, 113])),
        false,
        &AsnLength::Bits32,
    )
    .unwrap();
    assert_eq!(
        update
            .attributes
            .validation_warnings()
            .iter()
            .filter(|w| w.code() == "prefix_sid_tlv_ignored_for_family")
            .count(),
        1
    );

    // A framed but undecodable (too short) MP_REACH_NLRI must not hide the
    // classic IPv4 family finding.
    let mut attrs = origin_as_path_attrs();
    attrs.extend_from_slice(&[0x40, 0x03, 0x04, 192, 0, 2, 254]);
    attrs.extend_from_slice(&[0x80, 0x0e, 0x02, 0x00, 0x01]);
    attrs.extend_from_slice(&prefix_sid_attr(&[label_index_tlv(10)]));
    let update = parse_bgp_update_message(
        Bytes::from(update_body(&[], &attrs, &[24, 203, 0, 113])),
        false,
        &AsnLength::Bits32,
    )
    .unwrap();
    assert_eq!(
        update
            .attributes
            .validation_warnings()
            .iter()
            .filter(|w| w.code() == "prefix_sid_tlv_ignored_for_family")
            .count(),
        1
    );
}
