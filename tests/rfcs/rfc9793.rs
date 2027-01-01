//! Wire-level tests for RFC 9793 BIER attribute validation.

use super::common::*;
use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::attributes::parse_attributes;
use bgpkit_parser::parser::bgp::messages::parse_bgp_update_message;
use bgpkit_parser::{BgpkitParser, DiagnosticEvent};
use bytes::Bytes;
use std::io::Cursor;

/// ORIGIN = IGP, AS_PATH = [64512] (4-octet), NEXT_HOP = 192.0.2.254.
fn clean_ipv4_attrs() -> Vec<u8> {
    vec![
        0x40, 0x01, 0x01, 0x00, // ORIGIN = IGP
        0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xFB, 0xF0, // AS_PATH = [64512]
        0x40, 0x03, 0x04, 192, 0, 2, 254, // NEXT_HOP
    ]
}

/// One 2-octet-type / 2-octet-length TLV or sub-TLV.
fn tlv16(tlv_type: u16, value: &[u8]) -> Vec<u8> {
    let mut out = tlv_type.to_be_bytes().to_vec();
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    out
}

/// BIER TLV (type 1): Sub-domain, BFR-ID, Reserved, sub-TLVs.
fn bier_tlv(sub_domain: u8, bfr_id: u16, sub_tlvs: &[Vec<u8>]) -> Vec<u8> {
    let mut value = vec![sub_domain];
    value.extend_from_slice(&bfr_id.to_be_bytes());
    value.push(0); // Reserved
    for sub_tlv in sub_tlvs {
        value.extend_from_slice(sub_tlv);
    }
    tlv16(1, &value)
}

fn encap_fixed(max_si: u8, bs_len: u8, start: u32) -> Vec<u8> {
    vec![
        max_si,
        ((bs_len & 0x0f) << 4) | ((start >> 16) as u8 & 0x0f),
        (start >> 8) as u8,
        start as u8,
    ]
}

/// MPLS Encapsulation sub-TLV (type 2) or non-MPLS (type 3).
fn encap_sub(sub_tlv_type: u16, max_si: u8, bs_len: u8, start: u32) -> Vec<u8> {
    tlv16(sub_tlv_type, &encap_fixed(max_si, bs_len, start))
}

/// Encapsulation sub-TLV with nested sub-TLVs.
fn encap_sub_with_nested(
    sub_tlv_type: u16,
    max_si: u8,
    bs_len: u8,
    start: u32,
    nested: &[Vec<u8>],
) -> Vec<u8> {
    let mut value = encap_fixed(max_si, bs_len, start);
    for sub in nested {
        value.extend_from_slice(sub);
    }
    tlv16(sub_tlv_type, &value)
}

fn nexthop_sub(address: &[u8]) -> Vec<u8> {
    tlv16(4, address)
}

fn bier_attr(tlvs: &[Vec<u8>]) -> Vec<u8> {
    attr(0xC0, 41, &tlvs.concat())
}

fn parse_attrs(wire: &[u8]) -> Attributes {
    parse_attributes(
        Bytes::copy_from_slice(wire),
        &AsnLength::Bits32,
        false,
        None,
        None,
        None,
    )
    .expect("parse attributes")
}

fn parse_update(attrs: &[u8]) -> BgpUpdateMessage {
    let body = update_body(&[], attrs, &[24, 203, 0, 113]);
    parse_bgp_update_message(Bytes::from(body), false, &AsnLength::Bits32)
        .expect("parse UPDATE message")
}

fn warning<'a>(attributes: &'a Attributes, code: &str) -> Option<&'a BgpValidationWarning> {
    attributes
        .validation_warnings()
        .iter()
        .find(|w| w.code() == code)
}

// ---------------------------------------------------------------------------
// §3 BIER Path Attribute
// ---------------------------------------------------------------------------

#[test]
fn rfc9793_3_6_duplicate_sub_domain_ignored() {
    let cases: Vec<(Vec<u8>, bool)> = vec![
        // Two BIER TLVs with sub-domain 0: the entire attribute is ignored.
        (
            bier_attr(&[
                bier_tlv(0, 5, &[encap_sub(2, 0, 1, 100)]),
                bier_tlv(0, 6, &[encap_sub(2, 0, 1, 200)]),
            ]),
            true,
        ),
        // Control: distinct sub-domains with disjoint label ranges.
        (
            bier_attr(&[
                bier_tlv(0, 5, &[encap_sub(2, 0, 1, 100)]),
                bier_tlv(1, 6, &[encap_sub(2, 0, 1, 200)]),
            ]),
            false,
        ),
    ];

    for (wire, duplicate) in cases {
        let attributes = parse_attrs(&wire);
        match attributes
            .get_attr(AttrType::BIER)
            .expect("BIER attribute")
            .value
        {
            AttributeValue::Bier(bier) => assert_eq!(bier.tlvs.len(), 2),
            other => panic!("expected Bier, got {other:?}"),
        }
        if duplicate {
            let w = warning(&attributes, "bier_duplicate_sub_domain")
                .expect("BierDuplicateSubDomain warning");
            assert!(matches!(
                w,
                BgpValidationWarning::BierDuplicateSubDomain { sub_domain: 0 }
            ));
            assert_eq!(w.action(), ValidationAction::AttributeDiscard);
        } else {
            assert!(
                attributes.validation_warnings().is_empty(),
                "{:?}",
                attributes.validation_warnings()
            );
        }
        // The decoded TLVs are retained and re-encode byte-identically.
        assert_eq!(
            attributes.encode(AsnLength::Bits32).unwrap(),
            Bytes::from(wire)
        );
    }
}

// ---------------------------------------------------------------------------
// §3.1 BIER MPLS Encapsulation Sub-TLV
// ---------------------------------------------------------------------------

#[test]
fn rfc9793_3_1_7_mpls_label_max_si_overflow_ignored() {
    let cases: Vec<(u32, u8, bool)> = vec![
        (0xFFFFF, 1, true),  // Label + Max SI exceeds 20 bits.
        (0xFFFFE, 1, false), // Ends exactly at 0xFFFFF: clean.
    ];

    for (label, max_si, overflow) in cases {
        let wire = bier_attr(&[bier_tlv(0, 5, &[encap_sub(2, max_si, 1, label)])]);
        let attributes = parse_attrs(&wire);
        if overflow {
            let w = warning(&attributes, "bier_encap_sub_tlv_ignored")
                .expect("BierEncapSubTlvIgnored warning");
            assert!(matches!(
                w,
                BgpValidationWarning::BierEncapSubTlvIgnored {
                    sub_domain: 0,
                    sub_tlv_type: 2,
                    ..
                }
            ));
            assert_eq!(w.action(), ValidationAction::None);
        } else {
            assert!(
                attributes.validation_warnings().is_empty(),
                "{:?}",
                attributes.validation_warnings()
            );
        }
        assert_eq!(
            attributes.encode(AsnLength::Bits32).unwrap(),
            Bytes::from(wire)
        );
    }
}

#[test]
fn rfc9793_3_1_8_repeated_bs_len_ignores_mpls_encap() {
    let repeated = bier_attr(&[bier_tlv(
        0,
        5,
        &[encap_sub(2, 0, 1, 100), encap_sub(2, 0, 1, 200)],
    )]);
    let attributes = parse_attrs(&repeated);
    assert_eq!(
        attributes.validation_warnings(),
        &[BgpValidationWarning::BierEncapSubTlvsIgnored {
            sub_domain: Some(0),
            sub_tlv_type: 2,
            reason: "BitString length 1 is repeated across MPLS Encapsulation sub-TLVs".to_string(),
        }]
    );
    assert_eq!(
        attributes.validation_warnings()[0].code(),
        "bier_encap_sub_tlvs_ignored"
    );
    assert_eq!(
        attributes.validation_warnings()[0].action(),
        ValidationAction::None
    );
    assert_eq!(
        attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(repeated)
    );

    // Control: distinct BitString lengths and disjoint labels are clean.
    let control = bier_attr(&[bier_tlv(
        0,
        5,
        &[encap_sub(2, 0, 1, 100), encap_sub(2, 0, 2, 200)],
    )]);
    let attributes = parse_attrs(&control);
    assert!(
        attributes.validation_warnings().is_empty(),
        "{:?}",
        attributes.validation_warnings()
    );
}

#[test]
fn rfc9793_3_1_9_label_range_overlap_flagged() {
    // Label 100 + Max SI 5 (100..=105) overlaps Label 103 + Max SI 2 (103..=105);
    // distinct BitString lengths isolate the overlap from the repeated-BS-Len rule.
    let overlap = bier_attr(&[bier_tlv(
        0,
        5,
        &[encap_sub(2, 5, 1, 100), encap_sub(2, 2, 2, 103)],
    )]);
    let attributes = parse_attrs(&overlap);
    let w = warning(&attributes, "bier_encap_sub_tlvs_ignored")
        .expect("BierEncapSubTlvsIgnored warning");
    assert!(matches!(
        w,
        BgpValidationWarning::BierEncapSubTlvsIgnored {
            sub_domain: None,
            sub_tlv_type: 2,
            reason,
        } if reason.contains("overlap")
    ));
    assert_eq!(w.action(), ValidationAction::None);

    // Control: 100..=105 and 106..=108 do not overlap.
    let control = bier_attr(&[bier_tlv(
        0,
        5,
        &[encap_sub(2, 5, 1, 100), encap_sub(2, 2, 2, 106)],
    )]);
    let attributes = parse_attrs(&control);
    assert!(
        attributes.validation_warnings().is_empty(),
        "{:?}",
        attributes.validation_warnings()
    );
}

#[test]
fn rfc9793_3_1_10_overlap_ignores_all_mpls_encap() {
    let wire = bier_attr(&[bier_tlv(
        0,
        5,
        &[encap_sub(2, 5, 1, 100), encap_sub(2, 2, 2, 103)],
    )]);
    let attributes = parse_attrs(&wire);
    let w = warning(&attributes, "bier_encap_sub_tlvs_ignored")
        .expect("BierEncapSubTlvsIgnored warning");
    assert!(matches!(
        w,
        BgpValidationWarning::BierEncapSubTlvsIgnored {
            sub_domain: None,
            sub_tlv_type: 2,
            ..
        }
    ));
    assert_eq!(w.action(), ValidationAction::None);
    // The decoded value stays available and re-encodes byte-identically.
    assert_eq!(
        attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(wire)
    );
}

// ---------------------------------------------------------------------------
// §3.2 BIER Non-MPLS Encapsulation Sub-TLV
// ---------------------------------------------------------------------------

#[test]
fn rfc9793_3_2_11_repeated_bs_len_ignores_bier_tlv() {
    let repeated = bier_attr(&[bier_tlv(
        0,
        5,
        &[encap_sub(3, 0, 1, 100), encap_sub(3, 0, 1, 200)],
    )]);
    let attributes = parse_attrs(&repeated);
    assert!(matches!(
        attributes.validation_warnings(),
        [BgpValidationWarning::BierTlvIgnored { sub_domain: 0, .. }]
    ));
    assert_eq!(
        attributes.validation_warnings()[0].code(),
        "bier_tlv_ignored"
    );
    assert_eq!(
        attributes.validation_warnings()[0].action(),
        ValidationAction::None
    );
    assert_eq!(
        attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(repeated)
    );

    // Control: distinct BitString lengths and disjoint BIFT-id ranges are clean.
    let control = bier_attr(&[bier_tlv(
        0,
        5,
        &[encap_sub(3, 0, 1, 100), encap_sub(3, 0, 2, 200)],
    )]);
    let attributes = parse_attrs(&control);
    assert!(
        attributes.validation_warnings().is_empty(),
        "{:?}",
        attributes.validation_warnings()
    );
}

#[test]
fn rfc9793_3_2_13_bift_id_overlap_flagged() {
    let overlap = bier_attr(&[bier_tlv(
        0,
        5,
        &[encap_sub(3, 5, 1, 100), encap_sub(3, 2, 2, 103)],
    )]);
    let attributes = parse_attrs(&overlap);
    let w = warning(&attributes, "bier_encap_sub_tlvs_ignored")
        .expect("BierEncapSubTlvsIgnored warning");
    assert!(matches!(
        w,
        BgpValidationWarning::BierEncapSubTlvsIgnored {
            sub_domain: None,
            sub_tlv_type: 3,
            reason,
        } if reason.contains("overlap")
    ));
    assert_eq!(w.action(), ValidationAction::None);

    // Control: disjoint BIFT-id ranges are clean.
    let control = bier_attr(&[bier_tlv(
        0,
        5,
        &[encap_sub(3, 5, 1, 100), encap_sub(3, 2, 2, 106)],
    )]);
    let attributes = parse_attrs(&control);
    assert!(
        attributes.validation_warnings().is_empty(),
        "{:?}",
        attributes.validation_warnings()
    );
}

#[test]
fn rfc9793_3_2_14_overlap_ignores_all_non_mpls_encap() {
    let wire = bier_attr(&[bier_tlv(
        0,
        5,
        &[encap_sub(3, 5, 1, 100), encap_sub(3, 2, 2, 103)],
    )]);
    let attributes = parse_attrs(&wire);
    let w = warning(&attributes, "bier_encap_sub_tlvs_ignored")
        .expect("BierEncapSubTlvsIgnored warning");
    assert!(matches!(
        w,
        BgpValidationWarning::BierEncapSubTlvsIgnored {
            sub_domain: None,
            sub_tlv_type: 3,
            ..
        }
    ));
    assert_eq!(w.action(), ValidationAction::None);
    assert_eq!(
        attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(wire)
    );
}

// ---------------------------------------------------------------------------
// §3.3 BIER Nexthop Sub-TLV
// ---------------------------------------------------------------------------

#[test]
fn rfc9793_3_3_15_duplicate_nexthop_sub_tlv_flagged() {
    let nexthop = nexthop_sub(&[192, 0, 2, 1]);
    let cases: Vec<(Vec<u8>, bool)> = vec![
        // Two BIER Nexthop sub-TLVs at the top level of one BIER TLV.
        (
            bier_attr(&[bier_tlv(0, 5, &[nexthop.clone(), nexthop.clone()])]),
            true,
        ),
        // Two BIER Nexthop sub-TLVs inside one MPLS Encapsulation sub-TLV.
        (
            bier_attr(&[bier_tlv(
                0,
                5,
                &[encap_sub_with_nested(
                    2,
                    0,
                    1,
                    100,
                    &[nexthop.clone(), nexthop.clone()],
                )],
            )]),
            true,
        ),
        // Control: a single BIER Nexthop sub-TLV alongside a valid
        // Encapsulation sub-TLV is clean.
        (
            bier_attr(&[bier_tlv(0, 5, &[nexthop, encap_sub(2, 0, 0, 100)])]),
            false,
        ),
    ];

    for (wire, duplicate) in cases {
        let attributes = parse_attrs(&wire);
        if duplicate {
            let w = warning(&attributes, "bier_duplicate_nexthop_sub_tlv")
                .expect("BierDuplicateNexthopSubTlv warning");
            assert!(matches!(
                w,
                BgpValidationWarning::BierDuplicateNexthopSubTlv { sub_domain: 0 }
            ));
            assert_eq!(w.action(), ValidationAction::None);
        } else {
            assert!(
                attributes.validation_warnings().is_empty(),
                "{:?}",
                attributes.validation_warnings()
            );
        }
        assert_eq!(
            attributes.encode(AsnLength::Bits32).unwrap(),
            Bytes::from(wire)
        );
    }
}

// ---------------------------------------------------------------------------
// §4 Originating/Propagating/Updating the BIER Attribute
// ---------------------------------------------------------------------------

#[test]
fn rfc9793_4_20_sub_tlv_lengths_must_match_tlv_length() {
    let malformed: Vec<Vec<u8>> = vec![
        // BIER TLV length 8, value [00 02 00 02 AA BB CC DD]: the trailing
        // octets cannot form a sub-TLV within the declared TLV length.
        tlv16(1, &[0x00, 0x02, 0x00, 0x02, 0xAA, 0xBB, 0xCC, 0xDD]),
        // Fixed header plus a sub-TLV header claiming 2 value octets that the
        // TLV length does not include.
        tlv16(1, &[0x00, 0x00, 0x05, 0x00, 0x00, 0x02, 0x00, 0x02]),
        // Fixed header, one complete sub-TLV, then two dangling octets.
        tlv16(
            1,
            &[
                0x00, 0x00, 0x05, 0x00, 0x00, 0x02, 0x00, 0x02, 0xAA, 0xBB, 0xCC, 0xDD,
            ],
        ),
    ];

    for tlv in malformed {
        let mut attrs = clean_ipv4_attrs();
        attrs.extend_from_slice(&attr(0xC0, 41, &tlv));
        let update = parse_update(&attrs);

        let value = &update.attributes.get_attr(AttrType::BIER).unwrap().value;
        assert!(
            matches!(value, AttributeValue::Raw(raw) if raw.code == 41 && raw.bytes.as_ref() == tlv.as_slice()),
            "expected Raw fallback, got {value:?}"
        );
        let w = warning(&update.attributes, "optional_attribute_error")
            .expect("OptionalAttributeError warning");
        assert!(matches!(
            w,
            BgpValidationWarning::OptionalAttributeError {
                attr_type: AttrType::BIER,
                ..
            }
        ));
        assert_eq!(w.action(), ValidationAction::AttributeDiscard);
        assert_eq!(
            update.attributes.aggregate_validation_action(),
            ValidationAction::AttributeDiscard
        );
        assert_eq!(update.announced_prefixes.len(), 1);
        assert_eq!(
            update.attributes.encode(AsnLength::Bits32).unwrap(),
            Bytes::from(attrs.clone())
        );
    }

    // Control: a well-formed BIER TLV decodes and reports no warnings.
    let valid = bier_attr(&[bier_tlv(0, 5, &[encap_sub(2, 0, 1, 100)])]);
    let attributes = parse_attrs(&valid);
    assert!(matches!(
        attributes
            .get_attr(AttrType::BIER)
            .expect("BIER attribute")
            .value,
        AttributeValue::Bier(_)
    ));
    assert!(
        attributes.validation_warnings().is_empty(),
        "{:?}",
        attributes.validation_warnings()
    );
}

#[test]
fn rfc9793_4_21_outer_tlv_length_mismatch_attribute_discard() {
    // Attribute length 10, but the single TLV totals 8 octets.
    let tlv = tlv16(1, &[0x00, 0x00, 0x05, 0x00]);
    let mut value = tlv.clone();
    value.extend_from_slice(&[0x00, 0x00]);
    assert_eq!(value.len(), 10);

    let mut attrs = clean_ipv4_attrs();
    attrs.extend_from_slice(&attr(0xC0, 41, &value));
    let update = parse_update(&attrs);

    let attribute = update.attributes.get_attr(AttrType::BIER).unwrap();
    match &attribute.value {
        AttributeValue::Raw(raw) => {
            assert_eq!(raw.code, 41);
            assert_eq!(raw.bytes.as_ref(), value.as_slice());
        }
        other => panic!("expected Raw fallback, got {other:?}"),
    }
    let w = warning(&update.attributes, "optional_attribute_error")
        .expect("OptionalAttributeError warning");
    assert!(matches!(
        w,
        BgpValidationWarning::OptionalAttributeError {
            attr_type: AttrType::BIER,
            ..
        }
    ));
    assert_eq!(w.action(), ValidationAction::AttributeDiscard);
    // The route is unaffected and the attribute bytes are preserved.
    assert_eq!(update.announced_prefixes.len(), 1);
    assert_eq!(
        update.attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(attrs)
    );
}

#[test]
fn rfc9793_4_21_diagnostic_iterator_reports_bier_attribute_discard() {
    let tlv = tlv16(1, &[0x00, 0x00, 0x05, 0x00]);
    let mut value = tlv;
    value.extend_from_slice(&[0x00, 0x00]);
    let mut attrs = clean_ipv4_attrs();
    attrs.extend_from_slice(&attr(0xC0, 41, &value));
    let wire = bgp4mp_update_wire(&[], &attrs, &[24, 203, 0, 113]);
    let mut iter = BgpkitParser::from_reader(Cursor::new(wire.clone())).into_diagnostic_iter();

    match iter.next().expect("record event") {
        DiagnosticEvent::Record {
            record,
            raw,
            warnings,
            ..
        } => {
            let w = warnings
                .iter()
                .find(|w| {
                    matches!(
                        w,
                        BgpValidationWarning::OptionalAttributeError {
                            attr_type: AttrType::BIER,
                            ..
                        }
                    )
                })
                .expect("BIER OptionalAttributeError warning");
            assert_eq!(w.action(), ValidationAction::AttributeDiscard);
            assert_eq!(raw.raw_bytes().as_ref(), wire.as_slice());
            match record.message {
                MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(message)) => match message.bgp_message {
                    BgpMessage::Update(update) => {
                        match update.attributes.get_attr(AttrType::BIER) {
                            Some(attribute) => {
                                assert!(matches!(attribute.value, AttributeValue::Raw(_)))
                            }
                            None => panic!("BIER attribute missing"),
                        }
                    }
                    other => panic!("expected UPDATE, got {other:?}"),
                },
                other => panic!("expected BGP4MP message, got {other:?}"),
            }
        }
        event => panic!("expected record event, got {event:?}"),
    }
    assert!(iter.next().is_none());

    // Control: a clean BIER attribute produces no diagnostic warnings.
    let valid = bier_attr(&[bier_tlv(0, 5, &[encap_sub(2, 0, 1, 100)])]);
    let mut attrs = clean_ipv4_attrs();
    attrs.extend_from_slice(&valid);
    let wire = bgp4mp_update_wire(&[], &attrs, &[24, 203, 0, 113]);
    let mut iter = BgpkitParser::from_reader(Cursor::new(wire)).into_diagnostic_iter();
    match iter.next().expect("record event") {
        DiagnosticEvent::Record { warnings, .. } => {
            assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}")
        }
        event => panic!("expected record event, got {event:?}"),
    }
}

#[test]
fn rfc9793_4_18_bier_tlv_requires_encapsulation_sub_tlv() {
    let nexthop = nexthop_sub(&[192, 0, 2, 1]);
    let attributes = parse_attrs(&bier_attr(&[bier_tlv(0, 5, &[nexthop])]));
    let w = warning(&attributes, "bier_missing_encapsulation_sub_tlv")
        .expect("BierMissingEncapsulationSubTlv warning");
    assert!(matches!(
        w,
        BgpValidationWarning::BierMissingEncapsulationSubTlv { sub_domain: 0 }
    ));
    assert_eq!(w.action(), ValidationAction::None);
}
