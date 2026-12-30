//! Wire-level tests for RFC 6793 four-octet AS number handling (AS4_PATH,
//! AS4_AGGREGATOR, effective AS path and effective peer AS).

use super::common::*;
use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::messages::{parse_bgp_message, parse_bgp_update_message};
use bytes::Bytes;

fn parse_open_body(body: &[u8]) -> BgpOpenMessage {
    let mut bytes = Bytes::from(bgp_message_wire(BgpMessageType::OPEN, body));
    match parse_bgp_message(&mut bytes, false, &AsnLength::Bits16).unwrap() {
        BgpMessage::Open(open) => open,
        other => panic!("expected OPEN, got {other:?}"),
    }
}

fn next_hop_attr() -> Vec<u8> {
    vec![0x40, 0x03, 0x04, 192, 0, 2, 254]
}

fn update_with_as4_path(as4_path_value: &[u8]) -> BgpUpdateMessage {
    let mut attrs = vec![
        0x40, 0x01, 0x01, 0x00, // ORIGIN = IGP
        0x40, 0x02, 0x04, 0x02, 0x01, 0x5b, 0xa0, // AS_PATH (2-octet) = [23456]
    ];
    attrs.extend_from_slice(&next_hop_attr());
    attrs.extend_from_slice(&attr(0xc0, 0x11, as4_path_value));
    parse_bgp_update_message(
        Bytes::from(update_body(&[], &attrs, &[24, 203, 0, 113])),
        false,
        &AsnLength::Bits16,
    )
    .expect("UPDATE parses")
}

#[test]
fn rfc6793_3_1_confed_sequence_in_as4_path_is_discarded() {
    // AS_CONFED_SEQUENCE [65010] + AS_SEQUENCE [126976]
    let value = [
        0x03, 0x01, 0x00, 0x00, 0xfd, 0xf2, // type 3, count 1, ASN 65010
        0x02, 0x01, 0x00, 0x01, 0xf0, 0x00, // type 2, count 1, ASN 126976
    ];
    let update = update_with_as4_path(&value);
    let warnings = update.attributes.validation_warnings();
    assert_eq!(
        warnings
            .iter()
            .filter(|w| matches!(
                w,
                BgpValidationWarning::As4PathConfedSegmentsDiscarded { .. }
            ))
            .count(),
        1
    );
    let warning = warnings
        .iter()
        .find(|w| {
            matches!(
                w,
                BgpValidationWarning::As4PathConfedSegmentsDiscarded { .. }
            )
        })
        .unwrap();
    assert_eq!(
        warning,
        &BgpValidationWarning::As4PathConfedSegmentsDiscarded { removed: 1 }
    );
    assert_eq!(warning.action(), ValidationAction::None);
    // The attribute is kept lossless with its confederation segment; the
    // RFC 6793 §6 removal happens in the merge (effective AS path).
    let as4_path = update.attributes.as4_path().expect("AS4_PATH decoded");
    assert_eq!(as4_path.segments.len(), 2);
    assert!(matches!(
        &as4_path.segments[0],
        AsPathSegment::ConfedSequence(_)
    ));
    assert!(matches!(
        &as4_path.segments[1],
        AsPathSegment::AsSequence(asns) if asns.len() == 1 && asns[0].to_u32() == 126976
    ));
    assert_eq!(
        update.attributes.effective_as_path(),
        Some(AsPath::from_segments(vec![AsPathSegment::sequence([
            126976
        ])]))
    );
    // The original bytes are preserved on re-encode.
    let encoded = update.attributes.encode(AsnLength::Bits16).unwrap();
    assert!(encoded.windows(15).any(|w| w
        == [
            0xc0, 0x11, 0x0c, 0x03, 0x01, 0x00, 0x00, 0xfd, 0xf2, 0x02, 0x01, 0x00, 0x01, 0xf0,
            0x00
        ]));

    // Control: AS4_PATH with only an AS_SEQUENCE is clean and unchanged.
    let clean_value = [0x02, 0x01, 0x00, 0x01, 0xf0, 0x00];
    let update = update_with_as4_path(&clean_value);
    assert!(update.attributes.validation_warnings().is_empty());
    assert_eq!(
        update.attributes.as4_path().unwrap(),
        &AsPath::from_segments(vec![AsPathSegment::sequence([126976])])
    );
}

#[test]
fn rfc6793_6_28_confed_set_in_as4_path_is_reported_and_discarded() {
    // AS_CONFED_SET [64497]
    let value = [0x04, 0x01, 0x00, 0x00, 0xfb, 0xf1];
    let update = update_with_as4_path(&value);
    let warnings = update.attributes.validation_warnings();
    assert!(
        !warnings.contains(&BgpValidationWarning::AsPathContainsConfedSet {
            attr_type: AttrType::AS4_PATH
        })
    );
    assert!(warnings.contains(&BgpValidationWarning::As4PathConfedSegmentsDiscarded { removed: 1 }));
    let as4_path = update.attributes.as4_path().expect("AS4_PATH decoded");
    assert_eq!(as4_path.segments.len(), 1);
    assert!(matches!(&as4_path.segments[0], AsPathSegment::ConfedSet(_)));
    // The merge removes the confed segment: only the leading AS_PATH remains.
    assert_eq!(
        update.attributes.effective_as_path(),
        Some(AsPath::from_segments(vec![AsPathSegment::sequence([
            23456
        ])]))
    );
}

#[test]
fn rfc6793_6_29_confed_segments_are_removed_from_as4_path() {
    // AS_CONFED_SEQUENCE [65010] + AS_CONFED_SET [64497] + AS_SEQUENCE [126976]
    let value = [
        0x03, 0x01, 0x00, 0x00, 0xfd, 0xf2, // ConfedSequence 65010
        0x04, 0x01, 0x00, 0x00, 0xfb, 0xf1, // ConfedSet 64497
        0x02, 0x01, 0x00, 0x01, 0xf0, 0x00, // AsSequence 126976
    ];
    let update = update_with_as4_path(&value);
    assert!(update
        .attributes
        .validation_warnings()
        .contains(&BgpValidationWarning::As4PathConfedSegmentsDiscarded { removed: 2 }));
    let as4_path = update.attributes.as4_path().expect("AS4_PATH decoded");
    assert_eq!(as4_path.segments.len(), 3);
    assert_eq!(
        update.attributes.effective_as_path(),
        Some(AsPath::from_segments(vec![AsPathSegment::sequence([
            126976
        ])]))
    );
}

#[test]
fn rfc6793_6_31_too_short_as4_path_is_malformed() {
    // Length 4: two zero-count segment headers.
    let update = update_with_as4_path(&[0x02, 0x00, 0x02, 0x00]);
    let warning = update
        .attributes
        .validation_warnings()
        .iter()
        .find(|w| {
            matches!(
                w,
                BgpValidationWarning::OptionalAttributeError {
                    attr_type: AttrType::AS4_PATH,
                    ..
                }
            )
        })
        .expect("OptionalAttributeError for AS4_PATH");
    assert_eq!(warning.action(), ValidationAction::AttributeDiscard);
    assert!(update.attributes.as4_path().is_none());
    assert!(matches!(
        update
            .attributes
            .get_attr(AttrType::AS4_PATH)
            .unwrap()
            .value,
        AttributeValue::Raw(_)
    ));
}

#[test]
fn rfc6793_6_32_as4_path_shorter_than_six_octets_is_malformed() {
    let update = update_with_as4_path(&[0x02, 0x00]);
    let warning = update
        .attributes
        .validation_warnings()
        .iter()
        .find(|w| {
            matches!(
                w,
                BgpValidationWarning::OptionalAttributeError {
                    attr_type: AttrType::AS4_PATH,
                    ..
                }
            )
        })
        .expect("OptionalAttributeError for AS4_PATH");
    assert_eq!(warning.action(), ValidationAction::AttributeDiscard);

    // Control: the minimum valid AS4_PATH (one ASN) parses clean.
    let update = update_with_as4_path(&[0x02, 0x01, 0x00, 0x01, 0xf0, 0x00]);
    assert!(update.attributes.validation_warnings().is_empty());
    assert_eq!(
        update.attributes.as4_path().unwrap(),
        &AsPath::from_segments(vec![AsPathSegment::sequence([126976])])
    );
}

#[test]
fn rfc6793_6_33_zero_count_segment_in_as4_path_is_malformed() {
    let value = [0x02, 0x00, 0x02, 0x01, 0x00, 0x01, 0xf0, 0x00];
    let update = update_with_as4_path(&value);
    let warning = update
        .attributes
        .validation_warnings()
        .iter()
        .find(|w| {
            matches!(
                w,
                BgpValidationWarning::OptionalAttributeError {
                    attr_type: AttrType::AS4_PATH,
                    ..
                }
            )
        })
        .expect("OptionalAttributeError for AS4_PATH");
    assert_eq!(warning.action(), ValidationAction::AttributeDiscard);
}

#[test]
fn rfc6793_4_1_4_effective_asn_prefers_four_octet_capability() {
    let params = capabilities_param(&[&[65, 4, 0x00, 0x01, 0xf0, 0x00]]);
    let body = open_body_with(4, 23456, 180, [192, 0, 2, 1], &params);
    let open = parse_open_body(&body);
    assert_eq!(open.asn, Asn::new_16bit(23456));
    assert_eq!(open.effective_asn(), Asn::new_32bit(126976));

    // Control: an OPEN without the capability uses the My AS field.
    let open = parse_open_body(&open_body(65000));
    assert_eq!(open.effective_asn(), Asn::new_16bit(65000));
}

#[test]
fn rfc6793_4_2_3_17_19_non_as_trans_aggregator_ignores_as4_path() {
    let mut attrs = vec![
        0x40, 0x01, 0x01, 0x00, // ORIGIN = IGP
        // 2-octet AS_PATH: [65001, 23456]
        0x40, 0x02, 0x06, 0x02, 0x02, 0xfd, 0xe9, 0x5b, 0xa0,
    ];
    attrs.extend_from_slice(&next_hop_attr());
    // AGGREGATOR (2-octet) AS = 65000 (not AS_TRANS) and AS4_AGGREGATOR
    attrs.extend_from_slice(&[0xc0, 0x07, 0x06, 0xfd, 0xe8, 192, 0, 2, 1]);
    attrs.extend_from_slice(&[0xc0, 0x12, 0x08, 0x00, 0x00, 0xfd, 0xe8, 192, 0, 2, 1]);
    // AS4_PATH: AS_SEQUENCE [126976]
    attrs.extend_from_slice(&[0xc0, 0x11, 0x06, 0x02, 0x01, 0x00, 0x01, 0xf0, 0x00]);
    let update = parse_bgp_update_message(
        Bytes::from(update_body(&[], &attrs, &[24, 203, 0, 113])),
        false,
        &AsnLength::Bits16,
    )
    .unwrap();
    assert_eq!(
        update
            .attributes
            .effective_as_path()
            .unwrap()
            .to_u32_vec_opt(false),
        Some(vec![65001, 23456])
    );

    // Without AS4_AGGREGATOR the RFC 6793 §4.2.3 suppression does not apply.
    let mut attrs = vec![
        0x40, 0x01, 0x01, 0x00, 0x40, 0x02, 0x06, 0x02, 0x02, 0xfd, 0xe9, 0x5b, 0xa0,
    ];
    attrs.extend_from_slice(&next_hop_attr());
    attrs.extend_from_slice(&[0xc0, 0x07, 0x06, 0xfd, 0xe8, 192, 0, 2, 1]);
    attrs.extend_from_slice(&[0xc0, 0x11, 0x06, 0x02, 0x01, 0x00, 0x01, 0xf0, 0x00]);
    let update = parse_bgp_update_message(
        Bytes::from(update_body(&[], &attrs, &[24, 203, 0, 113])),
        false,
        &AsnLength::Bits16,
    )
    .unwrap();
    assert_eq!(
        update
            .attributes
            .effective_as_path()
            .unwrap()
            .to_u32_vec_opt(false),
        Some(vec![65001, 126976])
    );

    // Control: AGGREGATOR AS = AS_TRANS (23456) keeps the AS4_PATH merge.
    let mut attrs = vec![
        0x40, 0x01, 0x01, 0x00, 0x40, 0x02, 0x06, 0x02, 0x02, 0xfd, 0xe9, 0x5b, 0xa0,
    ];
    attrs.extend_from_slice(&next_hop_attr());
    attrs.extend_from_slice(&[0xc0, 0x07, 0x06, 0x5b, 0xa0, 192, 0, 2, 1]);
    attrs.extend_from_slice(&[0xc0, 0x12, 0x08, 0x00, 0x01, 0xf0, 0x00, 192, 0, 2, 1]);
    attrs.extend_from_slice(&[0xc0, 0x11, 0x06, 0x02, 0x01, 0x00, 0x01, 0xf0, 0x00]);
    let update = parse_bgp_update_message(
        Bytes::from(update_body(&[], &attrs, &[24, 203, 0, 113])),
        false,
        &AsnLength::Bits16,
    )
    .unwrap();
    assert_eq!(
        update
            .attributes
            .effective_as_path()
            .unwrap()
            .to_u32_vec_opt(false),
        Some(vec![65001, 126976])
    );
}

#[test]
fn rfc6793_4_2_3_aggregator_suppression_requires_as4_aggregator_parity() {
    use bgpkit_parser::BgpkitParser;
    use std::io::Cursor;

    fn as4_attrs(with_as4_aggregator: bool) -> Vec<u8> {
        let mut attrs = Vec::new();
        attrs.extend_from_slice(&attr(0x40, 1, &[0]));
        // AS_PATH (4-octet): [65001, 23456]
        attrs.extend_from_slice(&attr(
            0x40,
            2,
            &[0x02, 0x02, 0x00, 0x00, 0xfd, 0xe9, 0x00, 0x00, 0x5b, 0xa0],
        ));
        attrs.extend_from_slice(&next_hop_attr());
        attrs.extend_from_slice(&attr(0xc0, 7, &[0x00, 0x00, 0xfd, 0xe8, 192, 0, 2, 1]));
        attrs.extend_from_slice(&attr(0xc0, 17, &[0x02, 0x01, 0x00, 0x01, 0xf0, 0x00]));
        if with_as4_aggregator {
            attrs.extend_from_slice(&attr(0xc0, 18, &[0x00, 0x00, 0xfd, 0xe8, 192, 0, 2, 1]));
        }
        attrs
    }

    for (with_as4_aggregator, expected) in
        [(true, vec![65001, 23456]), (false, vec![65001, 126976])]
    {
        let attrs = as4_attrs(with_as4_aggregator);
        let wire = bgp4mp_update_wire(&[], &attrs, &[24, 203, 0, 113]);
        let owned: Vec<BgpElem> = BgpkitParser::from_reader(Cursor::new(wire.clone()))
            .into_elem_iter()
            .collect();
        assert_eq!(owned.len(), 1);
        assert_eq!(
            owned[0]
                .as_path
                .as_ref()
                .and_then(|p| p.to_u32_vec_opt(false)),
            Some(expected.clone())
        );
        let mut parser = BgpkitParser::from_reader(Cursor::new(wire.clone()));
        let mut borrowed = 0;
        while let Some(batch) = parser.next_record_elems() {
            for view in &batch {
                let elem = view.to_bgp_elem();
                assert_eq!(
                    elem.as_path.as_ref().and_then(|p| p.to_u32_vec_opt(false)),
                    Some(expected.clone())
                );
                borrowed += 1;
            }
        }
        assert_eq!(borrowed, 1);
        let routes: Vec<Option<Vec<u32>>> = BgpkitParser::from_reader(Cursor::new(wire))
            .into_route_iter()
            .map(|route| {
                route
                    .as_path
                    .as_deref()
                    .and_then(|p| p.to_u32_vec_opt(false))
            })
            .collect();
        assert_eq!(routes, vec![Some(expected)]);
    }
}
