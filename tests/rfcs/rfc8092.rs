//! Wire-level tests for RFC 8092 BGP Large Communities attribute handling.

use super::common::*;
use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::messages::parse_bgp_update_message;
use bytes::Bytes;

fn parse_update(attrs: &[u8]) -> BgpUpdateMessage {
    let mut all = origin_as_path_attrs();
    all.extend_from_slice(&[0x40, 0x03, 0x04, 192, 0, 2, 254]);
    all.extend_from_slice(attrs);
    parse_bgp_update_message(
        Bytes::from(update_body(&[], &all, &[24, 203, 0, 113])),
        false,
        &AsnLength::Bits32,
    )
    .expect("UPDATE parses")
}

fn large_communities(update: &BgpUpdateMessage) -> Vec<LargeCommunity> {
    update
        .attributes
        .get_attr(AttrType::LARGE_COMMUNITIES)
        .and_then(|attr| match attr.value {
            AttributeValue::LargeCommunities(v) => Some(v),
            _ => None,
        })
        .expect("LARGE_COMMUNITIES decoded")
}

#[test]
fn rfc8092_3_4_duplicate_large_communities_are_removed() {
    let mut value = Vec::new();
    value.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3]);
    value.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3]); // duplicate
    value.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 5, 0, 0, 0, 6]);
    let update = parse_update(&attr(0xc0, 32, &value));
    let communities = large_communities(&update);
    assert_eq!(
        communities,
        vec![
            LargeCommunity::new(1, [2, 3]),
            LargeCommunity::new(4, [5, 6]),
        ]
    );
    assert!(update.attributes.validation_warnings().is_empty());

    // Control: distinct values are all retained.
    let mut value = Vec::new();
    value.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3]);
    value.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 5, 0, 0, 0, 6]);
    let update = parse_update(&attr(0xc0, 32, &value));
    assert_eq!(large_communities(&update).len(), 2);
}

#[test]
fn rfc8092_6_7_large_communities_length_must_be_nonzero_multiple_of_12() {
    for length in [0usize, 11, 13] {
        let value = vec![0u8; length];
        let update = parse_update(&attr(0xc0, 32, &value));
        let warnings = update.attributes.validation_warnings();
        assert!(
            warnings.iter().any(|w| matches!(
                w,
                BgpValidationWarning::AttributeLengthError {
                    attr_type: AttrType::LARGE_COMMUNITIES,
                    ..
                }
            )),
            "length {length}: missing AttributeLengthError: {warnings:?}"
        );
        assert_eq!(
            update.attributes.aggregate_validation_action(),
            ValidationAction::TreatAsWithdraw,
            "length {length}"
        );
    }

    // Control: length 24 is a valid non-zero multiple of 12.
    let value = vec![0u8; 24];
    let update = parse_update(&attr(0xc0, 32, &value));
    assert!(!update
        .attributes
        .validation_warnings()
        .iter()
        .any(|w| matches!(
            w,
            BgpValidationWarning::AttributeLengthError {
                attr_type: AttrType::LARGE_COMMUNITIES,
                ..
            }
        )));
    assert_eq!(large_communities(&update).len(), 1);
}
