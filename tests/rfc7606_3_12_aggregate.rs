//! RFC 7606 §3(h): when an UPDATE carries multiple malformed attributes with
//! different error-handling approaches, the strongest action must be used.
//!
//! RFC 7606 §3(h) text:
//! "When multiple attribute errors exist in an UPDATE message, if the same
//! approach (as described in Section 2) is specified for the handling of these
//! malformed attributes, then the specified approach MUST be used. Otherwise,
//! the approach with the strongest action MUST be used."

use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::messages::parse_bgp_update_message;
use bytes::Bytes;

fn build_update(withdrawn: &[u8], attrs: &[u8], announced: &[u8]) -> Bytes {
    let mut msg = Vec::new();
    msg.extend_from_slice(&(withdrawn.len() as u16).to_be_bytes());
    msg.extend_from_slice(withdrawn);
    msg.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    msg.extend_from_slice(attrs);
    msg.extend_from_slice(announced);
    Bytes::from(msg)
}

fn parse_ipv4_update(attrs: &[u8]) -> BgpUpdateMessage {
    let msg = build_update(&[], attrs, &[24, 203, 0, 113]);
    parse_bgp_update_message(msg, false, &AsnLength::Bits32).expect("UPDATE must parse")
}

/// Well-formed AS_PATH and NEXT_HOP for a classic IPv4 announcement.
fn as_path_and_next_hop() -> Vec<u8> {
    vec![
        0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfb, 0xf0, // AS_PATH = [64496]
        0x40, 0x03, 0x04, 192, 0, 2, 254, // NEXT_HOP = 192.0.2.254
    ]
}

/// ORIGIN with an invalid value (5): RFC 7606 §7.1 treat-as-withdraw.
fn malformed_origin() -> Vec<u8> {
    vec![0x40, 0x01, 0x01, 0x05]
}

fn clean_origin() -> Vec<u8> {
    vec![0x40, 0x01, 0x01, 0x00]
}

/// ATOMIC_AGGREGATE with a non-zero length: RFC 7606 §7.6 attribute-discard.
fn malformed_atomic_aggregate() -> Vec<u8> {
    vec![0x40, 0x06, 0x01, 0x00]
}

/// MP_REACH_NLRI for 2001:db8::/32 (valid).
fn mp_reach_ipv6_attr() -> Vec<u8> {
    let mut value = vec![0x00, 0x02, 0x01, 0x10];
    value.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    value.push(0x00);
    value.extend_from_slice(&[32, 0x20, 0x01, 0x0d, 0xb8]);
    let mut attr = vec![0x80, 0x0e, value.len() as u8];
    attr.extend_from_slice(&value);
    attr
}

/// MP_REACH_NLRI truncated after AFI/SAFI: RFC 7606 §7.11 AFI/SAFI disable.
fn malformed_mp_reach_attr() -> Vec<u8> {
    vec![0x80, 0x0e, 0x03, 0x00, 0x02, 0x01]
}

fn actions(update: &BgpUpdateMessage) -> Vec<ValidationAction> {
    update
        .attributes
        .validation_warnings()
        .iter()
        .map(BgpValidationWarning::action)
        .collect()
}

#[test]
fn validation_action_orders_most_severe_first() {
    // ValidationAction::aggregate uses Ord::min, so the derived variant order
    // must put the strongest action first.
    assert!(ValidationAction::SessionReset < ValidationAction::AfiSafiDisable);
    assert!(ValidationAction::AfiSafiDisable < ValidationAction::TreatAsWithdraw);
    assert!(ValidationAction::TreatAsWithdraw < ValidationAction::AttributeDiscard);
    assert!(ValidationAction::AttributeDiscard < ValidationAction::None);
}

#[test]
fn clean_update_aggregates_to_none() {
    let mut attrs = clean_origin();
    attrs.extend_from_slice(&as_path_and_next_hop());
    let update = parse_ipv4_update(&attrs);

    assert!(update.attributes.validation_warnings().is_empty());
    assert_eq!(
        update.attributes.aggregate_validation_action(),
        ValidationAction::None
    );
}

#[test]
fn single_attribute_discard_fault_aggregates_to_attribute_discard() {
    let mut attrs = clean_origin();
    attrs.extend_from_slice(&as_path_and_next_hop());
    attrs.extend_from_slice(&malformed_atomic_aggregate());
    let update = parse_ipv4_update(&attrs);

    assert_eq!(actions(&update), vec![ValidationAction::AttributeDiscard]);
    assert_eq!(
        update.attributes.aggregate_validation_action(),
        ValidationAction::AttributeDiscard
    );
}

#[test]
fn treat_as_withdraw_wins_over_attribute_discard_in_either_order() {
    let mut discard_then_taw = malformed_atomic_aggregate();
    discard_then_taw.extend_from_slice(&malformed_origin());
    discard_then_taw.extend_from_slice(&as_path_and_next_hop());

    let mut taw_then_discard = malformed_origin();
    taw_then_discard.extend_from_slice(&as_path_and_next_hop());
    taw_then_discard.extend_from_slice(&malformed_atomic_aggregate());

    for attrs in [discard_then_taw, taw_then_discard] {
        let update = parse_ipv4_update(&attrs);
        let actions = actions(&update);

        assert_eq!(
            actions.len(),
            2,
            "warnings: {:?}",
            update.attributes.validation_warnings()
        );
        assert!(actions.contains(&ValidationAction::TreatAsWithdraw));
        assert!(actions.contains(&ValidationAction::AttributeDiscard));
        assert_eq!(
            update.attributes.aggregate_validation_action(),
            ValidationAction::TreatAsWithdraw
        );
    }
}

#[test]
fn afi_safi_disable_wins_over_treat_as_withdraw_and_attribute_discard() {
    let mut attrs = malformed_origin();
    attrs.extend_from_slice(&as_path_and_next_hop());
    attrs.extend_from_slice(&malformed_atomic_aggregate());
    attrs.extend_from_slice(&malformed_mp_reach_attr());
    let update = parse_ipv4_update(&attrs);
    let actions = actions(&update);

    assert!(actions.contains(&ValidationAction::AfiSafiDisable));
    assert!(actions.contains(&ValidationAction::TreatAsWithdraw));
    assert!(actions.contains(&ValidationAction::AttributeDiscard));
    // MpAttributeNotFirst and MultipleNlriCarriers are sender-side findings.
    assert!(actions.contains(&ValidationAction::None));
    assert_eq!(
        update.attributes.aggregate_validation_action(),
        ValidationAction::AfiSafiDisable
    );
}

#[test]
fn session_reset_wins_over_all_other_actions() {
    let mut attrs = malformed_origin();
    attrs.extend_from_slice(&as_path_and_next_hop());
    attrs.extend_from_slice(&malformed_atomic_aggregate());
    attrs.extend_from_slice(&mp_reach_ipv6_attr());
    attrs.extend_from_slice(&mp_reach_ipv6_attr()); // duplicate MP_REACH_NLRI
    let update = parse_ipv4_update(&attrs);
    let actions = actions(&update);

    assert!(
        update
            .attributes
            .validation_warnings()
            .iter()
            .any(|w| matches!(
                w,
                BgpValidationWarning::DuplicateAttribute {
                    attr_type: AttrType::MP_REACHABLE_NLRI
                }
            )),
        "warnings: {:?}",
        update.attributes.validation_warnings()
    );
    assert!(actions.contains(&ValidationAction::SessionReset));
    assert!(actions.contains(&ValidationAction::TreatAsWithdraw));
    assert!(actions.contains(&ValidationAction::AttributeDiscard));
    assert!(actions.contains(&ValidationAction::None));
    assert_eq!(
        update.attributes.aggregate_validation_action(),
        ValidationAction::SessionReset
    );
}
