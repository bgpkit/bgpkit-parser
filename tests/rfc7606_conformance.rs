//! RFC 7606 conformance probes (clause-derived wire-level reproducers).

use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::messages::parse_bgp_update_message;
use bytes::Bytes;

/// Build a minimal valid BGP UPDATE body: withdrawn, attrs, nlri.
fn build_update_body(withdrawn: &[u8], attrs: &[u8], nlri: &[u8]) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&(withdrawn.len() as u16).to_be_bytes());
    msg.extend_from_slice(withdrawn);
    msg.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    msg.extend_from_slice(attrs);
    msg.extend_from_slice(nlri);
    msg
}

/// ORIGIN(IGP) + AS_PATH(empty) + NEXT_HOP(1.2.3.4)
fn build_valid_attrs() -> Vec<u8> {
    let mut attrs = Vec::new();
    attrs.extend_from_slice(&[0x40, 0x01, 0x01, 0x00]);
    attrs.extend_from_slice(&[0x40, 0x02, 0x00]);
    attrs.extend_from_slice(&[0x40, 0x03, 0x04, 0x01, 0x02, 0x03, 0x04]);
    attrs
}

/// 10.0.0.0/24
fn valid_nlri_prefix() -> Vec<u8> {
    vec![0x18, 0x0A, 0x00, 0x00]
}

fn parse_update(attrs: &[u8]) -> BgpUpdateMessage {
    let body = build_update_body(&[], attrs, &valid_nlri_prefix());
    parse_bgp_update_message(Bytes::from(body), false, &AsnLength::Bits32)
        .expect("parsing the UPDATE itself must not be fatal")
}

// RFC 7606 §4: a zero-length attribute is a syntax error unless the attribute is
// specified as one that may have zero length. COMMUNITIES (type 8, RFC 1997) is not.
#[test]
fn rfc7606_4_16_zero_length_communities_is_syntax_error() {
    let mut attrs = build_valid_attrs();
    // COMMUNITIES, optional transitive (0xC0), length 0
    attrs.extend_from_slice(&[0xC0, 0x08, 0x00]);
    let update = parse_update(&attrs);
    let warnings = update.attributes.validation_warnings();
    assert!(
        !warnings.is_empty(),
        "zero-length COMMUNITIES must produce a validation warning (RFC 7606 §4)"
    );
    assert!(
        warnings
            .iter()
            .any(|w| w.action() == ValidationAction::TreatAsWithdraw),
        "malformed COMMUNITIES is treat-as-withdraw (RFC 7606 §7.8)"
    );
}

// Same rule for the other variable-length attribute families that used to accept an
// empty value silently: EXTENDED_COMMUNITIES (16), CLUSTER_LIST (10), LARGE_COMMUNITIES (32).
#[test]
fn rfc7606_4_16_zero_length_other_variable_attributes_is_syntax_error() {
    // (flags, type) pairs: optional transitive communities, optional non-transitive cluster list
    for (flags, ty) in [(0xC0u8, 16u8), (0xC0, 32), (0x80, 10)] {
        let mut attrs = build_valid_attrs();
        attrs.extend_from_slice(&[flags, ty, 0x00]);
        let update = parse_update(&attrs);
        let warnings = update.attributes.validation_warnings();
        assert!(
            warnings
                .iter()
                .any(|w| matches!(w, BgpValidationWarning::AttributeLengthError { attr_type, .. } if *attr_type == AttrType::from(ty))),
            "zero-length attribute type {ty} must produce AttributeLengthError (RFC 7606 §4)"
        );
        assert!(warnings
            .iter()
            .any(|w| w.action() == ValidationAction::TreatAsWithdraw));
    }
}

// RFC 6793 §6: an AS4_PATH shorter than 6 octets is malformed and discarded.
#[test]
fn rfc6793_6_zero_length_as4_path_is_malformed() {
    let mut attrs = build_valid_attrs();
    attrs.extend_from_slice(&[0xC0, 0x11, 0x00]);
    let update = parse_update(&attrs);
    let warnings = update.attributes.validation_warnings();
    assert!(
        warnings.iter().any(|w| matches!(
            w,
            BgpValidationWarning::AttributeLengthError { attr_type, .. }
                if *attr_type == AttrType::AS4_PATH
        )),
        "zero-length AS4_PATH must produce AttributeLengthError"
    );
    assert!(
        warnings
            .iter()
            .any(|w| w.action() == ValidationAction::AttributeDiscard),
        "malformed AS4_PATH is attribute discard (RFC 6793 §6)"
    );
}

// Control: a well-formed 4-byte COMMUNITIES attribute parses clean.
#[test]
fn rfc7606_control_communities_ok() {
    let mut attrs = build_valid_attrs();
    attrs.extend_from_slice(&[0xC0, 0x08, 0x04, 0x00, 0x00, 0x00, 0x01]);
    let update = parse_update(&attrs);
    assert!(update.attributes.validation_warnings().is_empty());
}

// RFC 7606 §3(c) (clause RFC7606-3-6): conflicting Optional/Transitive flag bits make the
// attribute malformed. Typed attributes covered by validate_attribute_flags:
// optional non-transitive (0x80): AIGP(26), BGP_LS_ATTRIBUTE(29), BGPSEC_PATH(33);
// optional transitive (0xC0): PMSI_TUNNEL(22), TUNNEL_ENCAPSULATION(23),
// PE_DISTINGUISHER_LABELS(27), SFP_ATTRIBUTE(37), BFD_DISCRIMINATOR(38),
// BGP_PREFIX_SID(40), BIER(41), ATTR_SET(128).
#[test]
fn rfc7606_3_6_flag_mismatch_on_typed_attributes() {
    let cases: [(u8, u8, u8); 11] = [
        (26, 0x80, 0xC0),
        (29, 0x80, 0xC0),
        (33, 0x80, 0xC0),
        (22, 0xC0, 0x80),
        (23, 0xC0, 0x80),
        (27, 0xC0, 0x80),
        (37, 0xC0, 0x80),
        (38, 0xC0, 0x80),
        (40, 0xC0, 0x80),
        (41, 0xC0, 0x80),
        (128, 0xC0, 0x80),
    ];
    for (ty, ok_flags, bad_flags) in cases {
        // Wrong Optional/Transitive bits -> AttributeFlagsError for this type.
        let mut attrs = build_valid_attrs();
        attrs.extend_from_slice(&[bad_flags, ty, 0x01, 0x00]);
        let update = parse_update(&attrs);
        let warnings = update.attributes.validation_warnings();
        assert!(
            warnings.iter().any(|w| matches!(
                w,
                BgpValidationWarning::AttributeFlagsError { attr_type, .. }
                    if *attr_type == AttrType::from(ty)
            )),
            "type {ty} with flags 0x{bad_flags:02x} must produce AttributeFlagsError"
        );
        let expected_action = if ty == 26 {
            // RFC 7311 §3.2: AIGP with the transitive bit set is discarded.
            ValidationAction::AttributeDiscard
        } else {
            ValidationAction::TreatAsWithdraw
        };
        let flag_warning = warnings
            .iter()
            .find(|w| matches!(w, BgpValidationWarning::AttributeFlagsError { attr_type, .. } if *attr_type == AttrType::from(ty)))
            .expect("AttributeFlagsError warning");
        assert_eq!(
            flag_warning.action(),
            expected_action,
            "AttributeFlagsError on type {ty} maps to {expected_action:?} (RFC 7606 §3(c))"
        );

        // Correct flags -> no AttributeFlagsError for this type.
        let mut attrs = build_valid_attrs();
        attrs.extend_from_slice(&[ok_flags, ty, 0x01, 0x00]);
        let update = parse_update(&attrs);
        let warnings = update.attributes.validation_warnings();
        assert!(
            !warnings.iter().any(|w| matches!(
                w,
                BgpValidationWarning::AttributeFlagsError { attr_type, .. }
                    if *attr_type == AttrType::from(ty)
            )),
            "type {ty} with flags 0x{ok_flags:02x} must not produce AttributeFlagsError"
        );
    }
}

// RFC 7311 §3.2: an AIGP attribute with the transitive bit set is malformed and must be
// discarded (the RFC 7606 §3(c) exception to treat-as-withdraw).
#[test]
fn rfc7311_3_2_aigp_transitive_flag_is_attribute_discard() {
    let mut attrs = build_valid_attrs();
    // AIGP (26), optional+transitive flags 0xC0, TLV: type 1, length 11, 8-byte value 1
    attrs.extend_from_slice(&[0xC0, 0x1A, 0x0B, 0x01, 0x00, 0x0B, 0, 0, 0, 0, 0, 0, 0, 1]);
    let update = parse_update(&attrs);
    let warnings = update.attributes.validation_warnings();
    let flags = warnings
        .iter()
        .find(|w| matches!(w, BgpValidationWarning::AttributeFlagsError { attr_type, .. } if *attr_type == AttrType::AIGP));
    assert!(
        flags.is_some(),
        "AIGP with transitive bit must produce AttributeFlagsError"
    );
    assert_eq!(
        flags.unwrap().action(),
        ValidationAction::AttributeDiscard,
        "AIGP flag error is attribute discard (RFC 7311 §3.2)"
    );
}

// RFC 7311 §3.2 mandates attribute discard only when the AIGP codepoint arrives with the
// Transitive bit set; other AIGP flag conflicts stay treat-as-withdraw (RFC 7606 §3(c)).
#[test]
fn rfc7311_3_2_aigp_flag_actions_depend_on_transitive_bit() {
    let payload = [0x01u8, 0x00, 0x0B, 0, 0, 0, 0, 0, 0, 0, 1];
    let cases: [(u8, ValidationAction); 5] = [
        (0xC0, ValidationAction::AttributeDiscard),
        (0xE0, ValidationAction::AttributeDiscard),
        (0xA0, ValidationAction::TreatAsWithdraw),
        (0x40, ValidationAction::AttributeDiscard),
        (0x00, ValidationAction::TreatAsWithdraw),
    ];
    for (flags, expected) in cases {
        let mut attrs = build_valid_attrs();
        attrs.push(flags);
        attrs.push(26);
        attrs.push(payload.len() as u8);
        attrs.extend_from_slice(&payload);
        let update = parse_update(&attrs);
        let warnings = update.attributes.validation_warnings();
        let flag_warning = warnings
            .iter()
            .find(|w| matches!(w, BgpValidationWarning::AttributeFlagsError { attr_type, .. } if *attr_type == AttrType::AIGP))
            .unwrap_or_else(|| panic!("flags 0x{flags:02x}: expected AttributeFlagsError for AIGP"));
        assert_eq!(
            flag_warning.action(),
            expected,
            "flags 0x{flags:02x}: expected {expected:?}"
        );
    }
}
