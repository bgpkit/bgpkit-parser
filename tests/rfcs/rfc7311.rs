//! Wire-level tests for RFC 7311 AIGP attribute validation.

use super::common::*;
use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::*;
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

fn aigp_attr(flags: u8, tlvs: &[u8]) -> Vec<u8> {
    attr(flags, 26, tlvs)
}

fn aigp_metric_tlv(metric: u64) -> Vec<u8> {
    let mut tlv = vec![0x01, 0x00, 0x0b];
    tlv.extend_from_slice(&metric.to_be_bytes());
    tlv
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
// §3.2 Handling a Malformed AIGP Attribute
// ---------------------------------------------------------------------------

#[test]
fn rfc7311_3_2_3_aigp_type1_tlv_length_must_be_11() {
    // A type-1 AIGP TLV whose length is not 11 is malformed: the attribute must
    // be discarded (RFC 7311 §3, §3.2), retained raw and re-encoded losslessly.
    let cases: Vec<(Vec<u8>, bool)> = vec![
        // TLV type 1, length 5, two value octets: malformed.
        (vec![0x01, 0x00, 0x05, 0xAA, 0xBB], false),
        // Control: TLV type 1, length 11 with the 8-octet metric 42.
        (aigp_metric_tlv(42), true),
    ];

    for (payload, valid) in cases {
        let mut attrs = clean_ipv4_attrs();
        let aigp = aigp_attr(0x80, &payload);
        attrs.extend_from_slice(&aigp);
        let update = parse_update(&attrs);

        assert_eq!(
            update
                .announced_prefixes
                .iter()
                .map(|p| p.prefix.to_string())
                .collect::<Vec<_>>(),
            vec!["203.0.113.0/24"],
            "the route is still announced"
        );

        if valid {
            let value = &update.attributes.get_attr(AttrType::AIGP).unwrap().value;
            match value {
                AttributeValue::Aigp(aigp) => assert_eq!(aigp.accumulated_metric(), Some(42)),
                other => panic!("expected Aigp, got {other:?}"),
            }
            assert!(
                update.attributes.validation_warnings().is_empty(),
                "{:?}",
                update.attributes.validation_warnings()
            );
        } else {
            let value = &update.attributes.get_attr(AttrType::AIGP).unwrap().value;
            match value {
                AttributeValue::Raw(raw) => {
                    assert_eq!(raw.code, 26);
                    assert_eq!(raw.bytes.as_ref(), payload.as_slice());
                }
                other => panic!("expected Raw fallback, got {other:?}"),
            }
            let w = warning(&update.attributes, "optional_attribute_error")
                .expect("OptionalAttributeError warning");
            assert!(matches!(
                w,
                BgpValidationWarning::OptionalAttributeError {
                    attr_type: AttrType::AIGP,
                    ..
                }
            ));
            assert_eq!(w.action(), ValidationAction::AttributeDiscard);
            assert_eq!(
                update.attributes.aggregate_validation_action(),
                ValidationAction::AttributeDiscard
            );
            assert_eq!(
                update.attributes.encode(AsnLength::Bits32).unwrap(),
                Bytes::from(attrs.clone())
            );
        }
    }
}

#[test]
fn rfc7311_3_2_3_aigp_tlv_length_below_minimum_is_discarded() {
    // RFC 7311 §3: the minimum TLV length is 3. A TLV length of 2 is malformed
    // and surfaces as attribute discard through the UPDATE path.
    let cases: Vec<Vec<u8>> = vec![vec![0x01, 0x00, 0x02], vec![0x01, 0x00, 0x02, 0x00]];

    for payload in cases {
        let mut attrs = clean_ipv4_attrs();
        attrs.extend_from_slice(&aigp_attr(0x80, &payload));
        let update = parse_update(&attrs);

        let value = &update.attributes.get_attr(AttrType::AIGP).unwrap().value;
        assert!(
            matches!(value, AttributeValue::Raw(raw) if raw.code == 26 && raw.bytes.as_ref() == payload.as_slice()),
            "expected Raw fallback, got {value:?}"
        );
        let w = warning(&update.attributes, "optional_attribute_error")
            .expect("OptionalAttributeError warning");
        assert_eq!(w.action(), ValidationAction::AttributeDiscard);
        assert_eq!(
            update.attributes.encode(AsnLength::Bits32).unwrap(),
            Bytes::from(attrs)
        );
    }
}

#[test]
fn rfc7311_3_2_3_aigp_transitive_flag_is_attribute_discard() {
    // RFC 7311 §3.2: an AIGP attribute carrying the transitive bit is malformed
    // and must be discarded (not treat-as-withdraw).
    let cases: Vec<(u8, bool)> = vec![(0xC0, false), (0x80, true)];

    for (flags, clean) in cases {
        let mut attrs = clean_ipv4_attrs();
        attrs.extend_from_slice(&aigp_attr(flags, &aigp_metric_tlv(100)));
        let update = parse_update(&attrs);

        if clean {
            assert!(
                update.attributes.validation_warnings().is_empty(),
                "{:?}",
                update.attributes.validation_warnings()
            );
        } else {
            let w = warning(&update.attributes, "attribute_flags_error")
                .expect("AttributeFlagsError warning");
            assert!(matches!(
                w,
                BgpValidationWarning::AttributeFlagsError {
                    attr_type: AttrType::AIGP,
                    ..
                }
            ));
            assert_eq!(w.action(), ValidationAction::AttributeDiscard);
        }
    }
}

#[test]
fn rfc7311_3_2_6_first_aigp_tlv_max_metric_value() {
    // RFC 7311 §3.2: a first AIGP TLV carrying 0xffffffffffffffff SHOULD be
    // considered malformed and discarded; the decoded value is retained.
    let cases: Vec<(Vec<u8>, bool)> = vec![
        (aigp_metric_tlv(u64::MAX), true),
        (aigp_metric_tlv(u64::MAX - 1), false),
        // The rule applies to the first AIGP TLV only.
        (
            [aigp_metric_tlv(1), aigp_metric_tlv(u64::MAX)].concat(),
            false,
        ),
    ];

    for (payload, expect_warning) in cases {
        let mut attrs = clean_ipv4_attrs();
        attrs.extend_from_slice(&aigp_attr(0x80, &payload));
        let update = parse_update(&attrs);

        assert!(matches!(
            update.attributes.get_attr(AttrType::AIGP).unwrap().value,
            AttributeValue::Aigp(_)
        ));
        if expect_warning {
            let w = warning(&update.attributes, "aigp_max_metric_value")
                .expect("AigpMaxMetricValue warning");
            assert!(matches!(w, BgpValidationWarning::AigpMaxMetricValue));
            assert_eq!(w.action(), ValidationAction::AttributeDiscard);
            assert_eq!(
                update.attributes.aggregate_validation_action(),
                ValidationAction::AttributeDiscard
            );
            let value = &update.attributes.get_attr(AttrType::AIGP).unwrap().value;
            match value {
                AttributeValue::Aigp(aigp) => {
                    assert_eq!(aigp.accumulated_metric(), Some(u64::MAX))
                }
                other => panic!("expected Aigp, got {other:?}"),
            }
            assert_eq!(
                update.attributes.encode(AsnLength::Bits32).unwrap(),
                Bytes::from(attrs)
            );
        } else {
            assert!(
                update.attributes.validation_warnings().is_empty(),
                "{:?}",
                update.attributes.validation_warnings()
            );
        }
    }
}

#[test]
fn rfc7311_3_2_6_diagnostic_iterator_reports_max_metric() {
    let mut attrs = clean_ipv4_attrs();
    attrs.extend_from_slice(&aigp_attr(0x80, &aigp_metric_tlv(u64::MAX)));
    let wire = bgp4mp_update_wire(&[], &attrs, &[24, 203, 0, 113]);
    let mut iter = BgpkitParser::from_reader(Cursor::new(wire.clone())).into_diagnostic_iter();

    match iter.next().expect("record event") {
        DiagnosticEvent::Record { warnings, raw, .. } => {
            let w = warnings
                .iter()
                .find(|w| w.code() == "aigp_max_metric_value")
                .expect("aigp_max_metric_value warning");
            assert_eq!(w.action(), ValidationAction::AttributeDiscard);
            assert_eq!(raw.raw_bytes().as_ref(), wire.as_slice());
        }
        event => panic!("expected record event, got {event:?}"),
    }
    assert!(iter.next().is_none());
}
