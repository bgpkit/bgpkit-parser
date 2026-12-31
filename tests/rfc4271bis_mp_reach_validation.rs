//! RFC 4271bis §8.4.5.1 validation of the MP_REACH_NLRI Length of Next Hop
//! Address field.
//!
//! A next-hop length that is not any defined next-hop encoding makes the NLRI
//! after the next-hop field unlocatable, so the attribute is malformed and the
//! session reset approach MUST be used. The attribute stays raw and parsing of
//! the record continues.

use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::messages::parse_bgp_update_message;
use bgpkit_parser::{BgpkitParser, DissectedDiagnosticEvent};
use bytes::Bytes;
use std::io::Cursor;

fn build_update(withdrawn: &[u8], attrs: &[u8], announced: &[u8]) -> Bytes {
    let mut msg = Vec::new();
    msg.extend_from_slice(&(withdrawn.len() as u16).to_be_bytes());
    msg.extend_from_slice(withdrawn);
    msg.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    msg.extend_from_slice(attrs);
    msg.extend_from_slice(announced);
    Bytes::from(msg)
}

fn bgp4mp_update_wire(attrs: &[u8]) -> Vec<u8> {
    let update_body = build_update(&[], attrs, &[]);
    let mut bgp_message = vec![0xff; 16];
    bgp_message.extend_from_slice(&((19 + update_body.len()) as u16).to_be_bytes());
    bgp_message.push(BgpMessageType::UPDATE as u8);
    bgp_message.extend_from_slice(&update_body);

    let mut body = Vec::new();
    body.extend_from_slice(&64496u32.to_be_bytes());
    body.extend_from_slice(&64497u32.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&1u16.to_be_bytes());
    body.extend_from_slice(&[192, 0, 2, 1]);
    body.extend_from_slice(&[192, 0, 2, 2]);
    body.extend_from_slice(&bgp_message);

    let header = CommonHeader {
        timestamp: 1_700_000_000,
        microsecond_timestamp: None,
        entry_type: EntryType::BGP4MP,
        entry_subtype: Bgp4MpType::MessageAs4 as u16,
        length: body.len() as u32,
    };
    let mut wire = header.encode().to_vec();
    wire.extend_from_slice(&body);
    wire
}

fn origin_as_path_attrs() -> Vec<u8> {
    vec![
        0x40, 0x01, 0x01, 0x00, // ORIGIN = IGP
        0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfb, 0xf0, // AS_PATH = [64496]
    ]
}

fn mp_reach_attr(afi: u16, safi: u8, next_hop: &[u8], nlri: &[u8]) -> Vec<u8> {
    let mut value = Vec::new();
    value.extend_from_slice(&afi.to_be_bytes());
    value.push(safi);
    value.push(next_hop.len() as u8);
    value.extend_from_slice(next_hop);
    value.push(0); // reserved
    value.extend_from_slice(nlri);
    let mut attr = vec![0x80, 0x0e, value.len() as u8];
    attr.extend_from_slice(&value);
    attr
}

fn parse_mp_reach(afi: u16, safi: u8, next_hop: &[u8], nlri: &[u8]) -> BgpUpdateMessage {
    let mut attrs = mp_reach_attr(afi, safi, next_hop, nlri);
    attrs.extend_from_slice(&origin_as_path_attrs());
    let msg = build_update(&[], &attrs, &[]);
    parse_bgp_update_message(msg, false, &AsnLength::Bits32).unwrap()
}

#[test]
fn inconsistent_next_hop_length_len5_is_session_reset() {
    // RFC 4271bis §8.4.5.1: AFI/SAFI 1/1 with next-hop length 5 (the audit's
    // test vector: 0001 01 05 0a00000102).
    let update = parse_mp_reach(1, 1, &[0x0a, 0x00, 0x00, 0x01, 0x02], &[24, 203, 0, 113]);

    let warning = BgpValidationWarning::MpReachNextHopLengthMismatch {
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        next_hop_length: 5,
    };
    assert_eq!(
        update.attributes.validation_warnings(),
        std::slice::from_ref(&warning)
    );
    assert_eq!(warning.code(), "mp_reach_next_hop_length_mismatch");
    assert_eq!(warning.action(), ValidationAction::SessionReset);
    assert_eq!(
        update.attributes.aggregate_validation_action(),
        ValidationAction::SessionReset
    );
    let text = warning.to_string();
    assert!(text.contains('5'), "unexpected message: {text}");
    assert!(text.contains("8.4.5.1"), "unexpected message: {text}");

    // Lossless: the attribute is kept as raw bytes and no NLRI is invented.
    let attr = update
        .attributes
        .get_attr(AttrType::MP_REACHABLE_NLRI)
        .expect("MP_REACH_NLRI retained");
    assert!(matches!(attr.value, AttributeValue::Raw(_)));
    assert!(update.announced_prefixes.is_empty());
}

#[test]
fn any_undefined_next_hop_length_is_a_mismatch_for_unicast() {
    // Lengths that are not any next-hop encoding (0/4/16/24/32/48, plus the
    // 12-octet VPN-IPv4 encoding only for <1/128> and <1/129>).
    for length in [1usize, 3, 5, 8, 12, 20, 49] {
        let next_hop = vec![0x0a; length];
        let update = parse_mp_reach(1, 1, &next_hop, &[24, 203, 0, 113]);
        let warnings = update.attributes.validation_warnings();
        assert_eq!(
            warnings,
            &[BgpValidationWarning::MpReachNextHopLengthMismatch {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                next_hop_length: length,
            }],
            "length {length}: {warnings:?}"
        );
        assert_eq!(
            update.attributes.aggregate_validation_action(),
            ValidationAction::SessionReset
        );
    }
}

#[test]
fn twelve_octet_vpn_ipv4_next_hop_is_not_a_length_mismatch() {
    // RFC 8950 §3 keeps the 12-octet VPN-IPv4 next hop for <1/128> and
    // <1/129>. The decoder does not support it yet, so it stays an ordinary
    // attribute error (AFI/SAFI disable) rather than a session reset.
    let mut next_hop = vec![0u8; 8]; // zero RD
    next_hop.extend_from_slice(&[192, 0, 2, 1]);
    for safi in [128u8, 129] {
        let update = parse_mp_reach(1, safi, &next_hop, &[]);
        let warnings = update.attributes.validation_warnings();
        assert_eq!(
            warnings.len(),
            1,
            "safi {safi}: unexpected warnings: {warnings:?}"
        );
        assert!(
            matches!(
                warnings[0],
                BgpValidationWarning::OptionalAttributeError {
                    attr_type: AttrType::MP_REACHABLE_NLRI,
                    ..
                }
            ),
            "safi {safi}: expected OptionalAttributeError, got {:?}",
            warnings[0]
        );
        assert_eq!(warnings[0].action(), ValidationAction::AfiSafiDisable);
        // No NLRI bytes follow the next-hop and reserved octets: the missing
        // NLRI escalation applies (the Raw attribute is not reachable NLRI).
        assert_eq!(
            update.aggregate_validation_action(),
            ValidationAction::SessionReset
        );
    }
}

#[test]
fn twelve_octet_next_hop_is_a_mismatch_for_ipv6_unicast() {
    // AFI 2 <2/1> has no 12-octet next-hop encoding (IPv6 is 16/32).
    let update = parse_mp_reach(2, 1, &[0x0a; 12], &[]);
    assert!(matches!(
        update.attributes.validation_warnings(),
        [BgpValidationWarning::MpReachNextHopLengthMismatch {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
            next_hop_length: 12,
        }]
    ));
}

#[test]
fn dissection_anchors_mismatch_to_mp_reach_attribute() {
    let mut attrs = mp_reach_attr(1, 1, &[0x0a, 0x00, 0x00, 0x01, 0x02], &[24, 203, 0, 113]);
    attrs.extend_from_slice(&origin_as_path_attrs());
    let wire = bgp4mp_update_wire(&attrs);
    let mut iter = BgpkitParser::from_reader(Cursor::new(wire))
        .into_diagnostic_iter()
        .with_dissection();
    match iter.next().expect("record") {
        DissectedDiagnosticEvent::Record { warnings, tree, .. } => {
            let mp_reach_span = tree.find("bgp.attr.14").expect("mp_reach node").span();
            let spanned = warnings
                .iter()
                .find(|sw| {
                    matches!(
                        sw.warning,
                        BgpValidationWarning::MpReachNextHopLengthMismatch { .. }
                    )
                })
                .expect("expected MpReachNextHopLengthMismatch warning");
            assert_eq!(spanned.span, mp_reach_span);
        }
        other => panic!("expected dissected record, got {other:?}"),
    }
}

#[test]
fn undefined_next_hop_length_past_attribute_end_is_still_a_mismatch() {
    // The length octet alone decides: an undefined length that also exceeds
    // the bytes left in the attribute still leaves the NLRI unlocatable.
    // AFI 1 / SAFI 1, declared next-hop length 20, only 4 next-hop bytes present.
    let mut value = vec![0x00, 0x01, 0x01, 20, 0x0a, 0x00, 0x00, 0x01, 0x00];
    value.extend_from_slice(&[24, 203, 0, 113]);
    let mut attrs = vec![0x80, 0x0e, value.len() as u8];
    attrs.extend_from_slice(&value);
    attrs.extend_from_slice(&origin_as_path_attrs());
    let msg = build_update(&[], &attrs, &[]);
    let update = parse_bgp_update_message(msg, false, &AsnLength::Bits32).unwrap();

    assert_eq!(
        update.attributes.validation_warnings(),
        &[BgpValidationWarning::MpReachNextHopLengthMismatch {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            next_hop_length: 20,
        }]
    );
    assert_eq!(
        update.attributes.aggregate_validation_action(),
        ValidationAction::SessionReset
    );
}

#[test]
fn partial_flag_does_not_downgrade_next_hop_length_mismatch() {
    // 0xa0 sets the illegal PARTIAL bit on MP_REACH_NLRI. The undefined
    // next-hop length still decides the session-reset finding.
    let mut value = Vec::new();
    value.extend_from_slice(&1u16.to_be_bytes());
    value.push(1);
    value.push(5);
    value.extend_from_slice(&[0x0a, 0x00, 0x00, 0x01, 0x02]);
    value.push(0);
    value.extend_from_slice(&[24, 203, 0, 113]);
    let mut attrs = vec![0xa0, 0x0e, value.len() as u8];
    attrs.extend_from_slice(&value);
    attrs.extend_from_slice(&origin_as_path_attrs());
    let msg = build_update(&[], &attrs, &[]);
    let update = parse_bgp_update_message(msg, false, &AsnLength::Bits32).unwrap();

    let warnings = update.attributes.validation_warnings();
    assert!(
        warnings.contains(&BgpValidationWarning::MpReachNextHopLengthMismatch {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            next_hop_length: 5,
        }),
        "{warnings:?}"
    );
    assert!(
        !warnings
            .iter()
            .any(|w| matches!(w, BgpValidationWarning::PartialAttributeError { .. })),
        "{warnings:?}"
    );
    assert_eq!(
        update.attributes.aggregate_validation_action(),
        ValidationAction::SessionReset
    );
}

#[test]
fn raw_nonempty_mp_reach_does_not_escalate_to_session_reset() {
    let mut next_hop = vec![0u8; 8];
    next_hop.extend_from_slice(&[192, 0, 2, 1]);
    let vpnv4_nlri = [
        0x70, 0x00, 0x01, 0x01, 0x00, 0x00, 0xfd, 0xe8, 0x00, 0x00, 0x00, 0x01, 0xcb, 0x00, 0x71,
    ];
    let update = parse_mp_reach(1, 128, &next_hop, &vpnv4_nlri);
    assert!(matches!(
        update
            .attributes
            .get_attr(AttrType::MP_REACHABLE_NLRI)
            .map(|a| a.value),
        Some(AttributeValue::Raw(_))
    ));
    assert_eq!(
        update.aggregate_validation_action(),
        update.attributes.aggregate_validation_action()
    );
}

#[test]
fn malformed_attribute_section_with_no_nlri_escalates_to_session_reset() {
    let update = parse_bgp_update_message(
        build_update(&[], &[0x40, 0x01, 0x10, 0x00], &[]),
        false,
        &AsnLength::Bits32,
    )
    .unwrap();
    assert_eq!(
        update.aggregate_validation_action(),
        ValidationAction::SessionReset
    );
}
