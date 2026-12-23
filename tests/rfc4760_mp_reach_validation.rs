//! RFC 4760 §3 validation checks for UPDATE messages carrying MP_REACH_NLRI.
//!
//! Covers missing ORIGIN/AS_PATH on MP_REACH announcements (RFC 4760 §3), the
//! NEXT_HOP SHOULD NOT rule when MP_REACH_NLRI carries the only NLRI (RFC 4760
//! §3), and the deliberate absence of an iBGP-only LOCAL_PREF check because an
//! UPDATE message carries no session ASN context.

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

fn bgp4mp_update_wire(withdrawn: &[u8], attrs: &[u8], announced: &[u8]) -> Vec<u8> {
    let update_body = build_update(withdrawn, attrs, announced);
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

fn origin_attr() -> Vec<u8> {
    vec![0x40, 0x01, 0x01, 0x00]
}

fn as_path_attr() -> Vec<u8> {
    vec![0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfb, 0xf0]
}

fn next_hop_attr() -> Vec<u8> {
    vec![0x40, 0x03, 0x04, 192, 0, 2, 254]
}

fn local_pref_attr() -> Vec<u8> {
    vec![0x40, 0x05, 0x04, 0x00, 0x00, 0x00, 0x64]
}

fn mp_reach_ipv6_attr(prefix_bytes: &[u8]) -> Vec<u8> {
    // AFI=2 (IPv6), SAFI=1 (Unicast), NH len=16, NH=2001:db8::1, reserved=0, NLRI
    let mut val = vec![
        0x00, 0x02, 0x01, 0x10, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x00,
    ];
    val.extend_from_slice(prefix_bytes);
    let mut attr = vec![0x80, 0x0e, val.len() as u8];
    attr.extend_from_slice(&val);
    attr
}

fn mp_unreach_ipv6_attr(prefix_bytes: &[u8]) -> Vec<u8> {
    let mut val = vec![0x00, 0x02, 0x01];
    val.extend_from_slice(prefix_bytes);
    let mut attr = vec![0x80, 0x0f, val.len() as u8];
    attr.extend_from_slice(&val);
    attr
}

const IPV6_PREFIX: &[u8] = &[32, 0x20, 0x01, 0x0d, 0xb8];

#[test]
fn mp_reach_without_origin_and_as_path_reports_both_missing() {
    let attrs = mp_reach_ipv6_attr(IPV6_PREFIX);
    let update =
        parse_bgp_update_message(build_update(&[], &attrs, &[]), false, &AsnLength::Bits32)
            .unwrap();
    assert_eq!(
        update.attributes.validation_warnings(),
        &[
            BgpValidationWarning::MissingWellKnownAttribute {
                attr_type: AttrType::ORIGIN
            },
            BgpValidationWarning::MissingWellKnownAttribute {
                attr_type: AttrType::AS_PATH
            },
        ]
    );
    for warning in update.attributes.validation_warnings() {
        assert_eq!(warning.action(), ValidationAction::TreatAsWithdraw);
    }

    // Only ORIGIN present: AS_PATH still missing.
    let mut attrs = mp_reach_ipv6_attr(IPV6_PREFIX);
    attrs.extend_from_slice(&origin_attr());
    let update_origin =
        parse_bgp_update_message(build_update(&[], &attrs, &[]), false, &AsnLength::Bits32)
            .unwrap();
    assert_eq!(
        update_origin.attributes.validation_warnings(),
        &[BgpValidationWarning::MissingWellKnownAttribute {
            attr_type: AttrType::AS_PATH
        }]
    );

    // Only AS_PATH present: ORIGIN still missing.
    let mut attrs = mp_reach_ipv6_attr(IPV6_PREFIX);
    attrs.extend_from_slice(&as_path_attr());
    let update_as_path =
        parse_bgp_update_message(build_update(&[], &attrs, &[]), false, &AsnLength::Bits32)
            .unwrap();
    assert_eq!(
        update_as_path.attributes.validation_warnings(),
        &[BgpValidationWarning::MissingWellKnownAttribute {
            attr_type: AttrType::ORIGIN
        }]
    );

    // Both present: clean.
    let mut attrs = mp_reach_ipv6_attr(IPV6_PREFIX);
    attrs.extend_from_slice(&origin_attr());
    attrs.extend_from_slice(&as_path_attr());
    let clean = parse_bgp_update_message(build_update(&[], &attrs, &[]), false, &AsnLength::Bits32)
        .unwrap();
    assert!(
        clean.attributes.validation_warnings().is_empty(),
        "unexpected warnings: {:?}",
        clean.attributes.validation_warnings()
    );
}

#[test]
fn next_hop_with_only_mp_reach_is_flagged_and_retained() {
    let mut attrs = mp_reach_ipv6_attr(IPV6_PREFIX);
    attrs.extend_from_slice(&origin_attr());
    attrs.extend_from_slice(&as_path_attr());
    attrs.extend_from_slice(&next_hop_attr());
    let update =
        parse_bgp_update_message(build_update(&[], &attrs, &[]), false, &AsnLength::Bits32)
            .unwrap();

    assert_eq!(
        update.attributes.validation_warnings(),
        &[BgpValidationWarning::NextHopWithOnlyMpReach]
    );
    let warning = &update.attributes.validation_warnings()[0];
    assert_eq!(warning.code(), "next_hop_with_only_mp_reach");
    assert_eq!(warning.action(), ValidationAction::None);
    assert!(!warning.to_string().is_empty());

    // Lossless: the attribute stays decoded and the MP_REACH routes remain.
    assert_eq!(
        update.attributes.next_hop(),
        Some("192.0.2.254".parse().unwrap())
    );
    assert_eq!(update.announced_prefixes.len(), 0);
    let reach = update
        .attributes
        .get_attr(AttrType::MP_REACHABLE_NLRI)
        .and_then(|attr| match attr.value {
            AttributeValue::MpReachNlri(nlri) => Some(nlri),
            _ => None,
        })
        .expect("MP_REACH decoded");
    assert_eq!(reach.prefixes.len(), 1);
}

#[test]
fn next_hop_with_other_nlri_or_without_mp_reach_is_not_flagged() {
    // MP_REACH without NEXT_HOP: clean.
    let mut attrs = mp_reach_ipv6_attr(IPV6_PREFIX);
    attrs.extend_from_slice(&origin_attr());
    attrs.extend_from_slice(&as_path_attr());
    let no_nh = parse_bgp_update_message(build_update(&[], &attrs, &[]), false, &AsnLength::Bits32)
        .unwrap();
    assert!(no_nh.attributes.validation_warnings().is_empty());

    // Classic IPv4 announcement with NEXT_HOP: no MP_REACH, so the rule does not apply.
    let mut attrs = origin_attr();
    attrs.extend_from_slice(&as_path_attr());
    attrs.extend_from_slice(&next_hop_attr());
    let classic = parse_bgp_update_message(
        build_update(&[], &attrs, &[24, 203, 0, 113]),
        false,
        &AsnLength::Bits32,
    )
    .unwrap();
    assert!(
        classic.attributes.validation_warnings().is_empty(),
        "unexpected warnings: {:?}",
        classic.attributes.validation_warnings()
    );

    // MP_REACH + classic IPv4 NLRI + NEXT_HOP: classic NLRI justifies NEXT_HOP.
    let mut attrs = mp_reach_ipv6_attr(IPV6_PREFIX);
    attrs.extend_from_slice(&origin_attr());
    attrs.extend_from_slice(&as_path_attr());
    attrs.extend_from_slice(&next_hop_attr());
    let mixed = parse_bgp_update_message(
        build_update(&[], &attrs, &[24, 203, 0, 113]),
        false,
        &AsnLength::Bits32,
    )
    .unwrap();
    assert!(!mixed
        .attributes
        .validation_warnings()
        .contains(&BgpValidationWarning::NextHopWithOnlyMpReach));

    // MP_REACH + MP_UNREACH + NEXT_HOP: MP_UNREACH carries withdrawals, not NLRI,
    // so the top-level NEXT_HOP is still unused by the UPDATE.
    let mut attrs = mp_reach_ipv6_attr(IPV6_PREFIX);
    attrs.extend_from_slice(&origin_attr());
    attrs.extend_from_slice(&as_path_attr());
    attrs.extend_from_slice(&next_hop_attr());
    attrs.extend_from_slice(&mp_unreach_ipv6_attr(&[32, 0x20, 0x01, 0x0d, 0xb9]));
    let with_unreach =
        parse_bgp_update_message(build_update(&[], &attrs, &[]), false, &AsnLength::Bits32)
            .unwrap();
    assert!(with_unreach
        .attributes
        .validation_warnings()
        .contains(&BgpValidationWarning::NextHopWithOnlyMpReach));

    // MP_REACH + withdrawn routes + NEXT_HOP: withdrawn routes are not NLRI either.
    let mut attrs = mp_reach_ipv6_attr(IPV6_PREFIX);
    attrs.extend_from_slice(&origin_attr());
    attrs.extend_from_slice(&as_path_attr());
    attrs.extend_from_slice(&next_hop_attr());
    let with_withdrawn = parse_bgp_update_message(
        build_update(&[24, 198, 51, 100], &attrs, &[]),
        false,
        &AsnLength::Bits32,
    )
    .unwrap();
    assert!(with_withdrawn
        .attributes
        .validation_warnings()
        .contains(&BgpValidationWarning::NextHopWithOnlyMpReach));
}

#[test]
fn missing_local_pref_is_not_flagged_without_session_context() {
    // RFC 4760 §3 requires LOCAL_PREF only on iBGP exchanges. An UPDATE does
    // not carry peer/local ASNs, so the parser must not guess the session type:
    // a clean MP_REACH eBGP-style UPDATE without LOCAL_PREF stays warning-free.
    let mut attrs = mp_reach_ipv6_attr(IPV6_PREFIX);
    attrs.extend_from_slice(&origin_attr());
    attrs.extend_from_slice(&as_path_attr());
    let no_local_pref =
        parse_bgp_update_message(build_update(&[], &attrs, &[]), false, &AsnLength::Bits32)
            .unwrap();
    assert!(
        no_local_pref.attributes.validation_warnings().is_empty(),
        "unexpected warnings: {:?}",
        no_local_pref.attributes.validation_warnings()
    );

    // With LOCAL_PREF present the update stays clean as well.
    let mut attrs = mp_reach_ipv6_attr(IPV6_PREFIX);
    attrs.extend_from_slice(&origin_attr());
    attrs.extend_from_slice(&as_path_attr());
    attrs.extend_from_slice(&local_pref_attr());
    let with_local_pref =
        parse_bgp_update_message(build_update(&[], &attrs, &[]), false, &AsnLength::Bits32)
            .unwrap();
    assert!(with_local_pref.attributes.validation_warnings().is_empty());
}

#[test]
fn diagnostic_dissection_anchors_to_next_hop_attribute() {
    let mut attrs = mp_reach_ipv6_attr(IPV6_PREFIX);
    attrs.extend_from_slice(&origin_attr());
    attrs.extend_from_slice(&as_path_attr());
    attrs.extend_from_slice(&next_hop_attr());
    let wire = bgp4mp_update_wire(&[], &attrs, &[]);
    let mut iter = BgpkitParser::from_reader(Cursor::new(wire))
        .into_diagnostic_iter()
        .with_dissection();
    match iter.next().unwrap() {
        DissectedDiagnosticEvent::Record { warnings, tree, .. } => {
            let next_hop_span = tree.find("bgp.attr.3").unwrap().span();
            let spanned = warnings
                .iter()
                .find(|sw| matches!(sw.warning, BgpValidationWarning::NextHopWithOnlyMpReach))
                .expect("expected NextHopWithOnlyMpReach warning");
            assert_eq!(spanned.span, next_hop_span);
        }
        event => panic!("expected dissected record, got {event:?}"),
    }
}
