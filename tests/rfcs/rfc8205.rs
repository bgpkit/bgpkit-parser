//! Wire-level tests for RFC 8205 BGPsec capability and BGPsec_PATH validation.
//!
//! Covers the single-message, byte-decidable clauses of RFC 8205: the BGPsec
//! capability value (code 7, §2.1), the BGPsec_PATH attribute structure (§3,
//! §3.1, §3.2) and the BGPsec UPDATE checks of §3, §3.1, §4.1 and §5.2.
//! Session negotiation, peer AS, confederation, pCount=0 policy, local-AS loop
//! detection and signature verification need context the MRT message does not
//! carry and are out of scope.

use super::common::*;
use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::capabilities::BgpCapabilityType;
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::messages::{
    parse_bgp_message, parse_bgp_message_with_warnings, parse_bgp_update_message,
};
use bytes::Bytes;

/// One 6-octet Secure_Path Segment: pCount, Flags and a 4-octet AS number.
fn secure_segment(p_count: u8, flags: u8, asn: u32) -> Vec<u8> {
    let mut out = vec![p_count, flags];
    out.extend_from_slice(&asn.to_be_bytes());
    out
}

/// One Signature Segment: 20-octet SKI, 2-octet Signature Length, signature.
fn signature_segment(ski_byte: u8, signature: &[u8]) -> Vec<u8> {
    let mut out = vec![ski_byte; 20];
    out.extend_from_slice(&(signature.len() as u16).to_be_bytes());
    out.extend_from_slice(signature);
    out
}

/// One Signature_Block: 2-octet length, Algorithm Suite Identifier, segments.
fn signature_block(algorithm_suite: u8, signatures: &[Vec<u8>]) -> Vec<u8> {
    let mut body = vec![algorithm_suite];
    for signature in signatures {
        body.extend_from_slice(signature);
    }
    let mut out = Vec::with_capacity(2 + body.len());
    out.extend_from_slice(&((2 + body.len()) as u16).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// A BGPsec_PATH attribute value: Secure_Path length field, segments, blocks.
fn bgpsec_path_value(segments: &[Vec<u8>], blocks: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&((2 + 6 * segments.len()) as u16).to_be_bytes());
    for segment in segments {
        out.extend_from_slice(segment);
    }
    for block in blocks {
        out.extend_from_slice(block);
    }
    out
}

fn bgpsec_path_attr(value: &[u8]) -> Vec<u8> {
    attr(0x80, 33, value)
}

/// A well-formed BGPsec_PATH value: two Secure_Path Segments and one
/// Signature_Block with one Signature Segment per Secure_Path Segment.
fn valid_bgpsec_path_value() -> Vec<u8> {
    let segments = vec![secure_segment(1, 0, 64512), secure_segment(1, 0, 64497)];
    let block = signature_block(
        1,
        &[
            signature_segment(0x11, &[0xaa; 8]),
            signature_segment(0x22, &[0xbb; 8]),
        ],
    );
    bgpsec_path_value(&segments, &[block])
}

fn origin_attr() -> Vec<u8> {
    attr(0x40, 1, &[0])
}

fn as_path_attr(asns: &[u32]) -> Vec<u8> {
    let mut value = vec![0x02, asns.len() as u8];
    for asn in asns {
        value.extend_from_slice(&asn.to_be_bytes());
    }
    attr(0x40, 2, &value)
}

fn next_hop_attr(ip: [u8; 4]) -> Vec<u8> {
    attr(0x40, 3, &ip)
}

/// MP_REACH_NLRI for IPv4 unicast, next hop 192.0.2.1, carrying the prefixes
/// as raw NLRI bytes (each already length-prefixed).
fn mp_reach_ipv4_unicast(prefixes: &[&[u8]]) -> Vec<u8> {
    let mut value = vec![0x00, 0x01, 0x01, 0x04, 192, 0, 2, 1, 0x00];
    for prefix in prefixes {
        value.extend_from_slice(prefix);
    }
    attr(0x80, 14, &value)
}

/// Attributes of a clean BGPsec UPDATE: MP_REACH_NLRI first, ORIGIN and
/// BGPSEC_PATH, with no AS_PATH (RFC 8205 §5.2 replaces the AS_PATH checks).
fn clean_bgpsec_update_attrs() -> Vec<u8> {
    let mut attrs = mp_reach_ipv4_unicast(&[&[24, 203, 0, 113]]);
    attrs.extend_from_slice(&origin_attr());
    attrs.extend_from_slice(&bgpsec_path_attr(&valid_bgpsec_path_value()));
    attrs
}

fn parse_update(attrs: &[u8], announced: &[u8]) -> BgpUpdateMessage {
    parse_bgp_update_message(
        Bytes::from(update_body(&[], attrs, announced)),
        false,
        &AsnLength::Bits32,
    )
    .expect("UPDATE parses")
}

fn parse_open_with_bgpsec_capability(value: &[u8]) -> (BgpOpenMessage, Vec<u8>) {
    let mut cap = vec![7u8, value.len() as u8];
    cap.extend_from_slice(value);
    let param = capabilities_param(&[cap.as_slice()]);
    let body = open_body_with(4, 65001, 180, [192, 0, 2, 1], &param);
    let mut wire = Bytes::from(bgp_message_wire(BgpMessageType::OPEN, &body));
    let open = match parse_bgp_message(&mut wire, false, &AsnLength::Bits32).expect("OPEN parses") {
        BgpMessage::Open(open) => open,
        other => panic!("expected OPEN, got {other:?}"),
    };
    (open, body)
}

fn bgpsec_capability(open: &BgpOpenMessage) -> &Capability {
    open.opt_params
        .iter()
        .find_map(|param| match &param.param_value {
            ParamValue::Capacities(capabilities) => capabilities
                .iter()
                .find(|capability| capability.ty == BgpCapabilityType::BGPSEC_CAPABILITY),
            _ => None,
        })
        .expect("BGPsec capability")
}

#[test]
fn rfc8205_2_1_1_bgpsec_capability_length_must_be_three() {
    // Length 3: decoded, round-trips and produces no finding.
    let (open, body) = parse_open_with_bgpsec_capability(&[0x00, 0x00, 0x01]);
    match &bgpsec_capability(&open).value {
        CapabilityValue::Bgpsec(cap) => {
            assert_eq!(cap.version, 0);
            assert!(!cap.send);
            assert_eq!(cap.unassigned, 0);
            assert_eq!(cap.afi, Afi::Ipv4);
        }
        other => panic!("expected Bgpsec, got {other:?}"),
    }
    assert!(
        open.validation_warnings().is_empty(),
        "warnings: {:?}",
        open.validation_warnings()
    );
    assert_eq!(
        open.encode().expect("OPEN encodes").as_ref(),
        body.as_slice()
    );

    // A future version, the Direction bit and the unassigned bits decode and
    // re-encode byte-identically (RFC 8205 §2.1 allows other versions).
    let (open, body) = parse_open_with_bgpsec_capability(&[0x1a, 0x00, 0x02]);
    match &bgpsec_capability(&open).value {
        CapabilityValue::Bgpsec(cap) => {
            assert_eq!(cap.version, 1);
            assert!(cap.send);
            assert_eq!(cap.unassigned, 0x02);
            assert_eq!(cap.afi, Afi::Ipv6);
        }
        other => panic!("expected Bgpsec, got {other:?}"),
    }
    assert!(
        open.validation_warnings().is_empty(),
        "warnings: {:?}",
        open.validation_warnings()
    );
    assert_eq!(
        open.encode().expect("OPEN encodes").as_ref(),
        body.as_slice()
    );

    // Length 2 and length 4 violate RFC 8205 §2.1: the value stays raw and the
    // OPEN reports MalformedCapabilityValue (SessionReset).
    for value in [vec![0x00, 0x00], vec![0x00, 0x00, 0x01, 0x00]] {
        let (open, body) = parse_open_with_bgpsec_capability(&value);
        assert!(
            matches!(bgpsec_capability(&open).value, CapabilityValue::Raw(_)),
            "length {} must stay raw",
            value.len()
        );
        let warnings = open.validation_warnings();
        let finding = warnings
            .iter()
            .find(|warning| {
                matches!(
                    warning,
                    BgpValidationWarning::MalformedCapabilityValue { capability_code: 7 }
                )
            })
            .unwrap_or_else(|| panic!("warnings: {warnings:?}"));
        assert_eq!(finding.action(), ValidationAction::SessionReset);
        assert_eq!(finding.code(), "malformed_capability_value");
        assert_eq!(
            open.encode().expect("OPEN encodes").as_ref(),
            body.as_slice()
        );
    }
}

#[test]
fn rfc8205_2_1_2_multiple_bgpsec_capability_versions_are_accepted() {
    // RFC 8205 §2.1: a speaker MAY advertise multiple BGPsec versions by
    // including multiple capability instances. Version 0 (send) and version 1
    // (receive) for IPv6 are distinct values, so both decode and neither is a
    // duplicate capability.
    let cap_v0_send = [7u8, 3, 0x08, 0x00, 0x02];
    let cap_v1_receive = [7u8, 3, 0x10, 0x00, 0x02];
    let param = capabilities_param(&[&cap_v0_send, &cap_v1_receive]);
    let body = open_body_with(4, 65001, 180, [192, 0, 2, 1], &param);
    let mut wire = Bytes::from(bgp_message_wire(BgpMessageType::OPEN, &body));
    let open = match parse_bgp_message(&mut wire, false, &AsnLength::Bits32).expect("OPEN parses") {
        BgpMessage::Open(open) => open,
        other => panic!("expected OPEN, got {other:?}"),
    };

    let capabilities: Vec<&Capability> = open
        .opt_params
        .iter()
        .filter_map(|param| match &param.param_value {
            ParamValue::Capacities(capabilities) => Some(capabilities.iter()),
            _ => None,
        })
        .flatten()
        .filter(|capability| capability.ty == BgpCapabilityType::BGPSEC_CAPABILITY)
        .collect();
    assert_eq!(capabilities.len(), 2);
    match &capabilities[0].value {
        CapabilityValue::Bgpsec(cap) => {
            assert_eq!(cap.version, 0);
            assert!(cap.send);
            assert_eq!(cap.afi, Afi::Ipv6);
        }
        other => panic!("expected Bgpsec, got {other:?}"),
    }
    match &capabilities[1].value {
        CapabilityValue::Bgpsec(cap) => {
            assert_eq!(cap.version, 1);
            assert!(!cap.send);
            assert_eq!(cap.afi, Afi::Ipv6);
        }
        other => panic!("expected Bgpsec, got {other:?}"),
    }
    assert!(
        open.validation_warnings().is_empty(),
        "warnings: {:?}",
        open.validation_warnings()
    );
    assert_eq!(
        open.encode().expect("OPEN encodes").as_ref(),
        body.as_slice()
    );
}

#[test]
fn rfc8205_3_9_bgpsec_path_and_as_path_are_mutually_exclusive() {
    // BGPSEC_PATH alongside AS_PATH: treat-as-withdraw conflict finding.
    let mut attrs = mp_reach_ipv4_unicast(&[&[24, 203, 0, 113]]);
    attrs.extend_from_slice(&origin_attr());
    attrs.extend_from_slice(&bgpsec_path_attr(&valid_bgpsec_path_value()));
    attrs.extend_from_slice(&as_path_attr(&[64496]));
    let update = parse_update(&attrs, &[]);
    let warnings = update.attributes.validation_warnings();
    assert!(
        warnings.contains(&BgpValidationWarning::BgpsecPathWithAsPath),
        "warnings: {warnings:?}"
    );
    let conflict = warnings
        .iter()
        .find(|warning| matches!(warning, BgpValidationWarning::BgpsecPathWithAsPath))
        .expect("conflict warning");
    assert_eq!(conflict.code(), "bgpsec_path_with_as_path");
    assert_eq!(conflict.action(), ValidationAction::TreatAsWithdraw);
    // The UPDATE carries AS_PATH, so MissingWellKnownAttribute(AS_PATH) is not
    // the finding here either.
    assert!(!warnings.iter().any(|warning| matches!(
        warning,
        BgpValidationWarning::MissingWellKnownAttribute {
            attr_type: AttrType::AS_PATH
        }
    )));

    // Control: a BGPsec UPDATE with MP_REACH_NLRI and BGPSEC_PATH but no
    // AS_PATH is clean. RFC 8205 §5.2 replaces the AS_PATH checks, so the
    // obsolete MissingWellKnownAttribute(AS_PATH) finding is gone.
    let attrs = clean_bgpsec_update_attrs();
    let update = parse_update(&attrs, &[]);
    assert!(
        update.attributes.validation_warnings().is_empty(),
        "warnings: {:?}",
        update.attributes.validation_warnings()
    );
    assert!(matches!(
        update
            .attributes
            .get_attr(AttrType::BGPSEC_PATH)
            .map(|attr| attr.value),
        Some(AttributeValue::BgpsecPath(_))
    ));
}

#[test]
fn rfc8205_3_1_10_secure_path_unassigned_flags_are_ignored() {
    // Flags 0x02: only unassigned bits. The segment still decodes, the
    // Confed_Segment flag stays clear, and the sender-side finding has no
    // receiver action.
    let segments = vec![
        secure_segment(1, 0x02, 64512),
        secure_segment(1, 0x00, 64497),
    ];
    let block = signature_block(
        1,
        &[
            signature_segment(0x11, &[0xaa; 8]),
            signature_segment(0x22, &[0xbb; 8]),
        ],
    );
    let mut attrs = mp_reach_ipv4_unicast(&[&[24, 203, 0, 113]]);
    attrs.extend_from_slice(&origin_attr());
    attrs.extend_from_slice(&bgpsec_path_attr(&bgpsec_path_value(&segments, &[block])));
    let update = parse_update(&attrs, &[]);

    let bgpsec_attr = update
        .attributes
        .get_attr(AttrType::BGPSEC_PATH)
        .expect("BGPSEC_PATH attribute");
    let AttributeValue::BgpsecPath(path) = &bgpsec_attr.value else {
        panic!("expected typed BgpsecPath, got {:?}", bgpsec_attr.value);
    };
    assert_eq!(path.secure_path[0].p_count, 1);
    assert_eq!(path.secure_path[0].flags, 0x02);
    assert!(!path.secure_path[0].confed_segment());
    assert_eq!(path.secure_path[0].unassigned_flags(), 0x02);
    assert_eq!(path.secure_path[0].asn.to_u32(), 64512);
    assert_eq!(path.secure_path[1].asn.to_u32(), 64497);
    assert_eq!(
        update.attributes.validation_warnings(),
        &[BgpValidationWarning::BgpsecSecurePathUnassignedFlags { flags: 0x02 }]
    );
    assert_eq!(
        update.attributes.validation_warnings()[0].action(),
        ValidationAction::None
    );
    // The Flags octet and every other wire byte are preserved.
    assert_eq!(
        update
            .attributes
            .encode(AsnLength::Bits32)
            .unwrap()
            .as_ref(),
        attrs.as_slice()
    );

    // Control: Flags 0x00 and 0x80 (Confed_Segment, which is not unassigned)
    // produce no finding; AS 0 and pCount 0 decode without a finding because
    // the peer-type and route-server checks need session context.
    let segments = vec![
        secure_segment(0, 0x80, 0),
        secure_segment(0, 0x00, 4_200_000_000),
    ];
    let block = signature_block(
        1,
        &[
            signature_segment(0x11, &[0xaa; 4]),
            signature_segment(0x22, &[0xbb; 4]),
        ],
    );
    let mut attrs = mp_reach_ipv4_unicast(&[&[24, 203, 0, 113]]);
    attrs.extend_from_slice(&origin_attr());
    attrs.extend_from_slice(&bgpsec_path_attr(&bgpsec_path_value(&segments, &[block])));
    // Parse at a 2-octet session ASN width: Secure_Path AS numbers are always
    // 4 octets and the value still re-encodes byte-identically.
    let update = parse_bgp_update_message(
        Bytes::from(update_body(&[], &attrs, &[])),
        false,
        &AsnLength::Bits16,
    )
    .expect("UPDATE parses");
    assert!(
        update.attributes.validation_warnings().is_empty(),
        "warnings: {:?}",
        update.attributes.validation_warnings()
    );
    let bgpsec_attr = update
        .attributes
        .get_attr(AttrType::BGPSEC_PATH)
        .expect("BGPSEC_PATH attribute");
    let AttributeValue::BgpsecPath(path) = &bgpsec_attr.value else {
        panic!("expected typed BgpsecPath, got {:?}", bgpsec_attr.value);
    };
    assert_eq!(path.secure_path[0].p_count, 0);
    assert!(path.secure_path[0].confed_segment());
    assert_eq!(path.secure_path[0].asn.to_u32(), 0);
    assert_eq!(path.secure_path[1].asn.to_u32(), 4_200_000_000);
    assert_eq!(
        update
            .attributes
            .encode(AsnLength::Bits16)
            .unwrap()
            .as_ref(),
        attrs.as_slice()
    );
}

#[test]
fn rfc8205_4_1_13_bgpsec_update_advertises_one_prefix() {
    // MP_REACH_NLRI carrying two prefixes alongside BGPSEC_PATH.
    let mut attrs = mp_reach_ipv4_unicast(&[&[24, 10, 0, 0], &[24, 10, 1, 0]]);
    attrs.extend_from_slice(&origin_attr());
    attrs.extend_from_slice(&bgpsec_path_attr(&valid_bgpsec_path_value()));
    let update = parse_update(&attrs, &[]);
    assert_eq!(
        update.attributes.validation_warnings(),
        &[BgpValidationWarning::BgpsecUpdateMultiplePrefixes { prefix_count: 2 }]
    );
    assert_eq!(
        update.attributes.validation_warnings()[0].action(),
        ValidationAction::TreatAsWithdraw
    );
    assert_eq!(
        update.attributes.aggregate_validation_action(),
        ValidationAction::TreatAsWithdraw
    );

    // Control: one prefix is clean.
    let attrs = clean_bgpsec_update_attrs();
    let update = parse_update(&attrs, &[]);
    assert!(
        update.attributes.validation_warnings().is_empty(),
        "warnings: {:?}",
        update.attributes.validation_warnings()
    );
}

#[test]
fn rfc8205_4_1_14_bgpsec_prefix_must_be_in_mp_reach() {
    // BGPSEC_PATH with classic IPv4 NLRI instead of MP_REACH_NLRI.
    let mut attrs = origin_attr();
    attrs.extend_from_slice(&as_path_attr(&[64496]));
    attrs.extend_from_slice(&next_hop_attr([192, 0, 2, 254]));
    attrs.extend_from_slice(&bgpsec_path_attr(&valid_bgpsec_path_value()));
    let update = parse_update(&attrs, &[24, 10, 0, 0]);
    let warnings = update.attributes.validation_warnings();
    assert_eq!(
        warnings,
        &[
            BgpValidationWarning::BgpsecPathWithAsPath,
            BgpValidationWarning::BgpsecPrefixNotInMpReach,
        ]
    );
    assert_eq!(warnings[1].action(), ValidationAction::TreatAsWithdraw);
    assert_eq!(
        BgpValidationWarning::BgpsecPrefixNotInMpReach.code(),
        "bgpsec_prefix_not_in_mp_reach"
    );

    // Control: the same prefix encoded in MP_REACH_NLRI is accepted.
    let attrs = clean_bgpsec_update_attrs();
    let update = parse_update(&attrs, &[]);
    assert!(
        update.attributes.validation_warnings().is_empty(),
        "warnings: {:?}",
        update.attributes.validation_warnings()
    );
}

#[test]
fn rfc8205_4_1_15_bgpsec_path_with_as_path_is_conflict() {
    // RFC 8205 §4.1 restates the §3 mutual exclusion: both attributes in one
    // UPDATE is a protocol error handled with treat-as-withdraw.
    let mut attrs = mp_reach_ipv4_unicast(&[&[24, 203, 0, 113]]);
    attrs.extend_from_slice(&origin_attr());
    attrs.extend_from_slice(&as_path_attr(&[64496]));
    attrs.extend_from_slice(&bgpsec_path_attr(&valid_bgpsec_path_value()));
    let update = parse_update(&attrs, &[]);
    let warnings = update.attributes.validation_warnings();
    assert_eq!(warnings, &[BgpValidationWarning::BgpsecPathWithAsPath]);
    assert_eq!(warnings[0].action(), ValidationAction::TreatAsWithdraw);
    assert_eq!(
        update.attributes.aggregate_validation_action(),
        ValidationAction::TreatAsWithdraw
    );

    // Control: no AS_PATH means no conflict finding.
    let attrs = clean_bgpsec_update_attrs();
    let update = parse_update(&attrs, &[]);
    assert!(update.attributes.validation_warnings().is_empty());
}

#[test]
fn rfc8205_4_1_25_bgpsec_update_length_above_4096_is_flagged() {
    let attrs = clean_bgpsec_update_attrs();
    let body = update_body(&[], &attrs, &[]);

    // A BGPsec UPDATE whose header Length is 4097 is above the RFC 4271 §4.1
    // maximum message size; the header finding reaches the UPDATE warnings.
    let mut wire = vec![0xff; 16];
    wire.extend_from_slice(&4097u16.to_be_bytes());
    wire.push(BgpMessageType::UPDATE as u8);
    wire.extend_from_slice(&body);
    let mut bytes = Bytes::from(wire);
    let result = parse_bgp_message_with_warnings(&mut bytes, false, &AsnLength::Bits32)
        .expect("UPDATE parses");
    assert!(result
        .warnings
        .contains(&BgpValidationWarning::MessageHeaderLengthTooLarge { length: 4097 }));
    match &result.value {
        BgpMessage::Update(update) => {
            assert!(matches!(
                update
                    .attributes
                    .get_attr(AttrType::BGPSEC_PATH)
                    .map(|attr| attr.value),
                Some(AttributeValue::BgpsecPath(_))
            ));
            assert!(update
                .attributes
                .validation_warnings()
                .contains(&BgpValidationWarning::MessageHeaderLengthTooLarge { length: 4097 }));
        }
        other => panic!("expected UPDATE, got {other:?}"),
    }

    // Control: the same BGPsec UPDATE with its real length has no size finding.
    let mut bytes = Bytes::from(bgp_message_wire(BgpMessageType::UPDATE, &body));
    let result = parse_bgp_message_with_warnings(&mut bytes, false, &AsnLength::Bits32)
        .expect("UPDATE parses");
    assert!(!result.warnings.iter().any(|warning| matches!(
        warning,
        BgpValidationWarning::MessageHeaderLengthTooLarge { .. }
    )));
}

#[test]
fn rfc8205_5_2_52_bgpsec_path_must_be_syntactically_valid() {
    let segments = vec![secure_segment(1, 0, 64512), secure_segment(1, 0, 64497)];
    let block = signature_block(
        1,
        &[
            signature_segment(0x11, &[0xaa; 4]),
            signature_segment(0x22, &[0xbb; 4]),
        ],
    );

    let mut bad_cases: Vec<(&str, Vec<u8>)> = Vec::new();

    // Secure_Path Length not equal to 2 + 6 * segment count.
    let mut misaligned = bgpsec_path_value(&segments, std::slice::from_ref(&block));
    misaligned[0..2].copy_from_slice(&15u16.to_be_bytes());
    bad_cases.push(("Secure_Path Length is not 2 + 6n", misaligned));

    // Secure_Path Length exceeding the attribute value.
    let mut overrun = bgpsec_path_value(&segments, std::slice::from_ref(&block));
    overrun[0..2].copy_from_slice(&200u16.to_be_bytes());
    bad_cases.push(("Secure_Path Length overruns the value", overrun));

    // Secure_Path with zero segments.
    let mut empty_path = vec![0x00, 0x02];
    empty_path.extend_from_slice(&block);
    bad_cases.push(("Secure_Path has no segment", empty_path));

    // No Signature_Block after the Secure_Path.
    let mut no_block = Vec::new();
    no_block.extend_from_slice(&((2 + 6 * segments.len()) as u16).to_be_bytes());
    for segment in &segments {
        no_block.extend_from_slice(segment);
    }
    bad_cases.push(("no Signature_Block", no_block));

    // Signature_Block Length exceeding the remaining bytes.
    let mut bad_block = bgpsec_path_value(&segments, std::slice::from_ref(&block));
    let block_offset = 2 + 6 * segments.len();
    bad_block[block_offset..block_offset + 2]
        .copy_from_slice(&((block.len() as u16) + 4).to_be_bytes());
    bad_cases.push(("Signature_Block Length overruns the value", bad_block));

    // Three Signature_Blocks: RFC 8205 §3 allows one or two. Short signatures
    // keep the whole attribute value inside the 1-octet attribute length.
    let small_sigs = vec![
        signature_segment(0x11, &[0xaa; 2]),
        signature_segment(0x22, &[0xbb; 2]),
    ];
    let small_block = signature_block(1, &small_sigs);
    let three_blocks = bgpsec_path_value(
        &segments,
        &[small_block.clone(), small_block.clone(), small_block],
    );
    bad_cases.push(("three Signature_Blocks", three_blocks));

    for (name, value) in bad_cases {
        let mut attrs = mp_reach_ipv4_unicast(&[&[24, 203, 0, 113]]);
        attrs.extend_from_slice(&origin_attr());
        attrs.extend_from_slice(&bgpsec_path_attr(&value));
        let update = parse_update(&attrs, &[]);

        let warnings = update.attributes.validation_warnings();
        assert_eq!(warnings.len(), 1, "{name}: warnings {warnings:?}");
        assert!(
            matches!(
                warnings[0],
                BgpValidationWarning::BgpsecPathMalformed { .. }
            ),
            "{name}: warnings {warnings:?}"
        );
        assert_eq!(warnings[0].code(), "bgpsec_path_malformed");
        assert_eq!(warnings[0].action(), ValidationAction::TreatAsWithdraw);
        assert_eq!(
            update.attributes.aggregate_validation_action(),
            ValidationAction::TreatAsWithdraw
        );
        // The malformed attribute stays raw and re-encodes byte-for-byte.
        let attr = update
            .attributes
            .get_attr(AttrType::BGPSEC_PATH)
            .expect("BGPSEC_PATH attribute");
        assert!(
            matches!(&attr.value, AttributeValue::Raw(raw) if raw.code == 33),
            "{name}: value {:?}",
            attr.value
        );
        assert_eq!(
            update
                .attributes
                .encode(AsnLength::Bits32)
                .unwrap()
                .as_ref(),
            attrs.as_slice(),
            "{name}"
        );
    }

    // Control: the well-formed value decodes to the typed model.
    let attrs = clean_bgpsec_update_attrs();
    let update = parse_update(&attrs, &[]);
    assert!(
        update.attributes.validation_warnings().is_empty(),
        "warnings: {:?}",
        update.attributes.validation_warnings()
    );
    assert!(matches!(
        update
            .attributes
            .get_attr(AttrType::BGPSEC_PATH)
            .map(|attr| attr.value),
        Some(AttributeValue::BgpsecPath(_))
    ));
}

#[test]
fn rfc8205_5_2_54_signature_segment_count_must_match_secure_path() {
    let segments = vec![secure_segment(1, 0, 64512), secure_segment(1, 0, 64497)];
    // Two Secure_Path Segments, one Signature Segment.
    let block = signature_block(1, &[signature_segment(0x11, &[0xaa; 4])]);
    let mut attrs = mp_reach_ipv4_unicast(&[&[24, 203, 0, 113]]);
    attrs.extend_from_slice(&origin_attr());
    attrs.extend_from_slice(&bgpsec_path_attr(&bgpsec_path_value(
        &segments,
        std::slice::from_ref(&block),
    )));
    let update = parse_update(&attrs, &[]);

    assert_eq!(
        update.attributes.validation_warnings(),
        &[BgpValidationWarning::BgpsecSignatureSegmentCountMismatch {
            algorithm_suite: 1,
            secure_path_segments: 2,
            signature_segments: 1,
        }]
    );
    assert_eq!(
        update.attributes.validation_warnings()[0].action(),
        ValidationAction::TreatAsWithdraw
    );
    // The decoded structure is retained for inspection and round-trips.
    let bgpsec_attr = update
        .attributes
        .get_attr(AttrType::BGPSEC_PATH)
        .expect("BGPSEC_PATH attribute");
    let AttributeValue::BgpsecPath(path) = &bgpsec_attr.value else {
        panic!("expected typed BgpsecPath, got {:?}", bgpsec_attr.value);
    };
    assert_eq!(path.signature_blocks.len(), 1);
    assert_eq!(path.signature_blocks[0].signatures.len(), 1);
    assert_eq!(path.signature_blocks[0].signatures[0].ski, [0x11; 20]);
    assert_eq!(
        update
            .attributes
            .encode(AsnLength::Bits32)
            .unwrap()
            .as_ref(),
        attrs.as_slice()
    );

    // Control: one Signature Segment per Secure_Path Segment is clean.
    let attrs = clean_bgpsec_update_attrs();
    let update = parse_update(&attrs, &[]);
    assert!(update.attributes.validation_warnings().is_empty());
}

#[test]
fn rfc8205_5_2_55_bgpsec_update_must_not_contain_as_path() {
    // RFC 8205 §5.2 check 4: an UPDATE carrying BGPSEC_PATH must not contain
    // AS_PATH, regardless of attribute order.
    for as_path_first in [true, false] {
        let mut attrs = mp_reach_ipv4_unicast(&[&[24, 203, 0, 113]]);
        attrs.extend_from_slice(&origin_attr());
        if as_path_first {
            attrs.extend_from_slice(&as_path_attr(&[64496]));
            attrs.extend_from_slice(&bgpsec_path_attr(&valid_bgpsec_path_value()));
        } else {
            attrs.extend_from_slice(&bgpsec_path_attr(&valid_bgpsec_path_value()));
            attrs.extend_from_slice(&as_path_attr(&[64496]));
        }
        let update = parse_update(&attrs, &[]);
        assert_eq!(
            update.attributes.validation_warnings(),
            &[BgpValidationWarning::BgpsecPathWithAsPath],
            "as_path_first={as_path_first}"
        );
        assert_eq!(
            update.attributes.validation_warnings()[0].action(),
            ValidationAction::TreatAsWithdraw
        );
    }

    // Control: a BGPsec UPDATE without AS_PATH has no conflict finding.
    let update = parse_update(&clean_bgpsec_update_attrs(), &[]);
    assert!(update.attributes.validation_warnings().is_empty());
}

#[test]
fn rfc8205_5_2_60_bgpsec_path_errors_use_treat_as_withdraw() {
    // Syntactical error in BGPSEC_PATH: MalformedBgpsecPath maps to
    // treat-as-withdraw and the attribute stays raw.
    let mut attrs = mp_reach_ipv4_unicast(&[&[24, 203, 0, 113]]);
    attrs.extend_from_slice(&origin_attr());
    attrs.extend_from_slice(&bgpsec_path_attr(&[0x00, 0x08, 0x01, 0x00]));
    let update = parse_update(&attrs, &[]);
    assert_eq!(
        update.attributes.aggregate_validation_action(),
        ValidationAction::TreatAsWithdraw
    );
    assert!(matches!(
        update
            .attributes
            .get_attr(AttrType::BGPSEC_PATH)
            .map(|attr| attr.value),
        Some(AttributeValue::Raw(_))
    ));

    // Protocol error: BGPSEC_PATH with AS_PATH also resolves to
    // treat-as-withdraw through the strongest action.
    let mut attrs = mp_reach_ipv4_unicast(&[&[24, 203, 0, 113]]);
    attrs.extend_from_slice(&origin_attr());
    attrs.extend_from_slice(&as_path_attr(&[64496]));
    attrs.extend_from_slice(&bgpsec_path_attr(&valid_bgpsec_path_value()));
    let update = parse_update(&attrs, &[]);
    assert_eq!(
        update.attributes.aggregate_validation_action(),
        ValidationAction::TreatAsWithdraw
    );

    // Control: a clean BGPsec UPDATE aggregates to None.
    let attrs = clean_bgpsec_update_attrs();
    let update = parse_update(&attrs, &[]);
    assert!(!update.attributes.has_validation_warnings());
    assert_eq!(
        update.attributes.aggregate_validation_action(),
        ValidationAction::None
    );
}

#[test]
fn rfc8205_5_2_52_duplicate_algorithm_suite_rejected() {
    let segments = vec![secure_segment(1, 0, 64512), secure_segment(1, 0, 64497)];
    let signatures = vec![
        signature_segment(0x11, &[0xaa; 2]),
        signature_segment(0x22, &[0xbb; 2]),
    ];
    let first = signature_block(1, &signatures);
    let duplicate = signature_block(1, &signatures);
    let value = bgpsec_path_value(&segments, &[first, duplicate]);
    let mut attrs = mp_reach_ipv4_unicast(&[&[24, 203, 0, 113]]);
    attrs.extend_from_slice(&origin_attr());
    attrs.extend_from_slice(&bgpsec_path_attr(&value));
    let update = parse_update(&attrs, &[]);
    let warnings = update.attributes.validation_warnings();
    assert_eq!(warnings.len(), 1, "warnings: {warnings:?}");
    assert!(matches!(
        warnings[0],
        BgpValidationWarning::BgpsecPathMalformed { .. }
    ));
    assert_eq!(warnings[0].action(), ValidationAction::TreatAsWithdraw);
    assert!(matches!(
        update
            .attributes
            .get_attr(AttrType::BGPSEC_PATH)
            .map(|attr| attr.value),
        Some(AttributeValue::Raw(raw)) if raw.code == 33
    ));

    // Different algorithm suites: two blocks are clean and round-trip.
    let second = signature_block(2, &signatures);
    let value = bgpsec_path_value(&segments, &[signature_block(1, &signatures), second]);
    let mut attrs = mp_reach_ipv4_unicast(&[&[24, 203, 0, 113]]);
    attrs.extend_from_slice(&origin_attr());
    attrs.extend_from_slice(&bgpsec_path_attr(&value));
    let update = parse_update(&attrs, &[]);
    assert!(
        update.attributes.validation_warnings().is_empty(),
        "warnings: {:?}",
        update.attributes.validation_warnings()
    );
    assert!(matches!(
        update
            .attributes
            .get_attr(AttrType::BGPSEC_PATH)
            .map(|attr| attr.value),
        Some(AttributeValue::BgpsecPath(_))
    ));
    assert_eq!(
        update.attributes.encode(AsnLength::Bits32).unwrap(),
        Bytes::from(attrs)
    );
}

#[test]
fn rfc8205_4_1_empty_mp_reach_is_not_a_single_prefix() {
    let mut attrs = mp_reach_ipv4_unicast(&[]);
    attrs.extend_from_slice(&origin_attr());
    attrs.extend_from_slice(&bgpsec_path_attr(&valid_bgpsec_path_value()));
    let update = parse_update(&attrs, &[]);
    assert_eq!(
        update.attributes.validation_warnings(),
        &[BgpValidationWarning::BgpsecUpdateMultiplePrefixes { prefix_count: 0 }]
    );
    assert_eq!(
        update.attributes.aggregate_validation_action(),
        ValidationAction::TreatAsWithdraw
    );
}
