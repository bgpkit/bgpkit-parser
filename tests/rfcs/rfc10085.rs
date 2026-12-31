//! Wire-level tests for RFC 10085 Flow-Spec Redirect-to-IP extended community
//! handling that is decidable from a single UPDATE message.

use super::common::*;
use bgpkit_parser::error::BgpValidationWarning;
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::messages::parse_bgp_update_message;
use bytes::Bytes;

const EXAMPLE_1_NLRI: &[u8] = &[
    0x0b, 0x01, 0x18, 0xc0, 0x00, 0x02, 0x03, 0x81, 0x06, 0x04, 0x81, 0x19,
];

fn flowspec_update(as_path: &[u8]) -> BgpUpdateMessage {
    // MP_REACH_NLRI first (RFC 4271bis §7.1.1 ordering), then ORIGIN/AS_PATH.
    let mut attrs = mp_reach_attr(1, u8::from(Safi::FlowSpec), &[], EXAMPLE_1_NLRI);
    attrs.extend_from_slice(&[0x40, 0x01, 0x01, 0x00]); // ORIGIN = IGP
    attrs.extend_from_slice(as_path);
    // Redirect-to-IPv4 target 192.0.2.1 with the C (copy) bit set.
    attrs.extend_from_slice(&attr(0xc0, 16, &[0x01, 0x0c, 192, 0, 2, 1, 0x00, 0x01]));
    parse_bgp_update_message(
        Bytes::from(update_body(&[], &attrs, &[])),
        false,
        &AsnLength::Bits32,
    )
    .expect("UPDATE parses")
}

#[test]
fn rfc10085_2_1_4_redirect_to_ipv4_ignored_with_as_set() {
    // AS_PATH consisting of an AS_SET segment [64496].
    let as_set = attr(0x40, 2, &[0x01, 0x01, 0x00, 0x00, 0xfb, 0xf0]);
    let update = flowspec_update(&as_set);
    let warnings = update.attributes.validation_warnings();
    assert!(
        warnings.contains(&BgpValidationWarning::FlowSpecRedirectToIpv4Ignored),
        "missing redirect-to-IPv4 ignored finding: {warnings:?}"
    );
    let warning = warnings
        .iter()
        .find(|w| matches!(w, BgpValidationWarning::FlowSpecRedirectToIpv4Ignored))
        .unwrap();
    assert_eq!(warning.code(), "flowspec_redirect_to_ipv4_ignored");
    // The community is still retained losslessly and marked as an invalid
    // redirect action rather than removed from the wire model.
    let communities = update
        .attributes
        .extended_communities()
        .expect("extended communities");
    assert!(matches!(
        communities[0],
        ExtendedCommunity::FlowSpecRedirectToIpv4(FlowSpecRedirectToIpv4 {
            target,
            copy: true
        }) if target == std::net::Ipv4Addr::new(192, 0, 2, 1)
    ));

    // Control: an AS_SEQUENCE AS_PATH keeps the community valid.
    let as_sequence = attr(0x40, 2, &[0x02, 0x01, 0x00, 0x00, 0xfb, 0xf0]);
    let update = flowspec_update(&as_sequence);
    assert!(
        update.attributes.validation_warnings().is_empty(),
        "unexpected warnings: {:?}",
        update.attributes.validation_warnings()
    );
}

fn flowspec_update_v6(as_path: &[u8]) -> BgpUpdateMessage {
    // IPv6 Flow-Spec (AFI 2 / SAFI 133), MP_REACH_NLRI first: one match-all
    // destination prefix component (length 0, offset 0).
    let mut attrs = mp_reach_attr(2, u8::from(Safi::FlowSpec), &[], &[0x03, 0x01, 0x00, 0x00]);
    attrs.extend_from_slice(&[0x40, 0x01, 0x01, 0x00]); // ORIGIN = IGP
    attrs.extend_from_slice(as_path);
    // IPv6 Address Specific Extended Community, subtype 0x0c: redirect-to-IPv6
    // target 2001:db8::1, C bit set.
    let mut ec = vec![0x00, 0x0c];
    ec.extend_from_slice(
        &"2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    ec.extend_from_slice(&[0x00, 0x01]);
    attrs.extend_from_slice(&attr(0xc0, 25, &ec));
    parse_bgp_update_message(
        Bytes::from(update_body(&[], &attrs, &[])),
        false,
        &AsnLength::Bits32,
    )
    .expect("IPv6 Flow-Spec UPDATE parses")
}

#[test]
fn rfc10085_2_1_5_redirect_to_ipv6_ignored_with_as_set() {
    // Attribute 25 alone (no attribute 16) must still produce the finding.
    let as_set = attr(0x40, 2, &[0x01, 0x01, 0x00, 0x00, 0xfb, 0xf0]);
    let update = flowspec_update_v6(&as_set);
    let warnings = update.attributes.validation_warnings();
    assert!(
        warnings.contains(&BgpValidationWarning::FlowSpecRedirectToIpv6Ignored),
        "missing redirect-to-IPv6 ignored finding: {warnings:?}"
    );

    // Control: an AS_SEQUENCE AS_PATH keeps the community valid and the update clean.
    let as_sequence = attr(0x40, 2, &[0x02, 0x01, 0x00, 0x00, 0xfb, 0xf0]);
    let update = flowspec_update_v6(&as_sequence);
    assert!(
        update.attributes.validation_warnings().is_empty(),
        "unexpected warnings: {:?}",
        update.attributes.validation_warnings()
    );
}

#[test]
fn rfc10085_2_1_6_redirect_to_ipv6_finding_spans_attribute_25() {
    use bgpkit_parser::models::DissectionNode;
    use bgpkit_parser::{BgpkitParser, DissectedDiagnosticEvent};
    use std::io::Cursor;

    fn find_node<'a>(node: &'a DissectionNode, field: &str) -> Option<&'a DissectionNode> {
        if node.field == field {
            return Some(node);
        }
        node.children
            .iter()
            .find_map(|child| find_node(child, field))
    }

    let as_set = attr(0x40, 2, &[0x01, 0x01, 0x00, 0x00, 0xfb, 0xf0]);
    let mut attrs = mp_reach_attr(2, u8::from(Safi::FlowSpec), &[], &[0x03, 0x01, 0x00, 0x00]);
    attrs.extend_from_slice(&[0x40, 0x01, 0x01, 0x00]);
    attrs.extend_from_slice(&as_set);
    let mut ec = vec![0x00, 0x0c];
    ec.extend_from_slice(
        &"2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    ec.extend_from_slice(&[0x00, 0x01]);
    attrs.extend_from_slice(&attr(0xc0, 25, &ec));
    let wire = bgp4mp_update_wire(&[], &attrs, &[]);
    let mut iter = BgpkitParser::from_reader(Cursor::new(wire))
        .into_diagnostic_iter()
        .with_dissection();
    match iter.next().expect("record event") {
        DissectedDiagnosticEvent::Record { tree, warnings, .. } => {
            let attr25 = find_node(&tree, "bgp.attr.25").expect("bgp.attr.25 node");
            let warning = warnings
                .iter()
                .find(|w| w.warning.code() == "flowspec_redirect_to_ipv6_ignored")
                .expect("redirect-to-IPv6 warning");
            assert_eq!(warning.span.offset, attr25.offset);
            assert_eq!(warning.span.length, attr25.length);
        }
        other => panic!("expected record, got {other:?}"),
    }
}
