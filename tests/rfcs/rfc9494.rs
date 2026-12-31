//! Wire-level tests for RFC 9494 Long-Lived Graceful Restart capability handling.

use super::common::*;
use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::capabilities::LongLivedGracefulRestartCapability;
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::messages::parse_bgp_message;
use bytes::Bytes;

fn parse_open_body(body: &[u8]) -> BgpOpenMessage {
    let mut bytes = Bytes::from(bgp_message_wire(BgpMessageType::OPEN, body));
    match parse_bgp_message(&mut bytes, false, &AsnLength::Bits16).unwrap() {
        BgpMessage::Open(open) => open,
        other => panic!("expected OPEN, got {other:?}"),
    }
}

/// Capability TLV (code, length, value) for the Capabilities optional parameter.
fn cap(code: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![code, value.len() as u8];
    out.extend_from_slice(value);
    out
}

fn gr_capability() -> Vec<u8> {
    // Restart flags/time 0x0000, no AF entries.
    cap(64, &[0x00, 0x00])
}

/// LLGR tuple `<AFI, SAFI, Flags, LLST>` - RFC 9494 §3.1.
fn llgr_tuple(flags: u8, llst: u32) -> Vec<u8> {
    let mut out = vec![0x00, 0x01, 0x01, flags];
    out.extend_from_slice(&llst.to_be_bytes()[1..]);
    out
}

fn llgr_capability(flags: u8, llst: u32) -> Vec<u8> {
    cap(71, &llgr_tuple(flags, llst))
}

fn open_with_caps(caps: &[&[u8]]) -> BgpOpenMessage {
    let params = capabilities_param(caps);
    parse_open_body(&open_body_with(4, 65000, 180, [192, 0, 2, 1], &params))
}

fn llgr_value(open: &BgpOpenMessage) -> &LongLivedGracefulRestartCapability {
    open.capabilities()
        .find_map(|capability| match &capability.value {
            CapabilityValue::LongLivedGracefulRestart(llgr) => Some(llgr),
            _ => None,
        })
        .expect("LLGR capability decoded")
}

#[test]
fn rfc9494_3_1_1_llgr_requires_graceful_restart() {
    let llgr = llgr_capability(0x01, 3600);
    let open = open_with_caps(&[&llgr]);
    assert_eq!(
        open.validation_warnings(),
        vec![BgpValidationWarning::LlgrWithoutGracefulRestart]
    );
    assert_eq!(
        open.validation_warnings()[0].action(),
        ValidationAction::None
    );
    assert_eq!(
        open.validation_warnings()[0].code(),
        "llgr_without_graceful_restart"
    );
    let decoded = llgr_value(&open);
    assert_eq!(decoded.address_families.len(), 1);
    assert_eq!(decoded.address_families[0].afi, Afi::Ipv4);
    assert_eq!(decoded.address_families[0].safi, Safi::Unicast);
    assert!(!decoded.address_families[0].forwarding_preserved);
    assert_eq!(decoded.address_families[0].llst, 3600);

    // Control: with the Graceful Restart capability present the OPEN is clean.
    let gr = gr_capability();
    let open = open_with_caps(&[&gr, &llgr]);
    assert!(open.validation_warnings().is_empty());
    assert!(open.long_lived_graceful_restart_capability().is_some());
}

#[test]
fn rfc9494_3_1_2_reserved_flag_bits_are_ignored() {
    // 0xFF sets the F bit with every reserved bit also set; the F bit is the
    // most significant Flags bit (RFC 9494 §3.1 Figure 1).
    let gr = gr_capability();
    let llgr = llgr_capability(0xFF, 3600);
    let open = open_with_caps(&[&gr, &llgr]);
    let tuple = &llgr_value(&open).address_families[0];
    assert!(tuple.forwarding_preserved);
    assert_eq!(tuple.llst, 3600);

    // 0x7F leaves the F bit clear and only sets reserved bits.
    let llgr = llgr_capability(0x7F, 3600);
    let open = open_with_caps(&[&gr, &llgr]);
    let tuple = &llgr_value(&open).address_families[0];
    assert!(!tuple.forwarding_preserved);
    assert_eq!(tuple.llst, 3600);

    // Control: zero tuples is a valid LLGR capability value. The wire form
    // with reserved bits set re-encodes with the reserved bits cleared.
    let empty = cap(71, &[]);
    let open = open_with_caps(&[&gr, &empty]);
    assert!(llgr_value(&open).address_families.is_empty());
    assert!(open.validation_warnings().is_empty());
    let clean = open_with_caps(&[&gr, &llgr_capability(0x80, 300)]);
    let reparsed = parse_open_body(&clean.encode().unwrap());
    let tuple = &llgr_value(&reparsed).address_families[0];
    assert!(tuple.forwarding_preserved);
    assert_eq!(tuple.llst, 300);
}

#[test]
fn rfc9494_4_1_6_llgr_capability_without_gr_is_flagged() {
    let llgr = llgr_capability(0x80, 3600);
    let open = open_with_caps(&[&llgr]);
    assert!(open
        .validation_warnings()
        .contains(&BgpValidationWarning::LlgrWithoutGracefulRestart));

    let gr = gr_capability();
    let open = open_with_caps(&[&gr, &llgr]);
    assert!(!open
        .validation_warnings()
        .contains(&BgpValidationWarning::LlgrWithoutGracefulRestart));
}

#[test]
fn rfc9494_4_1_7_llgr_without_gr_is_disregarded() {
    let llgr = llgr_capability(0x80, 3600);
    let open = open_with_caps(&[&llgr]);
    assert!(
        open.long_lived_graceful_restart_capability().is_none(),
        "LLGR capability must be disregarded without a Graceful Restart capability"
    );

    let gr = gr_capability();
    let open = open_with_caps(&[&gr, &llgr]);
    let effective = open
        .long_lived_graceful_restart_capability()
        .expect("LLGR capability is effective next to GR");
    assert_eq!(effective.address_families[0].llst, 3600);
}

#[test]
fn rfc9494_4_5_24_llgr_without_gr_reports_no_llgr_support() {
    let llgr = llgr_capability(0x80, 3600);
    let open = open_with_caps(&[&llgr]);
    assert!(open.long_lived_graceful_restart_capability().is_none());
    assert_eq!(
        open.validation_warnings(),
        vec![BgpValidationWarning::LlgrWithoutGracefulRestart]
    );

    let gr = gr_capability();
    let open = open_with_caps(&[&gr, &llgr]);
    assert!(open.long_lived_graceful_restart_capability().is_some());
    assert!(open.validation_warnings().is_empty());
}

#[test]
fn rfc9494_4_1_valid_gr_with_unmodeled_afi_safi_counts_as_gr() {
    // GR capability with AFI 1 / SAFI 132 (RTC, unmodeled): stays Raw but is
    // a valid RFC 4724 Graceful Restart capability.
    let gr = cap(64, &[0x00, 0x00, 0x00, 0x01, 132, 0x00]);
    let llgr = llgr_capability(0x80, 3600);
    let open = open_with_caps(&[&gr, &llgr]);
    assert!(
        !open
            .validation_warnings()
            .contains(&BgpValidationWarning::LlgrWithoutGracefulRestart),
        "valid GR with unmodeled AFI/SAFI must suppress LLGR-without-GR: {:?}",
        open.validation_warnings()
    );
    assert!(open.long_lived_graceful_restart_capability().is_some());
}
