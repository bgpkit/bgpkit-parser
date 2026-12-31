//! Wire-level tests for RFC 4724 Graceful Restart capability handling.

use super::common::*;
use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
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

fn gr_capability(restart_time: u16) -> Vec<u8> {
    // Restart flags/time (2 bytes) + one IPv4 unicast AF entry (4 bytes).
    let mut cap = vec![64, 6];
    cap.extend_from_slice(&restart_time.to_be_bytes());
    cap.extend_from_slice(&[0x00, 0x01, 0x01, 0x80]);
    cap
}

#[test]
fn rfc4724_3_4_multiple_graceful_restart_capabilities_are_flagged() {
    let first = gr_capability(120);
    let second = gr_capability(30);
    let params = capabilities_param(&[&first, &second]);
    let body = open_body_with(4, 65000, 180, [192, 0, 2, 1], &params);
    let open = parse_open_body(&body);
    assert_eq!(
        open.validation_warnings(),
        vec![BgpValidationWarning::MultipleGracefulRestartCapabilities {
            capability_count: 2
        }]
    );
    assert_eq!(
        open.validation_warnings()[0].action(),
        ValidationAction::None
    );
    let ParamValue::Capacities(caps) = &open.opt_params[0].param_value else {
        panic!("expected capabilities parameter");
    };
    assert_eq!(caps.len(), 2);
    assert!(caps
        .iter()
        .all(|cap| { matches!(&cap.value, CapabilityValue::GracefulRestart(_)) }));
    // Both capability instances are retained losslessly.
    assert_eq!(open.encode().unwrap(), Bytes::from(body));

    // Control: a single Graceful Restart capability is clean.
    let params = capabilities_param(&[&gr_capability(120)]);
    let open = parse_open_body(&open_body_with(4, 65000, 180, [192, 0, 2, 1], &params));
    assert!(open.validation_warnings().is_empty());
}
