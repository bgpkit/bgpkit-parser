//! Wire-level tests for RFC 8538 BGP NOTIFICATION Support for Graceful Restart.

use super::common::*;
use bgpkit_parser::error::BgpValidationWarning;
use bgpkit_parser::models::capabilities::GracefulRestartCapability;
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::messages::parse_bgp_message;
use bytes::Bytes;

fn parse_open_with_cap(capability: &[u8]) -> BgpOpenMessage {
    let params = capabilities_param(&[capability]);
    let body = open_body_with(4, 65000, 180, [192, 0, 2, 1], &params);
    let mut bytes = Bytes::from(bgp_message_wire(BgpMessageType::OPEN, &body));
    match parse_bgp_message(&mut bytes, false, &AsnLength::Bits16).unwrap() {
        BgpMessage::Open(open) => open,
        other => panic!("expected OPEN, got {other:?}"),
    }
}

fn graceful_restart(open: &BgpOpenMessage) -> &GracefulRestartCapability {
    open.capabilities()
        .find_map(|capability| match &capability.value {
            CapabilityValue::GracefulRestart(gr) => Some(gr),
            _ => None,
        })
        .expect("Graceful Restart capability decoded")
}

fn notification(code: u8, subcode: u8, data: &[u8]) -> BgpNotificationMessage {
    let mut body = vec![code, subcode];
    body.extend_from_slice(data);
    let mut bytes = Bytes::from(bgp_message_wire(BgpMessageType::NOTIFICATION, &body));
    match parse_bgp_message(&mut bytes, false, &AsnLength::Bits32).unwrap() {
        BgpMessage::Notification(notification) => notification,
        other => panic!("expected NOTIFICATION, got {other:?}"),
    }
}

#[test]
fn rfc8538_4_2_n_bit_is_decoded() {
    // Restart Flags 0x40 sets the N bit only; low 12 bits are Restart Time.
    let open = parse_open_with_cap(&[64, 2, 0x40, 0xb4]);
    let gr = graceful_restart(&open);
    assert!(gr.n_bit);
    assert!(!gr.restart_state);
    assert_eq!(gr.restart_time, 0xb4);

    // 0x80 sets the R (Restart State) bit only.
    let open = parse_open_with_cap(&[64, 2, 0x80, 0xb4]);
    let gr = graceful_restart(&open);
    assert!(!gr.n_bit);
    assert!(gr.restart_state);
    assert_eq!(gr.restart_time, 0xb4);

    // Control: both bits plus restart time round-trip through encode().
    let capability = GracefulRestartCapability::new(true, 180, vec![]).with_n_bit(true);
    let encoded = capability.encode();
    assert_eq!(&encoded[..], &[0xc0, 0xb4]);
    let parsed = GracefulRestartCapability::parse(encoded).unwrap();
    assert!(parsed.n_bit && parsed.restart_state);
}

#[test]
fn rfc8538_5_2_14_hard_reset_encapsulates_inner_notification() {
    // Outer Cease/Hard Reset with Data = inner ErrCode 6, Subcode 2, body.
    let message = notification(6, 9, &[6, 2, 4, b't', b'e', b's', b't']);
    assert!(matches!(
        message.error,
        BgpError::CeaseNotification(CeaseNotification::HARD_RESET)
    ));
    let inner = message
        .encapsulated_notification()
        .expect("inner notification decoded");
    assert_eq!(
        inner.error,
        BgpError::CeaseNotification(CeaseNotification::ADMINISTRATIVE_SHUTDOWN)
    );
    assert_eq!(inner.data, vec![4, b't', b'e', b's', b't']);

    // Control: a non-Hard-Reset Cease has no encapsulated notification.
    assert!(notification(6, 2, b"\x04test")
        .encapsulated_notification()
        .is_none());
}

#[test]
fn rfc8538_5_2_15_encapsulated_shutdown_communication_is_surfaced() {
    let mut data = vec![6, 2, 11];
    data.extend_from_slice(b"maintenance");
    let message = notification(6, 9, &data);
    let inner = message
        .encapsulated_notification()
        .expect("inner notification decoded");
    let communication = inner
        .shutdown_communication()
        .expect("inner Shutdown Communication decoded");
    assert_eq!(communication.text.as_deref(), Some("maintenance"));
    assert_eq!(communication.raw, b"maintenance");
    assert!(inner.validation_warnings().is_empty());

    // Control: valid UTF-8 outer shutdown text is not interpreted on Hard Reset.
    assert!(message.shutdown_communication().is_none());
}

#[test]
fn rfc8538_5_2_nested_shutdown_communication_is_validated() {
    // Cease / Hard Reset (6/9) encapsulating a Cease / Administrative Shutdown
    // (6/2) whose Shutdown Communication length octet is wrong (10 vs 1 byte).
    let outer = notification(6, 9, &[6, 2, 10, b'a']);
    let warnings = outer.validation_warnings();
    assert!(
        warnings.iter().any(|w| matches!(
            w,
            BgpValidationWarning::ShutdownCommunicationMalformedLength {
                declared: 10,
                actual: 1
            }
        )),
        "unexpected warnings: {warnings:?}"
    );

    // Control: a well-formed nested Shutdown Communication is clean.
    let outer = notification(6, 9, &[6, 2, 1, b'a']);
    assert!(outer.validation_warnings().is_empty());
}
