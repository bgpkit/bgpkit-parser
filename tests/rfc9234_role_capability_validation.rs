//! Wire-level tests for RFC 9234 BGP Role capability validation on OPEN messages.
//!
//! RFC 9234 §4.1 forbids advertising multiple versions of the BGP Role
//! capability (code 9). Section 4.2 requires a receiver to treat identical
//! duplicates as a single capability and to reject differing values with the
//! Role Mismatch Notification (code 2, subcode 11).

use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::capabilities::BgpCapabilityType;
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::parse_bgp_message;
use bgpkit_parser::{BgpkitParser, DiagnosticEvent, DissectedDiagnosticEvent};
use bytes::Bytes;
use std::io::Cursor;

fn open_body(params: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(4); // version
    body.extend_from_slice(&65007u16.to_be_bytes()); // My AS
    body.extend_from_slice(&180u16.to_be_bytes()); // Hold Time
    body.extend_from_slice(&[192, 0, 2, 1]); // BGP Identifier
    body.push(params.len() as u8); // Optional Parameters Length
    body.extend_from_slice(params);
    body
}

fn open_message(params: &[u8]) -> Vec<u8> {
    let body = open_body(params);
    let mut msg = vec![0xff; 16];
    msg.extend_from_slice(&((19 + body.len()) as u16).to_be_bytes());
    msg.push(BgpMessageType::OPEN as u8);
    msg.extend_from_slice(&body);
    msg
}

fn capability_param(capabilities: &[u8]) -> Vec<u8> {
    let mut param = Vec::new();
    param.push(2); // Optional Parameter Type 2: Capabilities
    param.push(capabilities.len() as u8);
    param.extend_from_slice(capabilities);
    param
}

fn role_capability(value: u8) -> [u8; 3] {
    [9, 1, value]
}

fn parse_open(params: &[u8]) -> BgpOpenMessage {
    let mut bytes = Bytes::from(open_message(params));
    match parse_bgp_message(&mut bytes, false, &AsnLength::Bits32).unwrap() {
        BgpMessage::Open(open) => open,
        other => panic!("expected OPEN, got {other:?}"),
    }
}

fn bgp4mp_open_wire(params: &[u8]) -> Vec<u8> {
    let bgp_message = open_message(params);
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

#[test]
fn single_role_capability_is_clean() {
    // Customer (3) alongside an unrelated Route Refresh capability (code 2).
    let mut caps = role_capability(3).to_vec();
    caps.extend_from_slice(&[2, 0]);
    let open = parse_open(&capability_param(&caps));

    assert!(open.validation_warnings().is_empty());
    assert_eq!(open.opt_params.len(), 1);
    let ParamValue::Capacities(capabilities) = &open.opt_params[0].param_value else {
        panic!("expected capabilities parameter");
    };
    assert_eq!(capabilities.len(), 2);
    assert!(capabilities.iter().any(|capability| {
        capability.ty == BgpCapabilityType::BGP_ROLE
            && matches!(
                &capability.value,
                CapabilityValue::BgpRole(role) if role.role as u8 == 3
            )
    }));
}

#[test]
fn duplicate_identical_role_capabilities_warn_without_session_reset() {
    // RFC 9234 §4.1 (sender MUST NOT advertise multiple versions) and §4.2
    // (receiver treats identical duplicates as a single capability and proceeds).
    let mut caps = role_capability(3).to_vec();
    caps.extend_from_slice(&role_capability(3));
    let open = parse_open(&capability_param(&caps));

    let warnings = open.validation_warnings();
    assert_eq!(
        warnings,
        vec![BgpValidationWarning::DuplicateRoleCapability { role: 3 }]
    );
    assert_eq!(warnings[0].code(), "duplicate_role_capability");
    assert_eq!(warnings[0].action(), ValidationAction::None);
    assert!(!warnings[0].to_string().is_empty());

    // Both capability entries remain visible in the parsed message.
    let ParamValue::Capacities(capabilities) = &open.opt_params[0].param_value else {
        panic!("expected capabilities parameter");
    };
    assert_eq!(
        capabilities
            .iter()
            .filter(|capability| capability.ty == BgpCapabilityType::BGP_ROLE)
            .count(),
        2
    );
}

#[test]
fn duplicate_identical_role_capabilities_across_parameters_warn() {
    // Duplicates can be split across separate optional parameter blocks.
    let mut params = capability_param(&role_capability(0));
    params.extend_from_slice(&capability_param(&role_capability(0)));
    let open = parse_open(&params);

    assert_eq!(
        open.validation_warnings(),
        vec![
            BgpValidationWarning::DuplicateRoleCapability { role: 0 },
            BgpValidationWarning::MultipleCapabilitiesParameters { parameter_count: 2 }
        ]
    );
}

#[test]
fn duplicate_unassigned_role_value_still_warns() {
    // Role values 5-255 are unassigned and parse as Raw, but the one-octet
    // capability value is still comparable for duplicate detection.
    let mut caps = role_capability(5).to_vec();
    caps.extend_from_slice(&role_capability(5));
    let open = parse_open(&capability_param(&caps));

    assert_eq!(
        open.validation_warnings(),
        vec![BgpValidationWarning::DuplicateRoleCapability { role: 5 }]
    );
}

#[test]
fn conflicting_role_capabilities_require_session_reset() {
    // Provider (0) and Customer (3) in the same capability parameter.
    let mut caps = role_capability(0).to_vec();
    caps.extend_from_slice(&role_capability(3));
    let open = parse_open(&capability_param(&caps));

    let warnings = open.validation_warnings();
    assert_eq!(
        warnings,
        vec![BgpValidationWarning::ConflictingRoleCapabilities { roles: vec![0, 3] }]
    );
    assert_eq!(warnings[0].code(), "conflicting_role_capabilities");
    assert_eq!(warnings[0].action(), ValidationAction::SessionReset);
    assert!(!warnings[0].to_string().is_empty());
}

#[test]
fn conflicting_role_capabilities_across_parameters_require_session_reset() {
    let mut params = capability_param(&role_capability(0));
    params.extend_from_slice(&capability_param(&role_capability(4)));
    let open = parse_open(&params);

    assert_eq!(
        open.validation_warnings(),
        vec![
            BgpValidationWarning::ConflictingRoleCapabilities { roles: vec![0, 4] },
            BgpValidationWarning::MultipleCapabilitiesParameters { parameter_count: 2 }
        ]
    );
}

#[test]
fn diagnostic_iterator_surfaces_open_role_capability_warnings() {
    // Single role: clean record.
    let clean_wire = bgp4mp_open_wire(&capability_param(&role_capability(3)));
    let mut events = BgpkitParser::from_reader(Cursor::new(clean_wire)).into_diagnostic_iter();
    match events.next().unwrap() {
        DiagnosticEvent::Record { warnings, .. } => assert!(warnings.is_empty()),
        event => panic!("expected record event, got {event:?}"),
    }

    // Conflicting roles: record-level warning with SessionReset action.
    let mut caps = role_capability(0).to_vec();
    caps.extend_from_slice(&role_capability(3));
    let conflict_wire = bgp4mp_open_wire(&capability_param(&caps));
    let mut events = BgpkitParser::from_reader(Cursor::new(conflict_wire)).into_diagnostic_iter();
    match events.next().unwrap() {
        DiagnosticEvent::Record { warnings, .. } => {
            assert_eq!(
                warnings,
                vec![BgpValidationWarning::ConflictingRoleCapabilities { roles: vec![0, 3] }]
            );
            assert_eq!(warnings[0].action(), ValidationAction::SessionReset);
        }
        event => panic!("expected record event, got {event:?}"),
    }
}

#[test]
fn dissection_anchors_role_warning_to_open_message() {
    let mut caps = Vec::new();
    caps.extend_from_slice(&role_capability(3));
    caps.extend_from_slice(&role_capability(3));
    let params = capability_param(&caps);
    let wire = bgp4mp_open_wire(&params);
    let mut iter = BgpkitParser::from_reader(Cursor::new(wire))
        .into_diagnostic_iter()
        .with_dissection();
    match iter.next().expect("record") {
        DissectedDiagnosticEvent::Record { warnings, tree, .. } => {
            let open_span = tree.find("bgp.open").expect("bgp.open node").span();
            let spanned = warnings
                .iter()
                .find(|sw| {
                    matches!(
                        sw.warning,
                        BgpValidationWarning::DuplicateRoleCapability { .. }
                    )
                })
                .expect("expected DuplicateRoleCapability warning");
            assert_eq!(spanned.span, open_span);
        }
        other => panic!("expected dissected record, got {other:?}"),
    }
}
