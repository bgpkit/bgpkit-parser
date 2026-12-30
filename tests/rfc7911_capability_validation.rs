//! Wire-level tests for RFC 7911 Section 4 ADD-PATH capability validation.
//!
//! A speaker advertising ADD-PATH support for multiple AFI/SAFI pairs MUST
//! carry the pairs as multiple tuples inside a single ADD-PATH capability
//! (code 69), not as multiple capability instances. The parser keeps the OPEN
//! message lossless and reports the violation as a validation warning.

use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::capabilities::{AddPathAddressFamily, AddPathSendReceive};
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::parse_bgp_message;
use bgpkit_parser::{BgpkitParser, DissectedDiagnosticEvent};
use bytes::Bytes;
use std::io::Cursor;

/// Build an OPEN message body (without the 19-byte BGP header) carrying the
/// given optional-parameter bytes in non-extended framing.
fn open_body(opt_params: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(4); // version
    body.extend_from_slice(&64496u16.to_be_bytes()); // My AS
    body.extend_from_slice(&180u16.to_be_bytes()); // Hold Time
    body.extend_from_slice(&[192, 0, 2, 1]); // BGP Identifier
    body.push(opt_params.len() as u8); // Optional Parameters Length
    body.extend_from_slice(opt_params);
    body
}

/// Build an RFC 9072 extended-length OPEN message body.
fn extended_open_body(opt_params: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(4); // version
    body.extend_from_slice(&64496u16.to_be_bytes()); // My AS
    body.extend_from_slice(&180u16.to_be_bytes()); // Hold Time
    body.extend_from_slice(&[192, 0, 2, 1]); // BGP Identifier
    body.push(255); // Non-Ext OP Len marker
    body.push(255); // Non-Ext OP Type marker (RFC 9072)
    body.extend_from_slice(&(opt_params.len() as u16).to_be_bytes());
    body.extend_from_slice(opt_params);
    body
}

/// Wrap raw capability TLVs in a Capability Optional Parameter (type 2).
fn cap_param(capabilities: &[u8]) -> Vec<u8> {
    let mut param = vec![2, capabilities.len() as u8];
    param.extend_from_slice(capabilities);
    param
}

/// Wrap raw capability TLVs in an RFC 9072 extended Capability Optional Parameter.
fn extended_cap_param(capabilities: &[u8]) -> Vec<u8> {
    let mut param = vec![2];
    param.extend_from_slice(&(capabilities.len() as u16).to_be_bytes());
    param.extend_from_slice(capabilities);
    param
}

/// One ADD-PATH capability TLV (code 69) carrying the given AFI/SAFI tuples.
fn add_path_cap(tuples: &[(u16, u8, u8)]) -> Vec<u8> {
    let mut cap = vec![69, (tuples.len() * 4) as u8];
    for (afi, safi, send_receive) in tuples {
        cap.extend_from_slice(&afi.to_be_bytes());
        cap.push(*safi);
        cap.push(*send_receive);
    }
    cap
}

fn route_refresh_cap() -> Vec<u8> {
    vec![2, 0]
}

/// Full BGP OPEN wire message (19-byte header + body).
fn bgp_open_wire(body: &[u8]) -> Vec<u8> {
    let mut msg = vec![0xff; 16];
    msg.extend_from_slice(&((19 + body.len()) as u16).to_be_bytes());
    msg.push(BgpMessageType::OPEN as u8);
    msg.extend_from_slice(body);
    msg
}

fn parse_open(wire: &[u8]) -> (BgpOpenMessage, BgpMessage) {
    let mut bytes = Bytes::from(wire.to_vec());
    let message = parse_bgp_message(&mut bytes, false, &AsnLength::Bits32).unwrap();
    let open = match &message {
        BgpMessage::Open(open) => open.clone(),
        other => panic!("expected OPEN, got {other:?}"),
    };
    (open, message)
}

/// BGP4MP MESSAGE_AS4 record carrying an OPEN message built from `body`.
fn bgp4mp_open_wire(body: &[u8]) -> Vec<u8> {
    let bgp_message = bgp_open_wire(body);
    let mut record_body = Vec::new();
    record_body.extend_from_slice(&64496u32.to_be_bytes());
    record_body.extend_from_slice(&64497u32.to_be_bytes());
    record_body.extend_from_slice(&0u16.to_be_bytes());
    record_body.extend_from_slice(&1u16.to_be_bytes());
    record_body.extend_from_slice(&[192, 0, 2, 1]);
    record_body.extend_from_slice(&[192, 0, 2, 2]);
    record_body.extend_from_slice(&bgp_message);

    let header = CommonHeader {
        timestamp: 1_700_000_000,
        microsecond_timestamp: None,
        entry_type: EntryType::BGP4MP,
        entry_subtype: Bgp4MpType::MessageAs4 as u16,
        length: record_body.len() as u32,
    };
    let mut wire = header.encode().to_vec();
    wire.extend_from_slice(&record_body);
    wire
}

fn diagnostic_warnings(body: &[u8]) -> Vec<BgpValidationWarning> {
    let wire = bgp4mp_open_wire(body);
    let mut iter = BgpkitParser::from_reader(Cursor::new(wire)).into_diagnostic_iter();
    match iter.next().expect("expected record event") {
        bgpkit_parser::DiagnosticEvent::Record {
            record, warnings, ..
        } => {
            assert!(matches!(
                record.message,
                MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(Bgp4MpMessage {
                    bgp_message: BgpMessage::Open(_),
                    ..
                }))
            ));
            assert_eq!(bgpkit_parser::record_validation_warnings(&record), warnings);
            warnings
        }
        event => panic!("expected record event, got {event:?}"),
    }
}

#[test]
fn single_add_path_capability_with_two_tuples_is_clean() {
    let capabilities = add_path_cap(&[(1, 1, 3), (2, 1, 1)]);
    let opt_params = cap_param(&capabilities);
    let wire = bgp_open_wire(&open_body(&opt_params));
    let (open, message) = parse_open(&wire);

    assert_eq!(open.opt_params.len(), 1);
    let ParamValue::Capacities(caps) = &open.opt_params[0].param_value else {
        panic!("expected Capabilities parameter");
    };
    assert_eq!(caps.len(), 1);
    let CapabilityValue::AddPath(add_path) = &caps[0].value else {
        panic!("expected AddPath capability, got {:?}", caps[0].value);
    };
    assert_eq!(add_path.address_families.len(), 2);
    assert_eq!(
        add_path.address_families[0],
        AddPathAddressFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            send_receive: AddPathSendReceive::SendReceive,
        }
    );
    assert_eq!(
        add_path.address_families[1],
        AddPathAddressFamily {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
            send_receive: AddPathSendReceive::Receive,
        }
    );

    assert!(open.validation_warnings().is_empty());
    assert_eq!(message.encode(AsnLength::Bits32).unwrap(), &wire[..]);
    assert!(diagnostic_warnings(&open_body(&opt_params)).is_empty());
}

#[test]
fn two_add_path_capability_instances_in_one_parameter_warn() {
    let mut capabilities = add_path_cap(&[(1, 1, 3)]);
    capabilities.extend_from_slice(&add_path_cap(&[(2, 1, 1)]));
    let opt_params = cap_param(&capabilities);
    let wire = bgp_open_wire(&open_body(&opt_params));
    let (open, message) = parse_open(&wire);

    let expected = BgpValidationWarning::MultipleAddPathCapabilities {
        capability_count: 2,
    };
    assert_eq!(open.validation_warnings(), vec![expected.clone()]);
    assert_eq!(expected.code(), "multiple_add_path_capabilities");
    assert_eq!(expected.action(), ValidationAction::None);
    assert!(!expected.to_string().is_empty());

    // Both capability instances are retained (parsing stays lossless).
    let ParamValue::Capacities(caps) = &open.opt_params[0].param_value else {
        panic!("expected Capabilities parameter");
    };
    assert_eq!(caps.len(), 2);
    assert!(caps
        .iter()
        .all(|cap| matches!(cap.value, CapabilityValue::AddPath(_))));
    assert_eq!(message.encode(AsnLength::Bits32).unwrap(), &wire[..]);

    assert_eq!(diagnostic_warnings(&open_body(&opt_params)), vec![expected]);
}

#[test]
fn add_path_capabilities_split_across_optional_parameters_are_counted() {
    let mut first_caps = route_refresh_cap();
    first_caps.extend_from_slice(&add_path_cap(&[(1, 1, 3)]));
    let mut opt_params = cap_param(&first_caps);
    opt_params.extend_from_slice(&cap_param(&add_path_cap(&[(2, 1, 1)])));

    let wire = bgp_open_wire(&open_body(&opt_params));
    let (open, message) = parse_open(&wire);

    assert_eq!(open.opt_params.len(), 2);
    assert_eq!(
        open.validation_warnings(),
        vec![
            BgpValidationWarning::MultipleAddPathCapabilities {
                capability_count: 2
            },
            BgpValidationWarning::MultipleCapabilitiesParameters { parameter_count: 2 }
        ]
    );
    assert_eq!(message.encode(AsnLength::Bits32).unwrap(), &wire[..]);
    assert_eq!(
        diagnostic_warnings(&open_body(&opt_params)),
        vec![
            BgpValidationWarning::MultipleAddPathCapabilities {
                capability_count: 2
            },
            BgpValidationWarning::MultipleCapabilitiesParameters { parameter_count: 2 }
        ]
    );
}

#[test]
fn multiple_add_path_capabilities_report_total_count() {
    let mut first_caps = add_path_cap(&[(1, 1, 3)]);
    first_caps.extend_from_slice(&route_refresh_cap());
    first_caps.extend_from_slice(&add_path_cap(&[(2, 1, 1)]));
    let mut opt_params = cap_param(&first_caps);
    opt_params.extend_from_slice(&cap_param(&add_path_cap(&[(1, 2, 2)])));

    let (open, _) = parse_open(&bgp_open_wire(&open_body(&opt_params)));
    assert_eq!(
        open.validation_warnings(),
        vec![
            BgpValidationWarning::MultipleAddPathCapabilities {
                capability_count: 3
            },
            BgpValidationWarning::MultipleCapabilitiesParameters { parameter_count: 2 }
        ]
    );
}

#[test]
fn no_or_single_add_path_capability_is_clean() {
    // No optional parameters at all.
    let (empty, _) = parse_open(&bgp_open_wire(&open_body(&[])));
    assert!(empty.validation_warnings().is_empty());

    // Other capabilities only.
    let mut other_caps = route_refresh_cap();
    other_caps.extend_from_slice(&[1, 4, 0x00, 0x02, 0x00, 0x01]); // MP IPv6 unicast
    let other_params = cap_param(&other_caps);
    let (other, _) = parse_open(&bgp_open_wire(&open_body(&other_params)));
    assert!(other.validation_warnings().is_empty());
    assert!(diagnostic_warnings(&open_body(&other_params)).is_empty());

    // One ADD-PATH capability carrying all tuples, alongside other capabilities.
    let mut mixed_caps = route_refresh_cap();
    mixed_caps.extend_from_slice(&add_path_cap(&[(1, 1, 3), (2, 1, 1), (1, 128, 2)]));
    let mixed_params = cap_param(&mixed_caps);
    let (mixed, _) = parse_open(&bgp_open_wire(&open_body(&mixed_params)));
    assert!(mixed.validation_warnings().is_empty());
    assert!(diagnostic_warnings(&open_body(&mixed_params)).is_empty());
}

#[test]
fn malformed_add_path_capability_values_are_still_counted() {
    // Two ADD-PATH capability instances with invalid values (length 3 is not
    // divisible by 4): both fall back to raw CapabilityValue but still count
    // as ADD-PATH capability instances.
    let mut capabilities = vec![69, 3, 0x00, 0x01, 0x01];
    capabilities.extend_from_slice(&[69, 3, 0x00, 0x02, 0x01]);
    let opt_params = cap_param(&capabilities);
    let (open, _) = parse_open(&bgp_open_wire(&open_body(&opt_params)));

    let ParamValue::Capacities(caps) = &open.opt_params[0].param_value else {
        panic!("expected Capabilities parameter");
    };
    assert!(caps
        .iter()
        .all(|cap| matches!(cap.value, CapabilityValue::Raw(_))));
    assert_eq!(
        open.validation_warnings(),
        vec![
            BgpValidationWarning::MultipleAddPathCapabilities {
                capability_count: 2
            },
            BgpValidationWarning::MalformedCapabilityValue {
                capability_code: 69
            },
            BgpValidationWarning::MalformedCapabilityValue {
                capability_code: 69
            }
        ]
    );
}

#[test]
fn extended_length_open_with_duplicate_add_path_capabilities_warns() {
    let mut capabilities = add_path_cap(&[(1, 1, 3)]);
    capabilities.extend_from_slice(&add_path_cap(&[(2, 1, 1)]));
    let opt_params = extended_cap_param(&capabilities);
    let wire = bgp_open_wire(&extended_open_body(&opt_params));
    let (open, _) = parse_open(&wire);

    assert!(open.extended_length);
    assert_eq!(
        open.validation_warnings(),
        vec![BgpValidationWarning::MultipleAddPathCapabilities {
            capability_count: 2
        }]
    );
}

#[test]
fn dissection_anchors_warning_to_open_message() {
    let mut capabilities = add_path_cap(&[(1, 1, 3)]);
    capabilities.extend_from_slice(&add_path_cap(&[(2, 1, 1)]));
    let body = open_body(&cap_param(&capabilities));
    let wire = bgp4mp_open_wire(&body);
    let mut iter = BgpkitParser::from_reader(Cursor::new(wire))
        .into_diagnostic_iter()
        .with_dissection();
    match iter.next().expect("expected record event") {
        DissectedDiagnosticEvent::Record { warnings, tree, .. } => {
            let open_span = tree.find("bgp.open").expect("bgp.open node").span();
            let warning = warnings
                .iter()
                .find(|w| {
                    matches!(
                        w.warning,
                        BgpValidationWarning::MultipleAddPathCapabilities {
                            capability_count: 2
                        }
                    )
                })
                .expect("expected MultipleAddPathCapabilities warning");
            assert_eq!(warning.span, open_span);
        }
        event => panic!("expected dissected record event, got {event:?}"),
    }
}
