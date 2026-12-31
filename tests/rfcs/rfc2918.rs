//! Wire-level tests for RFC 2918 ROUTE-REFRESH capability encoding.

use super::common::*;
use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::capabilities::{BgpCapabilityType, RouteRefreshCapability};
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::messages::parse_bgp_message;
use bytes::Bytes;

fn parse_open_with_cap(capability: &[u8]) -> (BgpOpenMessage, Vec<u8>) {
    let params = capabilities_param(&[capability]);
    let body = open_body_with(4, 65000, 180, [192, 0, 2, 1], &params);
    let mut bytes = Bytes::from(bgp_message_wire(BgpMessageType::OPEN, &body));
    let open = match parse_bgp_message(&mut bytes, false, &AsnLength::Bits16).unwrap() {
        BgpMessage::Open(open) => open,
        other => panic!("expected OPEN, got {other:?}"),
    };
    (open, body)
}

#[test]
fn rfc2918_2_1_route_refresh_capability_length_must_be_zero() {
    // Code 2 with Length 0 decodes as the Route Refresh capability.
    let (open, _) = parse_open_with_cap(&[2, 0]);
    let capability = open
        .capabilities()
        .find(|cap| cap.ty == BgpCapabilityType::ROUTE_REFRESH_CAPABILITY_FOR_BGP_4)
        .expect("Route Refresh capability present");
    assert!(matches!(
        capability.value,
        CapabilityValue::RouteRefresh(RouteRefreshCapability {})
    ));
    assert!(open.validation_warnings().is_empty());

    // Code 2 with Length 1 is malformed: the value stays raw and a finding is
    // reported.
    let (open, body) = parse_open_with_cap(&[2, 1, 0]);
    assert_eq!(
        open.validation_warnings(),
        vec![BgpValidationWarning::MalformedCapabilityValue { capability_code: 2 }]
    );
    assert_eq!(
        open.validation_warnings()[0].action(),
        ValidationAction::SessionReset
    );
    assert_eq!(
        open.validation_warnings()[0].code(),
        "malformed_capability_value"
    );
    let capability = open
        .capabilities()
        .find(|cap| cap.ty == BgpCapabilityType::ROUTE_REFRESH_CAPABILITY_FOR_BGP_4)
        .expect("raw Route Refresh capability retained");
    assert!(matches!(&capability.value, CapabilityValue::Raw(value) if value == &vec![0]));
    // Lossless: the malformed capability re-encodes byte-identically.
    assert_eq!(open.encode().unwrap(), Bytes::from(body));
}
