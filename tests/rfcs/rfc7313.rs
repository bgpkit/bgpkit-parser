//! Wire-level tests for RFC 7313 Enhanced Route Refresh capability and
//! ROUTE-REFRESH error handling.

use super::common::*;
use bgpkit_parser::error::BgpValidationWarning;
use bgpkit_parser::models::capabilities::EnhancedRouteRefreshCapability;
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

#[test]
fn rfc7313_3_1_1_enhanced_route_refresh_capability_requires_zero_length() {
    let params = capabilities_param(&[&[70, 0]]);
    let body = open_body_with(4, 65000, 180, [192, 0, 2, 1], &params);
    let open = parse_open_body(&body);
    assert!(open.validation_warnings().is_empty());
    let ParamValue::Capacities(caps) = &open.opt_params[0].param_value else {
        panic!("expected capabilities");
    };
    assert_eq!(
        caps[0].value,
        CapabilityValue::EnhancedRouteRefresh(EnhancedRouteRefreshCapability::new())
    );
    assert_eq!(open.encode().unwrap(), Bytes::from(body));

    // Length 1 violates RFC 7313 §3.1 and is reported as malformed.
    let params = capabilities_param(&[&[70, 1, 0x00]]);
    let open = parse_open_body(&open_body_with(4, 65000, 180, [192, 0, 2, 1], &params));
    assert_eq!(
        open.validation_warnings(),
        vec![BgpValidationWarning::MalformedCapabilityValue {
            capability_code: 70
        }]
    );
    let ParamValue::Capacities(caps) = &open.opt_params[0].param_value else {
        panic!("expected capabilities");
    };
    assert!(matches!(caps[0].value, CapabilityValue::Raw(_)));
}

#[test]
fn rfc7313_5_17_invalid_length_route_refresh_builds_notification() {
    let body = [0x00, 0x01, 0x01, 0x01, 0xaa];
    let wire = bgp_message_wire(BgpMessageType::ROUTE_REFRESH, &body);
    let mut bytes = Bytes::from(wire.clone());
    let message = parse_bgp_message(&mut bytes, false, &AsnLength::Bits32).unwrap();
    let BgpMessage::RouteRefresh(refresh) = message else {
        panic!("expected ROUTE-REFRESH");
    };
    assert!(refresh.validation_warnings().iter().any(|w| matches!(
        w,
        BgpValidationWarning::InvalidRouteRefreshLength {
            subtype: 1,
            length: 5
        }
    )));

    let notification = refresh
        .invalid_length_notification()
        .expect("BoRR with extra bytes builds a notification");
    assert_eq!(
        notification.error,
        BgpError::RouteFreshError(RouteRefreshError::INVALID_MESSAGE_LENGTH)
    );
    assert_eq!(notification.error.get_codes(), (7, 1));
    assert_eq!(notification.data, wire);

    // Control: a valid-length BoRR has no warning and no notification.
    let valid = BgpRouteRefreshMessage {
        afi: 1,
        subtype: 1,
        safi: 1,
        data: Vec::new(),
    };
    assert!(valid.validation_warnings().is_empty());
    assert!(valid.invalid_length_notification().is_none());
}
