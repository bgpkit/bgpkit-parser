//! Wire-level tests for RFC 9072 extended OPEN optional parameters.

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

#[test]
fn rfc9072_3_11_later_type_255_parameter_is_unrecognized() {
    // Base format OPEN: Non-Ext OP Len is the real parameter length, first
    // parameter is Capabilities, second parameter has the reserved type 255.
    let mut params = capabilities_param(&[&[2, 0]]);
    params.extend_from_slice(&[0xff, 0x01, 0x00]);
    let body = open_body_with(4, 65000, 180, [192, 0, 2, 1], &params);
    let open = parse_open_body(&body);
    assert!(!open.extended_length);
    assert_eq!(open.opt_params.len(), 2);
    assert_eq!(open.opt_params[1].param_type, 255);
    assert!(matches!(
        &open.opt_params[1].param_value,
        ParamValue::Raw(value) if value == &vec![0]
    ));
    assert_eq!(
        open.validation_warnings(),
        vec![BgpValidationWarning::UnsupportedOptionalParameter {
            parameter_type: 255
        }]
    );
    assert_eq!(
        open.validation_warnings()[0].action(),
        ValidationAction::SessionReset
    );
    // The unrecognized parameter stays raw in the parsed message; the encoder
    // refuses type 255 outside the extended-format marker position.

    // Control: a leading type 255 with a non-zero Non-Ext OP Len is the
    // extended format marker and decodes the 2-octet parameter lengths.
    let mut extended = vec![4u8];
    extended.extend_from_slice(&65000u16.to_be_bytes());
    extended.extend_from_slice(&180u16.to_be_bytes());
    extended.extend_from_slice(&[192, 0, 2, 1]);
    extended.push(255); // Non-Ext OP Len
    extended.push(255); // Non-Ext OP Type
    let parameters = [2u8, 0x00, 0x02, 2, 0]; // Capabilities, len 2, code 2 len 0
    extended.extend_from_slice(&(parameters.len() as u16).to_be_bytes());
    extended.extend_from_slice(&parameters);
    let open = parse_open_body(&extended);
    assert!(open.extended_length);
    assert_eq!(open.opt_params.len(), 1);
    assert_eq!(open.opt_params[0].param_type, 2);
    assert!(matches!(
        open.opt_params[0].param_value,
        ParamValue::Capacities(ref caps) if matches!(caps[0].value, CapabilityValue::RouteRefresh(_))
    ));
    assert!(open.validation_warnings().is_empty());
}
