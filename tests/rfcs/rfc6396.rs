//! Wire-level tests for RFC 6396 MRT encoding and decoding rules.

use super::common::*;
use bgpkit_parser::error::{BgpValidationWarning, EncodingError};
use bgpkit_parser::models::*;
use bgpkit_parser::parser::mrt::parse_table_dump_v2_message;
use bgpkit_parser::{record_validation_warnings, BgpkitParser};
use bytes::Bytes;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

fn next_hop_attr() -> Vec<u8> {
    vec![0x40, 0x03, 0x04, 192, 0, 2, 254]
}

#[test]
fn rfc6396_4_2_6_table_dump_encode_rejects_four_octet_peer_asn() {
    let message = TableDumpMessage {
        view_number: 0,
        sequence_number: 1,
        prefix: NetworkPrefix::from_str("203.0.113.0/24").unwrap(),
        status: 1,
        originated_time: 1,
        peer_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        peer_asn: Asn::new_32bit(400644),
        attributes: Attributes::default(),
    };
    assert_eq!(
        message.encode().unwrap_err(),
        EncodingError::ValueTooLarge {
            field: "TABLE_DUMP peer AS number",
            actual: 400644,
            max: 65535,
        }
    );

    // Control: a 2-octet peer AS encodes and round-trips.
    let message = TableDumpMessage {
        peer_asn: Asn::new_16bit(64496),
        ..message
    };
    let encoded = message.encode().expect("2-octet peer AS encodes");
    let parsed = bgpkit_parser::parser::mrt::parse_table_dump_message(1, encoded)
        .expect("TABLE_DUMP parses");
    assert_eq!(parsed.peer_asn, Asn::new_16bit(64496));
}

#[test]
fn rfc6396_4_3_1_10_peer_index_table_view_name_must_be_utf8() {
    let mut body = Vec::new();
    body.extend_from_slice(&[192, 0, 2, 1]); // Collector BGP ID
    body.extend_from_slice(&2u16.to_be_bytes()); // View Name Length
    body.extend_from_slice(&[0xc3, 0x28]); // invalid UTF-8
    body.extend_from_slice(&0u16.to_be_bytes()); // Peer Count

    let error = parse_table_dump_v2_message(1, Bytes::from(body.clone())).unwrap_err();
    assert!(
        error.to_string().contains("UTF-8"),
        "unexpected error: {error}"
    );

    // Control: a valid UTF-8 view name parses.
    let mut valid = Vec::new();
    valid.extend_from_slice(&[192, 0, 2, 1]);
    valid.extend_from_slice(&4u16.to_be_bytes());
    valid.extend_from_slice(b"view");
    valid.extend_from_slice(&0u16.to_be_bytes());
    let parsed = parse_table_dump_v2_message(1, Bytes::from(valid)).unwrap();
    match parsed {
        TableDumpV2Message::PeerIndexTable(table) => assert_eq!(table.view_name, "view"),
        other => panic!("expected PeerIndexTable, got {other:?}"),
    }
}

#[test]
fn rfc6396_4_4_2_14_bgp4mp_carries_one_bgp_message() {
    let mut attrs = origin_as_path_attrs();
    attrs.extend_from_slice(&next_hop_attr());
    let first = update_message_wire(&[], &attrs, &[24, 203, 0, 113]);
    let second = update_message_wire(&[], &attrs, &[24, 198, 51, 100]);
    let mut concatenated = first.clone();
    concatenated.extend_from_slice(&second);

    let wire = bgp4mp_message_wire(&concatenated);
    let record = BgpkitParser::from_reader(Cursor::new(wire))
        .into_record_iter()
        .next()
        .expect("record parses");
    let warnings = record_validation_warnings(&record);
    let declared = first.len() - 19;
    let actual = concatenated.len() - 19;
    assert!(
        warnings.contains(&BgpValidationWarning::MessageHeaderLengthMismatch { declared, actual }),
        "missing MessageHeaderLengthMismatch: {warnings:?}"
    );

    // Control: one BGP message in the envelope has no mismatch finding.
    let wire = bgp4mp_message_wire(&first);
    let record = BgpkitParser::from_reader(Cursor::new(wire))
        .into_record_iter()
        .next()
        .expect("record parses");
    assert!(!record_validation_warnings(&record)
        .iter()
        .any(|w| matches!(w, BgpValidationWarning::MessageHeaderLengthMismatch { .. })));
}
