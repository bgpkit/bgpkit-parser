//! Wire-level tests for RFC 7854 BGP Monitoring Protocol message validation.

use bgpkit_parser::error::BgpValidationWarning;
use bgpkit_parser::models::AsnLength;
use bgpkit_parser::parser::bmp::messages::{
    parse_initiation_message, parse_route_mirroring, parse_stats_report, parse_termination_message,
};
use bytes::{BufMut, Bytes, BytesMut};

fn tlv(info_type: u16, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&info_type.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    out
}

#[test]
fn rfc7854_4_3_11_initiation_requires_sysdescr_and_sysname() {
    let body = tlv(0, b"abc"); // String TLV only
    let mut data = Bytes::from(body);
    let message = parse_initiation_message(&mut data).unwrap();
    assert_eq!(
        message.validation_warnings(),
        vec![
            BgpValidationWarning::BmpMissingRequiredTlv {
                message: "initiation",
                tlv_type: 1
            },
            BgpValidationWarning::BmpMissingRequiredTlv {
                message: "initiation",
                tlv_type: 2
            }
        ]
    );

    // Control: sysDescr + sysName TLVs are accepted cleanly.
    let mut body = tlv(1, b"router");
    body.extend_from_slice(&tlv(2, b"rtr1"));
    let mut data = Bytes::from(body);
    let message = parse_initiation_message(&mut data).unwrap();
    assert!(message.validation_warnings().is_empty());
}

#[test]
fn rfc7854_4_5_18_termination_requires_reason_tlv() {
    let body = tlv(0, b"abc"); // String TLV only, no Reason
    let mut data = Bytes::from(body);
    let message = parse_termination_message(&mut data).unwrap();
    assert_eq!(
        message.validation_warnings(),
        vec![BgpValidationWarning::BmpMissingRequiredTlv {
            message: "termination",
            tlv_type: 1
        }]
    );

    // Control: a String TLV plus the required Reason TLV is clean.
    let mut body = tlv(0, b"abc");
    body.extend_from_slice(&tlv(1, &[0, 1]));
    let mut data = Bytes::from(body);
    let message = parse_termination_message(&mut data).unwrap();
    assert!(message.validation_warnings().is_empty());
}

#[test]
fn rfc7854_4_7_19_route_mirroring_without_tlvs_is_flagged() {
    let mut data = Bytes::new();
    let message = parse_route_mirroring(&mut data, &AsnLength::Bits32, None).unwrap();
    assert!(message.tlvs.is_empty());
    assert_eq!(
        message.validation_warnings(),
        vec![BgpValidationWarning::BmpRouteMirroringNoTlvs]
    );

    // Control: an Information TLV alone satisfies the at-least-one-TLV SHOULD.
    let mut data = Bytes::from(tlv(1, &[0, 1]));
    let message = parse_route_mirroring(&mut data, &AsnLength::Bits32, None).unwrap();
    assert!(!message
        .validation_warnings()
        .contains(&BgpValidationWarning::BmpRouteMirroringNoTlvs));
}

#[test]
fn rfc7854_4_7_21_errored_pdu_requires_bgp_message_tlv() {
    // Information TLV (Errored PDU = 0) without a BGP Message TLV.
    let mut data = Bytes::from(tlv(1, &[0, 0]));
    let message = parse_route_mirroring(&mut data, &AsnLength::Bits32, None).unwrap();
    assert_eq!(
        message.validation_warnings(),
        vec![BgpValidationWarning::BmpRouteMirroringErroredPduWithoutBgpMessage]
    );

    // Control: Errored PDU followed by a BGP Message TLV (KEEPALIVE).
    let mut keepalive = vec![0xff; 16];
    keepalive.extend_from_slice(&19u16.to_be_bytes());
    keepalive.push(4);
    let mut body = tlv(1, &[0, 0]);
    body.extend_from_slice(&tlv(0, &keepalive));
    let mut data = Bytes::from(body);
    let message = parse_route_mirroring(&mut data, &AsnLength::Bits32, None).unwrap();
    assert!(message.validation_warnings().is_empty());
}

#[test]
fn rfc7854_4_8_23_stats_report_requires_at_least_one_statistic() {
    let mut data = BytesMut::new();
    data.put_u32(0); // Stats Count
    let mut data = data.freeze();
    let report = parse_stats_report(&mut data).unwrap();
    assert_eq!(
        report.validation_warnings(),
        vec![BgpValidationWarning::BmpStatsReportEmpty]
    );

    // Control: one counter is clean.
    let mut data = BytesMut::new();
    data.put_u32(1);
    data.put_u16(0);
    data.put_u16(4);
    data.put_u32(1234);
    let mut data = data.freeze();
    let report = parse_stats_report(&mut data).unwrap();
    assert!(report.validation_warnings().is_empty());
}
