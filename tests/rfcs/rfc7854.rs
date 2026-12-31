//! Wire-level tests for RFC 7854 BGP Monitoring Protocol message validation.

use super::common::*;
use bgpkit_parser::error::BgpValidationWarning;
use bgpkit_parser::models::AsnLength;
use bgpkit_parser::parse_bmp_msg;
use bgpkit_parser::parser::bmp::messages::{BmpMessage, BmpMessageBody, BmpMsgType};
use bytes::{BufMut, Bytes, BytesMut};

fn tlv(info_type: u16, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&info_type.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    out
}

/// A BMP version 3 frame for message types without a Per-Peer Header
/// (Initiation, Termination, Route Mirroring).
fn raw_bmp_frame(msg_type: BmpMsgType, body: &[u8]) -> Bytes {
    let length = 6 + body.len();
    let mut wire = vec![3u8];
    wire.extend_from_slice(&(length as u32).to_be_bytes());
    wire.push(u8::from(msg_type));
    wire.extend_from_slice(body);
    bytes::Bytes::from(wire)
}

/// Wrap a BMP message body in a version 3 Global Instance frame and parse it
/// through the public `parse_bmp_msg` entry point (types with a Per-Peer
/// Header, or the raw frame for types without one).
fn parse_bmp_frame(msg_type: BmpMsgType, body: &[u8]) -> BmpMessage {
    let mut bytes = match msg_type {
        BmpMsgType::StatisticsReport | BmpMsgType::RouteMirroringMessage => {
            bmp_v3_message(u8::from(msg_type), 0, body)
        }
        _ => raw_bmp_frame(msg_type, body),
    };
    parse_bmp_msg(&mut bytes).expect("BMP message parses")
}

fn initiation(body: &[u8]) -> BmpMessage {
    parse_bmp_frame(BmpMsgType::InitiationMessage, body)
}

fn termination(body: &[u8]) -> BmpMessage {
    parse_bmp_frame(BmpMsgType::TerminationMessage, body)
}

fn route_mirroring(body: &[u8]) -> BgpValidationWarning {
    let message = parse_bmp_frame(BmpMsgType::RouteMirroringMessage, body);
    let BmpMessageBody::RouteMirroring(mirroring) = message.message_body else {
        panic!("expected RouteMirroring body");
    };
    assert!(!mirroring.tlvs.is_empty() || body.is_empty());
    mirroring
        .validation_warnings()
        .into_iter()
        .next()
        .expect("expected a route mirroring warning")
}

#[test]
fn rfc7854_4_3_11_initiation_requires_sysdescr_and_sysname() {
    let body = tlv(0, b"abc"); // String TLV only
    let message = initiation(&body);
    let BmpMessageBody::InitiationMessage(message) = message.message_body else {
        panic!("expected InitiationMessage body");
    };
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
    let message = initiation(&body);
    let BmpMessageBody::InitiationMessage(message) = message.message_body else {
        panic!("expected InitiationMessage body");
    };
    assert!(message.validation_warnings().is_empty());
}

#[test]
fn rfc7854_4_5_18_termination_requires_reason_tlv() {
    let body = tlv(0, b"abc"); // String TLV only, no Reason
    let message = termination(&body);
    let BmpMessageBody::TerminationMessage(message) = message.message_body else {
        panic!("expected TerminationMessage body");
    };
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
    let message = termination(&body);
    let BmpMessageBody::TerminationMessage(message) = message.message_body else {
        panic!("expected TerminationMessage body");
    };
    assert!(message.validation_warnings().is_empty());
}

#[test]
fn rfc7854_4_7_19_route_mirroring_without_tlvs_is_flagged() {
    let warning = route_mirroring(&[]);
    assert_eq!(warning, BgpValidationWarning::BmpRouteMirroringNoTlvs);

    // Control: an Information TLV alone satisfies the at-least-one-TLV SHOULD.
    let body = tlv(1, &[0, 0]);
    let message = parse_bmp_frame(BmpMsgType::RouteMirroringMessage, &body);
    let BmpMessageBody::RouteMirroring(mirroring) = message.message_body else {
        panic!("expected RouteMirroring body");
    };
    assert!(!mirroring
        .validation_warnings()
        .contains(&BgpValidationWarning::BmpRouteMirroringNoTlvs));
}

#[test]
fn rfc7854_4_7_21_errored_pdu_requires_bgp_message_tlv() {
    // Information TLV (Errored PDU = 0) without a BGP Message TLV.
    let body = tlv(1, &[0, 0]);
    assert_eq!(
        route_mirroring(&body),
        BgpValidationWarning::BmpRouteMirroringErroredPduWithoutBgpMessage
    );

    // Control: Errored PDU followed by a BGP Message TLV (KEEPALIVE).
    let mut keepalive = vec![0xff; 16];
    keepalive.extend_from_slice(&19u16.to_be_bytes());
    keepalive.push(4);
    let mut body = tlv(1, &[0, 0]);
    body.extend_from_slice(&tlv(0, &keepalive));
    let message = parse_bmp_frame(BmpMsgType::RouteMirroringMessage, &body);
    let BmpMessageBody::RouteMirroring(mirroring) = message.message_body else {
        panic!("expected RouteMirroring body");
    };
    assert!(mirroring.validation_warnings().is_empty());
}

#[test]
fn rfc7854_4_8_23_stats_report_requires_at_least_one_statistic() {
    let mut data = BytesMut::new();
    data.put_u32(0); // Stats Count
    let message = parse_bmp_frame(BmpMsgType::StatisticsReport, &data.freeze());
    let BmpMessageBody::StatsReport(report) = message.message_body else {
        panic!("expected StatsReport body");
    };
    assert_eq!(
        report.validation_warnings(),
        vec![BgpValidationWarning::BmpStatsReportEmpty]
    );

    // Control: one global counter is clean.
    let mut data = BytesMut::new();
    data.put_u32(1);
    data.put_u16(18); // RoutesInPrePolicyAdjRibIn (64-bit gauge)
    data.put_u16(8);
    data.put_u64(1234);
    let message = parse_bmp_frame(BmpMsgType::StatisticsReport, &data.freeze());
    let BmpMessageBody::StatsReport(report) = message.message_body else {
        panic!("expected StatsReport body");
    };
    assert!(report.validation_warnings().is_empty());
    let _ = AsnLength::Bits32;
}
