//! Wire-level tests for RFC 9972 BMP RIB Monitoring Statistics validation.

use super::common::*;
use bgpkit_parser::error::BgpValidationWarning;
use bgpkit_parser::parse_bmp_msg;
use bgpkit_parser::parser::bmp::messages::{
    BmpMessage, BmpMessageBody, BmpMsgType, BmpPeerType, StatsData, StatsReport,
};
use bytes::Bytes;

fn stat_tlv(stat_type: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&stat_type.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn gauge_tlv(stat_type: u16, value: u64) -> Vec<u8> {
    stat_tlv(stat_type, &value.to_be_bytes())
}

fn afi_safi_tlv(stat_type: u16, afi: u16, safi: u8, value: u64) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&afi.to_be_bytes());
    data.push(safi);
    data.extend_from_slice(&value.to_be_bytes());
    stat_tlv(stat_type, &data)
}

fn stats_report_body(counters: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(counters.len() as u32).to_be_bytes());
    for counter in counters {
        body.extend_from_slice(counter);
    }
    body
}

fn parse_stats_report(peer_type: BmpPeerType, counters: &[Vec<u8>]) -> BmpMessage {
    let mut bytes = bmp_v3_message(
        u8::from(BmpMsgType::StatisticsReport),
        u8::from(peer_type),
        &stats_report_body(counters),
    );
    parse_bmp_msg(&mut bytes).expect("Statistics Report parses")
}

fn stats_report(message: &BmpMessage) -> &StatsReport {
    match &message.message_body {
        BmpMessageBody::StatsReport(report) => report,
        other => panic!("expected StatsReport, got {other:?}"),
    }
}

#[test]
fn rfc9972_3_1_1_global_stat_len_must_be_8() {
    let message = parse_stats_report(BmpPeerType::Global, &[gauge_tlv(18, 5)]);
    assert_eq!(
        stats_report(&message).counters[0].stat_data,
        StatsData::Gauge(5)
    );
    assert!(message.validation_warnings().is_empty());

    // Stat Len 4 for the global RoutesInPrePolicyAdjRibIn statistic.
    let message = parse_stats_report(BmpPeerType::Global, &[stat_tlv(18, &5u32.to_be_bytes())]);
    let warnings = message.validation_warnings();
    assert_eq!(
        warnings,
        vec![BgpValidationWarning::BmpStatsInvalidLength {
            stat_type: 18,
            stat_len: 4,
            expected: 8,
        }]
    );
    assert_eq!(warnings[0].code(), "bmp_stats_invalid_length");
}

#[test]
fn rfc9972_3_1_2_global_stat_must_appear_once() {
    let message = parse_stats_report(BmpPeerType::Global, &[gauge_tlv(20, 10), gauge_tlv(20, 20)]);
    assert!(
        message
            .validation_warnings()
            .contains(&BgpValidationWarning::BmpStatsDuplicateGlobal { stat_type: 20 }),
        "missing duplicate finding: {:?}",
        message.validation_warnings()
    );

    // Control: one Stat Type 20 TLV is accepted.
    let message = parse_stats_report(BmpPeerType::Global, &[gauge_tlv(20, 10)]);
    assert!(message.validation_warnings().is_empty());
}

#[test]
fn rfc9972_3_1_3_per_afi_safi_stat_len_must_be_11() {
    // Stat Type 19, Stat Len 11: AFI 1, SAFI 1, Gauge 10.
    let message = parse_stats_report(BmpPeerType::Global, &[afi_safi_tlv(19, 1, 1, 10)]);
    assert_eq!(
        stats_report(&message).counters[0].stat_data,
        StatsData::AfiSafiGauge(1, 1, 10)
    );
    assert!(message.validation_warnings().is_empty());

    // Stat Type 19, Stat Len 8: malformed per-AFI/SAFI statistic length.
    let message = parse_stats_report(BmpPeerType::Global, &[gauge_tlv(19, 10)]);
    assert!(
        message
            .validation_warnings()
            .contains(&BgpValidationWarning::BmpStatsInvalidLength {
                stat_type: 19,
                stat_len: 8,
                expected: 11,
            }),
        "unexpected warnings: {:?}",
        message.validation_warnings()
    );
}

#[test]
fn rfc9972_3_1_4_duplicate_afi_safi_pairs_not_allowed() {
    let message = parse_stats_report(
        BmpPeerType::Global,
        &[afi_safi_tlv(21, 1, 1, 5), afi_safi_tlv(21, 1, 1, 6)],
    );
    assert!(message.validation_warnings().contains(
        &BgpValidationWarning::BmpStatsDuplicateAfiSafi {
            stat_type: 21,
            afi: 1,
            safi: 1,
        }
    ));

    // Control: distinct (AFI, SAFI) pairs are accepted.
    let message = parse_stats_report(
        BmpPeerType::Global,
        &[afi_safi_tlv(21, 1, 1, 5), afi_safi_tlv(21, 2, 1, 6)],
    );
    assert!(message.validation_warnings().is_empty());
}

#[test]
fn rfc9972_3_1_7_peer_type_must_match_statistics_scope() {
    // Loc-RIB Peer Type (3) with a global pre-policy statistic is a scope
    // mismatch.
    let message = parse_stats_report(BmpPeerType::LocalRib, &[gauge_tlv(18, 100)]);
    assert!(message
        .validation_warnings()
        .contains(&BgpValidationWarning::BmpStatsPeerTypeMismatch { stat_type: 18 }));

    // Control: Global Peer Type (0) with Stat Type 18 is accepted.
    let message = parse_stats_report(BmpPeerType::Global, &[gauge_tlv(18, 100)]);
    assert!(message.validation_warnings().is_empty());
}

#[test]
fn rfc9972_5_14_loc_rib_statistics_peer_type() {
    // Loc-RIB-applicable statistic (Type 27) with Peer Type 3 is accepted.
    let message = parse_stats_report(BmpPeerType::LocalRib, &[afi_safi_tlv(27, 1, 1, 7)]);
    assert!(message.validation_warnings().is_empty());

    // Peer Type 3 with a statistic that is not applicable to the Loc-RIB view
    // is flagged.
    let message = parse_stats_report(BmpPeerType::LocalRib, &[afi_safi_tlv(19, 1, 1, 7)]);
    assert!(message
        .validation_warnings()
        .contains(&BgpValidationWarning::BmpStatsPeerTypeMismatch { stat_type: 19 }));

    // RFC 9972 §4 Table 1 also lists Type 27 as a post-policy Adj-RIB-In
    // statistic, so Peer Type 0 (Global) is valid for it and must not be
    // flagged as a Loc-RIB scope mismatch.
    let message = parse_stats_report(BmpPeerType::Global, &[afi_safi_tlv(27, 1, 1, 7)]);
    assert!(message.validation_warnings().is_empty());

    // Type 31 is a global statistic that Table 1 also marks Loc-RIB capable.
    let message = parse_stats_report(BmpPeerType::LocalRib, &[gauge_tlv(31, 7)]);
    assert!(
        message.validation_warnings().is_empty(),
        "unexpected warnings: {:?}",
        message.validation_warnings()
    );

    // Type 29 is global but not Loc-RIB capable.
    let message = parse_stats_report(BmpPeerType::LocalRib, &[gauge_tlv(29, 7)]);
    assert!(message
        .validation_warnings()
        .contains(&BgpValidationWarning::BmpStatsPeerTypeMismatch { stat_type: 29 }));
}

#[test]
fn rfc9972_5_16_discrepancy_is_a_warning_without_disrupting() {
    let first = bmp_v3_message(
        u8::from(BmpMsgType::StatisticsReport),
        u8::from(BmpPeerType::Global),
        &stats_report_body(&[gauge_tlv(18, 100), afi_safi_tlv(19, 1, 1, 50)]),
    );
    // A following message must still parse after the discrepant report.
    let second = bmp_v3_message(
        u8::from(BmpMsgType::StatisticsReport),
        u8::from(BmpPeerType::Global),
        &stats_report_body(&[gauge_tlv(18, 50)]),
    );
    let mut stream = Bytes::from([first.to_vec(), second.to_vec()].concat());

    let report = parse_bmp_msg(&mut stream).expect("Statistics Report parses");
    let warnings = report.validation_warnings();
    assert!(
        warnings.contains(&BgpValidationWarning::BmpStatsCountDiscrepancy {
            global_stat_type: 18,
            global_value: 100,
            per_afi_sum: 50,
        }),
        "unexpected warnings: {warnings:?}"
    );
    assert_eq!(warnings[0].code(), "bmp_stats_count_discrepancy");
    let next = parse_bmp_msg(&mut stream).expect("next BMP message parses");
    assert!(next.validation_warnings().is_empty());

    // Control: matching global and per-AFI/SAFI counts produce no finding.
    let message = parse_stats_report(
        BmpPeerType::Global,
        &[gauge_tlv(18, 50), afi_safi_tlv(19, 1, 1, 50)],
    );
    assert!(message.validation_warnings().is_empty());
}

#[test]
fn rfc9972_5_duplicate_afi_safi_does_not_double_count_discrepancy() {
    // Global 20 = 5 with two identical per-AFI/SAFI 21 entries of 5: the
    // duplicate is flagged once and the sum stays 5 (no spurious discrepancy).
    let message = parse_stats_report(
        BmpPeerType::Global,
        &[
            gauge_tlv(20, 5),
            afi_safi_tlv(21, 1, 1, 5),
            afi_safi_tlv(21, 1, 1, 5),
        ],
    );
    let warnings = message.validation_warnings();
    assert!(
        warnings.contains(&BgpValidationWarning::BmpStatsDuplicateAfiSafi {
            stat_type: 21,
            afi: 1,
            safi: 1,
        })
    );
    assert!(
        !warnings
            .iter()
            .any(|w| matches!(w, BgpValidationWarning::BmpStatsCountDiscrepancy { .. })),
        "unexpected discrepancy warning: {warnings:?}"
    );
}

#[test]
fn rfc9972_5_loc_rib_allows_types_8_and_10() {
    // RFC 9069 §5.6 Loc-RIB statistics: types 8 and 10 are relevant.
    let message = parse_stats_report(
        BmpPeerType::LocalRib,
        &[gauge_tlv(8, 5), afi_safi_tlv(10, 1, 1, 5)],
    );
    assert!(
        !message
            .validation_warnings()
            .iter()
            .any(|w| matches!(w, BgpValidationWarning::BmpStatsPeerTypeMismatch { .. })),
        "unexpected warnings: {:?}",
        message.validation_warnings()
    );
}

#[test]
fn rfc9972_3_1_stat_type_7_is_a_64bit_gauge() {
    // Stat Type 7 (Number of routes in Adj-RIBs-In) is a 64-bit Gauge.
    let message = parse_stats_report(BmpPeerType::Global, &[gauge_tlv(7, 1000)]);
    assert!(
        message.validation_warnings().is_empty(),
        "unexpected warnings: {:?}",
        message.validation_warnings()
    );
    // A 4-octet Stat Type 7 is the invalid length.
    let message = parse_stats_report(BmpPeerType::Global, &[stat_tlv(7, &[0, 0, 0, 1])]);
    assert!(message
        .validation_warnings()
        .contains(&BgpValidationWarning::BmpStatsInvalidLength {
            stat_type: 7,
            stat_len: 4,
            expected: 8,
        }));
}
