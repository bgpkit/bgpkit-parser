use crate::parser::bmp::error::ParserBmpError;
use crate::parser::ReadUtils;
use bytes::{Buf, Bytes};
use num_enum::{FromPrimitive, IntoPrimitive};

#[derive(Debug, PartialEq, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct StatsReport {
    pub stats_count: u32,
    pub counters: Vec<StatCounter>,
}

impl StatsReport {
    /// RFC 7854 §4.8 and RFC 9972 validation findings that do not need the
    /// Per-Peer Header context (empty report, statistic lengths, duplicate
    /// statistics, and count discrepancies).
    pub fn validation_warnings(&self) -> Vec<crate::error::BgpValidationWarning> {
        self.validation_warnings_with_peer_type(None)
    }

    /// RFC 7854 §4.8 and RFC 9972 validation findings, including the Per-Peer
    /// Header Peer Type scope checks when `peer_type` is supplied (RFC 9972
    /// §3.1, §5).
    pub fn validation_warnings_with_peer_type(
        &self,
        peer_type: Option<crate::parser::bmp::messages::BmpPeerType>,
    ) -> Vec<crate::error::BgpValidationWarning> {
        use crate::error::BgpValidationWarning as W;
        let mut warnings = Vec::new();
        if self.stats_count == 0 {
            warnings.push(W::BmpStatsReportEmpty);
        }

        let mut seen_global: Vec<StatType> = Vec::new();
        let mut seen_afi_safi: Vec<(StatType, u16, u8)> = Vec::new();
        let mut global_gauges: Vec<(StatType, u64)> = Vec::new();
        let mut per_afi_sums: Vec<(StatType, Option<u64>)> = Vec::new();

        for counter in &self.counters {
            let stat_type = counter.stat_type;
            let code = u16::from(stat_type);
            if stat_type.is_per_afi_safi() {
                if counter.stat_len != 11 {
                    warnings.push(W::BmpStatsInvalidLength {
                        stat_type: code,
                        stat_len: counter.stat_len,
                        expected: 11,
                    });
                }
                let (afi, safi, value) = match counter.stat_data {
                    StatsData::AfiSafiGauge(afi, safi, value) => {
                        (Some(afi), Some(safi), Some(value))
                    }
                    _ => (None, None, None),
                };
                if peer_type == Some(crate::parser::bmp::messages::BmpPeerType::LocalRib)
                    && !stat_type.is_loc_rib_capable()
                {
                    warnings.push(W::BmpStatsPeerTypeMismatch { stat_type: code });
                }
                if let (Some(afi), Some(safi)) = (afi, safi) {
                    if seen_afi_safi.contains(&(stat_type, afi, safi)) {
                        warnings.push(W::BmpStatsDuplicateAfiSafi {
                            stat_type: code,
                            afi,
                            safi,
                        });
                    } else {
                        seen_afi_safi.push((stat_type, afi, safi));
                        if let Some(value) = value {
                            match per_afi_sums.iter_mut().find(|(ty, _)| *ty == stat_type) {
                                Some((_, sum)) => {
                                    *sum = sum.and_then(|current| current.checked_add(value));
                                }
                                None => per_afi_sums.push((stat_type, Some(value))),
                            }
                        }
                    }
                }
            } else if stat_type.is_global() {
                // RFC 7854 counter types 0-7 and 11-13 carry a 4-octet value;
                // the gauge statistics and RFC 9972 globals carry 8 octets.
                let expected_len = match stat_type {
                    StatType::PrefixesRejectedByInboundPolicy
                    | StatType::DuplicatePrefixAdvertisements
                    | StatType::DuplicateWithdrawnPrefixes
                    | StatType::UpdatesInvalidatedDueToClusterListLoop
                    | StatType::UpdatesInvalidatedDueToASPathLoop
                    | StatType::UpdatesInvalidatedDueToOriginatorId
                    | StatType::UpdatesInvalidatedDueToASConfedLoop
                    | StatType::UpdatesSubjectedToTreatAsWithdraw
                    | StatType::PrefixesSubjectedToTreatAsWithdraw
                    | StatType::DuplicateUpdateMessagesReceived => 4u16,
                    _ => 8u16,
                };
                if counter.stat_len != expected_len {
                    warnings.push(W::BmpStatsInvalidLength {
                        stat_type: code,
                        stat_len: counter.stat_len,
                        expected: expected_len,
                    });
                }
                if seen_global.contains(&stat_type) {
                    warnings.push(W::BmpStatsDuplicateGlobal { stat_type: code });
                } else {
                    seen_global.push(stat_type);
                }
                if peer_type == Some(crate::parser::bmp::messages::BmpPeerType::LocalRib)
                    && !stat_type.is_loc_rib_capable()
                {
                    // Type 31 is a global statistic that RFC 9972 §5 also permits
                    // for the Loc-RIB view.
                    warnings.push(W::BmpStatsPeerTypeMismatch { stat_type: code });
                }
                if let StatsData::Gauge(value) = counter.stat_data {
                    if !global_gauges.iter().any(|(ty, _)| *ty == stat_type) {
                        global_gauges.push((stat_type, value));
                    }
                }
            }
        }

        // RFC 9972 §5: discrepancies between a global statistic and the sum of
        // its per-AFI/SAFI counts SHOULD be logged as warnings without
        // disrupting the message.
        for (global_type, global_value) in &global_gauges {
            let Some(per_afi_type) = global_type.per_afi_safi_counterpart() else {
                continue;
            };
            let Some((_, sum)) = per_afi_sums.iter().find(|(ty, _)| *ty == per_afi_type) else {
                continue;
            };
            if sum != &Some(*global_value) {
                warnings.push(W::BmpStatsCountDiscrepancy {
                    global_stat_type: u16::from(*global_type),
                    global_value: *global_value,
                    per_afi_sum: sum.unwrap_or(u64::MAX),
                });
            }
        }

        warnings
    }
}

/// Statistics Report global/per-AFI-SAFI classification and pairings from
/// RFC 9972 §3.1 and §5.
impl StatType {
    /// Statistics defined by RFC 9972 as per-AFI/SAFI statistics (structured
    /// 11-octet value: 2-octet AFI, 1-octet SAFI, 64-bit Gauge).
    pub const fn is_per_afi_safi(&self) -> bool {
        matches!(
            self,
            // RFC 7854 / RFC 8671 per-AFI/SAFI types.
            StatType::RoutesInPerAfiSafiAdjRibIn
                | StatType::RoutesInPerAfiSafiLocRib
                | StatType::RoutesInPerAfiSafiPrePolicyAdjRibOut
                | StatType::RoutesInPerAfiSafiPostPolicyAdjRibOut
                | StatType::RoutesInPerAfiSafiPrePolicyAdjRibIn
                | StatType::RoutesInPerAfiSafiPostPolicyAdjRibIn
                | StatType::RoutesInPerAfiSafiPrePolicyAdjRibInRejectedByPolicy
                | StatType::RoutesInPerAfiSafiPostPolicyAdjRibInAcceptedByPolicy
                | StatType::RoutesInPerAfiSafiPostPolicyAdjRibInOrLocRibSuppressed
                | StatType::RoutesInPerAfiSafiPostPolicyAdjRibInOrLocRibStaleByGracefulRestart
                | StatType::RoutesInPerAfiSafiPostPolicyAdjRibInOrLocRibStaleByLongLivedGracefulRestart
                | StatType::RoutesInPerAfiSafiPostPolicyAdjRibInLeftBeforeThreshold
                | StatType::RoutesInPerAfiSafiPostPolicyAdjRibInOrLocRibLeftBeforeLicenseThreshold
                | StatType::RoutesInPerAfiSafiPrePolicyAdjRibInRejectedDueToMaxAsPathLength
                | StatType::RoutesInPerAfiSafiPostPolicyAdjRibInInvalidatedByRoa
                | StatType::RoutesInPerAfiSafiPostPolicyAdjRibInValidatedByRoa
                | StatType::RoutesInPerAfiSafiPostPolicyAdjRibInRpkiStateNotFound
                | StatType::RoutesInPerAfiSafiPrePolicyAdjRibOutRejectedByPolicy
                | StatType::RoutesInPerAfiSafiPrePolicyAdjRibOutFilteredDueToMaxAsPathLength
                | StatType::RoutesInPerAfiSafiPostPolicyAdjRibOutInvalidatedByRoa
                | StatType::RoutesInPerAfiSafiPostPolicyAdjRibOutValidatedByRoa
                | StatType::RoutesInPerAfiSafiPostPolicyAdjRibOutRpkiStateNotFound
        )
    }

    /// Statistics defined by RFC 9972 as global statistics (single 64-bit
    /// Gauge, Stat Len 8).
    pub const fn is_global(&self) -> bool {
        matches!(
            self,
            // RFC 7854 / RFC 8671 global types.
            StatType::PrefixesRejectedByInboundPolicy
                | StatType::DuplicatePrefixAdvertisements
                | StatType::DuplicateWithdrawnPrefixes
                | StatType::UpdatesInvalidatedDueToClusterListLoop
                | StatType::UpdatesInvalidatedDueToASPathLoop
                | StatType::UpdatesInvalidatedDueToOriginatorId
                | StatType::UpdatesInvalidatedDueToASConfedLoop
                | StatType::RoutesInAdjRibsIn
                | StatType::RoutesInLocRib
                | StatType::UpdatesSubjectedToTreatAsWithdraw
                | StatType::PrefixesSubjectedToTreatAsWithdraw
                | StatType::DuplicateUpdateMessagesReceived
                | StatType::RoutesInPrePolicyAdjRibOut
                | StatType::RoutesInPostPolicyAdjRibOut
                | StatType::RoutesInPrePolicyAdjRibIn
                | StatType::RoutesInPostPolicyAdjRibIn
                | StatType::RoutesInPostPolicyAdjRibInLeftBeforeThreshold
                | StatType::RoutesInPostPolicyAdjRibInOrLocRibLeftBeforeLicenseThreshold
                | StatType::RoutesInPrePolicyAdjRibInRejectedDueToMaxAsPathLength
                | StatType::RoutesInPrePolicyAdjRibOutFilteredDueToMaxAsPathLength
        )
    }

    /// Statistics that RFC 9972 §5 allows for the Loc-RIB view (Types 26, 27,
    /// 28, 31, 32); a Loc-RIB Statistics Report must only carry these.
    pub const fn is_loc_rib_capable(&self) -> bool {
        matches!(
            self,
            // RFC 9069 §5.6 Loc-RIB statistics.
            StatType::RoutesInLocRib
                | StatType::RoutesInPerAfiSafiLocRib
                | StatType::RoutesInPerAfiSafiPostPolicyAdjRibInOrLocRibSuppressed
                | StatType::RoutesInPerAfiSafiPostPolicyAdjRibInOrLocRibStaleByGracefulRestart
                | StatType::RoutesInPerAfiSafiPostPolicyAdjRibInOrLocRibStaleByLongLivedGracefulRestart
                | StatType::RoutesInPostPolicyAdjRibInOrLocRibLeftBeforeLicenseThreshold
                | StatType::RoutesInPerAfiSafiPostPolicyAdjRibInOrLocRibLeftBeforeLicenseThreshold
        )
    }

    /// The per-AFI/SAFI statistic paired with a global statistic for the
    /// RFC 9972 §5 consistency check (sum of per-AFI/SAFI counts vs the global
    /// count), when such a counterpart exists.
    pub const fn per_afi_safi_counterpart(&self) -> Option<StatType> {
        match self {
            StatType::RoutesInPrePolicyAdjRibIn => {
                Some(StatType::RoutesInPerAfiSafiPrePolicyAdjRibIn)
            }
            StatType::RoutesInPostPolicyAdjRibIn => {
                Some(StatType::RoutesInPerAfiSafiPostPolicyAdjRibIn)
            }
            StatType::RoutesInPostPolicyAdjRibInLeftBeforeThreshold => {
                Some(StatType::RoutesInPerAfiSafiPostPolicyAdjRibInLeftBeforeThreshold)
            }
            StatType::RoutesInPostPolicyAdjRibInOrLocRibLeftBeforeLicenseThreshold => Some(
                StatType::RoutesInPerAfiSafiPostPolicyAdjRibInOrLocRibLeftBeforeLicenseThreshold,
            ),
            StatType::RoutesInPrePolicyAdjRibInRejectedDueToMaxAsPathLength => {
                Some(StatType::RoutesInPerAfiSafiPrePolicyAdjRibInRejectedDueToMaxAsPathLength)
            }
            StatType::RoutesInPrePolicyAdjRibOutFilteredDueToMaxAsPathLength => {
                Some(StatType::RoutesInPerAfiSafiPrePolicyAdjRibOutFilteredDueToMaxAsPathLength)
            }
            _ => None,
        }
    }
}

/// Statistics count values
#[derive(Debug, PartialEq, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct StatCounter {
    pub stat_type: StatType,
    pub stat_len: u16,
    pub stat_data: StatsData,
}

#[derive(Debug, PartialEq, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum StatsData {
    Counter(u32),
    Gauge(u64),
    AfiSafiGauge(u16, u8, u64),
    Unknown(Vec<u8>),
}

/// Stats counter types enum
///
/// Types of BMP statistics are listed here: <https://www.iana.org/assignments/bmp-parameters/bmp-parameters.xhtml#statistics-types>
#[derive(Debug, FromPrimitive, IntoPrimitive, PartialEq, Clone, Copy)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[repr(u16)]
pub enum StatType {
    PrefixesRejectedByInboundPolicy = 0,
    DuplicatePrefixAdvertisements = 1,
    DuplicateWithdrawnPrefixes = 2,
    UpdatesInvalidatedDueToClusterListLoop = 3,
    UpdatesInvalidatedDueToASPathLoop = 4,
    UpdatesInvalidatedDueToOriginatorId = 5,
    UpdatesInvalidatedDueToASConfedLoop = 6,
    RoutesInAdjRibsIn = 7,
    RoutesInLocRib = 8,
    RoutesInPerAfiSafiAdjRibIn = 9,
    RoutesInPerAfiSafiLocRib = 10,
    UpdatesSubjectedToTreatAsWithdraw = 11,
    PrefixesSubjectedToTreatAsWithdraw = 12,
    DuplicateUpdateMessagesReceived = 13,
    RoutesInPrePolicyAdjRibOut = 14,
    RoutesInPostPolicyAdjRibOut = 15,
    RoutesInPerAfiSafiPrePolicyAdjRibOut = 16,
    RoutesInPerAfiSafiPostPolicyAdjRibOut = 17,
    RoutesInPrePolicyAdjRibIn = 18,
    RoutesInPerAfiSafiPrePolicyAdjRibIn = 19,
    RoutesInPostPolicyAdjRibIn = 20,
    RoutesInPerAfiSafiPostPolicyAdjRibIn = 21,
    RoutesInPerAfiSafiPrePolicyAdjRibInRejectedByPolicy = 22,
    RoutesInPerAfiSafiPostPolicyAdjRibInAcceptedByPolicy = 23,
    RoutesInPerAfiSafiPostPolicyAdjRibInOrLocRibSuppressed = 26,
    RoutesInPerAfiSafiPostPolicyAdjRibInOrLocRibStaleByGracefulRestart = 27,
    RoutesInPerAfiSafiPostPolicyAdjRibInOrLocRibStaleByLongLivedGracefulRestart = 28,
    RoutesInPostPolicyAdjRibInLeftBeforeThreshold = 29,
    RoutesInPerAfiSafiPostPolicyAdjRibInLeftBeforeThreshold = 30,
    RoutesInPostPolicyAdjRibInOrLocRibLeftBeforeLicenseThreshold = 31,
    RoutesInPerAfiSafiPostPolicyAdjRibInOrLocRibLeftBeforeLicenseThreshold = 32,
    RoutesInPrePolicyAdjRibInRejectedDueToMaxAsPathLength = 33,
    RoutesInPerAfiSafiPrePolicyAdjRibInRejectedDueToMaxAsPathLength = 34,
    RoutesInPerAfiSafiPostPolicyAdjRibInInvalidatedByRoa = 35,
    RoutesInPerAfiSafiPostPolicyAdjRibInValidatedByRoa = 36,
    RoutesInPerAfiSafiPostPolicyAdjRibInRpkiStateNotFound = 37,
    RoutesInPerAfiSafiPrePolicyAdjRibOutRejectedByPolicy = 38,
    RoutesInPrePolicyAdjRibOutFilteredDueToMaxAsPathLength = 39,
    RoutesInPerAfiSafiPrePolicyAdjRibOutFilteredDueToMaxAsPathLength = 40,
    RoutesInPerAfiSafiPostPolicyAdjRibOutInvalidatedByRoa = 41,
    RoutesInPerAfiSafiPostPolicyAdjRibOutValidatedByRoa = 42,
    RoutesInPerAfiSafiPostPolicyAdjRibOutRpkiStateNotFound = 43,
    #[num_enum(catch_all)]
    Other(u16) = 65535,
}

pub fn parse_stats_report(data: &mut Bytes) -> Result<StatsReport, ParserBmpError> {
    let stats_count = data.read_u32()?;
    let mut counters = vec![];
    for _ in 0..stats_count {
        let stat_type = StatType::from(data.read_u16()?);
        let stat_len = data.read_u16()?;
        data.has_n_remaining(stat_len as usize)?;
        let stat_data = match stat_len {
            4 => StatsData::Counter(data.read_u32()?),
            8 => StatsData::Gauge(data.read_u64()?),
            11 => {
                let afi = data.read_u16()?;
                let safi = data.read_u8()?;
                let value = data.read_u64()?;
                StatsData::AfiSafiGauge(afi, safi, value)
            }
            _ => {
                let mut unknown = vec![0; stat_len as usize];
                data.copy_to_slice(&mut unknown);
                StatsData::Unknown(unknown)
            }
        };
        counters.push(StatCounter {
            stat_type,
            stat_len,
            stat_data,
        })
    }

    Ok(StatsReport {
        stats_count,
        counters,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::{BufMut, BytesMut};

    #[test]
    fn test_parse_stats_report_counter() {
        let mut data = BytesMut::new();
        data.put_u32(1);
        data.put_u16(0);
        data.put_u16(4);
        data.put_u32(1234);

        let result = parse_stats_report(&mut data.freeze());
        match result {
            Ok(report) => {
                assert_eq!(report.stats_count, 1);
                assert_eq!(
                    report.counters[0].stat_type,
                    StatType::PrefixesRejectedByInboundPolicy
                );
                assert_eq!(report.counters[0].stat_len, 4);
                match report.counters[0].stat_data {
                    StatsData::Counter(value) => assert_eq!(value, 1234),
                    _ => panic!("Unexpected StatsData!"),
                }
            }
            Err(_) => panic!("Error parsing stats!"),
        }
    }

    #[test]
    fn test_parse_stats_report_gauge() {
        let mut data = BytesMut::new();
        data.put_u32(1);
        data.put_u16(0);
        data.put_u16(8);
        data.put_u64(1234);

        let result = parse_stats_report(&mut data.freeze());
        match result {
            Ok(report) => {
                assert_eq!(report.stats_count, 1);
                assert_eq!(
                    report.counters[0].stat_type,
                    StatType::PrefixesRejectedByInboundPolicy
                );
                assert_eq!(report.counters[0].stat_len, 8);
                match report.counters[0].stat_data {
                    StatsData::Gauge(value) => assert_eq!(value, 1234),
                    _ => panic!("Unexpected StatsData!"),
                }
            }
            Err(_) => panic!("Error parsing stats!"),
        }
    }

    #[test]
    fn test_parse_stats_report_afi_safi_gauge() {
        let mut data = BytesMut::new();
        data.put_u32(1);
        data.put_u16(9);
        data.put_u16(11);
        data.put_u16(1);
        data.put_u8(2);
        data.put_u64(1234);

        let result = parse_stats_report(&mut data.freeze());
        match result {
            Ok(report) => {
                assert_eq!(report.stats_count, 1);
                assert_eq!(
                    report.counters[0].stat_type,
                    StatType::RoutesInPerAfiSafiAdjRibIn
                );
                assert_eq!(report.counters[0].stat_len, 11);
                match report.counters[0].stat_data {
                    StatsData::AfiSafiGauge(afi, safi, value) => {
                        assert_eq!(afi, 1);
                        assert_eq!(safi, 2);
                        assert_eq!(value, 1234)
                    }
                    _ => panic!("Unexpected StatsData!"),
                }
            }
            Err(_) => panic!("Error parsing stats!"),
        }
    }

    #[test]
    fn test_parse_stats_report_unknown() {
        let mut data = BytesMut::new();
        data.put_u32(1);
        data.put_u16(100);
        data.put_u16(1);
        data.put_u8(3);

        let result = parse_stats_report(&mut data.freeze());
        match result {
            Ok(report) => {
                assert_eq!(report.stats_count, 1);
                assert_eq!(report.counters[0].stat_type, StatType::Other(100));
                assert_eq!(report.counters[0].stat_len, 1);
                match &report.counters[0].stat_data {
                    StatsData::Unknown(data_vec) => {
                        assert_eq!(data_vec.len(), 1);
                        assert_eq!(data_vec[0], 3);
                    }
                    _ => panic!("Unexpected StatsData!"),
                }
            }
            Err(_) => panic!("Error parsing stats!"),
        }
    }

    // Check parsing error
    #[test]
    fn test_parse_stats_report_error() {
        let mut data = BytesMut::new();
        data.put_u32(1);
        data.put_u16(0);
        data.put_u16(6);
        data.put_u32(1234);

        let result = parse_stats_report(&mut data.freeze());
        assert!(result.is_err());
    }
}
