mod attr_01_origin;
mod attr_02_17_as_path;
pub(crate) mod attr_03_next_hop;
mod attr_04_med;
mod attr_05_local_pref;
mod attr_07_18_aggregator;
mod attr_08_communities;
mod attr_09_originator;
mod attr_10_13_cluster;
mod attr_14_15_nlri;
mod attr_16_25_extended_communities;
mod attr_23_tunnel_encap;
mod attr_24_traffic_engineering;
mod attr_26_aigp;
mod attr_29_linkstate;
mod attr_32_large_communities;
mod attr_33_bgpsec_path;
mod attr_35_otc;
mod attr_36_domain_path;
mod attr_37_sfp;
mod attr_38_bfd_discriminator;
mod attr_39_nhc;
mod attr_40_bgp_prefix_sid;
mod attr_41_bier;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use log::{debug, warn};
use std::net::IpAddr;

use crate::models::*;

use crate::encoder::sink::{with_u16_len, with_u8_len};
use crate::error::{BgpValidationWarning, EncodingError, ParserError};
use crate::parser::bgp::attributes::attr_01_origin::{encode_origin, parse_origin};
use crate::parser::bgp::attributes::attr_02_17_as_path::encode_as_path;
pub(crate) use crate::parser::bgp::attributes::attr_02_17_as_path::parse_as_path_slice;
pub(crate) use crate::parser::bgp::attributes::attr_02_17_as_path::validate_as_path_slice;
use crate::parser::bgp::attributes::attr_03_next_hop::{
    encode_next_hop, parse_next_hop, validate_mp_next_hop,
};
use crate::parser::bgp::attributes::attr_04_med::{encode_med, parse_med};
use crate::parser::bgp::attributes::attr_05_local_pref::{encode_local_pref, parse_local_pref};
pub(crate) use crate::parser::bgp::attributes::attr_07_18_aggregator::parse_aggregator as parse_aggregator_slice;
use crate::parser::bgp::attributes::attr_07_18_aggregator::{
    encode_aggregator, parse_aggregator, parse_as4_aggregator,
};
pub(crate) use crate::parser::bgp::attributes::attr_08_communities::{
    decode_regular_community, parse_regular_communities as parse_communities_attribute,
};
use crate::parser::bgp::attributes::attr_08_communities::{
    encode_regular_communities, parse_regular_communities,
};
use crate::parser::bgp::attributes::attr_09_originator::{
    encode_originator_id, parse_originator_id,
};
use crate::parser::bgp::attributes::attr_10_13_cluster::{encode_clusters, parse_clusters};
pub(crate) use crate::parser::bgp::attributes::attr_14_15_nlri::parse_nlri;
use crate::parser::bgp::attributes::attr_14_15_nlri::{
    encode_nlri, encode_rib_mp_reach, parse_nlri_with_warnings,
};
use crate::parser::bgp::attributes::attr_16_25_extended_communities::{
    encode_extended_communities, encode_ipv6_extended_communities, parse_extended_community,
    parse_ipv6_extended_community,
};
pub(crate) use crate::parser::bgp::attributes::attr_16_25_extended_communities::{
    parse_extended_community as parse_extended_communities_attribute, parse_extended_community_one,
    parse_ipv6_extended_community as parse_ipv6_extended_communities_attribute,
    parse_ipv6_extended_community_one,
};
use crate::parser::bgp::attributes::attr_23_tunnel_encap::{
    encode_tunnel_encapsulation_attribute, parse_tunnel_encapsulation_attribute_with_context,
};
use crate::parser::bgp::attributes::attr_24_traffic_engineering::encode_traffic_engineering;
pub(crate) use crate::parser::bgp::attributes::attr_24_traffic_engineering::parse_traffic_engineering;
use crate::parser::bgp::attributes::attr_26_aigp::{encode_aigp, parse_aigp};
use crate::parser::bgp::attributes::attr_29_linkstate::{
    encode_link_state_attribute, parse_link_state_attribute,
};
pub(crate) use crate::parser::bgp::attributes::attr_32_large_communities::parse_large_communities as parse_large_communities_attribute;
use crate::parser::bgp::attributes::attr_32_large_communities::{
    encode_large_communities, parse_large_communities,
};
use crate::parser::bgp::attributes::attr_33_bgpsec_path::{encode_bgpsec_path, parse_bgpsec_path};
use crate::parser::bgp::attributes::attr_35_otc::{
    encode_only_to_customer, parse_only_to_customer,
};
use crate::parser::bgp::attributes::attr_36_domain_path::{encode_domain_path, parse_domain_path};
use crate::parser::bgp::attributes::attr_37_sfp::{encode_sfp, parse_sfp};
use crate::parser::bgp::attributes::attr_38_bfd_discriminator::{
    encode_bfd_discriminator, parse_bfd_discriminator,
};
use crate::parser::bgp::attributes::attr_39_nhc::{encode_nhc, has_no_global_ipv6, parse_nhc};
use crate::parser::bgp::attributes::attr_40_bgp_prefix_sid::{
    encode_bgp_prefix_sid, parse_bgp_prefix_sid_with_warnings, validate_bgp_prefix_sid_route,
    PrefixSidRouteContext,
};
use crate::parser::bgp::attributes::attr_41_bier::{encode_bier, parse_bier};
use crate::parser::ReadUtils;

/// Validate attribute flags according to RFC 4271 and RFC 7606
fn validate_attribute_flags(
    attr_type: AttrType,
    flags: AttrFlags,
    warnings: &mut Vec<BgpValidationWarning>,
) {
    // Low four bits of Attribute Flags MUST be zero on transmission and
    // ignored on receipt (RFC 4271 §4.3 / draft-ietf-idr-bgp4-rfc4271bis §5.3).
    if (flags.bits() & 0x0f) != 0 {
        warnings.push(BgpValidationWarning::ReservedAttributeFlags {
            attr_type,
            flags: flags.bits(),
        });
    }

    let expected_flags = match attr_type {
        // Well-known mandatory attributes
        AttrType::ORIGIN | AttrType::AS_PATH | AttrType::NEXT_HOP => AttrFlags::TRANSITIVE,
        // Well-known discretionary attributes (RFC 4271 §5.1.5, §5.1.6)
        AttrType::LOCAL_PREFERENCE | AttrType::ATOMIC_AGGREGATE => AttrFlags::TRANSITIVE,
        // Optional non-transitive attributes
        AttrType::MULTI_EXIT_DISCRIMINATOR
        | AttrType::ORIGINATOR_ID
        | AttrType::CLUSTER_LIST
        | AttrType::MP_REACHABLE_NLRI
        | AttrType::MP_UNREACHABLE_NLRI
        | AttrType::TRAFFIC_ENGINEERING
        | AttrType::AIGP
        | AttrType::BGP_LS_ATTRIBUTE
        | AttrType::BGPSEC_PATH => AttrFlags::OPTIONAL,
        // Optional transitive attributes
        AttrType::AGGREGATOR
        | AttrType::AS4_AGGREGATOR
        | AttrType::AS4_PATH
        | AttrType::COMMUNITIES
        | AttrType::EXTENDED_COMMUNITIES
        | AttrType::IPV6_ADDRESS_SPECIFIC_EXTENDED_COMMUNITIES
        | AttrType::LARGE_COMMUNITIES
        | AttrType::ONLY_TO_CUSTOMER
        | AttrType::BGP_DOMAIN_PATH
        | AttrType::PMSI_TUNNEL
        | AttrType::TUNNEL_ENCAPSULATION
        | AttrType::PE_DISTINGUISHER_LABELS
        | AttrType::SFP_ATTRIBUTE
        | AttrType::BFD_DISCRIMINATOR
        | AttrType::BGP_PREFIX_SID
        | AttrType::BIER
        | AttrType::ATTR_SET
        | AttrType::NEXT_HOP_DEPENDENT_CHARACTERISTIC => {
            AttrFlags::OPTIONAL | AttrFlags::TRANSITIVE
        }
        // Unrecognized attribute types: an Optional bit of zero marks a
        // well-known attribute this implementation does not recognize
        // (RFC 4271 §6.3 / RFC 7606 §3(e); RFC 4271bis §8.4.4).
        AttrType::RESERVED | AttrType::Unknown(_) => {
            if !flags.contains(AttrFlags::OPTIONAL) {
                warnings.push(BgpValidationWarning::UnrecognizedWellKnownAttribute {
                    attr_type_code: u8::from(attr_type),
                });
            }
            return;
        }
        // Development attributes
        _ => return, // Don't validate development attribute flags
    };

    // Check if flags match expected (ignoring EXTENDED and PARTIAL flags for this check)
    let relevant_flags = flags & (AttrFlags::OPTIONAL | AttrFlags::TRANSITIVE);
    let flags_mismatch = relevant_flags != expected_flags;
    if flags_mismatch {
        warnings.push(BgpValidationWarning::AttributeFlagsError {
            attr_type,
            expected_flags: expected_flags.bits(),
            actual_flags: relevant_flags.bits(),
        });
    }

    // Check partial flag constraint (skip when the Optional/Transitive check
    // already reported this attribute: one finding per flag problem).
    if flags.contains(AttrFlags::PARTIAL) && !flags_mismatch {
        match attr_type {
            // Partial bit MUST be 0 for well-known attributes and optional non-transitive
            AttrType::ORIGIN
            | AttrType::AS_PATH
            | AttrType::NEXT_HOP
            | AttrType::LOCAL_PREFERENCE
            | AttrType::ATOMIC_AGGREGATE
            | AttrType::MULTI_EXIT_DISCRIMINATOR
            | AttrType::ORIGINATOR_ID
            | AttrType::CLUSTER_LIST
            | AttrType::MP_REACHABLE_NLRI
            | AttrType::MP_UNREACHABLE_NLRI
            | AttrType::TRAFFIC_ENGINEERING
            | AttrType::AIGP
            | AttrType::BGP_LS_ATTRIBUTE
            | AttrType::BGPSEC_PATH => {
                warnings.push(BgpValidationWarning::AttributeFlagsError {
                    attr_type,
                    expected_flags: expected_flags.bits(),
                    actual_flags: flags.bits(),
                });
            }
            _ => {} // Partial is OK for optional transitive attributes
        }
    }
}

/// Decoder findings that already stand for the structural failure that made the
/// decoder return `Err`: the generic attribute error must not be added on top.
fn decode_error_warning_reported(warning: &BgpValidationWarning, error: &ParserError) -> bool {
    match warning {
        BgpValidationWarning::TunnelEncapMalformedAttribute { .. }
        | BgpValidationWarning::TunnelEncapMalformedTlv { .. }
        | BgpValidationWarning::TunnelEncapNoValidTlvs { .. }
        | BgpValidationWarning::PrefixSidMalformedTlv { .. }
        | BgpValidationWarning::PrefixSidMalformedSrv6ServiceTlv { .. } => true,
        // The non-zero next-hop warning accompanies an unsupported Flow-Spec
        // next-hop width (raw fallback); a later MalformedFlowSpecNlri error is
        // an independent finding and must still be reported.
        BgpValidationWarning::FlowSpecNextHopLengthNonZero { .. } => {
            matches!(error, ParserError::ParseError(_))
        }
        _ => false,
    }
}

pub(crate) fn is_raw_retained_attr(attr_type: AttrType) -> bool {
    matches!(
        attr_type,
        AttrType::RESERVED
            | AttrType::PMSI_TUNNEL
            | AttrType::PE_DISTINGUISHER_LABELS
            | AttrType::ATTR_SET
    )
}

/// Check if an attribute type is a well-known attribute whose parse failure
/// is treat-as-withdraw
fn is_well_known(attr_type: AttrType) -> bool {
    // ATOMIC_AGGREGATE is omitted on purpose: RFC 7606 §7.6 prescribes attribute
    // discard for a malformed value, which the OptionalAttributeError path maps
    // through attribute_error_action().
    matches!(
        attr_type,
        AttrType::ORIGIN | AttrType::AS_PATH | AttrType::NEXT_HOP | AttrType::LOCAL_PREFERENCE
    )
}

pub(crate) struct AttributeValidationState {
    warnings: Vec<BgpValidationWarning>,
    /// Attributes whose header was read, for duplicate detection.
    seen_mask: [u64; 4],
    /// Attributes whose value was actually present in the section.
    attr_mask: [u64; 4],
    /// Whether at least one attribute header has already been observed.
    seen_any_attr: bool,
    /// Whether these attributes belong to a BGP UPDATE message (as opposed to an
    /// MRT TABLE_DUMP / TABLE_DUMP_V2 RIB entry). UPDATE-only wire-order checks
    /// such as `MpAttributeNotFirst` are suppressed for RIB entries.
    is_update: bool,
}

impl AttributeValidationState {
    pub(crate) fn new_for_context(is_update: bool) -> Self {
        Self {
            warnings: Vec::new(),
            seen_mask: [0; 4],
            attr_mask: [0; 4],
            seen_any_attr: false,
            is_update,
        }
    }

    fn has_seen_attr(&self, attr: u8) -> bool {
        (self.seen_mask[(attr / 64) as usize] & (1u64 << (attr % 64))) != 0
    }

    fn set_attr(&mut self, attr: u8) {
        self.attr_mask[(attr / 64) as usize] |= 1u64 << (attr % 64);
    }

    fn set_seen(&mut self, attr: u8) {
        self.seen_mask[(attr / 64) as usize] |= 1u64 << (attr % 64);
    }

    pub(crate) fn observe_header(
        &mut self,
        raw_attr_type: u8,
        attr_type: AttrType,
        flags: AttrFlags,
        length: usize,
    ) -> bool {
        // Report DuplicateAttribute before any other finding for this header so
        // span correlation in `diagnostic.rs` advances its occurrence counter
        // before anchoring subsequent warnings for the duplicate attribute.
        if self.has_seen_attr(raw_attr_type) {
            self.warnings
                .push(BgpValidationWarning::DuplicateAttribute { attr_type });
        }
        self.set_seen(raw_attr_type);

        if self.is_update
            && self.seen_any_attr
            && matches!(
                attr_type,
                AttrType::MP_REACHABLE_NLRI | AttrType::MP_UNREACHABLE_NLRI
            )
        {
            self.warnings
                .push(BgpValidationWarning::MpAttributeNotFirst { attr_type });
        }
        self.seen_any_attr = true;

        validate_attribute_flags(attr_type, flags, &mut self.warnings);
        validate_attribute_length(attr_type, length, &mut self.warnings);

        flags.contains(AttrFlags::PARTIAL)
    }

    pub(crate) fn observe_as_path(&mut self, attr_type: AttrType, path: &AsPath) {
        let mut has_as0 = false;
        let mut has_as_set = false;
        let mut has_confed_set = false;

        for segment in &path.segments {
            let asns = match segment {
                AsPathSegment::AsSet(asns) => {
                    has_as_set = true;
                    asns
                }
                AsPathSegment::ConfedSet(asns) => {
                    has_confed_set = true;
                    asns
                }
                AsPathSegment::AsSequence(asns) | AsPathSegment::ConfedSequence(asns) => asns,
            };
            // RFC 6793 §6: confederation segments in AS4_PATH are discarded
            // before the merge, so their contents are not AS4_PATH findings.
            let confed = matches!(
                segment,
                AsPathSegment::ConfedSet(_) | AsPathSegment::ConfedSequence(_)
            );
            if !has_as0
                && !(confed && attr_type == AttrType::AS4_PATH)
                && asns.contains(&Asn::RESERVED)
            {
                has_as0 = true;
            }
        }

        if has_as0 {
            let warning = match attr_type {
                AttrType::AS4_PATH => BgpValidationWarning::As4PathContainsAs0,
                _ => BgpValidationWarning::AsPathContainsAs0,
            };
            self.warnings.push(warning);
        }
        if has_as_set {
            self.warnings
                .push(BgpValidationWarning::AsPathContainsAsSet { attr_type });
        }
        // RFC 6793 §6: confederation segments in AS4_PATH are removed before the
        // merge, not treated as a malformed AS_PATH.
        if has_confed_set && attr_type != AttrType::AS4_PATH {
            self.warnings
                .push(BgpValidationWarning::AsPathContainsConfedSet { attr_type });
        }
    }

    /// Record validation findings produced while decoding an MP NLRI value.
    pub(crate) fn observe_nlri_warnings(&mut self, warnings: Vec<BgpValidationWarning>) {
        self.warnings.extend(warnings);
    }

    pub(crate) fn observe_mp_reach_next_hop(&mut self, nlri: &Nlri, rib_entry: bool) {
        // RFC 8955 §4: Flow-Spec next-hop bytes are ignored (the length MUST be
        // 0; a non-zero length is reported during decoding), so no next-hop
        // syntax finding is emitted for them.
        if matches!(nlri.safi, Safi::FlowSpec | Safi::FlowSpecL3Vpn) {
            return;
        }
        if let Some(next_hop) = nlri.next_hop {
            self.warnings
                .extend(validate_mp_next_hop(nlri.afi, nlri.safi, next_hop));
        } else if !rib_entry
            && ((nlri.afi == Afi::Ipv4
                && matches!(
                    nlri.safi,
                    Safi::Unicast
                        | Safi::Multicast
                        | Safi::MplsLabel
                        | Safi::MplsVpn
                        | Safi::MulticastVpn
                ))
                || (nlri.afi == Afi::Ipv6
                    && matches!(nlri.safi, Safi::Unicast | Safi::Multicast | Safi::MplsLabel)))
        {
            // A zero-length next hop is not a valid encoding for the RFC 8950
            // families or for IPv6 NLRI (RFC 2545 §3, RFC 7606 §7.11).
            self.warnings
                .push(BgpValidationWarning::InvalidMpReachNextHop {
                    afi: nlri.afi,
                    safi: nlri.safi,
                    next_hop_length: 0,
                });
        }
    }

    pub(crate) fn observe_aggregator(&mut self, attr_type: AttrType, asn: Asn) {
        if asn == Asn::RESERVED {
            self.warnings
                .push(BgpValidationWarning::AggregatorContainsAs0 { attr_type });
        }
    }

    /// RFC 4271 §6.3 / RFC 4271bis §13.3.3.1: NEXT_HOP must represent a valid
    /// IPv4 host address. Unspecified, loopback, multicast and reserved
    /// addresses are syntactically invalid.
    pub(crate) fn observe_next_hop(&mut self, next_hop: IpAddr) {
        let IpAddr::V4(ip) = next_hop else {
            return;
        };
        if let Some(reason) = invalid_ipv4_next_hop_reason(ip) {
            self.warnings
                .push(BgpValidationWarning::InvalidNextHopAttribute { reason });
        }
    }

    /// Record that the attribute's value is present in the section.
    ///
    /// Called only after the length check, so a header whose declared length runs past the end
    /// of the attribute section does not report an attribute that was never decoded.
    pub(crate) fn mark_present(&mut self, raw_attr_type: u8) {
        self.set_attr(raw_attr_type);
    }

    /// Record a finding produced by an attribute decoder.
    pub(crate) fn add_warning(&mut self, warning: BgpValidationWarning) {
        self.warnings.push(warning);
    }

    /// Number of validation findings recorded so far.
    pub(crate) fn warning_count(&self) -> usize {
        self.warnings.len()
    }

    /// Findings recorded since `start` (used to decide whether a decoder
    /// already reported the failure that made it return `Err`).
    pub(crate) fn warnings_since(&self, start: usize) -> &[BgpValidationWarning] {
        &self.warnings[start..]
    }

    pub(crate) fn observe_parse_error(
        &mut self,
        attr_type: AttrType,
        partial: bool,
        error: &ParserError,
    ) {
        if let ParserError::MalformedFlowSpecNlri { afi, safi, reason } = error {
            self.warnings
                .push(BgpValidationWarning::MalformedFlowSpecNlri {
                    afi: *afi,
                    safi: *safi,
                    nlri_type: match attr_type {
                        AttrType::MP_REACHABLE_NLRI => "mp_reach",
                        _ => "mp_unreach",
                    },
                    reason: reason.clone(),
                });
            debug!("malformed Flow-Spec NLRI: {}", error);
        } else if let ParserError::MpReachNextHopLengthMismatch {
            afi,
            safi,
            next_hop_length,
        } = error
        {
            // Reported before the PARTIAL branch: the next-hop length alone
            // decides the session-reset finding, and a stray PARTIAL flag
            // must not downgrade it.
            self.warnings
                .push(BgpValidationWarning::MpReachNextHopLengthMismatch {
                    afi: *afi,
                    safi: *safi,
                    next_hop_length: *next_hop_length,
                });
            debug!("MP_REACH_NLRI next hop length mismatch: {}", error);
        } else if let ParserError::MalformedBgpsecPath { reason } = error {
            self.warnings
                .push(BgpValidationWarning::BgpsecPathMalformed {
                    reason: reason.clone(),
                });
            debug!("malformed BGPsec_PATH attribute: {}", error);
        } else if attr_type == AttrType::AS_PATH {
            // RFC 4271 §6.3: Malformed AS_PATH (code 3, subcode 11).
            self.warnings.push(BgpValidationWarning::MalformedAsPath {
                reason: error.to_string(),
            });
            debug!("Malformed AS_PATH attribute: {}", error);
        } else if attr_type == AttrType::NEXT_HOP {
            // RFC 4271 §6.3: Invalid NEXT_HOP Attribute (code 3, subcode 8).
            self.warnings
                .push(BgpValidationWarning::InvalidNextHopAttribute {
                    reason: error.to_string(),
                });
            debug!("Invalid NEXT_HOP attribute: {}", error);
        } else if partial {
            self.warnings
                .push(BgpValidationWarning::PartialAttributeError {
                    attr_type,
                    reason: error.to_string(),
                });
            debug!("PARTIAL attribute error: {}", error);
        } else if is_well_known(attr_type) {
            self.warnings
                .push(BgpValidationWarning::MalformedAttributeList {
                    reason: format!(
                        "Well-known attribute {} parsing failed: {}",
                        u8::from(attr_type),
                        error
                    ),
                });
            debug!(
                "Well-known attribute parsing failed, treating as withdraw: {}",
                error
            );
        } else {
            self.warnings
                .push(BgpValidationWarning::OptionalAttributeError {
                    attr_type,
                    reason: error.to_string(),
                });
            debug!("Optional attribute error, discarding: {}", error);
        }
    }

    /// Record an attribute whose declared length runs past the end of the
    /// Total Path Attribute Length section (RFC 7606 §4: treat-as-withdraw).
    pub(crate) fn observe_length_overrun(
        &mut self,
        attr_type: AttrType,
        attr_length: usize,
        bytes_left: usize,
    ) {
        let reason = format!(
            "{attr_type:?} attribute length {attr_length} exceeds remaining {bytes_left} bytes"
        );
        self.warnings
            .push(BgpValidationWarning::MalformedAttributeList { reason });
    }

    /// Record an attribute-section fragment too short to contain an attribute header.
    ///
    /// The loop leaves fewer than three bytes behind when the section ends mid-header. Those
    /// bytes are a malformed attribute list, not an empty attribute section, and must not let
    /// the UPDATE read as a clean End-of-RIB marker.
    pub(crate) fn observe_trailing_header_fragment(&mut self, remaining: usize) {
        self.warnings
            .push(BgpValidationWarning::MalformedAttributeList {
                reason: format!(
                    "{remaining} trailing byte(s) in attribute section are shorter than an attribute header"
                ),
            });
        debug!("{remaining} trailing attribute-section byte(s)");
    }

    pub(crate) fn finish(self) -> (Vec<BgpValidationWarning>, [u64; 4]) {
        (self.warnings, self.attr_mask)
    }
}

/// Whether an IPv4 address is unusable as a NEXT_HOP host address.
fn invalid_ipv4_next_hop_reason(ip: std::net::Ipv4Addr) -> Option<String> {
    let first = ip.octets()[0];
    if ip.is_unspecified() {
        Some("NEXT_HOP 0.0.0.0 is not a valid IPv4 host address".to_string())
    } else if ip.is_multicast() {
        Some(format!(
            "NEXT_HOP {ip} is a multicast address, not a valid IPv4 host address"
        ))
    } else if ip.is_broadcast() {
        Some(format!(
            "NEXT_HOP {ip} is the limited broadcast address, not a valid IPv4 host address"
        ))
    } else if ip.is_loopback() {
        Some(format!(
            "NEXT_HOP {ip} is a loopback address, not a valid IPv4 host address"
        ))
    } else if first >= 240 {
        Some(format!(
            "NEXT_HOP {ip} is in the reserved 240.0.0.0/4 range, not a valid IPv4 host address"
        ))
    } else if first == 0 {
        Some(format!(
            "NEXT_HOP {ip} is in the reserved 0.0.0.0/8 range, not a valid IPv4 host address"
        ))
    } else {
        None
    }
}

/// Validate attribute length constraints
fn validate_attribute_length(
    attr_type: AttrType,
    length: usize,
    warnings: &mut Vec<BgpValidationWarning>,
) {
    // RFC 8092 §6: a BGP Large Communities attribute is malformed if its value
    // length is not a non-zero multiple of 12 octets.
    if attr_type == AttrType::LARGE_COMMUNITIES {
        if length == 0 || !length.is_multiple_of(12) {
            warnings.push(BgpValidationWarning::AttributeLengthError {
                attr_type,
                expected_length: None,
                actual_length: length,
            });
        }
        return;
    }
    let expected_length = match attr_type {
        AttrType::ORIGIN => Some(1),
        AttrType::NEXT_HOP => Some(4), // IPv4 next hop
        AttrType::MULTI_EXIT_DISCRIMINATOR => Some(4),
        AttrType::LOCAL_PREFERENCE => Some(4),
        AttrType::ATOMIC_AGGREGATE => Some(0),
        AttrType::ORIGINATOR_ID => Some(4),
        AttrType::ONLY_TO_CUSTOMER => Some(4),
        // Variable length attributes - no fixed constraint
        AttrType::AS_PATH
        | AttrType::AS4_PATH
        | AttrType::AGGREGATOR
        | AttrType::COMMUNITIES
        | AttrType::EXTENDED_COMMUNITIES
        | AttrType::IPV6_ADDRESS_SPECIFIC_EXTENDED_COMMUNITIES
        | AttrType::LARGE_COMMUNITIES
        | AttrType::CLUSTER_LIST
        | AttrType::MP_REACHABLE_NLRI
        | AttrType::MP_UNREACHABLE_NLRI
        | AttrType::NEXT_HOP_DEPENDENT_CHARACTERISTIC => None,
        _ => None, // Unknown attributes
    };

    if let Some(expected) = expected_length {
        if length != expected {
            warnings.push(BgpValidationWarning::AttributeLengthError {
                attr_type,
                expected_length: Some(expected),
                actual_length: length,
            });
        }
    } else if length == 0
        && !matches!(attr_type, AttrType::AS_PATH)
        && !matches!(
            attr_type,
            AttrType::RESERVED | AttrType::DEVELOPMENT | AttrType::Unknown(_)
        )
    {
        // RFC 7606 §4: among the attributes defined up to that spec, only AS_PATH and
        // ATOMIC_AGGREGATE may validly carry a zero-length value. AS4_PATH is malformed
        // when shorter than 6 octets (RFC 6793 §6). A zero-length attribute is otherwise a
        // syntax error; attribute_error_action() maps it to the per-attribute action (e.g.
        // COMMUNITIES -> treat-as-withdraw, AS4_PATH/AGGREGATOR -> attribute discard).
        // Unrecognized, reserved and development codepoints are left alone.
        warnings.push(BgpValidationWarning::AttributeLengthError {
            attr_type,
            expected_length: None,
            actual_length: 0,
        });
    }
}

/// Whether RFC 10039 §4 allows the D-PATH attribute on routes of this family: IPVPN, which is
/// IPv4 or IPv6 with SAFI 128, and EVPN, which is AFI 25 with SAFI 70.
fn is_domain_path_family(afi: u16, safi: u8) -> bool {
    matches!((afi, safi), (1 | 2, 128) | (25, 70))
}

/// The AFI/SAFI header an MP_REACH_NLRI attribute value starts with, when it is long enough to
/// carry one. The header identifies the family even when the rest did not decode.
fn mp_reach_family(bytes: &[u8]) -> Option<(u16, u8)> {
    match bytes.len() >= 3 {
        true => Some((u16::from_be_bytes([bytes[0], bytes[1]]), bytes[2])),
        false => None,
    }
}

/// The route families a D-PATH-carrying message carries, as far as the caller can tell.
#[derive(Debug, Clone, Copy, Default)]
struct DomainPathFamilies {
    /// Family the caller already knows, e.g. a RIB entry from its record header.
    declared: Option<(u16, u8)>,
    /// Family of the routes an MP_REACH_NLRI announces, decoded or read off its header.
    announced: Option<(u16, u8)>,
    /// Classic IPv4 unicast NLRI, which the UPDATE parser adds once it has parsed them.
    classic_ipv4: bool,
}

impl DomainPathFamilies {
    /// The families visible in an attribute set on its own, before any NLRI is parsed. An
    /// MP_UNREACH_NLRI announces nothing, so it says nothing about the family here. An
    /// MP_REACH_NLRI whose NLRI did not decode still identifies its family through the AFI/SAFI
    /// header it starts with, which is enough to judge it.
    fn from_attributes(attributes: &[Attribute], declared: Option<(u16, u8)>) -> Self {
        let announced = attributes
            .iter()
            .find_map(|attribute| match &attribute.value {
                AttributeValue::MpReachNlri(nlri) => Some((nlri.afi as u16, nlri.safi as u8)),
                _ => None,
            })
            .or_else(|| {
                attributes
                    .iter()
                    .find_map(|attribute| match &attribute.value {
                        AttributeValue::Raw(raw) | AttributeValue::Unknown(raw)
                            if raw.code == u8::from(AttrType::MP_REACHABLE_NLRI) =>
                        {
                            mp_reach_family(&raw.bytes)
                        }
                        _ => None,
                    })
            });

        DomainPathFamilies {
            declared,
            announced,
            classic_ipv4: false,
        }
    }

    /// Describe a carried family that RFC 10039 §4 does not allow D-PATH on, if there is one.
    ///
    /// The rule is about the routes a message carries, so a decoded announcement decides the
    /// answer and a withdrawal never introduces one. A family this attribute set does not
    /// reveal stays unknown: the UPDATE parser reports classic IPv4 unicast NLRI once it has
    /// parsed them, and a caller that knows the family up front passes it in.
    fn disallowed(&self) -> Option<String> {
        let declared = self
            .declared
            .filter(|(afi, safi)| !is_domain_path_family(*afi, *safi));
        if let Some((afi, safi)) = declared {
            return Some(describe_family(afi, safi, "declared"));
        }

        if let Some((afi, safi)) = self
            .announced
            .filter(|(afi, safi)| !is_domain_path_family(*afi, *safi))
        {
            return Some(describe_family(afi, safi, "announced"));
        }

        if self.classic_ipv4 {
            return Some("classic IPv4 unicast NLRI (AFI 1, SAFI 1)".to_string());
        }

        None
    }
}

fn describe_family(afi: u16, safi: u8, source: &str) -> String {
    match (afi, safi) {
        // a mismatched EVPN SAFI is worth naming, since EVPN is AFI 25 with SAFI 70
        (_, 70) if afi != 25 => {
            format!("{source} AFI {afi} routes with SAFI 70 (EVPN requires AFI 25)")
        }
        _ => format!("{source} AFI {afi} routes with SAFI {safi}"),
    }
}

/// RFC 10039 §4 limits D-PATH to UPDATEs that carry IPVPN or EVPN routes and requires the
/// treat-as-withdraw action for any other family, so report the finding when a carried family
/// is known to be something else.
fn domain_path_family_warning(families: DomainPathFamilies) -> Option<BgpValidationWarning> {
    families.disallowed().map(|family| {
        BgpValidationWarning::OptionalAttributeError {
            attr_type: AttrType::BGP_DOMAIN_PATH,
            reason: format!(
                "D-PATH is only valid on IPVPN (AFI 1/2, SAFI 128) or EVPN (AFI 25, SAFI 70) routes, this UPDATE carries {family}: RFC 10039 §4 requires treat-as-withdraw"
            ),
        }
    })
}

/// The global and link-local parts of a route's next hop, comparable with the
/// NHC header.
struct RouteNextHopGlobal {
    afi: u16,
    /// Global address bytes; `None` when the route next hop has no global part
    /// under the same rule as `has_no_global_ipv6`.
    global: Option<Vec<u8>>,
    /// Link-local part when the next hop carries one.
    link_local: Option<Vec<u8>>,
}

fn v6_plain_parts(address: &std::net::Ipv6Addr) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    let bytes = address.octets().to_vec();
    if attr_39_nhc::is_ipv6_link_local(&bytes) || address.is_unspecified() {
        let local = attr_39_nhc::is_ipv6_link_local(&bytes).then_some(bytes);
        (None, local)
    } else {
        (Some(bytes), None)
    }
}

/// The AFI, global and link-local parts of an MP_REACH_NLRI next hop
/// (RFC 10093 §2.3 compares against the global part, or the link-local part
/// when neither side has a global address).
fn mp_next_hop_global(next_hop: &NextHopAddress) -> RouteNextHopGlobal {
    let (afi, global, link_local) = match next_hop {
        NextHopAddress::Ipv4(address) => (1u16, Some(address.octets().to_vec()), None),
        NextHopAddress::Ipv6(address) => {
            let (global, local) = v6_plain_parts(address);
            (2, global, local)
        }
        NextHopAddress::Ipv6LinkLocal(_, _) => {
            // RFC 2545 pairs are resolved by scope, not wire position: a
            // reversed (link-local, global) pair still has its global address.
            match next_hop.global_addr() {
                std::net::IpAddr::V6(addr)
                    if !addr.is_unicast_link_local() && !addr.is_unspecified() =>
                {
                    (
                        2,
                        Some(addr.octets().to_vec()),
                        next_hop.link_local_addr().map(|a| a.octets().to_vec()),
                    )
                }
                _ => (
                    2,
                    None,
                    next_hop.link_local_addr().map(|a| a.octets().to_vec()),
                ),
            }
        }
        NextHopAddress::VpnIpv4(_, address) => (1, Some(address.octets().to_vec()), None),
        NextHopAddress::VpnIpv6(_, address) => {
            let bytes = address.octets().to_vec();
            if address.is_unicast_link_local() || address.is_unspecified() {
                let local = address.is_unicast_link_local().then_some(bytes);
                (2, None, local)
            } else {
                (2, Some(bytes), None)
            }
        }
        NextHopAddress::VpnIpv6LinkLocal(_, _, _, _) => {
            let global = match next_hop.global_addr() {
                std::net::IpAddr::V6(addr)
                    if !addr.is_unicast_link_local() && !addr.is_unspecified() =>
                {
                    Some(addr.octets().to_vec())
                }
                _ => None,
            };
            let local = next_hop.link_local_addr().map(|a| a.octets().to_vec());
            (2, global, local)
        }
    };
    RouteNextHopGlobal {
        afi,
        global,
        link_local,
    }
}

/// The link-local address slot of a link-local-only NHC header next hop.
fn pick_link_local<'a>(first: &'a [u8], second: &'a [u8]) -> Option<&'a [u8]> {
    if attr_39_nhc::is_ipv6_link_local(second) {
        Some(second)
    } else if attr_39_nhc::is_ipv6_link_local(first) {
        Some(first)
    } else {
        None
    }
}

fn nhc_link_local(next_hop: &[u8]) -> Option<&[u8]> {
    match next_hop.len() {
        16 => Some(&next_hop[..16]),
        24 => Some(&next_hop[8..24]),
        32 => pick_link_local(&next_hop[..16], &next_hop[16..32]),
        48 => pick_link_local(&next_hop[8..24], &next_hop[32..48]),
        _ => None,
    }
}

fn route_next_hop_bytes(next_hop: &RouteNextHopGlobal) -> Vec<u8> {
    next_hop
        .global
        .clone()
        .or_else(|| next_hop.link_local.clone())
        .unwrap_or_default()
}

/// The AFI and global address bytes of an NHC header next hop, decoded by
/// length exactly like the MP_REACH_NLRI next hop encoding the header mirrors
/// (RFC 10093 §2.2): 4 = IPv4; 12 = VPN-IPv4 (8-octet RD + IPv4); 16/32 =
/// IPv6 (global, optionally plus link-local); 24/48 = VPN-IPv6 (RD + global,
/// optionally plus RD + link-local).
fn resolve_nhc_pair<'a>(first: &'a [u8], second: &'a [u8]) -> &'a [u8] {
    if attr_39_nhc::has_no_global_ipv6(first) && !attr_39_nhc::has_no_global_ipv6(second) {
        second
    } else {
        first
    }
}

fn nhc_next_hop_global(nhc: &NhcAttribute) -> Option<(u16, &[u8])> {
    let bytes = nhc.next_hop.as_slice();
    match bytes.len() {
        4 => Some((1, &bytes[..4])),
        12 => Some((1, &bytes[8..12])),
        16 => Some((2, &bytes[..16])),
        24 => Some((2, &bytes[8..24])),
        32 => Some((2, resolve_nhc_pair(&bytes[..16], &bytes[16..32]))),
        48 => Some((2, resolve_nhc_pair(&bytes[8..24], &bytes[32..48]))),
        _ => None,
    }
}

/// Attribute-section findings that need the whole EXTENDED_COMMUNITIES list
/// plus the rest of the attributes: an RFC 9832 Transport Class extended
/// community with an unknown subtype (§7.14 treat-as-withdraw) and an RFC
/// 10085 redirect-to-IPv4 community that is invalid and ignored because
/// AS_PATH carries an AS_SET or AS_CONFED_SET segment (§2.1).
fn extended_community_attribute_warnings(attributes: &[Attribute]) -> Vec<BgpValidationWarning> {
    use BgpValidationWarning as W;
    let mut warnings = Vec::new();
    let mut redirect_to_ipv4 = false;
    let mut redirect_to_ipv6 = false;
    for attribute in attributes {
        if let AttributeValue::ExtendedCommunities(communities) = &attribute.value {
            for community in communities {
                match community {
                    // Types 0x0a and 0x4a with a subtype other than 0x02 stay
                    // Raw because only subtype 0x02 is defined.
                    ExtendedCommunity::Raw(bytes)
                        if matches!(bytes[0], 0x0a | 0x4a) && bytes[1] != 0x02 =>
                    {
                        warnings.push(W::TransportClassInvalidExtendedCommunity {
                            subtype: bytes[1],
                            transitive: bytes[0] == 0x0a,
                        });
                    }
                    ExtendedCommunity::FlowSpecRedirectToIpv4(_) => redirect_to_ipv4 = true,
                    _ => {}
                }
            }
        } else if let AttributeValue::Ipv6AddressSpecificExtendedCommunities(communities) =
            &attribute.value
        {
            if communities
                .iter()
                .any(|community| community.flowspec_redirect_to_ipv6().is_some())
            {
                redirect_to_ipv6 = true;
            }
        }
    }
    if redirect_to_ipv4 || redirect_to_ipv6 {
        let mut as_path = None;
        let mut as4_path = None;
        let mut aggregator_asn = None;
        let mut as4_aggregator_present = false;
        for attribute in attributes {
            match &attribute.value {
                AttributeValue::AsPath(path) => {
                    as_path.get_or_insert(path);
                }
                AttributeValue::As4Path(path) => {
                    as4_path.get_or_insert(path);
                }
                AttributeValue::Aggregator { asn, .. } => {
                    aggregator_asn.get_or_insert(*asn);
                }
                AttributeValue::As4Aggregator { .. } => as4_aggregator_present = true,
                _ => {}
            }
        }
        let has_as_set = AsPath::resolve_effective_path(
            as_path,
            as4_path,
            aggregator_asn,
            as4_aggregator_present,
        )
        .is_some_and(|path| {
            path.segments.iter().any(|segment| {
                matches!(
                    segment,
                    AsPathSegment::AsSet(_) | AsPathSegment::ConfedSet(_)
                )
            })
        });
        if has_as_set {
            if redirect_to_ipv4 {
                warnings.push(W::FlowSpecRedirectToIpv4Ignored);
            }
            if redirect_to_ipv6 {
                warnings.push(W::FlowSpecRedirectToIpv6Ignored);
            }
        }
    }
    warnings
}

/// RFC 10093 §2.2 and §2.3 findings that need the rest of the attribute section: the carried
/// NLRI family (a next-hop-less family such as Flow-Spec must not carry an NHC) and the route's
/// next hop (the NHC header next hop must match it).
fn nhc_attribute_warnings(
    attributes: &[Attribute],
    declared: Option<(u16, u8)>,
) -> Vec<BgpValidationWarning> {
    let mut warnings = Vec::new();
    let mp_reach = attributes
        .iter()
        .find_map(|attribute| match &attribute.value {
            AttributeValue::MpReachNlri(nlri) => Some(nlri),
            _ => None,
        });
    let announced = mp_reach
        .map(|nlri| (nlri.afi as u16, nlri.safi as u8))
        .or_else(|| {
            attributes
                .iter()
                .find_map(|attribute| match &attribute.value {
                    AttributeValue::Raw(raw) | AttributeValue::Unknown(raw)
                        if raw.code == u8::from(AttrType::MP_REACHABLE_NLRI) =>
                    {
                        mp_reach_family(&raw.bytes)
                    }
                    _ => None,
                })
        });
    let family = announced.or(declared);
    let route_next_hop = mp_reach
        .and_then(|nlri| nlri.next_hop.as_ref().map(mp_next_hop_global))
        .or_else(|| {
            attributes
                .iter()
                .find_map(|attribute| match &attribute.value {
                    AttributeValue::NextHop(IpAddr::V4(address)) => Some(RouteNextHopGlobal {
                        afi: 1,
                        global: Some(address.octets().to_vec()),
                        link_local: None,
                    }),
                    AttributeValue::NextHop(IpAddr::V6(address)) => {
                        let (global, link_local) = v6_plain_parts(address);
                        Some(RouteNextHopGlobal {
                            afi: 2,
                            global,
                            link_local,
                        })
                    }
                    _ => None,
                })
        });

    for attribute in attributes {
        let AttributeValue::Nhc(nhc) = &attribute.value else {
            continue;
        };
        // RFC 10093 §2.2: certain NLRI formats carry no next hop at all, such as
        // Flow-Spec; the NHC MUST NOT be sent with them.
        if let Some((afi, safi)) = family {
            if matches!(safi, 133 | 134) {
                warnings.push(BgpValidationWarning::NhcNextHopLessNlri { afi, safi });
            }
        }
        let Some(route_next_hop) = &route_next_hop else {
            continue;
        };
        let route_family = mp_reach
            .map(|nlri| (nlri.afi as u16, nlri.safi as u8))
            .or(declared);
        if let Some((afi, safi)) = route_family {
            if (nhc.afi, nhc.safi) != (afi, safi) {
                warnings.push(BgpValidationWarning::NhcNextHopMismatch {
                    update_next_hop: route_next_hop_bytes(route_next_hop),
                    nhc_next_hop: nhc.next_hop.clone(),
                });
                continue;
            }
        }
        // A link-local-only NHC next hop is judged during decoding (§2.2.1,
        // §3.3.1); when a BGPID is present, matching needs the peer's OPEN
        // identity, which the offline parser does not see. It still mismatches
        // a route whose own next hop carries a global address (RFC 10093 §2.3).
        if has_no_global_ipv6(&nhc.next_hop) {
            // Compare the link-local parts; when both sides are link-local only
            // the match still depends on the addresses themselves.
            let nhc_local = nhc_link_local(&nhc.next_hop);
            let matched = route_next_hop.global.is_none()
                && nhc_local.is_some()
                && route_next_hop.link_local.as_deref() == nhc_local;
            if !matched {
                warnings.push(BgpValidationWarning::NhcNextHopMismatch {
                    update_next_hop: route_next_hop_bytes(route_next_hop),
                    nhc_next_hop: nhc.next_hop.clone(),
                });
            }
            continue;
        }
        let Some((nhc_afi, nhc_global)) = nhc_next_hop_global(nhc) else {
            // An unrecognized NHC next-hop length cannot match the route's
            // next hop (RFC 10093 §2.3): report the mismatch rather than
            // skipping the check.
            warnings.push(BgpValidationWarning::NhcNextHopMismatch {
                update_next_hop: route_next_hop_bytes(route_next_hop),
                nhc_next_hop: nhc.next_hop.clone(),
            });
            continue;
        };
        // RFC 10093 §2.3: compare the header next hop to the route's next hop.
        let matched =
            nhc_afi == route_next_hop.afi && route_next_hop.global.as_deref() == Some(nhc_global);
        if !matched {
            warnings.push(BgpValidationWarning::NhcNextHopMismatch {
                update_next_hop: route_next_hop_bytes(route_next_hop),
                nhc_next_hop: nhc.next_hop.clone(),
            });
        }
    }
    warnings
}

/// Attribute types a route-only consumer needs: the effective AS path and the MP-REACH /
/// MP-UNREACH prefixes. Everything else is skipped by the shared attribute walker without
/// decoding its value.
///
/// Bit mask over the attribute type code (AS_PATH 2, AGGREGATOR 7, MP_REACH_NLRI 14,
/// MP_UNREACH_NLRI 15, AS4_PATH 17, AS4_AGGREGATOR 18), one bit per code across four 64-bit
/// words like the validation masks.
const ROUTE_ATTRIBUTE_MASK: [u64; 4] = [
    (1 << 2) | (1 << 7) | (1 << 14) | (1 << 15) | (1 << 17) | (1 << 18),
    0,
    0,
    0,
];

/// The attribute values a route projection keeps: the first decodable AS_PATH, AS4_PATH,
/// MP_REACH_NLRI and MP_UNREACH_NLRI.
#[derive(Default)]
pub(crate) struct RouteAttributeParts {
    as_path: Option<AsPath>,
    as4_path: Option<AsPath>,
    aggregator_asn: Option<Asn>,
    as4_aggregator_present: bool,
    announced: Vec<NetworkPrefix>,
    withdrawn: Vec<NetworkPrefix>,
}

impl RouteAttributeParts {
    /// Merge AS_PATH and AS4_PATH per RFC 6793 and return the path together with the MP prefixes.
    pub(crate) fn into_route_parts(
        self,
    ) -> (Option<AsPath>, Vec<NetworkPrefix>, Vec<NetworkPrefix>) {
        let as_path = AsPath::resolve_effective_path(
            self.as_path.as_ref(),
            self.as4_path.as_ref(),
            self.aggregator_asn,
            self.as4_aggregator_present,
        );
        (as_path, self.announced, self.withdrawn)
    }
}

/// Parse BGP attributes given a slice of u8 and some options.
///
/// The `data: &[u8]` contains the entirety of the attributes bytes, therefore the size of
/// the slice is the total byte length of the attributes section of the message.
pub fn parse_attributes(
    data: Bytes,
    asn_len: &AsnLength,
    add_path: bool,
    afi: Option<Afi>,
    safi: Option<Safi>,
    prefixes: Option<&[NetworkPrefix]>,
) -> Result<Attributes, ParserError> {
    let family = afi
        .zip(safi)
        .or_else(|| peek_update_family(data.as_ref(), false));
    parse_attributes_core(data, asn_len, add_path, afi, safi, prefixes, family)
}

/// Parse a BGP UPDATE attribute section with a route family hint derived from
/// the UPDATE's NLRI/MP_REACH, without switching the MP NLRI decoder into its
/// RIB-entry abbreviation mode.
pub(crate) fn parse_attributes_for_update(
    data: Bytes,
    asn_len: &AsnLength,
    add_path: bool,
    family: Option<(Afi, Safi)>,
) -> Result<Attributes, ParserError> {
    parse_attributes_core(data, asn_len, add_path, None, None, None, family)
}

/// The AFI/SAFI of the first MP_REACH_NLRI attribute header in an UPDATE, or
/// classic IPv4 unicast when the UPDATE carries classic NLRI only.
pub(crate) fn peek_update_family(
    mut data: &[u8],
    announced_bytes_present: bool,
) -> Option<(Afi, Safi)> {
    while data.len() >= 3 {
        let extended = data[0] & 0x10 != 0;
        let code = data[1];
        let (length, header): (usize, usize) = if extended {
            if data.len() < 4 {
                break;
            }
            (u16::from_be_bytes([data[2], data[3]]) as usize, 4)
        } else {
            (data[2] as usize, 3)
        };
        let Some(end) = header.checked_add(length) else {
            break;
        };
        if end > data.len() {
            break;
        }
        if code == u8::from(AttrType::MP_REACHABLE_NLRI) && length >= 3 {
            let value = &data[header..end];
            let afi = u16::from_be_bytes([value[0], value[1]]);
            let safi = value[2];
            return match (Afi::try_from(afi), Safi::try_from(safi)) {
                (Ok(afi), Ok(safi)) => Some((afi, safi)),
                _ => None,
            };
        }
        data = &data[end..];
    }
    if announced_bytes_present {
        Some((Afi::Ipv4, Safi::Unicast))
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_attributes_core(
    data: Bytes,
    asn_len: &AsnLength,
    add_path: bool,
    afi: Option<Afi>,
    safi: Option<Safi>,
    prefixes: Option<&[NetworkPrefix]>,
    family: Option<(Afi, Safi)>,
) -> Result<Attributes, ParserError> {
    // Estimate capacity from data size. A wire attribute is at least three bytes (flags, type,
    // length) and real attributes average far larger, so `len / 3` claimed one slot per three
    // bytes and over-allocated by an order of magnitude on short records. The floor keeps the
    // common five-attribute record from growing; the cap keeps a corrupt section from reserving
    // hundreds of slots. An empty section (withdrawals, End-of-RIB) reserves nothing.
    let estimated_attrs = if data.is_empty() {
        0
    } else {
        (data.remaining() / 16).clamp(8, 32)
    };
    let mut inner: Vec<Attribute> = Vec::with_capacity(estimated_attrs);
    let (mut validation_warnings, attr_mask) = parse_attributes_with(
        data,
        AttributeParseContext {
            asn_len,
            add_path,
            afi,
            safi,
            prefixes,
            family,
        },
        None,
        |value, flag| inner.push(Attribute { value, flag }),
    )?;
    // The wire walker already recorded every attribute type code in `attr_mask`,
    // so the post-parse family/NHC/community checks run only for attribute types
    // that are present instead of rescanning `inner` on every parsed message.
    let has_attr = |ty: AttrType| {
        let code = u8::from(ty) as usize;
        (attr_mask[code / 64] & (1u64 << (code % 64))) != 0
    };
    if has_attr(AttrType::BGP_DOMAIN_PATH)
        && inner
            .iter()
            .any(|attribute| matches!(attribute.value, AttributeValue::DomainPath(_)))
    {
        let declared = afi.zip(safi).map(|(afi, safi)| (afi as u16, safi as u8));
        let families = DomainPathFamilies::from_attributes(&inner, declared);
        if let Some(warning) = domain_path_family_warning(families) {
            validation_warnings.push(warning);
        }
    }
    if has_attr(AttrType::BGP_PREFIX_SID) {
        let declared = afi.zip(safi).map(|(afi, safi)| (afi as u16, safi as u8));
        let context = PrefixSidRouteContext::from_attributes(&inner, declared);
        for attribute in &inner {
            if let AttributeValue::BgpPrefixSid(prefix_sid) = &attribute.value {
                validate_bgp_prefix_sid_route(prefix_sid, &context, &mut validation_warnings);
            }
        }
    }
    if has_attr(AttrType::NEXT_HOP_DEPENDENT_CHARACTERISTIC) {
        let declared = afi.zip(safi).map(|(afi, safi)| (afi as u16, safi as u8));
        validation_warnings.extend(nhc_attribute_warnings(&inner, declared));
    }
    if has_attr(AttrType::EXTENDED_COMMUNITIES)
        || has_attr(AttrType::IPV6_ADDRESS_SPECIFIC_EXTENDED_COMMUNITIES)
    {
        validation_warnings.extend(extended_community_attribute_warnings(&inner));
    }

    Ok(Attributes {
        inner,
        validation_warnings,
        attr_mask,
    })
}

/// Parse only the attributes a route projection reads, skipping every other attribute value.
///
/// Runs the same header validation and decoding as [`parse_attributes`]; the kept attributes
/// decode exactly as they would there, and no `Attributes` list is built.
pub(crate) fn parse_route_attributes(
    data: Bytes,
    asn_len: &AsnLength,
    add_path: bool,
    afi: Option<Afi>,
    safi: Option<Safi>,
    prefixes: Option<&[NetworkPrefix]>,
) -> Result<RouteAttributeParts, ParserError> {
    let mut parts = RouteAttributeParts::default();
    let mut seen_announced = false;
    let mut seen_withdrawn = false;
    parse_attributes_with(
        data,
        AttributeParseContext {
            asn_len,
            add_path,
            afi,
            safi,
            prefixes,
            family: afi.zip(safi),
        },
        Some(ROUTE_ATTRIBUTE_MASK),
        |value, _flag| match value {
            AttributeValue::AsPath(path) if parts.as_path.is_none() => parts.as_path = Some(path),
            AttributeValue::As4Path(path) if parts.as4_path.is_none() => {
                parts.as4_path = Some(path)
            }
            AttributeValue::Aggregator { asn, .. } if parts.aggregator_asn.is_none() => {
                parts.aggregator_asn = Some(asn);
            }
            AttributeValue::As4Aggregator { .. } => parts.as4_aggregator_present = true,
            AttributeValue::MpReachNlri(nlri) if !seen_announced => {
                seen_announced = true;
                parts.announced = nlri.prefixes;
            }
            AttributeValue::MpUnreachNlri(nlri) if !seen_withdrawn => {
                seen_withdrawn = true;
                parts.withdrawn = nlri.prefixes;
            }
            _ => {}
        },
    )?;
    Ok(parts)
}

/// The single attribute-section walker: header framing, length checks, validation findings and
/// per-type decoding live here. Callers choose which attribute types to decode (`keep`) and what
/// to do with each decoded [`Attribute`] (`emit`).
pub(crate) struct AttributeParseContext<'a> {
    asn_len: &'a AsnLength,
    add_path: bool,
    afi: Option<Afi>,
    safi: Option<Safi>,
    prefixes: Option<&'a [NetworkPrefix]>,
    /// Route family for attribute rules that need it even when the MP NLRI
    /// decoder reads the family from the attribute itself (BGP UPDATE).
    family: Option<(Afi, Safi)>,
}

pub(crate) fn parse_attributes_with<F>(
    mut data: Bytes,
    ctx: AttributeParseContext<'_>,
    keep_mask: Option<[u64; 4]>,
    mut emit: F,
) -> Result<(Vec<BgpValidationWarning>, [u64; 4]), ParserError>
where
    F: FnMut(AttributeValue, AttrFlags),
{
    let AttributeParseContext {
        asn_len,
        add_path,
        afi,
        safi,
        prefixes,
        family,
    } = ctx;
    let route_family = family.or(afi.zip(safi));
    // MRT TABLE_DUMP and TABLE_DUMP_V2 RIB entries pass explicit AFI/SAFI/prefix
    // context; BGP UPDATE attribute sections pass `(None, None, None)`.
    let is_update = afi.is_none() && safi.is_none() && prefixes.is_none();
    let mut validation = AttributeValidationState::new_for_context(is_update);
    // A handle on the whole attribute section, so an attribute that fails to parse can be kept
    // raw by re-slicing it, without cloning every attribute's bytes up front.
    let section = data.clone();

    // Set when an attribute header claims more bytes than the section has left; the trailing
    // fragment check below must not warn a second time for the same truncation.
    let mut header_overrun = false;
    while data.remaining() >= 3 {
        // each attribute is at least 3 bytes: flag(1) + type(1) + length(1)
        // thus the while loop condition is set to be at least 3 bytes to read.

        // has content to read
        let flag = AttrFlags::from_bits_retain(data.read_u8()?);
        let raw_attr_type = data.read_u8()?;
        let attr_length = match flag.contains(AttrFlags::EXTENDED) {
            false => data.read_u8()? as usize,
            true => data.read_u16()? as usize,
        };

        debug!(
            "reading attribute: type -- {:?}, length -- {}",
            raw_attr_type, attr_length
        );

        let attr_type = AttrType::from(raw_attr_type);

        let partial = validation.observe_header(raw_attr_type, attr_type, flag, attr_length);

        let bytes_left = data.remaining();

        if data.remaining() < attr_length {
            warn!(
                "{:?} attribute encodes a length ({}) that is longer than the remaining attribute data ({}). Skipping remaining attribute data for BGP message",
                attr_type, attr_length, bytes_left
            );
            validation.observe_length_overrun(attr_type, attr_length, bytes_left);
            header_overrun = true;
            // break and return already parsed attributes
            break;
        }

        // we know data has enough bytes to read, so we can split the bytes into a new Bytes object
        data.has_n_remaining(attr_length)?;
        // Everything the header promised is on the wire, so the attribute counts as present for
        // the mandatory-attribute check. A header whose length overruns the section returned
        // above and must not leave a bit set that reports a value which was never decoded.
        validation.mark_present(attr_type.into());
        if let Some(keep_mask) = keep_mask {
            let code = raw_attr_type as usize;
            if keep_mask[code / 64] & (1u64 << (code % 64)) == 0 {
                data.advance(attr_length);
                continue;
            }
        }
        let value_start = section.len() - data.len();
        let raw_code = u8::from(attr_type);

        // The attributes that make up nearly every record decode from a borrowed slice, which
        // skips the per-attribute `Bytes` split and its refcount traffic. Each stays in its own
        // branch: routing them through one dispatcher costs more than the split it saves.
        let warnings_before = validation.warning_count();
        let attr = if matches!(attr_type, AttrType::AS_PATH | AttrType::AS4_PATH) {
            let value = &section[value_start..value_start + attr_length];
            let path_len = match attr_type {
                AttrType::AS4_PATH => &AsnLength::Bits32,
                _ => asn_len,
            };
            let parsed = parse_as_path_slice(value, path_len);
            data.advance(attr_length);
            parsed.map(|path| match attr_type {
                AttrType::AS4_PATH => AttributeValue::As4Path(path),
                _ => AttributeValue::AsPath(path),
            })
        } else if attr_type == AttrType::ORIGIN {
            let value = &section[value_start..value_start + attr_length];
            data.advance(attr_length);
            parse_origin(value)
        } else if attr_type == AttrType::NEXT_HOP {
            let value = &section[value_start..value_start + attr_length];
            data.advance(attr_length);
            parse_next_hop(value, &afi)
        } else if attr_type == AttrType::MULTI_EXIT_DISCRIMINATOR {
            let value = &section[value_start..value_start + attr_length];
            data.advance(attr_length);
            parse_med(value)
        } else if attr_type == AttrType::LOCAL_PREFERENCE {
            let value = &section[value_start..value_start + attr_length];
            data.advance(attr_length);
            parse_local_pref(value)
        } else {
            let mut attr_data = data.split_to(attr_length);

            if let Some(t) = get_deprecated_attr_type(raw_code) {
                debug!("deprecated attribute type: {} - {}", raw_code, t);
                emit(
                    AttributeValue::Deprecated(AttrRaw {
                        code: raw_code,
                        bytes: attr_data,
                    }),
                    flag,
                );
                continue;
            }

            if matches!(attr_type, AttrType::Unknown(_)) {
                debug!("unknown attribute type: {}", raw_code);
                emit(
                    AttributeValue::Unknown(AttrRaw {
                        code: raw_code,
                        bytes: attr_data,
                    }),
                    flag,
                );
                continue;
            }

            if is_raw_retained_attr(attr_type) {
                debug!("raw-retained attribute type: {}", raw_code);
                emit(
                    AttributeValue::Raw(AttrRaw {
                        code: raw_code,
                        bytes: attr_data,
                    }),
                    flag,
                );
                continue;
            }

            match attr_type {
                // ORIGIN, NEXT_HOP, MED and LOCAL_PREF are handled above from a borrowed slice.
                AttrType::ATOMIC_AGGREGATE => Ok(AttributeValue::AtomicAggregate),
                AttrType::AGGREGATOR => parse_aggregator(attr_data, asn_len)
                    .map(|(asn, id)| AttributeValue::Aggregator { asn, id }),
                AttrType::ORIGINATOR_ID => parse_originator_id(attr_data),
                AttrType::CLUSTER_LIST => parse_clusters(attr_data),
                AttrType::MP_REACHABLE_NLRI => {
                    let mut nlri_warnings = Vec::new();
                    let result = parse_nlri_with_warnings(
                        attr_data,
                        &afi,
                        &safi,
                        &prefixes,
                        true,
                        add_path,
                        &mut nlri_warnings,
                    );
                    if keep_mask.is_none() {
                        validation.observe_nlri_warnings(nlri_warnings);
                    }
                    result
                }
                AttrType::MP_UNREACHABLE_NLRI => {
                    let mut nlri_warnings = Vec::new();
                    let result = parse_nlri_with_warnings(
                        attr_data,
                        &afi,
                        &safi,
                        &prefixes,
                        false,
                        add_path,
                        &mut nlri_warnings,
                    );
                    if keep_mask.is_none() {
                        validation.observe_nlri_warnings(nlri_warnings);
                    }
                    result
                }
                AttrType::AS4_AGGREGATOR => parse_as4_aggregator(attr_data)
                    .map(|(asn, id)| AttributeValue::As4Aggregator { asn, id }),

                // communities
                AttrType::COMMUNITIES => parse_regular_communities(attr_data),
                AttrType::LARGE_COMMUNITIES => parse_large_communities(attr_data),
                AttrType::EXTENDED_COMMUNITIES if attr_length == 0 => Err(ParserError::ParseError(
                    "zero-length EXTENDED_COMMUNITIES attribute".to_string(),
                )),
                AttrType::EXTENDED_COMMUNITIES => parse_extended_community(attr_data),
                AttrType::IPV6_ADDRESS_SPECIFIC_EXTENDED_COMMUNITIES => {
                    parse_ipv6_extended_community(attr_data)
                }
                AttrType::DEVELOPMENT => {
                    let mut value = vec![];
                    for _i in 0..attr_length {
                        value.push(attr_data.read_u8()?);
                    }
                    Ok(AttributeValue::Development(value))
                }
                AttrType::ONLY_TO_CUSTOMER => parse_only_to_customer(attr_data),
                AttrType::AIGP => parse_aigp(attr_data, &mut validation.warnings),
                AttrType::TUNNEL_ENCAPSULATION => {
                    parse_tunnel_encapsulation_attribute_with_context(
                        attr_data,
                        route_family.map(|(afi, _)| afi),
                        route_family.map(|(_, safi)| safi),
                        &mut validation.warnings,
                    )
                }
                AttrType::TRAFFIC_ENGINEERING => parse_traffic_engineering(attr_data),
                AttrType::BGP_LS_ATTRIBUTE => parse_link_state_attribute(attr_data),
                AttrType::BGP_DOMAIN_PATH => parse_domain_path(attr_data),
                AttrType::BGPSEC_PATH => parse_bgpsec_path(attr_data, &mut validation.warnings),
                AttrType::NEXT_HOP_DEPENDENT_CHARACTERISTIC => {
                    parse_nhc(attr_data, &mut validation.warnings)
                }
                AttrType::SFP_ATTRIBUTE => parse_sfp(attr_data),
                AttrType::BFD_DISCRIMINATOR => parse_bfd_discriminator(attr_data),
                AttrType::BGP_PREFIX_SID => {
                    parse_bgp_prefix_sid_with_warnings(attr_data, &mut validation.warnings)
                }
                AttrType::BIER => parse_bier(attr_data, &mut validation.warnings),
                _ => Err(ParserError::Unsupported(format!(
                    "unsupported attribute type: {attr_type:?}"
                ))),
            }
        };

        match attr {
            Ok(value) => {
                // A selective consumer (the route projection) discards validation findings, so
                // it does not pay for the value-level observations or the type self-check either.
                if keep_mask.is_none() {
                    assert_eq!(attr_type, value.attr_type());
                    match &value {
                        AttributeValue::AsPath(path) => {
                            validation.observe_as_path(AttrType::AS_PATH, path);
                        }
                        AttributeValue::As4Path(path) => {
                            validation.observe_as_path(AttrType::AS4_PATH, path);
                            // RFC 6793 §6: confederation segments are discarded
                            // from AS4_PATH at merge time; keep the attribute
                            // lossless and report the count instead.
                            let removed = path
                                .segments
                                .iter()
                                .filter(|segment| {
                                    matches!(
                                        segment,
                                        AsPathSegment::ConfedSequence(_)
                                            | AsPathSegment::ConfedSet(_)
                                    )
                                })
                                .count();
                            if removed > 0 {
                                validation.add_warning(
                                    BgpValidationWarning::As4PathConfedSegmentsDiscarded {
                                        removed,
                                    },
                                );
                            }
                        }
                        AttributeValue::NextHop(next_hop) => {
                            validation.observe_next_hop(*next_hop);
                        }
                        AttributeValue::Aggregator { asn, .. } => {
                            validation.observe_aggregator(AttrType::AGGREGATOR, *asn);
                        }
                        AttributeValue::As4Aggregator { asn, .. } => {
                            validation.observe_aggregator(AttrType::AS4_AGGREGATOR, *asn);
                        }
                        AttributeValue::MpReachNlri(nlri) => {
                            validation.observe_mp_reach_next_hop(nlri, prefixes.is_some());
                        }
                        _ => {}
                    }
                }
                emit(value, flag);
            }
            Err(e) => {
                // A decoder that already recorded its specific structural
                // failure warning for this error (for example a TruncatedMsg
                // paired with a treat-as-withdraw warning) does not also get
                // the generic attribute error with a different action. Other
                // warnings recorded earlier (for example a SHOULD-level
                // finding on a previous NLRI entry) do not suppress it.
                let specific_failure = validation
                    .warnings_since(warnings_before)
                    .iter()
                    .any(|warning| decode_error_warning_reported(warning, &e));
                if !specific_failure {
                    validation.observe_parse_error(attr_type, partial, &e);
                }
                emit(
                    AttributeValue::Raw(AttrRaw {
                        code: raw_code,
                        bytes: section.slice(value_start..value_start + attr_length),
                    }),
                    flag,
                );
                continue;
            }
        };
    }

    // A fragment shorter than an attribute header is dropped by the loop condition. It is a
    // malformed attribute list, not an empty attribute section, so the UPDATE must not read as
    // a clean End-of-RIB marker.
    if !header_overrun && !data.is_empty() {
        validation.observe_trailing_header_fragment(data.remaining());
    }

    let (validation_warnings, attr_mask) = validation.finish();
    Ok((validation_warnings, attr_mask))
}

/// Re-run the family-dependent Prefix-SID rules for an UPDATE that carries
/// classic IPv4 unicast NLRI without MP_REACH_NLRI: the attribute section was
/// decoded before the NLRI family was known, so the family is (1, 1) here.
pub(crate) fn validate_prefix_sid_classic_nlri(attributes: &mut crate::models::Attributes) {
    if !attributes.has_attr(AttrType::BGP_PREFIX_SID) {
        return;
    }
    let context = PrefixSidRouteContext::from_attributes(&attributes.inner, Some((1, 1)));
    let mut warnings = Vec::new();
    for attribute in &attributes.inner {
        if let AttributeValue::BgpPrefixSid(prefix_sid) = &attribute.value {
            validate_bgp_prefix_sid_route(prefix_sid, &context, &mut warnings);
        }
    }
    for warning in warnings {
        attributes.add_validation_warning(warning);
    }
}

/// Whether any route in this NLRI carries an ADD-PATH identifier (RFC 7911).
///
/// The wire format has no flag for it: the encoder has to infer the state from
/// the routes themselves, exactly as a decoder is told the state out of band.
fn has_path_id(nlri: &Nlri) -> bool {
    nlri.prefixes.iter().any(|p| p.path_id.is_some())
        || nlri
            .labeled_prefixes
            .as_ref()
            .is_some_and(|prefixes| prefixes.iter().any(|p| p.path_id.is_some()))
        || nlri
            .evpn_nlris
            .as_ref()
            .is_some_and(|routes| routes.iter().any(|r| r.path_id.is_some()))
        || nlri
            .ct_nlris
            .as_ref()
            .is_some_and(|routes| routes.iter().any(|r| r.path_id.is_some()))
        || nlri
            .flowspec_nlris
            .as_ref()
            .is_some_and(|rules| rules.iter().any(|r| r.path_id.is_some()))
}

/// The record context a TABLE_DUMP_V2 RIB entry provides to decide whether an
/// `MP_REACH_NLRI` attribute can be written in the abbreviated RFC 6396 §4.3.4
/// form (next-hop length + next hop only) without losing decoded content.
#[derive(Clone, Copy)]
pub(crate) struct RibMpReachOuter<'a> {
    pub afi: Afi,
    pub safi: Safi,
    pub prefix: &'a NetworkPrefix,
    pub entry_path_id: Option<u32>,
}

/// Whether a decoded `MP_REACH_NLRI` inside a TABLE_DUMP_V2 RIB entry can be
/// written in the abbreviated RFC 6396 §4.3.4 form.
///
/// It must carry the same family as the record, no other NLRI collection, and
/// exactly the outer prefix with the path identifier the record header (or RIB
/// entry header, for the AFI-specific ADD-PATH subtypes) carries. Anything
/// else is written in full UPDATE form so the decoded value round-trips.
fn rib_mp_reach_is_abbreviated(nlri: &Nlri, outer: Option<&RibMpReachOuter<'_>>) -> bool {
    let Some(outer) = outer else {
        return false;
    };
    if nlri.afi != outer.afi || nlri.safi != outer.safi {
        return false;
    }
    let only_prefixes = nlri.labeled_prefixes.as_ref().is_none_or(|v| v.is_empty())
        && nlri.link_state_nlris.as_ref().is_none_or(|v| v.is_empty())
        && nlri.flowspec_nlris.as_ref().is_none_or(|v| v.is_empty())
        && nlri.evpn_nlris.as_ref().is_none_or(|v| v.is_empty())
        && nlri.ct_nlris.as_ref().is_none_or(|v| v.is_empty());
    if !only_prefixes {
        return false;
    }
    let [prefix] = nlri.prefixes.as_slice() else {
        return false;
    };
    // RIB_*_ADDPATH carries the path id in the RIB entry header rather than
    // the record prefix; abbreviated MP_REACH decoding copies the record
    // prefix with path_id None. Accept either form only when it agrees with
    // the header path id; a differing inner id stays in full UPDATE form.
    let path_id_matches = match outer.prefix.path_id {
        Some(path_id) => prefix.path_id == Some(path_id),
        None => match outer.entry_path_id {
            Some(entry_path_id) => {
                prefix.path_id.is_none() || prefix.path_id == Some(entry_path_id)
            }
            None => prefix.path_id.is_none(),
        },
    };
    prefix.prefix == outer.prefix.prefix && path_id_matches
}

impl Attribute {
    /// Append the wire representation of this attribute to `buf`.
    ///
    /// The length-field width follows the attribute's EXTENDED_LENGTH flag; a
    /// value that does not fit the resulting field yields
    /// [`EncodingError::ValueTooLarge`] instead of being truncated.
    ///
    /// # Atomicity
    ///
    /// This method writes into the caller's buffer incrementally and does not
    /// roll back on error. If it returns an error, `buf` may already contain
    /// the flag/type octets or part of the value. Use [`Attribute::encode`]
    /// when an error must leave no output; that method encodes into a fresh
    /// buffer that is discarded on failure. BGP-LS descriptor validation runs
    /// before the descriptor bytes are appended where practical, but this
    /// generic API does not promise transactional semantics.
    pub fn encode_to(&self, asn_len: AsnLength, buf: &mut BytesMut) -> Result<(), EncodingError> {
        self.encode_to_impl(asn_len, buf, false, None)
    }

    /// Encode for a TABLE_DUMP_V2 RIB entry: MP_REACH_NLRI uses the abbreviated
    /// RIB form of RFC 6396 §4.3.4.
    pub(crate) fn encode_to_rib(
        &self,
        asn_len: AsnLength,
        buf: &mut BytesMut,
        outer: Option<RibMpReachOuter<'_>>,
    ) -> Result<(), EncodingError> {
        self.encode_to_impl(asn_len, buf, true, outer)
    }

    fn encode_to_impl(
        &self,
        asn_len: AsnLength,
        buf: &mut BytesMut,
        rib_form: bool,
        outer: Option<RibMpReachOuter<'_>>,
    ) -> Result<(), EncodingError> {
        buf.put_u8(self.flag.bits());
        buf.put_u8(self.value.attr_code());

        let write_value = |b: &mut BytesMut| -> Result<(), EncodingError> {
            match &self.value {
                AttributeValue::Origin(v) => b.put_slice(&encode_origin(v)),
                // AS_PATH segment width follows the session's AS number length.
                AttributeValue::AsPath(path) => {
                    encode_as_path(path, asn_len, b)?;
                }
                // AS4_PATH segments are 4-octet by definition (RFC 6793 §4.2),
                // independent of the session's AS number length.
                AttributeValue::As4Path(path) => {
                    encode_as_path(path, AsnLength::Bits32, b)?;
                }
                AttributeValue::NextHop(v) => b.put_slice(&encode_next_hop(v)),
                AttributeValue::MultiExitDiscriminator(v) => b.put_slice(&encode_med(*v)),
                AttributeValue::LocalPreference(v) => b.put_slice(&encode_local_pref(*v)),
                AttributeValue::OnlyToCustomer(v) => {
                    b.put_slice(&encode_only_to_customer(v.into()))
                }
                AttributeValue::AtomicAggregate => {}
                AttributeValue::Aggregator { asn, id } => {
                    b.put_slice(&encode_aggregator(asn, &IpAddr::from(*id), asn_len)?)
                }
                AttributeValue::As4Aggregator { asn, id } => b.put_slice(&encode_aggregator(
                    asn,
                    &IpAddr::from(*id),
                    AsnLength::Bits32,
                )?),
                AttributeValue::Communities(v) => b.put_slice(&encode_regular_communities(v)),
                AttributeValue::ExtendedCommunities(v) => {
                    b.put_slice(&encode_extended_communities(v)?)
                }
                AttributeValue::LargeCommunities(v) => b.put_slice(&encode_large_communities(v)),
                AttributeValue::Ipv6AddressSpecificExtendedCommunities(v) => {
                    b.put_slice(&encode_ipv6_extended_communities(v))
                }
                AttributeValue::OriginatorId(v) => {
                    b.put_slice(&encode_originator_id(&IpAddr::from(*v)))
                }
                AttributeValue::Clusters(v) => b.put_slice(&encode_clusters(v)),
                AttributeValue::MpReachNlri(v) => {
                    if rib_form && rib_mp_reach_is_abbreviated(v, outer.as_ref()) {
                        encode_rib_mp_reach(v, b)?;
                    } else {
                        let outer_add_path = rib_form
                            && outer.as_ref().is_some_and(|outer| {
                                outer.prefix.path_id.is_some() || outer.entry_path_id.is_some()
                            });
                        let add_path = if outer_add_path
                            && matches!(v.afi, Afi::Ipv4 | Afi::Ipv6)
                            && !matches!(v.safi, Safi::LinkState | Safi::LinkStateVpn)
                        {
                            true
                        } else {
                            has_path_id(v)
                        };
                        encode_nlri(v, true, add_path, b)?;
                    }
                }
                AttributeValue::MpUnreachNlri(v) => {
                    encode_nlri(v, false, has_path_id(v), b)?;
                }
                AttributeValue::LinkState(v) => encode_link_state_attribute(v, b)?,
                AttributeValue::TunnelEncapsulation(v) => {
                    encode_tunnel_encapsulation_attribute(v, b)?
                }
                AttributeValue::TrafficEngineering(v) => encode_traffic_engineering(v, b)?,
                AttributeValue::DomainPath(v) => encode_domain_path(v, b)?,
                AttributeValue::BgpsecPath(v) => encode_bgpsec_path(v, b)?,
                AttributeValue::Nhc(v) => encode_nhc(v, b)?,
                AttributeValue::BfdDiscriminator(v) => encode_bfd_discriminator(v, b)?,
                AttributeValue::BgpPrefixSid(v) => encode_bgp_prefix_sid(v, b)?,
                AttributeValue::Bier(v) => encode_bier(v, b)?,
                AttributeValue::Sfp(v) => encode_sfp(v, b)?,
                AttributeValue::Development(v) => b.put_slice(v),
                AttributeValue::Raw(v) => b.put_slice(&v.bytes),
                AttributeValue::Deprecated(v) => b.put_slice(&v.bytes),
                AttributeValue::Unknown(v) => b.put_slice(&v.bytes),
                AttributeValue::Aigp(v) => b.put_slice(&encode_aigp(v)?),
                AttributeValue::AttrSet(_v) => {
                    return Err(EncodingError::unencodable(
                        "ATTR_SET attribute",
                        "encoding not implemented",
                    ));
                }
            }
            Ok(())
        };

        match self.is_extended() {
            false => with_u8_len(buf, "BGP attribute value length", write_value),
            true => with_u16_len(buf, "BGP attribute value length (extended)", write_value),
        }
    }

    /// Encode this attribute into a fresh buffer.
    pub fn encode(&self, asn_len: AsnLength) -> Result<Bytes, EncodingError> {
        let mut buf = BytesMut::new();
        self.encode_to(asn_len, &mut buf)?;
        Ok(buf.freeze())
    }
}

impl Attributes {
    /// Append the wire representation of all attributes to `buf`.
    ///
    /// Encoding stops at the first failing attribute. Earlier attributes, and
    /// any partial bytes of the failing one, remain in `buf`; use
    /// [`Attributes::encode`] when an error must leave no output.
    pub fn encode_to(&self, asn_len: AsnLength, buf: &mut BytesMut) -> Result<(), EncodingError> {
        for attr in &self.inner {
            // RFC 10005 §4: a sole negative Link Bandwidth community is
            // ignored; omit the emptied attribute instead of emitting an
            // invalid zero-length EXTENDED_COMMUNITIES attribute.
            if matches!(&attr.value, AttributeValue::ExtendedCommunities(v) if v.is_empty()) {
                continue;
            }
            attr.encode_to(asn_len, buf)?;
        }
        Ok(())
    }

    /// Append the TABLE_DUMP_V2 RIB-entry attribute encoding to `buf`
    /// (MP_REACH_NLRI in the abbreviated RFC 6396 §4.3.4 form).
    pub(crate) fn encode_to_rib(
        &self,
        asn_len: AsnLength,
        buf: &mut BytesMut,
        outer: Option<RibMpReachOuter<'_>>,
    ) -> Result<(), EncodingError> {
        for attr in &self.inner {
            if matches!(&attr.value, AttributeValue::ExtendedCommunities(v) if v.is_empty()) {
                continue;
            }
            attr.encode_to_rib(asn_len, buf, outer)?;
        }
        Ok(())
    }

    /// Encode all attributes into a fresh buffer.
    pub fn encode(&self, asn_len: AsnLength) -> Result<Bytes, EncodingError> {
        let mut buf = BytesMut::new();
        self.encode_to(asn_len, &mut buf)?;
        Ok(buf.freeze())
    }

    /// Set the EXTENDED length flag on every attribute whose body no longer fits in one octet when
    /// encoded at `asn_len`.
    ///
    /// A BMP message is parsed at the session's AS number width. Converting it to a 4-octet MRT
    /// BGP4MP message can widen AS_PATH past 255 octets, and the copied attribute flag has to
    /// follow the new width.
    pub(crate) fn promote_extended_flags(&mut self, asn_len: AsnLength) {
        for attr in &mut self.inner {
            if attr.is_extended() {
                continue;
            }
            match attr.encode(asn_len) {
                Ok(_) => {}
                Err(EncodingError::ValueTooLarge { .. }) => {
                    attr.flag.insert(AttrFlags::EXTENDED);
                }
                Err(_) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unknwon_attribute_type() {
        let data = Bytes::from(vec![0x40, 0xFE, 0x00]);
        let asn_len = AsnLength::Bits16;
        let add_path = false;
        let afi = None;
        let safi = None;
        let prefixes = None;
        let attributes = parse_attributes(data, &asn_len, add_path, afi, safi, prefixes);
        assert!(attributes.is_ok());
        let attributes = attributes.unwrap();
        assert_eq!(attributes.inner.len(), 1);
        assert_eq!(
            attributes.inner[0].value.attr_type(),
            AttrType::Unknown(254)
        );
    }

    #[test]
    fn truncated_attribute_not_present() {
        // ORIGIN header (flags 0x40, type 1, declared length 2) with no value bytes behind it.
        let data = Bytes::from(vec![0x40, 0x01, 0x02]);
        let mut attributes = parse_attributes(data, &AsnLength::Bits16, false, None, None, None)
            .expect("a truncated trailing attribute is skipped, not an error");

        assert!(
            !attributes.has_attr(AttrType::ORIGIN),
            "ORIGIN never produced a value, so it must not be reported present"
        );

        // The callers run this once the NLRI is known; an announcement without ORIGIN is missing it.
        attributes.check_mandatory_attributes(true, true);
        assert!(
            attributes.validation_warnings().iter().any(|w| matches!(
                w,
                BgpValidationWarning::MissingWellKnownAttribute {
                    attr_type: AttrType::ORIGIN
                }
            )),
            "a truncated ORIGIN must be reported missing, got {:?}",
            attributes.validation_warnings()
        );
    }

    #[test]
    fn test_trailing_short_attribute_header_records_warning() {
        // One or two bytes cannot form an attribute header (flags + type + length).
        for data in [vec![0x80u8], vec![0x80, 0x0f]] {
            let attributes = parse_attributes(
                Bytes::from(data),
                &AsnLength::Bits16,
                false,
                None,
                None,
                None,
            )
            .expect("a short trailing fragment is reported, not an error");
            assert!(
                attributes
                    .validation_warnings()
                    .iter()
                    .any(|warning| matches!(
                        warning,
                        BgpValidationWarning::MalformedAttributeList { .. }
                    )),
                "expected MalformedAttributeList, got {:?}",
                attributes.validation_warnings()
            );
        }
    }

    #[test]
    fn test_rfc7606_attribute_flags_error() {
        // Create an ORIGIN attribute with wrong flags (should be transitive, not optional)
        let data = Bytes::from(vec![0x80, 0x01, 0x01, 0x00]); // Optional flag set incorrectly
        let asn_len = AsnLength::Bits16;
        let add_path = false;
        let afi = None;
        let safi = None;
        let prefixes = None;

        let attributes = parse_attributes(data, &asn_len, add_path, afi, safi, prefixes).unwrap();

        // Should have validation warning for incorrect flags
        assert!(attributes.has_validation_warnings());
        let warnings = attributes.validation_warnings();
        // Will have attribute flags error + missing mandatory attributes
        assert!(!warnings.is_empty());

        match &warnings[0] {
            BgpValidationWarning::AttributeFlagsError { attr_type, .. } => {
                assert_eq!(*attr_type, AttrType::ORIGIN);
            }
            _ => panic!("Expected AttributeFlagsError warning"),
        }
    }

    #[test]
    fn test_rfc7606_missing_mandatory_attribute() {
        // Attributes with only LOCAL_PREF (missing ORIGIN, AS_PATH, NEXT_HOP)
        let data = Bytes::from(vec![
            0x40, 0x05, 0x04, 0x00, 0x00, 0x00, 0x64, // LOCAL_PREF = 100
        ]);
        let asn_len = AsnLength::Bits16;
        let add_path = false;
        let afi = None;
        let safi = None;
        let prefixes = None;

        let mut attributes =
            parse_attributes(data, &asn_len, add_path, afi, safi, prefixes).unwrap();
        // Manually trigger mandatory check as an announcement with standard NLRI
        attributes.check_mandatory_attributes(true, true);

        // Should have warnings for missing mandatory attributes
        assert!(attributes.has_validation_warnings());
        let warnings = attributes.validation_warnings();
        // LOCAL_PREF is not a withdrawal, so ORIGIN, AS_PATH, NEXT_HOP are required
        assert_eq!(warnings.len(), 3); // ORIGIN, AS_PATH, NEXT_HOP

        for warning in warnings {
            match warning {
                BgpValidationWarning::MissingWellKnownAttribute { attr_type } => {
                    assert!(matches!(
                        attr_type,
                        AttrType::ORIGIN | AttrType::AS_PATH | AttrType::NEXT_HOP
                    ));
                }
                _ => panic!("Expected MissingWellKnownAttribute warning"),
            }
        }
    }

    #[test]
    fn test_mp_reach_no_next_hop() {
        // Attributes with MP_REACH_NLRI (missing ORIGIN, AS_PATH)
        // MP_REACH_NLRI is type 14 (0x0E).
        // We just need a dummy MP_REACH_NLRI.
        let data = Bytes::from(vec![
            0x80, 0x0E, 0x06, 0x00, 0x01, 0x01, // AFI=1, SAFI=1
            0x00, // Next Hop Len = 0 (invalid for parsing, but enough to trigger logic)
            0x00, // Reserved
            0x00, // NLRI
        ]);
        let asn_len = AsnLength::Bits16;
        let add_path = false;
        let afi = None;
        let safi = None;
        let prefixes = None;

        let mut attributes =
            parse_attributes(data, &asn_len, add_path, afi, safi, prefixes).unwrap();
        // Manually trigger mandatory check as an announcement but NO standard NLRI (MP only)
        attributes.check_mandatory_attributes(true, false);

        // Should NOT have NEXT_HOP warning because MP_REACH_NLRI is present and has_standard_nlri is false
        let warnings = attributes.validation_warnings();
        let has_next_hop_warning = warnings.iter().any(|w| {
            matches!(
                w,
                BgpValidationWarning::MissingWellKnownAttribute {
                    attr_type: AttrType::NEXT_HOP
                }
            )
        });
        assert!(!has_next_hop_warning);
    }

    #[test]
    fn test_pure_withdrawal_no_warnings() {
        // Empty attributes - pure withdrawal
        let data = Bytes::from(vec![]);
        let asn_len = AsnLength::Bits16;
        let add_path = false;
        let afi = None;
        let safi = None;
        let prefixes = None;

        let mut attributes =
            parse_attributes(data, &asn_len, add_path, afi, safi, prefixes).unwrap();
        // Manually trigger mandatory check as a withdrawal
        attributes.check_mandatory_attributes(false, false);

        // Should have NO warnings
        assert!(!attributes.has_validation_warnings());

        // Attributes with only MP_UNREACH_NLRI - pure withdrawal
        let data = Bytes::from(vec![
            0x80, 0x0F, 0x03, 0x00, 0x01, 0x01, // AFI=1, SAFI=1
        ]);
        let mut attributes =
            parse_attributes(data, &asn_len, add_path, afi, safi, prefixes).unwrap();
        attributes.check_mandatory_attributes(false, false);
        assert!(!attributes.has_validation_warnings());
    }

    #[test]
    fn test_rfc7606_duplicate_attribute() {
        // Create two ORIGIN attributes
        let data = Bytes::from(vec![
            0x40, 0x01, 0x01, 0x00, // First ORIGIN attribute
            0x40, 0x01, 0x01, 0x01, // Second ORIGIN attribute (duplicate)
        ]);
        let asn_len = AsnLength::Bits16;
        let add_path = false;
        let afi = None;
        let safi = None;
        let prefixes = None;

        let attributes = parse_attributes(data, &asn_len, add_path, afi, safi, prefixes).unwrap();

        // Should have warning for duplicate attribute
        assert!(attributes.has_validation_warnings());
        let warnings = attributes.validation_warnings();

        // Should have at least one duplicate attribute warning
        let has_duplicate_warning = warnings
            .iter()
            .any(|w| matches!(w, BgpValidationWarning::DuplicateAttribute { .. }));
        assert!(has_duplicate_warning);
    }

    #[test]
    fn test_attribute_type_boundaries() {
        let asn_len = AsnLength::Bits16;
        let add_path = false;
        let afi = None;
        let safi = None;
        let prefixes = None;

        // Required attributes for valid BGP message
        const REQUIRED_ATTRS: &[u8] = &[
            0x40, 0x01, 0x01, 0x00, // origin
            0x40, 0x02, 0x00, // as_path
            0x40, 0x03, 0x04, 0x01, 0x02, 0x03, 0x04, // next_hop
        ];

        // Test highest (development) attribute type
        let mut data = REQUIRED_ATTRS.to_vec();
        data.extend_from_slice(&[0x40, 0xFF, 0x01, 0x00]); // development
        let data = Bytes::from(data);

        let attributes = parse_attributes(data, &asn_len, add_path, afi, safi, prefixes).unwrap();

        assert!(attributes.has_attr(AttrType::DEVELOPMENT));
        assert!(!attributes.has_validation_warnings());

        // Test lowest (reserved) attribute type
        let mut data = REQUIRED_ATTRS.to_vec();
        data.extend_from_slice(&[0x40, 0x00, 0x01, 0x01]); // reserved
        let data = Bytes::from(data);

        let attributes = parse_attributes(data, &asn_len, add_path, afi, safi, prefixes).unwrap();

        assert!(attributes.inner.iter().any(|attr| {
            matches!(
                &attr.value,
                AttributeValue::Raw(raw)
                    if raw.code == u8::from(AttrType::RESERVED)
                        && raw.bytes == Bytes::from_static(&[0x01])
            )
        }));
        assert!(!attributes.validation_warnings.iter().any(|vw| {
            matches!(vw, BgpValidationWarning::OptionalAttributeError { attr_type, reason:_ } if *attr_type == AttrType::RESERVED)
        }));
    }

    #[test]
    fn test_raw_retention_for_known_unsupported_attribute() {
        let data = Bytes::from(vec![0x80, 0x16, 0x03, 0xaa, 0xbb, 0xcc]); // PMSI_TUNNEL
        let attributes =
            parse_attributes(data, &AsnLength::Bits16, false, None, None, None).unwrap();

        assert_eq!(attributes.inner.len(), 1);
        match &attributes.inner[0].value {
            AttributeValue::Raw(raw) => {
                assert_eq!(raw.code, 22);
                assert_eq!(raw.attr_type(), AttrType::PMSI_TUNNEL);
                assert_eq!(raw.bytes, Bytes::from_static(&[0xaa, 0xbb, 0xcc]));
            }
            value => panic!("expected Raw, got {value:?}"),
        }
        assert_eq!(
            attributes.encode(AsnLength::Bits16).unwrap(),
            Bytes::from_static(&[0x80, 0x16, 0x03, 0xaa, 0xbb, 0xcc])
        );
    }

    #[test]
    fn test_deprecated_code_13_retained_as_deprecated() {
        let data = Bytes::from(vec![0x80, 0x0d, 0x04, 0x01, 0x02, 0x03, 0x04]);
        let attributes =
            parse_attributes(data, &AsnLength::Bits16, false, None, None, None).unwrap();

        assert_eq!(attributes.inner.len(), 1);
        match &attributes.inner[0].value {
            AttributeValue::Deprecated(raw) => {
                assert_eq!(raw.code, 13);
                assert_eq!(raw.attr_type(), AttrType::Unknown(13));
                assert_eq!(raw.bytes, Bytes::from_static(&[0x01, 0x02, 0x03, 0x04]));
            }
            value => panic!("expected Deprecated, got {value:?}"),
        }
        assert_eq!(
            attributes.encode(AsnLength::Bits16).unwrap(),
            Bytes::from_static(&[0x80, 0x0d, 0x04, 0x01, 0x02, 0x03, 0x04])
        );
    }

    #[test]
    fn test_malformed_typed_attribute_falls_back_to_raw() {
        let data = Bytes::from(vec![0x40, 0x03, 0x03, 0x01, 0x02, 0x03]); // NEXT_HOP length must be 4
        let attributes =
            parse_attributes(data, &AsnLength::Bits16, false, None, None, None).unwrap();

        assert!(attributes.has_validation_warnings());
        match &attributes.inner[0].value {
            AttributeValue::Raw(raw) => {
                assert_eq!(raw.code, 3);
                assert_eq!(raw.attr_type(), AttrType::NEXT_HOP);
                assert_eq!(raw.bytes, Bytes::from_static(&[0x01, 0x02, 0x03]));
            }
            value => panic!("expected Raw fallback, got {value:?}"),
        }
        assert_eq!(
            attributes.encode(AsnLength::Bits16).unwrap(),
            Bytes::from_static(&[0x40, 0x03, 0x03, 0x01, 0x02, 0x03])
        );
    }

    #[test]
    fn test_malformed_attribute_after_others_keeps_its_own_bytes() {
        let data = Bytes::from(
            [
                // ORIGIN IGP
                &[0x40, 0x01, 0x01, 0x00][..],
                // NEXT_HOP with an extended length of 3 (must be 4)
                &[0x50, 0x03, 0x00, 0x03, 0x0a, 0x0b, 0x0c],
                // MED 7
                &[0x80, 0x04, 0x04, 0x00, 0x00, 0x00, 0x07],
            ]
            .concat(),
        );
        let attributes =
            parse_attributes(data, &AsnLength::Bits16, false, None, None, None).unwrap();

        assert_eq!(attributes.inner.len(), 3);
        assert_eq!(
            attributes.inner[0].value,
            AttributeValue::Origin(Origin::IGP)
        );
        match &attributes.inner[1].value {
            AttributeValue::Raw(raw) => {
                assert_eq!(raw.code, 3);
                assert_eq!(raw.bytes, Bytes::from_static(&[0x0a, 0x0b, 0x0c]));
            }
            value => panic!("expected Raw fallback, got {value:?}"),
        }
        assert_eq!(
            attributes.inner[2].value,
            AttributeValue::MultiExitDiscriminator(7)
        );
    }

    #[test]
    fn test_all_raw_retained_attribute_codes_parse_and_round_trip() {
        let raw_codes = [0, 22, 24, 27, 128];

        for code in raw_codes {
            let wire = vec![0xc0, code, 0x02, 0xaa, 0xbb];
            let attributes = parse_attributes(
                Bytes::from(wire.clone()),
                &AsnLength::Bits16,
                false,
                None,
                None,
                None,
            )
            .unwrap();
            assert_eq!(attributes.inner.len(), 1, "code {code}");
            match &attributes.inner[0].value {
                AttributeValue::Raw(raw) => {
                    assert_eq!(raw.code, code);
                    assert_eq!(raw.bytes, Bytes::from_static(&[0xaa, 0xbb]));
                }
                value => panic!("expected Raw for code {code}, got {value:?}"),
            }
            assert!(attributes.has_attr(AttrType::from(code)), "code {code}");
            assert_eq!(
                attributes.encode(AsnLength::Bits16).unwrap(),
                Bytes::from(wire)
            );
        }
    }

    #[test]
    fn test_unassigned_attribute_code_retained_as_unknown() {
        let wire = vec![0xc0, 0x7f, 0x02, 0xaa, 0xbb];
        let attributes = parse_attributes(
            Bytes::from(wire.clone()),
            &AsnLength::Bits16,
            false,
            None,
            None,
            None,
        )
        .unwrap();

        assert_eq!(attributes.inner.len(), 1);
        match &attributes.inner[0].value {
            AttributeValue::Unknown(raw) => {
                assert_eq!(raw.code, 0x7f);
                assert_eq!(raw.attr_type(), AttrType::Unknown(0x7f));
                assert_eq!(raw.bytes, Bytes::from_static(&[0xaa, 0xbb]));
            }
            value => panic!("expected Unknown, got {value:?}"),
        }
        assert!(attributes.has_attr(AttrType::Unknown(0x7f)));
        assert_eq!(
            attributes.encode(AsnLength::Bits16).unwrap(),
            Bytes::from(wire)
        );
    }

    #[test]
    fn test_structured_tlv_attributes_parse_and_round_trip() {
        let cases = [
            (
                vec![0xc0, 0x26, 0x05, 0x01, 0x01, 0x02, 0x03, 0x04],
                "BFD Discriminator",
            ),
            (
                vec![0xc0, 0x28, 0x05, 0x7f, 0x00, 0x02, 0xaa, 0xbb],
                "BGP Prefix-SID",
            ),
            (
                vec![0xc0, 0x29, 0x06, 0x12, 0x34, 0x00, 0x02, 0xde, 0xad],
                "BIER",
            ),
            (vec![0xc0, 0x25, 0x05, 0x7f, 0x00, 0x02, 0xde, 0xad], "SFP"),
            (
                vec![
                    0xc0, 0x24, 0x0f, // BGP Domain Path, 15-octet value
                    0x02, // segment: 2 domains
                    0x00, 0x00, 0x00, 0x0A, 0x00, 0x02, 0x80, // ASN 10 / 2 / 128
                    0x00, 0x00, 0x00, 0x0B, 0x00, 0x03, 0x46, // ASN 11 / 3 / 70
                ],
                "BGP Domain Path",
            ),
            (
                vec![
                    0xc0, 0x27, 0x14, // Next Hop-Dependent Characteristics, 20-octet value
                    0x00, 0x01, // AFI: IPv4
                    0x01, // SAFI: unicast
                    0x04, // Next Hop Len: 4
                    0xc0, 0x00, 0x02, 0x01, // Next Hop: 192.0.2.1
                    0x00, 0x03, 0x00, 0x08, // Characteristic Code 3 (BGPID), Length 8
                    0xc0, 0x00, 0x02, 0x09, 0x00, 0x00, 0xfd, 0xe8,
                ],
                "NHC",
            ),
            (
                vec![
                    0x80, 0x21, 0x25, // BGPsec_PATH, 37-octet value
                    0x00, 0x08, // Secure_Path Length: 8 (2 + one 6-octet segment)
                    0x01, 0x00, 0x00, 0x00, 0xfc, 0x00, // pCount 1, Flags 0, AS 64512
                    0x00, 0x1d, // Signature_Block Length: 29 (2 + 1 + 26)
                    0x01, // Algorithm Suite 1
                    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
                    0x11, // SKI (20 octets)
                    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x00, 0x04, 0xaa,
                    0xbb, 0xcc, 0xdd, // Signature Length 4 + signature
                ],
                "BGPsec_PATH",
            ),
        ];

        for (wire, name) in cases {
            let data = Bytes::from(wire.clone());
            let attributes =
                parse_attributes(data, &AsnLength::Bits16, false, None, None, None).unwrap();
            assert_eq!(attributes.inner.len(), 1, "{name}");
            match (name, &attributes.inner[0].value) {
                ("BFD Discriminator", AttributeValue::BfdDiscriminator(_))
                | ("BGP Prefix-SID", AttributeValue::BgpPrefixSid(_))
                | ("BIER", AttributeValue::Bier(_))
                | ("SFP", AttributeValue::Sfp(_))
                | ("BGP Domain Path", AttributeValue::DomainPath(_))
                | ("NHC", AttributeValue::Nhc(_))
                | ("BGPsec_PATH", AttributeValue::BgpsecPath(_)) => {}
                (_, value) => panic!("unexpected value for {name}: {value:?}"),
            }
            assert_eq!(
                attributes.encode(AsnLength::Bits16).unwrap(),
                Bytes::from(wire),
                "{name}"
            );
        }
    }

    #[test]
    fn test_rfc7606_attribute_length_error() {
        // Create an ORIGIN attribute with wrong length (should be 1 byte, not 2)
        let data = Bytes::from(vec![0x40, 0x01, 0x02, 0x00, 0x01]);
        let asn_len = AsnLength::Bits16;
        let add_path = false;
        let afi = None;
        let safi = None;
        let prefixes = None;

        let attributes = parse_attributes(data, &asn_len, add_path, afi, safi, prefixes).unwrap();

        // Should have warning for incorrect attribute length
        assert!(attributes.has_validation_warnings());
        let warnings = attributes.validation_warnings();

        let has_length_warning = warnings
            .iter()
            .any(|w| matches!(w, BgpValidationWarning::AttributeLengthError { .. }));
        assert!(has_length_warning);
    }

    #[test]
    fn test_rfc7606_no_session_reset() {
        // Test that parsing continues even with multiple errors
        let data = Bytes::from(vec![
            0x80, 0x01, 0x02, 0x00, 0x01, // Wrong flags and length for ORIGIN
            0x40, 0x01, 0x01, 0x00, // Duplicate ORIGIN
            0x40, 0xFF, 0x01, 0x00, // Unknown attribute
        ]);
        let asn_len = AsnLength::Bits16;
        let add_path = false;
        let afi = None;
        let safi = None;
        let prefixes = None;

        // Should not panic or return error - RFC 7606 requires continued parsing
        let result = parse_attributes(data, &asn_len, add_path, afi, safi, prefixes);
        assert!(result.is_ok());

        let attributes = result.unwrap();
        assert!(attributes.has_validation_warnings());

        // Should have multiple warnings but parsing should continue
        let warnings = attributes.validation_warnings();
        assert!(!warnings.is_empty());
    }

    #[test]
    fn test_encode_as_path_attribute_type_selection() {
        // Regression test for issue #329: an AS_PATH built for a 4-octet
        // session must encode as attribute type 2 with 4-octet segments, not
        // as AS4_PATH (type 17).
        let attrs = Attributes::from_iter(vec![AttributeValue::AsPath(AsPath::from_sequence([
            400644,
        ]))]);
        let buf = attrs.encode(AsnLength::Bits32).unwrap();
        assert_eq!(buf[1], 2, "attribute type must be AS_PATH (2)");
        // segment header (type 2, count 1) + one 4-octet ASN
        assert_eq!(&buf[3..], &[0x02, 0x01, 0x00, 0x06, 0x1D, 0x04]);

        // AS4_PATH always encodes as type 17 with 4-octet segments, even on a
        // 2-octet session (RFC 6793 §4.2).
        let attrs = Attributes::from_iter(vec![AttributeValue::As4Path(AsPath::from_sequence([
            400644,
        ]))]);
        let buf = attrs.encode(AsnLength::Bits16).unwrap();
        assert_eq!(buf[1], 17, "attribute type must be AS4_PATH (17)");
        assert_eq!(&buf[3..], &[0x02, 0x01, 0x00, 0x06, 0x1D, 0x04]);
    }

    #[test]
    fn test_encode_as_path_on_2octet_session() {
        let attrs = Attributes::from_iter(vec![AttributeValue::AsPath(AsPath::from_sequence([
            64496, 64497,
        ]))]);
        let buf = attrs.encode(AsnLength::Bits16).unwrap();
        assert_eq!(buf[1], 2);
        // segment header (type 2, count 2) + two 2-octet ASNs
        assert_eq!(&buf[3..], &[0x02, 0x02, 0xFB, 0xF0, 0xFB, 0xF1]);
    }

    #[test]
    fn test_encode_as_path_rejects_4octet_asn_on_2octet_session() {
        // A 4-octet AS number that does not fit a 2-octet segment must be an
        // encoding error, not a silent truncation to its low 16 bits.
        let attrs = Attributes::from_iter(vec![AttributeValue::AsPath(AsPath::from_sequence([
            400644,
        ]))]);
        let err = attrs.encode(AsnLength::Bits16).unwrap_err();
        assert_eq!(
            err,
            EncodingError::ValueTooLarge {
                field: "2-octet AS number in AS_PATH segment",
                actual: 400644,
                max: 65535,
            }
        );
    }

    #[test]
    fn test_encode_aggregator_attribute_type_selection() {
        let attrs = Attributes::from_iter(vec![AttributeValue::As4Aggregator {
            asn: Asn::new_32bit(400644),
            id: std::net::Ipv4Addr::new(192, 0, 2, 1),
        }]);
        let buf = attrs.encode(AsnLength::Bits16).unwrap();
        assert_eq!(buf[1], 18, "attribute type must be AS4_AGGREGATOR (18)");
        assert_eq!(
            buf.len(),
            3 + 8,
            "value must be a 4-octet ASN plus an IPv4 id"
        );
    }

    #[test]
    fn test_encode_aggregator_width_follows_session_not_asn_flag() {
        // A 4-octet-flagged Asn holding a value that fits 16 bits must encode
        // as 2 octets on a 2-octet session: the session width decides, not the
        // Asn's internal flag.
        let attrs = Attributes::from_iter(vec![AttributeValue::Aggregator {
            asn: Asn::new_32bit(258),
            id: std::net::Ipv4Addr::new(10, 0, 0, 1),
        }]);
        let buf = attrs.encode(AsnLength::Bits16).unwrap();
        assert_eq!(buf[1], 7, "attribute type must be AGGREGATOR (7)");
        assert_eq!(buf.len(), 3 + 6);
        assert_eq!(&buf[3..], &[0x01, 0x02, 10, 0, 0, 1]);
    }

    #[test]
    fn test_parse_attributes_maps_as4_wire_types() {
        // AS4_PATH (type 17): optional transitive flag 0xC0, one AS_SEQUENCE
        // segment with the 4-octet ASN 400644.
        let data = Bytes::from(vec![0xC0, 17, 6, 0x02, 0x01, 0x00, 0x06, 0x1D, 0x04]);
        let attributes = parse_attributes(data, &AsnLength::Bits16, false, None, None, None)
            .expect("AS4_PATH must parse");
        match attributes.get_attr(AttrType::AS4_PATH).unwrap().value {
            AttributeValue::As4Path(path) => assert_eq!(
                path.to_u32_vec_opt(false).unwrap(),
                vec![400644],
                "AS4_PATH segments must parse as 4-octet regardless of session length"
            ),
            other => panic!("expected As4Path variant, got {other:?}"),
        }

        // AS4_AGGREGATOR (type 18): 4-octet ASN plus an IPv4 id.
        let data = Bytes::from(vec![0xC0, 18, 8, 0x00, 0x06, 0x1D, 0x04, 192, 0, 2, 1]);
        let attributes = parse_attributes(data, &AsnLength::Bits16, false, None, None, None)
            .expect("AS4_AGGREGATOR must parse");
        match attributes.get_attr(AttrType::AS4_AGGREGATOR).unwrap().value {
            AttributeValue::As4Aggregator { asn, .. } => {
                assert_eq!(asn, Asn::new_32bit(400644))
            }
            other => panic!("expected As4Aggregator variant, got {other:?}"),
        }
    }
}
