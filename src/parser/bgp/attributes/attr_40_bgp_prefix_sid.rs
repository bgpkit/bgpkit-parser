use crate::encoder::sink::put_u16_len_slice;
use crate::error::{BgpValidationWarning, EncodingError};
use crate::models::*;
use crate::parser::ReadUtils;
use crate::ParserError;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::net::Ipv6Addr;

/// Parse BGP Prefix-SID attribute (type 40) without a validation warning sink.
///
/// Test-only convenience; the shared attribute walker uses
/// [`parse_bgp_prefix_sid_with_warnings`] so RFC 8669 / RFC 9252 findings
/// reach the UPDATE validation warning list.
#[cfg(test)]
pub fn parse_bgp_prefix_sid(input: Bytes) -> Result<AttributeValue, ParserError> {
    let mut warnings = Vec::new();
    parse_bgp_prefix_sid_with_warnings(input, &mut warnings)
}

/// Parse BGP Prefix-SID attribute (type 40) and record TLV-level findings.
///
/// The framed TLVs are kept verbatim in [`BgpPrefixSidAttribute::tlvs`] so
/// unknown TLV types and values re-encode byte-for-byte; the typed accessors
/// decode the known TLVs on demand. Structural malformedness of the RFC 9252
/// SRv6 Service TLVs and the RFC 8669 TLV length constraints are reported here;
/// family- and route-dependent rules run from [`validate_bgp_prefix_sid_route`]
/// once the route family is known.
pub(crate) fn parse_bgp_prefix_sid_with_warnings(
    mut input: Bytes,
    warnings: &mut Vec<BgpValidationWarning>,
) -> Result<AttributeValue, ParserError> {
    let mut tlvs = Vec::new();
    // Recognized TLVs the specifications allow at most once: Label-Index (1),
    // Originator SRGB (3), SRv6 L3 Service (5), SRv6 L2 Service (6).
    let mut seen = [false; 256];

    while input.remaining() > 0 {
        if input.remaining() < 3 {
            let reason = "truncated BGP Prefix-SID TLV header".to_string();
            if let Some(&tlv_type) = input.first() {
                match tlv_type {
                    5 | 6 => {
                        warnings.push(BgpValidationWarning::PrefixSidMalformedSrv6ServiceTlv {
                            tlv_type,
                            reason: reason.clone(),
                        })
                    }
                    1 | 3 => warnings.push(BgpValidationWarning::PrefixSidMalformedTlv {
                        tlv_type,
                        reason: reason.clone(),
                    }),
                    _ => {}
                }
            }
            return Err(ParserError::TruncatedMsg(reason));
        }
        let tlv_type = input.read_u8()?;
        let length = input.read_u16()? as usize;
        if input.remaining() < length {
            let reason = format!(
                "TLV type {tlv_type} length {length} overruns the BGP Prefix-SID attribute ({} octet(s) remaining)",
                input.remaining()
            );
            match tlv_type {
                5 | 6 => warnings.push(BgpValidationWarning::PrefixSidMalformedSrv6ServiceTlv {
                    tlv_type,
                    reason: reason.clone(),
                }),
                1 | 3 => warnings.push(BgpValidationWarning::PrefixSidMalformedTlv {
                    tlv_type,
                    reason: reason.clone(),
                }),
                _ => {}
            }
            return Err(ParserError::TruncatedMsg(reason));
        }
        let value = input.split_to(length);

        let mut duplicate = false;
        if matches!(tlv_type, 1 | 3 | 5 | 6) {
            if seen[tlv_type as usize] {
                warnings.push(BgpValidationWarning::PrefixSidDuplicateTlv { tlv_type });
                duplicate = true;
            } else {
                seen[tlv_type as usize] = true;
            }
        }

        if duplicate {
            // RFC 9252 §7: instances beyond the first are ignored, including
            // their semantic sub-TLV validation.
            tlvs.push(RawTlv8Ext { tlv_type, value });
            continue;
        }

        match tlv_type {
            1 => {
                if LabelIndexTlv::decode(&value).is_none() {
                    warnings.push(BgpValidationWarning::PrefixSidMalformedTlv {
                        tlv_type,
                        reason: format!(
                            "Label-Index TLV value length {} is not 7 octets (RFC 8669 §3.1)",
                            value.len()
                        ),
                    });
                }
            }
            3 => {
                if OriginatorSrgbTlv::decode(&value).is_none() {
                    warnings.push(BgpValidationWarning::PrefixSidMalformedTlv {
                        tlv_type,
                        reason: format!(
                            "Originator SRGB TLV value length {} is not 2 + a non-zero multiple of 6 octets (RFC 8669 §3.2)",
                            value.len()
                        ),
                    });
                }
            }
            5 | 6 => match Srv6ServiceTlv::decode(&value) {
                Ok(service) => {
                    for info in service.sid_informations() {
                        validate_srv6_sid_information(info, warnings);
                    }
                }
                Err(reason) => {
                    warnings.push(BgpValidationWarning::PrefixSidMalformedSrv6ServiceTlv {
                        tlv_type,
                        reason,
                    })
                }
            },
            _ => {}
        }

        tlvs.push(RawTlv8Ext { tlv_type, value });
    }

    Ok(AttributeValue::BgpPrefixSid(BgpPrefixSidAttribute { tlvs }))
}

/// Semantic validation of one SRv6 SID Information Sub-TLV (RFC 9252 §3.1,
/// §3.2.1). Structural framing has already been checked when the SID
/// Information Sub-TLV was decoded.
fn validate_srv6_sid_information(
    info: &Srv6SidInformation,
    warnings: &mut Vec<BgpValidationWarning>,
) {
    for sub_sub in &info.sub_sub_tlvs {
        if let Srv6ServiceDataSubSubTlv::Unknown {
            sub_sub_tlv_type: 1,
            value,
        } = sub_sub
        {
            warnings.push(BgpValidationWarning::PrefixSidInvalidSidStructure {
                reason: format!(
                    "SRv6 SID Structure Sub-Sub-TLV length {} is not 6 octets (RFC 9252 §3.2.1)",
                    value.len()
                ),
            });
        }
    }

    let Some(structure) = info.sid_structure() else {
        return;
    };

    if structure.transposition_length == 0 && structure.transposition_offset != 0 {
        warnings.push(BgpValidationWarning::PrefixSidInvalidSidStructure {
            reason: format!(
                "Transposition Offset {} must be 0 when Transposition Length is 0 (RFC 9252 §3.2.1)",
                structure.transposition_offset
            ),
        });
    }

    let total = structure.total_length();
    let transposition_end = structure.transposition_end();
    if total > 128 || total < transposition_end {
        warnings.push(BgpValidationWarning::PrefixSidInvalidSidStructure {
            reason: format!(
                "LBL+LNL+FL+AL={total} must be <= 128 and >= Transposition Offset + Transposition Length={transposition_end} (RFC 9252 §3.2.1)"
            ),
        });
    }

    let transposition_length = structure.transposition_length;
    let transposition_offset = structure.transposition_offset;
    if transposition_length > 0 {
        if u16::from(transposition_offset) + u16::from(transposition_length) > 128 {
            warnings.push(BgpValidationWarning::PrefixSidInvalidSidStructure {
                reason: format!(
                    "Transposition Offset {transposition_offset} + Transposition Length {transposition_length} exceeds 128 bits (RFC 9252 §3.2.1)"
                ),
            });
        } else if transposed_bits_nonzero(info.sid, transposition_offset, transposition_length) {
            warnings.push(BgpValidationWarning::PrefixSidInvalidSidStructure {
                reason: format!(
                    "SID value has non-zero bits in the transposed range offset {transposition_offset} length {transposition_length} (RFC 9252 §3.2.1)"
                ),
            });
        }
    }

    match info.endpoint_behavior.supports_arguments() {
        Some(false) if structure.argument_length != 0 => {
            warnings.push(BgpValidationWarning::PrefixSidInvalidSidStructure {
                reason: format!(
                    "Argument Length {} is not applicable to Endpoint Behavior {} (RFC 9252 §3.2.1)",
                    structure.argument_length, info.endpoint_behavior
                ),
            });
        }
        None if structure.argument_length != 0 => {
            warnings.push(BgpValidationWarning::PrefixSidIgnoredSidWithArguments {
                endpoint_behavior: info.endpoint_behavior_code(),
                argument_length: structure.argument_length,
            });
        }
        _ => {}
    }
}

/// Whether any SID bit in `[offset, offset + length)` (counted from the most
/// significant bit) is set.
fn transposed_bits_nonzero(sid: Ipv6Addr, offset: u8, length: u8) -> bool {
    if length == 0 {
        return false;
    }
    let start = u32::from(offset);
    let end = start + u32::from(length);
    if end > 128 {
        return true;
    }
    let width = u32::from(length);
    let low_shift = 128 - end;
    let mask = if width == 128 {
        u128::MAX
    } else {
        ((1u128 << width) - 1) << low_shift
    };
    (u128::from(sid) & mask) != 0
}

/// EVPN service route kind relevant to RFC 9252 transposition limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EvpnRouteKind {
    /// Ethernet A-D per ES route (Route Type 1, non-zero ESI)
    AutoDiscoveryPerEs,
    /// Ethernet A-D per EVI route (Route Type 1, zero ESI and non-zero tag)
    AutoDiscoveryPerEvi,
    /// MAC/IP Advertisement route (Route Type 2)
    MacIp,
    /// Inclusive Multicast Ethernet Tag route (Route Type 3)
    InclusiveMulticast,
    /// IP Prefix route (Route Type 5)
    IpPrefix,
    /// Ethernet Segment route (no NLRI label field)
    EthernetSegment,
    /// Any other route type
    Other,
}

/// Route family context available to the Prefix-SID route-dependent validation.
#[derive(Debug, Clone, Default)]
pub(crate) struct PrefixSidRouteContext {
    pub(crate) family: Option<(u16, u8)>,
    pub(crate) evpn_routes: Vec<EvpnRouteKind>,
}

impl PrefixSidRouteContext {
    /// Resolve the route family and EVPN route kinds from the caller's declared
    /// AFI/SAFI or from the UPDATE's MP_REACH_NLRI attribute.
    pub(crate) fn from_attributes(attributes: &[Attribute], declared: Option<(u16, u8)>) -> Self {
        let mut family = declared;
        let mut evpn_routes = Vec::new();
        let mut mp_reach_seen = false;
        for attribute in attributes {
            match &attribute.value {
                AttributeValue::MpReachNlri(nlri) => {
                    if !mp_reach_seen {
                        mp_reach_seen = true;
                        if family.is_none() {
                            family = Some((nlri.afi as u16, nlri.safi as u8));
                        }
                    }
                    if let Some(routes) = &nlri.evpn_nlris {
                        evpn_routes.extend(routes.iter().map(evpn_route_kind));
                    }
                }
                AttributeValue::Raw(raw) | AttributeValue::Unknown(raw)
                    if !mp_reach_seen && raw.code == u8::from(AttrType::MP_REACHABLE_NLRI) =>
                {
                    mp_reach_seen = true;
                    if family.is_none() {
                        family = super::mp_reach_family(&raw.bytes);
                    }
                }
                _ => {}
            }
        }
        Self {
            family,
            evpn_routes,
        }
    }
}

fn evpn_route_kind(route: &EvpnNlri) -> EvpnRouteKind {
    match route.route_type {
        EvpnRouteType::EthernetAutoDiscovery => match &route.payload {
            // Route type 1 payload keeps the octets after the RD:
            // ESI (10) | Ethernet Tag ID (4) | MPLS Label (3).
            EvpnRoutePayload::Raw(bytes) if bytes.len() >= 14 => {
                // RFC 7432 §7.1: the Ethernet Tag ID is MAX-ET (0xFFFFFFFF) for
                // a per-ES route and any other value for a per-EVI route; the
                // ESI value does not select the route kind.
                let tag = u32::from_be_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]);
                if tag == u32::MAX {
                    EvpnRouteKind::AutoDiscoveryPerEs
                } else {
                    // VLAN-based and VLAN-bundle per-EVI routes set Tag ID 0.
                    EvpnRouteKind::AutoDiscoveryPerEvi
                }
            }
            _ => EvpnRouteKind::AutoDiscoveryPerEvi,
        },
        EvpnRouteType::MacIpAdvertisement => EvpnRouteKind::MacIp,
        EvpnRouteType::InclusiveMulticastEthernetTag => EvpnRouteKind::InclusiveMulticast,
        EvpnRouteType::IpPrefix => EvpnRouteKind::IpPrefix,
        EvpnRouteType::EthernetSegment => EvpnRouteKind::EthernetSegment,
        _ => EvpnRouteKind::Other,
    }
}

/// Route- and family-dependent validation for one BGP Prefix-SID attribute:
/// RFC 8669 Label-Index presence/family gating and the RFC 9252 transposition
/// limits that depend on the service route family.
pub(crate) fn validate_bgp_prefix_sid_route(
    attr: &BgpPrefixSidAttribute,
    ctx: &PrefixSidRouteContext,
    warnings: &mut Vec<BgpValidationWarning>,
) {
    let Some((afi, safi)) = ctx.family else {
        return;
    };

    if matches!(afi, 1 | 2) && safi == 4 {
        if attr.get_tlv(1).is_none() {
            warnings.push(BgpValidationWarning::PrefixSidMissingLabelIndex);
        }
    } else {
        for tlv_type in [1u8, 3u8] {
            if attr.get_tlv(tlv_type).is_some() {
                warnings.push(BgpValidationWarning::PrefixSidTlvIgnoredForFamily {
                    tlv_type,
                    afi,
                    safi,
                });
            }
        }
    }

    if matches!(afi, 1 | 2) && safi == 128 {
        // IPv4/IPv6 VPN over SRv6 core: the 20-bit label field limits the
        // transposition length to 20 and to the Function Length.
        if let Some(service) = attr.srv6_l3_service() {
            for info in service.sid_informations() {
                let Some(structure) = info.sid_structure() else {
                    continue;
                };
                let tl = structure.transposition_length;
                if tl > 20 || tl > structure.function_length {
                    warnings.push(BgpValidationWarning::PrefixSidInvalidSidStructure {
                        reason: format!(
                            "VPN SRv6 transposition length {tl} must be <= 20 and <= Function Length {} (RFC 9252 §5.1, §5.2)",
                            structure.function_length
                        ),
                    });
                }
            }
        }
    } else if matches!(afi, 1 | 2) && safi == 76 {
        // RFC 9832 §11.3.2.1: a BGP CT route must not use the SRv6
        // Transposition Scheme for interoperability with MPLS-only devices.
        if let Some(service) = attr.srv6_l3_service() {
            for info in service.sid_informations() {
                let Some(structure) = info.sid_structure() else {
                    continue;
                };
                if structure.transposition_offset != 0 || structure.transposition_length != 0 {
                    warnings.push(BgpValidationWarning::ClassfulTransportPrefixSidTransposition);
                    break;
                }
            }
        }
    } else if matches!(afi, 1 | 2) && matches!(safi, 1 | 2) {
        // Global IPv4/IPv6 service has no label field: the Transposition
        // Scheme is not applicable, so offset and length must be 0.
        for service in [attr.srv6_l3_service(), attr.srv6_l2_service()]
            .into_iter()
            .flatten()
        {
            for info in service.sid_informations() {
                let Some(structure) = info.sid_structure() else {
                    continue;
                };
                if structure.transposition_offset != 0 || structure.transposition_length != 0 {
                    warnings.push(BgpValidationWarning::PrefixSidInvalidSidStructure {
                        reason: format!(
                            "Transposition Offset {} / Length {} must be 0 where the Transposition Scheme is not applicable (AFI {afi}/SAFI {safi}; RFC 9252 §7)",
                            structure.transposition_offset, structure.transposition_length
                        ),
                    });
                }
            }
        }
    } else if afi == 25 && safi == 70 {
        validate_evpn_prefix_sid(attr, &ctx.evpn_routes, warnings);
    }
}

fn validate_evpn_prefix_sid(
    attr: &BgpPrefixSidAttribute,
    routes: &[EvpnRouteKind],
    warnings: &mut Vec<BgpValidationWarning>,
) {
    // RFC 9252 §7: the Transposition Scheme needs a label field. Route Type 4
    // carries none, so any non-zero Transposition Offset/Length is invalid.
    if routes.contains(&EvpnRouteKind::EthernetSegment) {
        for service in [attr.srv6_l3_service(), attr.srv6_l2_service()]
            .into_iter()
            .flatten()
        {
            for info in service.sid_informations() {
                let Some(structure) = info.sid_structure() else {
                    continue;
                };
                if structure.transposition_offset != 0 || structure.transposition_length != 0 {
                    warnings.push(BgpValidationWarning::PrefixSidInvalidSidStructure {
                        reason: format!(
                            "Transposition Offset {} / Length {} must be 0 for EVPN Route Type 4 (RFC 9252 §7)",
                            structure.transposition_offset, structure.transposition_length
                        ),
                    });
                }
            }
        }
    }

    // L2 Service TLV (type 6): 24-bit label fields; the FL/AL bound depends
    // on the EVPN route kind.
    if let Some(service) = attr.srv6_l2_service() {
        let check_al = routes.contains(&EvpnRouteKind::AutoDiscoveryPerEs);
        let check_fl = routes.iter().any(|kind| {
            matches!(
                kind,
                EvpnRouteKind::AutoDiscoveryPerEvi
                    | EvpnRouteKind::MacIp
                    | EvpnRouteKind::InclusiveMulticast
            )
        });
        for info in service.sid_informations() {
            let Some(structure) = info.sid_structure() else {
                continue;
            };
            let tl = structure.transposition_length;
            if tl > 24 {
                warnings.push(BgpValidationWarning::PrefixSidInvalidSidStructure {
                    reason: format!(
                        "EVPN L2 SRv6 transposition length {tl} must be <= 24 (RFC 9252 §6.1.1, §6.1.2)"
                    ),
                });
            } else if check_al && tl > structure.argument_length {
                warnings.push(BgpValidationWarning::PrefixSidInvalidSidStructure {
                    reason: format!(
                        "EVPN A-D per ES transposition length {tl} must be <= Argument Length {} (RFC 9252 §6.1.1)",
                        structure.argument_length
                    ),
                });
            } else if check_fl && tl > structure.function_length {
                warnings.push(BgpValidationWarning::PrefixSidInvalidSidStructure {
                    reason: format!(
                        "EVPN transposition length {tl} must be <= Function Length {} (RFC 9252 §6.1.2, §6.2, §6.3)",
                        structure.function_length
                    ),
                });
            }
        }
    }

    // L3 Service TLV (type 5) on EVPN routes (Route Types 2 and 5): 24-bit
    // label field and Function Length bound.
    if let Some(service) = attr.srv6_l3_service() {
        for info in service.sid_informations() {
            let Some(structure) = info.sid_structure() else {
                continue;
            };
            let tl = structure.transposition_length;
            if tl > 24 {
                warnings.push(BgpValidationWarning::PrefixSidInvalidSidStructure {
                    reason: format!(
                        "EVPN L3 SRv6 transposition length {tl} must be <= 24 (RFC 9252 §6.2, §6.5)"
                    ),
                });
            } else if tl > structure.function_length {
                warnings.push(BgpValidationWarning::PrefixSidInvalidSidStructure {
                    reason: format!(
                        "EVPN L3 SRv6 transposition length {tl} must be <= Function Length {} (RFC 9252 §6.2, §6.5)",
                        structure.function_length
                    ),
                });
            }
        }
    }
}

pub fn encode_bgp_prefix_sid(
    attr: &BgpPrefixSidAttribute,
    buf: &mut BytesMut,
) -> Result<(), EncodingError> {
    for tlv in &attr.tlvs {
        buf.put_u8(tlv.tlv_type);
        put_u16_len_slice(buf, "BGP Prefix-SID TLV value length", &tlv.value)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_prefix_sid_label_index_tlv_round_trip() {
        let input = Bytes::from_static(&[
            0x01, 0x00, 0x07, // Label-Index TLV type + value length
            0x00, // reserved
            0x00, 0x00, // flags
            0x00, 0x00, 0x00, 0x2a, // label index
        ]);
        let value = parse_bgp_prefix_sid(input.clone()).unwrap();
        match value {
            AttributeValue::BgpPrefixSid(attr) => {
                assert_eq!(attr.tlvs.len(), 1);
                assert_eq!(attr.tlvs[0].tlv_type, 1);
                assert_eq!(attr.tlvs[0].value.len(), 7);
                assert_eq!(attr.get_label_index(), Some(42));
                let mut buf = BytesMut::new();
                encode_bgp_prefix_sid(&attr, &mut buf).unwrap();
                assert_eq!(buf.freeze(), input);
            }
            value => panic!("expected Prefix-SID, got {value:?}"),
        }
    }

    #[test]
    fn test_parse_prefix_sid_unknown_tlv_round_trip() {
        let input = Bytes::from_static(&[0x7f, 0x00, 0x02, 0xaa, 0xbb]);
        let value = parse_bgp_prefix_sid(input.clone()).unwrap();
        match value {
            AttributeValue::BgpPrefixSid(attr) => {
                assert_eq!(attr.tlvs[0].tlv_type, 0x7f);
                assert_eq!(attr.tlvs[0].value, Bytes::from_static(&[0xaa, 0xbb]));
                let mut buf = BytesMut::new();
                encode_bgp_prefix_sid(&attr, &mut buf).unwrap();
                assert_eq!(buf.freeze(), input);
            }
            value => panic!("expected Prefix-SID, got {value:?}"),
        }
    }

    #[test]
    fn test_parse_prefix_sid_empty_attribute_round_trip() {
        let value = parse_bgp_prefix_sid(Bytes::new()).unwrap();
        match value {
            AttributeValue::BgpPrefixSid(attr) => {
                assert!(attr.tlvs.is_empty());
                let mut buf = BytesMut::new();
                encode_bgp_prefix_sid(&attr, &mut buf).unwrap();
                assert!(buf.is_empty());
            }
            value => panic!("expected Prefix-SID, got {value:?}"),
        }
    }

    #[test]
    fn test_parse_prefix_sid_rejects_truncated_tlv() {
        assert!(parse_bgp_prefix_sid(Bytes::from_static(&[0x01, 0x00])).is_err());
        assert!(parse_bgp_prefix_sid(Bytes::from_static(&[0x01, 0x00, 0x02, 0xaa])).is_err());
    }
}
