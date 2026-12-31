//! BGP Tunnel Encapsulation attribute parsing - RFC 9012

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::encoder::sink::{put_u16_len_slice, put_u8_len_slice, with_u16_len};
use crate::error::{BgpValidationWarning, EncodingError, ParserError};
use crate::models::*;
use crate::parser::ReadUtils;

/// AFI/SAFIs listed in the first paragraph of RFC 9012 §6.
fn family_requires_egress_endpoint(afi: u16, safi: u8) -> bool {
    matches!(
        (afi, safi),
        (1, 1) | (2, 1) | (1, 4) | (2, 4) | (1, 128) | (2, 128) | (25, 70)
    )
}

/// Families with MPLS labels embedded in their NLRI (RFC 9012 §3.5).
fn family_is_labeled(afi: u16, safi: u8) -> bool {
    matches!(
        (afi, safi),
        (1, 4) | (2, 4) | (1, 128) | (2, 128) | (25, 70) | (1, 76) | (2, 76)
    )
}

/// Families for which RFC 8669 defines BGP Prefix-SID behavior (RFC 9012 §3.7).
fn family_is_labeled_unicast(afi: u16, safi: u8) -> bool {
    matches!((afi, safi), (1, 4) | (2, 4))
}

/// Sub-TLVs that RFC 9012 §13 allows at most once in a Tunnel TLV.
fn is_single_occurrence_sub_tlv(ty: SubTlvType) -> bool {
    matches!(
        ty,
        SubTlvType::Encapsulation
            | SubTlvType::TunnelEgressEndpoint
            | SubTlvType::DsField
            | SubTlvType::UdpDestinationPort
            | SubTlvType::EmbeddedLabelHandling
            | SubTlvType::MplsLabelStack
            | SubTlvType::PrefixSid
    )
}

/// Route family context available to the attribute decoder.
///
/// RIB entries and direct `parse_attributes` callers supply the route's
/// AFI/SAFI; the BGP UPDATE attribute section is decoded before its family is
/// known, so those callers pass `None`.
struct TunnelParseContext {
    afi: Option<Afi>,
    safi: Option<Safi>,
}

impl TunnelParseContext {
    fn family(&self) -> Option<(u16, u8)> {
        match (self.afi, self.safi) {
            (Some(afi), Some(safi)) => Some((afi as u16, safi as u8)),
            _ => None,
        }
    }

    fn requires_egress_endpoint(&self) -> bool {
        self.family()
            .is_some_and(|(afi, safi)| family_requires_egress_endpoint(afi, safi))
    }

    fn is_labeled_family(&self) -> Option<bool> {
        self.family()
            .map(|(afi, safi)| family_is_labeled(afi, safi))
    }

    fn is_labeled_unicast_family(&self) -> Option<bool> {
        self.family()
            .map(|(afi, safi)| family_is_labeled_unicast(afi, safi))
    }
}

/// Test-only context-free entry point; the shared attribute walker uses
/// `parse_tunnel_encapsulation_attribute_with_context` so that the AFI/SAFI-gated
/// RFC 9012 rules can run and findings reach the validation warning sink.
#[cfg(test)]
fn parse_tunnel_encapsulation_attribute(data: Bytes) -> Result<AttributeValue, ParserError> {
    let mut warnings = Vec::new();
    parse_tunnel_encapsulation_attribute_with_context(data, None, None, &mut warnings)
}

/// Parse BGP Tunnel Encapsulation attribute (type 23) with route family context
/// and a validation warning sink.
pub(crate) fn parse_tunnel_encapsulation_attribute_with_context(
    mut data: Bytes,
    afi: Option<Afi>,
    safi: Option<Safi>,
    warnings: &mut Vec<BgpValidationWarning>,
) -> Result<AttributeValue, ParserError> {
    let ctx = TunnelParseContext { afi, safi };
    let total_value_len = data.len();
    let mut attr = TunnelEncapAttribute::new();
    let mut valid_tlvs = 0usize;

    while data.remaining() >= 4 {
        let tunnel_type = data.read_u16()?;
        let tunnel_length = data.read_u16()?;

        if data.remaining() < tunnel_length as usize {
            let reason = format!(
                "Expected {} bytes for Tunnel TLV, but only {} remaining",
                tunnel_length,
                data.remaining()
            );
            warnings.push(BgpValidationWarning::TunnelEncapMalformedTlv {
                tunnel_type,
                reason: reason.clone(),
            });
            return Err(ParserError::TruncatedMsg(reason));
        }

        if tunnel_length == 0 {
            // RFC 9012 §1.1/§13: a Tunnel TLV carries at least one sub-TLV.
            let reason = format!(
                "Tunnel TLV type {tunnel_type} is empty (zero-length value; RFC 9012 §1.1)"
            );
            warnings.push(BgpValidationWarning::TunnelEncapMalformedTlv {
                tunnel_type,
                reason: reason.clone(),
            });
            return Err(ParserError::TruncatedMsg(reason));
        }

        let tunnel_data = data.read_n_bytes(tunnel_length as usize)?;
        if let Some(tunnel_tlv) = parse_tunnel_tlv(tunnel_type, tunnel_data.into(), &ctx, warnings)?
        {
            attr.add_tunnel_tlv(tunnel_tlv);
            valid_tlvs += 1;
        }
    }

    let trailing = data.remaining();
    if valid_tlvs == 0 && total_value_len > 0 {
        // RFC 9012 §13: an attribute with no valid TLVs is treat-as-withdraw;
        // keep the bytes raw rather than returning an empty attribute.
        let reason = format!(
            "Tunnel Encapsulation attribute value of {total_value_len} octet(s) contains no valid Tunnel TLV"
        );
        warnings.push(BgpValidationWarning::TunnelEncapNoValidTlvs {
            reason: reason.clone(),
        });
        return Err(ParserError::TruncatedMsg(reason));
    }
    if trailing > 0 {
        // Trailing bytes cannot be re-encoded from the typed value; fall back
        // to Raw so the original bytes stay lossless.
        let reason = format!(
            "{trailing} trailing octet(s) after the last Tunnel TLV do not form a TLV header"
        );
        warnings.push(BgpValidationWarning::TunnelEncapMalformedAttribute {
            reason: reason.clone(),
        });
        return Err(ParserError::TruncatedMsg(reason));
    }

    Ok(AttributeValue::TunnelEncapsulation(attr))
}

/// Parse a single Tunnel TLV.
///
/// Returns `Ok(None)` when RFC 9012 §13 requires the TLV to be ignored and
/// removed because its Tunnel Egress Endpoint sub-TLV is malformed (including
/// a missing or duplicated endpoint in a listed AFI/SAFI).
fn parse_tunnel_tlv(
    tunnel_type_code: u16,
    mut data: Bytes,
    ctx: &TunnelParseContext,
    warnings: &mut Vec<BgpValidationWarning>,
) -> Result<Option<TunnelEncapTlv>, ParserError> {
    let tunnel_type = TunnelType::from(tunnel_type_code);
    let unknown_tunnel_type = matches!(tunnel_type, TunnelType::Unknown(_));
    let mut tunnel_tlv = TunnelEncapTlv::new(tunnel_type);
    let mut duplicate_seen = [false; 256];
    let mut endpoint_count = 0usize;
    let mut endpoint_malformed = false;

    while data.remaining() > 0 {
        if data.remaining() < 2 {
            let reason = format!(
                "Tunnel TLV ends with {} octet(s) that cannot form a sub-TLV header",
                data.remaining()
            );
            warnings.push(BgpValidationWarning::TunnelEncapMalformedTlv {
                tunnel_type: tunnel_type_code,
                reason: reason.clone(),
            });
            return Err(ParserError::TruncatedMsg(reason));
        }

        let raw_sub_tlv_type = data.read_u8()?;

        // Sub-TLV length encoding: 1 byte for types 0-127, 2 bytes for types 128-255
        let sub_tlv_length: u16 = if raw_sub_tlv_type < 128 {
            if data.remaining() < 1 {
                let reason = "Not enough data for Sub-TLV length".to_string();
                warnings.push(BgpValidationWarning::TunnelEncapMalformedTlv {
                    tunnel_type: tunnel_type_code,
                    reason: reason.clone(),
                });
                return Err(ParserError::TruncatedMsg(reason));
            }
            data.read_u8()? as u16
        } else {
            if data.remaining() < 2 {
                let reason = "Not enough data for extended Sub-TLV length".to_string();
                warnings.push(BgpValidationWarning::TunnelEncapMalformedTlv {
                    tunnel_type: tunnel_type_code,
                    reason: reason.clone(),
                });
                return Err(ParserError::TruncatedMsg(reason));
            }
            data.read_u16()?
        };

        if data.remaining() < sub_tlv_length as usize {
            let reason = format!(
                "Sub-TLV type {} length {} overruns the Tunnel TLV ({} byte(s) remaining)",
                raw_sub_tlv_type,
                sub_tlv_length,
                data.remaining()
            );
            warnings.push(BgpValidationWarning::TunnelEncapMalformedTlv {
                tunnel_type: tunnel_type_code,
                reason: reason.clone(),
            });
            return Err(ParserError::TruncatedMsg(format!(
                "Expected {} bytes for Sub-TLV data, but only {} remaining",
                sub_tlv_length,
                data.remaining()
            )));
        }

        let sub_tlv_data = data.read_n_bytes(sub_tlv_length as usize)?.to_vec();
        let sub_tlv_type = SubTlvType::from(raw_sub_tlv_type);

        if unknown_tunnel_type {
            // RFC 9012 §13: unrecognized tunnel types are preserved intact
            // and must not be validated or discarded for sub-TLV semantics.
            tunnel_tlv.add_sub_tlv(SubTlv::new(sub_tlv_type, sub_tlv_data));
            continue;
        }

        if is_single_occurrence_sub_tlv(sub_tlv_type) && is_single_occurrence_sub_tlv(sub_tlv_type)
        {
            if duplicate_seen[raw_sub_tlv_type as usize] {
                // A duplicated Tunnel Egress Endpoint on a listed family is
                // handled as a malformed endpoint below (RFC 9012 §13), not
                // as a generic duplicate.
                let endpoint_gated = sub_tlv_type == SubTlvType::TunnelEgressEndpoint
                    && ctx.requires_egress_endpoint();
                if !endpoint_gated {
                    warnings.push(BgpValidationWarning::TunnelEncapDuplicateSubTlv {
                        tunnel_type: tunnel_type_code,
                        sub_tlv_type: raw_sub_tlv_type,
                    });
                }
            } else {
                duplicate_seen[raw_sub_tlv_type as usize] = true;
            }
        }

        match sub_tlv_type {
            SubTlvType::TunnelEgressEndpoint => {
                endpoint_count += 1;
                if let Err(error) = TunnelEgressEndpoint::decode(&sub_tlv_data) {
                    endpoint_malformed = true;
                    warnings.push(BgpValidationWarning::TunnelEncapMalformedEgressEndpoint {
                        tunnel_type: tunnel_type_code,
                        reason: error.to_string(),
                    });
                }
            }
            SubTlvType::UdpDestinationPort => match <[u8; 2]>::try_from(sub_tlv_data.as_slice()) {
                Ok(bytes) => {
                    let port = u16::from_be_bytes(bytes);
                    if port == 0 {
                        warnings.push(BgpValidationWarning::TunnelEncapMalformedSubTlv {
                            tunnel_type: tunnel_type_code,
                            sub_tlv_type: raw_sub_tlv_type,
                            reason: "reserved UDP destination port 0".to_string(),
                        });
                    } else if !tunnel_type.uses_outer_udp() {
                        warnings.push(BgpValidationWarning::TunnelEncapDisregardedSubTlv {
                                tunnel_type: tunnel_type_code,
                                sub_tlv_type: raw_sub_tlv_type,
                                reason:
                                    "UDP Destination Port sub-TLV is meaningless for a tunnel type that does not use outer UDP encapsulation"
                                        .to_string(),
                            });
                    }
                }
                Err(_) => {
                    warnings.push(BgpValidationWarning::TunnelEncapMalformedSubTlv {
                        tunnel_type: tunnel_type_code,
                        sub_tlv_type: raw_sub_tlv_type,
                        reason: format!(
                            "UDP Destination Port sub-TLV value must be 2 octets, got {}",
                            sub_tlv_data.len()
                        ),
                    });
                }
            },
            SubTlvType::ProtocolType => match <[u8; 2]>::try_from(sub_tlv_data.as_slice()) {
                Ok(bytes) => {
                    let protocol = u16::from_be_bytes(bytes);
                    if protocol == 0xFFFF {
                        warnings.push(BgpValidationWarning::TunnelEncapMalformedSubTlv {
                            tunnel_type: tunnel_type_code,
                            sub_tlv_type: raw_sub_tlv_type,
                            reason: "reserved Protocol Type value 0xFFFF".to_string(),
                        });
                    } else if let Some(expected) = tunnel_type.x_in_y_payload_ethertype() {
                        if protocol != expected {
                            warnings.push(BgpValidationWarning::TunnelEncapDisregardedSubTlv {
                                    tunnel_type: tunnel_type_code,
                                    sub_tlv_type: raw_sub_tlv_type,
                                    reason: format!(
                                        "Protocol Type 0x{protocol:04x} is not the payload protocol 0x{expected:04x} of this X-in-Y tunnel type"
                                    ),
                                });
                        }
                    }
                }
                Err(_) => {
                    warnings.push(BgpValidationWarning::TunnelEncapMalformedSubTlv {
                        tunnel_type: tunnel_type_code,
                        sub_tlv_type: raw_sub_tlv_type,
                        reason: format!(
                            "Protocol Type sub-TLV value must be 2 octets, got {}",
                            sub_tlv_data.len()
                        ),
                    });
                }
            },
            SubTlvType::EmbeddedLabelHandling => {
                if sub_tlv_data.len() != 1 || !matches!(sub_tlv_data[0], 1 | 2) {
                    warnings.push(BgpValidationWarning::TunnelEncapMalformedSubTlv {
                        tunnel_type: tunnel_type_code,
                        sub_tlv_type: raw_sub_tlv_type,
                        reason: format!(
                            "Embedded Label Handling sub-TLV value must be 1 or 2, got {}",
                            describe_sub_tlv_value(&sub_tlv_data)
                        ),
                    });
                } else if !tunnel_type.has_virtual_network_identifier() {
                    warnings.push(BgpValidationWarning::TunnelEncapDisregardedSubTlv {
                        tunnel_type: tunnel_type_code,
                        sub_tlv_type: raw_sub_tlv_type,
                        reason:
                            "Embedded Label Handling sub-TLV is meaningless for a tunnel type without a virtual network identifier"
                                .to_string(),
                    });
                } else if ctx.is_labeled_family() == Some(false) {
                    warnings.push(BgpValidationWarning::TunnelEncapDisregardedSubTlv {
                        tunnel_type: tunnel_type_code,
                        sub_tlv_type: raw_sub_tlv_type,
                        reason:
                            "Embedded Label Handling sub-TLV is disregarded on a non-labeled address family"
                                .to_string(),
                    });
                }
            }
            SubTlvType::PrefixSid => {
                if PrefixSid::decode(&sub_tlv_data).is_none() {
                    warnings.push(BgpValidationWarning::TunnelEncapMalformedSubTlv {
                        tunnel_type: tunnel_type_code,
                        sub_tlv_type: raw_sub_tlv_type,
                        reason: "Prefix-SID sub-TLV value is not a sequence of well-formed RFC 8669 TLVs"
                            .to_string(),
                    });
                }
                if ctx.is_labeled_unicast_family() == Some(false) {
                    warnings.push(BgpValidationWarning::TunnelEncapDisregardedSubTlv {
                        tunnel_type: tunnel_type_code,
                        sub_tlv_type: raw_sub_tlv_type,
                        reason:
                            "Prefix-SID sub-TLV is ignored on an address family other than IPv4/IPv6 Labeled Unicast"
                                .to_string(),
                    });
                }
            }
            _ => {}
        }

        tunnel_tlv.add_sub_tlv(SubTlv::new(sub_tlv_type, sub_tlv_data));
    }

    if !unknown_tunnel_type
        && ctx.requires_egress_endpoint()
        && !endpoint_malformed
        && endpoint_count != 1
    {
        warnings.push(BgpValidationWarning::TunnelEncapMalformedEgressEndpoint {
            tunnel_type: tunnel_type_code,
            reason: format!(
                "Tunnel TLV has {} Tunnel Egress Endpoint sub-TLVs; RFC 9012 §3.1 requires exactly one",
                endpoint_count
            ),
        });
        endpoint_malformed = true;
    }

    if endpoint_malformed {
        // RFC 9012 §13: a malformed Tunnel Egress Endpoint makes the entire
        // TLV ignored and removed from the attribute.
        return Ok(None);
    }

    Ok(Some(tunnel_tlv))
}

fn describe_sub_tlv_value(value: &[u8]) -> String {
    match value {
        [single] => format!("0x{single:02x}"),
        _ => format!("{} octet(s)", value.len()),
    }
}

/// Encode BGP Tunnel Encapsulation attribute
pub fn encode_tunnel_encapsulation_attribute(
    attr: &TunnelEncapAttribute,
    bytes: &mut BytesMut,
) -> Result<(), EncodingError> {
    for tunnel_tlv in &attr.tunnel_tlvs {
        // Encode tunnel type
        bytes.put_u16(u16::from(tunnel_tlv.tunnel_type));

        // Encode tunnel length, then sub-TLVs
        with_u16_len(bytes, "Tunnel Encap TLV length", |b| {
            for sub_tlv in &tunnel_tlv.sub_tlvs {
                let sub_tlv_type = u8::from(sub_tlv.sub_tlv_type);
                b.put_u8(sub_tlv_type);

                // RFC 9012: sub-TLV types < 128 use a 1-octet length field,
                // types >= 128 use a 2-octet length field
                if sub_tlv_type < 128 {
                    put_u8_len_slice(b, "Tunnel Encap sub-TLV value length", &sub_tlv.value)?;
                } else {
                    put_u16_len_slice(b, "Tunnel Encap sub-TLV value length", &sub_tlv.value)?;
                }
            }
            Ok(())
        })?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn color_value(color: u32) -> Vec<u8> {
        let mut value = vec![0x03, 0x0b, 0x00, 0x00];
        value.extend_from_slice(&color.to_be_bytes());
        value
    }

    #[test]
    fn test_parse_tunnel_encapsulation_simple() {
        let mut data = BytesMut::new();

        // Tunnel Type: VXLAN (8)
        data.put_u16(8);
        // Tunnel Length: 10 bytes (color sub-TLV: 1 type + 1 length + 8 value)
        data.put_u16(10);
        // Color Sub-TLV: type=4, length=8, value=Color EC 0x030b + flags + color 100
        data.put_u8(4);
        data.put_u8(8);
        data.put_slice(&color_value(100));

        let bytes = data.freeze();
        let result = parse_tunnel_encapsulation_attribute(bytes).unwrap();

        if let AttributeValue::TunnelEncapsulation(attr) = result {
            assert_eq!(attr.tunnel_tlvs.len(), 1);

            let tunnel = &attr.tunnel_tlvs[0];
            assert_eq!(tunnel.tunnel_type, TunnelType::Vxlan);
            assert_eq!(tunnel.sub_tlvs.len(), 1);

            let sub_tlv = &tunnel.sub_tlvs[0];
            assert_eq!(sub_tlv.sub_tlv_type, SubTlvType::Color);
            assert_eq!(sub_tlv.value, color_value(100));

            assert_eq!(tunnel.get_color(), Some(100));
        } else {
            panic!("Expected TunnelEncapsulation attribute");
        }
    }

    #[test]
    fn test_parse_tunnel_encapsulation_multiple_sub_tlvs() {
        let mut data = BytesMut::new();

        // Tunnel Type: VXLAN (8)
        data.put_u16(8);
        // Tunnel Length: 14 bytes total (10 for color, 4 for UDP port)
        data.put_u16(14);

        // Color Sub-TLV: type=4, length=8, value=Color EC
        data.put_u8(4);
        data.put_u8(8);
        data.put_slice(&color_value(100));

        // UDP Destination Port Sub-TLV: type=8, length=2, value=4789
        data.put_u8(8);
        data.put_u8(2);
        data.put_u16(4789);

        let bytes = data.freeze();
        let result = parse_tunnel_encapsulation_attribute(bytes).unwrap();

        if let AttributeValue::TunnelEncapsulation(attr) = result {
            assert_eq!(attr.tunnel_tlvs.len(), 1);

            let tunnel = &attr.tunnel_tlvs[0];
            assert_eq!(tunnel.tunnel_type, TunnelType::Vxlan);
            assert_eq!(tunnel.sub_tlvs.len(), 2);

            assert_eq!(tunnel.get_color(), Some(100));
            assert_eq!(tunnel.get_udp_destination_port(), Some(4789));
        } else {
            panic!("Expected TunnelEncapsulation attribute");
        }
    }

    #[test]
    fn test_parse_tunnel_encapsulation_extended_length() {
        let mut data = BytesMut::new();

        // Tunnel Type: SR Policy (15)
        data.put_u16(15);
        // Tunnel Length: 5 bytes (1 + 2 + 2 = 5 total)
        data.put_u16(5);

        // Segment List Sub-TLV (type 128): extended length format
        data.put_u8(128);
        data.put_u16(2); // 2-byte length field
        data.put_u16(0); // Empty segment list for test

        let bytes = data.freeze();
        let result = parse_tunnel_encapsulation_attribute(bytes).unwrap();

        if let AttributeValue::TunnelEncapsulation(attr) = result {
            assert_eq!(attr.tunnel_tlvs.len(), 1);

            let tunnel = &attr.tunnel_tlvs[0];
            assert_eq!(tunnel.tunnel_type, TunnelType::SrPolicy);
            assert_eq!(tunnel.sub_tlvs.len(), 1);

            let sub_tlv = &tunnel.sub_tlvs[0];
            assert_eq!(sub_tlv.sub_tlv_type, SubTlvType::SegmentList);
        } else {
            panic!("Expected TunnelEncapsulation attribute");
        }
    }

    #[test]
    fn test_encode_tunnel_encapsulation() {
        let mut attr = TunnelEncapAttribute::new();
        let mut tunnel_tlv = TunnelEncapTlv::new(TunnelType::Vxlan);

        // Add color sub-TLV
        let color_sub_tlv = SubTlv::new(SubTlvType::Color, color_value(100));
        tunnel_tlv.add_sub_tlv(color_sub_tlv);

        attr.add_tunnel_tlv(tunnel_tlv);

        let mut encoded = BytesMut::new();
        encode_tunnel_encapsulation_attribute(&attr, &mut encoded).unwrap();

        // Should encode back to the same format we can parse
        let parsed = parse_tunnel_encapsulation_attribute(encoded.freeze()).unwrap();

        if let AttributeValue::TunnelEncapsulation(parsed_attr) = parsed {
            assert_eq!(parsed_attr.tunnel_tlvs.len(), 1);
            assert_eq!(parsed_attr.tunnel_tlvs[0].tunnel_type, TunnelType::Vxlan);
            assert_eq!(parsed_attr.tunnel_tlvs[0].get_color(), Some(100));
        } else {
            panic!("Expected TunnelEncapsulation attribute");
        }
    }

    #[test]
    fn test_parse_tunnel_encapsulation_truncated() {
        // Test with truncated data
        let mut data = BytesMut::new();
        data.put_u16(8); // Tunnel type
        data.put_u16(10); // Tunnel length (but we'll only provide 2 bytes)
        data.put_u16(0); // Only 2 bytes instead of 10

        let bytes = data.freeze();
        let result = parse_tunnel_encapsulation_attribute(bytes);

        assert!(result.is_err());
        if let Err(ParserError::TruncatedMsg(msg)) = result {
            assert!(msg.contains("Expected 10 bytes"));
        } else {
            panic!("Expected TruncatedMsg error");
        }
    }

    #[test]
    fn test_tunnel_type_from_unknown() {
        // Unknown tunnel types keep their raw code instead of collapsing to Reserved.
        let tunnel_type = TunnelType::from(999u16);
        assert_eq!(tunnel_type, TunnelType::Unknown(999));
        assert_eq!(u16::from(tunnel_type), 999);
    }

    #[test]
    fn test_sub_tlv_type_from_unknown() {
        // Unknown sub-TLV types keep their raw code instead of collapsing to Reserved.
        let sub_tlv_type = SubTlvType::from(200u8);
        assert_eq!(sub_tlv_type, SubTlvType::Unknown(200));
        assert_eq!(u8::from(sub_tlv_type), 200);
    }

    #[test]
    fn test_unknown_tunnel_type_and_sub_tlv_round_trip() {
        let mut value = Vec::new();
        // Tunnel type 9999, one sub-TLV type 130 (2-octet length) with 2-byte value
        value.extend_from_slice(&9999u16.to_be_bytes());
        value.extend_from_slice(&5u16.to_be_bytes());
        value.push(130);
        value.extend_from_slice(&2u16.to_be_bytes());
        value.extend_from_slice(&[0xaa, 0xbb]);

        let parsed = parse_tunnel_encapsulation_attribute(Bytes::from(value.clone())).unwrap();
        if let AttributeValue::TunnelEncapsulation(attr) = parsed {
            assert_eq!(attr.tunnel_tlvs[0].tunnel_type, TunnelType::Unknown(9999));
            assert_eq!(
                attr.tunnel_tlvs[0].sub_tlvs[0].sub_tlv_type,
                SubTlvType::Unknown(130)
            );
            let mut encoded = BytesMut::new();
            encode_tunnel_encapsulation_attribute(&attr, &mut encoded).unwrap();
            assert_eq!(encoded.as_ref(), value.as_slice());
        } else {
            panic!("Expected TunnelEncapsulation attribute");
        }
    }
}
