//! BGP Extended Communities Attribute
//!
//! RFC4360: <https://datatracker.ietf.org/doc/html/rfc4360#section-4.5>
//! IANA Codes: <https://www.iana.org/assignments/bgp-extended-communities/bgp-extended-communities.xhtml>

use crate::error::EncodingError;
use crate::models::*;
use crate::ParserError;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::net::Ipv4Addr;

/// Decode one 8-octet extended community, which is the unit both the attribute parser and the
/// borrowed element view read.
pub(crate) fn parse_extended_community_one<R: crate::parser::ReadUtils>(
    input: &mut R,
) -> Result<ExtendedCommunity, ParserError> {
    let ec_type_u8 = input.read_u8()?;
    let ec: ExtendedCommunity = match ExtendedCommunityType::from(ec_type_u8) {
        ExtendedCommunityType::TransitiveTwoOctetAs => {
            let sub_type = input.read_u8()?;
            match sub_type {
                0x04 => {
                    // BGP Link Bandwidth - RFC 10005
                    let global_admin = input.read_u16()?;
                    let bandwidth_bits = input.read_u32()?;
                    let bandwidth = f32::from_bits(bandwidth_bits);
                    ExtendedCommunity::LinkBandwidth(LinkBandwidth {
                        global_admin,
                        bandwidth,
                        transitive: true,
                    })
                }
                _ => {
                    // Standard TransitiveTwoOctetAs
                    let global = input.read_u16()?;
                    let mut local: [u8; 4] = [0; 4];
                    input.read_exact(&mut local[..])?;
                    ExtendedCommunity::TransitiveTwoOctetAs(TwoOctetAsExtCommunity {
                        subtype: sub_type,
                        global_admin: Asn::new_16bit(global),
                        local_admin: local,
                    })
                }
            }
        }
        ExtendedCommunityType::NonTransitiveTwoOctetAs => {
            let sub_type = input.read_u8()?;
            match sub_type {
                0x04 => {
                    // BGP Link Bandwidth - RFC 10005
                    let global_admin = input.read_u16()?;
                    let bandwidth_bits = input.read_u32()?;
                    let bandwidth = f32::from_bits(bandwidth_bits);
                    ExtendedCommunity::LinkBandwidth(LinkBandwidth {
                        global_admin,
                        bandwidth,
                        transitive: false,
                    })
                }
                _ => {
                    // Standard NonTransitiveTwoOctetAs
                    let global = input.read_u16()?;
                    let mut local: [u8; 4] = [0; 4];
                    input.read_exact(&mut local)?;
                    ExtendedCommunity::NonTransitiveTwoOctetAs(TwoOctetAsExtCommunity {
                        subtype: sub_type,
                        global_admin: Asn::new_16bit(global),
                        local_admin: local,
                    })
                }
            }
        }

        ExtendedCommunityType::TransitiveIpv4Addr => {
            let sub_type = input.read_u8()?;
            let global = Ipv4Addr::from(input.read_u32()?);
            let mut local: [u8; 2] = [0; 2];
            input.read_exact(&mut local)?;
            match sub_type {
                0x0c => {
                    // Flow Specification Redirect-to-IPv4 - RFC 10085
                    ExtendedCommunity::FlowSpecRedirectToIpv4(FlowSpecRedirectToIpv4 {
                        target: global,
                        copy: local[1] & 0x01 != 0,
                    })
                }
                _ => ExtendedCommunity::TransitiveIpv4Addr(Ipv4AddrExtCommunity {
                    subtype: sub_type,
                    global_admin: global,
                    local_admin: local,
                }),
            }
        }
        ExtendedCommunityType::NonTransitiveIpv4Addr => {
            let sub_type = input.read_u8()?;
            let global = Ipv4Addr::from(input.read_u32()?);
            let mut local: [u8; 2] = [0; 2];
            input.read_exact(&mut local)?;
            ExtendedCommunity::NonTransitiveIpv4Addr(Ipv4AddrExtCommunity {
                subtype: sub_type,
                global_admin: global,
                local_admin: local,
            })
        }
        ExtendedCommunityType::TransitiveFourOctetAs => {
            let sub_type = input.read_u8()?;
            let global = input.read_u32()?;
            let mut local: [u8; 2] = [0; 2];
            input.read_exact(&mut local)?;
            ExtendedCommunity::TransitiveFourOctetAs(FourOctetAsExtCommunity {
                subtype: sub_type,
                global_admin: Asn::new_32bit(global),
                local_admin: local,
            })
        }
        ExtendedCommunityType::NonTransitiveFourOctetAs => {
            let sub_type = input.read_u8()?;
            let global = input.read_u32()?;
            let mut local: [u8; 2] = [0; 2];
            input.read_exact(&mut local)?;
            ExtendedCommunity::NonTransitiveFourOctetAs(FourOctetAsExtCommunity {
                subtype: sub_type,
                global_admin: Asn::new_32bit(global),
                local_admin: local,
            })
        }

        ExtendedCommunityType::TransitiveOpaque => {
            let sub_type = input.read_u8()?;
            match sub_type {
                // Color Extended Community - RFC 9012 §4.5 (2-octet Flags + 4-octet Color)
                0x0b => {
                    let flags = input.read_u16()?;
                    let color = input.read_u32()?;
                    ExtendedCommunity::Color(ColorExtCommunity { flags, color })
                }
                _ => {
                    let mut value: [u8; 6] = [0; 6];
                    input.read_exact(&mut value)?;
                    ExtendedCommunity::TransitiveOpaque(OpaqueExtCommunity {
                        subtype: sub_type,
                        value,
                    })
                }
            }
        }
        ExtendedCommunityType::TransportClass
        | ExtendedCommunityType::NonTransitiveTransportClass => {
            // Transport Class extended community - RFC 9832 §4.3. Only subtype
            // 0x02 (Route Target) is defined; other subtypes keep the octets
            // verbatim so a receiver can report them as invalid.
            let transitive = ec_type_u8 == 0x0a;
            let sub_type = input.read_u8()?;
            match sub_type {
                0x02 => {
                    let reserved = input.read_u16()?;
                    let tc_id = input.read_u32()?;
                    ExtendedCommunity::TransportClassRouteTarget(TransportClassRouteTarget {
                        reserved,
                        tc_id,
                        transitive,
                    })
                }
                _ => {
                    let mut buffer: [u8; 8] = [0; 8];
                    buffer[0] = ec_type_u8;
                    buffer[1] = sub_type;
                    input.read_exact(&mut buffer[2..])?;
                    ExtendedCommunity::Raw(buffer)
                }
            }
        }
        ExtendedCommunityType::NonTransitiveOpaque => {
            let sub_type = input.read_u8()?;
            let mut value: [u8; 6] = [0; 6];
            input.read_exact(&mut value)?;
            ExtendedCommunity::NonTransitiveOpaque(OpaqueExtCommunity {
                subtype: sub_type,
                value,
            })
        }
        ExtendedCommunityType::Evpn => {
            let sub_type = input.read_u8()?;
            match sub_type {
                // MAC Mobility - RFC 7432 §7.7
                0x00 => {
                    let flags = input.read_u8()?;
                    // Reserved octet, sent as zero and ignored on receipt.
                    input.read_u8()?;
                    let sequence = input.read_u32()?;
                    ExtendedCommunity::MacMobility(MacMobility {
                        sticky: flags & 0x01 != 0,
                        sequence,
                    })
                }
                // Other EVPN sub-types (ESI Label, ES-Import Route Target,
                // Router's MAC, Layer 2 Attributes, E-Tree, Default Gateway,
                // ARP/ND) and anything newer keep their octets verbatim.
                _ => {
                    let mut buffer: [u8; 8] = [0; 8];
                    buffer[0] = ec_type_u8;
                    buffer[1] = sub_type;
                    input.read_exact(&mut buffer[2..])?;
                    ExtendedCommunity::Raw(buffer)
                }
            }
        }
        ExtendedCommunityType::Unknown(0x80) => {
            // Generic Transitive Experimental Use - RFC 8955 §7 Flow-Spec actions
            let sub_type = input.read_u8()?;
            match sub_type {
                0x06 => {
                    // Flow-Spec Traffic Rate (0x8006) - RFC 8955 §7.1
                    let as_number = input.read_u16()?;
                    let rate_bytes = input.read_u32()?;
                    let rate = f32::from_bits(rate_bytes);
                    // RFC 8955 §7.1: negative traffic-rate values MUST be
                    // treated as zero; `<=` also normalizes -0.0 to +0.0.
                    let rate = if rate <= 0.0 { 0.0 } else { rate };
                    ExtendedCommunity::FlowSpecTrafficRate(FlowSpecTrafficRate::new(
                        as_number, rate,
                    ))
                }
                0x07 => {
                    // Flow-Spec Traffic Action (0x8007) - RFC 8955 §7.3
                    // 6-octet value: 46 reserved bits (ignored on receipt) + S and T bits.
                    let _reserved = input.read_u16()?;
                    let flags = input.read_u32()?;
                    let terminal = (flags & 0x01) != 0;
                    let sample = (flags & 0x02) != 0;
                    ExtendedCommunity::FlowSpecTrafficAction(FlowSpecTrafficAction::new(
                        0, terminal, sample,
                    ))
                }
                0x08 => {
                    // Flow-Spec Redirect (0x8008, 2-octet AS) - RFC 8955 §7.4
                    let global = input.read_u16()?;
                    let mut local: [u8; 4] = [0; 4];
                    input.read_exact(&mut local)?;
                    ExtendedCommunity::FlowSpecRedirect(TwoOctetAsExtCommunity {
                        subtype: sub_type,
                        global_admin: Asn::new_16bit(global),
                        local_admin: local,
                    })
                }
                0x09 => {
                    // Flow-Spec Traffic Marking (0x8009) - RFC 8955 §7.5
                    // 6-octet value: 5 reserved octets + 2 reserved bits (ignored on receipt)
                    // + 6-bit DSCP in the rightmost bits (byte 7).
                    let _reserved0 = input.read_u16()?;
                    let _reserved1 = input.read_u16()?;
                    let _reserved2 = input.read_u8()?;
                    let dscp = input.read_u8()?;
                    ExtendedCommunity::FlowSpecTrafficMarking(FlowSpecTrafficMarking::new(0, dscp))
                }
                0x0c => {
                    // Flow-Spec Traffic Rate in Packets (0x800c) - RFC 8955 §7.2
                    let as_number = input.read_u16()?;
                    let rate_bytes = input.read_u32()?;
                    let rate = f32::from_bits(rate_bytes);
                    // RFC 8955 §7.2: negative traffic-rate-packets values MUST be
                    // treated as zero; `<=` also normalizes -0.0 to +0.0.
                    let rate = if rate <= 0.0 { 0.0 } else { rate };
                    ExtendedCommunity::FlowSpecTrafficRatePackets(FlowSpecTrafficRatePackets::new(
                        as_number, rate,
                    ))
                }
                _ => {
                    let mut buffer: [u8; 8] = [0; 8];
                    buffer[0] = ec_type_u8;
                    buffer[1] = sub_type;
                    input.read_exact(&mut buffer[2..])?;
                    ExtendedCommunity::Raw(buffer)
                }
            }
        }
        ExtendedCommunityType::Unknown(0x81) => {
            // Generic Transitive Experimental Use Part 2 - RFC 8955 §7.4
            let sub_type = input.read_u8()?;
            match sub_type {
                0x08 => {
                    // Flow-Spec Redirect (0x8108, IPv4) - RFC 8955 §7.4
                    let global = Ipv4Addr::from(input.read_u32()?);
                    let mut local: [u8; 2] = [0; 2];
                    input.read_exact(&mut local)?;
                    ExtendedCommunity::FlowSpecRedirectIpv4(Ipv4AddrExtCommunity {
                        subtype: sub_type,
                        global_admin: global,
                        local_admin: local,
                    })
                }
                _ => {
                    let mut buffer: [u8; 8] = [0; 8];
                    buffer[0] = ec_type_u8;
                    buffer[1] = sub_type;
                    input.read_exact(&mut buffer[2..])?;
                    ExtendedCommunity::Raw(buffer)
                }
            }
        }
        ExtendedCommunityType::Unknown(0x82) => {
            // Generic Transitive Experimental Use Part 3 - RFC 8955 §7.4
            let sub_type = input.read_u8()?;
            match sub_type {
                0x08 => {
                    // Flow-Spec Redirect (0x8208, 4-octet AS) - RFC 8955 §7.4
                    let global = input.read_u32()?;
                    let mut local: [u8; 2] = [0; 2];
                    input.read_exact(&mut local)?;
                    ExtendedCommunity::FlowSpecRedirectFourOctetAs(FourOctetAsExtCommunity {
                        subtype: sub_type,
                        global_admin: Asn::new_32bit(global),
                        local_admin: local,
                    })
                }
                _ => {
                    let mut buffer: [u8; 8] = [0; 8];
                    buffer[0] = ec_type_u8;
                    buffer[1] = sub_type;
                    input.read_exact(&mut buffer[2..])?;
                    ExtendedCommunity::Raw(buffer)
                }
            }
        }
        ExtendedCommunityType::Unknown(_) => {
            let mut buffer: [u8; 8] = [0; 8];
            buffer[0] = ec_type_u8;
            input.read_exact(&mut buffer[1..])?;

            ExtendedCommunity::Raw(buffer)
        }
    };
    Ok(ec)
}

pub fn parse_extended_community(mut input: Bytes) -> Result<AttributeValue, ParserError> {
    // RFC 4360, section 2: Each Extended Community is encoded as an 8-octet quantity [..]
    let num_communities = input.remaining() / 8;

    let mut communities = Vec::with_capacity(num_communities);

    while input.remaining() > 0 {
        let community = parse_extended_community_one(&mut input)?;
        // RFC 10005 §4: a Link Bandwidth Extended Community carrying a negative
        // link-bandwidth value SHALL be ignored.
        if matches!(
            &community,
            ExtendedCommunity::LinkBandwidth(link_bandwidth) if link_bandwidth.bandwidth < 0.0
        ) {
            continue;
        }
        communities.push(community);
    }

    debug_assert!(communities.len() <= num_communities);
    Ok(AttributeValue::ExtendedCommunities(communities))
}

/// Decode one 20-octet IPv6 address-specific extended community, the unit both the attribute
/// parser and the borrowed element view read.
pub(crate) fn parse_ipv6_extended_community_one<R: crate::parser::ReadUtils>(
    input: &mut R,
) -> Result<Ipv6AddrExtCommunity, ParserError> {
    let ec_type_u8 = input.read_u8()?;
    let sub_type = input.read_u8()?;
    let global = input.read_ipv6_address()?;
    let mut local: [u8; 2] = [0; 2];
    local[0] = input.read_u8()?;
    local[1] = input.read_u8()?;
    Ok(Ipv6AddrExtCommunity {
        community_type: ExtendedCommunityType::from(ec_type_u8),
        subtype: sub_type,
        global_admin: global,
        local_admin: local,
    })
}

pub fn parse_ipv6_extended_community(mut input: Bytes) -> Result<AttributeValue, ParserError> {
    // RFC 5701, section 2: Each IPv6 Address Specific extended community is encoded as a 20-octet quantity [..]
    let num_communities = input.remaining() / 20;

    let mut communities = Vec::with_capacity(num_communities);
    while input.remaining() > 0 {
        communities.push(parse_ipv6_extended_community_one(&mut input)?);
    }

    debug_assert!(communities.len() == num_communities);
    Ok(AttributeValue::Ipv6AddressSpecificExtendedCommunities(
        communities,
    ))
}

pub fn encode_extended_communities(
    communities: &Vec<ExtendedCommunity>,
) -> Result<Bytes, EncodingError> {
    let expected_len = 8 * communities.len();
    let mut bytes = BytesMut::with_capacity(expected_len);

    for community in communities {
        let ec_type = u8::from(community.community_type());
        match community {
            ExtendedCommunity::TransitiveTwoOctetAs(two_octet)
            | ExtendedCommunity::NonTransitiveTwoOctetAs(two_octet) => {
                bytes.put_u8(ec_type);
                bytes.put_u8(two_octet.subtype);
                bytes.put_u16(two_octet.global_admin.into());
                bytes.put_slice(two_octet.local_admin.as_slice());
            }
            ExtendedCommunity::TransitiveIpv4Addr(ipv4)
            | ExtendedCommunity::NonTransitiveIpv4Addr(ipv4) => {
                bytes.put_u8(ec_type);
                bytes.put_u8(ipv4.subtype);
                bytes.put_u32(ipv4.global_admin.into());
                bytes.put_slice(ipv4.local_admin.as_slice());
            }

            ExtendedCommunity::TransitiveFourOctetAs(four_octet)
            | ExtendedCommunity::NonTransitiveFourOctetAs(four_octet) => {
                bytes.put_u8(ec_type);
                bytes.put_u8(four_octet.subtype);
                bytes.put_u32(four_octet.global_admin.into());
                bytes.put_slice(four_octet.local_admin.as_slice());
            }

            ExtendedCommunity::TransitiveOpaque(opaque)
            | ExtendedCommunity::NonTransitiveOpaque(opaque) => {
                bytes.put_u8(ec_type);
                bytes.put_u8(opaque.subtype);
                bytes.put_slice(&opaque.value);
            }

            ExtendedCommunity::FlowSpecTrafficRate(rate) => {
                // RFC 8955 §7.1: the traffic-rate MUST NOT be negative on the wire.
                let value = if rate.rate_bytes_per_sec == 0.0 {
                    0.0
                } else if rate.rate_bytes_per_sec < 0.0 {
                    return Err(EncodingError::unencodable(
                        "FlowSpec traffic-rate",
                        "a negative traffic-rate cannot be encoded (RFC 8955 §7.1)",
                    ));
                } else {
                    rate.rate_bytes_per_sec
                };
                bytes.put_u8(ec_type);
                bytes.put_u8(0x06); // subtype
                bytes.put_u16(rate.as_number);
                bytes.put_f32(value);
            }
            ExtendedCommunity::FlowSpecTrafficRatePackets(rate) => {
                // RFC 8955 §7.2: the traffic-rate-packets MUST NOT be negative on the wire.
                let value = if rate.rate_packets_per_sec == 0.0 {
                    0.0
                } else if rate.rate_packets_per_sec < 0.0 {
                    return Err(EncodingError::unencodable(
                        "FlowSpec traffic-rate-packets",
                        "a negative traffic-rate-packets cannot be encoded (RFC 8955 §7.2)",
                    ));
                } else {
                    rate.rate_packets_per_sec
                };
                bytes.put_u8(ec_type);
                bytes.put_u8(0x0c); // subtype
                bytes.put_u16(rate.as_number);
                bytes.put_f32(value);
            }
            ExtendedCommunity::FlowSpecTrafficAction(action) => {
                // RFC 8955 §7.3: all 46 reserved bits MUST be set to zero on encode;
                // `action.as_number` is retained on the struct for API compatibility only.
                bytes.put_u8(ec_type);
                bytes.put_u8(0x07); // subtype
                bytes.put_u16(0); // reserved
                let mut flags = 0u32;
                if action.terminal {
                    flags |= 0x01;
                }
                if action.sample {
                    flags |= 0x02;
                }
                bytes.put_u32(flags);
            }
            ExtendedCommunity::FlowSpecRedirect(redirect) => {
                bytes.put_u8(ec_type);
                bytes.put_u8(0x08); // subtype
                bytes.put_u16(redirect.global_admin.into());
                bytes.put_slice(redirect.local_admin.as_slice());
            }
            ExtendedCommunity::FlowSpecRedirectIpv4(redirect) => {
                bytes.put_u8(ec_type);
                bytes.put_u8(0x08); // subtype
                bytes.put_u32(redirect.global_admin.into());
                bytes.put_slice(redirect.local_admin.as_slice());
            }
            ExtendedCommunity::FlowSpecRedirectFourOctetAs(redirect) => {
                bytes.put_u8(ec_type);
                bytes.put_u8(0x08); // subtype
                bytes.put_u32(redirect.global_admin.into());
                bytes.put_slice(redirect.local_admin.as_slice());
            }
            ExtendedCommunity::FlowSpecTrafficMarking(marking) => {
                // RFC 8955 §7.5: the first 42 bits of the 6-octet value are reserved and
                // MUST be set to zero on encode; `marking.as_number` is retained on the
                // struct for API compatibility only.
                bytes.put_u8(ec_type);
                bytes.put_u8(0x09); // subtype
                bytes.put_u16(0); // reserved
                bytes.put_u16(0); // reserved
                bytes.put_u8(0); // reserved
                bytes.put_u8(marking.dscp & 0x3F); // 6-bit DSCP in byte 7
            }
            ExtendedCommunity::FlowSpecRedirectToIpv4(redirect) => {
                // RFC 10085: subtype 0x0c; the Local Administrator is reserved bits
                // plus the C bit in the least significant bit.
                bytes.put_u8(ec_type);
                bytes.put_u8(0x0c);
                bytes.put_u32(redirect.target.into());
                bytes.put_u16(if redirect.copy { 1 } else { 0 });
            }
            ExtendedCommunity::LinkBandwidth(link_bandwidth) => {
                bytes.put_u8(ec_type);
                bytes.put_u8(0x04); // Link Bandwidth subtype
                bytes.put_u16(link_bandwidth.global_admin);
                bytes.put_f32(link_bandwidth.bandwidth);
            }
            ExtendedCommunity::MacMobility(mobility) => {
                bytes.put_u8(ec_type);
                bytes.put_u8(0x00); // MAC Mobility subtype
                bytes.put_u8(u8::from(mobility.sticky));
                bytes.put_u8(0); // reserved
                bytes.put_u32(mobility.sequence);
            }
            ExtendedCommunity::TransportClassRouteTarget(tc) => {
                // RFC 9832 §4.3: subtype 0x02, the Reserved field is preserved
                // unaltered on receipt (a freshly constructed value carries 0).
                bytes.put_u8(ec_type);
                bytes.put_u8(0x02);
                bytes.put_u16(tc.reserved);
                bytes.put_u32(tc.tc_id);
            }
            ExtendedCommunity::Color(color) => {
                bytes.put_u8(ec_type);
                bytes.put_u8(0x0b);
                bytes.put_u16(color.flags);
                bytes.put_u32(color.color);
            }
            ExtendedCommunity::Raw(raw) => {
                bytes.put_slice(raw);
            }
        }
    }

    debug_assert!(bytes.len() == expected_len);
    Ok(bytes.freeze())
}

pub fn encode_ipv6_extended_communities(communities: &Vec<Ipv6AddrExtCommunity>) -> Bytes {
    let mut bytes = BytesMut::new();
    for community in communities {
        let ec_type = u8::from(community.community_type);
        bytes.put_u8(ec_type);
        bytes.put_u8(community.subtype);
        bytes.put_u128(community.global_admin.into());
        bytes.put_slice(community.local_admin.as_slice());
    }
    bytes.freeze()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    // TransitiveTwoOctetAsSpecific = 0x00,
    // TransitiveIpv4AddressSpecific = 0x01,
    // TransitiveFourOctetAsSpecific = 0x02,
    // TransitiveOpaque = 0x03,

    #[test]
    fn test_parse_mac_mobility() {
        // MAC Mobility, sequence 7, sticky flag clear - RFC 7432 §7.7
        let data: Vec<u8> = vec![0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07];
        if let AttributeValue::ExtendedCommunities(communities) =
            parse_extended_community(Bytes::from(data)).unwrap()
        {
            assert_eq!(communities.len(), 1);
            assert_eq!(
                communities[0],
                ExtendedCommunity::MacMobility(MacMobility {
                    sticky: false,
                    sequence: 7
                })
            );
        } else {
            panic!("expected extended communities");
        }

        // Sticky bit set in the flags octet.
        let data: Vec<u8> = vec![0x06, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00];
        if let AttributeValue::ExtendedCommunities(communities) =
            parse_extended_community(Bytes::from(data)).unwrap()
        {
            assert_eq!(
                communities[0],
                ExtendedCommunity::MacMobility(MacMobility {
                    sticky: true,
                    sequence: 256
                })
            );
        }

        // Other EVPN sub-types stay raw, with type and sub-type preserved:
        // 0x0c is the Encapsulation extended community, VXLAN tunnel type 8.
        let data: Vec<u8> = vec![0x06, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08];
        let expected: [u8; 8] = data.clone().try_into().unwrap();
        if let AttributeValue::ExtendedCommunities(communities) =
            parse_extended_community(Bytes::from(data)).unwrap()
        {
            assert_eq!(communities[0], ExtendedCommunity::Raw(expected));
        }

        // The MAC Mobility community round-trips through the encoder.
        let community = ExtendedCommunity::MacMobility(MacMobility {
            sticky: true,
            sequence: 42,
        });
        let encoded = encode_extended_communities(&vec![community]).unwrap();
        assert_eq!(
            &encoded[..],
            &[0x06, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 42]
        );
    }

    #[test]
    fn test_parse_extended_communities_two_octet_as() {
        // test Transitive Two Octet AS Specific
        let data: Vec<u8> = vec![
            0x00, // Transitive Two Octet AS Specific
            0x02, // Route Target
            0x00, 0x01, // AS 1
            0x00, 0x00, 0x00, 0x01, // Local Admin 1
        ];

        if let AttributeValue::ExtendedCommunities(communities) =
            parse_extended_community(Bytes::from(data)).unwrap()
        {
            assert_eq!(communities.len(), 1);
            if let ExtendedCommunity::TransitiveTwoOctetAs(community) = &communities[0] {
                assert_eq!(community.subtype, 0x02);
                assert_eq!(community.global_admin, Asn::new_16bit(1));
                assert_eq!(community.local_admin, [0x00, 0x00, 0x00, 0x01]);
            }
        }

        // test Nontransitive Two Octet AS Specific
        let data: Vec<u8> = vec![
            0x40, // Nontransitive Two Octet AS Specific
            0x02, // Route Target
            0x00, 0x01, // AS 1
            0x00, 0x00, 0x00, 0x01, // Local Admin 1
        ];

        if let AttributeValue::ExtendedCommunities(communities) =
            parse_extended_community(Bytes::from(data)).unwrap()
        {
            assert_eq!(communities.len(), 1);
            if let ExtendedCommunity::NonTransitiveTwoOctetAs(community) = &communities[0] {
                assert_eq!(community.subtype, 0x02);
                assert_eq!(community.global_admin, Asn::new_16bit(1));
                assert_eq!(community.local_admin, [0x00, 0x00, 0x00, 0x01]);
            }
        }
    }

    #[test]
    fn test_parse_transitive_link_bandwidth() {
        // test Transitive Link Bandwidth
        let data: Vec<u8> = vec![
            0x00, // Transitive Two Octet AS Specific
            0x04, // Link Bandwidth subtype
            0x00, 0x01, // Global Administrator 1
            0x44, 0x7A, 0x00, 0x00, // Bandwidth = 1000.0 bytes/second
        ];

        let parsed = parse_extended_community(Bytes::from(data)).unwrap();

        let communities = match parsed {
            AttributeValue::ExtendedCommunities(communities) => communities,
            other => panic!("expected ExtendedCommunities, got {other:?}"),
        };

        assert_eq!(communities.len(), 1);

        let community = match &communities[0] {
            ExtendedCommunity::LinkBandwidth(community) => community,
            other => panic!("expected LinkBandwidth, got {other:?}"),
        };

        assert_eq!(community.global_admin, 1);
        assert_eq!(community.bandwidth.to_bits(), 1000.0_f32.to_bits());
        assert!(community.transitive);
    }

    #[test]
    fn test_parse_nontransitive_link_bandwidth() {
        // test Non-Transitive Link Bandwidth
        let data: Vec<u8> = vec![
            0x40, // Non-Transitive Two Octet AS Specific
            0x04, // Link Bandwidth subtype
            0x00, 0x01, // Global Administrator 1
            0x44, 0x7A, 0x00, 0x00, // Bandwidth = 1000.0 bytes/second
        ];

        let parsed = parse_extended_community(Bytes::from(data)).unwrap();

        let communities = match parsed {
            AttributeValue::ExtendedCommunities(communities) => communities,
            other => panic!("expected ExtendedCommunities, got {other:?}"),
        };

        assert_eq!(communities.len(), 1);

        let community = match &communities[0] {
            ExtendedCommunity::LinkBandwidth(community) => community,
            other => panic!("expected LinkBandwidth, got {other:?}"),
        };

        assert_eq!(community.global_admin, 1);
        assert_eq!(community.bandwidth.to_bits(), 1000.0_f32.to_bits());
        assert!(!community.transitive);
    }

    #[test]
    fn test_parse_extended_communities_ipv4() {
        let data: Vec<u8> = vec![
            0x01, // Transitive IPv4 Address Specific
            0x02, // Route Target
            0xC0, 0x00, 0x02, 0x01, // ipv4: 192.0.2.1
            0x00, 0x01, // Local Admin 1
        ];

        if let AttributeValue::ExtendedCommunities(communities) =
            parse_extended_community(Bytes::from(data)).unwrap()
        {
            assert_eq!(communities.len(), 1);
            if let ExtendedCommunity::TransitiveIpv4Addr(community) = &communities[0] {
                assert_eq!(community.subtype, 0x02);
                assert_eq!(community.global_admin, Ipv4Addr::new(192, 0, 2, 1));
                assert_eq!(community.local_admin, [0x00, 0x01]);
            } else {
                panic!("Unexpected community type");
            }
        } else {
            panic!("Unexpected attribute type");
        }
    }

    #[test]
    fn test_parse_flowspec_redirect_to_ipv4() {
        // RFC 10085 §2: IPv4-address-specific type 0x01, subtype 0x0c. The target is
        // the Global Administrator and the C bit is the LSB of the Local Administrator.
        for (flags, copy) in [([0x00, 0x00], false), ([0x00, 0x01], true)] {
            let mut data = vec![
                0x01, // Transitive IPv4 Address Specific
                0x0c, // Flow Specification Redirect-to-IPv4
                0xc0, 0x00, 0x02, 0x01, // target: 192.0.2.1
            ];
            data.extend_from_slice(&flags);

            let communities = match parse_extended_community(Bytes::from(data.clone())).unwrap() {
                AttributeValue::ExtendedCommunities(communities) => communities,
                other => panic!("expected ExtendedCommunities, got {other:?}"),
            };
            assert_eq!(
                communities,
                vec![ExtendedCommunity::FlowSpecRedirectToIpv4(
                    FlowSpecRedirectToIpv4 {
                        target: Ipv4Addr::new(192, 0, 2, 1),
                        copy,
                    }
                )]
            );
            assert_eq!(
                communities[0].community_type(),
                ExtendedCommunityType::TransitiveIpv4Addr
            );
            assert_eq!(
                encode_extended_communities(&communities).unwrap(),
                Bytes::from(data)
            );
        }

        // RFC 10085 §2: the reserved Local Administrator bits are ignored on
        // receipt and written as zero on encode.
        let data = vec![0x01, 0x0c, 0xc0, 0x00, 0x02, 0x01, 0xff, 0xfe];
        let communities = match parse_extended_community(Bytes::from(data)).unwrap() {
            AttributeValue::ExtendedCommunities(communities) => communities,
            other => panic!("expected ExtendedCommunities, got {other:?}"),
        };
        assert_eq!(
            communities,
            vec![ExtendedCommunity::FlowSpecRedirectToIpv4(
                FlowSpecRedirectToIpv4 {
                    target: Ipv4Addr::new(192, 0, 2, 1),
                    copy: false,
                }
            )]
        );
        assert_eq!(
            encode_extended_communities(&communities).unwrap(),
            Bytes::from_static(&[0x01, 0x0c, 0xc0, 0x00, 0x02, 0x01, 0x00, 0x00])
        );
    }

    #[test]
    fn test_encode_flowspec_redirect_to_ipv4() {
        let community = ExtendedCommunity::FlowSpecRedirectToIpv4(FlowSpecRedirectToIpv4 {
            target: Ipv4Addr::new(192, 0, 2, 1),
            copy: true,
        });
        let bytes = encode_extended_communities(&vec![community]).unwrap();
        assert_eq!(
            bytes,
            Bytes::from_static(&[0x01, 0x0c, 0xc0, 0x00, 0x02, 0x01, 0x00, 0x01])
        );
    }

    #[test]
    fn test_parse_flowspec_redirect_to_ipv6() {
        // RFC 10085 §2: IPv6-address-specific type 0x000c, which on the wire is
        // type octet 0x00 and subtype 0x0c in the IPv6 Address Specific attribute.
        let target = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
        for (flags, copy) in [([0x00, 0x01], true), ([0x00, 0x00], false)] {
            let mut data: Vec<u8> = vec![
                0x00, // transitive IPv6 address-specific type octet (0x000c high byte)
                0x0c, // Flow Specification Redirect-to-IPv6 subtype
                0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x01, // target: 2001:db8::1
            ];
            data.extend_from_slice(&flags);
            let communities = match parse_ipv6_extended_community(Bytes::from(data)).unwrap() {
                AttributeValue::Ipv6AddressSpecificExtendedCommunities(communities) => communities,
                other => panic!("expected Ipv6AddressSpecificExtendedCommunities, got {other:?}"),
            };
            assert_eq!(
                communities[0].flowspec_redirect_to_ipv6(),
                Some((target, copy))
            );
        }

        // Reserved Local Administrator bits are ignored on receipt (RFC 10085 §2).
        let base = Ipv6AddrExtCommunity {
            community_type: ExtendedCommunityType::TransitiveTwoOctetAs,
            subtype: 0x0c,
            global_admin: target,
            local_admin: [0xff, 0xfe],
        };
        assert_eq!(base.flowspec_redirect_to_ipv6(), Some((target, false)));

        // A community with another subtype is not the redirect action.
        let other_subtype = Ipv6AddrExtCommunity {
            subtype: 0x02,
            ..base
        };
        assert_eq!(other_subtype.flowspec_redirect_to_ipv6(), None);

        // The non-transitive type octet is a different registry entry.
        let non_transitive = Ipv6AddrExtCommunity {
            community_type: ExtendedCommunityType::NonTransitiveTwoOctetAs,
            ..base
        };
        assert_eq!(non_transitive.flowspec_redirect_to_ipv6(), None);
    }

    #[test]
    fn test_parse_extended_communities_four_octet_as() {
        let data: Vec<u8> = vec![
            0x02, // Transitive Four Octet AS Specific
            0x02, // Route Target
            0x00, 0x00, 0x00, 0x01, // AS 1
            0x00, 0x01, // Local Admin 1
        ];

        if let AttributeValue::ExtendedCommunities(communities) =
            parse_extended_community(Bytes::from(data)).unwrap()
        {
            assert_eq!(communities.len(), 1);
            if let ExtendedCommunity::TransitiveFourOctetAs(community) = &communities[0] {
                assert_eq!(community.subtype, 0x02);
                assert_eq!(community.global_admin, Asn::new_16bit(1));
                assert_eq!(community.local_admin, [0x00, 0x01]);
            } else {
                panic!("Unexpected community type");
            }
        } else {
            panic!("Unexpected attribute type");
        }
    }

    #[test]
    fn test_parse_extended_communities_opaque() {
        let data: Vec<u8> = vec![
            0x03, // Transitive Opaque
            0x02, // Route Target
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, // Opaque
        ];

        if let AttributeValue::ExtendedCommunities(communities) =
            parse_extended_community(Bytes::from(data)).unwrap()
        {
            assert_eq!(communities.len(), 1);
            if let ExtendedCommunity::TransitiveOpaque(community) = &communities[0] {
                assert_eq!(community.subtype, 0x02);
                assert_eq!(community.value, [0x00, 0x01, 0x02, 0x03, 0x04, 0x05]);
            } else {
                panic!("Unexpected community type");
            }
        } else {
            panic!("Unexpected attribute type");
        }
    }

    #[test]
    fn test_parse_extended_communities_ipv6() {
        let data: Vec<u8> = vec![
            0x40, // Transitive IPv6 Address Specific
            0x02, // Route Target
            0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01, // ipv6: 2001:db8::1
            0x00, 0x01, // Local Admin 1
        ];

        if let AttributeValue::Ipv6AddressSpecificExtendedCommunities(communities) =
            parse_ipv6_extended_community(Bytes::from(data)).unwrap()
        {
            assert_eq!(communities.len(), 1);
            let community = communities[0];
            assert_eq!(
                community.community_type,
                ExtendedCommunityType::NonTransitiveTwoOctetAs
            );
            assert_eq!(community.subtype, 0x02);
            assert_eq!(
                community.global_admin,
                Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)
            );
            assert_eq!(community.local_admin, [0x00, 0x01]);
        } else {
            panic!("Unexpected attribute type");
        }
    }

    #[test]
    fn test_encode_raw_extended_community() {
        let community = ExtendedCommunity::Raw([0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]);
        let bytes = encode_extended_communities(&vec![community]).unwrap();
        assert_eq!(
            bytes,
            Bytes::from_static(&[0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07])
        );
    }

    #[test]
    fn test_encode_transitive_link_bandwidth() {
        let community = ExtendedCommunity::LinkBandwidth(LinkBandwidth {
            global_admin: 1,
            bandwidth: 1000.0,
            transitive: true,
        });
        let bytes = encode_extended_communities(&vec![community]).unwrap();
        assert_eq!(
            bytes,
            Bytes::from_static(&[
                0x00, // Transitive Two-Octet AS Specific
                0x04, // Link Bandwidth subtype
                0x00, 0x01, // Global Administrator 1
                0x44, 0x7A, 0x00, 0x00, // Bandwidth 1000.0 bytes/second
            ])
        );
    }

    #[test]
    fn test_encode_nontransitive_link_bandwidth() {
        let community = ExtendedCommunity::LinkBandwidth(LinkBandwidth {
            global_admin: 1,
            bandwidth: 1000.0,
            transitive: false,
        });
        let bytes = encode_extended_communities(&vec![community]).unwrap();
        assert_eq!(
            bytes,
            Bytes::from_static(&[
                0x40, // Non-Transitive Two-Octet AS Specific
                0x04, // Link Bandwidth subtype
                0x00, 0x01, // Global Administrator 1
                0x44, 0x7A, 0x00, 0x00, // Bandwidth 1000.0 bytes/second
            ])
        );
    }

    #[test]
    fn test_link_bandwidth_round_trip() {
        let communities = vec![
            ExtendedCommunity::LinkBandwidth(LinkBandwidth {
                global_admin: 1,
                bandwidth: 1000.0,
                transitive: true,
            }),
            ExtendedCommunity::LinkBandwidth(LinkBandwidth {
                global_admin: 64512,
                bandwidth: 2500.0,
                transitive: false,
            }),
        ];
        let encoded = encode_extended_communities(&communities).unwrap();
        let parsed = parse_extended_community(encoded).unwrap();
        let parsed_communities = match parsed {
            AttributeValue::ExtendedCommunities(communities) => communities,
            other => panic!("expected ExtendedCommunities, got {other:?}"),
        };
        assert_eq!(parsed_communities, communities);
    }

    #[test]
    fn test_encode_ipv6_extended_communites() {
        let community = Ipv6AddrExtCommunity {
            community_type: ExtendedCommunityType::NonTransitiveTwoOctetAs,
            subtype: 0x02,
            global_admin: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
            local_admin: [0x00, 0x01],
        };
        let _bytes = encode_ipv6_extended_communities(&vec![community]);
    }

    #[test]
    fn test_flowspec_extended_communities() {
        // Test Flow-Spec Traffic Rate community (RFC 8955 §7.1, 0x8006)
        let rate_data = vec![
            0x80, // Generic Transitive Experimental Use
            0x06, // Traffic Rate subtype
            0xFC, 0x00, // AS 64512
            0x44, 0x7A, 0x00, 0x00, // 1000.0 as IEEE 754 float32
        ];

        if let AttributeValue::ExtendedCommunities(communities) =
            parse_extended_community(Bytes::from(rate_data.clone())).unwrap()
        {
            assert_eq!(communities.len(), 1);
            assert_eq!(
                communities[0].community_type(),
                ExtendedCommunityType::Unknown(0x80)
            );
            if let ExtendedCommunity::FlowSpecTrafficRate(rate) = &communities[0] {
                assert_eq!(rate.as_number, 64512);
                assert_eq!(rate.rate_bytes_per_sec, 1000.0);
            } else {
                panic!("Expected FlowSpecTrafficRate community");
            }
            assert_eq!(
                encode_extended_communities(&communities).unwrap(),
                rate_data
            );
        } else {
            panic!("Expected ExtendedCommunities attribute");
        }

        // Test Flow-Spec Traffic Action community (RFC 8955 §7.3, 0x8007)
        let action_data = vec![
            0x80, // Generic Transitive Experimental Use
            0x07, // Traffic Action subtype
            0x00, 0x00, // reserved / AS 0
            0x00, 0x00, 0x00, 0x03, // terminal=1, sample=1
        ];

        if let AttributeValue::ExtendedCommunities(communities) =
            parse_extended_community(Bytes::from(action_data.clone())).unwrap()
        {
            assert_eq!(communities.len(), 1);
            assert_eq!(
                communities[0].community_type(),
                ExtendedCommunityType::Unknown(0x80)
            );
            if let ExtendedCommunity::FlowSpecTrafficAction(action) = &communities[0] {
                assert_eq!(action.as_number, 0);
                assert!(action.terminal);
                assert!(action.sample);
            } else {
                panic!("Expected FlowSpecTrafficAction community");
            }
            assert_eq!(
                encode_extended_communities(&communities).unwrap(),
                action_data
            );
        } else {
            panic!("Expected ExtendedCommunities attribute");
        }

        // Test Flow-Spec Redirect community (RFC 8955 §7.4, 0x8008)
        let redirect_data = vec![
            0x80, // Generic Transitive Experimental Use
            0x08, // Redirect (2-octet AS) subtype
            0xFC, 0x00, // AS 64512
            0x00, 0x00, 0x00, 0x64, // Local admin = 100
        ];

        if let AttributeValue::ExtendedCommunities(communities) =
            parse_extended_community(Bytes::from(redirect_data.clone())).unwrap()
        {
            assert_eq!(communities.len(), 1);
            assert_eq!(
                communities[0].community_type(),
                ExtendedCommunityType::Unknown(0x80)
            );
            if let ExtendedCommunity::FlowSpecRedirect(redirect) = &communities[0] {
                assert_eq!(redirect.subtype, 0x08);
                assert_eq!(redirect.global_admin, Asn::new_16bit(64512));
                assert_eq!(redirect.local_admin, [0x00, 0x00, 0x00, 0x64]);
            } else {
                panic!("Expected FlowSpecRedirect community");
            }
            assert_eq!(
                encode_extended_communities(&communities).unwrap(),
                redirect_data
            );
        } else {
            panic!("Expected ExtendedCommunities attribute");
        }

        // Test Flow-Spec Traffic Marking community (RFC 8955 §7.5, 0x8009)
        // DSCP occupies the rightmost 6 bits (byte 7); bytes 2..7 are reserved.
        let marking_data = vec![
            0x80, // Generic Transitive Experimental Use
            0x09, // Traffic Marking subtype
            0x00, 0x00, // reserved / AS 0
            0x00, 0x00, 0x00, // reserved
            0x2E, // DSCP 46 (EF) in byte 7
        ];

        if let AttributeValue::ExtendedCommunities(communities) =
            parse_extended_community(Bytes::from(marking_data.clone())).unwrap()
        {
            assert_eq!(communities.len(), 1);
            assert_eq!(
                communities[0].community_type(),
                ExtendedCommunityType::Unknown(0x80)
            );
            if let ExtendedCommunity::FlowSpecTrafficMarking(marking) = &communities[0] {
                assert_eq!(marking.as_number, 0);
                assert_eq!(marking.dscp, 46);
            } else {
                panic!("Expected FlowSpecTrafficMarking community");
            }
            assert_eq!(
                encode_extended_communities(&communities).unwrap(),
                marking_data
            );
        } else {
            panic!("Expected ExtendedCommunities attribute");
        }

        // Non-zero high bits in Traffic Marking byte 7 are masked out on decode and encode
        let marking_high_bits = vec![0x80, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0xEE];
        if let AttributeValue::ExtendedCommunities(communities) =
            parse_extended_community(Bytes::from(marking_high_bits)).unwrap()
        {
            assert_eq!(
                communities[0],
                ExtendedCommunity::FlowSpecTrafficMarking(FlowSpecTrafficMarking::new(0, 46))
            );
            assert_eq!(
                encode_extended_communities(&communities).unwrap(),
                marking_data
            );
        } else {
            panic!("Expected ExtendedCommunities attribute");
        }

        // Type 0x40 subtypes 0x06..=0x09 are NonTransitiveTwoOctetAs, not FlowSpec
        let non_transitive = vec![0x40, 0x06, 0xFC, 0x00, 0x00, 0x00, 0x00, 0x01];
        if let AttributeValue::ExtendedCommunities(communities) =
            parse_extended_community(Bytes::from(non_transitive.clone())).unwrap()
        {
            assert_eq!(
                communities[0],
                ExtendedCommunity::NonTransitiveTwoOctetAs(TwoOctetAsExtCommunity {
                    subtype: 0x06,
                    global_admin: Asn::new_16bit(64512),
                    local_admin: [0x00, 0x00, 0x00, 0x01],
                })
            );
            assert_eq!(
                encode_extended_communities(&communities).unwrap(),
                non_transitive
            );
        } else {
            panic!("Expected ExtendedCommunities attribute");
        }

        // Unknown 0x80 subtype stays Raw
        let unknown_80 = vec![0x80, 0x0A, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
        if let AttributeValue::ExtendedCommunities(communities) =
            parse_extended_community(Bytes::from(unknown_80.clone())).unwrap()
        {
            assert_eq!(
                communities[0],
                ExtendedCommunity::Raw([0x80, 0x0A, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06])
            );
            assert_eq!(
                encode_extended_communities(&communities).unwrap(),
                unknown_80
            );
        } else {
            panic!("Expected ExtendedCommunities attribute");
        }
    }

    #[test]
    fn test_flowspec_extended_communities_encoding() {
        // Test encoding and round-trip of all RFC 8955 §7 Flow-Spec communities
        let communities = vec![
            ExtendedCommunity::FlowSpecTrafficRate(FlowSpecTrafficRate::new(64512, 1000.0)),
            ExtendedCommunity::FlowSpecTrafficRatePackets(FlowSpecTrafficRatePackets::new(
                64512, 500.0,
            )),
            ExtendedCommunity::FlowSpecTrafficAction(FlowSpecTrafficAction::new(0, true, true)),
            ExtendedCommunity::FlowSpecRedirect(TwoOctetAsExtCommunity {
                subtype: 0x08,
                global_admin: Asn::new_16bit(64512),
                local_admin: [0x00, 0x00, 0x00, 0x64],
            }),
            ExtendedCommunity::FlowSpecRedirectIpv4(Ipv4AddrExtCommunity {
                subtype: 0x08,
                global_admin: Ipv4Addr::new(192, 0, 2, 1),
                local_admin: [0x00, 0x64],
            }),
            ExtendedCommunity::FlowSpecRedirectFourOctetAs(FourOctetAsExtCommunity {
                subtype: 0x08,
                global_admin: Asn::new_32bit(4_200_000_001),
                local_admin: [0x00, 0x64],
            }),
            ExtendedCommunity::FlowSpecTrafficMarking(FlowSpecTrafficMarking::new(0, 46)),
        ];

        let encoded = encode_extended_communities(&communities).unwrap();
        let expected_wire: Vec<u8> = vec![
            0x80, 0x06, 0xFC, 0x00, 0x44, 0x7A, 0x00, 0x00, // Traffic Rate (bytes)
            0x80, 0x0C, 0xFC, 0x00, 0x43, 0xFA, 0x00, 0x00, // Traffic Rate (packets)
            0x80, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, // Traffic Action
            0x80, 0x08, 0xFC, 0x00, 0x00, 0x00, 0x00, 0x64, // Redirect (2-octet AS)
            0x81, 0x08, 0xC0, 0x00, 0x02, 0x01, 0x00, 0x64, // Redirect (IPv4)
            0x82, 0x08, 0xFA, 0x56, 0xEA, 0x01, 0x00, 0x64, // Redirect (4-octet AS)
            0x80, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2E, // Traffic Marking
        ];
        assert_eq!(encoded.as_ref(), expected_wire.as_slice());

        // Parse it back to verify round-trip
        if let AttributeValue::ExtendedCommunities(parsed_communities) =
            parse_extended_community(encoded).unwrap()
        {
            assert_eq!(parsed_communities, communities);
        } else {
            panic!("Expected ExtendedCommunities attribute");
        }
    }

    #[test]
    fn test_flowspec_negative_traffic_rate_is_zero() {
        // RFC 8955 §7.1: a traffic-rate value MUST NOT be negative; on
        // decoding, negative values are treated as zero. -0.0 becomes +0.0.
        for rate in [-1000.0_f32, -0.0_f32] {
            let mut data = vec![0x80, 0x06, 0xFC, 0x00]; // AS 64512
            data.extend_from_slice(&rate.to_bits().to_be_bytes());

            let communities = match parse_extended_community(Bytes::from(data)).unwrap() {
                AttributeValue::ExtendedCommunities(communities) => communities,
                other => panic!("expected ExtendedCommunities, got {other:?}"),
            };
            assert_eq!(
                communities,
                vec![ExtendedCommunity::FlowSpecTrafficRate(
                    FlowSpecTrafficRate::new(64512, 0.0)
                )]
            );
            assert_eq!(
                encode_extended_communities(&communities).unwrap(),
                vec![0x80, 0x06, 0xFC, 0x00, 0x00, 0x00, 0x00, 0x00]
            );
        }
    }

    #[test]
    fn test_flowspec_negative_traffic_rate_encode_is_rejected() {
        // RFC 8955 §7.1: a traffic-rate MUST NOT be negative on encode.
        let communities = vec![ExtendedCommunity::FlowSpecTrafficRate(
            FlowSpecTrafficRate::new(64512, -1.0),
        )];
        assert!(encode_extended_communities(&communities).is_err());
        let attr = Attribute::from(AttributeValue::ExtendedCommunities(communities));
        assert!(attr.encode(AsnLength::Bits32).is_err());

        // -0.0 is normalized to +0.0 on encode.
        let negative_zero = vec![ExtendedCommunity::FlowSpecTrafficRate(
            FlowSpecTrafficRate::new(64512, -0.0),
        )];
        assert_eq!(
            encode_extended_communities(&negative_zero).unwrap(),
            vec![0x80, 0x06, 0xFC, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
    }

    #[test]
    fn test_flowspec_positive_traffic_rate_round_trips() {
        let mut data = vec![0x80, 0x06, 0x00, 0x64]; // AS 100
        data.extend_from_slice(&2500.0_f32.to_bits().to_be_bytes());

        let communities = match parse_extended_community(Bytes::from(data.clone())).unwrap() {
            AttributeValue::ExtendedCommunities(communities) => communities,
            other => panic!("expected ExtendedCommunities, got {other:?}"),
        };
        assert_eq!(
            communities,
            vec![ExtendedCommunity::FlowSpecTrafficRate(
                FlowSpecTrafficRate::new(100, 2500.0)
            )]
        );
        assert_eq!(encode_extended_communities(&communities).unwrap(), data);
    }

    #[test]
    fn test_flowspec_traffic_rate_packets() {
        // RFC 8955 §7.2: 0x800c carries a 2-octet id/AS and 4-octet IEEE 754
        // float in packets per second.
        let mut data = vec![0x80, 0x0C, 0xFC, 0x00]; // AS 64512
        data.extend_from_slice(&2500.0_f32.to_bits().to_be_bytes());

        let communities = match parse_extended_community(Bytes::from(data.clone())).unwrap() {
            AttributeValue::ExtendedCommunities(communities) => communities,
            other => panic!("expected ExtendedCommunities, got {other:?}"),
        };
        assert_eq!(
            communities,
            vec![ExtendedCommunity::FlowSpecTrafficRatePackets(
                FlowSpecTrafficRatePackets::new(64512, 2500.0)
            )]
        );
        assert_eq!(
            communities[0].community_type(),
            ExtendedCommunityType::Unknown(0x80)
        );
        assert_eq!(
            communities[0].to_string(),
            "rate:2500 packets/sec (AS 64512)"
        );
        assert_eq!(encode_extended_communities(&communities).unwrap(), data);

        // Discard (0.0 packets/sec) round-trips cleanly.
        let discard = vec![ExtendedCommunity::FlowSpecTrafficRatePackets(
            FlowSpecTrafficRatePackets::discard(64512),
        )];
        let discard_wire = vec![0x80, 0x0C, 0xFC, 0x00, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(encode_extended_communities(&discard).unwrap(), discard_wire);
        let parsed_discard = match parse_extended_community(Bytes::from(discard_wire)).unwrap() {
            AttributeValue::ExtendedCommunities(communities) => communities,
            other => panic!("expected ExtendedCommunities, got {other:?}"),
        };
        assert_eq!(parsed_discard, discard);
    }

    #[test]
    fn test_flowspec_negative_traffic_rate_packets_clamp_and_reject() {
        // RFC 8955 §7.2: negative values MUST be treated as zero on decode
        // (including -0.0 normalized to +0.0).
        for rate in [-1000.0_f32, -0.0_f32] {
            let mut data = vec![0x80, 0x0C, 0xFC, 0x00];
            data.extend_from_slice(&rate.to_bits().to_be_bytes());

            let communities = match parse_extended_community(Bytes::from(data)).unwrap() {
                AttributeValue::ExtendedCommunities(communities) => communities,
                other => panic!("expected ExtendedCommunities, got {other:?}"),
            };
            assert_eq!(
                communities,
                vec![ExtendedCommunity::FlowSpecTrafficRatePackets(
                    FlowSpecTrafficRatePackets::new(64512, 0.0)
                )]
            );
            assert_eq!(
                encode_extended_communities(&communities).unwrap(),
                vec![0x80, 0x0C, 0xFC, 0x00, 0x00, 0x00, 0x00, 0x00]
            );
        }

        // RFC 8955 §7.2: negative values MUST NOT be encoded on the wire.
        let negative = vec![ExtendedCommunity::FlowSpecTrafficRatePackets(
            FlowSpecTrafficRatePackets::new(64512, -1.0),
        )];
        assert!(encode_extended_communities(&negative).is_err());
        let attr = Attribute::from(AttributeValue::ExtendedCommunities(negative));
        assert!(attr.encode(AsnLength::Bits32).is_err());

        // -0.0 normalizes to +0.0 on encode.
        let negative_zero = vec![ExtendedCommunity::FlowSpecTrafficRatePackets(
            FlowSpecTrafficRatePackets::new(64512, -0.0),
        )];
        assert_eq!(
            encode_extended_communities(&negative_zero).unwrap(),
            vec![0x80, 0x0C, 0xFC, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
    }

    #[test]
    fn test_flowspec_redirect_ipv4_and_four_octet_as() {
        // RFC 8955 §7.4: 0x8108 (IPv4-address:value)
        let ipv4_wire = vec![0x81, 0x08, 0xC0, 0x00, 0x02, 0x01, 0x00, 0x64];
        let ipv4_parsed = match parse_extended_community(Bytes::from(ipv4_wire.clone())).unwrap() {
            AttributeValue::ExtendedCommunities(communities) => communities,
            other => panic!("expected ExtendedCommunities, got {other:?}"),
        };
        assert_eq!(
            ipv4_parsed,
            vec![ExtendedCommunity::FlowSpecRedirectIpv4(
                Ipv4AddrExtCommunity {
                    subtype: 0x08,
                    global_admin: Ipv4Addr::new(192, 0, 2, 1),
                    local_admin: [0x00, 0x64],
                }
            )]
        );
        assert_eq!(
            ipv4_parsed[0].community_type(),
            ExtendedCommunityType::Unknown(0x81)
        );
        assert_eq!(ipv4_parsed[0].to_string(), "redirect:192.0.2.1:0064");
        assert_eq!(
            encode_extended_communities(&ipv4_parsed).unwrap(),
            ipv4_wire
        );

        // RFC 8955 §7.4: 0x8208 (4-octet-AS:value)
        let as4_wire = vec![0x82, 0x08, 0xFA, 0x56, 0xEA, 0x01, 0x00, 0x64];
        let as4_parsed = match parse_extended_community(Bytes::from(as4_wire.clone())).unwrap() {
            AttributeValue::ExtendedCommunities(communities) => communities,
            other => panic!("expected ExtendedCommunities, got {other:?}"),
        };
        assert_eq!(
            as4_parsed,
            vec![ExtendedCommunity::FlowSpecRedirectFourOctetAs(
                FourOctetAsExtCommunity {
                    subtype: 0x08,
                    global_admin: Asn::new_32bit(4_200_000_001),
                    local_admin: [0x00, 0x64],
                }
            )]
        );
        assert_eq!(
            as4_parsed[0].community_type(),
            ExtendedCommunityType::Unknown(0x82)
        );
        assert_eq!(as4_parsed[0].to_string(), "redirect:AS4200000001:0064");
        assert_eq!(encode_extended_communities(&as4_parsed).unwrap(), as4_wire);

        // Unknown subtypes under 0x81 and 0x82 stay Raw and round-trip verbatim.
        for raw_wire in [
            [0x81, 0x09, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06],
            [0x82, 0x09, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06],
        ] {
            let parsed = match parse_extended_community(Bytes::copy_from_slice(&raw_wire)).unwrap()
            {
                AttributeValue::ExtendedCommunities(communities) => communities,
                other => panic!("expected ExtendedCommunities, got {other:?}"),
            };
            assert_eq!(parsed, vec![ExtendedCommunity::Raw(raw_wire)]);
            assert_eq!(
                encode_extended_communities(&parsed).unwrap().as_ref(),
                raw_wire.as_slice()
            );
        }

        // Non-experimental 0x0108 and 0x0208 remain generic TransitiveIpv4Addr
        // and TransitiveFourOctetAs rather than FlowSpec redirect.
        let std_ipv4 = vec![0x01, 0x08, 0xC0, 0x00, 0x02, 0x01, 0x00, 0x64];
        let parsed_std_ipv4 = match parse_extended_community(Bytes::from(std_ipv4.clone())).unwrap()
        {
            AttributeValue::ExtendedCommunities(communities) => communities,
            other => panic!("expected ExtendedCommunities, got {other:?}"),
        };
        assert_eq!(
            parsed_std_ipv4,
            vec![ExtendedCommunity::TransitiveIpv4Addr(
                Ipv4AddrExtCommunity {
                    subtype: 0x08,
                    global_admin: Ipv4Addr::new(192, 0, 2, 1),
                    local_admin: [0x00, 0x64],
                }
            )]
        );
        assert_eq!(
            encode_extended_communities(&parsed_std_ipv4).unwrap(),
            std_ipv4
        );

        let std_as4 = vec![0x02, 0x08, 0xFA, 0x56, 0xEA, 0x01, 0x00, 0x64];
        let parsed_std_as4 = match parse_extended_community(Bytes::from(std_as4.clone())).unwrap() {
            AttributeValue::ExtendedCommunities(communities) => communities,
            other => panic!("expected ExtendedCommunities, got {other:?}"),
        };
        assert_eq!(
            parsed_std_as4,
            vec![ExtendedCommunity::TransitiveFourOctetAs(
                FourOctetAsExtCommunity {
                    subtype: 0x08,
                    global_admin: Asn::new_32bit(4_200_000_001),
                    local_admin: [0x00, 0x64],
                }
            )]
        );
        assert_eq!(
            encode_extended_communities(&parsed_std_as4).unwrap(),
            std_as4
        );
    }

    #[test]
    fn test_flowspec_action_and_marking_reserved_bits() {
        // RFC 8955 §7.3: all 46 reserved bits of traffic-action (0x8007) are
        // ignored on decode (as_number is 0) and written as zero on encode.
        let action_with_reserved = vec![0x80, 0x07, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFD];
        let parsed_action =
            match parse_extended_community(Bytes::from(action_with_reserved)).unwrap() {
                AttributeValue::ExtendedCommunities(communities) => communities,
                other => panic!("expected ExtendedCommunities, got {other:?}"),
            };
        assert_eq!(
            parsed_action,
            vec![ExtendedCommunity::FlowSpecTrafficAction(
                FlowSpecTrafficAction::new(0, true, false)
            )]
        );
        assert_eq!(
            encode_extended_communities(&parsed_action).unwrap(),
            vec![0x80, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]
        );

        // Programmatically setting a non-zero `as_number` on FlowSpecTrafficAction
        // still encodes zero in the leading reserved octets.
        let action_nonzero_as = vec![ExtendedCommunity::FlowSpecTrafficAction(
            FlowSpecTrafficAction::new(64512, false, true),
        )];
        assert_eq!(
            encode_extended_communities(&action_nonzero_as).unwrap(),
            vec![0x80, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02]
        );

        // RFC 8955 §7.5: all 42 reserved bits of traffic-marking (0x8009) are
        // ignored on decode (as_number is 0) and written as zero on encode.
        let marking_with_reserved = vec![0x80, 0x09, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xEE];
        let parsed_marking =
            match parse_extended_community(Bytes::from(marking_with_reserved)).unwrap() {
                AttributeValue::ExtendedCommunities(communities) => communities,
                other => panic!("expected ExtendedCommunities, got {other:?}"),
            };
        assert_eq!(
            parsed_marking,
            vec![ExtendedCommunity::FlowSpecTrafficMarking(
                FlowSpecTrafficMarking::new(0, 46)
            )]
        );
        assert_eq!(
            encode_extended_communities(&parsed_marking).unwrap(),
            vec![0x80, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2E]
        );

        // Programmatically setting a non-zero `as_number` on FlowSpecTrafficMarking
        // still encodes zero in the leading reserved octets.
        let marking_nonzero_as = vec![ExtendedCommunity::FlowSpecTrafficMarking(
            FlowSpecTrafficMarking::new(64512, 46),
        )];
        assert_eq!(
            encode_extended_communities(&marking_nonzero_as).unwrap(),
            vec![0x80, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2E]
        );
    }
}
