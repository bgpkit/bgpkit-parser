use crate::error::{check_max, EncodingError};
use crate::models::*;
use crate::parser::ReadUtils;
use crate::ParserError;
use bytes::{Buf, BufMut, Bytes, BytesMut};

/// Header octets of an NHC value: AFI (2), SAFI (1), Next Hop Len (1). RFC 10093 §2.1.
const HEADER_OCTETS: usize = 4;

/// Octets of one Characteristic TLV header: Code (2), Length (2). RFC 10093 §2.1.
const TLV_HEADER_OCTETS: usize = 4;

/// Characteristic Code of the BGP Identifier characteristic. RFC 10093 §3.
const BGPID_CODE: u16 = 3;

/// BGPID characteristic length: BGP Identifier (4) plus AS Number (4). RFC 10093 §3.1.
const BGPID_LENGTH: usize = 8;

pub fn parse_nhc(mut input: Bytes) -> Result<AttributeValue, ParserError> {
    if input.remaining() < HEADER_OCTETS {
        return Err(ParserError::TruncatedMsg(format!(
            "BGP Next Hop-Dependent Characteristics attribute value is {} octets, must be at least {HEADER_OCTETS}",
            input.remaining()
        )));
    }

    let afi = input.read_u16()?;
    let safi = input.read_u8()?;
    let next_hop_len = input.read_u8()? as usize;
    // RFC 10093 §2.1: the NHC always includes a next-hop address.
    if next_hop_len == 0 {
        return Err(ParserError::ParseError(
            "BGP Next Hop-Dependent Characteristics next hop length must be at least 1".to_string(),
        ));
    }
    if input.remaining() < next_hop_len {
        return Err(ParserError::TruncatedMsg(format!(
            "truncated BGP Next Hop-Dependent Characteristics next hop: need {next_hop_len} octets, have {}",
            input.remaining()
        )));
    }
    let next_hop = input.split_to(next_hop_len).to_vec();

    let mut characteristics = Vec::new();
    while input.remaining() > 0 {
        if input.remaining() < TLV_HEADER_OCTETS {
            return Err(ParserError::TruncatedMsg(format!(
                "truncated BGP Next Hop-Dependent Characteristics TLV header: {} octets left",
                input.remaining()
            )));
        }
        let code = input.read_u16()?;
        let length = input.read_u16()? as usize;
        if input.remaining() < length {
            return Err(ParserError::TruncatedMsg(format!(
                "truncated BGP Next Hop-Dependent Characteristics TLV {code}: need {length} octets, have {}",
                input.remaining()
            )));
        }
        let value = input.split_to(length);
        characteristics.push(decode_characteristic(code, value));
    }

    // RFC 10093 §2.4 allows treating an NHC with no characteristic TLVs as
    // malformed and says it must not be propagated further.
    if characteristics.is_empty() {
        return Err(ParserError::ParseError(
            "BGP Next Hop-Dependent Characteristics attribute contains no characteristic TLVs"
                .to_string(),
        ));
    }

    Ok(AttributeValue::Nhc(NhcAttribute {
        afi,
        safi,
        next_hop,
        characteristics,
    }))
}

/// Decode one Characteristic TLV value; anything outside RFC 10093's BGPID
/// shape stays opaque. A malformed BGPID TLV is disregarded (§3.4), not an error.
fn decode_characteristic(code: u16, raw: Bytes) -> NhcCharacteristic {
    if code == BGPID_CODE && raw.len() == BGPID_LENGTH {
        let mut id = [0u8; 4];
        let mut asn = [0u8; 4];
        id.copy_from_slice(&raw[..4]);
        asn.copy_from_slice(&raw[4..]);
        let bgp_identifier = BgpIdentifier::from(id);
        if !bgp_identifier.is_unspecified() {
            return NhcCharacteristic::BgpId {
                bgp_identifier,
                asn: Asn::new_32bit(u32::from_be_bytes(asn)),
            };
        }
    }
    NhcCharacteristic::Unknown {
        code,
        value: raw.to_vec(),
    }
}

/// Encode an NHC attribute value.
///
/// TLVs are written in the order given so a received value round-trips
/// byte-for-byte. RFC 10093 §2.1 requires senders to place TLVs in increasing
/// Characteristic Code order, so callers building a new NHC should sort
/// `characteristics` before encoding.
pub fn encode_nhc(attr: &NhcAttribute, buf: &mut BytesMut) -> Result<(), EncodingError> {
    if attr.characteristics.is_empty() {
        return Err(EncodingError::unencodable(
            "BGP Next Hop-Dependent Characteristics attribute",
            "an NHC must contain at least one characteristic TLV (RFC 10093 §2.4)",
        ));
    }
    if attr.next_hop.is_empty() {
        return Err(EncodingError::unencodable(
            "BGP Next Hop-Dependent Characteristics attribute",
            "an NHC must carry a next-hop address (RFC 10093 §2.1)",
        ));
    }
    check_max(
        "BGP Next Hop-Dependent Characteristics next hop length",
        attr.next_hop.len(),
        u8::MAX as usize,
    )?;

    buf.put_u16(attr.afi);
    buf.put_u8(attr.safi);
    buf.put_u8(attr.next_hop.len() as u8);
    buf.put_slice(&attr.next_hop);

    for characteristic in &attr.characteristics {
        match characteristic {
            NhcCharacteristic::BgpId {
                bgp_identifier,
                asn,
            } => {
                if bgp_identifier.is_unspecified() {
                    return Err(EncodingError::unencodable(
                        "BGP Next Hop-Dependent Characteristics BGPID characteristic",
                        "the BGP Identifier must not be zero (RFC 10093 §3.4)",
                    ));
                }
                buf.put_u16(BGPID_CODE);
                buf.put_u16(BGPID_LENGTH as u16);
                buf.put_slice(&bgp_identifier.octets());
                buf.put_u32(asn.to_u32());
            }
            NhcCharacteristic::Unknown { code, value } => {
                check_max(
                    "BGP Next Hop-Dependent Characteristics TLV length",
                    value.len(),
                    u16::MAX as usize,
                )?;
                buf.put_u16(*code);
                buf.put_u16(value.len() as u16);
                buf.put_slice(value);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::BgpValidationWarning;

    /// A valid NHC value: AFI 1, SAFI 1, IPv4 next hop 192.0.2.1, and one BGPID
    /// TLV (BGP Identifier 192.0.2.9, ASN 65000).
    const NHC_IPV4_BGPID: [u8; 20] = [
        0x00, 0x01, // AFI: IPv4
        0x01, // SAFI: unicast
        0x04, // Next Hop Len: 4
        0xc0, 0x00, 0x02, 0x01, // Next Hop: 192.0.2.1
        0x00, 0x03, 0x00, 0x08, // Characteristic Code 3 (BGPID), Length 8
        0xc0, 0x00, 0x02, 0x09, // BGP Identifier: 192.0.2.9
        0x00, 0x00, 0xfd, 0xe8, // AS Number: 65000
    ];

    #[test]
    fn test_parse_nhc_ipv4_bgpid_round_trip() {
        let input = Bytes::from_static(&NHC_IPV4_BGPID);
        match parse_nhc(input.clone()).unwrap() {
            AttributeValue::Nhc(attr) => {
                assert_eq!(attr.afi, 1);
                assert_eq!(attr.safi, 1);
                assert_eq!(attr.next_hop, vec![192, 0, 2, 1]);
                assert_eq!(
                    attr.characteristics,
                    vec![NhcCharacteristic::BgpId {
                        bgp_identifier: BgpIdentifier::from([192, 0, 2, 9]),
                        asn: Asn::new_32bit(65000),
                    }]
                );
                assert_eq!(
                    attr.bgp_id(),
                    Some((BgpIdentifier::from([192, 0, 2, 9]), Asn::new_32bit(65000)))
                );
                let mut buf = BytesMut::new();
                encode_nhc(&attr, &mut buf).unwrap();
                assert_eq!(buf.freeze(), input);
            }
            value => panic!("expected NHC, got {value:?}"),
        }
    }

    #[test]
    fn test_parse_nhc_ipv6_link_local_and_unknown_tlv_round_trip() {
        let mut wire = Vec::new();
        wire.extend_from_slice(&[0x00, 0x02, 0x01, 0x20]); // AFI 2, SAFI 1, next hop len 32
        wire.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        wire.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        // Unknown characteristic code 5 (AMetric draft) before the BGPID TLV.
        wire.extend_from_slice(&[0x00, 0x05, 0x00, 0x03, 0xaa, 0xbb, 0xcc]);
        wire.extend_from_slice(&[
            0x00, 0x03, 0x00, 0x08, 0xc6, 0x33, 0x64, 0x07, 0x00, 0x01, 0x00, 0x00,
        ]);
        let input = Bytes::from(wire);

        match parse_nhc(input.clone()).unwrap() {
            AttributeValue::Nhc(attr) => {
                assert_eq!(attr.afi, 2);
                assert_eq!(attr.safi, 1);
                assert_eq!(attr.next_hop.len(), 32);
                assert_eq!(attr.characteristics.len(), 2);
                assert_eq!(
                    attr.characteristics[0],
                    NhcCharacteristic::Unknown {
                        code: 5,
                        value: vec![0xaa, 0xbb, 0xcc],
                    }
                );
                assert_eq!(
                    attr.characteristics[1],
                    NhcCharacteristic::BgpId {
                        bgp_identifier: BgpIdentifier::from([198, 51, 100, 7]),
                        asn: Asn::new_32bit(65536),
                    }
                );
                let mut buf = BytesMut::new();
                encode_nhc(&attr, &mut buf).unwrap();
                assert_eq!(buf.freeze(), input);
            }
            value => panic!("expected NHC, got {value:?}"),
        }
    }

    #[test]
    fn test_parse_nhc_keeps_unknown_and_duplicate_tlvs_in_wire_order() {
        let mut wire = vec![0x00, 0x01, 0x01, 0x04, 0xc0, 0x00, 0x02, 0x01];
        // Descending codes and a repeated TLV are both legal on the wire.
        wire.extend_from_slice(&[0x00, 0x64, 0x00, 0x02, 0x01, 0x02]);
        wire.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]);
        wire.extend_from_slice(&[0x00, 0x64, 0x00, 0x02, 0x01, 0x02]);
        let input = Bytes::from(wire);

        match parse_nhc(input.clone()).unwrap() {
            AttributeValue::Nhc(attr) => {
                assert_eq!(attr.characteristics.len(), 3);
                assert_eq!(
                    attr.characteristics[0],
                    NhcCharacteristic::Unknown {
                        code: 100,
                        value: vec![1, 2],
                    }
                );
                assert_eq!(
                    attr.characteristics[1],
                    NhcCharacteristic::Unknown {
                        code: 1,
                        value: vec![],
                    }
                );
                assert_eq!(attr.bgp_id(), None);
                let mut buf = BytesMut::new();
                encode_nhc(&attr, &mut buf).unwrap();
                assert_eq!(buf.freeze(), input);
            }
            value => panic!("expected NHC, got {value:?}"),
        }
    }

    #[test]
    fn test_parse_nhc_malformed_bgpid_stays_unknown() {
        let mut wire = vec![0x00, 0x01, 0x01, 0x04, 0xc0, 0x00, 0x02, 0x01];
        // BGPID TLV with length 7 instead of 8.
        wire.extend_from_slice(&[0x00, 0x03, 0x00, 0x07, 0xc0, 0x00, 0x02, 0x09, 0, 0, 0]);
        // BGPID TLV with a zero BGP Identifier.
        wire.extend_from_slice(&[0x00, 0x03, 0x00, 0x08, 0, 0, 0, 0, 0x00, 0x00, 0xfd, 0xe8]);
        // A well-formed BGPID after both; it is the one the helper returns.
        wire.extend_from_slice(&[
            0x00, 0x03, 0x00, 0x08, 0xc0, 0x00, 0x02, 0x09, 0, 0, 0xfd, 0xe8,
        ]);
        let input = Bytes::from(wire);

        match parse_nhc(input.clone()).unwrap() {
            AttributeValue::Nhc(attr) => {
                assert_eq!(attr.characteristics.len(), 3);
                assert!(matches!(
                    attr.characteristics[0],
                    NhcCharacteristic::Unknown { code: 3, .. }
                ));
                assert!(matches!(
                    attr.characteristics[1],
                    NhcCharacteristic::Unknown { code: 3, .. }
                ));
                assert_eq!(
                    attr.bgp_id(),
                    Some((BgpIdentifier::from([192, 0, 2, 9]), Asn::new_32bit(65000)))
                );
                let mut buf = BytesMut::new();
                encode_nhc(&attr, &mut buf).unwrap();
                assert_eq!(buf.freeze(), input);
            }
            value => panic!("expected NHC, got {value:?}"),
        }
    }

    #[test]
    fn test_nhc_bgp_id_returns_first_instance() {
        // RFC 10093 §3.4: instances beyond the first valid BGPID are disregarded.
        let mut wire = vec![0x00, 0x01, 0x01, 0x04, 0xc0, 0x00, 0x02, 0x01];
        wire.extend_from_slice(&[
            0x00, 0x03, 0x00, 0x08, 0xc0, 0x00, 0x02, 0x09, 0x00, 0x00, 0xfd, 0xe8,
        ]);
        wire.extend_from_slice(&[
            0x00, 0x03, 0x00, 0x08, 0xc0, 0x00, 0x02, 0x0a, 0x00, 0x00, 0xfd, 0xe9,
        ]);
        let input = Bytes::from(wire);

        match parse_nhc(input.clone()).unwrap() {
            AttributeValue::Nhc(attr) => {
                assert_eq!(attr.characteristics.len(), 2);
                assert_eq!(
                    attr.bgp_id(),
                    Some((BgpIdentifier::from([192, 0, 2, 9]), Asn::new_32bit(65000)))
                );
                let mut buf = BytesMut::new();
                encode_nhc(&attr, &mut buf).unwrap();
                assert_eq!(buf.freeze(), input);
            }
            value => panic!("expected NHC, got {value:?}"),
        }
    }

    #[test]
    fn test_nhc_zero_bgp_identifier_is_rejected_on_encode() {
        let attr = NhcAttribute {
            afi: 1,
            safi: 1,
            next_hop: vec![192, 0, 2, 1],
            characteristics: vec![NhcCharacteristic::BgpId {
                bgp_identifier: BgpIdentifier::from([0, 0, 0, 0]),
                asn: Asn::new_32bit(65000),
            }],
        };
        assert_eq!(attr.bgp_id(), None);
        let mut buf = BytesMut::new();
        assert!(matches!(
            encode_nhc(&attr, &mut buf),
            Err(EncodingError::Unencodable { .. })
        ));
    }

    #[test]
    fn test_parse_nhc_rejects_truncated_values() {
        // Empty value and a value shorter than the 4-octet header.
        assert!(matches!(
            parse_nhc(Bytes::new()),
            Err(ParserError::TruncatedMsg(_))
        ));
        assert!(matches!(
            parse_nhc(Bytes::from_static(&[0x00, 0x01, 0x01])),
            Err(ParserError::TruncatedMsg(_))
        ));
        // Next Hop Len 5 but only 4 octets follow the header.
        assert!(matches!(
            parse_nhc(Bytes::from_static(&[
                0x00, 0x01, 0x01, 0x05, 0xc0, 0x00, 0x02, 0x01
            ])),
            Err(ParserError::TruncatedMsg(_))
        ));
        // Two trailing octets cannot hold a TLV header.
        assert!(matches!(
            parse_nhc(Bytes::from_static(&[
                0x00, 0x01, 0x01, 0x04, 0xc0, 0x00, 0x02, 0x01, 0x00, 0x03
            ])),
            Err(ParserError::TruncatedMsg(_))
        ));
        // TLV length 8 but only 4 value octets follow its header.
        assert!(matches!(
            parse_nhc(Bytes::from_static(&[
                0x00, 0x01, 0x01, 0x04, 0xc0, 0x00, 0x02, 0x01, 0x00, 0x03, 0x00, 0x08, 0xc0, 0x00,
                0x02, 0x09
            ])),
            Err(ParserError::TruncatedMsg(_))
        ));
    }

    #[test]
    fn test_parse_nhc_rejects_zero_next_hop_and_zero_tlvs() {
        // A zero next hop length contradicts RFC 10093 §2.1.
        assert!(matches!(
            parse_nhc(Bytes::from_static(&[0x00, 0x01, 0x01, 0x00])),
            Err(ParserError::ParseError(_))
        ));
        // Header and next hop with no characteristic TLV at all.
        assert!(matches!(
            parse_nhc(Bytes::from_static(&[
                0x00, 0x01, 0x01, 0x04, 0xc0, 0x00, 0x02, 0x01
            ])),
            Err(ParserError::ParseError(_))
        ));
    }

    #[test]
    fn test_encode_nhc_rejects_unrepresentable_values() {
        let mut buf = BytesMut::new();
        let attr = NhcAttribute {
            afi: 1,
            safi: 1,
            next_hop: vec![192, 0, 2, 1],
            characteristics: vec![],
        };
        assert!(matches!(
            encode_nhc(&attr, &mut buf),
            Err(EncodingError::Unencodable { .. })
        ));

        let attr = NhcAttribute {
            afi: 1,
            safi: 1,
            next_hop: vec![],
            characteristics: vec![NhcCharacteristic::Unknown {
                code: 1,
                value: vec![],
            }],
        };
        assert!(matches!(
            encode_nhc(&attr, &mut buf),
            Err(EncodingError::Unencodable { .. })
        ));

        let attr = NhcAttribute {
            afi: 1,
            safi: 1,
            next_hop: vec![0; 256],
            characteristics: vec![NhcCharacteristic::Unknown {
                code: 1,
                value: vec![],
            }],
        };
        assert_eq!(
            encode_nhc(&attr, &mut buf).unwrap_err(),
            EncodingError::ValueTooLarge {
                field: "BGP Next Hop-Dependent Characteristics next hop length",
                actual: 256,
                max: 255,
            }
        );

        let attr = NhcAttribute {
            afi: 1,
            safi: 1,
            next_hop: vec![192, 0, 2, 1],
            characteristics: vec![NhcCharacteristic::Unknown {
                code: 1,
                value: vec![0; 65536],
            }],
        };
        assert_eq!(
            encode_nhc(&attr, &mut buf).unwrap_err(),
            EncodingError::ValueTooLarge {
                field: "BGP Next Hop-Dependent Characteristics TLV length",
                actual: 65536,
                max: 65535,
            }
        );
    }

    #[test]
    fn test_malformed_nhc_falls_back_to_raw() {
        // A two-octet value cannot hold the NHC header: through parse_attributes the
        // bytes must be retained raw with an RFC 7606 warning instead of being dropped.
        let wire = vec![0xc0, 0x27, 0x02, 0x00, 0x01];
        let attributes = super::super::parse_attributes(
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
            AttributeValue::Raw(raw) => {
                assert_eq!(raw.code, 39);
                assert_eq!(raw.bytes, Bytes::from_static(&[0x00, 0x01]));
            }
            value => panic!("expected Raw fallback, got {value:?}"),
        }
        assert!(attributes.validation_warnings().iter().any(|w| matches!(
            w,
            BgpValidationWarning::OptionalAttributeError { attr_type, .. }
                if *attr_type == AttrType::NEXT_HOP_DEPENDENT_CHARACTERISTIC
        )));
        assert_eq!(
            attributes.encode(AsnLength::Bits16).unwrap(),
            Bytes::from(wire)
        );
    }

    #[test]
    fn test_nhc_wrong_flags_reported() {
        // Optional but not transitive: RFC 10093 §2.1 makes the NHC optional transitive.
        let mut wire = vec![0x80, 0x27, NHC_IPV4_BGPID.len() as u8];
        wire.extend_from_slice(&NHC_IPV4_BGPID);
        let attributes = super::super::parse_attributes(
            Bytes::from(wire),
            &AsnLength::Bits16,
            false,
            None,
            None,
            None,
        )
        .unwrap();

        assert!(attributes.inner[0].value.attr_category().is_some());
        assert!(
            attributes.validation_warnings().iter().any(|w| matches!(
                w,
                BgpValidationWarning::AttributeFlagsError { attr_type, .. }
                    if *attr_type == AttrType::NEXT_HOP_DEPENDENT_CHARACTERISTIC
            )),
            "{:?}",
            attributes.validation_warnings()
        );
    }
}
