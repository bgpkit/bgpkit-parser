use crate::error::BgpValidationWarning;
use crate::models::*;
use crate::parser::ReadUtils;
use crate::ParserError;
use bytes::{Buf, BufMut, Bytes, BytesMut};

/// AIGP TLV length in octets, including the Type and Length fields
/// (RFC 7311 §3).
const AIGP_TLV_LENGTH: u16 = 11;

/// Parse AIGP attribute TLVs (RFC 7311).
pub fn parse_aigp(
    mut input: Bytes,
    warnings: &mut Vec<BgpValidationWarning>,
) -> Result<AttributeValue, ParserError> {
    let mut tlvs = Vec::new();

    while input.remaining() > 0 {
        if input.remaining() < 3 {
            return Err(ParserError::TruncatedMsg(
                "truncated AIGP TLV header".to_string(),
            ));
        }

        let tlv_type = input.read_u8()?;
        let length = input.read_u16()?;
        if length < 3 {
            return Err(ParserError::ParseError(format!(
                "invalid AIGP TLV length {length} for type {tlv_type}"
            )));
        }
        // RFC 7311 §3: the AIGP TLV (type 1) has a fixed length of 11 octets
        // (a 3-octet header plus the 8-octet accumulated metric). Any other
        // length makes the AIGP attribute malformed (§3.2, attribute discard).
        if tlv_type == 1 && length != AIGP_TLV_LENGTH {
            return Err(ParserError::ParseError(format!(
                "invalid AIGP TLV length {length} for type 1: must be {AIGP_TLV_LENGTH}"
            )));
        }

        let value_len = (length - 3) as usize;
        if input.remaining() < value_len {
            return Err(ParserError::TruncatedMsg(format!(
                "truncated AIGP TLV value for type {tlv_type}: need {value_len}, have {}",
                input.remaining()
            )));
        }

        let value = input.split_to(value_len);
        tlvs.push(AigpTlv {
            tlv_type,
            length,
            value,
        });
    }

    // RFC 7311 §3.2: an AIGP attribute whose first AIGP TLV carries the
    // maximum value 0xffffffffffffffff SHOULD be considered malformed and
    // discarded. The decoded attribute stays available for lossless audit.
    let max_metric = tlvs
        .iter()
        .find(|tlv| tlv.tlv_type == 1)
        .is_some_and(|tlv| tlv.value.as_ref() == [0xff; 8]);
    if max_metric {
        warnings.push(BgpValidationWarning::AigpMaxMetricValue);
    }

    Ok(AttributeValue::Aigp(Aigp { tlvs }))
}

pub fn encode_aigp(aigp: &Aigp) -> Result<Bytes, crate::error::EncodingError> {
    let mut buf = BytesMut::new();
    for tlv in &aigp.tlvs {
        let length = if tlv.length as usize == tlv.value.len() + 3 {
            tlv.length
        } else {
            let computed = tlv.value.len() + 3;
            u16::try_from(computed).map_err(|_| {
                crate::error::EncodingError::unencodable(
                    "AIGP TLV length",
                    format!("{computed} octets do not fit the 2-octet length field"),
                )
            })?
        };
        buf.put_u8(tlv.tlv_type);
        buf.put_u16(length);
        buf.extend_from_slice(&tlv.value);
    }
    Ok(buf.freeze())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(input: Bytes) -> Result<AttributeValue, ParserError> {
        parse_aigp(input, &mut Vec::new())
    }

    #[test]
    fn test_parse_aigp_metric_tlv() {
        let input = Bytes::from_static(&[
            0x01, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a,
        ]);
        let value = parse(input).unwrap();
        match value {
            AttributeValue::Aigp(aigp) => {
                assert_eq!(aigp.tlvs.len(), 1);
                assert_eq!(aigp.tlvs[0].tlv_type, 1);
                assert_eq!(aigp.tlvs[0].length, 11);
                assert_eq!(aigp.accumulated_metric(), Some(42));
            }
            value => panic!("expected AIGP, got {value:?}"),
        }
    }

    #[test]
    fn test_parse_aigp_unknown_tlv_and_round_trip() {
        let input = Bytes::from_static(&[0x7f, 0x00, 0x05, 0xaa, 0xbb]);
        let value = parse(input.clone()).unwrap();
        match value {
            AttributeValue::Aigp(aigp) => {
                assert_eq!(aigp.tlvs.len(), 1);
                assert_eq!(aigp.tlvs[0].tlv_type, 0x7f);
                assert_eq!(aigp.tlvs[0].value, Bytes::from_static(&[0xaa, 0xbb]));
                assert_eq!(encode_aigp(&aigp).unwrap(), input);
            }
            value => panic!("expected AIGP, got {value:?}"),
        }
    }

    #[test]
    fn test_parse_aigp_rejects_short_tlv() {
        assert!(parse(Bytes::from_static(&[0x01, 0x00])).is_err());
    }

    #[test]
    fn test_parse_aigp_rejects_invalid_length() {
        // TLV with length < 3 (type=1, length=2)
        let input = Bytes::from_static(&[0x01, 0x00, 0x02, 0x00]);
        assert!(parse(input).is_err());
    }

    #[test]
    fn test_parse_aigp_rejects_truncated_value() {
        // TLV header claims 8 bytes total (value_len=5), but only 3 bytes after header
        let input = Bytes::from_static(&[0x01, 0x00, 0x08, 0x00, 0x00, 0x00]);
        assert!(parse(input).is_err());
    }

    #[test]
    fn test_parse_aigp_rejects_type1_length_other_than_11() {
        // RFC 7311 §3: the AIGP TLV is always 11 octets.
        let mut warnings = Vec::new();
        let input = Bytes::from_static(&[0x01, 0x00, 0x05, 0xaa, 0xbb]);
        assert!(parse_aigp(input, &mut warnings).is_err());
        assert!(warnings.is_empty());
    }

    #[test]
    fn test_parse_aigp_max_metric_value_warns() {
        let input = Bytes::from_static(&[
            0x01, 0x00, 0x0b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ]);
        let mut warnings = Vec::new();
        match parse_aigp(input, &mut warnings).unwrap() {
            AttributeValue::Aigp(aigp) => assert_eq!(aigp.accumulated_metric(), Some(u64::MAX)),
            value => panic!("expected AIGP, got {value:?}"),
        }
        assert_eq!(warnings, vec![BgpValidationWarning::AigpMaxMetricValue]);
        assert_eq!(
            warnings[0].action(),
            crate::error::ValidationAction::AttributeDiscard
        );

        // One below the maximum is not flagged.
        let input = Bytes::from_static(&[
            0x01, 0x00, 0x0b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
        ]);
        let mut warnings = Vec::new();
        assert!(parse_aigp(input, &mut warnings).is_ok());
        assert!(warnings.is_empty());
    }

    #[test]
    fn test_encode_aigp_corrects_mismatched_length() {
        // stored length (3) does not match actual value len (0) + 3
        let aigp = Aigp {
            tlvs: vec![AigpTlv {
                tlv_type: 1,
                length: 3,
                value: Bytes::new(),
            }],
        };
        let encoded = encode_aigp(&aigp).unwrap();
        // corrected length: 0 value bytes + 3 header = 3
        assert_eq!(encoded, Bytes::from_static(&[0x01, 0x00, 0x03]));
    }
}
