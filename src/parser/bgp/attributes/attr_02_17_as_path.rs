use crate::error::{check_max, EncodingError};
use crate::models::*;
use crate::parser::ReadUtils;
use crate::ParserError;
#[cfg(test)]
use bytes::Bytes;
use bytes::{Buf, BufMut, BytesMut};
use smallvec::SmallVec;

const AS_PATH_AS_SET: u8 = 1;
const AS_PATH_AS_SEQUENCE: u8 = 2;
// https://datatracker.ietf.org/doc/html/rfc5065
const AS_PATH_CONFED_SEQUENCE: u8 = 3;
const AS_PATH_CONFED_SET: u8 = 4;

#[cfg(test)]
pub fn parse_as_path(input: Bytes, asn_len: &AsnLength) -> Result<AsPath, ParserError> {
    parse_as_path_slice(input.as_ref(), asn_len)
}

/// Whether an `AS_PATH` payload frames as segments, without building one.
///
/// Both the owned attribute path and the borrowed element view ask this before decoding, so the
/// segment-type and segment-length rule lives here once.
pub(crate) fn validate_as_path_slice(mut input: &[u8], asn_len: &AsnLength) -> bool {
    let asn_bytes = match asn_len {
        AsnLength::Bits16 => 2,
        AsnLength::Bits32 => 4,
    };
    while !input.is_empty() {
        if input.len() < 2 {
            return false;
        }
        let segment_type = input[0];
        let segment_count = input[1];
        if segment_count == 0 {
            // RFC 4271 §6.3 / RFC 4271bis §8.4.5.4: a zero-length path segment
            // is a malformed AS_PATH (and RFC 6793 §6 for AS4_PATH).
            return false;
        }
        let segment_bytes = segment_count as usize * asn_bytes;
        if !(1..=4).contains(&segment_type) || input.len() < 2 + segment_bytes {
            return false;
        }
        input = &input[2 + segment_bytes..];
    }
    true
}

/// [`parse_as_path`] over a borrowed slice.
///
/// AS_PATH is the attribute that appears in essentially every record, so it decodes straight from
/// the record body instead of taking an owned `Bytes` per attribute.
pub(crate) fn parse_as_path_slice(
    mut input: &[u8],
    asn_len: &AsnLength,
) -> Result<AsPath, ParserError> {
    let mut output = AsPath {
        // Segments are inline up to the SmallVec capacity; pre-sizing to the common
        // multi-segment case would allocate for the single-segment paths that dominate.
        segments: SmallVec::new(),
    };
    while input.remaining() > 0 {
        let segment = parse_as_path_segment(&mut input, asn_len)?;
        output.append_segment(segment);
    }

    Ok(output)
}

/// Read `count` ASNs straight into inline storage.
///
/// [`ReadUtils::read_asns`] returns a `Vec`, which would allocate and then be copied into the
/// segment's `SmallVec`; decoding directly into the `SmallVec` keeps short segments allocation
/// free.
fn read_asns_into(
    input: &mut &[u8],
    asn_len: &AsnLength,
    count: usize,
) -> Result<SmallVec<[Asn; 6]>, ParserError> {
    let mut asns: SmallVec<[Asn; 6]> = SmallVec::with_capacity(count);
    match asn_len {
        AsnLength::Bits16 => {
            for _ in 0..count {
                asns.push(Asn::new_16bit(input.read_u16()?));
            }
        }
        AsnLength::Bits32 => {
            for _ in 0..count {
                asns.push(Asn::new_32bit(input.read_u32()?));
            }
        }
    }
    Ok(asns)
}

fn parse_as_path_segment(
    input: &mut &[u8],
    asn_len: &AsnLength,
) -> Result<AsPathSegment, ParserError> {
    let segment_type = input.read_u8()?;
    let count = input.read_u8()? as usize;
    if count == 0 {
        return Err(ParserError::ParseError(
            "AS path segment length must be at least 1".to_string(),
        ));
    }

    // Validate AS_PATH segment count against remaining buffer size
    // to prevent reading beyond buffer bounds
    let required_bytes = count
        .checked_mul(asn_len.bytes())
        .ok_or_else(|| ParserError::ParseError("AS path segment too large".to_string()))?;
    if input.remaining() < required_bytes {
        return Err(ParserError::TruncatedMsg(format!(
            "AS_PATH segment requires {} bytes, only {} remaining",
            required_bytes,
            input.remaining()
        )));
    }

    let path: SmallVec<[Asn; 6]> = read_asns_into(input, asn_len, count)?;
    match segment_type {
        AS_PATH_AS_SET => Ok(AsPathSegment::AsSet(path)),
        AS_PATH_AS_SEQUENCE => Ok(AsPathSegment::AsSequence(path)),
        AS_PATH_CONFED_SEQUENCE => Ok(AsPathSegment::ConfedSequence(path)),
        AS_PATH_CONFED_SET => Ok(AsPathSegment::ConfedSet(path)),
        _ => Err(ParserError::ParseError(format!(
            "Invalid AS path segment type: {segment_type}"
        ))),
    }
}

pub fn encode_as_path(
    path: &AsPath,
    asn_len: AsnLength,
    output: &mut BytesMut,
) -> Result<(), EncodingError> {
    for segment in path.segments.iter() {
        let (segment_type, asns) = match segment {
            AsPathSegment::AsSet(asns) => (AS_PATH_AS_SET, asns),
            AsPathSegment::AsSequence(asns) => (AS_PATH_AS_SEQUENCE, asns),
            AsPathSegment::ConfedSequence(asns) => (AS_PATH_CONFED_SEQUENCE, asns),
            AsPathSegment::ConfedSet(asns) => (AS_PATH_CONFED_SET, asns),
        };
        check_max("AS_PATH segment count", asns.len(), u8::MAX as usize)?;
        output.put_u8(segment_type);
        output.put_u8(asns.len() as u8);
        write_asns(asns, asn_len, output)?;
    }
    Ok(())
}

fn write_asns(
    asns: &[Asn],
    asn_len: AsnLength,
    output: &mut BytesMut,
) -> Result<(), EncodingError> {
    for asn in asns.iter() {
        match asn_len {
            AsnLength::Bits32 => output.put_u32((*asn).into()),
            // A 4-octet AS number cannot be carried in a 2-octet segment; the
            // caller must substitute AS_TRANS (23456) or use AS4_PATH.
            AsnLength::Bits16 => {
                let value: u32 = (*asn).into();
                check_max(
                    "2-octet AS number in AS_PATH segment",
                    value as usize,
                    u16::MAX as usize,
                )?;
                output.put_u16(value as u16);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    ///
    /// ```text
    /// AS_PATH is a well-known mandatory attribute that is composed
    /// of a sequence of AS path segments.  Each AS path segment is
    /// represented by a triple <path segment type, path segment
    /// length, path segment value>.
    ///
    /// The path segment type is a 1-octet length field with the
    /// following values defined:
    ///
    /// Value      Segment Type
    ///
    /// 1         AS_SET: unordered set of ASes a route in the
    /// UPDATE message has traversed
    ///
    /// 2         AS_SEQUENCE: ordered set of ASes a route in
    /// the UPDATE message has traversed
    ///
    /// The path segment length is a 1-octet length field,
    /// containing the number of ASes (not the number of octets) in
    /// the path segment value field.
    ///
    /// The path segment value field contains one or more AS
    /// numbers, each encoded as a 2-octet length field.
    ///
    /// Usage of this attribute is defined in 5.1.2.
    /// ```
    #[test]
    fn test_parse_as_path() {
        let data = Bytes::from(vec![
            2, // sequence
            3, // 3 ASes in path
            0, 1, // AS1
            0, 2, // AS2
            0, 3, // AS3
        ]);
        let path = parse_as_path(data.clone(), &AsnLength::Bits16).unwrap();
        assert_eq!(vec![1, 2, 3], path.to_u32_vec_opt(false).unwrap());

        let path = parse_as_path(data, &AsnLength::Bits16).unwrap();
        assert_eq!(
            path.to_u32_vec_opt(false),
            AsPath::from_sequence([1, 2, 3]).to_u32_vec_opt(false)
        );
    }

    #[test]
    fn test_parse_as_path_segment() {
        //////////////////////
        // 16 bits sequence //
        //////////////////////
        let data = Bytes::from(vec![
            2, // sequence
            3, // 3 ASes in path
            0, 1, // AS1
            0, 2, // AS2
            0, 3, // AS3
        ]);
        let res = parse_as_path_segment(&mut data.as_ref(), &AsnLength::Bits16).unwrap();
        assert_eq!(res, AsPathSegment::sequence([1, 2, 3]));

        //////////////////////
        // 32 bits sequence //
        //////////////////////
        let data = Bytes::from(vec![
            2, // sequence
            3, // 3 ASes in path
            0, 0, 0, 1, // AS1
            0, 0, 0, 2, // AS2
            0, 0, 0, 3, // AS3
        ]);
        let res = parse_as_path_segment(&mut data.as_ref(), &AsnLength::Bits32).unwrap();
        assert_eq!(res, AsPathSegment::sequence([1, 2, 3]));

        /////////////////
        // other types //
        /////////////////
        let data = Bytes::from(vec![
            1, // AS Set
            1, // 1 AS in path
            0, 1,
        ]);
        let res = parse_as_path_segment(&mut data.as_ref(), &AsnLength::Bits16).unwrap();
        assert_eq!(res, AsPathSegment::set([1]));

        let data = Bytes::from(vec![
            3, // Confed Sequence
            1, // 1 AS in path
            0, 1,
        ]);
        let res = parse_as_path_segment(&mut data.as_ref(), &AsnLength::Bits16).unwrap();
        assert!(matches!(res, AsPathSegment::ConfedSequence(_)));

        let data = Bytes::from(vec![
            4, // Confed Set
            1, // 1 AS in path
            0, 1,
        ]);
        let res = parse_as_path_segment(&mut data.as_ref(), &AsnLength::Bits16).unwrap();
        assert!(matches!(res, AsPathSegment::ConfedSet(_)));

        let data = Bytes::from(vec![
            5, // ERROR
            1, // 1 AS in path
            0, 1,
        ]);
        let res = parse_as_path_segment(&mut data.as_ref(), &AsnLength::Bits16).unwrap_err();
        assert!(matches!(res, ParserError::ParseError(_)));
    }

    #[test]
    fn test_encode_as_path() {
        let data = Bytes::from(vec![
            2, // sequence
            3, // 3 ASes in path
            0, 1, // AS1
            0, 2, // AS2
            0, 3, // AS3
        ]);
        let path = parse_as_path(data.clone(), &AsnLength::Bits16).unwrap();
        let mut encoded_bytes = BytesMut::new();
        encode_as_path(&path, AsnLength::Bits16, &mut encoded_bytes).unwrap();
        assert_eq!(data, encoded_bytes);

        let data = Bytes::from(vec![
            2, // sequence
            3, // 3 ASes in path
            0, 0, 0, 1, // AS1
            0, 0, 0, 2, // AS2
            0, 0, 0, 3, // AS3
        ]);
        let path = parse_as_path(data.clone(), &AsnLength::Bits32).unwrap();
        let mut encoded_bytes = BytesMut::new();
        encode_as_path(&path, AsnLength::Bits32, &mut encoded_bytes).unwrap();
        assert_eq!(data, encoded_bytes);
    }

    #[test]
    fn test_encode_as_path_oversized_segment() {
        let path = AsPath::from_segments(vec![AsPathSegment::AsSequence(
            (0..256u32).map(Asn::from).collect(),
        )]);
        let mut buf = BytesMut::new();
        let err = encode_as_path(&path, AsnLength::Bits32, &mut buf).unwrap_err();
        assert_eq!(
            err,
            EncodingError::ValueTooLarge {
                field: "AS_PATH segment count",
                actual: 256,
                max: 255
            }
        );
    }

    #[test]
    fn test_encode_confed() {
        let data = Bytes::from(vec![
            3, // Confed Sequence
            1, // 1 AS in path
            0, 1,
        ]);
        let path = parse_as_path(data.clone(), &AsnLength::Bits16).unwrap();
        let mut encoded_bytes = BytesMut::new();
        encode_as_path(&path, AsnLength::Bits16, &mut encoded_bytes).unwrap();
        assert_eq!(data, encoded_bytes);

        let data = Bytes::from(vec![
            4, // Confed Set
            1, // 1 AS in path
            0, 1,
        ]);
        let path = parse_as_path(data.clone(), &AsnLength::Bits16).unwrap();
        let mut encoded_bytes = BytesMut::new();
        encode_as_path(&path, AsnLength::Bits16, &mut encoded_bytes).unwrap();
        assert_eq!(data, encoded_bytes);
    }

    #[test]
    fn test_as_path_count_validation() {
        // Test that excessive count value is rejected (16-bit ASN)
        // count=100, but buffer only has 2 bytes
        let data = Bytes::from(vec![
            2,   // sequence
            100, // 100 ASes claimed, but buffer is too small
            0, 1, // Only 2 bytes available (1 ASN, not 100)
        ]);
        let result = parse_as_path(data, &AsnLength::Bits16);
        assert!(result.is_err());
        assert!(matches!(result, Err(ParserError::TruncatedMsg(_))));

        // Test that excessive count value is rejected (32-bit ASN)
        // count=50, but buffer only has 4 bytes
        let data = Bytes::from(vec![
            2,  // sequence
            50, // 50 ASes claimed (need 200 bytes), but buffer is too small
            0, 0, 0, 1, // Only 4 bytes available (1 ASN, not 50)
        ]);
        let result = parse_as_path(data, &AsnLength::Bits32);
        assert!(result.is_err());
        assert!(matches!(result, Err(ParserError::TruncatedMsg(_))));

        // Test valid count passes
        let data = Bytes::from(vec![
            2, // sequence
            2, // 2 ASes
            0, 1, 0, 2, // 2 ASNs (4 bytes for 16-bit)
        ]);
        let result = parse_as_path(data, &AsnLength::Bits16);
        assert!(result.is_ok());
    }
}
