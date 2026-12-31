use crate::error::{check_max, BgpValidationWarning, EncodingError, ParserError};
use crate::models::*;
use crate::parser::ReadUtils;
use bytes::{Buf, BufMut, Bytes, BytesMut};

/// Most significant bit of a Secure_Path Segment Flags octet (RFC 8205 §3.1).
const CONFED_SEGMENT_FLAG: u8 = 0x80;
/// One Secure_Path Segment: pCount (1) + Flags (1) + AS Number (4) - RFC 8205 §3.1.
const SECURE_PATH_SEGMENT_OCTETS: usize = 6;
/// One Signature Segment header: SKI (20) + Signature Length (2) - RFC 8205 §3.2.
const SIGNATURE_SEGMENT_HEADER_OCTETS: usize = 22;
/// One Signature_Block header: Signature_Block Length (2) + Algorithm Suite (1).
const SIGNATURE_BLOCK_HEADER_OCTETS: usize = 3;

fn malformed(reason: impl Into<String>) -> ParserError {
    ParserError::MalformedBgpsecPath {
        reason: reason.into(),
    }
}

/// Parse a BGPsec_PATH attribute value (type 33) - RFC 8205 §3, §3.1, §3.2.
///
/// The value is a Secure_Path (2-octet length followed by one or more 6-octet
/// Secure_Path Segments) followed by one or two Signature_Blocks (2-octet
/// length, 1-octet Algorithm Suite Identifier, then a sequence of Signature
/// Segments of 20-octet SKI, 2-octet length and signature bytes).
///
/// Structural failures return [`ParserError::MalformedBgpsecPath`] so the
/// caller keeps the attribute value raw; the structural rules that need the
/// decoded structure (unassigned Flags bits, Signature Segment count) are
/// reported through `warnings`.
pub fn parse_bgpsec_path(
    mut input: Bytes,
    warnings: &mut Vec<BgpValidationWarning>,
) -> Result<AttributeValue, ParserError> {
    let total = input.len();
    if total < 2 {
        return Err(malformed(format!(
            "BGPsec_PATH attribute value is {total} octet(s), shorter than the 2-octet Secure_Path Length"
        )));
    }

    let secure_path_len = input
        .read_u16()
        .map_err(|_| malformed("truncated Secure_Path Length"))? as usize;
    if secure_path_len < 2 {
        return Err(malformed(format!(
            "Secure_Path Length {secure_path_len} is smaller than its own 2-octet length field"
        )));
    }
    let segment_bytes = secure_path_len - 2;
    if segment_bytes == 0 {
        return Err(malformed(
            "Secure_Path carries no Secure_Path Segment (RFC 8205 §3.1 requires at least one)",
        ));
    }
    if !segment_bytes.is_multiple_of(SECURE_PATH_SEGMENT_OCTETS) {
        return Err(malformed(format!(
            "Secure_Path Length {secure_path_len} does not describe a whole number of 6-octet Secure_Path Segments"
        )));
    }
    if secure_path_len > total {
        return Err(malformed(format!(
            "Secure_Path Length {secure_path_len} exceeds the {total}-octet attribute value"
        )));
    }

    let segment_count = segment_bytes / SECURE_PATH_SEGMENT_OCTETS;
    let mut secure_path = Vec::with_capacity(segment_count);
    let mut first_unassigned_flags: Option<u8> = None;
    for _ in 0..segment_count {
        let p_count = input
            .read_u8()
            .map_err(|_| malformed("truncated Secure_Path Segment"))?;
        let flags = input
            .read_u8()
            .map_err(|_| malformed("truncated Secure_Path Segment"))?;
        let asn = input
            .read_u32()
            .map_err(|_| malformed("truncated Secure_Path Segment"))?;
        // RFC 8205 §3.1: the seven unassigned Flags bits are set to 0 by the
        // sender and ignored by the receiver. Report the sender-side finding
        // once per attribute; the raw Flags octet is kept for re-encoding.
        if flags & !CONFED_SEGMENT_FLAG != 0 && first_unassigned_flags.is_none() {
            first_unassigned_flags = Some(flags);
        }
        secure_path.push(BgpsecSecurePathSegment {
            p_count,
            flags,
            asn: Asn::new_32bit(asn),
        });
    }
    if let Some(flags) = first_unassigned_flags {
        warnings.push(BgpValidationWarning::BgpsecSecurePathUnassignedFlags { flags });
    }

    if input.is_empty() {
        return Err(malformed(
            "BGPsec_PATH attribute carries no Signature_Block (RFC 8205 §3 requires one or two)",
        ));
    }

    let mut signature_blocks = Vec::new();
    while !input.is_empty() {
        if input.len() < 2 {
            return Err(malformed(format!(
                "{} trailing octet(s) cannot form a Signature_Block Length",
                input.len()
            )));
        }
        if signature_blocks.len() == 2 {
            return Err(malformed(
                "BGPsec_PATH attribute carries more than two Signature_Blocks (RFC 8205 §3)",
            ));
        }
        let block_len = input
            .read_u16()
            .map_err(|_| malformed("truncated Signature_Block Length"))?
            as usize;
        if block_len < SIGNATURE_BLOCK_HEADER_OCTETS {
            return Err(malformed(format!(
                "Signature_Block Length {block_len} is smaller than the 2-octet length field plus the Algorithm Suite Identifier"
            )));
        }
        // Signature_Block Length counts the 2-octet length field itself, which
        // has just been consumed.
        let payload_len = block_len - 2;
        if payload_len > input.len() {
            return Err(malformed(format!(
                "Signature_Block Length {block_len} exceeds the {} remaining octet(s)",
                input.len() + 2
            )));
        }

        let mut block = input.split_to(payload_len);
        let algorithm_suite = block
            .read_u8()
            .map_err(|_| malformed("truncated Algorithm Suite Identifier"))?;
        if signature_blocks
            .iter()
            .any(|existing: &BgpsecSignatureBlock| existing.algorithm_suite == algorithm_suite)
        {
            return Err(malformed(format!(
                "BGPsec_PATH carries two Signature_Blocks with the same Algorithm Suite Identifier {algorithm_suite} (RFC 8205 §3 requires different algorithm suites)"
            )));
        }

        let mut signatures = Vec::new();
        while !block.is_empty() {
            if block.len() < SIGNATURE_SEGMENT_HEADER_OCTETS {
                return Err(malformed(format!(
                    "Signature Segment truncated: {} octet(s) left in the Signature_Block, need at least the 20-octet SKI and 2-octet Signature Length",
                    block.len()
                )));
            }
            let mut ski = [0u8; 20];
            block.copy_to_slice(&mut ski);
            let signature_len = block
                .read_u16()
                .map_err(|_| malformed("truncated Signature Length"))?
                as usize;
            if signature_len > block.len() {
                return Err(malformed(format!(
                    "Signature Length {signature_len} exceeds the {} octet(s) left in the Signature_Block",
                    block.len()
                )));
            }
            let signature = block.split_to(signature_len);
            signatures.push(BgpsecSignatureSegment { ski, signature });
        }

        // RFC 8205 §3.2 / §5.2 check 3: one Signature Segment per Secure_Path
        // Segment. The block decoded cleanly, so this is a protocol finding
        // rather than a syntax failure.
        if signatures.len() != segment_count {
            warnings.push(BgpValidationWarning::BgpsecSignatureSegmentCountMismatch {
                algorithm_suite,
                secure_path_segments: segment_count,
                signature_segments: signatures.len(),
            });
        }
        signature_blocks.push(BgpsecSignatureBlock {
            algorithm_suite,
            signatures,
        });
    }

    Ok(AttributeValue::BgpsecPath(BgpsecPathAttribute {
        secure_path,
        signature_blocks,
    }))
}

/// Encode a BGPsec_PATH attribute value - RFC 8205 §3, §3.1, §3.2.
///
/// AS Numbers in Secure_Path Segments are always 4 octets, independent of the
/// session's AS number width.
pub fn encode_bgpsec_path(
    attr: &BgpsecPathAttribute,
    buf: &mut BytesMut,
) -> Result<(), EncodingError> {
    if attr.secure_path.is_empty() {
        return Err(EncodingError::unencodable(
            "BGPsec_PATH attribute",
            "Secure_Path must contain at least one Secure_Path Segment (RFC 8205 §3.1)",
        ));
    }
    if attr.signature_blocks.is_empty() || attr.signature_blocks.len() > 2 {
        return Err(EncodingError::unencodable(
            "BGPsec_PATH attribute",
            "BGPsec_PATH must contain one or two Signature_Blocks (RFC 8205 §3)",
        ));
    }
    if attr.signature_blocks.len() == 2
        && attr.signature_blocks[0].algorithm_suite == attr.signature_blocks[1].algorithm_suite
    {
        return Err(EncodingError::unencodable(
            "BGPsec_PATH attribute",
            "two Signature_Blocks must use different Algorithm Suite Identifiers (RFC 8205 §3)",
        ));
    }

    let secure_path_len = 2 + attr.secure_path.len() * SECURE_PATH_SEGMENT_OCTETS;
    check_max(
        "BGPsec_PATH Secure_Path Length",
        secure_path_len,
        u16::MAX as usize,
    )?;
    buf.put_u16(secure_path_len as u16);
    for segment in &attr.secure_path {
        buf.put_u8(segment.p_count);
        buf.put_u8(segment.flags);
        buf.put_u32(segment.asn.to_u32());
    }

    for block in &attr.signature_blocks {
        let mut block_len = SIGNATURE_BLOCK_HEADER_OCTETS;
        for segment in &block.signatures {
            block_len = block_len
                .saturating_add(SIGNATURE_SEGMENT_HEADER_OCTETS)
                .saturating_add(segment.signature.len());
        }
        check_max(
            "BGPsec_PATH Signature_Block Length",
            block_len,
            u16::MAX as usize,
        )?;
        buf.put_u16(block_len as u16);
        buf.put_u8(block.algorithm_suite);
        for segment in &block.signatures {
            buf.put_slice(&segment.ski);
            check_max(
                "BGPsec_PATH Signature Length",
                segment.signature.len(),
                u16::MAX as usize,
            )?;
            buf.put_u16(segment.signature.len() as u16);
            buf.put_slice(&segment.signature);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signature_segment(ski_byte: u8, signature: &[u8]) -> Vec<u8> {
        let mut out = vec![ski_byte; 20];
        out.extend_from_slice(&(signature.len() as u16).to_be_bytes());
        out.extend_from_slice(signature);
        out
    }

    fn valid_value() -> Vec<u8> {
        // Secure_Path: two segments (pCount 1, flags 0, AS 64512 and 4200000000).
        let mut value = Vec::new();
        let mut segments = Vec::new();
        for asn in [64512u32, 4_200_000_000u32] {
            segments.push(1u8);
            segments.push(0u8);
            segments.extend_from_slice(&asn.to_be_bytes());
        }
        value.extend_from_slice(&((2 + segments.len()) as u16).to_be_bytes());
        value.extend_from_slice(&segments);

        // One Signature_Block, algorithm suite 1, two Signature Segments.
        let mut block = vec![1u8];
        block.extend_from_slice(&signature_segment(0x11, &[0xaa; 4]));
        block.extend_from_slice(&signature_segment(0x22, &[0xbb; 4]));
        value.extend_from_slice(&((2 + block.len()) as u16).to_be_bytes());
        value.extend_from_slice(&block);
        value
    }

    #[test]
    fn test_parse_bgpsec_path_round_trip() {
        let input = Bytes::from(valid_value());
        let mut warnings = Vec::new();
        let value = parse_bgpsec_path(input.clone(), &mut warnings).unwrap();
        assert!(warnings.is_empty());

        let AttributeValue::BgpsecPath(path) = &value else {
            panic!("expected BgpsecPath, got {value:?}");
        };
        assert_eq!(path.secure_path.len(), 2);
        assert_eq!(path.secure_path[0].p_count, 1);
        assert_eq!(path.secure_path[0].asn.to_u32(), 64512);
        assert_eq!(path.secure_path[1].asn.to_u32(), 4_200_000_000);
        assert_eq!(path.signature_blocks.len(), 1);
        assert_eq!(path.signature_blocks[0].algorithm_suite, 1);
        assert_eq!(path.signature_blocks[0].signatures.len(), 2);
        assert_eq!(path.signature_blocks[0].signatures[0].ski, [0x11; 20]);
        assert_eq!(
            path.signature_blocks[0].signatures[0].signature.as_ref(),
            &[0xaa; 4]
        );

        let mut buf = BytesMut::new();
        encode_bgpsec_path(path, &mut buf).unwrap();
        assert_eq!(buf.freeze(), input);
    }

    #[test]
    fn test_parse_bgpsec_path_malformed_lengths() {
        let valid = valid_value();

        // Secure_Path Length larger than the attribute value.
        let mut overrun = valid.clone();
        overrun[0..2].copy_from_slice(&((valid.len() as u16) + 6).to_be_bytes());
        let mut warnings = Vec::new();
        assert!(matches!(
            parse_bgpsec_path(Bytes::from(overrun), &mut warnings),
            Err(ParserError::MalformedBgpsecPath { .. })
        ));

        // Secure_Path Length not 2 + 6n.
        let mut misaligned = valid.clone();
        misaligned[0..2].copy_from_slice(&15u16.to_be_bytes());
        assert!(matches!(
            parse_bgpsec_path(Bytes::from(misaligned), &mut warnings),
            Err(ParserError::MalformedBgpsecPath { .. })
        ));

        // No Signature_Block after the Secure_Path.
        let mut no_block = Vec::new();
        no_block.extend_from_slice(&valid[0..14]);
        assert!(matches!(
            parse_bgpsec_path(Bytes::from(no_block), &mut warnings),
            Err(ParserError::MalformedBgpsecPath { .. })
        ));
    }
}
