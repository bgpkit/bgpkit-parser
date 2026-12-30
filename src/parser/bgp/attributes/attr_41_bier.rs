use crate::encoder::sink::put_u16_len_slice;
use crate::error::{BgpValidationWarning, EncodingError};
use crate::models::*;
use crate::parser::ReadUtils;
use crate::ParserError;
use bytes::{Buf, BufMut, Bytes, BytesMut};

/// BIER TLV type carrying Sub-domain, BFR-ID and sub-TLVs (RFC 9793 §3).
const BIER_TLV: u16 = 1;
/// BIER MPLS Encapsulation sub-TLV (RFC 9793 §3.1).
const MPLS_ENCAP_SUB_TLV: u16 = 2;
/// BIER non-MPLS Encapsulation sub-TLV (RFC 9793 §3.2).
const NON_MPLS_ENCAP_SUB_TLV: u16 = 3;
/// BIER Nexthop sub-TLV (RFC 9793 §3.3).
const BIER_NEXTHOP_SUB_TLV: u16 = 4;
/// Largest Label / BIFT-id value of the 20-bit field.
const MAX_20BIT: u64 = 0xFFFFF;
/// Fixed octets of a BIER TLV: Sub-domain (1), BFR-ID (2), Reserved (1).
const BIER_TLV_FIXED_OCTETS: usize = 4;
/// Fixed octets of an Encapsulation sub-TLV: Max SI (1), BS Len (4 bits)
/// and Label / BIFT-id (20 bits).
const ENCAP_SUB_TLV_FIXED_OCTETS: usize = 4;

/// One BIER TLV or sub-TLV borrowed from the attribute value.
#[derive(Debug, Clone, Copy)]
struct BierSubTlv<'a> {
    tlv_type: u16,
    value: &'a [u8],
}

/// The decoded fixed part of an Encapsulation sub-TLV.
struct EncapEntry {
    bs_len: u8,
    start: u32,
    max_si: u8,
}

/// Split `data` into 2-octet-type / 2-octet-length sub-TLVs; the sum of the
/// sub-TLV lengths must equal `data.len()` (RFC 9793 §4 syntactic checking).
fn parse_sub_tlvs(mut data: &[u8]) -> Result<Vec<BierSubTlv<'_>>, String> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let Some((header, rest)) = data.split_at_checked(4) else {
            return Err(format!(
                "{} trailing octet(s) cannot form a sub-TLV header",
                data.len()
            ));
        };
        let tlv_type = u16::from_be_bytes([header[0], header[1]]);
        let length = u16::from_be_bytes([header[2], header[3]]) as usize;
        let Some((value, remaining)) = rest.split_at_checked(length) else {
            return Err(format!(
                "truncated sub-TLV type {tlv_type}: need {length} octets, have {}",
                rest.len()
            ));
        };
        out.push(BierSubTlv { tlv_type, value });
        data = remaining;
    }
    Ok(out)
}

/// Validate sub-TLV framing and the BIER Nexthop sub-TLV constraints at every
/// nesting level (RFC 9793 §3.3, §4).
fn validate_sub_tlv_syntax<'a>(
    root: &[BierSubTlv<'a>],
    sub_domain: u8,
    warnings: &mut Vec<BgpValidationWarning>,
) -> Result<(), ParserError> {
    let mut stack: Vec<Vec<BierSubTlv<'a>>> = vec![root.to_vec()];
    while let Some(level) = stack.pop() {
        let mut nexthops = 0usize;
        for sub in &level {
            match sub.tlv_type {
                BIER_NEXTHOP_SUB_TLV => {
                    if sub.value.len() != 4 && sub.value.len() != 16 {
                        return Err(ParserError::ParseError(format!(
                            "BIER Nexthop sub-TLV length {} is neither 4 (IPv4) nor 16 (IPv6)",
                            sub.value.len()
                        )));
                    }
                    nexthops += 1;
                }
                MPLS_ENCAP_SUB_TLV | NON_MPLS_ENCAP_SUB_TLV => {
                    let Some((_, nested_value)) =
                        sub.value.split_at_checked(ENCAP_SUB_TLV_FIXED_OCTETS)
                    else {
                        return Err(ParserError::ParseError(format!(
                            "BIER Encapsulation sub-TLV type {} is {} octets, shorter than the 4-octet fixed header",
                            sub.tlv_type,
                            sub.value.len()
                        )));
                    };
                    let nested = parse_sub_tlvs(nested_value).map_err(|reason| {
                        ParserError::ParseError(format!(
                            "malformed BIER sub-TLVs in Encapsulation sub-TLV type {}: {reason}",
                            sub.tlv_type
                        ))
                    })?;
                    stack.push(nested);
                }
                _ => {}
            }
        }
        if nexthops > 1 {
            warnings.push(BgpValidationWarning::BierDuplicateNexthopSubTlv { sub_domain });
        }
    }
    Ok(())
}

/// Decode the fixed part of one Encapsulation sub-TLV, reporting a label or
/// BIFT-id range that overflows 20 bits (RFC 9793 §3.1, §3.2).
fn decode_encap_entry(
    sub: &BierSubTlv<'_>,
    sub_domain: u8,
    warnings: &mut Vec<BgpValidationWarning>,
) -> Option<EncapEntry> {
    let (fixed, _) = sub.value.split_at_checked(ENCAP_SUB_TLV_FIXED_OCTETS)?;
    let max_si = fixed[0];
    let bs_len = fixed[1] >> 4;
    let start = (((fixed[1] & 0x0f) as u32) << 16) | ((fixed[2] as u32) << 8) | fixed[3] as u32;
    if start as u64 + max_si as u64 > MAX_20BIT {
        let range_name = if sub.tlv_type == MPLS_ENCAP_SUB_TLV {
            "label"
        } else {
            "BIFT-id"
        };
        warnings.push(BgpValidationWarning::BierEncapSubTlvIgnored {
            sub_domain,
            sub_tlv_type: sub.tlv_type as u8,
            reason: format!("{range_name} {start} + Max SI {max_si} exceeds the 20-bit range"),
        });
        return None;
    }
    Some(EncapEntry {
        bs_len,
        start,
        max_si,
    })
}

/// The BitString length repeated across two Encapsulation sub-TLVs, if any.
fn repeated_bs_len(entries: &[EncapEntry]) -> Option<u8> {
    for (i, entry) in entries.iter().enumerate() {
        if entries[i + 1..].iter().any(|e| e.bs_len == entry.bs_len) {
            return Some(entry.bs_len);
        }
    }
    None
}

/// Record label / BIFT-id ranges, reporting once when any two ranges overlap
/// (RFC 9793 §3.1, §3.2).
fn record_ranges(
    entries: &[EncapEntry],
    ranges: &mut Vec<(u64, u64)>,
    overlap_reported: &mut bool,
    sub_tlv_type: u8,
    range_name: &str,
    warnings: &mut Vec<BgpValidationWarning>,
) {
    for entry in entries {
        let start = entry.start as u64;
        let end = start + entry.max_si as u64;
        let overlaps = ranges
            .iter()
            .any(|(existing_start, existing_end)| start <= *existing_end && *existing_start <= end);
        if overlaps && !*overlap_reported {
            *overlap_reported = true;
            warnings.push(BgpValidationWarning::BierEncapSubTlvsIgnored {
                sub_domain: None,
                sub_tlv_type,
                reason: format!("{range_name} ranges overlap"),
            });
        }
        ranges.push((start, end));
    }
}

/// Validate one BIER TLV (type 1) body and update the per-attribute state.
fn validate_bier_tlv(
    value: &[u8],
    seen_sub_domains: &mut Vec<u8>,
    mpls_ranges: &mut Vec<(u64, u64)>,
    non_mpls_ranges: &mut Vec<(u64, u64)>,
    mpls_overlap_reported: &mut bool,
    non_mpls_overlap_reported: &mut bool,
    warnings: &mut Vec<BgpValidationWarning>,
) -> Result<(), ParserError> {
    let Some((fixed, sub_tlv_bytes)) = value.split_at_checked(BIER_TLV_FIXED_OCTETS) else {
        return Err(ParserError::ParseError(format!(
            "BIER TLV type 1 value is {} octets, shorter than the {BIER_TLV_FIXED_OCTETS}-octet fixed header",
            value.len()
        )));
    };
    let sub_domain = fixed[0];

    // RFC 9793 §3: no more than one BIER TLV with the same Sub-domain value;
    // if there is, the entire BIER attribute MUST be ignored.
    if seen_sub_domains.contains(&sub_domain) {
        warnings.push(BgpValidationWarning::BierDuplicateSubDomain { sub_domain });
    } else {
        seen_sub_domains.push(sub_domain);
    }

    let sub_tlvs = parse_sub_tlvs(sub_tlv_bytes).map_err(|reason| {
        ParserError::ParseError(format!(
            "malformed BIER sub-TLVs for sub-domain {sub_domain}: {reason}"
        ))
    })?;
    validate_sub_tlv_syntax(&sub_tlvs, sub_domain, warnings)?;
    if !sub_tlvs
        .iter()
        .any(|sub| matches!(sub.tlv_type, MPLS_ENCAP_SUB_TLV | NON_MPLS_ENCAP_SUB_TLV))
    {
        warnings.push(BgpValidationWarning::BierMissingEncapsulationSubTlv { sub_domain });
    }

    let mut mpls_entries = Vec::new();
    let mut non_mpls_entries = Vec::new();
    for sub in &sub_tlvs {
        match sub.tlv_type {
            MPLS_ENCAP_SUB_TLV => {
                if let Some(entry) = decode_encap_entry(sub, sub_domain, warnings) {
                    mpls_entries.push(entry);
                }
            }
            NON_MPLS_ENCAP_SUB_TLV => {
                if let Some(entry) = decode_encap_entry(sub, sub_domain, warnings) {
                    non_mpls_entries.push(entry);
                }
            }
            _ => {}
        }
    }

    // RFC 9793 §3.2: a repeated BitString length across the non-MPLS
    // Encapsulation sub-TLVs of one BIER TLV ignores the whole BIER TLV.
    if let Some(bs_len) = repeated_bs_len(&non_mpls_entries) {
        warnings.push(BgpValidationWarning::BierTlvIgnored {
            sub_domain,
            reason: format!(
                "BitString length {bs_len} is repeated across non-MPLS Encapsulation sub-TLVs"
            ),
        });
        return Ok(());
    }

    // RFC 9793 §3.1: a repeated BitString length across the MPLS Encapsulation
    // sub-TLVs of one BIER TLV ignores all MPLS Encapsulation sub-TLVs in it.
    if let Some(bs_len) = repeated_bs_len(&mpls_entries) {
        warnings.push(BgpValidationWarning::BierEncapSubTlvsIgnored {
            sub_domain: Some(sub_domain),
            sub_tlv_type: MPLS_ENCAP_SUB_TLV as u8,
            reason: format!(
                "BitString length {bs_len} is repeated across MPLS Encapsulation sub-TLVs"
            ),
        });
    } else {
        record_ranges(
            &mpls_entries,
            mpls_ranges,
            mpls_overlap_reported,
            MPLS_ENCAP_SUB_TLV as u8,
            "label",
            warnings,
        );
    }

    record_ranges(
        &non_mpls_entries,
        non_mpls_ranges,
        non_mpls_overlap_reported,
        NON_MPLS_ENCAP_SUB_TLV as u8,
        "BIFT-id",
        warnings,
    );

    Ok(())
}

pub fn parse_bier(
    mut input: Bytes,
    warnings: &mut Vec<BgpValidationWarning>,
) -> Result<AttributeValue, ParserError> {
    let mut tlvs = Vec::new();
    let mut seen_sub_domains = Vec::new();
    let mut mpls_ranges = Vec::new();
    let mut non_mpls_ranges = Vec::new();
    let mut mpls_overlap_reported = false;
    let mut non_mpls_overlap_reported = false;

    while input.remaining() > 0 {
        if input.remaining() < 4 {
            return Err(ParserError::TruncatedMsg(
                "truncated BIER TLV header".to_string(),
            ));
        }
        let tlv_type = input.read_u16()?;
        let length = input.read_u16()? as usize;
        if input.remaining() < length {
            return Err(ParserError::TruncatedMsg(format!(
                "truncated BIER TLV value for type {tlv_type}: need {length}, have {}",
                input.remaining()
            )));
        }
        let value = input.split_to(length);
        if tlv_type == BIER_TLV {
            validate_bier_tlv(
                &value,
                &mut seen_sub_domains,
                &mut mpls_ranges,
                &mut non_mpls_ranges,
                &mut mpls_overlap_reported,
                &mut non_mpls_overlap_reported,
                warnings,
            )?;
        }
        tlvs.push(RawTlv16 { tlv_type, value });
    }

    Ok(AttributeValue::Bier(BierAttribute { tlvs }))
}

pub fn encode_bier(attr: &BierAttribute, buf: &mut BytesMut) -> Result<(), EncodingError> {
    for tlv in &attr.tlvs {
        buf.put_u16(tlv.tlv_type);
        put_u16_len_slice(buf, "BIER TLV value length", &tlv.value)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(input: Bytes) -> Result<AttributeValue, ParserError> {
        parse_bier(input, &mut Vec::new())
    }

    #[test]
    fn test_parse_bier_tlv_round_trip() {
        let input = Bytes::from_static(&[
            0x00, 0x01, // BIER TLV type 1
            0x00, 0x03, // value length
            0xaa, 0xbb, 0xcc,
        ]);
        // A type-1 value shorter than the 4-octet fixed header is malformed.
        assert!(parse(input).is_err());

        // A valid BIER TLV with one MPLS Encapsulation sub-TLV round-trips.
        let input = Bytes::from_static(&[
            0x00, 0x01, // BIER TLV type 1
            0x00, 0x0c, // value length: 4 fixed + 8 sub-TLV
            0x00, 0x00, 0x05, 0x00, // Sub-domain 0, BFR-ID 5, Reserved 0
            0x00, 0x02, 0x00, 0x04, // MPLS Encapsulation sub-TLV, length 4
            0x00, 0x10, 0x00, 0x64, // Max SI 0, BS Len 1, Label 100
        ]);
        let value = parse(input.clone()).unwrap();
        match value {
            AttributeValue::Bier(attr) => {
                assert_eq!(attr.tlvs.len(), 1);
                assert_eq!(attr.tlvs[0].tlv_type, 1);
                assert_eq!(attr.tlvs[0].value.len(), 12);
                let mut buf = BytesMut::new();
                encode_bier(&attr, &mut buf).unwrap();
                assert_eq!(buf.freeze(), input);
            }
            value => panic!("expected BIER, got {value:?}"),
        }
    }

    #[test]
    fn test_parse_bier_unknown_tlv_round_trip() {
        let input = Bytes::from_static(&[0x12, 0x34, 0x00, 0x02, 0xde, 0xad]);
        let value = parse(input.clone()).unwrap();
        match value {
            AttributeValue::Bier(attr) => {
                assert_eq!(attr.tlvs[0].tlv_type, 0x1234);
                assert_eq!(attr.tlvs[0].value, Bytes::from_static(&[0xde, 0xad]));
                let mut buf = BytesMut::new();
                encode_bier(&attr, &mut buf).unwrap();
                assert_eq!(buf.freeze(), input);
            }
            value => panic!("expected BIER, got {value:?}"),
        }
    }

    #[test]
    fn test_parse_bier_empty_attribute_round_trip() {
        let value = parse(Bytes::new()).unwrap();
        match value {
            AttributeValue::Bier(attr) => {
                assert!(attr.tlvs.is_empty());
                let mut buf = BytesMut::new();
                encode_bier(&attr, &mut buf).unwrap();
                assert!(buf.is_empty());
            }
            value => panic!("expected BIER, got {value:?}"),
        }
    }

    #[test]
    fn test_parse_bier_rejects_truncated_tlv() {
        assert!(parse(Bytes::from_static(&[0x00, 0x01, 0x00])).is_err());
        assert!(parse(Bytes::from_static(&[0x00, 0x01, 0x00, 0x02, 0xaa])).is_err());
    }

    #[test]
    fn test_parse_bier_rejects_sub_tlv_length_mismatch() {
        // BIER TLV length 8: 4 fixed octets + a sub-TLV header claiming 2
        // value octets that are not in the TLV.
        let input = Bytes::from_static(&[
            0x00, 0x01, 0x00, 0x08, // TLV type 1, length 8
            0x00, 0x00, 0x05, 0x00, // fixed header
            0x00, 0x02, 0x00, 0x02, // sub-TLV type 2, length 2 (value absent)
        ]);
        assert!(parse(input).is_err());
    }

    #[test]
    fn test_parse_bier_reports_duplicate_sub_domain() {
        let mut warnings = Vec::new();
        let input = Bytes::from_static(&[
            0x00, 0x01, 0x00, 0x0c, // BIER TLV 1
            0x00, 0x00, 0x05, 0x00, 0x00, 0x02, 0x00, 0x04, 0x00, 0x10, 0x00, 0x64, 0x00, 0x01,
            0x00, 0x0c, // BIER TLV 2, same sub-domain 0
            0x00, 0x01, 0x06, 0x00, 0x00, 0x02, 0x00, 0x04, 0x00, 0x20, 0x00, 0xc8,
        ]);
        let value = parse_bier(input, &mut warnings).unwrap();
        match value {
            AttributeValue::Bier(attr) => assert_eq!(attr.tlvs.len(), 2),
            value => panic!("expected BIER, got {value:?}"),
        }
        assert_eq!(
            warnings,
            vec![BgpValidationWarning::BierDuplicateSubDomain { sub_domain: 0 }]
        );
    }

    #[test]
    fn test_parse_bier_reports_label_overflow_and_overlap() {
        let mut warnings = Vec::new();
        // Label 0xFFFFF + Max SI 1 exceeds 20 bits.
        let input = Bytes::from_static(&[
            0x00, 0x01, 0x00, 0x0c, // TLV type 1, length 12
            0x00, 0x00, 0x05, 0x00, // fixed header
            0x00, 0x02, 0x00, 0x04, 0x01, 0x1f, 0xff, 0xff,
        ]);
        assert!(parse_bier(input, &mut warnings).is_ok());
        assert!(matches!(
            warnings.as_slice(),
            [BgpValidationWarning::BierEncapSubTlvIgnored {
                sub_domain: 0,
                sub_tlv_type: 2,
                ..
            }]
        ));

        // Overlapping label ranges with distinct BitString lengths.
        let mut warnings = Vec::new();
        let input = Bytes::from_static(&[
            0x00, 0x01, 0x00, 0x14, // TLV type 1, length 20
            0x00, 0x00, 0x05, 0x00, // fixed header
            0x00, 0x02, 0x00, 0x04, 0x05, 0x10, 0x00, 0x64, // Label 100, Max SI 5, BSLen 1
            0x00, 0x02, 0x00, 0x04, 0x02, 0x20, 0x00, 0x67, // Label 103, Max SI 2, BSLen 2
        ]);
        assert!(parse_bier(input, &mut warnings).is_ok());
        assert!(matches!(
            warnings.as_slice(),
            [BgpValidationWarning::BierEncapSubTlvsIgnored {
                sub_domain: None,
                sub_tlv_type: 2,
                ..
            }]
        ));
    }
}
