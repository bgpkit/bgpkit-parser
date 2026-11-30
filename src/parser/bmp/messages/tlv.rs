//! BMPv4 TLVs (`draft-ietf-grow-bmp-tlv`).
//!
//! Version 4 makes every BMP message able to carry a list of TLVs. The two that change how the rest
//! of the message is read:
//!
//! - [`BMP_TLV_BGP_MESSAGE`] (7) is mandatory in Route Monitoring and holds the BGP UPDATE.
//! - [`BMP_TLV_STATELESS_PARSING`] (6) carries the capability set for that UPDATE, so a consumer that
//!   never saw the session's OPEN can still decode ADD-PATH. It is kept raw here.

use crate::parser::bmp::error::ParserBmpError;
use crate::utils::ReadUtils;
use bytes::Bytes;

/// The TLV that carries the BGP message of a Route Monitoring message.
pub const BMP_TLV_BGP_MESSAGE: u16 = 7;
/// The TLV that carries the capability set for the enclosed UPDATE.
pub const BMP_TLV_STATELESS_PARSING: u16 = 6;

/// One TLV, value kept as the bytes the exporter sent.
///
/// The value is not decoded here: a consumer that does not know a type must still be able to skip
/// exactly its length, and that is the only thing the framing needs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BmpTlv {
    pub tlv_type: u16,
    pub length: u16,
    pub value: Bytes,
}

/// Walk a TLV block.
///
/// A block that ends in fewer than four octets, or whose last TLV claims more value than is left, is
/// a framing error: a TLV list has no padding field.
pub fn parse_bmp_tlvs(data: &mut Bytes) -> Result<Vec<BmpTlv>, ParserBmpError> {
    let mut tlvs = Vec::new();
    loop {
        let remaining = data.len();
        if remaining == 0 {
            break;
        }
        if remaining < 4 {
            return Err(ParserBmpError::CorruptedBmpMessage);
        }
        let tlv_type = data.read_u16()?;
        let length = data.read_u16()?;
        if data.len() < length as usize {
            return Err(ParserBmpError::CorruptedBmpMessage);
        }
        let value = data.split_to(length as usize);
        tlvs.push(BmpTlv {
            tlv_type,
            length,
            value,
        });
    }
    Ok(tlvs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_tlv_is_skipped_by_its_length() {
        let mut wire = Vec::new();
        wire.extend_from_slice(&BMP_TLV_BGP_MESSAGE.to_be_bytes());
        wire.extend_from_slice(&2u16.to_be_bytes());
        wire.extend_from_slice(&[0xAA, 0xBB]);
        wire.extend_from_slice(&999u16.to_be_bytes()); // a type this crate does not know
        wire.extend_from_slice(&3u16.to_be_bytes());
        wire.extend_from_slice(&[0x0F, 0x0F, 0x0F]);
        let mut data = Bytes::from(wire);

        let tlvs = parse_bmp_tlvs(&mut data).expect("a well-framed block parses");
        assert_eq!(tlvs.len(), 2);
        assert_eq!(tlvs[0].tlv_type, BMP_TLV_BGP_MESSAGE);
        assert_eq!(tlvs[1].tlv_type, 999);
        assert_eq!(tlvs[1].value.len(), 3);
    }

    #[test]
    fn a_tlv_that_overruns_the_block_is_refused() {
        let mut wire = Vec::new();
        wire.extend_from_slice(&BMP_TLV_BGP_MESSAGE.to_be_bytes());
        wire.extend_from_slice(&8u16.to_be_bytes());
        wire.extend_from_slice(&[0xAA, 0xBB]);
        let mut data = Bytes::from(wire);
        assert!(parse_bmp_tlvs(&mut data).is_err());
    }
}
