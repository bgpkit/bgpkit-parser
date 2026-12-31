use crate::bgp::parse_bgp_message;
use crate::models::*;
use crate::parser::bmp::error::ParserBmpError;
use crate::parser::bmp::messages::BmpPeerType;
use crate::parser::ReadUtils;
use bytes::{Buf, Bytes};
use num_enum::{IntoPrimitive, TryFromPrimitive};
use std::convert::TryFrom;

#[derive(Debug, PartialEq, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RouteMirroring {
    pub tlvs: Vec<RouteMirroringTlv>,
}

impl RouteMirroring {
    /// RFC 7854 §4.7 findings: at least one TLV SHOULD be present, and an
    /// Errored PDU Information TLV MUST be accompanied by a BGP Message TLV.
    /// Sender-side conformance findings; the parsed message is retained.
    pub fn validation_warnings(&self) -> Vec<crate::error::BgpValidationWarning> {
        use crate::error::BgpValidationWarning;
        let mut warnings = Vec::new();
        if self.tlvs.is_empty() {
            warnings.push(BgpValidationWarning::BmpRouteMirroringNoTlvs);
        }
        let has_errored_pdu = self.tlvs.iter().any(|tlv| {
            matches!(
                tlv.value,
                RouteMirroringValue::Information(RouteMirroringInfo::ErroredPdu)
            )
        });
        let has_bgp_message = self
            .tlvs
            .iter()
            .any(|tlv| matches!(tlv.value, RouteMirroringValue::BgpMessage(_)));
        if has_errored_pdu && !has_bgp_message {
            warnings.push(BgpValidationWarning::BmpRouteMirroringErroredPduWithoutBgpMessage);
        }
        warnings
    }
}

#[derive(Debug, PartialEq, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RouteMirroringTlv {
    pub info_len: u16,
    pub value: RouteMirroringValue,
}

#[derive(Debug, PartialEq, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum RouteMirroringValue {
    BgpMessage(BgpMessage),
    Information(RouteMirroringInfo),
}

#[derive(Debug, TryFromPrimitive, IntoPrimitive, PartialEq, Clone, Copy)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[repr(u16)]
pub enum RouteMirroringInfo {
    ErroredPdu = 0,
    MessageLost = 1,
}

pub fn parse_route_mirroring(
    data: &mut Bytes,
    asn_len: &AsnLength,
    _peer_type: Option<&BmpPeerType>,
) -> Result<RouteMirroring, ParserBmpError> {
    let mut tlvs = vec![];
    while data.remaining() >= 4 {
        let tlv_type = data.read_u16()?;
        let info_len = data.read_u16()? as usize;
        data.has_n_remaining(info_len)?;
        // The declared length is the frame: the value is parsed from exactly these octets, and a
        // TLV that leaves any of them unused is a framing error, not something to skip past.
        let mut value_data = data.split_to(info_len);
        let value = match tlv_type {
            0 => {
                RouteMirroringValue::BgpMessage(parse_bgp_message(&mut value_data, false, asn_len)?)
            }
            1 => RouteMirroringValue::Information(RouteMirroringInfo::try_from(
                value_data.read_u16()?,
            )?),
            _ => return Err(ParserBmpError::CorruptedBmpMessage),
        };
        if !value_data.is_empty() {
            return Err(ParserBmpError::CorruptedBmpMessage);
        }
        let is_bgp_message = matches!(value, RouteMirroringValue::BgpMessage(_));
        if is_bgp_message && data.has_remaining() {
            // RFC 7854 section 4.7: a BGP Message TLV MUST occur last in the TLV list.
            return Err(ParserBmpError::CorruptedBmpMessage);
        }
        tlvs.push(RouteMirroringTlv {
            info_len: info_len as u16,
            value,
        });
    }
    Ok(RouteMirroring { tlvs })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::{BufMut, BytesMut};
    use std::net::Ipv4Addr;

    #[test]
    fn test_route_mirroring_bgp_messsage() {
        let bgp_message = BgpMessage::Open(BgpOpenMessage {
            version: 4,
            asn: Asn::new_32bit(1),
            hold_time: 180,
            bgp_identifier: Ipv4Addr::new(192, 0, 2, 1),
            extended_length: false,
            opt_params: vec![],
        });
        let bgp_message_bytes = bgp_message.encode(AsnLength::Bits32).unwrap();
        let expected_asn_len = AsnLength::Bits32;
        let actual_info_len = bgp_message_bytes.len() as u16;

        let mut message = BytesMut::new();
        message.put_u16(0);
        message.put_u16(actual_info_len);
        message.put_slice(&bgp_message_bytes);
        let mut data = message.freeze();
        let result = parse_route_mirroring(&mut data, &expected_asn_len, None);

        match result {
            Ok(route_mirroring) => {
                assert_eq!(route_mirroring.tlvs.len(), 1);
                let tlv = &route_mirroring.tlvs[0];
                assert_eq!(tlv.info_len, actual_info_len);
            }
            Err(_) => panic!("Error parsing route mirroring"),
        }
    }

    #[test]
    fn route_mirroring_information() {
        let mut message = BytesMut::new();
        message.put_u16(1);
        message.put_u16(2);
        message.put_u16(0);
        let mut data = message.freeze();
        let result = parse_route_mirroring(&mut data, &AsnLength::Bits32, None).unwrap();
        assert_eq!(result.tlvs.len(), 1);
        let tlv = &result.tlvs[0];
        assert_eq!(tlv.info_len, 2);
        match &tlv.value {
            RouteMirroringValue::Information(info) => {
                assert_eq!(info, &RouteMirroringInfo::ErroredPdu)
            }
            _ => panic!("Expected RouteMirroringValue::Information"),
        }
    }

    /// RFC 7854 section 4.7: the BGP Message TLV MUST occur last in the TLV list.
    #[test]
    fn bgp_message_must_be_last() {
        let bgp_message = BgpMessage::Open(BgpOpenMessage {
            version: 4,
            asn: Asn::new_32bit(1),
            hold_time: 180,
            bgp_identifier: Ipv4Addr::new(192, 0, 2, 1),
            extended_length: false,
            opt_params: vec![],
        });
        let bgp_message_bytes = bgp_message.encode(AsnLength::Bits32).unwrap();

        // A BGP Message TLV followed by another TLV is rejected.
        let mut message = BytesMut::new();
        message.put_u16(0); // BGP Message
        message.put_u16(bgp_message_bytes.len() as u16);
        message.put_slice(&bgp_message_bytes);
        message.put_u16(1); // Information
        message.put_u16(2);
        message.put_u16(1); // MessageLost
        let mut data = message.freeze();
        assert!(matches!(
            parse_route_mirroring(&mut data, &AsnLength::Bits32, None),
            Err(ParserBmpError::CorruptedBmpMessage)
        ));

        // The same TLV after an Information TLV is valid: only the BGP Message TLV is constrained.
        let mut message = BytesMut::new();
        message.put_u16(1); // Information
        message.put_u16(2);
        message.put_u16(1); // MessageLost
        message.put_u16(0); // BGP Message
        message.put_u16(bgp_message_bytes.len() as u16);
        message.put_slice(&bgp_message_bytes);
        let mut data = message.freeze();
        let result = parse_route_mirroring(&mut data, &AsnLength::Bits32, None).unwrap();
        assert_eq!(result.tlvs.len(), 2);
    }

    /// A TLV's declared length is its frame. An Information TLV that declares four octets while its
    /// value has two used to be accepted and leave the parser two octets out of step.
    #[test]
    fn bmp_tlv_length() {
        let mut message = BytesMut::new();
        message.put_u16(1); // Information
        message.put_u16(4); // info_len: 4, but the value is a single u16
        message.put_u16(0); // ErroredPdu
        message.put_u16(0); // two octets no field in this TLV uses
        let mut data = message.freeze();

        assert!(matches!(
            parse_route_mirroring(&mut data, &AsnLength::Bits32, None),
            Err(ParserBmpError::CorruptedBmpMessage)
        ));
    }
}
