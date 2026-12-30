use crate::parser::bmp::error::ParserBmpError;
use crate::parser::ReadUtils;
use bytes::{Buf, Bytes};
use num_enum::{IntoPrimitive, TryFromPrimitive};
use std::convert::TryFrom;

#[derive(Debug, PartialEq, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TerminationMessage {
    pub tlvs: Vec<TerminationTlv>,
}

impl TerminationMessage {
    /// RFC 7854 §4.5 finding: the Reason TLV (type 1) is REQUIRED. Sender-side
    /// conformance finding; the parsed message is retained.
    pub fn validation_warnings(&self) -> Vec<crate::error::BgpValidationWarning> {
        if self
            .tlvs
            .iter()
            .any(|tlv| tlv.info_type == TerminationTlvType::Reason)
        {
            Vec::new()
        } else {
            vec![crate::error::BgpValidationWarning::BmpMissingRequiredTlv {
                message: "termination",
                tlv_type: 1,
            }]
        }
    }
}

#[derive(Debug, PartialEq, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TerminationTlv {
    pub info_type: TerminationTlvType,
    pub info_len: u16,
    pub info_value: TerminationTlvValue,
}

#[derive(Debug, PartialEq, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum TerminationTlvValue {
    String(String),
    Reason(TerminationReason),
}

#[derive(Debug, TryFromPrimitive, IntoPrimitive, PartialEq, Clone, Copy)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[repr(u16)]
pub enum TerminationReason {
    AdministrativelyClosed = 0,
    UnspecifiedReason = 1,
    OutOfResources = 2,
    RedundantConnection = 3,
    PermanentlyAdministrativelyClosed = 4,
}

///Type-Length-Value Type
///
/// For more, see: <https://datatracker.ietf.org/doc/html/rfc1213>
#[derive(Debug, TryFromPrimitive, IntoPrimitive, PartialEq, Clone, Copy)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[repr(u16)]
pub enum TerminationTlvType {
    String = 0,
    Reason = 1,
}

pub fn parse_termination_message(data: &mut Bytes) -> Result<TerminationMessage, ParserBmpError> {
    let mut tlvs = vec![];

    while data.remaining() >= 4 {
        let info_type: TerminationTlvType = TerminationTlvType::try_from(data.read_u16()?)?;
        let info_len = data.read_u16()? as usize;
        data.has_n_remaining(info_len)?;
        // The declared length is the frame: a value that leaves part of it unused, or reads past
        // it, is a framing error.
        let mut value_data = data.split_to(info_len);
        let info_value = match info_type {
            TerminationTlvType::String => {
                TerminationTlvValue::String(value_data.read_n_bytes_to_string(info_len)?)
            }
            TerminationTlvType::Reason => {
                TerminationTlvValue::Reason(TerminationReason::try_from(value_data.read_u16()?)?)
            }
        };
        if !value_data.is_empty() {
            return Err(ParserBmpError::CorruptedBmpMessage);
        }
        tlvs.push(TerminationTlv {
            info_type,
            info_len: info_len as u16,
            info_value,
        })
    }

    Ok(TerminationMessage { tlvs })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    #[test]
    fn test_parse_termination_message() {
        // Create a Bytes object to simulate the incoming data
        let mut data = Bytes::copy_from_slice(&[
            0, 0, // info_type: String
            0, 5, // info_len: 5
            67, 79, 68, 69, 83, // info: "CODES"
            0, 1, // info_type: Reason
            0, 2, // info_len: 2
            0, 1, // info: UnspecifiedReason
        ]);

        // Check if parse_termination_message correctly reads the data
        let result = parse_termination_message(&mut data);
        match result {
            Ok(termination_message) => {
                assert_eq!(termination_message.tlvs.len(), 2);

                // tlvs[0] assertions
                assert_eq!(
                    termination_message.tlvs[0].info_type,
                    TerminationTlvType::String
                );
                assert_eq!(termination_message.tlvs[0].info_len, 5);
                assert_eq!(
                    termination_message.tlvs[0].info_value,
                    TerminationTlvValue::String("CODES".to_string())
                );

                // tlvs[1] assertions
                assert_eq!(
                    termination_message.tlvs[1].info_type,
                    TerminationTlvType::Reason
                );
                assert_eq!(termination_message.tlvs[1].info_len, 2);
                assert_eq!(
                    termination_message.tlvs[1].info_value,
                    TerminationTlvValue::Reason(TerminationReason::UnspecifiedReason)
                );
            }
            Err(e) => panic!("Failed to parse: {e}"),
        }
    }

    #[test]
    fn test_parse_termination_message_truncated() {
        // Case 1: a TLV header that is itself incomplete carries no value to parse, so the list
        // ends there.
        let mut data = Bytes::copy_from_slice(&[
            0, 0, // info_type: String
            0, // Only one byte for info_len, should be two
        ]);

        let result = parse_termination_message(&mut data);
        assert!(result.is_ok());
        assert_eq!(result.unwrap().tlvs.len(), 0);

        // Case 2: the frame ends inside a declared value.
        let mut data = Bytes::copy_from_slice(&[
            0, 0, // info_type: String
            0, 5, // info_len: 5
            67, 79, 68, // Only 3 bytes for info_value, should be 5
        ]);

        assert!(
            parse_termination_message(&mut data).is_err(),
            "a value that runs past the frame is not a partial message to keep"
        );

        // Case 3: the second TLV's declared value runs past the end of the message.
        let mut data = Bytes::copy_from_slice(&[
            0, 0, // info_type: String
            0, 5, // info_len: 5
            67, 79, 68, 69, 83, // info: "CODES"
            0, 1, // info_type: Reason
            0, 2, // info_len: 2
            0, // Only one byte for info_value, should be two
        ]);

        assert!(
            parse_termination_message(&mut data).is_err(),
            "a value that runs past the frame is not a partial message to keep"
        );
    }

    /// A zero-length String TLV is a complete 4-octet TLV and stays in the list.
    #[test]
    fn empty_string_tlv_is_kept() {
        let mut data = Bytes::copy_from_slice(&[
            0, 0, // info_type: String
            0, 0, // info_len: 0
        ]);

        let result = parse_termination_message(&mut data).unwrap();
        assert_eq!(result.tlvs.len(), 1);
        assert_eq!(result.tlvs[0].info_type, TerminationTlvType::String);
        assert_eq!(result.tlvs[0].info_len, 0);
        assert_eq!(
            result.tlvs[0].info_value,
            TerminationTlvValue::String(String::new())
        );
    }

    /// A TLV's declared length is its frame. A Reason TLV that declares four octets while its value
    /// has two used to be accepted and leave the parser two octets out of step.
    #[test]
    fn bmp_tlv_length() {
        let mut data = Bytes::copy_from_slice(&[
            0, 1, // info_type: Reason
            0, 4, // info_len: 4, but the Reason value is a single u16
            0, 1, // UnspecifiedReason
            0, 0, // two octets the declared length claims and no field uses
        ]);

        assert!(matches!(
            parse_termination_message(&mut data),
            Err(ParserBmpError::CorruptedBmpMessage)
        ));
    }
}
