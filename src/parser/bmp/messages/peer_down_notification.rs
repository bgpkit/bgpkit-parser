use crate::parser::bmp::error::ParserBmpError;
use crate::parser::ReadUtils;
use bytes::{Buf, Bytes};
use num_enum::{IntoPrimitive, TryFromPrimitive};

#[derive(Debug, PartialEq, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct PeerDownNotification {
    pub reason: PeerDownReason,
    pub data: Option<Vec<u8>>,
}

#[derive(Debug, TryFromPrimitive, IntoPrimitive, PartialEq, Clone, Copy)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[repr(u8)]
pub enum PeerDownReason {
    Reserved = 0,
    LocalSystemClosedNotificationPduFollows = 1,
    LocalSystemClosedFsmEvenFollows = 2,
    RemoteSystemClosedNotificationPduFollows = 3,
    RemoteSystemsClosedNoData,
    PeerDeConfigured = 5,
    LocalSystemClosedTlvDataFollows = 6,
}

pub fn parse_peer_down_notification(
    data: &mut Bytes,
) -> Result<PeerDownNotification, ParserBmpError> {
    let reason = PeerDownReason::try_from(data.read_u8()?)?;
    let bytes_left = data.remaining();
    let data: Option<Vec<u8>> = match reason {
        // RFC 7854 section 4.9 defines reasons 1 through 5 (RFC 9069 adds 6); 0 is reserved and
        // has no defined data field, so a message carrying it is malformed.
        PeerDownReason::Reserved => return Err(ParserBmpError::UnknownTlvValue),
        PeerDownReason::LocalSystemClosedNotificationPduFollows => {
            /*
            The local system closed the session.  Following the
            Reason is a BGP PDU containing a BGP NOTIFICATION message that
            would have been sent to the peer.
            */
            Some(data.read_n_bytes(bytes_left)?)
        }
        PeerDownReason::LocalSystemClosedFsmEvenFollows => {
            /*
            The local system closed the session.  No notification
            message was sent.  Following the reason code is a 2-byte field
            containing the code corresponding to the Finite State Machine
            (FSM) Event that caused the system to close the session (see
            Section 8.1 of [RFC4271]).  Two bytes both set to 0 are used to
            indicate that no relevant Event code is defined.
             */
            Some(data.read_n_bytes(bytes_left)?)
        }
        PeerDownReason::RemoteSystemClosedNotificationPduFollows => {
            /*
            The remote system closed the session with a notification
            message.  Following the Reason is a BGP PDU containing the BGP
            NOTIFICATION message as received from the peer.
             */
            Some(data.read_n_bytes(bytes_left)?)
        }
        PeerDownReason::RemoteSystemsClosedNoData => {
            /*
            The remote system closed the session without a
            notification message.  This includes any unexpected termination of
            the transport session, so in some cases both the local and remote
            systems might consider this to apply.
             */
            if bytes_left > 0 {
                return Err(ParserBmpError::CorruptedBmpMessage);
            }
            None
        }
        PeerDownReason::PeerDeConfigured => {
            /*
            Information for this peer will no longer be sent to the
            monitoring station for configuration reasons.  This does not,
            strictly speaking, indicate that the peer has gone down, but it
            does indicate that the monitoring station will not receive updates
            for the peer.
             */
            if bytes_left > 0 {
                return Err(ParserBmpError::CorruptedBmpMessage);
            }
            None
        }
        PeerDownReason::LocalSystemClosedTlvDataFollows => {
            /*
            https://www.rfc-editor.org/rfc/rfc9069.html#name-peer-down-notification
            The Peer Down notification MUST use reason code 6. Following the reason
            is data in TLV format. The following Peer Down Information TLV type is defined:
            */
            Some(data.read_n_bytes(bytes_left)?)
        }
    };
    Ok(PeerDownNotification { reason, data })
}

/// One TLV of the reason 6 (Local System Closed, TLV Data Follows) Peer Down
/// Data field (RFC 9069 §5.3).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct PeerDownInformationTlv {
    pub info_type: u16,
    pub info_len: u16,
    pub info_value: String,
}

impl PeerDownNotification {
    /// Decode the TLV-formatted Data field of a reason 6 Peer Down
    /// notification (RFC 9069 §5.3). Other reasons carry no TLV list and yield
    /// an empty result.
    pub fn information_tlvs(&self) -> Vec<PeerDownInformationTlv> {
        if self.reason != PeerDownReason::LocalSystemClosedTlvDataFollows {
            return Vec::new();
        }
        let Some(data) = &self.data else {
            return Vec::new();
        };
        let mut tlvs = Vec::new();
        let mut rest: &[u8] = data;
        while rest.len() >= 4 {
            let info_type = u16::from_be_bytes([rest[0], rest[1]]);
            let info_len = u16::from_be_bytes([rest[2], rest[3]]);
            let end = 4 + usize::from(info_len);
            if end > rest.len() {
                break;
            }
            let value = &rest[4..end];
            let info_value = match std::str::from_utf8(value) {
                Ok(text) => text.to_string(),
                Err(_) => value.iter().map(|&byte| byte as char).collect(),
            };
            tlvs.push(PeerDownInformationTlv {
                info_type,
                info_len,
                info_value,
            });
            rest = &rest[end..];
        }
        tlvs
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BufMut;

    #[test]
    fn test_parse_peer_down_notification() {
        // Test with reason `1`
        let mut data = bytes::BytesMut::new();
        data.put_u8(1);
        data.put_slice(&[0u8; 10]);
        let mut data = data.freeze();
        let result = parse_peer_down_notification(&mut data);
        assert!(result.is_ok());
        let peer_down_notification = result.unwrap();
        assert_eq!(
            peer_down_notification.reason,
            PeerDownReason::LocalSystemClosedNotificationPduFollows
        );
        assert_eq!(peer_down_notification.data.unwrap(), vec![0u8; 10]);

        // Test with reason `2`
        let mut data = bytes::BytesMut::new();
        data.put_u8(2);
        data.put_slice(&[0u8; 10]);
        let mut data = data.freeze();
        let result = parse_peer_down_notification(&mut data);
        assert!(result.is_ok());
        let peer_down_notification = result.unwrap();
        assert_eq!(
            peer_down_notification.reason,
            PeerDownReason::LocalSystemClosedFsmEvenFollows
        );
        assert_eq!(peer_down_notification.data.unwrap(), vec![0u8; 10]);

        // Test with reason `3`
        let mut data = bytes::BytesMut::new();
        data.put_u8(3);
        data.put_slice(&[0u8; 10]);
        let mut data = data.freeze();
        let result = parse_peer_down_notification(&mut data);
        assert!(result.is_ok());
        let peer_down_notification = result.unwrap();
        assert_eq!(
            peer_down_notification.reason,
            PeerDownReason::RemoteSystemClosedNotificationPduFollows
        );
        assert_eq!(peer_down_notification.data.unwrap(), vec![0u8; 10]);

        // Test with reason `4`
        let mut data = bytes::BytesMut::new();
        data.put_u8(4);
        let mut data = data.freeze();
        let result = parse_peer_down_notification(&mut data);
        assert!(result.is_ok());
        let peer_down_notification = result.unwrap();
        assert_eq!(
            peer_down_notification.reason,
            PeerDownReason::RemoteSystemsClosedNoData
        );
        assert!(peer_down_notification.data.is_none());

        // Test with reason `5`
        let mut data = bytes::BytesMut::new();
        data.put_u8(5);
        let mut data = data.freeze();
        let result = parse_peer_down_notification(&mut data);
        assert!(result.is_ok());
        let peer_down_notification = result.unwrap();
        assert_eq!(
            peer_down_notification.reason,
            PeerDownReason::PeerDeConfigured
        );
        assert!(peer_down_notification.data.is_none());

        // Test with reason `5`
        let mut data = bytes::BytesMut::new();
        data.put_u8(6);
        data.put_slice(&[0u8; 10]);
        let mut data = data.freeze();
        let result = parse_peer_down_notification(&mut data);
        assert!(result.is_ok());
        let peer_down_notification = result.unwrap();
        assert_eq!(
            peer_down_notification.reason,
            PeerDownReason::LocalSystemClosedTlvDataFollows
        );
        assert_eq!(peer_down_notification.data.unwrap(), vec![0u8; 10]);

        // Test with invalid reason
        let mut data = bytes::BytesMut::new();
        data.put_u8(7);
        let mut data = data.freeze();
        let result = parse_peer_down_notification(&mut data);
        assert!(result.is_err());
    }

    /// Reason 0 is reserved by RFC 7854 section 4.9 and is not a valid Peer Down reason.
    #[test]
    fn test_parse_peer_down_reserved_reason_is_an_error() {
        let mut data = bytes::BytesMut::new();
        data.put_u8(0);
        let mut data = data.freeze();
        assert!(matches!(
            parse_peer_down_notification(&mut data),
            Err(ParserBmpError::UnknownTlvValue)
        ));

        let mut data = bytes::BytesMut::new();
        data.put_u8(0);
        data.put_slice(&[0u8; 4]);
        let mut data = data.freeze();
        assert!(parse_peer_down_notification(&mut data).is_err());
    }

    /// Reasons 4 and 5 carry no Data field; trailing octets are a framing error, not a payload.
    #[test]
    fn test_parse_peer_down_no_data_reasons_reject_trailing_bytes() {
        for reason in [4u8, 5u8] {
            let mut data = bytes::BytesMut::new();
            data.put_u8(reason);
            data.put_u8(0);
            let mut data = data.freeze();
            assert!(
                matches!(
                    parse_peer_down_notification(&mut data),
                    Err(ParserBmpError::CorruptedBmpMessage)
                ),
                "reason {reason} with trailing bytes should be rejected"
            );
        }
    }
}
