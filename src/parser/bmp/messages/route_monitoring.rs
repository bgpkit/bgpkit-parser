use crate::models::*;
use crate::parser::bgp::messages::parse_bgp_message;
use crate::parser::bmp::error::ParserBmpError;
use crate::parser::bmp::messages::tlv::parse_bmp_tlvs;
use crate::parser::bmp::messages::{BmpPeerType, BmpTlv, BMP_TLV_BGP_MESSAGE};
use bytes::Bytes;
use log::warn;

#[derive(Debug, PartialEq, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RouteMonitoring {
    pub bgp_message: BgpMessage,
    /// TLVs the message carried next to the UPDATE. Version 3 messages have none; in version 4 the
    /// UPDATE sits inside [`BMP_TLV_BGP_MESSAGE`] and any other TLV is kept here raw.
    ///
    /// `serde(default)` keeps a payload serialized before this field existed deserializable.
    #[cfg_attr(feature = "serde", serde(default))]
    pub tlvs: Vec<BmpTlv>,
}

pub fn parse_route_monitoring(
    data: &mut Bytes,
    asn_len: &AsnLength,
    peer_type: Option<&BmpPeerType>,
) -> Result<RouteMonitoring, ParserBmpError> {
    parse_route_monitoring_with_add_path(data, asn_len, peer_type, false)
}

/// Parse a Route Monitoring body, telling the BGP decoder whether the UPDATE carries path
/// identifiers.
///
/// BMP does not signal ADD-PATH per message; the answer comes from the OPEN messages in Peer Up.
/// [`crate::parser::bmp::BmpSession`] carries it.
pub fn parse_route_monitoring_with_add_path(
    data: &mut Bytes,
    asn_len: &AsnLength,
    peer_type: Option<&BmpPeerType>,
    add_path: bool,
) -> Result<RouteMonitoring, ParserBmpError> {
    // RFC 9069: Local RIB MUST use 4-byte ASN encoding
    if let Some(BmpPeerType::LocalRib) = peer_type {
        if *asn_len != AsnLength::Bits32 {
            warn!("RFC 9069 violation: Local RIB route monitoring MUST use 4-byte ASN encoding (parsing Route Monitoring)");
        }
    }

    let bgp_update = parse_bgp_message(data, add_path, asn_len)?;
    Ok(RouteMonitoring {
        bgp_message: bgp_update,
        tlvs: Vec::new(),
    })
}

/// Parse a version 4 Route Monitoring body: a TLV list whose mandatory BGP Message TLV holds the
/// UPDATE.
///
/// Never guesses: a version 4 Route Monitoring without that TLV is an error, because scanning the
/// remaining octets for something that looks like an UPDATE would invent data.
pub fn parse_route_monitoring_v4(
    data: &mut Bytes,
    asn_len: &AsnLength,
    peer_type: Option<&BmpPeerType>,
    add_path: bool,
) -> Result<RouteMonitoring, ParserBmpError> {
    if let Some(BmpPeerType::LocalRib) = peer_type {
        if *asn_len != AsnLength::Bits32 {
            warn!("RFC 9069 violation: Local RIB route monitoring MUST use 4-byte ASN encoding (parsing Route Monitoring)");
        }
    }

    let tlvs = parse_bmp_tlvs(data)?;
    let mut bgp_message = None;
    for tlv in &tlvs {
        if tlv.tlv_type != BMP_TLV_BGP_MESSAGE {
            continue;
        }
        if bgp_message.is_some() {
            return Err(ParserBmpError::CorruptedBmpMessage);
        }
        let mut value = tlv.value.clone();
        let parsed = parse_bgp_message(&mut value, add_path, asn_len)?;
        if !value.is_empty() {
            // The TLV's length is the frame of the enclosed message.
            return Err(ParserBmpError::CorruptedBmpMessage);
        }
        bgp_message = Some(parsed);
    }
    let Some(bgp_message) = bgp_message else {
        return Err(ParserBmpError::CorruptedBmpMessage);
    };
    Ok(RouteMonitoring { bgp_message, tlvs })
}

impl RouteMonitoring {
    /// Check if the BMP route-monitoring message is an End-of-RIB marker.
    pub fn is_end_of_rib(&self) -> bool {
        if let BgpMessage::Update(u) = &self.bgp_message {
            u.is_end_of_rib()
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_end_of_rib() {
        let msg = BgpUpdateMessage {
            withdrawn_prefixes: vec![],
            attributes: Attributes::default(),
            announced_prefixes: vec![],
        };
        assert!(msg.is_end_of_rib());

        let mon_msg = RouteMonitoring {
            bgp_message: BgpMessage::Update(msg),
            tlvs: Vec::new(),
        };
        assert!(mon_msg.is_end_of_rib());

        let mon_msg = RouteMonitoring {
            bgp_message: BgpMessage::KeepAlive,
            tlvs: Vec::new(),
        };
        assert!(!mon_msg.is_end_of_rib());
    }

    #[test]
    fn test_debug() {
        let msg = BgpUpdateMessage {
            withdrawn_prefixes: vec![],
            attributes: Attributes::default(),
            announced_prefixes: vec![],
        };
        let mon_msg = RouteMonitoring {
            bgp_message: BgpMessage::Update(msg),
            tlvs: Vec::new(),
        };
        #[cfg(feature = "parser")]
        let expected = "RouteMonitoring { bgp_message: Update(BgpUpdateMessage { withdrawn_prefixes: [], attributes: Attributes { inner: [], validation_warnings: [] }, announced_prefixes: [] }), tlvs: [] }";
        #[cfg(not(feature = "parser"))]
        let expected = "RouteMonitoring { bgp_message: Update(BgpUpdateMessage { withdrawn_prefixes: [], attributes: Attributes { inner: [] }, announced_prefixes: [] }), tlvs: [] }";

        assert_eq!(format!("{mon_msg:?}"), expected);
    }

    // Note: These tests verify that the parser handles LocalRib ASN validation correctly.
    // The actual warning messages are logged via the `log` crate and would appear
    // in production use. For testing purposes, we verify that parsing succeeds
    // and the code paths are exercised.

    #[test]
    fn test_local_rib_with_16bit_asn() {
        // This test verifies that LocalRib route monitoring with 16-bit ASN
        // is parsed successfully. In production, a warning would be logged.

        // Create a simple BGP UPDATE message (End-of-RIB)
        let bgp_update = BgpMessage::Update(BgpUpdateMessage {
            withdrawn_prefixes: vec![],
            attributes: Attributes::default(),
            announced_prefixes: vec![],
        });
        let bgp_bytes = bgp_update.encode(AsnLength::Bits16).unwrap();

        let mut data = bgp_bytes;
        let asn_len = AsnLength::Bits16; // RFC 9069 violation
        let peer_type = crate::parser::bmp::messages::BmpPeerType::LocalRib;

        let result = parse_route_monitoring(&mut data, &asn_len, Some(&peer_type));

        assert!(result.is_ok(), "Parsing should succeed");
        // In production, a warning would be logged about ASN encoding violation
    }

    #[test]
    fn test_local_rib_with_32bit_asn() {
        // This test verifies that LocalRib route monitoring with 32-bit ASN
        // is parsed successfully without warnings.

        // Create a simple BGP UPDATE message (End-of-RIB)
        let bgp_update = BgpMessage::Update(BgpUpdateMessage {
            withdrawn_prefixes: vec![],
            attributes: Attributes::default(),
            announced_prefixes: vec![],
        });
        let bgp_bytes = bgp_update.encode(AsnLength::Bits32).unwrap();

        let mut data = bgp_bytes;
        let asn_len = AsnLength::Bits32; // RFC 9069 compliant
        let peer_type = crate::parser::bmp::messages::BmpPeerType::LocalRib;

        let result = parse_route_monitoring(&mut data, &asn_len, Some(&peer_type));

        assert!(result.is_ok(), "Parsing should succeed");
        // No warning should be logged when using 32-bit ASN
    }

    #[test]
    fn test_non_local_rib_with_16bit_asn() {
        // This test verifies that non-LocalRib route monitoring doesn't trigger
        // LocalRib-specific ASN validation.

        // Create a simple BGP UPDATE message (End-of-RIB)
        let bgp_update = BgpMessage::Update(BgpUpdateMessage {
            withdrawn_prefixes: vec![],
            attributes: Attributes::default(),
            announced_prefixes: vec![],
        });
        let bgp_bytes = bgp_update.encode(AsnLength::Bits16).unwrap();

        let mut data = bgp_bytes;
        let asn_len = AsnLength::Bits16;
        let peer_type = crate::parser::bmp::messages::BmpPeerType::Global; // Not LocalRib

        let result = parse_route_monitoring(&mut data, &asn_len, Some(&peer_type));

        assert!(result.is_ok(), "Parsing should succeed");
        // No warnings should be logged for non-LocalRib peer types
    }
}
