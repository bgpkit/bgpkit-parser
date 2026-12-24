/*!
Provides parsing for BMP and OpenBMP binary-formatted messages.
*/
use crate::parser::bmp::error::ParserBmpError;
use crate::parser::bmp::messages::*;
pub use crate::parser::bmp::openbmp::parse_openbmp_header;
use crate::utils::ReadUtils;
use bytes::Bytes;

pub mod error;
pub mod messages;
pub mod openbmp;

/// Parse OpenBMP `raw_bmp` message.
///
/// An OpenBMP `raw_bmp` message contains a [OpenBmpHeader][OpenBmpHeader] and a [BmpMessage].
///
/// [OpenBmpHeader]: crate::parser::bmp::openbmp::OpenBmpHeader
pub fn parse_openbmp_msg(mut data: Bytes) -> Result<BmpMessage, ParserBmpError> {
    let _header = parse_openbmp_header(&mut data)?;
    parse_bmp_msg(&mut data)
}

/// Parse a BMP message without ADD-PATH path identifiers in Route Monitoring NLRI.
pub fn parse_bmp_msg(data: &mut Bytes) -> Result<BmpMessage, ParserBmpError> {
    parse_bmp_msg_inner(data, false)
}

/// Parse a BMP message with an explicit ADD-PATH switch for Route Monitoring messages.
///
/// BMP carries no per-message ADD-PATH flag: a Route Monitoring message holds the UPDATE exactly as
/// it crossed the wire, so whether its NLRI carry path identifiers is decided by the OPEN messages
/// in Peer Up. Callers that track session negotiation pass `true` for those messages; the parser
/// does not keep per-peer session state. A caller on a multiplexed stream can read the common and
/// per-peer headers with `parse_bmp_common_header` / `parse_per_peer_header` first, then pass the
/// same bytes to this function with the peer's ADD-PATH decision.
pub fn parse_bmp_msg_with_add_path(
    data: &mut Bytes,
    add_path: bool,
) -> Result<BmpMessage, ParserBmpError> {
    parse_bmp_msg_inner(data, add_path)
}

fn parse_bmp_msg_inner(data: &mut Bytes, add_path: bool) -> Result<BmpMessage, ParserBmpError> {
    let common_header = parse_bmp_common_header(data)?;

    let msg_len = common_header.msg_len as usize;
    if msg_len < 6 {
        return Err(ParserBmpError::CorruptedBmpMessage);
    }
    let content_length = msg_len - 6;
    data.has_n_remaining(content_length)?;
    let mut content = data.split_to(content_length);

    // Version 4 lets every message type carry TLVs. Route Monitoring frames them itself (the UPDATE
    // sits inside the BGP Message TLV), Peer Up keeps its TLV block raw in raw_tlvs, and Statistics
    // Report reads its counted stats and ignores the rest of the body, so those three are served.
    // Everything else is refused: Peer Down's variable-length data field cannot be separated from a
    // TLV block, and Initiation, Termination and Route Mirroring hand their TLV values to string-typed
    // version 3 structures that assume UTF-8 text of a known type. Refusing beats folding TLVs into
    // a field that misreads them.
    if common_header.version >= 4
        && !matches!(
            common_header.msg_type,
            BmpMsgType::RouteMonitoring
                | BmpMsgType::PeerUpNotification
                | BmpMsgType::StatisticsReport
        )
    {
        return Err(ParserBmpError::UnsupportedMessageVersion {
            msg_type: u8::from(common_header.msg_type),
            version: common_header.version,
        });
    }

    match &common_header.msg_type {
        BmpMsgType::RouteMonitoring => {
            let per_peer_header = parse_per_peer_header(&mut content)?;
            let msg = if common_header.version >= 4 {
                parse_route_monitoring_v4(
                    &mut content,
                    &per_peer_header.asn_length(),
                    Some(&per_peer_header.peer_type),
                    add_path,
                )?
            } else {
                parse_route_monitoring_with_add_path(
                    &mut content,
                    &per_peer_header.asn_length(),
                    Some(&per_peer_header.peer_type),
                    add_path,
                )?
            };
            Ok(BmpMessage {
                common_header,
                per_peer_header: Some(per_peer_header),
                message_body: BmpMessageBody::RouteMonitoring(msg),
            })
        }
        BmpMsgType::RouteMirroringMessage => {
            let per_peer_header = parse_per_peer_header(&mut content)?;
            let msg = parse_route_mirroring(
                &mut content,
                &per_peer_header.asn_length(),
                Some(&per_peer_header.peer_type),
            )?;
            Ok(BmpMessage {
                common_header,
                per_peer_header: Some(per_peer_header),
                message_body: BmpMessageBody::RouteMirroring(msg),
            })
        }
        BmpMsgType::StatisticsReport => {
            let per_peer_header = parse_per_peer_header(&mut content)?;
            let msg = parse_stats_report(&mut content)?;
            Ok(BmpMessage {
                common_header,
                per_peer_header: Some(per_peer_header),
                message_body: BmpMessageBody::StatsReport(msg),
            })
        }
        BmpMsgType::PeerDownNotification => {
            let per_peer_header = parse_per_peer_header(&mut content)?;
            let msg = parse_peer_down_notification(&mut content)?;
            Ok(BmpMessage {
                common_header,
                per_peer_header: Some(per_peer_header),
                message_body: BmpMessageBody::PeerDownNotification(msg),
            })
        }
        BmpMsgType::PeerUpNotification => {
            let per_peer_header = parse_per_peer_header(&mut content)?;
            let msg = if common_header.version >= 4 {
                parse_peer_up_notification_v4(
                    &mut content,
                    &per_peer_header.afi(),
                    &per_peer_header.asn_length(),
                    Some(&per_peer_header.peer_type),
                )?
            } else {
                parse_peer_up_notification(
                    &mut content,
                    &per_peer_header.afi(),
                    &per_peer_header.asn_length(),
                    Some(&per_peer_header.peer_type),
                )?
            };
            Ok(BmpMessage {
                common_header,
                per_peer_header: Some(per_peer_header),
                message_body: BmpMessageBody::PeerUpNotification(msg),
            })
        }
        BmpMsgType::InitiationMessage => {
            let msg = parse_initiation_message(&mut content)?;
            Ok(BmpMessage {
                common_header,
                per_peer_header: None,
                message_body: BmpMessageBody::InitiationMessage(msg),
            })
        }
        BmpMsgType::TerminationMessage => {
            let msg = parse_termination_message(&mut content)?;
            Ok(BmpMessage {
                common_header,
                per_peer_header: None,
                message_body: BmpMessageBody::TerminationMessage(msg),
            })
        }
    }
}

#[cfg(test)]
#[allow(unused_variables)]
mod tests {
    use super::*;
    use crate::models::capabilities::{
        AddPathAddressFamily, AddPathCapability, AddPathSendReceive, BgpCapabilityType,
    };
    use crate::models::{
        Afi, Asn, AsnLength, BgpMessage, BgpOpenMessage, Capability, CapabilityValue, OptParam,
        ParamValue, Safi,
    };
    use crate::parser::bmp::openbmp::parse_openbmp_header;
    use std::net::Ipv4Addr;

    #[test]
    fn test_peer_down_notification() {
        let input = "4f424d500107006400000033800c6184b9c2000c602cbf4f072f3ae149d23486024bc3dadfc4000a69732d63632d626d7031c677060bdd020a9e92be000200de2e3180df3369000000000000000000000000000c726f7574652d76696577733500000001030000003302000000000000000000000000000000000000000000003fda060e00000da30000000061523c36000c0e1c0200000a";
        let decoded = hex::decode(input).unwrap();
        let mut data = Bytes::from(decoded);
        let _header = parse_openbmp_header(&mut data).unwrap();
        let _msg = parse_bmp_msg(&mut data).unwrap();
    }

    #[test]
    fn test_route_monitoring() {
        let input = "4f424d500107005c000000b0800c618881530002f643fef880938d19e9d632c815d1e95a87e1000a69732d61682d626d7031eb4de4e596b282c6a995b067df4abc8cc342f19200000000000000000000000000046c696e780000000103000000b00000c00000000000000000200107f800040000000000001aae000400001aae5474800e02dddf5d00000000ffffffffffffffffffffffffffffffff00800200000069400101005002001602050000192f00001aae0000232a000328eb00032caec008181aae42681aae44581aae464f1aae59d91aae866543000000900e002c00020120200107f800040000000000001aae0004fe8000000000000082711ffffe7f29f100302a0fca8000010a";
        let decoded = hex::decode(input).unwrap();
        let mut data = Bytes::from(decoded);
        let _header = parse_openbmp_header(&mut data).unwrap();
        let _msg = parse_bmp_msg(&mut data).unwrap();
    }

    #[test]
    fn parse_peer_up_notification() {}

    /// A Peer Up whose OPENs advertise ADD-PATH for IPv4 unicast.
    fn peer_up_with_add_path() -> PeerUpNotification {
        let open = |opt_params: Vec<OptParam>| {
            BgpMessage::Open(BgpOpenMessage {
                version: 4,
                asn: Asn::new_32bit(64496),
                hold_time: 180,
                bgp_identifier: Ipv4Addr::new(192, 0, 2, 1),
                extended_length: false,
                opt_params,
            })
        };
        PeerUpNotification {
            local_addr: Ipv4Addr::new(192, 0, 2, 1).into(),
            local_port: 179,
            remote_port: 50_000,
            sent_open: open(vec![add_path_capability(AddPathSendReceive::Receive)]),
            received_open: open(vec![add_path_capability(AddPathSendReceive::Send)]),
            tlvs: vec![],
            raw_tlvs: vec![],
        }
    }

    /// A 42-octet per-peer header for an IPv4 global-instance peer.
    fn per_peer_header() -> Vec<u8> {
        let mut header = Vec::new();
        header.push(0); // peer type: global instance
        header.push(0); // peer flags: IPv4 address, 2-octet AS field width does not apply here
        header.extend_from_slice(&0u64.to_be_bytes()); // distinguisher
        header.extend_from_slice(&[192, 0, 2, 1]); // peer address
        header.extend_from_slice(&[0u8; 12]);
        header.extend_from_slice(&64496u32.to_be_bytes()); // peer AS
        header.extend_from_slice(&[192, 0, 2, 2]); // peer BGP id
        header.extend_from_slice(&1_600_000_000u32.to_be_bytes()); // timestamp
        header.extend_from_slice(&0u32.to_be_bytes()); // microseconds
        header
    }

    /// A BMP common header of the given version around a message body.
    fn bmp_message_version(version: u8, msg_type: u8, body: Vec<u8>) -> Vec<u8> {
        let mut wire = vec![version];
        wire.extend_from_slice(&((6 + body.len()) as u32).to_be_bytes());
        wire.push(msg_type);
        wire.extend_from_slice(&body);
        wire
    }

    /// A BMP common header, version 3, around a message body.
    fn bmp_message(msg_type: u8, body: Vec<u8>) -> Vec<u8> {
        bmp_message_version(3, msg_type, body)
    }

    /// A minimal BGP UPDATE announcing one prefix.
    fn bgp_update_announcing(prefix: [u8; 3], len: u8) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&0u16.to_be_bytes()); // no withdrawn routes
        payload.extend_from_slice(&0u16.to_be_bytes()); // no path attributes
        payload.push(len);
        payload.extend_from_slice(&prefix);
        let mut message = vec![0xFFu8; 16];
        message.extend_from_slice(&((19 + payload.len()) as u16).to_be_bytes());
        message.push(2); // UPDATE
        message.extend_from_slice(&payload);
        message
    }

    /// Version 4 puts the UPDATE inside the BGP Message TLV and may carry other TLVs around it. A
    /// version 4 Route Monitoring without that TLV is an error rather than a scan for plausible
    /// bytes, and an unknown TLV is skipped by its declared length.
    #[test]
    fn bmp_v4() {
        let update = bgp_update_announcing([198, 51, 100], 24);

        let mut body = per_peer_header();
        body.extend_from_slice(&BMP_TLV_BGP_MESSAGE.to_be_bytes());
        body.extend_from_slice(&(update.len() as u16).to_be_bytes());
        body.extend_from_slice(&update);
        body.extend_from_slice(&999u16.to_be_bytes()); // unknown TLV type
        body.extend_from_slice(&3u16.to_be_bytes());
        body.extend_from_slice(&[0xDE, 0xAD, 0xBE]);
        let mut wire = Bytes::from(bmp_message_version(4, 0, body));

        let message = parse_bmp_msg(&mut wire).expect("a v4 route monitoring message parses");
        assert_eq!(message.common_header.version, 4);
        let BmpMessageBody::RouteMonitoring(monitoring) = message.message_body else {
            panic!("expected a route monitoring message");
        };
        let BgpMessage::Update(update_message) = monitoring.bgp_message else {
            panic!("expected an UPDATE");
        };
        assert_eq!(update_message.announced_prefixes.len(), 1);
        assert_eq!(
            update_message.announced_prefixes[0].prefix.to_string(),
            "198.51.100.0/24"
        );
        assert_eq!(monitoring.tlvs.len(), 2, "both TLVs are kept, raw");
        assert_eq!(monitoring.tlvs[1].tlv_type, 999);

        // Without the mandatory BGP Message TLV the message is an error, not a scan for something
        // that looks like an UPDATE.
        let mut body = per_peer_header();
        body.extend_from_slice(&999u16.to_be_bytes());
        body.extend_from_slice(&(update.len() as u16).to_be_bytes());
        body.extend_from_slice(&update);
        let mut wire = Bytes::from(bmp_message_version(4, 0, body));
        assert!(parse_bmp_msg(&mut wire).is_err());

        // A version 4 Peer Up is framed: the fields up to the two OPENs are unchanged, and the TLV
        // block is walked by length.
        let mut body = per_peer_header();
        body.extend_from_slice(&[192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]); // local address
        body.extend_from_slice(&179u16.to_be_bytes()); // local port
        body.extend_from_slice(&50_000u16.to_be_bytes()); // remote port
        let sent = peer_up_with_add_path()
            .sent_open
            .encode(AsnLength::Bits32)
            .unwrap();
        let received = peer_up_with_add_path()
            .received_open
            .encode(AsnLength::Bits32)
            .unwrap();
        body.extend_from_slice(&sent);
        body.extend_from_slice(&received);
        body.extend_from_slice(&999u16.to_be_bytes()); // an unknown v4 TLV after the OPENs
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x80, 0xFF]);
        let mut wire = Bytes::from(bmp_message_version(4, 3, body));
        let message = parse_bmp_msg(&mut wire).expect("a v4 peer up message parses");
        let BmpMessageBody::PeerUpNotification(peer_up) = message.message_body else {
            panic!("expected a peer up message");
        };
        assert!(
            peer_up.tlvs.is_empty(),
            "the version 4 TLV block is not decoded into the version 3 string list"
        );
        assert_eq!(
            peer_up.raw_tlvs.len(),
            1,
            "all version 4 Peer Up TLVs are kept raw"
        );
        assert_eq!(peer_up.raw_tlvs[0].tlv_type, 999);
        assert_eq!(peer_up.raw_tlvs[0].length, 2);
        assert_eq!(&peer_up.raw_tlvs[0].value[..], &[0x80, 0xFF]);

        // A version 4 Route Monitoring with ADD-PATH path identifiers needs an explicit add_path.
        let update = add_path_update(&PATH_IDS);
        let mut body = per_peer_header();
        body.extend_from_slice(&BMP_TLV_BGP_MESSAGE.to_be_bytes());
        body.extend_from_slice(&(update.len() as u16).to_be_bytes());
        body.extend_from_slice(&update);
        let mut wire = Bytes::from(bmp_message_version(4, 0, body));
        let message = parse_bmp_msg_with_add_path(&mut wire, true)
            .expect("a v4 route monitoring message parses");
        let BmpMessageBody::RouteMonitoring(monitoring) = message.message_body else {
            panic!("expected a route monitoring message");
        };
        let BgpMessage::Update(update_message) = monitoring.bgp_message else {
            panic!("expected an UPDATE");
        };
        let ids: Vec<u32> = update_message
            .announced_prefixes
            .iter()
            .filter_map(|prefix| prefix.path_id)
            .collect();
        assert_eq!(
            ids,
            PATH_IDS.to_vec(),
            "the version 4 decoder must honor the explicit add_path flag"
        );

        // Version 4 Initiation hands a TLV block to a string-typed version 3 structure, so it is
        // refused rather than read as text.
        let mut body = vec![0u8, 6]; // initiation TLV type 0, length 6
        body.extend_from_slice(&[0x80, 0xFF, 0x00, 0x01, 0x00, 0x02]);
        let mut wire = Bytes::from(bmp_message_version(4, 4, body));
        assert!(matches!(
            parse_bmp_msg(&mut wire),
            Err(ParserBmpError::UnsupportedMessageVersion { msg_type: 4, .. })
        ));

        // A version 4 Peer Down cannot be framed: its variable-length data field runs to the end of
        // the body, so a trailing TLV block would be indistinguishable from it.
        let mut body = per_peer_header();
        body.push(4); // peer down reason: remote system closed, no data
        let mut wire = Bytes::from(bmp_message_version(4, 2, body));
        assert!(matches!(
            parse_bmp_msg(&mut wire),
            Err(ParserBmpError::UnsupportedMessageVersion { msg_type: 2, .. })
        ));
    }

    /// A BGP UPDATE that announces 203.0.113.0/24 once per path identifier.
    fn add_path_update(path_ids: &[u32]) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&0u16.to_be_bytes()); // no withdrawn routes
        payload.extend_from_slice(&0u16.to_be_bytes()); // no path attributes
        for path_id in path_ids {
            payload.extend_from_slice(&path_id.to_be_bytes());
            payload.push(24);
            payload.extend_from_slice(&[203, 0, 113]);
        }
        let mut message = vec![0xFFu8; 16];
        message.extend_from_slice(&((19 + payload.len()) as u16).to_be_bytes());
        message.push(2); // UPDATE
        message.extend_from_slice(&payload);
        message
    }

    fn add_path_capability(direction: AddPathSendReceive) -> OptParam {
        OptParam {
            param_type: 2, // capability
            param_value: ParamValue::Capacities(vec![Capability {
                ty: BgpCapabilityType::ADD_PATH_CAPABILITY,
                value: CapabilityValue::AddPath(AddPathCapability {
                    address_families: vec![AddPathAddressFamily {
                        afi: Afi::Ipv4,
                        safi: Safi::Unicast,
                        send_receive: direction,
                    }],
                }),
            }]),
        }
    }

    /// Two path identifiers for one prefix come out as two routes with distinct ids when the
    /// caller passes add_path = true; without it the same bytes expose no path identifiers.
    ///
    /// The path ids start with `0x01` on purpose. The BGP decoder has an ambiguity rule for blocks
    /// that start with `0x00` (issue #31), so only this shape shows what add_path changes.
    const PATH_IDS: [u32; 2] = [0x0100_0000, 0x0100_0001];

    #[test]
    fn bmp_add_path() {
        let mut body = per_peer_header();
        body.extend_from_slice(&add_path_update(&PATH_IDS));
        let mut wire = Bytes::from(bmp_message(0, body));
        let message = parse_bmp_msg_with_add_path(&mut wire, true).expect("parse");
        let BmpMessageBody::RouteMonitoring(monitoring) = message.message_body else {
            panic!("expected a route monitoring message");
        };
        let BgpMessage::Update(update) = monitoring.bgp_message else {
            panic!("expected an UPDATE");
        };
        let ids: Vec<u32> = update
            .announced_prefixes
            .iter()
            .filter_map(|prefix| prefix.path_id)
            .collect();
        assert_eq!(
            ids,
            PATH_IDS.to_vec(),
            "path identifiers must survive as separate routes"
        );
        assert!(
            update
                .announced_prefixes
                .iter()
                .all(|prefix| prefix.prefix.to_string() == "203.0.113.0/24"),
            "both routes must keep the announced prefix, got {:?}",
            update.announced_prefixes
        );

        // Without add_path the same octets are read as if there were no path identifiers.
        let mut body = per_peer_header();
        body.extend_from_slice(&add_path_update(&PATH_IDS));
        let mut wire = Bytes::from(bmp_message(0, body));
        let message = parse_bmp_msg_with_add_path(&mut wire, false).expect("parse");
        let BmpMessageBody::RouteMonitoring(monitoring) = message.message_body else {
            panic!("expected a route monitoring message");
        };
        let BgpMessage::Update(update) = monitoring.bgp_message else {
            panic!("expected an UPDATE");
        };
        assert!(
            update
                .announced_prefixes
                .iter()
                .all(|prefix| prefix.path_id.is_none()),
            "the default entry point cannot invent path identifiers"
        );
    }
}
