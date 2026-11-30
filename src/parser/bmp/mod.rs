/*!
Provides parsing for BMP and OpenBMP binary-formatted messages.
*/
use crate::models::capabilities::{AddPathSendReceive, BgpCapabilityType};
use crate::models::{Afi, BgpMessage, CapabilityValue, ParamValue, Safi};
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

/// What a BMP reader has to remember between messages.
///
/// BMP has no per-message ADD-PATH flag: a Route Monitoring message carries the UPDATE exactly as
/// it crossed the wire, so whether its NLRI carry path identifiers is decided by the OPENs of the
/// session that peer belongs to. Feed every message through [`parse_bmp_msg_with_session`] and this
/// state follows along.
///
/// A session stores both directions. A Peer Up announces a session, not a direction, and the same
/// peer's Route Monitoring messages then carry `IS_ADJ_RIB_OUT` per message to say whether they hold
/// what the peer sent or what the monitored router sent; only the sender's `Send`/`SendReceive` entry
/// counts, and only where the receiver advertised `Receive`/`SendReceive` too (RFC 7911 §4).
///
/// The decoder takes one ADD-PATH switch per message, so a peer that negotiated it for some families
/// only decodes its other families as if they had path identifiers. Per-family decoding is a
/// follow-up; the switch is the documented behaviour of [`BmpSession::uses_add_path`].
#[derive(Debug, Default, Clone)]
pub struct BmpSession {
    /// Per peer: the families each direction may carry a path identifier for.
    peers: std::collections::HashMap<PeerKey, PeerAddPath>,
}

/// What identifies a monitored peer across messages: its type, distinguisher, address and ASN.
///
/// The peer type is part of it because a Loc-RIB peer (RFC 9069) can carry an all-zero
/// distinguisher, address and ASN, which would otherwise collide with another Loc-RIB peer.
///
/// The per-peer header's flags are deliberately not part of it. `IS_POST_POLICY`, `IS_FILTERED` and
/// `IS_ADJ_RIB_OUT` describe a message, not a peer, and RFC 7854 lets them differ between a Peer Up
/// and the messages that follow it, so keying on the whole header would miss the peer.
type PeerKey = (BmpPeerType, u64, std::net::IpAddr, u32, std::net::Ipv4Addr);

#[derive(Debug, Default, Clone)]
struct PeerAddPath {
    /// Families a message the peer sent may carry path identifiers for.
    inbound: Vec<(Afi, Safi)>,
    /// Families a message the monitored router sent may carry path identifiers for.
    outbound: Vec<(Afi, Safi)>,
}

impl BmpSession {
    /// A session that has not seen its Peer Up yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Families a message from this peer may carry path identifiers for.
    pub fn add_path_families(&self, header: &BmpPerPeerHeader) -> &[(Afi, Safi)] {
        let Some(peer) = self.peers.get(&peer_key(header)) else {
            return &[];
        };
        if is_adj_rib_out(header) {
            &peer.outbound
        } else {
            &peer.inbound
        }
    }

    /// Whether this message's NLRI may carry ADD-PATH identifiers.
    pub fn uses_add_path(&self, header: &BmpPerPeerHeader) -> bool {
        !self.add_path_families(header).is_empty()
    }

    /// Record the ADD-PATH families of the session a Peer Up announces.
    pub fn observe_peer_up(&mut self, header: &BmpPerPeerHeader, peer_up: &PeerUpNotification) {
        self.peers.insert(
            peer_key(header),
            PeerAddPath {
                inbound: negotiated_families(&peer_up.received_open, &peer_up.sent_open),
                outbound: negotiated_families(&peer_up.sent_open, &peer_up.received_open),
            },
        );
    }
}

/// Whether the message carries what the monitored router sent rather than what the peer sent.
fn is_adj_rib_out(header: &BmpPerPeerHeader) -> bool {
    match &header.peer_flags {
        PerPeerFlags::PeerFlags(flags) => flags.is_adj_rib_out(),
        // A Loc-RIB peer type has its own flag byte, which does not define this bit.
        PerPeerFlags::LocalRibPeerFlags(_) => false,
    }
}

/// The identity of a peer, without the fields that describe one message.
fn peer_key(header: &BmpPerPeerHeader) -> PeerKey {
    (
        header.peer_type,
        header.peer_distinguisher,
        header.peer_ip,
        u32::from(header.peer_asn),
        header.peer_bgp_id,
    )
}

/// Families for which `sender` says it can send several paths and `receiver` says it can take them.
///
/// RFC 7911 §4 only puts multiple paths on the wire when both directions advertised the family, so a
/// unilateral capability leaves the framing unchanged.
fn negotiated_families(sender: &BgpMessage, receiver: &BgpMessage) -> Vec<(Afi, Safi)> {
    let sender_families = add_path_families(
        sender,
        &[AddPathSendReceive::Send, AddPathSendReceive::SendReceive],
    );
    let receiver_families = add_path_families(
        receiver,
        &[AddPathSendReceive::Receive, AddPathSendReceive::SendReceive],
    );
    sender_families
        .into_iter()
        .filter(|family| receiver_families.contains(family))
        .collect()
}

/// Families a BGP OPEN advertises ADD-PATH for, in one of the given directions.
fn add_path_families(open: &BgpMessage, directions: &[AddPathSendReceive]) -> Vec<(Afi, Safi)> {
    let BgpMessage::Open(open) = open else {
        return Vec::new();
    };
    open.opt_params
        .iter()
        .filter_map(|param| match &param.param_value {
            ParamValue::Capacities(caps) => Some(caps),
            ParamValue::Raw(_) => None,
        })
        .flatten()
        .filter(|cap| cap.ty == BgpCapabilityType::ADD_PATH_CAPABILITY)
        .filter_map(|cap| match &cap.value {
            CapabilityValue::AddPath(add_path) => Some(&add_path.address_families),
            _ => None,
        })
        .flatten()
        .filter(|family| directions.contains(&family.send_receive))
        .map(|family| (family.afi, family.safi))
        .collect()
}

/// Parse a BMP message.
pub fn parse_bmp_msg(data: &mut Bytes) -> Result<BmpMessage, ParserBmpError> {
    parse_bmp_msg_inner(data, None)
}

/// Parse a BMP message while carrying the state a session needs to read it correctly.
///
/// BMP carries no per-message ADD-PATH flag: a Route Monitoring message holds the UPDATE exactly as
/// it crossed the wire, so whether its NLRI carry path identifiers is decided by what the OPEN
/// messages in Peer Up negotiated. [`BmpSession`] remembers that, and this entry point feeds it.
pub fn parse_bmp_msg_with_session(
    data: &mut Bytes,
    session: &mut BmpSession,
) -> Result<BmpMessage, ParserBmpError> {
    parse_bmp_msg_inner(data, Some(session))
}

fn parse_bmp_msg_inner(
    data: &mut Bytes,
    session: Option<&mut BmpSession>,
) -> Result<BmpMessage, ParserBmpError> {
    let common_header = parse_bmp_common_header(data)?;

    let msg_len = common_header.msg_len as usize;
    if msg_len < 6 {
        return Err(ParserBmpError::CorruptedBmpMessage);
    }
    let content_length = msg_len - 6;
    data.has_n_remaining(content_length)?;
    let mut content = data.split_to(content_length);

    // Version 4 lets every message type carry TLVs. Route Monitoring frames them itself (the UPDATE
    // sits inside the BGP Message TLV) and Statistics Report reads its counted stats and ignores the
    // rest of the body, so those two are served. Everything else is refused: Peer Down's
    // variable-length data field cannot be separated from a TLV block, and Peer Up, Initiation,
    // Termination and Route Mirroring hand their TLV values to string-typed version 3 structures that
    // assume UTF-8 text of a known type. Refusing beats folding TLVs into a field that misreads them.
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
            let add_path = session
                .as_ref()
                .is_some_and(|session| session.uses_add_path(&per_peer_header));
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
            if let Some(session) = session {
                session.observe_peer_up(&per_peer_header, &msg);
            }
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
    use crate::models::capabilities::{AddPathAddressFamily, AddPathCapability};
    use crate::models::{Asn, AsnLength, BgpOpenMessage, Capability, OptParam};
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

    /// A Peer Up where both sides advertise ADD-PATH for IPv4 unicast: the peer may send several
    /// paths, and the router says it can receive them.
    fn peer_up_with(sent: AddPathSendReceive, received: AddPathSendReceive) -> PeerUpNotification {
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
            sent_open: open(vec![add_path_capability(sent)]),
            received_open: open(vec![add_path_capability(received)]),
            tlvs: vec![],
        }
    }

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
        // block is walked by length. It teaches the session its ADD-PATH families.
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
        let mut session = BmpSession::new();
        let message = parse_bmp_msg_with_session(&mut wire, &mut session)
            .expect("a v4 peer up message parses");
        let BmpMessageBody::PeerUpNotification(peer_up) = message.message_body else {
            panic!("expected a peer up message");
        };
        assert!(
            peer_up.tlvs.is_empty(),
            "the version 4 TLV block is walked, not decoded into the version 3 string list"
        );
        let header = parsed_per_peer_header();
        assert!(
            session.uses_add_path(&header),
            "a v4 Peer Up must teach the session its ADD-PATH families, or the v4 Route \
             Monitoring messages that follow are decoded without them"
        );

        // A version 4 Route Monitoring after that Peer Up must use the learned families, or the two
        // path identifiers come out as fabricated prefixes.
        let update = add_path_update(&PATH_IDS);
        let mut body = per_peer_header();
        body.extend_from_slice(&BMP_TLV_BGP_MESSAGE.to_be_bytes());
        body.extend_from_slice(&(update.len() as u16).to_be_bytes());
        body.extend_from_slice(&update);
        let mut wire = Bytes::from(bmp_message_version(4, 0, body));
        let message = parse_bmp_msg_with_session(&mut wire, &mut session)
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
            "the version 4 decoder must take the session's ADD-PATH state"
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

    /// The peer header these tests use, parsed from the same octets the message carries.
    fn parsed_per_peer_header() -> BmpPerPeerHeader {
        let mut data = Bytes::from(per_peer_header());
        parse_per_peer_header(&mut data).expect("per-peer header")
    }

    /// Two path identifiers for one prefix must come out as two routes with distinct ids, and the
    /// session's own ADD-PATH state is what makes the difference: the bytes carry no flag.
    ///
    /// The path ids start with `0x01` on purpose. The BGP decoder has an ambiguity rule for blocks
    /// that start with `0x00` (issue #31), so only this shape shows what the session adds.
    const PATH_IDS: [u32; 2] = [0x0100_0000, 0x0100_0001];

    #[test]
    fn bmp_add_path() {
        let header = parsed_per_peer_header();
        let mut session = BmpSession::new();
        session.observe_peer_up(&header, &peer_up_with_add_path());
        assert_eq!(
            session.add_path_families(&header),
            &[(Afi::Ipv4, Safi::Unicast)],
            "the peer's OPEN is the source of the ADD-PATH decision"
        );

        // The header's flags describe one message, not the peer: a post-policy Route Monitoring
        // message for the same peer must still find its session.
        let mut post_policy = header;
        post_policy.peer_flags = PerPeerFlags::PeerFlags(PeerFlags::IS_POST_POLICY);
        assert!(
            session.uses_add_path(&post_policy),
            "message flags are not part of the peer's identity"
        );

        // Unilateral advertisement changes nothing: RFC 7911 only puts path identifiers on the wire
        // when the receiver advertised the family too.
        // Both sides must advertise: the peer says it can send, but the router never said it can
        // receive, so nothing changes on the wire.
        let mut unilateral = BmpSession::new();
        unilateral.observe_peer_up(
            &header,
            &peer_up_with(AddPathSendReceive::Send, AddPathSendReceive::Send),
        );
        assert!(
            !unilateral.uses_add_path(&header),
            "a send-only capability without the matching receive does not change the framing"
        );
        // And the negotiated case does change it.
        let mut negotiated = BmpSession::new();
        negotiated.observe_peer_up(
            &header,
            &peer_up_with(AddPathSendReceive::Receive, AddPathSendReceive::Send),
        );
        assert!(
            negotiated.uses_add_path(&header),
            "send plus receive for the same family puts path identifiers on the wire"
        );

        // A station multiplexes peers: another peer's message must not inherit this peer's state,
        // including a peer that differs only in its type or its BGP id.
        let mut other_type = header;
        other_type.peer_type = BmpPeerType::Local;
        assert!(
            !session.uses_add_path(&other_type),
            "the peer type is part of the identity"
        );
        let mut other_bgp_id = header;
        other_bgp_id.peer_bgp_id = "198.51.100.77".parse().unwrap();
        assert!(
            !session.uses_add_path(&other_bgp_id),
            "the peer BGP id is part of the identity"
        );

        let mut other = header;
        other.peer_ip = "198.51.100.9".parse().unwrap();
        assert!(
            !session.uses_add_path(&other),
            "ADD-PATH state is per peer, not per session"
        );

        // With IS_ADJ_RIB_OUT the message carries what the monitored router sent, so the router's
        // OPEN decides; this Peer Up advertises nothing, so the answer is empty.
        let mut adj_rib_out = header;
        adj_rib_out.peer_flags = PerPeerFlags::PeerFlags(PeerFlags::IS_ADJ_RIB_OUT);
        session.observe_peer_up(&adj_rib_out, &peer_up_with_add_path());
        assert!(
            !session.uses_add_path(&adj_rib_out),
            "an Adj-RIB-Out peer is framed by the router's own OPEN"
        );

        let mut body = per_peer_header();
        body.extend_from_slice(&add_path_update(&PATH_IDS));
        let mut wire = Bytes::from(bmp_message(0, body));
        let message = parse_bmp_msg_with_session(&mut wire, &mut session).expect("parse");
        let BmpMessageBody::RouteMonitoring(monitoring) = message.message_body else {
            panic!("expected a route monitoring message");
        };
        let bgp_message = monitoring.bgp_message;
        let BgpMessage::Update(update) = bgp_message else {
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

        // With Adj-RIB-Out the message holds what the router sent, so the router's OPEN decides: here
        // it advertises Send and the peer advertises Receive, which is a negotiated family.
        let mut outbound = BmpSession::new();
        outbound.observe_peer_up(
            &header,
            &peer_up_with(AddPathSendReceive::Send, AddPathSendReceive::Receive),
        );
        let mut adj_rib_out_header = header;
        adj_rib_out_header.peer_flags = PerPeerFlags::PeerFlags(PeerFlags::IS_ADJ_RIB_OUT);
        assert!(
            outbound.uses_add_path(&adj_rib_out_header),
            "an Adj-RIB-Out message is framed by the router's OPEN"
        );

        // Without the session state the same octets are read as if there were no path identifiers:
        // wrong data rather than an error, which is why the session has to be carried.
        let mut body = per_peer_header();
        body.extend_from_slice(&add_path_update(&PATH_IDS));
        let mut wire = Bytes::from(bmp_message(0, body));
        let message = parse_bmp_msg(&mut wire).expect("parse");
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
            "the stateless entry point cannot invent path identifiers"
        );
    }
}
