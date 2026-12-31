use crate::error::{EncodingError, ParserError};
use crate::models::*;
use crate::parser::bgp::messages::parse_bgp_message_exact;
use crate::parser::{encode_asn, encode_ipaddr, ReadUtils};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::convert::TryFrom;
use std::net::{IpAddr, Ipv4Addr};

pub(crate) fn is_short_zebra_open(data: &Bytes, asn_len: &AsnLength) -> bool {
    if !matches!(asn_len, AsnLength::Bits16) {
        return false;
    }

    let asn_bytes = asn_len.bytes() * 2;
    data.len() >= asn_bytes + 19
        && data[asn_bytes..asn_bytes + 16] == [0xff; 16]
        && data[asn_bytes + 18] == BgpMessageType::OPEN as u8
}

pub(crate) fn uses_zebra_compat(sub_type: u16, data: &Bytes) -> bool {
    match Bgp4MpType::try_from(sub_type) {
        Ok(Bgp4MpType::StateChange) => data.len() == 8,
        Ok(
            Bgp4MpType::Message
            | Bgp4MpType::MessageLocal
            | Bgp4MpType::MessageAddpath
            | Bgp4MpType::MessageLocalAddpath,
        ) => is_short_zebra_open(data, &AsnLength::Bits16),
        _ => false,
    }
}

/// Parse MRT BGP4MP type
///
/// RFC: <https://www.rfc-editor.org/rfc/rfc6396#section-4.4>
///
pub fn parse_bgp4mp(sub_type: u16, input: Bytes) -> Result<Bgp4MpEnum, ParserError> {
    let bgp4mp_type: Bgp4MpType = Bgp4MpType::try_from(sub_type)?;
    let msg: Bgp4MpEnum = match bgp4mp_type {
        Bgp4MpType::StateChange => Bgp4MpEnum::StateChange(parse_bgp4mp_state_change(
            input,
            AsnLength::Bits16,
            &bgp4mp_type,
        )?),
        Bgp4MpType::StateChangeAs4 => Bgp4MpEnum::StateChange(parse_bgp4mp_state_change(
            input,
            AsnLength::Bits32,
            &bgp4mp_type,
        )?),
        Bgp4MpType::Message | Bgp4MpType::MessageLocal => Bgp4MpEnum::Message(
            parse_bgp4mp_message(input, false, AsnLength::Bits16, &bgp4mp_type)?,
        ),
        Bgp4MpType::MessageAs4 | Bgp4MpType::MessageAs4Local => Bgp4MpEnum::Message(
            parse_bgp4mp_message(input, false, AsnLength::Bits32, &bgp4mp_type)?,
        ),
        Bgp4MpType::MessageAddpath | Bgp4MpType::MessageLocalAddpath => Bgp4MpEnum::Message(
            parse_bgp4mp_message(input, true, AsnLength::Bits16, &bgp4mp_type)?,
        ),
        Bgp4MpType::MessageAs4Addpath | Bgp4MpType::MessageLocalAs4Addpath => Bgp4MpEnum::Message(
            parse_bgp4mp_message(input, true, AsnLength::Bits32, &bgp4mp_type)?,
        ),
    };

    Ok(msg)
}

/// Return the embedded BGP message length in a BGP4MP message body.
///
/// The BGP4MP envelope is defined by RFC 6396 Section 4.4.2 for 16-bit ASNs
/// and Section 4.4.3 for AS4 variants:
/// <https://www.rfc-editor.org/rfc/rfc6396#section-4.4.2>
/// <https://www.rfc-editor.org/rfc/rfc6396#section-4.4.3>
///
/// RFC 8050 Section 3 defines the ADDPATH BGP4MP subtypes that reuse the same
/// envelope before the encapsulated BGP message:
/// <https://www.rfc-editor.org/rfc/rfc8050#section-3>
///
/// `total_size` is the MRT message body length. Subtracting the peer/local ASNs,
/// interface index, AFI, and peer/local IP addresses leaves the encapsulated BGP
/// message length.
/*
4.4.2.  BGP4MP_MESSAGE Subtype:
   0                   1                   2                   3
   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |         Peer AS Number        |        Local AS Number        |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |        Interface Index        |        Address Family         |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                      Peer IP Address (variable)               |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                      Local IP Address (variable)              |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                    BGP Message... (variable)
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

4.4.3.  BGP4MP_MESSAGE_AS4 Subtype
  0                   1                   2                   3
   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                         Peer AS Number                        |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                         Local AS Number                       |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |        Interface Index        |        Address Family         |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                      Peer IP Address (variable)               |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                      Local IP Address (variable)              |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                    BGP Message... (variable)
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
*/
pub(crate) fn validate_bgp4mp_afi(afi: &Afi) -> Result<(), ParserError> {
    match afi {
        Afi::Ipv4 | Afi::Ipv6 => Ok(()),
        Afi::LinkState => Err(ParserError::ParseError(
            "Link-State AFI is invalid in a BGP4MP envelope".to_string(),
        )),
        Afi::L2vpn => Err(ParserError::ParseError(
            "L2VPN AFI is invalid in a BGP4MP envelope".to_string(),
        )),
    }
}

pub(crate) fn bgp4mp_message_payload_len(
    afi: &Afi,
    asn_len: &AsnLength,
    total_size: usize,
) -> Result<usize, ParserError> {
    validate_bgp4mp_afi(afi)?;
    let ip_size = if matches!(afi, Afi::Ipv4) {
        4 * 2
    } else {
        16 * 2
    };
    let asn_size = match asn_len {
        AsnLength::Bits16 => 2 * 2,
        AsnLength::Bits32 => 2 * 4,
    };
    // Saturating: on a truncated/inconsistent record the caller compares the
    // result against `data.remaining()` and rejects the mismatch, so a
    // saturated 0 simply fails that check instead of underflowing.
    Ok(total_size
        .saturating_sub(asn_size)
        .saturating_sub(2)
        .saturating_sub(2)
        .saturating_sub(ip_size))
}
/*
   0                   1                   2                   3
   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |         Peer AS Number        |        Local AS Number        |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |        Interface Index        |        Address Family         |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                      Peer IP Address (variable)               |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                      Local IP Address (variable)              |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                    BGP Message... (variable)
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
*/
pub fn parse_bgp4mp_message(
    mut data: Bytes,
    add_path: bool,
    asn_len: AsnLength,
    msg_type: &Bgp4MpType,
) -> Result<Bgp4MpMessage, ParserError> {
    let total_size = data.len();
    let is_short_zebra_open = is_short_zebra_open(&data, &asn_len);

    let peer_asn: Asn = data.read_asn(asn_len)?;
    let local_asn: Asn = data.read_asn(asn_len)?;

    // Old Zebra versions omitted the interface index, AFI, and peer/local IP
    // addresses from some BGP OPEN records. The BGP marker therefore follows
    // the two 16-bit ASNs immediately. Limit this compatibility path to that
    // exact signature so other malformed envelopes still fail normally.
    if is_short_zebra_open {
        let bgp_message = parse_bgp_message_exact(&mut data, add_path, &asn_len)?;
        return Ok(Bgp4MpMessage {
            msg_type: *msg_type,
            peer_asn,
            local_asn,
            interface_index: 0,
            peer_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            local_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            bgp_message,
        });
    }

    let interface_index: u16 = data.read_u16()?;
    let afi: Afi = data.read_afi()?;
    let should_read = bgp4mp_message_payload_len(&afi, &asn_len, total_size)?;
    let peer_ip = data.read_address(&afi)?;
    let local_ip = data.read_address(&afi)?;

    if should_read != data.remaining() {
        return Err(ParserError::TruncatedMsg(format!(
            "truncated bgp4mp message: should read {} bytes, have {} bytes available",
            should_read,
            data.remaining()
        )));
    }
    let bgp_message: BgpMessage = parse_bgp_message_exact(&mut data, add_path, &asn_len)?;

    Ok(Bgp4MpMessage {
        msg_type: *msg_type,
        peer_asn,
        local_asn,
        interface_index,
        peer_ip,
        local_ip,
        bgp_message,
    })
}

/// The ADD-PATH identifier shape of the routes carried by an UPDATE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathIdPresence {
    /// The update carries no routes in any family.
    NoRoutes,
    /// Routes are present and none carries an ADD-PATH identifier.
    None,
    /// Routes are present and only some carry an ADD-PATH identifier.
    Mixed,
    /// Routes are present and every one carries an ADD-PATH identifier.
    All,
}

/// Classify the ADD-PATH identifier presence across every route in an UPDATE.
fn path_id_presence(message: &BgpMessage) -> PathIdPresence {
    let BgpMessage::Update(update) = message else {
        return PathIdPresence::NoRoutes;
    };
    let mut total = 0usize;
    let mut with_path_id = 0usize;

    for prefix in update
        .announced_prefixes
        .iter()
        .chain(update.withdrawn_prefixes.iter())
    {
        total += 1;
        with_path_id += usize::from(prefix.path_id.is_some());
    }

    for attribute in update.attributes.iter() {
        let (AttributeValue::MpReachNlri(nlri) | AttributeValue::MpUnreachNlri(nlri)) = attribute
        else {
            continue;
        };
        for prefix in &nlri.prefixes {
            total += 1;
            with_path_id += usize::from(prefix.path_id.is_some());
        }
        for prefix in nlri.labeled_prefixes.iter().flatten() {
            total += 1;
            with_path_id += usize::from(prefix.path_id.is_some());
        }
        for route in nlri.evpn_nlris.iter().flatten() {
            total += 1;
            with_path_id += usize::from(route.path_id.is_some());
        }
        for route in nlri.ct_nlris.iter().flatten() {
            total += 1;
            with_path_id += usize::from(route.path_id.is_some());
        }
        // BGP-LS routes have no path identifier in this model, so they count as
        // routes without one instead of being invisible to the subtype check;
        // BGP-LS ADD-PATH is not encoded at all. FlowSpec rules carry the
        // optional RFC 7911 path identifier on the rule itself.
        total += nlri.link_state_nlris.as_ref().map_or(0, Vec::len);
        if let Some(rules) = &nlri.flowspec_nlris {
            total += rules.len();
            with_path_id += rules.iter().filter(|rule| rule.path_id.is_some()).count();
        }
    }

    if total == 0 {
        PathIdPresence::NoRoutes
    } else if with_path_id == 0 {
        PathIdPresence::None
    } else if with_path_id == total {
        PathIdPresence::All
    } else {
        PathIdPresence::Mixed
    }
}

/// Whether every route in this message carries an ADD-PATH identifier.
///
/// A BGP4MP subtype applies to the whole BGP message, so only an update whose
/// routes all carry identifiers can be encoded under an ADD-PATH subtype;
/// [`check_add_path_consistency`] rejects a mixed update under either subtype.
pub(crate) fn carries_path_ids(message: &BgpMessage) -> bool {
    path_id_presence(message) == PathIdPresence::All
}

/// ADD-PATH is a property of the record subtype (RFC 8050), not of the message,
/// so the payload and the subtype have to agree: encoding route identifiers
/// under `MessageAs4` publishes bytes a reader decodes as NLRI.
fn check_add_path_consistency(
    msg_type: Bgp4MpType,
    message: &BgpMessage,
) -> Result<(), EncodingError> {
    let presence = path_id_presence(message);
    if presence == PathIdPresence::NoRoutes {
        return Ok(());
    }

    let add_path_subtype = matches!(
        msg_type,
        Bgp4MpType::MessageAddpath
            | Bgp4MpType::MessageAs4Addpath
            | Bgp4MpType::MessageLocalAddpath
            | Bgp4MpType::MessageLocalAs4Addpath
    );

    match (add_path_subtype, presence) {
        (true, PathIdPresence::All) | (false, PathIdPresence::None) => Ok(()),
        (_, PathIdPresence::Mixed) => Err(EncodingError::unencodable(
            "BGP4MP message",
            format!(
                "subtype {msg_type:?} cannot encode an update mixing routes with and without ADD-PATH identifiers"
            ),
        )),
        (true, _) => Err(EncodingError::unencodable(
            "BGP4MP message",
            format!(
                "subtype {msg_type:?} is ADD-PATH but the update carries routes without ADD-PATH identifiers"
            ),
        )),
        (false, _) => Err(EncodingError::unencodable(
            "BGP4MP message",
            format!(
                "subtype {msg_type:?} does not match the ADD-PATH identifiers present in the update"
            ),
        )),
    }
}

impl Bgp4MpMessage {
    pub fn encode(&self, asn_len: AsnLength) -> Result<Bytes, EncodingError> {
        check_add_path_consistency(self.msg_type, &self.bgp_message)?;
        if address_family(&self.peer_ip) != address_family(&self.local_ip) {
            return Err(EncodingError::unencodable(
                "BGP4MP message",
                "peer_ip and local_ip must have the same address family",
            ));
        }
        let mut bytes = BytesMut::new();
        bytes.extend(encode_asn(&self.peer_asn, &asn_len));
        bytes.extend(encode_asn(&self.local_asn, &asn_len));
        bytes.put_u16(self.interface_index);
        bytes.put_u16(address_family(&self.peer_ip));
        bytes.extend(encode_ipaddr(&self.peer_ip));
        bytes.extend(encode_ipaddr(&self.local_ip));
        bytes.put_slice(&self.bgp_message.encode(asn_len)?);
        Ok(bytes.freeze())
    }
}

/*
   0                   1                   2                   3
   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |         Peer AS Number        |        Local AS Number        |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |        Interface Index        |        Address Family         |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                      Peer IP Address (variable)               |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                      Local IP Address (variable)              |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |            Old State          |          New State            |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

   0                   1                   2                   3
   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                         Peer AS Number                        |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                         Local AS Number                       |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |        Interface Index        |        Address Family         |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                      Peer IP Address (variable)               |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                      Local IP Address (variable)              |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |            Old State          |          New State            |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
*/
pub fn parse_bgp4mp_state_change(
    mut input: Bytes,
    asn_len: AsnLength,
    msg_type: &Bgp4MpType,
) -> Result<Bgp4MpStateChange, ParserError> {
    let is_short_zebra_state_change = matches!(asn_len, AsnLength::Bits16) && input.len() == 8;
    let peer_asn: Asn = input.read_asn(asn_len)?;
    let local_asn: Asn = input.read_asn(asn_len)?;

    // Work around a historical Zebra corruption where an 8-byte state-change
    // record contains only the two ASNs and the old/new FSM states.
    if is_short_zebra_state_change {
        let old_state = BgpState::try_from(input.read_u16()?)?;
        let new_state = BgpState::try_from(input.read_u16()?)?;
        return Ok(Bgp4MpStateChange {
            msg_type: *msg_type,
            peer_asn,
            local_asn,
            interface_index: 0,
            peer_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            local_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            old_state,
            new_state,
        });
    }

    let interface_index: u16 = input.read_u16()?;
    let address_family: Afi = input.read_afi()?;
    validate_bgp4mp_afi(&address_family)?;
    let peer_ip = input.read_address(&address_family)?;
    let local_addr = input.read_address(&address_family)?;
    let old_state = BgpState::try_from(input.read_u16()?)?;
    let new_state = BgpState::try_from(input.read_u16()?)?;
    Ok(Bgp4MpStateChange {
        msg_type: *msg_type,
        peer_asn,
        local_asn,
        interface_index,
        peer_ip,
        local_addr,
        old_state,
        new_state,
    })
}

impl Bgp4MpStateChange {
    pub fn encode(&self, asn_len: AsnLength) -> Bytes {
        let mut bytes = BytesMut::new();
        bytes.extend(encode_asn(&self.peer_asn, &asn_len));
        bytes.extend(encode_asn(&self.local_asn, &asn_len));
        bytes.put_u16(self.interface_index);
        bytes.put_u16(address_family(&self.peer_ip));
        bytes.extend(encode_ipaddr(&self.peer_ip));
        bytes.extend(encode_ipaddr(&self.local_addr));
        bytes.put_u16(self.old_state as u16);
        bytes.put_u16(self.new_state as u16);
        bytes.freeze()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn add_path_update() -> BgpUpdateMessage {
        let route = EvpnNlri {
            path_id: Some(7),
            route_type: EvpnRouteType::MacIpAdvertisement,
            route_distinguisher: RouteDistinguisher([0, 1, 10, 10, 0, 11, 0, 2]),
            payload: EvpnRoutePayload::MacIpAdvertisement(MacIpAdvertisement {
                esi: [0; 10],
                ethernet_tag_id: 0,
                mac: [0xaa, 0xc1, 0xab, 0x73, 0x01, 0x4d],
                ip: None,
                raw_label: 100,
                raw_label2: None,
            }),
        };
        BgpUpdateMessage {
            withdrawn_prefixes: vec![],
            attributes: Attributes::from_iter(vec![AttributeValue::MpReachNlri(
                Nlri::new_evpn_reachable(
                    Some(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 11))),
                    vec![route],
                ),
            )]),
            announced_prefixes: vec![],
        }
    }

    fn message(msg_type: Bgp4MpType, update: BgpUpdateMessage) -> Bgp4MpMessage {
        Bgp4MpMessage {
            msg_type,
            peer_asn: Asn::new_32bit(65000),
            local_asn: Asn::new_32bit(65000),
            interface_index: 0,
            peer_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 11)),
            local_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 254)),
            bgp_message: BgpMessage::Update(update),
        }
    }

    #[test]
    fn test_add_path_payload_requires_an_add_path_subtype() {
        let update = add_path_update();
        assert!(carries_path_ids(&BgpMessage::Update(update.clone())));

        // MessageAs4 says nothing about ADD-PATH, so the identifiers would be
        // read back as NLRI.
        let err = message(Bgp4MpType::MessageAs4, update.clone())
            .encode(AsnLength::Bits32)
            .expect_err("a plain subtype cannot carry ADD-PATH identifiers");
        assert!(format!("{err:?}").contains("ADD-PATH"), "{err:?}");

        message(Bgp4MpType::MessageAs4Addpath, update)
            .encode(AsnLength::Bits32)
            .expect("the ADD-PATH subtype accepts them");
    }

    #[test]
    fn test_plain_payload_requires_a_plain_subtype() {
        let route = EvpnNlri {
            path_id: None,
            route_type: EvpnRouteType::MacIpAdvertisement,
            route_distinguisher: RouteDistinguisher([0, 1, 10, 10, 0, 11, 0, 2]),
            payload: EvpnRoutePayload::MacIpAdvertisement(MacIpAdvertisement {
                esi: [0; 10],
                ethernet_tag_id: 0,
                mac: [0xaa, 0xc1, 0xab, 0x73, 0x01, 0x4d],
                ip: None,
                raw_label: 100,
                raw_label2: None,
            }),
        };
        let update = BgpUpdateMessage {
            withdrawn_prefixes: vec![],
            attributes: Attributes::from_iter(vec![AttributeValue::MpReachNlri(
                Nlri::new_evpn_reachable(
                    Some(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 11))),
                    vec![route],
                ),
            )]),
            announced_prefixes: vec![],
        };

        let err = message(Bgp4MpType::MessageAs4Addpath, update.clone())
            .encode(AsnLength::Bits32)
            .expect_err("an ADD-PATH subtype needs identifiers");
        assert!(format!("{err:?}").contains("ADD-PATH"), "{err:?}");

        message(Bgp4MpType::MessageAs4, update)
            .encode(AsnLength::Bits32)
            .expect("a plain subtype accepts a plain payload");
    }

    #[test]
    fn test_mixed_path_id_update_is_rejected_under_both_subtypes() {
        let update = BgpUpdateMessage {
            withdrawn_prefixes: vec![],
            attributes: Attributes::default(),
            announced_prefixes: vec![
                NetworkPrefix::new("10.0.0.0/24".parse().unwrap(), Some(7)),
                NetworkPrefix::new("10.1.0.0/24".parse().unwrap(), None),
            ],
        };
        assert!(!carries_path_ids(&BgpMessage::Update(update.clone())));

        for msg_type in [Bgp4MpType::MessageAs4, Bgp4MpType::MessageAs4Addpath] {
            let err = message(msg_type, update.clone())
                .encode(AsnLength::Bits32)
                .expect_err("a mixed ADD-PATH update cannot be encoded under one subtype");
            assert!(
                format!("{err:?}").contains("mixing"),
                "{msg_type:?}: {err:?}"
            );
        }
    }

    fn link_state_update() -> BgpUpdateMessage {
        use crate::models::{LinkStateNlri, NodeDescriptor, ProtocolId};

        let node_desc = NodeDescriptor {
            autonomous_system: Some(65001),
            igp_router_id: Some(vec![192, 0, 2, 1]),
            ..Default::default()
        };
        let ls_nlri = LinkStateNlri::new_node_nlri(ProtocolId::Ospfv2, 123456, node_desc);
        BgpUpdateMessage {
            withdrawn_prefixes: vec![],
            attributes: Attributes::from_iter(vec![AttributeValue::MpReachNlri(
                Nlri::new_link_state_reachable(
                    Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
                    Safi::LinkState,
                    vec![ls_nlri],
                ),
            )]),
            announced_prefixes: vec![],
        }
    }

    fn flowspec_update() -> BgpUpdateMessage {
        use crate::models::{FlowSpecComponent, FlowSpecNlri};

        let component = FlowSpecComponent::DestinationPrefix("192.0.2.0/24".parse().unwrap());
        BgpUpdateMessage {
            withdrawn_prefixes: vec![],
            attributes: Attributes::from_iter(vec![AttributeValue::MpReachNlri(
                Nlri::new_flowspec_reachable(
                    Afi::Ipv4,
                    Safi::FlowSpec,
                    Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
                    vec![FlowSpecNlri::new(vec![component])],
                ),
            )]),
            announced_prefixes: vec![],
        }
    }

    #[test]
    fn test_add_path_subtype_rejects_routes_without_path_id_fields() {
        for update in [link_state_update(), flowspec_update()] {
            assert!(!carries_path_ids(&BgpMessage::Update(update.clone())));
            let err = message(Bgp4MpType::MessageAs4Addpath, update.clone())
                .encode(AsnLength::Bits32)
                .expect_err("a route without a path identifier cannot use an ADD-PATH subtype");
            assert!(format!("{err:?}").contains("ADD-PATH"), "{err:?}");
            message(Bgp4MpType::MessageAs4, update)
                .encode(AsnLength::Bits32)
                .expect("a plain subtype encodes routes without path identifiers");
        }

        let mut mixed = link_state_update();
        mixed.announced_prefixes.push(NetworkPrefix::new(
            "203.0.113.0/24".parse().unwrap(),
            Some(7),
        ));
        assert!(!carries_path_ids(&BgpMessage::Update(mixed.clone())));
        for msg_type in [Bgp4MpType::MessageAs4, Bgp4MpType::MessageAs4Addpath] {
            let err = message(msg_type, mixed.clone())
                .encode(AsnLength::Bits32)
                .expect_err("BGP-LS cannot be mixed with routes that carry path identifiers");
            assert!(
                format!("{err:?}").contains("mixing"),
                "{msg_type:?}: {err:?}"
            );
        }
    }

    use std::net::IpAddr;
    use std::str::FromStr;

    #[test]
    fn test_bgp4mp_message_encode_uses_subtype_asn_width() {
        let message = Bgp4MpMessage {
            msg_type: Bgp4MpType::Message,
            peer_asn: Asn::new_32bit(65000),
            local_asn: Asn::new_32bit(65001),
            interface_index: 1,
            peer_ip: IpAddr::from_str("10.0.0.1").unwrap(),
            local_ip: IpAddr::from_str("10.0.0.2").unwrap(),
            bgp_message: BgpMessage::KeepAlive,
        };

        let encoded = message.encode(AsnLength::Bits16).unwrap();
        let parsed = parse_bgp4mp(Bgp4MpType::Message as u16, encoded).unwrap();

        match parsed {
            Bgp4MpEnum::Message(parsed) => {
                assert_eq!(parsed.peer_asn, Asn::new_16bit(65000));
                assert_eq!(parsed.local_asn, Asn::new_16bit(65001));
                assert_eq!(parsed.interface_index, 1);
                assert_eq!(parsed.peer_ip, message.peer_ip);
                assert_eq!(parsed.local_ip, message.local_ip);
                assert_eq!(parsed.bgp_message, BgpMessage::KeepAlive);
            }
            other => panic!("unexpected BGP4MP message: {other:?}"),
        }
    }

    #[test]
    fn test_bgp4mp_message_rejects_link_state_envelope_afi() {
        let mut data = BytesMut::new();
        data.put_u16(65000);
        data.put_u16(65001);
        data.put_u16(0);
        data.put_u16(Afi::LinkState as u16);
        data.put_slice(&BgpMessage::KeepAlive.encode(AsnLength::Bits16).unwrap());

        let error = match parse_bgp4mp(Bgp4MpType::Message as u16, data.freeze()) {
            Err(error) => error,
            Ok(message) => panic!("unexpectedly parsed BGP4MP message: {message:?}"),
        };
        assert!(matches!(
            error,
            ParserError::ParseError(message)
                if message == "Link-State AFI is invalid in a BGP4MP envelope"
        ));
    }

    #[test]
    fn test_bgp4mp_state_change_rejects_link_state_envelope_afi() {
        let mut data = BytesMut::new();
        data.put_u16(65000);
        data.put_u16(65001);
        data.put_u16(0);
        data.put_u16(Afi::LinkState as u16);
        data.put_u16(BgpState::Idle as u16);
        data.put_u16(BgpState::Connect as u16);

        let error = match parse_bgp4mp(Bgp4MpType::StateChange as u16, data.freeze()) {
            Err(error) => error,
            Ok(message) => panic!("unexpectedly parsed BGP4MP state change: {message:?}"),
        };
        assert!(matches!(
            error,
            ParserError::ParseError(message)
                if message == "Link-State AFI is invalid in a BGP4MP envelope"
        ));
    }

    #[test]
    fn test_bgp4mp_encode_rejects_mixed_ip_families() {
        let msg = Bgp4MpMessage {
            msg_type: Bgp4MpType::MessageAs4,
            peer_asn: Asn::new_32bit(64512),
            local_asn: Asn::new_32bit(64513),
            interface_index: 0,
            peer_ip: "192.0.2.1".parse().unwrap(),
            local_ip: "2001:db8::1".parse().unwrap(),
            bgp_message: BgpMessage::Update(BgpUpdateMessage::default()),
        };
        assert!(matches!(
            msg.encode(AsnLength::Bits32),
            Err(EncodingError::Unencodable { .. })
        ));
    }
}
