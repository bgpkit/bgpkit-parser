use std::net::IpAddr;
use std::str::FromStr;

use crate::error::EncodingError;
use crate::models::{
    Asn, Bgp4MpEnum, Bgp4MpMessage, Bgp4MpType, BgpMessage, BgpUpdateMessage, CommonHeader,
    EntryType, MrtMessage,
};
use crate::utils::convert_timestamp;
use crate::BgpElem;
use bytes::{Bytes, BytesMut};

/// Encodes [`BgpElem`] values into BGP4MP_ET MRT records.
///
/// BGP4MP records carry local ASN and local IP fields that an element does not.
/// Without explicit values the encoder writes placeholders: local ASN 0 and the
/// unspecified address of the element's address family (`0.0.0.0` or `::`). Set
/// [`MrtUpdatesEncoder::with_local_asn`] and [`MrtUpdatesEncoder::with_local_ip`]
/// when the real session metadata is known.
#[derive(Debug, Default)]
pub struct MrtUpdatesEncoder {
    cached_elems: Vec<BgpElem>,
    local_asn: Option<Asn>,
    local_ip: Option<IpAddr>,
}

impl MrtUpdatesEncoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the local ASN written into BGP4MP records (default: AS 0 placeholder).
    pub fn with_local_asn(mut self, local_asn: Asn) -> Self {
        self.local_asn = Some(local_asn);
        self
    }

    /// Set the local IP written into BGP4MP records (default: unspecified address).
    ///
    /// BGP4MP writes one address family per record, so every element exported by
    /// this encoder must have a peer IP in the same address family as `local_ip`.
    pub fn with_local_ip(mut self, local_ip: IpAddr) -> Self {
        self.local_ip = Some(local_ip);
        self
    }

    pub fn reset(&mut self) {
        self.cached_elems.clear();
    }

    pub fn process_elem(&mut self, elem: &BgpElem) {
        self.cached_elems.push(elem.clone());
    }

    pub fn export_bytes(&mut self) -> Result<Bytes, EncodingError> {
        let mut bytes = BytesMut::new();

        for elem in &self.cached_elems {
            let msg = BgpUpdateMessage::from(elem);
            let peer_asn = Asn::new_32bit(elem.peer_asn.to_u32());
            let local_asn = self.local_asn.unwrap_or_else(|| Asn::new_32bit(0));
            let local_ip = self.local_ip.unwrap_or_else(|| match elem.peer_ip {
                IpAddr::V4(_) => IpAddr::from_str("0.0.0.0").unwrap(),
                IpAddr::V6(_) => IpAddr::from_str("::").unwrap(),
            });
            // An element's path identifier is part of the route identity, and
            // the BGP4MP subtype must agree with the NLRI encoding. Without
            // this, an ADD-PATH element fails the consistency check instead of
            // exporting.
            let msg_type = match elem.prefix.path_id {
                Some(_) => Bgp4MpType::MessageAs4Addpath,
                None => Bgp4MpType::MessageAs4,
            };

            let bgp4mp_msg = Bgp4MpMessage {
                msg_type,
                peer_asn,
                local_asn,
                interface_index: 0,
                peer_ip: elem.peer_ip,
                local_ip,
                bgp_message: BgpMessage::Update(msg),
            };

            let mrt_message = MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(bgp4mp_msg));

            let (seconds, microseconds) = convert_timestamp(elem.timestamp);

            let subtype = msg_type as u16;
            let data_bytes = mrt_message.encode(subtype)?;
            let header_bytes = CommonHeader {
                timestamp: seconds,
                microsecond_timestamp: Some(microseconds),
                entry_type: EntryType::BGP4MP_ET,
                entry_subtype: subtype,
                length: data_bytes.len() as u32,
            }
            .encode();
            bytes.extend(header_bytes);
            bytes.extend(data_bytes);
        }

        self.reset();

        Ok(bytes.freeze())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::NetworkPrefix;
    use crate::parse_mrt_record;
    use bytes::Buf;
    use std::io::Cursor;

    #[test]
    fn test_explicit_local_authority() {
        use crate::models::{AsPath, Origin};

        let elem = BgpElem {
            peer_ip: "192.0.2.1".parse().unwrap(),
            peer_asn: Asn::from(65000),
            prefix: NetworkPrefix::from_str("192.0.2.0/24").unwrap(),
            next_hop: Some("192.0.2.2".parse().unwrap()),
            as_path: Some(AsPath::from_sequence([65000u32])),
            origin: Some(Origin::IGP),
            ..Default::default()
        };
        let mut encoder = MrtUpdatesEncoder::new()
            .with_local_asn(Asn::new_32bit(64512))
            .with_local_ip("192.0.2.9".parse().unwrap());
        encoder.process_elem(&elem);
        let bytes = encoder.export_bytes().unwrap();
        let mut cursor = Cursor::new(bytes);
        let record = parse_mrt_record(&mut cursor).expect("exported record parses");
        match record.message {
            MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(message)) => {
                assert_eq!(message.peer_asn.to_u32(), 65000);
                assert_eq!(message.local_asn.to_u32(), 64512);
                assert_eq!(message.peer_ip, "192.0.2.1".parse::<IpAddr>().unwrap());
                assert_eq!(message.local_ip, "192.0.2.9".parse::<IpAddr>().unwrap());
            }
            other => panic!("expected BGP4MP message, got {other:?}"),
        }

        // A local IP whose family differs from the peer IP is rejected, not encoded corrupt.
        let mut encoder = MrtUpdatesEncoder::new()
            .with_local_asn(Asn::new_32bit(64512))
            .with_local_ip("2001:db8::1".parse().unwrap());
        encoder.process_elem(&elem);
        assert!(matches!(
            encoder.export_bytes(),
            Err(EncodingError::Unencodable { .. })
        ));
    }

    #[test]
    fn test_update_preserves_atomic_aggregate() {
        use crate::models::{AsPath, Origin};
        use crate::BgpkitParser;

        for atomic in [false, true] {
            let elem = BgpElem {
                peer_ip: "192.0.2.1".parse().unwrap(),
                peer_asn: Asn::from(65000),
                prefix: NetworkPrefix::from_str("192.0.2.0/24").unwrap(),
                next_hop: Some("192.0.2.2".parse().unwrap()),
                as_path: Some(AsPath::from_sequence([65000u32])),
                origin: Some(Origin::IGP),
                atomic,
                ..Default::default()
            };
            let mut encoder = MrtUpdatesEncoder::new();
            encoder.process_elem(&elem);
            let bytes = encoder.export_bytes().unwrap();
            let elems: Vec<_> = BgpkitParser::from_reader(Cursor::new(bytes))
                .into_elem_iter()
                .collect();
            assert_eq!(elems.len(), 1);
            assert_eq!(elems[0].atomic, atomic);
        }
    }

    #[test]
    fn test_encoding_updates() {
        let mut encoder = MrtUpdatesEncoder::new();
        let mut elem = BgpElem {
            peer_ip: IpAddr::V4("10.0.0.1".parse().unwrap()),
            peer_asn: Asn::from(65000),
            ..Default::default()
        };
        elem.prefix.prefix = "10.250.0.0/24".parse().unwrap();
        encoder.process_elem(&elem);
        elem.prefix.prefix = "10.251.0.0/24".parse().unwrap();
        encoder.process_elem(&elem);
        let bytes = encoder.export_bytes().unwrap();

        let mut cursor = Cursor::new(bytes.clone());
        while cursor.has_remaining() {
            let _parsed = parse_mrt_record(&mut cursor).unwrap();
        }
    }

    #[test]
    fn test_community_length_boundary() {
        use crate::models::{AsPath, AttrType, Attributes, Community, MetaCommunity, Origin};
        use crate::BgpkitParser;

        for count in [63u16, 64] {
            let elem = BgpElem {
                peer_ip: "192.0.2.1".parse().unwrap(),
                peer_asn: Asn::from(65000),
                prefix: "192.0.2.0/24".parse().unwrap(),
                next_hop: Some("192.0.2.2".parse().unwrap()),
                as_path: Some(AsPath::from_sequence([65000u32])),
                origin: Some(Origin::IGP),
                communities: Some(
                    (0..count)
                        .map(|n| MetaCommunity::Plain(Community::Custom(Asn::from(65000), n)))
                        .collect(),
                ),
                ..Default::default()
            };
            let mut encoder = MrtUpdatesEncoder::new();
            encoder.process_elem(&elem);
            let bytes = encoder.export_bytes().unwrap();
            let attr = Attributes::from(&elem)
                .get_attr(AttrType::COMMUNITIES)
                .unwrap();
            assert_eq!(attr.is_extended(), count == 64);
            let elems: Vec<_> = BgpkitParser::from_reader(Cursor::new(bytes))
                .into_elem_iter()
                .collect();
            assert_eq!(elems.len(), 1);
            assert_eq!(elems[0].communities, elem.communities);
        }
    }

    #[test]
    fn test_extended_length_for_ipv6_communities_and_as_path() {
        use crate::models::{
            AsPath, AttrType, Attributes, ExtendedCommunityType, Ipv6AddrExtCommunity,
            MetaCommunity,
        };

        let community = MetaCommunity::Ipv6Extended(Ipv6AddrExtCommunity {
            community_type: ExtendedCommunityType::TransitiveTwoOctetAs,
            subtype: 0,
            global_admin: "2001:db8::1".parse().unwrap(),
            local_admin: [0, 1],
        });
        for (count, path_len, extended) in [(12, 63, false), (13, 64, true)] {
            let elem = BgpElem {
                communities: Some(vec![community; count]),
                as_path: Some(AsPath::from_sequence(vec![65000; path_len])),
                ..Default::default()
            };
            let attrs = Attributes::from(&elem);
            for kind in [
                AttrType::IPV6_ADDRESS_SPECIFIC_EXTENDED_COMMUNITIES,
                AttrType::AS_PATH,
            ] {
                assert_eq!(attrs.get_attr(kind).unwrap().is_extended(), extended);
            }
        }
    }

    #[test]
    fn test_legacy_next_hop_requires_ipv4_prefix_and_address() {
        use crate::models::{AttrType, Attributes};

        for (prefix, hop, expected) in [
            ("192.0.2.0/24", "192.0.2.1", true),
            ("192.0.2.0/24", "2001:db8::1", false),
            ("2001:db8::/32", "192.0.2.1", false),
            ("2001:db8::/32", "2001:db8::1", false),
        ] {
            let elem = BgpElem {
                prefix: prefix.parse().unwrap(),
                next_hop: Some(hop.parse().unwrap()),
                ..Default::default()
            };
            let attrs = Attributes::from(&elem);
            assert_eq!(attrs.has_attr(AttrType::NEXT_HOP), expected);
            assert!(attrs.has_attr(AttrType::MP_REACHABLE_NLRI));
        }
    }

    #[test]
    fn test_encoding_updates_v6() {
        let mut encoder = MrtUpdatesEncoder::new();

        let mut elem = BgpElem {
            peer_ip: IpAddr::V6("::1".parse().unwrap()),
            peer_asn: Asn::from(65000),
            ..Default::default()
        };
        // ipv6 prefix
        elem.prefix = NetworkPrefix::from_str("2001:db8::/32").unwrap();
        encoder.process_elem(&elem);
        let bytes = encoder.export_bytes().unwrap();
        let mut cursor = Cursor::new(bytes.clone());
        while cursor.has_remaining() {
            let _parsed = parse_mrt_record(&mut cursor).unwrap();
        }
    }

    #[test]
    fn test_update_without_next_hop_preserves_prefix() {
        use crate::models::{AsPath, Origin};
        use crate::BgpkitParser;

        for prefix in ["192.0.2.0/24", "2001:db8::/32"] {
            let elem = BgpElem {
                peer_ip: "192.0.2.1".parse().unwrap(),
                peer_asn: Asn::from(65000),
                prefix: NetworkPrefix::from_str(prefix).unwrap(),
                next_hop: None,
                as_path: Some(AsPath::from_sequence([65000u32])),
                origin: Some(Origin::IGP),
                ..Default::default()
            };
            let mut encoder = MrtUpdatesEncoder::new();
            encoder.process_elem(&elem);
            let bytes = encoder.export_bytes().unwrap();
            let elems: Vec<_> = BgpkitParser::from_reader(Cursor::new(bytes))
                .into_elem_iter()
                .collect();
            assert_eq!(elems.len(), 1);
            assert_eq!(elems[0].prefix, elem.prefix);
            assert_eq!(elems[0].next_hop, None);
        }
    }

    #[test]
    fn test_encoded_v6_update_keeps_v6_next_hop() {
        use crate::models::{AsPath, Origin};
        use crate::BgpkitParser;

        let next_hop: IpAddr = "2001:db8::2".parse().unwrap();
        let mut elem = BgpElem {
            peer_ip: IpAddr::V6("2001:db8::1".parse().unwrap()),
            peer_asn: Asn::from(65000),
            next_hop: Some(next_hop),
            as_path: Some(AsPath::from_sequence([65000u32, 65001])),
            origin: Some(Origin::IGP),
            ..Default::default()
        };
        elem.prefix = NetworkPrefix::from_str("2001:db8:1::/48").unwrap();

        let mut encoder = MrtUpdatesEncoder::new();
        encoder.process_elem(&elem);
        let bytes = encoder.export_bytes().unwrap();

        // NEXT_HOP is a 4-octet IPv4 address. An IPv6 next hop belongs only in
        // MP_REACH_NLRI, so the encoded UPDATE must not carry a NEXT_HOP
        // attribute at all.
        let mut cursor = Cursor::new(bytes.clone());
        let record = parse_mrt_record(&mut cursor).unwrap();
        let update = match record.message {
            MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(m)) => match m.bgp_message {
                BgpMessage::Update(u) => u,
                _ => panic!("expected an UPDATE"),
            },
            _ => panic!("expected a BGP4MP message"),
        };
        assert!(
            !update
                .attributes
                .has_attr(crate::models::AttrType::NEXT_HOP),
            "a v6 next hop must not be encoded as a NEXT_HOP attribute"
        );

        // Reading the file back must return the next hop that went in.
        let elems: Vec<BgpElem> = BgpkitParser::from_reader(Cursor::new(bytes))
            .into_elem_iter()
            .collect();
        assert_eq!(elems.len(), 1);
        assert_eq!(elems[0].next_hop, Some(next_hop));
    }

    #[test]
    fn test_encoded_add_path_update_round_trips() {
        use crate::models::{AsPath, Bgp4MpType, ElemType, Origin};
        use crate::BgpkitParser;

        for elem_type in [ElemType::ANNOUNCE, ElemType::WITHDRAW] {
            for prefix in ["192.0.2.0/24", "2001:db8::/32"] {
                let next_hop: IpAddr = if prefix.contains(':') {
                    "2001:db8::1".parse().unwrap()
                } else {
                    "192.0.2.2".parse().unwrap()
                };
                let mut elem = BgpElem {
                    peer_ip: IpAddr::V4("192.0.2.1".parse().unwrap()),
                    peer_asn: Asn::from(65000),
                    next_hop: Some(next_hop),
                    as_path: Some(AsPath::from_sequence([65000u32])),
                    origin: Some(Origin::IGP),
                    ..Default::default()
                };
                elem.elem_type = elem_type;
                elem.prefix = NetworkPrefix::new(prefix.parse().unwrap(), Some(42));

                let mut encoder = MrtUpdatesEncoder::new();
                encoder.process_elem(&elem);
                let bytes = encoder.export_bytes().unwrap();

                let mut cursor = Cursor::new(bytes.clone());
                let record = parse_mrt_record(&mut cursor).unwrap();
                assert_eq!(
                    record.common_header.entry_subtype,
                    Bgp4MpType::MessageAs4Addpath as u16,
                    "{elem_type:?} {prefix} must select the ADD-PATH subtype"
                );

                let elems: Vec<BgpElem> = BgpkitParser::from_reader(Cursor::new(bytes))
                    .into_elem_iter()
                    .collect();
                assert_eq!(elems.len(), 1);
                assert_eq!(elems[0].prefix, elem.prefix);
                assert_eq!(elems[0].elem_type, elem_type);
            }
        }
    }
}
