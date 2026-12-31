//! MRT Encoder module
//!
//! `mrt_encoder` module handles serializing BGP/MRT messages back to MRT binary files. The main
//! difficulty part of this process is the handling of TableDumpV2 RIB dumps, which requires
//! reconstructing the peer index table before encoding all other contents.

use crate::error::EncodingError;
use crate::models::{
    Attributes, BgpElem, CommonHeader, EntryType, MrtMessage, NetworkPrefix, Peer, PeerIndexTable,
    RibAfiEntries, RibEntry, TableDumpV2Message, TableDumpV2Type,
};
use crate::utils::convert_timestamp;
use bytes::{Bytes, BytesMut};
use ipnet::IpNet;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

fn rib_type_for_prefix(prefix: &IpNet, has_add_path: bool) -> TableDumpV2Type {
    match (prefix.addr().is_ipv6(), has_add_path) {
        (true, true) => TableDumpV2Type::RibIpv6UnicastAddPath,
        (true, false) => TableDumpV2Type::RibIpv6Unicast,
        (false, true) => TableDumpV2Type::RibIpv4UnicastAddPath,
        (false, false) => TableDumpV2Type::RibIpv4Unicast,
    }
}

#[derive(Default)]
pub struct MrtRibEncoder {
    index_table: PeerIndexTable,

    per_prefix_entries_map: HashMap<IpNet, HashMap<(u16, Option<u32>), RibEntry>>,

    timestamp: f64,
}

impl MrtRibEncoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        self.index_table = PeerIndexTable::default();
        self.per_prefix_entries_map = HashMap::default();
        self.timestamp = 0.0;
    }

    /// Processes a BgpElem and updates the internal data structures.
    ///
    /// Returns [`EncodingError::ValueTooLarge`] if the element's peer would
    /// exceed the 65535-peer capacity of the PEER_INDEX_TABLE, or
    /// [`EncodingError::Unencodable`] if a prefix would mix entries with and
    /// without ADD-PATH path identifiers, which one RIB record cannot
    /// represent. The encoder's state is left unchanged in both cases.
    ///
    /// # Arguments
    ///
    /// * `elem` - A reference to a BgpElem that contains the information to be processed.
    ///
    /// The RIB entry uses `elem.timestamp` as `originated_time`. When `peer_bgp_id`
    /// is absent, the peer index table falls back to the IPv4 peer address or
    /// `0.0.0.0` for IPv6 peers; set `peer_bgp_id` when the real BGP Identifier is known.
    pub fn process_elem(&mut self, elem: &BgpElem) -> Result<(), EncodingError> {
        let path_id = elem.prefix.path_id;
        let prefix = elem.prefix.prefix;

        // A TABLE_DUMP_V2 RIB record selects one ADD-PATH subtype for all of
        // its entries, so a prefix cannot contain both kinds. Reject before
        // adding the peer, leaving the encoder unchanged.
        if let Some(entries_map) = self.per_prefix_entries_map.get(&prefix) {
            // Every accepted entry for a prefix has the same path-id presence, so the first one
            // answers for the map.
            if let Some(entry) = entries_map.values().next() {
                if entry.path_id.is_some() != path_id.is_some() {
                    return Err(EncodingError::unencodable(
                        "TABLE_DUMP_V2 RIB entry",
                        "a prefix mixes entries with and without ADD-PATH path identifiers",
                    ));
                }
            }
        }

        let bgp_identifier = elem.peer_bgp_id.unwrap_or_else(|| match elem.peer_ip {
            IpAddr::V4(ip) => ip,
            IpAddr::V6(_ip) => Ipv4Addr::from(0),
        });
        let peer = Peer::new(bgp_identifier, elem.peer_ip, elem.peer_asn);
        let peer_index = self.index_table.add_peer(peer)?;

        // Only a successfully accepted element sets the export timestamp, so a rejected element
        // leaves the encoder unchanged as the doc comment promises.
        if self.timestamp == 0.0 {
            self.timestamp = elem.timestamp;
        }

        let entries_map = self.per_prefix_entries_map.entry(prefix).or_default();
        let entry = RibEntry {
            peer_index,
            path_id,
            originated_time: elem.timestamp as u32,
            attributes: Attributes::from(elem),
        };
        // The path identifier is part of the route's identity: the same peer
        // can advertise the same prefix once per path identifier.
        entries_map.insert((peer_index, path_id), entry);
        Ok(())
    }

    /// Export the data stored in the struct to a byte array.
    ///
    /// The function first encodes the peer-index-table data into a `MrtMessage` and appends it to the `BytesMut` object.
    /// Then, for each prefix in the `per_prefix_entries_map`, it creates a `RibAfiEntries` object and encodes it as a `MrtMessage`.
    /// The resulting `BytesMut` object is then converted to an immutable `Bytes` object using `freeze()` and returned.
    ///
    /// # Return
    /// Returns a `Bytes` object containing the exported data as a byte array,
    /// or an [EncodingError] if any element cannot be represented in wire format.
    pub fn export_bytes(&mut self) -> Result<Bytes, EncodingError> {
        let mut bytes = BytesMut::new();

        // encode peer-index-table
        let mrt_message = MrtMessage::TableDumpV2Message(TableDumpV2Message::PeerIndexTable(
            self.index_table.clone(),
        ));
        let (seconds, _microseconds) = convert_timestamp(self.timestamp);
        let subtype = TableDumpV2Type::PeerIndexTable as u16;
        let data_bytes = mrt_message.encode(subtype)?;
        let header = CommonHeader {
            timestamp: seconds,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP_V2,
            entry_subtype: subtype,
            length: data_bytes.len() as u32,
        };
        let header_bytes = header.encode();
        bytes.extend(header_bytes);
        bytes.extend(data_bytes);

        // encode each RibAfiEntries
        for (entry_count, (prefix, entries_map)) in self.per_prefix_entries_map.iter().enumerate() {
            let has_add_path = entries_map.values().any(|entry| entry.path_id.is_some());
            let rib_type = rib_type_for_prefix(prefix, has_add_path);

            let mut prefix_rib_entry = RibAfiEntries {
                rib_type,
                sequence_number: entry_count as u32,
                prefix: NetworkPrefix::new(*prefix, None),
                rib_entries: vec![],
            };
            for entry in entries_map.values() {
                prefix_rib_entry.rib_entries.push(entry.clone());
            }

            let mrt_message =
                MrtMessage::TableDumpV2Message(TableDumpV2Message::RibAfi(prefix_rib_entry));

            let (seconds, _microseconds) = convert_timestamp(self.timestamp);
            let subtype = rib_type as u16;
            let data_bytes = mrt_message.encode(subtype)?;
            let header_bytes = CommonHeader {
                timestamp: seconds,
                microsecond_timestamp: None,
                entry_type: EntryType::TABLE_DUMP_V2,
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
    use crate::models::{Afi, Asn, AttrType, AttributeValue, NetworkPrefix, NextHopAddress, Safi};
    use crate::parse_mrt_record;
    use bytes::Buf;
    use std::io::Cursor;

    #[test]
    fn test_encoding_rib() {
        let mut encoder = MrtRibEncoder::new();
        let mut elem = BgpElem {
            peer_ip: IpAddr::V4("10.0.0.1".parse().unwrap()),
            peer_asn: Asn::from(65000),
            ..Default::default()
        };
        elem.prefix.prefix = "10.250.0.0/24".parse().unwrap();
        encoder.process_elem(&elem).unwrap();
        elem.prefix.prefix = "10.251.0.0/24".parse().unwrap();
        encoder.process_elem(&elem).unwrap();
        let bytes = encoder.export_bytes().unwrap();

        let mut cursor = Cursor::new(bytes.clone());
        while cursor.has_remaining() {
            let _parsed = parse_mrt_record(&mut cursor).unwrap();
        }

        // v6
        let mut encoder = MrtRibEncoder::new();
        let mut elem = BgpElem {
            peer_ip: IpAddr::V6("::1".parse().unwrap()),
            peer_asn: Asn::from(65000),
            ..Default::default()
        };
        // ipv6 prefix
        elem.prefix.prefix = "2001:db8::/32".parse().unwrap();
        encoder.process_elem(&elem).unwrap();
        let bytes = encoder.export_bytes().unwrap();

        let mut cursor = Cursor::new(bytes.clone());
        while cursor.has_remaining() {
            let _parsed = parse_mrt_record(&mut cursor).unwrap();
        }
    }

    #[test]
    fn test_encoding_rib_with_add_path() {
        let mut encoder = MrtRibEncoder::new();
        let mut elem = BgpElem {
            peer_ip: IpAddr::V4("10.0.0.1".parse().unwrap()),
            peer_asn: Asn::from(65000),
            ..Default::default()
        };
        elem.prefix = NetworkPrefix::new("10.250.0.0/24".parse().unwrap(), Some(42));
        encoder.process_elem(&elem).unwrap();

        let bytes = encoder.export_bytes().unwrap();
        let mut cursor = Cursor::new(bytes);
        let _peer_table = parse_mrt_record(&mut cursor).unwrap();
        let parsed = parse_mrt_record(&mut cursor).unwrap();

        match parsed.message {
            MrtMessage::TableDumpV2Message(TableDumpV2Message::RibAfi(rib)) => {
                assert_eq!(rib.rib_type, TableDumpV2Type::RibIpv4UnicastAddPath);
                assert_eq!(rib.rib_entries.len(), 1);
                assert_eq!(rib.rib_entries[0].path_id, Some(42));
            }
            other => panic!("unexpected MRT message: {other:?}"),
        }
    }

    fn rib_entries(bytes: Bytes) -> RibAfiEntries {
        let mut cursor = Cursor::new(bytes);
        let _peer_table = parse_mrt_record(&mut cursor).unwrap();
        match parse_mrt_record(&mut cursor).unwrap().message {
            MrtMessage::TableDumpV2Message(TableDumpV2Message::RibAfi(rib)) => rib,
            other => panic!("unexpected MRT message: {other:?}"),
        }
    }

    fn rib_peer_count(bytes: Bytes) -> usize {
        let mut cursor = Cursor::new(bytes);
        match parse_mrt_record(&mut cursor).unwrap().message {
            MrtMessage::TableDumpV2Message(TableDumpV2Message::PeerIndexTable(table)) => {
                table.id_peer_map.len()
            }
            other => panic!("unexpected MRT message: {other:?}"),
        }
    }

    #[test]
    fn test_rib_encoder_abbreviates_ipv6_add_path_mp_reach() {
        let mut encoder = MrtRibEncoder::new();
        let mut elem = BgpElem {
            peer_ip: IpAddr::V6("2001:db8:ffff::1".parse().unwrap()),
            peer_asn: Asn::from(65000),
            next_hop: Some(IpAddr::V6("2001:db8::1".parse().unwrap())),
            ..Default::default()
        };
        elem.prefix = NetworkPrefix::new("2001:db8:1::/48".parse().unwrap(), Some(7));
        encoder.process_elem(&elem).unwrap();
        let bytes = encoder.export_bytes().unwrap();
        let nh: [u8; 16] = "2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        let mut expected = vec![0x80, 0x0e, 0x11, 0x10];
        expected.extend_from_slice(&nh);
        assert!(
            bytes.windows(expected.len()).any(|w| w == expected),
            "exported RIB entry must carry abbreviated MP_REACH (next-hop length + next hop only)"
        );

        // Decode -> encode -> decode must keep the typed MP_REACH value and
        // its next hop for RIB_IPV6_UNICAST_ADDPATH.
        let mut cursor = Cursor::new(bytes);
        let _peer_table = parse_mrt_record(&mut cursor).unwrap();
        let MrtMessage::TableDumpV2Message(TableDumpV2Message::RibAfi(rib)) =
            parse_mrt_record(&mut cursor).unwrap().message
        else {
            panic!("expected RibAfi");
        };
        assert!(!rib.rib_entries[0].attributes.validation_warnings().iter().any(|w| {
            matches!(w, crate::error::BgpValidationWarning::OptionalAttributeError { attr_type, .. } if *attr_type == AttrType::MP_REACHABLE_NLRI)
        }));
        let reparsed = match crate::parser::mrt::parse_table_dump_v2_message(
            rib.rib_type as u16,
            rib.encode().unwrap(),
        )
        .unwrap()
        {
            TableDumpV2Message::RibAfi(rib) => rib,
            other => panic!("expected RibAfi, got {other:?}"),
        };
        assert!(!reparsed.rib_entries[0].attributes.validation_warnings().iter().any(|w| {
            matches!(w, crate::error::BgpValidationWarning::OptionalAttributeError { attr_type, .. } if *attr_type == AttrType::MP_REACHABLE_NLRI)
        }));
        assert!(matches!(
            reparsed.rib_entries[0]
                .attributes
                .get_attr(AttrType::MP_REACHABLE_NLRI)
                .map(|a| a.value),
            Some(AttributeValue::MpReachNlri(nlri))
                if nlri.next_hop == Some(NextHopAddress::Ipv6("2001:db8::1".parse().unwrap()))
        ));

        // Standalone encoding rejects context-dependent MP_REACH; the explicit
        // context API emits the abbreviated RIB form for the same entry.
        assert!(reparsed.rib_entries[0].encode().is_err());
        let entry_bytes = reparsed.rib_entries[0]
            .encode_with_context(
                Afi::Ipv6,
                Safi::Unicast,
                &NetworkPrefix::new("2001:db8:1::/48".parse().unwrap(), None),
            )
            .unwrap();
        assert!(entry_bytes.windows(expected.len()).any(|w| w == expected));
    }

    #[test]
    fn test_rib_encoder_roundtrips_ipv6_add_path_without_next_hop() {
        let mut encoder = MrtRibEncoder::new();
        let mut elem = BgpElem {
            peer_ip: IpAddr::V6("2001:db8:ffff::1".parse().unwrap()),
            peer_asn: Asn::from(65000),
            next_hop: None,
            ..Default::default()
        };
        elem.prefix = NetworkPrefix::new("2001:db8:1::/48".parse().unwrap(), Some(7));
        encoder.process_elem(&elem).unwrap();
        let bytes = encoder.export_bytes().unwrap();
        let mut cursor = Cursor::new(bytes);
        let _peer_table = parse_mrt_record(&mut cursor).unwrap();
        let MrtMessage::TableDumpV2Message(TableDumpV2Message::RibAfi(rib)) =
            parse_mrt_record(&mut cursor).unwrap().message
        else {
            panic!("expected RibAfi");
        };
        assert!(
            !rib.rib_entries[0].attributes.validation_warnings().iter().any(|w| {
                matches!(w, crate::error::BgpValidationWarning::OptionalAttributeError { attr_type, .. } if *attr_type == AttrType::MP_REACHABLE_NLRI)
            }),
            "empty next-hop abbreviated MP_REACH must stay typed: {:?}",
            rib.rib_entries[0].attributes.validation_warnings()
        );
        assert!(matches!(
            &rib.rib_entries[0]
                .attributes
                .get_attr(AttrType::MP_REACHABLE_NLRI)
                .map(|a| a.value),
            Some(AttributeValue::MpReachNlri(nlri)) if nlri.next_hop.is_none()
        ));
    }

    #[test]
    fn test_rib_encoder_keeps_distinct_path_ids_for_same_peer() {
        let mut encoder = MrtRibEncoder::new();
        let mut elem = BgpElem {
            peer_ip: IpAddr::V4("10.0.0.1".parse().unwrap()),
            peer_asn: Asn::from(65000),
            ..Default::default()
        };
        elem.prefix = NetworkPrefix::new("10.250.0.0/24".parse().unwrap(), Some(7));
        encoder.process_elem(&elem).unwrap();
        elem.prefix.path_id = Some(8);
        encoder.process_elem(&elem).unwrap();

        let rib = rib_entries(encoder.export_bytes().unwrap());
        assert_eq!(rib.rib_type, TableDumpV2Type::RibIpv4UnicastAddPath);
        let mut ids: Vec<_> = rib.rib_entries.iter().map(|entry| entry.path_id).collect();
        ids.sort();
        assert_eq!(ids, vec![Some(7), Some(8)]);
    }

    #[test]
    fn test_rib_encoder_keeps_ipv6_add_path_ids() {
        let mut encoder = MrtRibEncoder::new();
        let mut elem = BgpElem {
            peer_ip: IpAddr::V6("2001:db8::1".parse().unwrap()),
            peer_asn: Asn::from(65000),
            ..Default::default()
        };
        elem.prefix = NetworkPrefix::new("2001:db8:1::/48".parse().unwrap(), Some(7));
        encoder.process_elem(&elem).unwrap();
        elem.prefix.path_id = Some(8);
        encoder.process_elem(&elem).unwrap();

        let rib = rib_entries(encoder.export_bytes().unwrap());
        assert_eq!(rib.rib_type, TableDumpV2Type::RibIpv6UnicastAddPath);
        let mut ids: Vec<_> = rib.rib_entries.iter().map(|entry| entry.path_id).collect();
        ids.sort();
        assert_eq!(ids, vec![Some(7), Some(8)]);
    }

    #[test]
    fn test_rib_encoder_replaces_same_peer_and_path_id() {
        let mut encoder = MrtRibEncoder::new();
        let mut elem = BgpElem {
            peer_ip: IpAddr::V4("10.0.0.1".parse().unwrap()),
            peer_asn: Asn::from(65000),
            ..Default::default()
        };
        elem.prefix = NetworkPrefix::new("10.250.0.0/24".parse().unwrap(), Some(7));
        encoder.process_elem(&elem).unwrap();
        elem.timestamp = 1.0;
        encoder.process_elem(&elem).unwrap();

        let rib = rib_entries(encoder.export_bytes().unwrap());
        assert_eq!(
            rib.rib_entries.len(),
            1,
            "the same key replaces, not appends"
        );
        assert_eq!(rib.rib_entries[0].path_id, Some(7));
        assert_eq!(rib.rib_entries[0].originated_time, 1);
    }

    #[test]
    fn test_rib_encoder_rejects_mixed_path_id_presence() {
        for path_id_first in [true, false] {
            let mut encoder = MrtRibEncoder::new();
            let mut elem = BgpElem {
                peer_ip: IpAddr::V4("10.0.0.1".parse().unwrap()),
                peer_asn: Asn::from(65000),
                ..Default::default()
            };
            elem.prefix =
                NetworkPrefix::new("10.250.0.0/24".parse().unwrap(), path_id_first.then_some(7));
            encoder.process_elem(&elem).unwrap();

            elem.prefix.path_id = (!path_id_first).then_some(7);
            elem.peer_ip = IpAddr::V4("10.0.0.2".parse().unwrap());
            let error = encoder.process_elem(&elem).unwrap_err();
            assert!(matches!(error, EncodingError::Unencodable { .. }));

            // The rejected element must not have changed the encoder state, including the peer
            // table: 10.0.0.2 was never accepted.
            let bytes = encoder.export_bytes().unwrap();
            assert_eq!(rib_peer_count(bytes.clone()), 1);
            let rib = rib_entries(bytes);
            assert_eq!(rib.rib_entries.len(), 1);
            assert_eq!(rib.rib_entries[0].path_id, path_id_first.then_some(7));
        }
    }

    #[test]
    fn test_rib_encoder_uses_peer_bgp_id() {
        for peer_ip in ["192.0.2.1", "2001:db8::1"] {
            let mut encoder = MrtRibEncoder::new();
            let mut elem = BgpElem {
                peer_ip: peer_ip.parse().unwrap(),
                peer_asn: Asn::from(65000),
                peer_bgp_id: Some("198.51.100.7".parse().unwrap()),
                ..Default::default()
            };
            elem.prefix = NetworkPrefix::new("10.250.0.0/24".parse().unwrap(), None);
            encoder.process_elem(&elem).unwrap();

            let bytes = encoder.export_bytes().unwrap();
            let mut cursor = Cursor::new(bytes);
            let record = parse_mrt_record(&mut cursor).unwrap();
            match record.message {
                MrtMessage::TableDumpV2Message(TableDumpV2Message::PeerIndexTable(table)) => {
                    let peer = table.id_peer_map.values().next().unwrap();
                    assert_eq!(
                        peer.peer_bgp_id,
                        "198.51.100.7".parse::<std::net::Ipv4Addr>().unwrap(),
                        "{peer_ip}"
                    );
                }
                other => panic!("unexpected MRT message: {other:?}"),
            }
        }
    }
}
