//! Wire-level tests for RFC 8050 ADD-PATH extensions in MRT:
//! TABLE_DUMP_V2 RIB_GENERIC / RIB_GENERIC_ADDPATH (subtypes 6 and 12).

use super::common::*;
use bgpkit_parser::models::*;
use bgpkit_parser::parser::mrt::parse_table_dump_v2_message;
use bgpkit_parser::{BgpkitParser, MrtUpdate};
use bytes::Bytes;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr};

fn rib_attributes() -> Vec<u8> {
    let mut attrs = origin_as_path_attrs();
    attrs.extend_from_slice(&[0x40, 0x03, 0x04, 192, 0, 2, 254]);
    attrs
}

/// One RIB entry: Peer Index, Originated Time, Attribute Length, Attributes.
/// RFC 8050 §4.2 leaves this layout unchanged for RIB_GENERIC_ADDPATH.
fn rib_entry(peer_index: u16, originated_time: u32) -> Vec<u8> {
    let attrs = rib_attributes();
    let mut out = Vec::new();
    out.extend_from_slice(&peer_index.to_be_bytes());
    out.extend_from_slice(&originated_time.to_be_bytes());
    out.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    out.extend_from_slice(&attrs);
    out
}

fn nlri(path_id: Option<u32>) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(path_id) = path_id {
        out.extend_from_slice(&path_id.to_be_bytes());
    }
    out.extend_from_slice(&[24, 203, 0, 113]);
    out
}

fn rib_generic_body(path_id: Option<u32>) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&7u32.to_be_bytes()); // Sequence Number
    body.extend_from_slice(&1u16.to_be_bytes()); // AFI = IPv4
    body.push(1); // SAFI = Unicast
    body.extend_from_slice(&nlri(path_id));
    body.extend_from_slice(&1u16.to_be_bytes()); // Entry Count
    body.extend_from_slice(&rib_entry(0, 1000));
    body
}

fn parse_generic(subtype: u16, body: Vec<u8>) -> RibGenericEntries {
    match parse_table_dump_v2_message(subtype, Bytes::from(body)).expect("RIB_GENERIC parses") {
        TableDumpV2Message::RibGeneric(entries) => entries,
        other => panic!("expected RibGeneric, got {other:?}"),
    }
}

#[test]
fn rfc8050_4_2_9_rib_generic_addpath_nlri_decodes_path_id() {
    let body = rib_generic_body(Some(42));
    let parsed =
        parse_table_dump_v2_message(12, Bytes::from(body.clone())).expect("subtype 12 parses");
    assert_eq!(parsed.dump_type(), TableDumpV2Type::RibGenericAddPath);
    let TableDumpV2Message::RibGeneric(entries) = &parsed else {
        panic!("expected RibGeneric, got {parsed:?}");
    };
    assert_eq!(entries.sequence_number, 7);
    assert_eq!(entries.afi, Afi::Ipv4);
    assert_eq!(entries.safi, Safi::Unicast);
    assert_eq!(entries.path_id, Some(42));
    assert_eq!(entries.nlri.path_id, Some(42));
    assert_eq!(entries.nlri.to_string(), "203.0.113.0/24");
    assert_eq!(entries.rib_entries.len(), 1);
    assert_eq!(entries.rib_entries[0].peer_index, 0);
    assert_eq!(entries.rib_entries[0].originated_time, 1000);
    assert_eq!(entries.encode().unwrap(), Bytes::from(body));

    // Control: a non-ADD-PATH RIB_GENERIC record carries no path identifier.
    let parsed = parse_generic(6, rib_generic_body(None));
    assert_eq!(parsed.path_id, None);
    assert_eq!(parsed.nlri.path_id, None);
}

#[test]
fn rfc8050_4_2_10_rib_generic_addpath_rib_entries_unchanged() {
    let generic = parse_generic(6, rib_generic_body(None));
    let addpath = parse_generic(12, rib_generic_body(Some(42)));
    // The same RIB entry layout appears in both subtypes.
    assert_eq!(generic.rib_entries, addpath.rib_entries);
    assert_eq!(addpath.rib_entries.len(), 1);
    // RIB entries carry no Path Identifier even in RIB_GENERIC_ADDPATH.
    assert_eq!(addpath.rib_entries[0].path_id, None);
    assert_eq!(addpath.rib_entries[0].peer_index, 0);
    assert_eq!(addpath.rib_entries[0].originated_time, 1000);

    // Extra octets before the RIB entry are framed as the common RIB entry
    // header; no path identifier is consumed from the entry itself.
    let mut entry_with_path_id = 42u32.to_be_bytes().to_vec();
    entry_with_path_id.extend_from_slice(&rib_entry(0, 1000));
    let mut body = Vec::new();
    body.extend_from_slice(&7u32.to_be_bytes());
    body.extend_from_slice(&1u16.to_be_bytes());
    body.push(1);
    body.extend_from_slice(&nlri(Some(42)));
    body.extend_from_slice(&1u16.to_be_bytes());
    body.extend_from_slice(&entry_with_path_id);
    let parsed = parse_table_dump_v2_message(12, Bytes::from(body))
        .expect("RIB entry framing follows the unchanged common layout");
    let TableDumpV2Message::RibGeneric(entries) = parsed else {
        panic!("expected RibGeneric");
    };
    assert_eq!(entries.rib_entries[0].path_id, None);
}

#[test]
fn rfc8050_4_2_9_rib_generic_addpath_feeds_elements_and_updates() {
    let mut peer_table = PeerIndexTable::default();
    peer_table
        .add_peer(Peer::new(
            Ipv4Addr::new(192, 0, 2, 1),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            Asn::new_32bit(64501),
        ))
        .unwrap();
    let peer_table_record = MrtRecord {
        common_header: CommonHeader {
            timestamp: 1_700_000_000,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP_V2,
            entry_subtype: TableDumpV2Type::PeerIndexTable as u16,
            length: 0,
        },
        message: MrtMessage::TableDumpV2Message(TableDumpV2Message::PeerIndexTable(peer_table)),
    }
    .encode()
    .unwrap()
    .to_vec();

    let body = rib_generic_body(Some(42));
    let mut wire = peer_table_record;
    wire.extend_from_slice(&1_700_000_000u32.to_be_bytes());
    wire.extend_from_slice(&(EntryType::TABLE_DUMP_V2 as u16).to_be_bytes());
    wire.extend_from_slice(&12u16.to_be_bytes());
    wire.extend_from_slice(&(body.len() as u32).to_be_bytes());
    wire.extend_from_slice(&body);

    let records: Vec<_> = BgpkitParser::from_reader(Cursor::new(wire.clone()))
        .into_fallible_record_iter()
        .collect();
    assert_eq!(records.len(), 2, "{records:?}");
    assert!(records.iter().all(Result::is_ok), "{records:?}");

    let elems: Vec<BgpElem> = BgpkitParser::from_reader(Cursor::new(wire.clone()))
        .into_elem_iter()
        .collect();
    assert_eq!(elems.len(), 1);
    assert_eq!(elems[0].elem_type, ElemType::ANNOUNCE);
    assert_eq!(elems[0].prefix.to_string(), "203.0.113.0/24");
    assert_eq!(elems[0].prefix.path_id, Some(42));
    assert_eq!(elems[0].peer_asn, Asn::new_32bit(64501));

    // The borrowed element view and count_elems follow the same record.
    let mut parser = BgpkitParser::from_reader(Cursor::new(wire.clone()));
    let mut borrowed = 0;
    while let Some(batch) = parser.next_record_elems() {
        for elem in &batch {
            assert_eq!(elem.prefix().path_id, Some(42));
            borrowed += 1;
        }
    }
    assert_eq!(borrowed, 1);
    assert_eq!(
        BgpkitParser::from_reader(Cursor::new(wire.clone()))
            .count_elems()
            .unwrap(),
        1
    );

    let updates: Vec<MrtUpdate> = BgpkitParser::from_reader(Cursor::new(wire))
        .into_update_iter()
        .collect();
    assert_eq!(updates.len(), 1);
    match &updates[0] {
        MrtUpdate::TableDumpV2Entry(entry) => {
            assert_eq!(entry.rib_type, TableDumpV2Type::RibGenericAddPath);
            assert_eq!(entry.prefix.to_string(), "203.0.113.0/24");
            assert_eq!(entry.prefix.path_id, Some(42));
        }
        other => panic!("expected TableDumpV2Entry, got {other:?}"),
    }
}

#[test]
fn rfc8050_5_2_12_rib_generic_addpath_subtype_is_registered() {
    assert_eq!(
        TableDumpV2Type::try_from(12).unwrap(),
        TableDumpV2Type::RibGenericAddPath
    );
    let body = rib_generic_body(Some(7));
    let parsed = parse_table_dump_v2_message(12, Bytes::from(body.clone()))
        .expect("subtype 12 is decoded as RIB_GENERIC_ADDPATH");
    assert_eq!(parsed.dump_type(), TableDumpV2Type::RibGenericAddPath);
    let TableDumpV2Message::RibGeneric(entries) = parsed else {
        panic!("expected RibGeneric");
    };
    assert_eq!(entries.path_id, Some(7));
    assert_eq!(entries.encode().unwrap(), Bytes::from(body));

    // Control: an unassigned subtype is still rejected.
    assert!(parse_table_dump_v2_message(13, Bytes::from(rib_generic_body(None))).is_err());
}

#[test]
fn rfc8050_4_2_unsupported_rib_generic_family_is_rejected() {
    // AFI 1 / SAFI 133 (Flow-Spec) has no IP-prefix NLRI: the record must be
    // rejected rather than decoded as a bogus IPv4 prefix.
    let mut body = Vec::new();
    body.extend_from_slice(&7u32.to_be_bytes());
    body.extend_from_slice(&1u16.to_be_bytes());
    body.push(133);
    body.extend_from_slice(&[0x03, 0x03, 0x81, 0x06]); // Flow-Spec NLRI bytes
    body.extend_from_slice(&0u16.to_be_bytes());
    assert!(parse_table_dump_v2_message(6, Bytes::from(body)).is_err());
}

#[test]
fn rfc8050_4_2_rib_generic_encode_rejects_subtype_mismatch() {
    let entries_with_id = parse_generic(12, rib_generic_body(Some(42)));
    let entries_without_id = parse_generic(6, rib_generic_body(None));
    for (subtype, entries) in [(6u16, entries_with_id), (12u16, entries_without_id)] {
        let record = MrtRecord {
            common_header: CommonHeader {
                timestamp: 1_700_000_000,
                microsecond_timestamp: None,
                entry_type: EntryType::TABLE_DUMP_V2,
                entry_subtype: subtype,
                length: 0,
            },
            message: MrtMessage::TableDumpV2Message(TableDumpV2Message::RibGeneric(entries)),
        };
        assert!(
            record.encode().is_err(),
            "subtype {subtype} must not encode a mismatched RIB_GENERIC body"
        );
    }
}

#[test]
fn rfc8050_4_2_route_iterator_rejects_unsupported_rib_generic_family() {
    use bgpkit_parser::ParserError;
    let mut body = Vec::new();
    body.extend_from_slice(&7u32.to_be_bytes());
    body.extend_from_slice(&1u16.to_be_bytes());
    body.push(133); // Flow-Spec
    body.extend_from_slice(&[0x03, 0x03, 0x81, 0x06]);
    body.extend_from_slice(&0u16.to_be_bytes());
    // Peer index table first so the peer table is set.
    let mut peer_table = PeerIndexTable::default();
    peer_table
        .add_peer(Peer::new(
            Ipv4Addr::new(192, 0, 2, 1),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            Asn::new_32bit(64501),
        ))
        .unwrap();
    let mut wire = MrtRecord {
        common_header: CommonHeader {
            timestamp: 1_700_000_000,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP_V2,
            entry_subtype: TableDumpV2Type::PeerIndexTable as u16,
            length: 0,
        },
        message: MrtMessage::TableDumpV2Message(TableDumpV2Message::PeerIndexTable(peer_table)),
    }
    .encode()
    .unwrap()
    .to_vec();
    let header = CommonHeader {
        timestamp: 1_700_000_001,
        microsecond_timestamp: None,
        entry_type: EntryType::TABLE_DUMP_V2,
        entry_subtype: TableDumpV2Type::RibGeneric as u16,
        length: body.len() as u32,
    };
    wire.extend_from_slice(&header.encode());
    wire.extend_from_slice(&body);

    let mut iter = BgpkitParser::from_reader(Cursor::new(wire)).into_fallible_route_iter();
    let mut saw_unsupported = false;
    let mut yielded_route = false;
    for item in &mut iter {
        match item {
            Err(err) if matches!(err.error, ParserError::Unsupported(_)) => {
                saw_unsupported = true;
            }
            Err(other) => panic!("unexpected error: {other:?}"),
            Ok(_) => yielded_route = true,
        }
    }
    assert!(saw_unsupported, "expected ParserError::Unsupported");
    assert!(
        !yielded_route,
        "Flow-Spec RIB_GENERIC must not yield a route element"
    );
}

#[test]
fn rfc8050_4_2_rib_generic_mp_reach_uses_abbreviated_rib_form() {
    let nh: [u8; 16] = "2001:db8::1"
        .parse::<std::net::Ipv6Addr>()
        .unwrap()
        .octets();
    let mut attrs = origin_as_path_attrs();
    let mut mp_reach = vec![16u8];
    mp_reach.extend_from_slice(&nh);
    attrs.extend_from_slice(&attr(0x80, 14, &mp_reach));

    for (subtype, path_id) in [(6u16, None), (12u16, Some(42u32))] {
        let mut body = Vec::new();
        body.extend_from_slice(&7u32.to_be_bytes());
        body.extend_from_slice(&2u16.to_be_bytes());
        body.push(1);
        if let Some(path_id) = path_id {
            body.extend_from_slice(&path_id.to_be_bytes());
        }
        body.extend_from_slice(&[32, 0x20, 0x01, 0x0d, 0xb8]);
        body.extend_from_slice(&1u16.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&1000u32.to_be_bytes());
        body.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
        body.extend_from_slice(&attrs);

        let parsed = parse_table_dump_v2_message(subtype, Bytes::from(body.clone()))
            .expect("RIB_GENERIC IPv6 parses");
        let TableDumpV2Message::RibGeneric(entries) = parsed else {
            panic!("expected RibGeneric");
        };
        let encoded = entries.encode().expect("RIB_GENERIC encodes");
        assert_eq!(encoded, Bytes::from(body), "subtype {subtype}");
    }
}

#[test]
fn rfc8050_4_2_rib_generic_full_form_mp_reach_preserves_inner_path_id() {
    let nh: [u8; 16] = "2001:db8::1"
        .parse::<std::net::Ipv6Addr>()
        .unwrap()
        .octets();
    // Full UPDATE-form MP_REACH inside a RIB_GENERIC_ADDPATH entry: AFI 2,
    // SAFI 1, next hop 2001:db8::1, reserved, inner ADD-PATH prefix id 43.
    let mut mp_reach = vec![0x00, 0x02, 0x01, 16];
    mp_reach.extend_from_slice(&nh);
    mp_reach.push(0);
    mp_reach.extend_from_slice(&43u32.to_be_bytes());
    mp_reach.extend_from_slice(&[32, 0x20, 0x01, 0x0d, 0xb8]);
    let mut attrs = origin_as_path_attrs();
    attrs.extend_from_slice(&attr(0x80, 14, &mp_reach));

    let mut body = Vec::new();
    body.extend_from_slice(&7u32.to_be_bytes());
    body.extend_from_slice(&2u16.to_be_bytes());
    body.push(1);
    // Outer record NLRI path id 42 differs from the inner attribute path id 43.
    body.extend_from_slice(&42u32.to_be_bytes());
    body.extend_from_slice(&[32, 0x20, 0x01, 0x0d, 0xb8]);
    body.extend_from_slice(&1u16.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&1000u32.to_be_bytes());
    body.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    body.extend_from_slice(&attrs);

    let parsed = parse_table_dump_v2_message(12, Bytes::from(body.clone()))
        .expect("RIB_GENERIC full-form MP_REACH parses");
    let TableDumpV2Message::RibGeneric(entries) = parsed else {
        panic!("expected RibGeneric");
    };
    assert_eq!(entries.encode().unwrap(), Bytes::from(body));
}

#[test]
fn rfc8050_4_2_rib_generic_preserves_full_form_empty_and_other_family_mp_reach() {
    let nh: [u8; 16] = "2001:db8::1"
        .parse::<std::net::Ipv6Addr>()
        .unwrap()
        .octets();
    let build = |mp_reach: &[u8]| {
        let mut attrs = origin_as_path_attrs();
        attrs.extend_from_slice(&attr(0x80, 14, mp_reach));
        let mut body = Vec::new();
        body.extend_from_slice(&7u32.to_be_bytes());
        body.extend_from_slice(&2u16.to_be_bytes());
        body.push(1);
        body.extend_from_slice(&[32, 0x20, 0x01, 0x0d, 0xb8]);
        body.extend_from_slice(&1u16.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&1000u32.to_be_bytes());
        body.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
        body.extend_from_slice(&attrs);
        body
    };

    // Full-form MP_REACH with an empty NLRI list must not turn into the
    // record's prefix when encoded in abbreviated form.
    let mut empty = vec![0x00, 0x02, 0x01, 16];
    empty.extend_from_slice(&nh);
    empty.push(0);
    let body = build(&empty);
    let parsed = parse_table_dump_v2_message(6, Bytes::from(body.clone())).unwrap();
    let TableDumpV2Message::RibGeneric(entries) = parsed else {
        panic!("expected RibGeneric");
    };
    assert!(entries.rib_entries[0]
        .attributes
        .validation_warnings()
        .is_empty());
    let TableDumpV2Message::RibGeneric(reparsed) =
        parse_table_dump_v2_message(6, entries.encode().unwrap()).unwrap()
    else {
        panic!("expected RibGeneric");
    };
    assert!(reparsed.rib_entries[0]
        .attributes
        .get_attr(AttrType::MP_REACHABLE_NLRI)
        .is_some_and(
            |a| matches!(&a.value, AttributeValue::MpReachNlri(n) if n.prefixes.is_empty())
        ));
    assert_eq!(entries.encode().unwrap(), Bytes::from(body));

    // Full-form MP_REACH with another SAFI must keep its family and NLRI.
    let mut other = vec![0x00, 0x02, 0x02, 16];
    other.extend_from_slice(&nh);
    other.push(0);
    other.extend_from_slice(&[32, 0x20, 0x01, 0x0d, 0xb8]);
    let body = build(&other);
    let parsed = parse_table_dump_v2_message(6, Bytes::from(body.clone())).unwrap();
    let TableDumpV2Message::RibGeneric(entries) = parsed else {
        panic!("expected RibGeneric");
    };
    assert_eq!(entries.encode().unwrap(), Bytes::from(body));
}
