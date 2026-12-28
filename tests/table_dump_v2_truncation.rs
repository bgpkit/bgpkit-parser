//! A TABLE_DUMP_V2 RIB record whose entry list is cut short is a record-level parse error on
//! every decoder path (owned records, elements, borrowed view, routes) instead of silently
//! returning the entries that happened to fit.

use bgpkit_parser::models::*;
use bgpkit_parser::{BgpkitParser, ParserError};
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr};

fn peer_table_record() -> Vec<u8> {
    let mut table = PeerIndexTable::default();
    table
        .add_peer(Peer::new(
            Ipv4Addr::new(192, 0, 2, 1),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            Asn::new_32bit(64501),
        ))
        .unwrap();
    let record = MrtRecord {
        common_header: CommonHeader {
            timestamp: 1_700_000_000,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP_V2,
            entry_subtype: TableDumpV2Type::PeerIndexTable as u16,
            length: 0,
        },
        message: MrtMessage::TableDumpV2Message(TableDumpV2Message::PeerIndexTable(table)),
    };
    record.encode().unwrap().to_vec()
}

fn mrt_record(entry_type: u16, subtype: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + body.len());
    out.extend_from_slice(&1_700_000_000u32.to_be_bytes());
    out.extend_from_slice(&entry_type.to_be_bytes());
    out.extend_from_slice(&subtype.to_be_bytes());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn attributes() -> Attributes {
    let mut attrs = Attributes::default();
    attrs.add_attr(AttributeValue::Origin(Origin::IGP).into());
    attrs.add_attr(AttributeValue::AsPath(AsPath::from_sequence([64501, 174])).into());
    attrs
}

fn entry_bytes(peer_index: u16, time: u32, attrs: &Attributes) -> Vec<u8> {
    let attr_bytes = attrs.encode(AsnLength::Bits32).unwrap();
    let mut entry = Vec::with_capacity(8 + attr_bytes.len());
    entry.extend_from_slice(&peer_index.to_be_bytes());
    entry.extend_from_slice(&time.to_be_bytes());
    entry.extend_from_slice(&(attr_bytes.len() as u16).to_be_bytes());
    entry.extend_from_slice(&attr_bytes);
    entry
}

fn rib_v4_body(entry_count: u16, entry_bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&1u32.to_be_bytes()); // sequence number
    body.push(24); // prefix length
    body.extend_from_slice(&[203, 0, 113]);
    body.extend_from_slice(&entry_count.to_be_bytes());
    body.extend_from_slice(entry_bytes);
    body
}

fn complete_wire() -> Vec<u8> {
    let mut wire = peer_table_record();
    let entries = entry_bytes(0, 1_699_999_999, &attributes());
    let body = rib_v4_body(1, &entries);
    wire.extend_from_slice(&mrt_record(
        EntryType::TABLE_DUMP_V2 as u16,
        TableDumpV2Type::RibIpv4Unicast as u16,
        &body,
    ));
    wire
}

fn assert_record_rejected(wire: &[u8]) {
    // Record iterators: the peer table parses, the RIB record fails.
    let records: Vec<_> = BgpkitParser::from_reader(Cursor::new(wire.to_vec()))
        .into_fallible_record_iter()
        .collect();
    assert_eq!(records.len(), 2);
    assert!(records[0].is_ok());
    match &records[1] {
        Err(e) => assert!(
            matches!(e.error, ParserError::TruncatedMsg(_)),
            "expected TruncatedMsg, got {:?}",
            e.error
        ),
        Ok(record) => panic!("truncated RIB record parsed as {record:?}"),
    }
    assert_eq!(
        BgpkitParser::from_reader(Cursor::new(wire.to_vec()))
            .into_record_iter()
            .count(),
        1
    );

    // Owned element iterators: the failing record yields no elements.
    assert_eq!(
        BgpkitParser::from_reader(Cursor::new(wire.to_vec()))
            .into_elem_iter()
            .count(),
        0
    );
    let fallible: Vec<_> = BgpkitParser::from_reader(Cursor::new(wire.to_vec()))
        .into_fallible_elem_iter()
        .collect();
    assert_eq!(fallible.len(), 1);
    assert!(matches!(
        &fallible[0],
        Err(e) if matches!(e.error, ParserError::TruncatedMsg(_))
    ));

    // Borrowed element view: no partial batch for the bad record.
    let mut parser = BgpkitParser::from_reader(Cursor::new(wire.to_vec()));
    let mut borrowed = 0usize;
    while let Some(batch) = parser.next_record_elems() {
        borrowed += batch.iter().count();
    }
    assert_eq!(borrowed, 0);

    // Route iterators: an Err, not a truncated route list.
    assert_eq!(
        BgpkitParser::from_reader(Cursor::new(wire.to_vec()))
            .into_route_iter()
            .count(),
        0
    );
    let routes: Vec<_> = BgpkitParser::from_reader(Cursor::new(wire.to_vec()))
        .into_fallible_route_iter()
        .collect();
    assert_eq!(routes.len(), 1);
    assert!(matches!(
        &routes[0],
        Err(e) if matches!(e.error, ParserError::TruncatedMsg(_))
    ));
}

#[test]
fn complete_rib_record_yields_one_element_on_every_path() {
    let wire = complete_wire();
    assert_eq!(
        BgpkitParser::from_reader(Cursor::new(wire.clone()))
            .into_elem_iter()
            .count(),
        1
    );
    assert_eq!(
        BgpkitParser::from_reader(Cursor::new(wire.clone()))
            .into_route_iter()
            .count(),
        1
    );
    let mut parser = BgpkitParser::from_reader(Cursor::new(wire));
    let mut borrowed = 0usize;
    while let Some(batch) = parser.next_record_elems() {
        borrowed += batch.iter().count();
    }
    assert_eq!(borrowed, 1);
}

#[test]
fn truncated_rib_entry_header_rejects_the_record_on_every_path() {
    let mut wire = peer_table_record();
    let entry = entry_bytes(0, 1_699_999_999, &attributes());
    let mut entries = entry;
    entries.extend_from_slice(&[0, 0, 0, 0]); // 4 of the 8 header bytes of a second entry
    let body = rib_v4_body(2, &entries);
    wire.extend_from_slice(&mrt_record(
        EntryType::TABLE_DUMP_V2 as u16,
        TableDumpV2Type::RibIpv4Unicast as u16,
        &body,
    ));
    assert_record_rejected(&wire);
}

#[test]
fn truncated_rib_entry_attributes_reject_the_record_on_every_path() {
    let mut wire = peer_table_record();
    let entry = entry_bytes(0, 1_699_999_999, &attributes());
    let mut entries = entry;
    // Second entry: complete header declaring a 40-byte attribute block, only 4 bytes present.
    entries.extend_from_slice(&0u16.to_be_bytes());
    entries.extend_from_slice(&1_700_000_000u32.to_be_bytes());
    entries.extend_from_slice(&40u16.to_be_bytes());
    entries.extend_from_slice(&[0x40, 1, 1, 0]);
    let body = rib_v4_body(2, &entries);
    wire.extend_from_slice(&mrt_record(
        EntryType::TABLE_DUMP_V2 as u16,
        TableDumpV2Type::RibIpv4Unicast as u16,
        &body,
    ));
    assert_record_rejected(&wire);
}

#[test]
fn unreadable_rib_entry_attribute_header_rejects_the_record_on_every_path() {
    let mut wire = peer_table_record();
    let entry = entry_bytes(0, 1_699_999_999, &attributes());
    let mut entries = entry;
    // Second entry: the 8-byte entry header and its 3-byte attribute block both fit in the
    // record, but the block starts an extended-length attribute header that lacks the second
    // length octet ([0x10, 0x01, 0x00]). The attribute walker cannot frame it.
    entries.extend_from_slice(&0u16.to_be_bytes());
    entries.extend_from_slice(&1_700_000_000u32.to_be_bytes());
    entries.extend_from_slice(&3u16.to_be_bytes());
    entries.extend_from_slice(&[0x10, 0x01, 0x00]);
    let body = rib_v4_body(2, &entries);
    wire.extend_from_slice(&mrt_record(
        EntryType::TABLE_DUMP_V2 as u16,
        TableDumpV2Type::RibIpv4Unicast as u16,
        &body,
    ));
    assert_record_rejected(&wire);
}
