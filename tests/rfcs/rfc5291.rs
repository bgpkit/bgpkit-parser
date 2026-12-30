//! Wire-level tests for RFC 5291 Outbound Route Filtering in ROUTE-REFRESH.

use super::common::*;
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::messages::parse_bgp_message;
use bytes::Bytes;

fn route_refresh(afi: u16, subtype: u8, safi: u8, data: &[u8]) -> BgpRouteRefreshMessage {
    let mut body = Vec::new();
    body.extend_from_slice(&afi.to_be_bytes());
    body.push(subtype);
    body.push(safi);
    body.extend_from_slice(data);
    let mut bytes = Bytes::from(bgp_message_wire(BgpMessageType::ROUTE_REFRESH, &body));
    match parse_bgp_message(&mut bytes, false, &AsnLength::Bits32).unwrap() {
        BgpMessage::RouteRefresh(message) => message,
        other => panic!("expected ROUTE-REFRESH, got {other:?}"),
    }
}

fn orf_block(orf_type: u8, entries: &[u8]) -> Vec<u8> {
    let mut out = vec![orf_type];
    out.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    out.extend_from_slice(entries);
    out
}

fn address_prefix_entry(
    first: u8,
    sequence: u32,
    min_len: u8,
    max_len: u8,
    length: u8,
    prefix: &[u8],
) -> Vec<u8> {
    let mut out = vec![first];
    out.extend_from_slice(&sequence.to_be_bytes());
    out.push(min_len);
    out.push(max_len);
    out.push(length);
    out.extend_from_slice(prefix);
    out
}

fn orf_data(when_to_refresh: u8, blocks: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![when_to_refresh];
    for block in blocks {
        out.extend_from_slice(block);
    }
    out
}

#[test]
fn rfc5291_4_2_multiple_orfs_and_entries_decode() {
    let entry1 = address_prefix_entry(0x00, 1, 25, 32, 24, &[203, 0, 113]);
    let entry2 = address_prefix_entry(0x40, 2, 17, 24, 16, &[198, 51]);
    let block1 = orf_block(64, &[entry1.as_slice(), entry2.as_slice()].concat());
    let entry3 = address_prefix_entry(0x20, 3, 25, 32, 24, &[203, 0, 113]);
    let block2 = orf_block(64, &entry3);
    let raw_block = orf_block(128, &[0x00, 0xaa]);
    let data = orf_data(0x01, &[block1.clone(), block2.clone(), raw_block.clone()]);

    let message = route_refresh(1, 0, 1, &data);
    assert_eq!(message.data, data);
    let orfs = message
        .orfs()
        .expect("ORF data parses")
        .expect("ORF data present");
    assert_eq!(orfs.when_to_refresh, 0x01);
    assert_eq!(orfs.orf_blocks.len(), 3);

    let first = &orfs.orf_blocks[0];
    assert_eq!(first.orf_type, 64);
    assert_eq!(first.entries.len(), 2);
    assert_eq!(first.entries[0].action, OrfAction::Add);
    assert_eq!(first.entries[0].match_type, OrfMatch::Permit);
    assert!(matches!(
        &first.entries[0].value,
        RouteRefreshOrfValue::AddressPrefix {
            sequence: 1,
            min_len: 25,
            max_len: 32,
            length: 24,
            ..
        }
    ));
    assert_eq!(first.entries[1].action, OrfAction::Remove);
    assert_eq!(first.entries[1].reserved, 0);

    let second = &orfs.orf_blocks[1];
    assert_eq!(second.entries.len(), 1);
    assert_eq!(second.entries[0].match_type, OrfMatch::Deny);

    // ORF types without a modeled decoder keep their bytes verbatim.
    let third = &orfs.orf_blocks[2];
    assert_eq!(third.orf_type, 128);
    assert!(third.entries.is_empty());
    assert_eq!(third.raw_entries, vec![0x00, 0xaa]);

    assert!(message.validation_warnings().is_empty());

    // Control: a plain ROUTE-REFRESH with no trailing bytes has no ORF data.
    let plain = route_refresh(1, 0, 1, &[]);
    assert!(plain.orfs().unwrap().is_none());
}

#[test]
fn rfc5291_4_3_reserved_bits_are_ignored() {
    // First entry octet 0x1F: Action=0 (ADD), Match=0 (PERMIT), Reserved=0b11111.
    let entry = address_prefix_entry(0x1f, 1, 25, 32, 24, &[203, 0, 113]);
    let message = route_refresh(1, 0, 1, &orf_data(0x01, &[orf_block(64, &entry)]));
    let orfs = message
        .orfs()
        .expect("ORF data parses")
        .expect("ORF data present");
    let parsed = &orfs.orf_blocks[0].entries[0];
    assert_eq!(parsed.action, OrfAction::Add);
    assert_eq!(parsed.match_type, OrfMatch::Permit);
    assert_eq!(parsed.reserved, 0x1f);
    assert!(message.validation_warnings().is_empty());
}
