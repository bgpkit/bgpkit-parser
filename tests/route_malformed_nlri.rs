//! Malformed classic NLRI in a BGP UPDATE is tolerated by the route iterator the same way the
//! element iterators tolerate it: the well-formed sections of the record still yield routes.

use bgpkit_parser::models::*;
use bgpkit_parser::BgpkitParser;
use std::io::Cursor;
use std::str::FromStr;

fn bgp4mp_update_wire(withdrawn: &[u8], attrs: &[u8], announced: &[u8]) -> Vec<u8> {
    let mut update = Vec::new();
    update.extend_from_slice(&(withdrawn.len() as u16).to_be_bytes());
    update.extend_from_slice(withdrawn);
    update.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    update.extend_from_slice(attrs);
    update.extend_from_slice(announced);

    let mut bgp_message = vec![0xff; 16];
    bgp_message.extend_from_slice(&((19 + update.len()) as u16).to_be_bytes());
    bgp_message.push(BgpMessageType::UPDATE as u8);
    bgp_message.extend_from_slice(&update);

    let mut body = Vec::new();
    body.extend_from_slice(&64496u32.to_be_bytes());
    body.extend_from_slice(&64497u32.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&1u16.to_be_bytes());
    body.extend_from_slice(&[192, 0, 2, 1]);
    body.extend_from_slice(&[192, 0, 2, 2]);
    body.extend_from_slice(&bgp_message);

    let header = CommonHeader {
        timestamp: 1_700_000_000,
        microsecond_timestamp: None,
        entry_type: EntryType::BGP4MP,
        entry_subtype: Bgp4MpType::MessageAs4 as u16,
        length: body.len() as u32,
    };
    let mut wire = header.encode().to_vec();
    wire.extend_from_slice(&body);
    wire
}

#[test]
fn route_iterators_keep_valid_sections_when_classic_nlri_is_malformed() {
    // Valid /24 withdrawn prefix, no attributes, then an announced prefix whose length byte (33)
    // exceeds the 32-bit IPv4 prefix length.
    let wire = bgp4mp_update_wire(&[24, 203, 0, 113], &[], &[33, 192, 0, 2, 1]);

    let expected = NetworkPrefix::from_str("203.0.113.0/24").unwrap();

    let routes: Vec<BgpRouteElem> = BgpkitParser::from_reader(Cursor::new(wire.clone()))
        .into_route_iter()
        .collect();
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].elem_type, ElemType::WITHDRAW);
    assert_eq!(routes[0].prefix, expected);

    let fallible: Vec<Result<BgpRouteElem, _>> =
        BgpkitParser::from_reader(Cursor::new(wire.clone()))
            .into_fallible_route_iter()
            .collect();
    assert_eq!(fallible.len(), 1);
    assert_eq!(fallible[0].as_ref().unwrap().prefix, expected);

    // The element path treats the same record the same way.
    let elems: Vec<BgpElem> = BgpkitParser::from_reader(Cursor::new(wire))
        .into_elem_iter()
        .collect();
    assert_eq!(elems.len(), 1);
    assert_eq!(elems[0].prefix, expected);
    assert_eq!(elems[0].elem_type, ElemType::WITHDRAW);
}
