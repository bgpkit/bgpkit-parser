//! Wire-level tests for RFC 5292 Address-Prefix-Based ORF for BGP-4.

use super::common::*;
use bgpkit_parser::error::BgpValidationWarning;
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

fn orf_message(entries: &[u8]) -> BgpRouteRefreshMessage {
    let mut data = vec![0x01]; // IMMEDIATE
    data.extend_from_slice(&orf_block(64, entries));
    route_refresh(1, 0, 1, &data)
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

fn single_entry(message: &BgpRouteRefreshMessage) -> RouteRefreshOrfEntry {
    let orfs = message
        .orfs()
        .expect("ORF data parses")
        .expect("ORF data present");
    orfs.orf_blocks[0].entries[0].clone()
}

#[test]
fn rfc5292_2_1_maxlen_must_not_exceed_afi_maximum() {
    // Sequence=1, Minlen=8, Maxlen=33, Length=24, Prefix 203.0.113/24.
    let entry = address_prefix_entry(0x00, 1, 25, 33, 24, &[203, 0, 113]);
    let message = orf_message(&entry);
    let parsed = single_entry(&message);
    assert!(matches!(
        parsed.value,
        RouteRefreshOrfValue::AddressPrefix {
            sequence: 1,
            min_len: 25,
            max_len: 33,
            length: 24,
            ..
        }
    ));
    let warnings = message.validation_warnings();
    assert_eq!(
        warnings,
        vec![BgpValidationWarning::RouteRefreshOrfInvalidMaxLen {
            orf_type: 64,
            max_len: 33,
            max_afi_len: 32,
        }]
    );
    assert_eq!(warnings[0].code(), "route_refresh_orf_invalid_max_len");

    // Control: Maxlen 32 is within the IPv4 address length, and Maxlen 0
    // (unspecified) is always accepted.
    for max_len in [32u8, 0] {
        let entry = address_prefix_entry(0x00, 1, 25, max_len, 24, &[203, 0, 113]);
        let message = orf_message(&entry);
        assert!(message.validation_warnings().is_empty());
    }
}

#[test]
fn rfc5292_3_2_address_prefix_orf_type_64_is_decoded() {
    let entry = address_prefix_entry(0x00, 7, 25, 32, 24, &[203, 0, 113]);
    let message = orf_message(&entry);
    let parsed = single_entry(&message);
    match parsed.value {
        RouteRefreshOrfValue::AddressPrefix {
            sequence,
            min_len,
            max_len,
            length,
            prefix,
        } => {
            assert_eq!(sequence, 7);
            assert_eq!(min_len, 25);
            assert_eq!(max_len, 32);
            assert_eq!(length, 24);
            assert_eq!(prefix.prefix.prefix_len(), 24);
        }
        other => panic!("expected AddressPrefix, got {other:?}"),
    }
    // The raw ROUTE-REFRESH data is preserved for lossless re-encoding.
    assert_eq!(message.data[0], 0x01);
    assert_eq!(message.data[1], 64);
}

#[test]
fn rfc5292_3_3_length_20_three_octet_prefix() {
    // Length 20 with a 3-octet Prefix field (4 trailing bits).
    let entry = address_prefix_entry(0x00, 1, 21, 32, 20, &[203, 0, 112]);
    let message = orf_message(&entry);
    let parsed = single_entry(&message);
    let RouteRefreshOrfValue::AddressPrefix { prefix, .. } = parsed.value else {
        panic!("expected AddressPrefix");
    };
    assert_eq!(
        prefix.prefix,
        "203.0.112.0/20".parse::<ipnet::IpNet>().unwrap()
    );
}

#[test]
fn rfc5292_3_4_trailing_bits_are_irrelevant() {
    // Same Length=20 entry with trailing bits 0000 and 1111.
    let zero_padding = orf_message(&address_prefix_entry(0x00, 1, 21, 32, 20, &[203, 0, 112]));
    let one_padding = orf_message(&address_prefix_entry(0x00, 1, 21, 32, 20, &[203, 0, 127]));
    let RouteRefreshOrfValue::AddressPrefix { prefix: p0, .. } = single_entry(&zero_padding).value
    else {
        panic!("expected AddressPrefix");
    };
    let RouteRefreshOrfValue::AddressPrefix { prefix: p1, .. } = single_entry(&one_padding).value
    else {
        panic!("expected AddressPrefix");
    };
    assert_eq!(p0, p1);
    assert_eq!(p0.prefix, "203.0.112.0/20".parse::<ipnet::IpNet>().unwrap());
}

#[test]
fn rfc5292_2_unmodeled_afi_opaque_orf_block_is_not_malformed() {
    // AFI 25 with a raw (non-64) ORF block: the opaque block stays readable and
    // no RouteRefreshOrfMalformed warning is emitted.
    let data = vec![0x01, 0x80, 0x00, 0x02, 0x00, 0x00];
    let message = route_refresh(25, 0, 1, &data);
    let orfs = message
        .orfs()
        .expect("opaque ORF block parses")
        .expect("ORF data present");
    assert_eq!(orfs.orf_blocks[0].orf_type, 128);
    assert!(message.validation_warnings().is_empty());
}

#[test]
fn rfc5292_2_minlen_above_afi_maximum_is_flagged() {
    // Length 24, Minlen 33, Maxlen 0: Minlen exceeds the IPv4 host length.
    let entry = address_prefix_entry(0x00, 1, 33, 0, 24, &[203, 0, 113]);
    let message = orf_message(&entry);
    let warnings = message.validation_warnings();
    assert!(
        warnings.iter().any(|w| matches!(
            w,
            BgpValidationWarning::RouteRefreshOrfInvalidMaxLen {
                max_len: 33,
                max_afi_len: 32,
                ..
            }
        )),
        "unexpected warnings: {warnings:?}"
    );
}
