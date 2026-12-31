//! Wire-level tests for RFC 6397 GEO_PEER_TABLE coordinate validation.

use bgpkit_parser::error::BgpValidationWarning;
use bgpkit_parser::models::*;
use bgpkit_parser::parser::mrt::parse_table_dump_v2_message;
use bytes::Bytes;

/// One GEO_PEER_TABLE body: Collector BGP ID, View Name, collector
/// coordinates, Peer Count and peer entries (RFC 6397 §4.1).
fn geo_table_body(collector_lat: f32, collector_lon: f32, peers: &[(f32, f32)]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[192, 0, 2, 1]); // Collector BGP ID
    body.extend_from_slice(&0u16.to_be_bytes()); // View Name Length (empty)
    body.extend_from_slice(&collector_lat.to_be_bytes());
    body.extend_from_slice(&collector_lon.to_be_bytes());
    body.extend_from_slice(&(peers.len() as u16).to_be_bytes());
    for (lat, lon) in peers {
        body.push(0); // Peer Type: IPv4, 2-octet ASN
        body.extend_from_slice(&[192, 0, 2, 2]); // Peer BGP ID
        body.extend_from_slice(&[198, 51, 100, 1]); // Peer IP Address
        body.extend_from_slice(&64496u16.to_be_bytes()); // Peer AS
        body.extend_from_slice(&lat.to_be_bytes());
        body.extend_from_slice(&lon.to_be_bytes());
    }
    body
}

fn parse_geo_table(body: Vec<u8>) -> GeoPeerTable {
    match parse_table_dump_v2_message(7, Bytes::from(body)).expect("GEO_PEER_TABLE parses") {
        TableDumpV2Message::GeoPeerTable(table) => table,
        other => panic!("expected GeoPeerTable, got {other:?}"),
    }
}

#[test]
fn rfc6397_4_1_2_collector_coordinates_must_not_mix_wgs84_and_nan() {
    let table = parse_geo_table(geo_table_body(42.0, f32::NAN, &[]));
    assert_eq!(
        table.validation_warnings(),
        vec![BgpValidationWarning::GeoPeerTableMixedNanCoordinates { peer_index: None }]
    );
    assert_eq!(
        table.validation_warnings()[0].code(),
        "geo_peer_table_mixed_nan_coordinates"
    );

    // Control: both coordinates finite or both NaN are consistent.
    assert!(parse_geo_table(geo_table_body(42.0, -100.0, &[]))
        .validation_warnings()
        .is_empty());
    assert!(parse_geo_table(geo_table_body(f32::NAN, f32::NAN, &[]))
        .validation_warnings()
        .is_empty());
}

#[test]
fn rfc6397_4_1_5_peer_coordinates_must_not_mix_wgs84_and_nan() {
    let table = parse_geo_table(geo_table_body(42.0, -100.0, &[(f32::NAN, -100.0)]));
    assert_eq!(
        table.validation_warnings(),
        vec![BgpValidationWarning::GeoPeerTableMixedNanCoordinates {
            peer_index: Some(0)
        }]
    );
    assert_eq!(
        table.validation_warnings()[0].code(),
        "geo_peer_table_mixed_nan_coordinates"
    );

    // The second peer is reported by its own index.
    let table = parse_geo_table(geo_table_body(
        42.0,
        -100.0,
        &[(40.0, -74.0), (40.0, f32::NAN)],
    ));
    assert_eq!(
        table.validation_warnings(),
        vec![BgpValidationWarning::GeoPeerTableMixedNanCoordinates {
            peer_index: Some(1)
        }]
    );

    // Control: both peer coordinates finite or both NaN are consistent.
    assert!(
        parse_geo_table(geo_table_body(42.0, -100.0, &[(40.0, -74.0)]))
            .validation_warnings()
            .is_empty()
    );
    assert!(
        parse_geo_table(geo_table_body(42.0, -100.0, &[(f32::NAN, f32::NAN)]))
            .validation_warnings()
            .is_empty()
    );
}
