//! MRT diagnostic export behavior: unified sink, offsets, filters, errors,
//! diagnostic iterator parity, and the CLI JSONL writer.

use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::*;
use bgpkit_parser::{
    BgpkitParser, DiagnosticSeverity, DiagnosticSink, DiagnosticStats, DiagnosticUnit,
    ParserDiagnostic, ParserError,
};
use bytes::Bytes;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

fn build_update(attrs: &[u8], announced: &[u8]) -> Bytes {
    let mut msg = Vec::new();
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    msg.extend_from_slice(attrs);
    msg.extend_from_slice(announced);
    Bytes::from(msg)
}

fn bgp4mp_record(timestamp: u32, bgp_message: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&64496u32.to_be_bytes());
    body.extend_from_slice(&64497u32.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&1u16.to_be_bytes());
    body.extend_from_slice(&[192, 0, 2, 1]);
    body.extend_from_slice(&[192, 0, 2, 2]);
    body.extend_from_slice(bgp_message);

    let header = CommonHeader {
        timestamp,
        microsecond_timestamp: None,
        entry_type: EntryType::BGP4MP,
        entry_subtype: Bgp4MpType::MessageAs4 as u16,
        length: body.len() as u32,
    };
    let mut wire = header.encode().to_vec();
    wire.extend_from_slice(&body);
    wire
}

fn bgp_update_wire(attrs: &[u8], announced: &[u8]) -> Vec<u8> {
    let body = build_update(attrs, announced);
    let mut msg = vec![0xFF; 16];
    msg.extend_from_slice(&((19 + body.len()) as u16).to_be_bytes());
    msg.push(BgpMessageType::UPDATE as u8);
    msg.extend_from_slice(&body);
    msg
}

fn clean_attrs() -> Vec<u8> {
    vec![
        0x40, 0x01, 0x01, 0x00, 0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xFB, 0xF0, 0x40, 0x03,
        0x04, 192, 0, 2, 254,
    ]
}

fn as0_warning_attrs() -> Vec<u8> {
    vec![
        0x40, 0x01, 0x01, 0x00, // AS_SEQUENCE [64496, 0]
        0x40, 0x02, 0x0A, 0x02, 0x02, 0x00, 0x00, 0xFB, 0xF0, 0x00, 0x00, 0x00, 0x00, 0x40, 0x03,
        0x04, 192, 0, 2, 254,
    ]
}

fn prefixed_warning_record(timestamp: u32, last_octet: u8) -> Vec<u8> {
    let announced = [24, 203, 0, last_octet];
    bgp4mp_record(
        timestamp,
        &bgp_update_wire(&as0_warning_attrs(), &announced),
    )
}

fn clean_record(timestamp: u32, last_octet: u8) -> Vec<u8> {
    let announced = [24, 203, 0, last_octet];
    bgp4mp_record(timestamp, &bgp_update_wire(&clean_attrs(), &announced))
}

fn malformed_body_record(timestamp: u32) -> Vec<u8> {
    // A complete BGP4MP envelope whose embedded BGP message header declares
    // an illegal length (< 19). The MRT framing is complete, so the record
    // boundary is known and the iterator continues after it.
    let mut bgp = vec![0xFF; 16];
    bgp.extend_from_slice(&18u16.to_be_bytes());
    bgp.push(BgpMessageType::UPDATE as u8);
    bgp4mp_record(timestamp, &bgp)
}

#[derive(Default)]
struct CollectSink {
    items: Mutex<Vec<ParserDiagnostic>>,
    accept: Option<DiagnosticSeverity>,
}

impl CollectSink {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn only(severity: DiagnosticSeverity) -> Arc<Self> {
        Arc::new(Self {
            items: Mutex::new(Vec::new()),
            accept: Some(severity),
        })
    }

    fn items(&self) -> Vec<ParserDiagnostic> {
        self.items.lock().unwrap().clone()
    }
}

impl DiagnosticSink for CollectSink {
    fn emit(&self, diagnostic: &ParserDiagnostic) {
        self.items.lock().unwrap().push(diagnostic.clone());
    }

    fn accepts(&self, severity: DiagnosticSeverity) -> bool {
        self.accept.is_none_or(|accepted| accepted == severity)
    }
}

#[test]
fn sink_matches_diagnostic_iterator_and_offsets() {
    let first = prefixed_warning_record(1_700_000_000, 113);
    let second = clean_record(1_700_000_001, 114);
    let mut input = first;
    input.extend_from_slice(&second);

    let sink = CollectSink::new();
    let parser = BgpkitParser::from_reader(Cursor::new(input.clone()))
        .with_diagnostic_source("fixture.mrt")
        .with_diagnostic_sink(sink.clone());
    let records: Vec<_> = parser.into_record_iter().collect();
    assert_eq!(records.len(), 2);

    let diagnostics = sink.items();
    assert_eq!(diagnostics.len(), 1);
    let diagnostic = &diagnostics[0];
    assert_eq!(diagnostic.severity, DiagnosticSeverity::Warning);
    assert_eq!(diagnostic.code, "as_path_contains_as0");
    assert_eq!(diagnostic.file.as_deref(), Some("fixture.mrt"));
    assert_eq!(diagnostic.record_index, 0);
    assert_eq!(diagnostic.record_offset, 0);
    assert_eq!(diagnostic.byte_offset, 0);
    assert!(diagnostic.byte_length.is_none());
    assert_eq!(diagnostic.timestamp, Some(1_700_000_000));
    assert_eq!(diagnostic.record_type, Some(EntryType::BGP4MP as u16));
    assert_eq!(
        diagnostic.record_subtype,
        Some(Bgp4MpType::MessageAs4 as u16)
    );
    assert!(matches!(
        diagnostic.details,
        Some(bgpkit_parser::DiagnosticDetails::Validation { .. })
    ));

    // The diagnostic iterator's warning list must match the sink's codes.
    let iterator_warnings: Vec<_> = BgpkitParser::from_reader(Cursor::new(input))
        .into_diagnostic_iter()
        .filter_map(|event| match event {
            bgpkit_parser::DiagnosticEvent::Record { warnings, .. } => Some(warnings),
            _ => None,
        })
        .flatten()
        .map(|warning| warning.code())
        .collect();
    assert_eq!(iterator_warnings, vec!["as_path_contains_as0"]);

    // A clean record occupies index 0 and advances the stream offset before
    // the following warning record is reported.
    let sink2 = CollectSink::new();
    let first_clean = clean_record(1_700_000_003, 116);
    let first_clean_len = first_clean.len() as u64;
    let mut input2 = first_clean;
    input2.extend_from_slice(&prefixed_warning_record(1_700_000_002, 115));
    let parser2 =
        BgpkitParser::from_reader(Cursor::new(input2)).with_diagnostic_sink(sink2.clone());
    let _ = parser2.into_record_iter().count();
    let diagnostics2 = sink2.items();
    assert_eq!(diagnostics2.len(), 1);
    assert_eq!(diagnostics2[0].record_index, 1);
    assert_eq!(diagnostics2[0].record_offset, first_clean_len);
}

fn open_bad_marker_record(timestamp: u32) -> Vec<u8> {
    let body: Vec<u8> = vec![4, 0xFC, 0x00, 0x00, 180, 192, 0, 2, 1, 0];
    let mut msg = vec![0xFF; 16];
    msg[0] = 0xFE;
    msg.extend_from_slice(&((19 + body.len()) as u16).to_be_bytes());
    msg.push(BgpMessageType::OPEN as u8);
    msg.extend_from_slice(&body);
    bgp4mp_record(timestamp, &msg)
}

#[test]
fn non_update_header_warnings_reach_sink() {
    let sink = CollectSink::new();
    let parser = BgpkitParser::from_reader(Cursor::new(open_bad_marker_record(1_700_000_000)))
        .with_diagnostic_sink(sink.clone());
    let records: Vec<_> = parser.into_record_iter().collect();
    assert_eq!(records.len(), 1);
    let diagnostics = sink.items();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(
        diagnostics[0].code,
        BgpValidationWarning::MessageHeaderConnectionNotSynchronized.code()
    );
    assert_eq!(diagnostics[0].record_type, Some(EntryType::BGP4MP as u16));
}

#[test]
fn filtered_elem_iterator_still_reports_all_record_warnings() {
    let included = prefixed_warning_record(1_700_000_000, 113);
    let excluded = prefixed_warning_record(1_700_000_001, 200);
    let mut input = included;
    input.extend_from_slice(&excluded);

    let sink = CollectSink::new();
    let parser = BgpkitParser::from_reader(Cursor::new(input))
        .add_filter("prefix", "203.0.113.0/24")
        .unwrap()
        .with_diagnostic_sink(sink.clone());
    let elems: Vec<_> = parser.into_elem_iter().collect();
    assert!(!elems.is_empty());
    assert!(elems
        .iter()
        .all(|elem| elem.prefix.prefix == "203.0.113.0/24".parse().unwrap()));

    let diagnostics = sink.items();
    assert_eq!(diagnostics.len(), 2);
    assert_eq!(diagnostics[0].record_index, 0);
    assert_eq!(diagnostics[1].record_index, 1);
    assert!(diagnostics
        .iter()
        .all(|diagnostic| diagnostic.code == "as_path_contains_as0"));
}

#[test]
fn parse_error_and_next_record_offsets_are_reported() {
    let bad = malformed_body_record(1_700_000_000);
    let bad_len = bad.len();
    let good = clean_record(1_700_000_001, 113);
    let mut input = bad;
    input.extend_from_slice(&good);

    let sink = CollectSink::new();
    let parser = BgpkitParser::from_reader(Cursor::new(input)).with_diagnostic_sink(sink.clone());
    let results: Vec<_> = parser.into_fallible_record_iter().collect();
    assert_eq!(results.len(), 2);
    assert!(results[0].is_err());
    assert!(results[1].is_ok());

    let diagnostics = sink.items();
    assert_eq!(diagnostics.len(), 1);
    let diagnostic = &diagnostics[0];
    assert_eq!(diagnostic.severity, DiagnosticSeverity::Error);
    assert_eq!(diagnostic.code, "parse_error");
    assert_eq!(diagnostic.record_index, 0);
    assert_eq!(diagnostic.record_offset, 0);
    assert_eq!(diagnostic.timestamp, Some(1_700_000_000));
    assert_eq!(diagnostic.record_type, Some(EntryType::BGP4MP as u16));
    assert!(diagnostic.details.is_none());
    assert_eq!(diagnostic.byte_offset, 0);
    assert!(bad_len > 0);
}

#[test]
fn sink_accepts_can_filter_by_severity() {
    let input = {
        let mut bytes = malformed_body_record(1_700_000_000);
        bytes.extend_from_slice(&prefixed_warning_record(1_700_000_001, 113));
        bytes
    };
    let sink = CollectSink::only(DiagnosticSeverity::Error);
    let parser = BgpkitParser::from_reader(Cursor::new(input)).with_diagnostic_sink(sink.clone());
    let _ = parser.into_fallible_record_iter().count();
    let diagnostics = sink.items();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].severity, DiagnosticSeverity::Error);
}

#[test]
fn diagnostic_iterator_dissection_emits_spans_once() {
    let input = prefixed_warning_record(1_700_000_000, 113);
    let sink = CollectSink::new();
    let parser = BgpkitParser::from_reader(Cursor::new(input)).with_diagnostic_sink(sink.clone());
    let events: Vec<_> = parser.into_diagnostic_iter().with_dissection().collect();
    assert_eq!(events.len(), 1);
    let bgpkit_parser::DissectedDiagnosticEvent::Record {
        diagnostics: event_diagnostics,
        ..
    } = &events[0]
    else {
        panic!("expected dissected record event");
    };
    assert_eq!(event_diagnostics.len(), 1);
    assert_eq!(event_diagnostics[0].peer_asn, Some(64496));
    let diagnostics = sink.items();
    assert_eq!(diagnostics.len(), 1);
    let diagnostic = &diagnostics[0];
    assert_eq!(diagnostic.code, "as_path_contains_as0");
    assert!(diagnostic.byte_offset >= diagnostic.record_offset);
    assert!(diagnostic.byte_length.is_some());
}

#[test]
fn midstream_sink_uses_true_record_index_and_offset() {
    let first = clean_record(1_700_000_000, 113);
    let first_len = first.len() as u64;
    let mut input = first;
    input.extend_from_slice(&prefixed_warning_record(1_700_000_001, 114));
    let mut parser = BgpkitParser::from_reader(Cursor::new(input));
    assert!(parser.next_record().is_ok());
    let sink = CollectSink::new();
    parser.set_diagnostic_sink(Some(sink.clone()));
    assert!(parser.next_record().is_ok());
    let diagnostics = sink.items();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].record_index, 1);
    assert_eq!(diagnostics[0].record_offset, first_len);
}

#[test]
fn sink_disables_borrowed_counting_paths_without_consuming_records() {
    let input = clean_record(1_700_000_000, 113);
    let sink = CollectSink::new();
    let mut parser =
        BgpkitParser::from_reader(Cursor::new(input)).with_diagnostic_sink(sink.clone());
    assert!(parser.count_elems().is_none());
    assert!(parser.next_record_elems().is_none());
    // next_record_elems refused before reading, so the first record remains.
    let record = parser.next_record().unwrap();
    assert_eq!(record.common_header.timestamp, 1_700_000_000);
    assert!(sink.items().is_empty());
}

#[test]
fn recovering_iterator_preserves_midstream_offset_and_index() {
    let first = clean_record(1_700_000_000, 113);
    let first_len = first.len() as u64;
    let mut input = first;
    input.extend_from_slice(&prefixed_warning_record(1_700_000_001, 114));
    let mut parser = BgpkitParser::from_reader(Cursor::new(input));
    assert!(parser.next_record().is_ok());
    let sink = CollectSink::new();
    parser.set_diagnostic_sink(Some(sink.clone()));
    let mut recovering = parser.into_recovering_record_iter(Default::default());
    assert!(recovering.next().is_some());
    let diagnostics = sink.items();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].record_index, 1);
    assert_eq!(diagnostics[0].record_offset, first_len);
}

#[test]
fn lean_diagnostic_iterator_emits_once_to_sink() {
    let input = prefixed_warning_record(1_700_000_000, 113);
    let sink = CollectSink::new();
    let parser = BgpkitParser::from_reader(Cursor::new(input)).with_diagnostic_sink(sink.clone());
    let events: Vec<_> = parser.into_diagnostic_iter().collect();
    assert_eq!(events.len(), 1);
    let diagnostics = sink.items();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].record_index, 0);
    assert_eq!(diagnostics[0].byte_offset, 0);
    assert!(diagnostics[0].byte_length.is_none());
}

fn rib_afi_warning_wire() -> Vec<u8> {
    rib_afi_warning_wire_for(64501, Ipv4Addr::new(198, 51, 100, 1))
}

fn rib_afi_warning_wire_for(asn: u32, peer_ip: Ipv4Addr) -> Vec<u8> {
    let mut peer_table = PeerIndexTable::default();
    peer_table
        .add_peer(Peer::new(
            Ipv4Addr::new(192, 0, 2, 1),
            IpAddr::V4(peer_ip),
            Asn::new_32bit(asn),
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
    let attrs = as0_warning_attrs();
    let mut body = Vec::new();
    body.extend_from_slice(&1u32.to_be_bytes());
    body.push(24);
    body.extend_from_slice(&[203, 0, 113]);
    body.extend_from_slice(&1u16.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&1_700_000_000u32.to_be_bytes());
    body.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    body.extend_from_slice(&attrs);
    let header = CommonHeader {
        timestamp: 1_700_000_000,
        microsecond_timestamp: None,
        entry_type: EntryType::TABLE_DUMP_V2,
        entry_subtype: TableDumpV2Type::RibIpv4Unicast as u16,
        length: body.len() as u32,
    };
    wire.extend_from_slice(&header.encode());
    wire.extend_from_slice(&body);
    wire
}

#[test]
fn rib_entry_diagnostics_carry_peer_and_entry_context() {
    let wire = rib_afi_warning_wire();
    let events: Vec<_> = BgpkitParser::from_reader(Cursor::new(wire.clone()))
        .into_diagnostic_iter()
        .collect();
    let record_event = events.iter().find(|event| {
        matches!(
            event,
            bgpkit_parser::DiagnosticEvent::Record { record, .. }
                if matches!(
                    record.message,
                    MrtMessage::TableDumpV2Message(TableDumpV2Message::RibAfi(_))
                )
        )
    });
    let Some(bgpkit_parser::DiagnosticEvent::Record { diagnostics, .. }) = record_event else {
        panic!("missing RIB record event");
    };
    assert_eq!(diagnostics.len(), 1);
    let diagnostic = &diagnostics[0];
    assert_eq!(diagnostic.peer_asn, Some(64501));
    assert_eq!(diagnostic.peer_ip, Some("198.51.100.1".parse().unwrap()));
    assert_eq!(diagnostic.peer_index, Some(0));
    assert_eq!(diagnostic.entry_index, Some(0));
    assert_eq!(diagnostic.prefix.unwrap().to_string(), "203.0.113.0/24");
    assert_eq!(diagnostic.code, "as_path_contains_as0");

    let stats = Arc::new(DiagnosticStats::new(Some("rib.mrt".to_string())));
    let parser = BgpkitParser::from_reader(Cursor::new(wire)).with_diagnostic_sink(stats.clone());
    assert_eq!(parser.into_record_iter().count(), 2);
    let rows = stats.rows();
    assert!(rows.iter().any(|row| matches!(
        row,
        bgpkit_parser::DiagnosticStatRow::Total {
            unit: DiagnosticUnit::RibEntry,
            peer_asn: Some(64501),
            peer_ip: Some(_),
            total: 1,
            ..
        }
    )));
    assert!(rows.iter().any(|row| matches!(
        row,
        bgpkit_parser::DiagnosticStatRow::Warning {
            unit: DiagnosticUnit::RibEntry,
            peer_asn: Some(64501),
            code: "as_path_contains_as0",
            warnings: 1,
            affected: 1,
            total: 1,
            ..
        }
    )));
}

fn geo_peer_warning_wire() -> Vec<u8> {
    let table = GeoPeerTable {
        collector_bgp_id: Ipv4Addr::new(192, 0, 2, 1),
        view_name: "test".to_string(),
        collector_latitude: 0.0,
        collector_longitude: 0.0,
        geo_peers: vec![GeoPeer::new(
            Peer::new(
                Ipv4Addr::new(192, 0, 2, 2),
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
                Asn::new_32bit(64502),
            ),
            f32::NAN,
            0.0,
        )],
    };
    MrtRecord {
        common_header: CommonHeader {
            timestamp: 1_700_000_000,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP_V2,
            entry_subtype: TableDumpV2Type::GeoPeerTable as u16,
            length: 0,
        },
        message: MrtMessage::TableDumpV2Message(TableDumpV2Message::GeoPeerTable(table)),
    }
    .encode()
    .unwrap()
    .to_vec()
}

#[test]
fn stats_sink_counts_geo_peer_warning_with_peer_total() {
    let stats = Arc::new(DiagnosticStats::new(Some("geo.mrt".to_string())));
    let parser = BgpkitParser::from_reader(Cursor::new(geo_peer_warning_wire()))
        .with_diagnostic_sink(stats.clone());
    assert_eq!(parser.into_record_iter().count(), 1);
    let rows = stats.rows();
    assert!(rows.iter().any(|row| matches!(
        row,
        bgpkit_parser::DiagnosticStatRow::Total {
            unit: DiagnosticUnit::Other,
            peer_asn: Some(64502),
            peer_index: Some(0),
            total: 1,
            ..
        }
    )));
    assert!(rows.iter().any(|row| matches!(
        row,
        bgpkit_parser::DiagnosticStatRow::Warning {
            unit: DiagnosticUnit::Other,
            peer_asn: Some(64502),
            peer_index: Some(0),
            code: "geo_peer_table_mixed_nan_coordinates",
            warnings: 1,
            affected: 1,
            total: 1,
            ..
        }
    )));
}

#[test]
fn stats_sink_resolves_peers_when_attached_midstream() {
    let wire = rib_afi_warning_wire();
    let mut parser = BgpkitParser::from_reader(Cursor::new(wire));
    assert!(parser.next_record().is_ok()); // consumes PeerIndexTable
    let stats = Arc::new(DiagnosticStats::new(Some("rib.mrt".to_string())));
    parser.set_diagnostic_sink(Some(stats.clone()));
    assert_eq!(parser.into_record_iter().count(), 1);
    let rows = stats.rows();
    assert!(rows.iter().any(|row| matches!(
        row,
        bgpkit_parser::DiagnosticStatRow::Total {
            unit: DiagnosticUnit::RibEntry,
            peer_asn: Some(64501),
            total: 1,
            ..
        }
    )));
    assert!(rows.iter().any(|row| matches!(
        row,
        bgpkit_parser::DiagnosticStatRow::Warning {
            unit: DiagnosticUnit::RibEntry,
            peer_asn: Some(64501),
            total: 1,
            ..
        }
    )));
}

#[derive(Default)]
struct RecordCountingSink {
    records: AtomicUsize,
    warnings: AtomicUsize,
    accepts_warning: AtomicBool,
}

impl DiagnosticSink for RecordCountingSink {
    fn emit(&self, _diagnostic: &ParserDiagnostic) {
        self.warnings.fetch_add(1, Ordering::Relaxed);
    }

    fn accepts(&self, severity: DiagnosticSeverity) -> bool {
        severity != DiagnosticSeverity::Warning || self.accepts_warning.load(Ordering::Relaxed)
    }

    fn emit_record(
        &self,
        _record: &MrtRecord,
        diagnostics: &[ParserDiagnostic],
        _peer_table: &std::collections::HashMap<u16, Peer>,
    ) {
        self.records.fetch_add(1, Ordering::Relaxed);
        if self.accepts(DiagnosticSeverity::Warning) {
            self.warnings
                .fetch_add(diagnostics.len(), Ordering::Relaxed);
        }
    }
}

#[test]
fn record_callback_runs_even_when_warning_level_is_not_accepted() {
    let input = prefixed_warning_record(1_700_000_000, 113);
    for diagnostic_mode in [false, true] {
        let sink = Arc::new(RecordCountingSink::default());
        let parser = BgpkitParser::from_reader(Cursor::new(input.clone()))
            .with_diagnostic_sink(sink.clone());
        if diagnostic_mode {
            assert_eq!(parser.into_diagnostic_iter().count(), 1);
        } else {
            assert_eq!(parser.into_record_iter().count(), 1);
        }
        assert_eq!(sink.records.load(Ordering::Relaxed), 1);
        assert_eq!(sink.warnings.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn stats_sink_counts_error_rows() {
    let stats = Arc::new(DiagnosticStats::new(Some("bad.mrt".to_string())));
    let parser = BgpkitParser::from_reader(Cursor::new(malformed_body_record(1_700_000_000)))
        .with_diagnostic_sink(stats.clone());
    let _ = parser.into_fallible_record_iter().count();
    let rows = stats.rows();
    assert!(rows.iter().any(|row| matches!(
        row,
        bgpkit_parser::DiagnosticStatRow::Error {
            code: "parse_error",
            count: 1,
            ..
        }
    )));
}

#[test]
fn shared_stats_keeps_peer_tables_local_to_each_parser() {
    let stats = Arc::new(DiagnosticStats::new(Some("shared".to_string())));
    for (asn, ip) in [
        (64501, Ipv4Addr::new(198, 51, 100, 1)),
        (64503, Ipv4Addr::new(198, 51, 100, 3)),
    ] {
        let parser = BgpkitParser::from_reader(Cursor::new(rib_afi_warning_wire_for(asn, ip)))
            .with_diagnostic_sink(stats.clone());
        assert_eq!(parser.into_record_iter().count(), 2);
    }
    let rows = stats.rows();
    for asn in [64501, 64503] {
        assert!(rows.iter().any(|row| matches!(
            row,
            bgpkit_parser::DiagnosticStatRow::Total {
                peer_asn: Some(found),
                unit: DiagnosticUnit::RibEntry,
                total: 1,
                ..
            } if *found == asn
        )));
        assert!(rows.iter().any(|row| matches!(
            row,
            bgpkit_parser::DiagnosticStatRow::Warning {
                peer_asn: Some(found),
                unit: DiagnosticUnit::RibEntry,
                total: 1,
                ..
            } if *found == asn
        )));
    }
}

#[cfg(feature = "oneio")]
#[test]
fn stats_sink_counts_legacy_table_dump_warnings_with_peer_context() {
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/ripe/rrc00/2000.01/bview.20000111.0032.gz");
    if !fixture.exists() {
        return;
    }
    let stats = Arc::new(DiagnosticStats::new(Some("legacy.mrt".to_string())));
    let parser = BgpkitParser::new(fixture.to_str().unwrap())
        .unwrap()
        .with_diagnostic_sink(stats.clone());
    assert!(parser.into_record_iter().count() > 0);
    let rows = stats.rows();
    assert!(rows.iter().any(|row| matches!(
        row,
        bgpkit_parser::DiagnosticStatRow::Total {
            unit: DiagnosticUnit::RibEntry,
            peer_asn: Some(_),
            ..
        }
    )));
    assert!(rows.iter().any(|row| matches!(
        row,
        bgpkit_parser::DiagnosticStatRow::Warning {
            unit: DiagnosticUnit::RibEntry,
            peer_asn: Some(_),
            total,
            ..
        } if *total > 0
    )));
}

#[test]
fn diagnostic_event_exposes_peer_context_for_updates() {
    let input = prefixed_warning_record(1_700_000_000, 113);
    let events: Vec<_> = BgpkitParser::from_reader(Cursor::new(input))
        .into_diagnostic_iter()
        .collect();
    let bgpkit_parser::DiagnosticEvent::Record {
        diagnostics,
        warnings,
        ..
    } = &events[0]
    else {
        panic!("expected record event");
    };
    assert_eq!(diagnostics.len(), warnings.len());
    assert_eq!(warnings.len(), 1);
    assert_eq!(diagnostics[0].peer_asn, Some(64496));
    assert_eq!(diagnostics[0].peer_ip, Some("192.0.2.1".parse().unwrap()));
    assert_eq!(diagnostics[0].message_type, Some(BgpMessageType::UPDATE));
    assert_eq!(diagnostics[0].record_index, 0);
}

#[test]
fn stats_sink_counts_update_warnings_per_peer() {
    let input = {
        let mut bytes = prefixed_warning_record(1_700_000_000, 113);
        bytes.extend_from_slice(&clean_record(1_700_000_001, 114));
        bytes
    };
    let stats = Arc::new(DiagnosticStats::new(Some("updates.mrt".to_string())));
    let parser = BgpkitParser::from_reader(Cursor::new(input)).with_diagnostic_sink(stats.clone());
    assert_eq!(parser.into_record_iter().count(), 2);
    let rows = stats.rows();
    let total = rows.iter().find_map(|row| match row {
        bgpkit_parser::DiagnosticStatRow::Total {
            unit: DiagnosticUnit::Update,
            peer_asn,
            total,
            ..
        } if *peer_asn == Some(64496) => Some(*total),
        _ => None,
    });
    assert_eq!(total, Some(2));
    let warning = rows.iter().find_map(|row| match row {
        bgpkit_parser::DiagnosticStatRow::Warning {
            unit: DiagnosticUnit::Update,
            peer_asn,
            code,
            action,
            warnings,
            affected,
            total,
            ..
        } if *peer_asn == Some(64496) && *code == "as_path_contains_as0" => {
            Some((*action, *warnings, *affected, *total))
        }
        _ => None,
    });
    assert_eq!(warning, Some((ValidationAction::TreatAsWithdraw, 1, 1, 2)));
}

#[cfg(feature = "oneio")]
#[test]
fn stats_sink_counts_rib_entries_per_resolved_peer() {
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/routeviews/bview.slice.gz");
    if !fixture.exists() {
        return;
    }
    let stats = Arc::new(DiagnosticStats::new(Some("bview.slice.gz".to_string())));
    let parser = BgpkitParser::new(fixture.to_str().unwrap())
        .unwrap()
        .with_diagnostic_sink(stats.clone());
    let records = parser.into_record_iter().count();
    assert!(records > 0);
    let rows = stats.rows();
    let rib_total: u64 = rows
        .iter()
        .filter_map(|row| match row {
            bgpkit_parser::DiagnosticStatRow::Total {
                unit: DiagnosticUnit::RibEntry,
                total,
                ..
            } => Some(*total),
            _ => None,
        })
        .sum();
    assert!(rib_total > 0);
    assert!(rows.iter().any(|row| matches!(
        row,
        bgpkit_parser::DiagnosticStatRow::Total {
            unit: DiagnosticUnit::RibEntry,
            peer_asn: Some(_),
            peer_ip: Some(_),
            ..
        }
    )));
}

#[test]
fn parser_error_codes_are_stable() {
    assert_eq!(
        ParserError::IoError(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "eof"
        ))
        .code(),
        "eof_error"
    );
    assert_eq!(
        ParserError::IoError(std::io::Error::other("other")).code(),
        "io_error"
    );
    assert_eq!(ParserError::ParseError("bad".into()).code(), "parse_error");
    assert_eq!(
        ParserError::TruncatedMsg("bad".into()).code(),
        "truncated_msg"
    );
    assert_eq!(ParserError::Unsupported("bad".into()).code(), "unsupported");
    assert_eq!(
        ParserError::OversizedRecord { length: 1 }.code(),
        "oversized_record"
    );
    assert_eq!(
        ParserError::EofError(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "eof"
        ))
        .code(),
        "eof_error"
    );
    assert_eq!(ParserError::EofExpected.code(), "eof_expected");
    assert_eq!(
        ParserError::FilterError("bad filter".into()).code(),
        "filter_error"
    );
    assert_eq!(
        ParserError::InvalidLabeledNlriLength.code(),
        "invalid_labeled_nlri_length"
    );
    assert_eq!(
        ParserError::TruncatedLabeledNlri.code(),
        "truncated_labeled_nlri"
    );
    assert_eq!(ParserError::TruncatedPrefix.code(), "truncated_prefix");
    assert_eq!(
        ParserError::MaxLabelStackDepthExceeded.code(),
        "max_label_stack_depth_exceeded"
    );
    assert_eq!(ParserError::InvalidPrefix.code(), "invalid_prefix");
    assert_eq!(
        ParserError::MpReachNextHopLengthMismatch {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            next_hop_length: 1,
        }
        .code(),
        "mp_reach_next_hop_length_mismatch"
    );
    assert_eq!(
        ParserError::MalformedFlowSpecNlri {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            reason: "bad".into(),
        }
        .code(),
        "malformed_flow_spec_nlri"
    );
    assert_eq!(
        ParserError::MalformedBgpsecPath {
            reason: "bad".into(),
        }
        .code(),
        "malformed_bgpsec_path"
    );
    assert_eq!(DiagnosticSeverity::Warning.to_string(), "warning");
    assert_eq!(DiagnosticSeverity::Error.to_string(), "error");
}

#[cfg(feature = "cli")]
#[test]
fn cli_rejects_relative_alias_between_diagnostics_outputs() {
    let unique = format!(
        "bgpkit-parser-paths-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let dir = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&dir).unwrap();
    let input = dir.join("input.mrt");
    std::fs::write(&input, clean_record(1_700_000_000, 113)).unwrap();
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_bgpkit-parser"))
        .current_dir(&dir)
        .args([
            input.to_str().unwrap(),
            "--diagnostics-json",
            "out.jsonl",
            "--diagnostics-stats",
            "./out.jsonl",
        ])
        .status()
        .unwrap();
    assert!(!status.success());
    assert!(!dir.join("out.jsonl").exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(feature = "cli")]
#[test]
fn cli_diagnostics_stats_writes_normalized_rows() {
    let unique = format!(
        "bgpkit-parser-stats-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let dir = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&dir).unwrap();
    let input = dir.join("input.mrt");
    let stats = dir.join("stats.jsonl");
    let raw = dir.join("diagnostics.jsonl");
    let bytes = {
        let mut bytes = prefixed_warning_record(1_700_000_000, 113);
        bytes.extend_from_slice(&clean_record(1_700_000_001, 114));
        bytes
    };
    std::fs::write(&input, &bytes).unwrap();
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_bgpkit-parser"))
        .args([
            input.to_str().unwrap(),
            "--records-count",
            "--diagnostics-stats",
            stats.to_str().unwrap(),
            "--diagnostics-json",
            raw.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());
    let rows: Vec<serde_json::Value> = std::fs::read_to_string(&stats)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(rows.iter().any(|row| row["kind"] == "total"
        && row["unit"] == "update"
        && row["peer_asn"] == 64496
        && row["total"] == 2));
    assert!(rows.iter().any(|row| row["kind"] == "warning"
        && row["code"] == "as_path_contains_as0"
        && row["warnings"] == 1
        && row["affected"] == 1));
    let raw_lines = std::fs::read_to_string(&raw).unwrap().lines().count();
    assert_eq!(raw_lines, 1);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(feature = "cli")]
#[test]
fn cli_diagnostics_json_writes_a_single_leveled_stream() {
    let unique = format!(
        "bgpkit-parser-diagnostics-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let dir = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&dir).unwrap();
    let input = dir.join("input.mrt");
    let output = dir.join("diagnostics.jsonl");
    let mut bytes = prefixed_warning_record(1_700_000_000, 113);
    bytes.extend_from_slice(&malformed_body_record(1_700_000_001));
    bytes.extend_from_slice(&clean_record(1_700_000_002, 114));
    std::fs::write(&input, &bytes).unwrap();

    let status = std::process::Command::new(env!("CARGO_BIN_EXE_bgpkit-parser"))
        .args([
            input.to_str().unwrap(),
            "--records-count",
            "--diagnostics-json",
            output.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());
    let text = std::fs::read_to_string(&output).unwrap();
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    let second: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(first["severity"], "warning");
    assert_eq!(first["code"], "as_path_contains_as0");
    assert_eq!(first["record_index"], 0);
    assert_eq!(second["severity"], "error");
    assert_eq!(second["code"], "parse_error");
    assert_eq!(second["record_index"], 1);
    assert_eq!(second["details"], serde_json::Value::Null);
    assert!(first["details"]["warning"].is_string());

    // The same stream is produced by the hex and recover pipelines.
    for extra in [
        vec!["--hex", "--format", "json"],
        vec!["--records-count", "--recover"],
        vec!["--elems-count"],
    ] {
        let path = dir.join(format!(
            "diagnostics-{}.jsonl",
            extra[0].trim_start_matches('-')
        ));
        let mut args = vec![
            input.to_str().unwrap().to_string(),
            "--diagnostics-json".to_string(),
            path.to_str().unwrap().to_string(),
        ];
        args.extend(extra.into_iter().map(str::to_string));
        let status = std::process::Command::new(env!("CARGO_BIN_EXE_bgpkit-parser"))
            .args(&args)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines
            .iter()
            .any(|line| line.contains("\"severity\":\"warning\"")));
        assert!(lines
            .iter()
            .any(|line| line.contains("\"severity\":\"error\"")));
    }

    // Refuses to overwrite the input file.
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_bgpkit-parser"))
        .args([
            input.to_str().unwrap(),
            "--diagnostics-json",
            input.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(!status.success());
    assert_eq!(std::fs::read(&input).unwrap(), bytes);

    // On Unix a hard link is a distinct path to the same inode: it must be
    // rejected as well, without truncating the input.
    #[cfg(unix)]
    {
        let link = dir.join("hardlink.mrt");
        std::fs::hard_link(&input, &link).unwrap();
        let status = std::process::Command::new(env!("CARGO_BIN_EXE_bgpkit-parser"))
            .args([
                input.to_str().unwrap(),
                "--diagnostics-json",
                link.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(!status.success());
        assert_eq!(std::fs::read(&input).unwrap(), bytes);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
