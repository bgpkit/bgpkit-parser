//! Record-level diagnostic iterator for malformed MRT data investigation.
//!
//! The iterator yields one event per record with the original raw bytes
//! always attached, so byte-level inspection (see
//! [`crate::parser::mrt::dissect`]) is possible for every record, not only
//! the anomalous ones. `Record` events carry the RFC 7606 validation
//! findings collected during parsing (empty when the record is clean);
//! `ParseError` events carry a best-effort partial dissection tree showing
//! how far the structure could be walked before the failure.
//!
//! For full Wireshark-style field trees on every record, upgrade the
//! iterator with [`DiagnosticIterator::with_dissection`].

use crate::error::{BgpValidationWarning, ParserError, ValidationAction};
use crate::models::*;
use crate::parser::mrt::dissect::{dissect_mrt_bytes, dissect_mrt_record};
use crate::parser::mrt::mrt_record::{chunk_mrt_record_with_context, raw_record_uses_zebra_compat};
use crate::parser::mrt::RawMrtRecord;
use crate::parser::BgpkitParser;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::net::IpAddr;
use std::sync::Mutex;

/// Severity of one parser diagnostic. The schema is shared by both levels;
/// warnings never change parser control flow, errors follow the iterator's
/// existing recovery/termination policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "lowercase"))]
pub enum DiagnosticSeverity {
    Warning,
    Error,
}

impl std::fmt::Display for DiagnosticSeverity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            DiagnosticSeverity::Warning => "warning",
            DiagnosticSeverity::Error => "error",
        })
    }
}

/// One machine-readable MRT parsing diagnostic.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub struct ParserDiagnostic {
    pub severity: DiagnosticSeverity,
    /// Stable machine code: `BgpValidationWarning::code()` for warnings,
    /// `ParserError::code()` for errors.
    pub code: &'static str,
    /// Human-readable Display text; not a machine matching key.
    pub message: String,
    /// Input label (path/URL, or `with_diagnostic_source` value); never opened.
    pub file: Option<String>,
    /// 0-based record parsing attempt index (filters included, EOF excluded).
    pub record_index: u64,
    /// Absolute offset of the record start in the decompressed MRT stream.
    pub record_offset: u64,
    /// Absolute offset of the finding; equals `record_offset` without a span.
    pub byte_offset: u64,
    /// Span length when available; `None` for record-level findings.
    pub byte_length: Option<u32>,
    /// MRT common-header timestamp in Unix seconds, when the header parsed.
    pub timestamp: Option<u32>,
    /// MRT entry type code (e.g. 13 = TABLE_DUMP_V2, 16 = BGP4MP).
    pub record_type: Option<u16>,
    /// MRT entry subtype code.
    pub record_subtype: Option<u16>,
    /// Peer ASN when the finding belongs to a BGP4MP/BGP/RIB entry context.
    pub peer_asn: Option<u32>,
    /// Peer IP address when the finding belongs to a BGP4MP/BGP/RIB entry context.
    pub peer_ip: Option<IpAddr>,
    /// TABLE_DUMP_V2 peer index; resolved peer fields are set when the peer table is present.
    pub peer_index: Option<u16>,
    /// 0-based RIB entry/batch index inside the record; `None` for UPDATE/OPEN messages.
    pub entry_index: Option<u32>,
    /// Prefix carried by the RIB record or batch entry.
    pub prefix: Option<NetworkPrefix>,
    /// Embedded BGP message type for message-carrying records.
    pub message_type: Option<BgpMessageType>,
    /// Structured payload; `None` for errors.
    pub details: Option<DiagnosticDetails>,
}

/// Structured warning payload.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(tag = "kind", rename_all = "snake_case"))]
#[non_exhaustive]
pub enum DiagnosticDetails {
    Validation {
        action: ValidationAction,
        warning: BgpValidationWarning,
    },
}

/// Callback-style sink attached to a parser. `emit` runs synchronously on the
/// parsing thread; implementations own their error state and can filter by
/// overriding `accepts`.
pub trait DiagnosticSink: Send + Sync {
    fn emit(&self, diagnostic: &ParserDiagnostic);

    fn accepts(&self, _severity: DiagnosticSeverity) -> bool {
        true
    }

    /// Called once per parsed MRT record with all diagnostics belonging to it.
    ///
    /// Implementations that only implement `emit` keep the previous per-event
    /// behavior through the default forwarding loop. Stats or message-linked
    /// consumers override this to see clean records and the owning record
    /// together with its diagnostics.
    fn emit_record(&self, _record: &MrtRecord, diagnostics: &[ParserDiagnostic]) {
        for diagnostic in diagnostics {
            if self.accepts(diagnostic.severity) {
                self.emit(diagnostic);
            }
        }
    }

    /// Record-level callback with the owning parser's current TABLE_DUMP_V2
    /// peer table, so stats can resolve RIB entry peers per parser without
    /// sharing mutable peer-table state across parsers.
    fn emit_record_with_peer_table(
        &self,
        record: &MrtRecord,
        diagnostics: &[ParserDiagnostic],
        _peer_table: &HashMap<u16, Peer>,
    ) {
        self.emit_record(record, diagnostics);
    }
}

/// Counting unit for diagnostic statistics: one BGP message type or one RIB entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[non_exhaustive]
pub enum DiagnosticUnit {
    Update,
    Open,
    Notification,
    Keepalive,
    RouteRefresh,
    RibEntry,
    StateChange,
    Other,
}

/// One JSON-serializable row of aggregated MRT diagnostic statistics.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(tag = "kind", rename_all = "snake_case"))]
#[non_exhaustive]
pub enum DiagnosticStatRow {
    Total {
        source: Option<String>,
        unit: DiagnosticUnit,
        peer_asn: Option<u32>,
        peer_ip: Option<IpAddr>,
        peer_index: Option<u16>,
        record_type: Option<u16>,
        record_subtype: Option<u16>,
        total: u64,
    },
    Warning {
        source: Option<String>,
        unit: DiagnosticUnit,
        peer_asn: Option<u32>,
        peer_ip: Option<IpAddr>,
        peer_index: Option<u16>,
        record_type: Option<u16>,
        record_subtype: Option<u16>,
        code: &'static str,
        action: ValidationAction,
        severity: DiagnosticSeverity,
        warnings: u64,
        affected: u64,
        total: u64,
    },
    Error {
        source: Option<String>,
        code: &'static str,
        count: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct StatBaseKey {
    unit: DiagnosticUnit,
    peer_asn: Option<u32>,
    peer_ip: Option<IpAddr>,
    peer_index: Option<u16>,
    record_type: Option<u16>,
    record_subtype: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct StatWarningKey {
    base: StatBaseKey,
    code: &'static str,
    action: ValidationAction,
}

#[derive(Debug, Default)]
struct StatWarningAgg {
    warnings: u64,
    affected: u64,
}

#[derive(Debug, Default)]
struct DiagnosticStatsInner {
    totals: BTreeMap<StatBaseKey, u64>,
    warnings: BTreeMap<StatWarningKey, StatWarningAgg>,
    errors: BTreeMap<&'static str, u64>,
}

/// Aggregated MRT diagnostic statistics suitable for a sink attached to a
/// parser. `emit_record` counts every decoded message/RIB entry (including
/// clean ones) so warning rates have a real denominator; `emit` counts
/// error diagnostics.
#[derive(Debug)]
pub struct DiagnosticStats {
    source: Option<String>,
    inner: Mutex<DiagnosticStatsInner>,
}

impl Default for DiagnosticStats {
    fn default() -> Self {
        Self::new(None)
    }
}

impl DiagnosticStats {
    pub fn new(source: Option<String>) -> Self {
        Self {
            source,
            inner: Mutex::new(DiagnosticStatsInner::default()),
        }
    }

    pub fn with_source(mut self, source: impl Into<String>) -> Self {
        self.source = Some(source.into());
        self
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, DiagnosticStatsInner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Build normalized JSON-serializable rows from the accumulated stats.
    pub fn rows(&self) -> Vec<DiagnosticStatRow> {
        let inner = self.lock();
        let source = self.source.clone();
        let mut rows = Vec::new();
        for (key, total) in &inner.totals {
            rows.push(DiagnosticStatRow::Total {
                source: source.clone(),
                unit: key.unit,
                peer_asn: key.peer_asn,
                peer_ip: key.peer_ip,
                peer_index: key.peer_index,
                record_type: key.record_type,
                record_subtype: key.record_subtype,
                total: *total,
            });
        }
        for (key, agg) in &inner.warnings {
            rows.push(DiagnosticStatRow::Warning {
                source: source.clone(),
                unit: key.base.unit,
                peer_asn: key.base.peer_asn,
                peer_ip: key.base.peer_ip,
                peer_index: key.base.peer_index,
                record_type: key.base.record_type,
                record_subtype: key.base.record_subtype,
                code: key.code,
                action: key.action,
                severity: DiagnosticSeverity::Warning,
                warnings: agg.warnings,
                affected: agg.affected,
                total: inner.totals.get(&key.base).copied().unwrap_or(0),
            });
        }
        for (code, count) in &inner.errors {
            rows.push(DiagnosticStatRow::Error {
                source: source.clone(),
                code,
                count: *count,
            });
        }
        rows
    }
}

fn unit_for_message_type(message_type: BgpMessageType) -> DiagnosticUnit {
    match message_type {
        BgpMessageType::OPEN => DiagnosticUnit::Open,
        BgpMessageType::UPDATE => DiagnosticUnit::Update,
        BgpMessageType::NOTIFICATION => DiagnosticUnit::Notification,
        BgpMessageType::KEEPALIVE => DiagnosticUnit::Keepalive,
        BgpMessageType::ROUTE_REFRESH => DiagnosticUnit::RouteRefresh,
    }
}

fn unit_for_record(record: &MrtRecord) -> DiagnosticUnit {
    match &record.message {
        MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(message)) => {
            unit_for_message_type(message.bgp_message.msg_type())
        }
        MrtMessage::Bgp4Mp(Bgp4MpEnum::StateChange(_)) => DiagnosticUnit::StateChange,
        MrtMessage::LegacyBgp(LegacyBgp::Message(message)) => {
            unit_for_message_type(message.bgp_message.msg_type())
        }
        MrtMessage::LegacyBgp(LegacyBgp::StateChange(_)) => DiagnosticUnit::StateChange,
        MrtMessage::TableDumpMessage(_)
        | MrtMessage::TableDumpMessageBatch(_)
        | MrtMessage::TableDumpV2Message(TableDumpV2Message::RibAfi(_))
        | MrtMessage::TableDumpV2Message(TableDumpV2Message::RibGeneric(_)) => {
            DiagnosticUnit::RibEntry
        }
        _ => DiagnosticUnit::Other,
    }
}

type RecordTotal = (DiagnosticUnit, Option<u32>, Option<IpAddr>, Option<u16>);
type LocalWarningEntities = (u64, HashSet<(Option<u32>, Option<NetworkPrefix>)>);

fn record_totals_for(record: &MrtRecord) -> Vec<RecordTotal> {
    match &record.message {
        MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(message)) => vec![(
            unit_for_message_type(message.bgp_message.msg_type()),
            Some(message.peer_asn.to_u32()),
            Some(message.peer_ip),
            None,
        )],
        MrtMessage::Bgp4Mp(Bgp4MpEnum::StateChange(message)) => vec![(
            DiagnosticUnit::StateChange,
            Some(message.peer_asn.to_u32()),
            Some(message.peer_ip),
            None,
        )],
        MrtMessage::LegacyBgp(LegacyBgp::Message(message)) => vec![(
            unit_for_message_type(message.bgp_message.msg_type()),
            Some(message.peer_asn.to_u32()),
            Some(message.peer_ip),
            None,
        )],
        MrtMessage::LegacyBgp(LegacyBgp::StateChange(message)) => vec![(
            DiagnosticUnit::StateChange,
            Some(message.peer_asn.to_u32()),
            Some(message.peer_ip),
            None,
        )],
        MrtMessage::TableDumpMessage(message) => vec![(
            DiagnosticUnit::RibEntry,
            Some(message.peer_asn.to_u32()),
            Some(message.peer_ip),
            None,
        )],
        MrtMessage::TableDumpMessageBatch(messages) => messages
            .iter()
            .map(|message| {
                (
                    DiagnosticUnit::RibEntry,
                    Some(message.peer_asn.to_u32()),
                    Some(message.peer_ip),
                    None,
                )
            })
            .collect(),
        MrtMessage::TableDumpV2Message(TableDumpV2Message::GeoPeerTable(table)) => {
            let mut totals = vec![(DiagnosticUnit::Other, None, None, None)];
            for (index, geo) in table.geo_peers.iter().enumerate() {
                totals.push((
                    DiagnosticUnit::Other,
                    Some(geo.peer.peer_asn.to_u32()),
                    Some(geo.peer.peer_ip),
                    u16::try_from(index).ok(),
                ));
            }
            totals
        }
        _ => Vec::new(),
    }
}

impl DiagnosticSink for DiagnosticStats {
    fn emit(&self, diagnostic: &ParserDiagnostic) {
        if diagnostic.severity != DiagnosticSeverity::Error {
            return;
        }
        let mut inner = self.lock();
        *inner.errors.entry(diagnostic.code).or_default() += 1;
    }

    fn emit_record(&self, record: &MrtRecord, diagnostics: &[ParserDiagnostic]) {
        self.emit_record_with_peer_table(record, diagnostics, &HashMap::new());
    }

    fn emit_record_with_peer_table(
        &self,
        record: &MrtRecord,
        diagnostics: &[ParserDiagnostic],
        peer_table: &HashMap<u16, Peer>,
    ) {
        let mut inner = self.lock();
        let record_type = Some(record.common_header.entry_type as u16);
        let record_subtype = Some(record.common_header.entry_subtype);
        let mut totals = record_totals_for(record);
        if totals.is_empty() {
            match &record.message {
                MrtMessage::TableDumpV2Message(TableDumpV2Message::RibAfi(rib)) => {
                    for entry in &rib.rib_entries {
                        let peer = peer_table.get(&entry.peer_index);
                        totals.push((
                            DiagnosticUnit::RibEntry,
                            peer.map(|peer| peer.peer_asn.to_u32()),
                            peer.map(|peer| peer.peer_ip),
                            Some(entry.peer_index),
                        ));
                    }
                }
                MrtMessage::TableDumpV2Message(TableDumpV2Message::RibGeneric(rib)) => {
                    for entry in &rib.rib_entries {
                        let peer = peer_table.get(&entry.peer_index);
                        totals.push((
                            DiagnosticUnit::RibEntry,
                            peer.map(|peer| peer.peer_asn.to_u32()),
                            peer.map(|peer| peer.peer_ip),
                            Some(entry.peer_index),
                        ));
                    }
                }
                _ => {}
            }
        }
        for (unit, peer_asn, peer_ip, peer_index) in totals {
            let key = StatBaseKey {
                unit,
                peer_asn,
                peer_ip,
                peer_index,
                record_type,
                record_subtype,
            };
            *inner.totals.entry(key).or_default() += 1;
        }
        if diagnostics.is_empty() {
            return;
        }
        let mut local: BTreeMap<StatWarningKey, LocalWarningEntities> = BTreeMap::new();
        let record_unit = unit_for_record(record);
        for diagnostic in diagnostics {
            if diagnostic.severity != DiagnosticSeverity::Warning {
                continue;
            }
            let action = match &diagnostic.details {
                Some(DiagnosticDetails::Validation { action, .. }) => *action,
                _ => ValidationAction::None,
            };
            let base = StatBaseKey {
                unit: record_unit,
                peer_asn: diagnostic.peer_asn,
                peer_ip: diagnostic.peer_ip,
                peer_index: diagnostic.peer_index,
                record_type: diagnostic.record_type.or(record_type),
                record_subtype: diagnostic.record_subtype.or(record_subtype),
            };
            let key = StatWarningKey {
                base,
                code: diagnostic.code,
                action,
            };
            let entry = local.entry(key).or_default();
            entry.0 += 1;
            entry.1.insert((diagnostic.entry_index, diagnostic.prefix));
        }
        for (key, (warnings, entities)) in local {
            let entry = inner.warnings.entry(key).or_default();
            entry.warnings += warnings;
            entry.affected += entities.len() as u64;
        }
    }
}

/// A record-level parsing outcome for malformed-data investigation.
#[derive(Debug)]
#[non_exhaustive]
pub enum DiagnosticEvent {
    /// A parsed record, with its raw bytes and any recoverable validation
    /// findings. An empty `warnings` vector means the record parsed clean.
    #[non_exhaustive]
    Record {
        /// The parsed MRT record.
        record: MrtRecord,
        /// The original MRT record bytes and header.
        raw: RawMrtRecord,
        /// RFC 7606 validation findings in record traversal order.
        warnings: Vec<BgpValidationWarning>,
        /// Structured diagnostics with peer/entry context for message linkage.
        diagnostics: Vec<ParserDiagnostic>,
    },
    /// A record that could not be fully parsed.
    ParseError {
        /// The parsing failure.
        error: ParserError,
        /// The MRT common header when framing completed successfully.
        common_header: Option<CommonHeader>,
        /// All bytes consumed for this record, when available.
        raw_bytes: Option<Vec<u8>>,
        /// Best-effort partial dissection tree: the fields that could be
        /// walked before the failure, showing where parsing stopped.
        partial: Option<DissectionNode>,
    },
}

/// Iterator over record-level parsing diagnostics.
pub struct DiagnosticIterator<R> {
    parser: BgpkitParser<R>,
    terminated: bool,
}

impl<R> DiagnosticIterator<R> {
    pub(crate) fn new(parser: BgpkitParser<R>) -> Self {
        Self {
            parser,
            terminated: false,
        }
    }

    /// Upgrade to an iterator that attaches a full dissection tree and
    /// byte spans to every event.
    ///
    /// This is the byte-inspection mode used by field-level tooling: each
    /// `Record` event gains a [`DissectionNode`] tree over the whole record
    /// (common header, BGP4MP subheader, embedded BGP message) and its
    /// warnings become [`SpannedWarning`]s anchored to the bytes they
    /// concern. Building the tree costs an extra walk per record, so it is
    /// opt-in and never paid by the lean iterator.
    pub fn with_dissection(self) -> DissectingDiagnosticIterator<R> {
        DissectingDiagnosticIterator { inner: self }
    }
}

impl<R: Read> DiagnosticIterator<R> {
    /// Produce the next event without emitting to the sink. Shared by the lean
    /// and dissecting iterators so each diagnostic is emitted exactly once.
    fn next_raw_event(&mut self) -> Option<DiagnosticEvent> {
        // Text dumps have no MRT record boundary or raw MRT representation.
        if self.terminated || self.parser.text_dump_iter.is_some() {
            return None;
        }

        let raw_record = match chunk_mrt_record_with_context(&mut self.parser.reader) {
            Ok(raw_record) => raw_record,
            Err(error) if matches!(error.error, ParserError::EofExpected) => {
                self.terminated = true;
                return None;
            }
            Err(error) => {
                // A framing error may leave the reader between record boundaries. Do not
                // attempt to reinterpret the remaining bytes as another MRT header unless
                // a rejected header's record was consumed whole.
                self.terminated = !error.record_consumed;
                return Some(DiagnosticEvent::ParseError {
                    error: error.error,
                    common_header: error.common_header,
                    partial: error.bytes.as_deref().map(dissect_mrt_bytes),
                    raw_bytes: error.bytes,
                });
            }
        };

        let used_zebra_compat = raw_record_uses_zebra_compat(&raw_record);
        let record = match raw_record.clone().parse() {
            Ok(record) => record,
            Err(error) => {
                let raw_bytes = Some(raw_record.raw_bytes().to_vec());
                return Some(DiagnosticEvent::ParseError {
                    error,
                    common_header: Some(raw_record.common_header),
                    partial: raw_bytes.as_deref().map(dissect_mrt_bytes),
                    raw_bytes,
                });
            }
        };
        if used_zebra_compat {
            self.parser.warn_zebra_compat_once();
        }

        let warnings = record_validation_warnings_with_raw(&record, &raw_record);
        self.parser.diagnostics.observe_record(&record);
        let diagnostics = self.parser.diagnostics.build_record_diagnostics(
            &record,
            &raw_record.common_header,
            &raw_record.message_bytes,
        );
        Some(DiagnosticEvent::Record {
            record,
            raw: raw_record,
            warnings,
            diagnostics,
        })
    }

    fn emit_event_diagnostics(&mut self, event: &DiagnosticEvent, record_offset: u64) {
        match event {
            DiagnosticEvent::Record {
                record,
                raw,
                diagnostics,
                ..
            } => {
                if self.parser.has_diagnostic_sink() {
                    let diagnostics = if record_offset == self.parser.diagnostics.stream_offset {
                        diagnostics.clone()
                    } else {
                        diagnostics
                            .iter()
                            .cloned()
                            .map(|mut diagnostic| {
                                diagnostic.record_offset = record_offset;
                                diagnostic.byte_offset = record_offset;
                                diagnostic
                            })
                            .collect()
                    };
                    self.parser.diagnostics.emit_record(record, &diagnostics);
                }
                self.parser
                    .diagnostics
                    .advance(raw.total_bytes_len() as u64);
            }
            DiagnosticEvent::ParseError {
                error,
                common_header,
                raw_bytes,
                ..
            } => {
                self.parser
                    .diagnostics
                    .emit_error(error, common_header.as_ref(), record_offset);
                self.parser
                    .diagnostics
                    .advance(raw_bytes.as_ref().map_or(0, |bytes| bytes.len() as u64));
            }
        }
    }
}

impl<R: Read> Iterator for DiagnosticIterator<R> {
    type Item = DiagnosticEvent;

    fn next(&mut self) -> Option<Self::Item> {
        let record_start = self.parser.diagnostics.stream_offset;
        let event = self.next_raw_event()?;
        self.emit_event_diagnostics(&event, record_start);
        Some(event)
    }
}

/// A record-level diagnostic with a full dissection tree attached.
#[derive(Debug)]
// The tree-carrying Record variant is intentionally the largest and the most
// common outcome; boxing its fields would add indirection to every consumer.
#[allow(clippy::large_enum_variant)]
#[non_exhaustive]
pub enum DissectedDiagnosticEvent {
    /// A parsed record with its dissection tree and spanned warnings.
    #[non_exhaustive]
    Record {
        /// The parsed MRT record.
        record: MrtRecord,
        /// The original MRT record bytes and header.
        raw: RawMrtRecord,
        /// Validation findings anchored to the byte ranges they concern.
        warnings: Vec<SpannedWarning>,
        /// Wireshark-style field tree over the whole record.
        tree: DissectionNode,
        /// Structured diagnostics with peer/entry context.
        diagnostics: Vec<ParserDiagnostic>,
    },
    /// A record that could not be fully parsed; `partial` shows how far the
    /// structure could be walked.
    ParseError {
        /// The parsing failure.
        error: ParserError,
        /// The MRT common header when framing completed successfully.
        common_header: Option<CommonHeader>,
        /// All bytes consumed for this record, when available.
        raw_bytes: Option<Vec<u8>>,
        /// Best-effort partial dissection tree.
        partial: Option<DissectionNode>,
    },
}

/// Iterator produced by [`DiagnosticIterator::with_dissection`].
pub struct DissectingDiagnosticIterator<R> {
    inner: DiagnosticIterator<R>,
}

impl<R: Read> Iterator for DissectingDiagnosticIterator<R> {
    type Item = DissectedDiagnosticEvent;

    fn next(&mut self) -> Option<Self::Item> {
        let record_start = self.inner.parser.diagnostics.stream_offset;
        let event = self.inner.next_raw_event()?;
        match event {
            DiagnosticEvent::Record {
                record,
                raw,
                warnings,
                mut diagnostics,
            } => {
                let tree = dissect_mrt_record(&raw);
                let warnings = span_record_warnings(&warnings, &tree);
                if diagnostics.len() == warnings.len() {
                    for (diagnostic, spanned) in diagnostics.iter_mut().zip(&warnings) {
                        diagnostic.byte_offset =
                            record_start.saturating_add(u64::from(spanned.span.offset));
                        diagnostic.byte_length = Some(spanned.span.length);
                        diagnostic.record_offset = record_start;
                    }
                } else {
                    for diagnostic in &mut diagnostics {
                        diagnostic.record_offset = record_start;
                        diagnostic.byte_offset = record_start;
                    }
                }
                self.inner
                    .parser
                    .diagnostics
                    .emit_record(&record, &diagnostics);
                self.inner
                    .parser
                    .diagnostics
                    .advance(raw.total_bytes_len() as u64);
                Some(DissectedDiagnosticEvent::Record {
                    record,
                    raw,
                    warnings,
                    tree,
                    diagnostics,
                })
            }
            DiagnosticEvent::ParseError {
                error,
                common_header,
                raw_bytes,
                partial,
            } => {
                self.inner.parser.diagnostics.emit_error(
                    &error,
                    common_header.as_ref(),
                    record_start,
                );
                self.inner
                    .parser
                    .diagnostics
                    .advance(raw_bytes.as_ref().map_or(0, |bytes| bytes.len() as u64));
                Some(DissectedDiagnosticEvent::ParseError {
                    error,
                    common_header,
                    raw_bytes,
                    partial,
                })
            }
        }
    }
}

/// Collect the RFC 7606 validation findings of an MRT record together with the
/// BGP message-header findings that the raw record carries.
///
/// [`record_validation_warnings`] only sees the decoded [`MrtRecord`]; header
/// findings for OPEN, NOTIFICATION, KEEPALIVE and ROUTE-REFRESH messages are
/// not stored in the models, so the raw bytes are needed to recover them.
pub fn record_validation_warnings_with_raw(
    record: &MrtRecord,
    raw: &RawMrtRecord,
) -> Vec<BgpValidationWarning> {
    record_validation_warnings_with_body(record, &raw.common_header, &raw.message_bytes)
}

/// Same as [`record_validation_warnings_with_raw`], using the header and body
/// bytes already in hand during normal parsing. Header findings for non-UPDATE
/// BGP messages are collected without repeating the parse-time log lines.
pub fn record_validation_warnings_with_body(
    record: &MrtRecord,
    header: &CommonHeader,
    body: &[u8],
) -> Vec<BgpValidationWarning> {
    let mut warnings = record_validation_warnings(record);
    let is_update = match &record.message {
        MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(message)) => {
            matches!(message.bgp_message, BgpMessage::Update(_))
        }
        MrtMessage::LegacyBgp(LegacyBgp::Message(message)) => {
            matches!(message.bgp_message, BgpMessage::Update(_))
        }
        _ => false,
    };
    if !is_update {
        if let Some(mut bgp_bytes) = bgp_message_bytes_from_body(header, body) {
            if let Ok((_, _, header_warnings)) =
                crate::parser::bgp::messages::read_bgp_message_header_with_warnings_quiet(
                    &mut bgp_bytes,
                )
            {
                let mut all = header_warnings;
                all.append(&mut warnings);
                warnings = all;
            }
        }
    }
    warnings
}

#[derive(Debug, Clone)]
pub(crate) struct DiagnosticOccurrence {
    pub warning: BgpValidationWarning,
    pub peer_asn: Option<u32>,
    pub peer_ip: Option<IpAddr>,
    pub peer_index: Option<u16>,
    pub entry_index: Option<u32>,
    pub prefix: Option<NetworkPrefix>,
    pub message_type: Option<BgpMessageType>,
}

#[derive(Clone, Copy)]
struct OccurrenceContext {
    peer_asn: Option<u32>,
    peer_ip: Option<IpAddr>,
    peer_index: Option<u16>,
    entry_index: Option<u32>,
    prefix: Option<NetworkPrefix>,
    message_type: Option<BgpMessageType>,
}

fn extend_occurrences(
    output: &mut Vec<DiagnosticOccurrence>,
    warnings: impl IntoIterator<Item = BgpValidationWarning>,
    context: OccurrenceContext,
) {
    for warning in warnings {
        output.push(DiagnosticOccurrence {
            warning,
            peer_asn: context.peer_asn,
            peer_ip: context.peer_ip,
            peer_index: context.peer_index,
            entry_index: context.entry_index,
            prefix: context.prefix,
            message_type: context.message_type,
        });
    }
}

/// Collect warnings with their message/entry and peer context for diagnostics
/// export, stats, and message linkage.
pub(crate) fn collect_record_diagnostics_occurrences(
    record: &MrtRecord,
    header: &CommonHeader,
    body: &[u8],
    peer_table: &HashMap<u16, Peer>,
) -> Vec<DiagnosticOccurrence> {
    let mut output = Vec::new();
    match &record.message {
        MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(message)) => {
            let context = OccurrenceContext {
                peer_asn: Some(message.peer_asn.to_u32()),
                peer_ip: Some(message.peer_ip),
                peer_index: None,
                entry_index: None,
                prefix: None,
                message_type: Some(message.bgp_message.msg_type()),
            };
            let mut warnings = update_warnings(&message.bgp_message);
            if !matches!(message.bgp_message, BgpMessage::Update(_)) {
                if let Some(mut bgp_bytes) = bgp_message_bytes_from_body(header, body) {
                    if let Ok((_, _, header_warnings)) =
                        crate::parser::bgp::messages::read_bgp_message_header_with_warnings_quiet(
                            &mut bgp_bytes,
                        )
                    {
                        let mut all = header_warnings;
                        all.append(&mut warnings);
                        warnings = all;
                    }
                }
            }
            extend_occurrences(&mut output, warnings, context);
        }
        MrtMessage::Bgp4Mp(Bgp4MpEnum::StateChange(_)) => {}
        MrtMessage::LegacyBgp(LegacyBgp::Message(message)) => {
            let context = OccurrenceContext {
                peer_asn: Some(message.peer_asn.to_u32()),
                peer_ip: Some(message.peer_ip),
                peer_index: None,
                entry_index: None,
                prefix: None,
                message_type: Some(message.bgp_message.msg_type()),
            };
            extend_occurrences(&mut output, update_warnings(&message.bgp_message), context);
        }
        MrtMessage::LegacyBgp(LegacyBgp::StateChange(_)) => {}
        MrtMessage::TableDumpMessage(message) => {
            let context = OccurrenceContext {
                peer_asn: Some(message.peer_asn.to_u32()),
                peer_ip: Some(message.peer_ip),
                peer_index: None,
                entry_index: None,
                prefix: Some(message.prefix),
                message_type: None,
            };
            extend_occurrences(
                &mut output,
                message.attributes.validation_warnings().iter().cloned(),
                context,
            );
        }
        MrtMessage::TableDumpMessageBatch(messages) => {
            for (entry_index, message) in messages.iter().enumerate() {
                let context = OccurrenceContext {
                    peer_asn: Some(message.peer_asn.to_u32()),
                    peer_ip: Some(message.peer_ip),
                    peer_index: None,
                    entry_index: Some(entry_index as u32),
                    prefix: Some(message.prefix),
                    message_type: None,
                };
                extend_occurrences(
                    &mut output,
                    message.attributes.validation_warnings().iter().cloned(),
                    context,
                );
            }
        }
        MrtMessage::TableDumpV2Message(TableDumpV2Message::RibAfi(rib)) => {
            for (entry_index, entry) in rib.rib_entries.iter().enumerate() {
                let peer = peer_table.get(&entry.peer_index);
                let context = OccurrenceContext {
                    peer_asn: peer.map(|peer| peer.peer_asn.to_u32()),
                    peer_ip: peer.map(|peer| peer.peer_ip),
                    peer_index: Some(entry.peer_index),
                    entry_index: Some(entry_index as u32),
                    prefix: Some({
                        let mut prefix = rib.prefix;
                        prefix.path_id = entry.path_id.or(rib.prefix.path_id);
                        prefix
                    }),
                    message_type: None,
                };
                extend_occurrences(
                    &mut output,
                    entry.attributes.validation_warnings().iter().cloned(),
                    context,
                );
            }
        }
        MrtMessage::TableDumpV2Message(TableDumpV2Message::RibGeneric(rib)) => {
            for (entry_index, entry) in rib.rib_entries.iter().enumerate() {
                let peer = peer_table.get(&entry.peer_index);
                let context = OccurrenceContext {
                    peer_asn: peer.map(|peer| peer.peer_asn.to_u32()),
                    peer_ip: peer.map(|peer| peer.peer_ip),
                    peer_index: Some(entry.peer_index),
                    entry_index: Some(entry_index as u32),
                    prefix: Some({
                        let mut prefix = rib.nlri;
                        prefix.path_id = entry.path_id.or(rib.nlri.path_id);
                        prefix
                    }),
                    message_type: None,
                };
                extend_occurrences(
                    &mut output,
                    entry.attributes.validation_warnings().iter().cloned(),
                    context,
                );
            }
        }
        MrtMessage::TableDumpV2Message(TableDumpV2Message::GeoPeerTable(table)) => {
            for warning in table.validation_warnings() {
                let geo_peer = match &warning {
                    BgpValidationWarning::GeoPeerTableMixedNanCoordinates {
                        peer_index: Some(index),
                    } => table.geo_peers.get(*index).map(|geo| (*index, geo.peer)),
                    _ => None,
                };
                let context = OccurrenceContext {
                    peer_asn: geo_peer.map(|(_, peer)| peer.peer_asn.to_u32()),
                    peer_ip: geo_peer.map(|(_, peer)| peer.peer_ip),
                    peer_index: geo_peer.and_then(|(index, _)| u16::try_from(index).ok()),
                    entry_index: None,
                    prefix: None,
                    message_type: None,
                };
                output.push(DiagnosticOccurrence {
                    warning,
                    peer_asn: context.peer_asn,
                    peer_ip: context.peer_ip,
                    peer_index: context.peer_index,
                    entry_index: context.entry_index,
                    prefix: context.prefix,
                    message_type: context.message_type,
                });
            }
        }
        _ => {}
    }
    output
}

/// Collect the RFC 7606 validation findings of an MRT record.
///
/// This is the taxonomy walk the [`DiagnosticIterator`] applies per record;
/// it is public so custom investigation pipelines can reuse it.
pub fn record_validation_warnings(record: &MrtRecord) -> Vec<BgpValidationWarning> {
    match &record.message {
        MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(message)) => update_warnings(&message.bgp_message),
        MrtMessage::LegacyBgp(LegacyBgp::Message(message)) => update_warnings(&message.bgp_message),
        MrtMessage::TableDumpMessage(message) => message.attributes.validation_warnings().to_vec(),
        MrtMessage::TableDumpMessageBatch(messages) => messages
            .iter()
            .flat_map(|message| message.attributes.validation_warnings().iter().cloned())
            .collect(),
        MrtMessage::TableDumpV2Message(TableDumpV2Message::RibAfi(rib)) => rib
            .rib_entries
            .iter()
            .flat_map(|entry| entry.attributes.validation_warnings().iter().cloned())
            .collect(),
        MrtMessage::TableDumpV2Message(TableDumpV2Message::RibGeneric(rib)) => rib
            .rib_entries
            .iter()
            .flat_map(|entry| entry.attributes.validation_warnings().iter().cloned())
            .collect(),
        MrtMessage::TableDumpV2Message(TableDumpV2Message::GeoPeerTable(table)) => {
            table.validation_warnings()
        }
        _ => Vec::new(),
    }
}

fn update_warnings(message: &BgpMessage) -> Vec<BgpValidationWarning> {
    match message {
        BgpMessage::Open(open) => open.validation_warnings(),
        BgpMessage::Update(update) => update.attributes.validation_warnings().to_vec(),
        BgpMessage::RouteRefresh(refresh) => refresh.validation_warnings(),
        BgpMessage::Notification(notification) => notification.validation_warnings(),
        _ => Vec::new(),
    }
}

/// The raw BGP message bytes inside a BGP4MP / BGP4MP_ET record body.
///
/// Only message-carrying subtypes are handled (State Change carries no BGP
/// message); the legacy BGP entry type is not a full 19-octet-header message.
fn bgp_message_bytes_from_body(header: &CommonHeader, body: &[u8]) -> Option<bytes::Bytes> {
    use crate::parser::mrt::frame::bgp4mp_asn_len;
    use crate::parser::mrt::messages::bgp4mp::is_short_zebra_open;
    use crate::parser::ReadUtils;
    let entry_type = header.entry_type as u16;
    let subtype = header.entry_subtype;
    // BGP4MP_ET (17) strips the microsecond timestamp into the common header,
    // so its body has the same layout as BGP4MP (16).
    if !matches!(entry_type, 16 | 17) {
        return None;
    }
    let asn_len = bgp4mp_asn_len(subtype)?;
    let msg_type = Bgp4MpType::try_from(subtype).ok()?;
    if !matches!(
        msg_type,
        Bgp4MpType::Message
            | Bgp4MpType::MessageAs4
            | Bgp4MpType::MessageLocal
            | Bgp4MpType::MessageAs4Local
            | Bgp4MpType::MessageAddpath
            | Bgp4MpType::MessageLocalAddpath
            | Bgp4MpType::MessageAs4Addpath
            | Bgp4MpType::MessageLocalAs4Addpath
    ) {
        return None;
    }
    let message_bytes = bytes::Bytes::copy_from_slice(body);
    if is_short_zebra_open(&message_bytes, &asn_len) {
        return Some(message_bytes.slice(asn_len.bytes() * 2..));
    }
    let mut data = message_bytes;
    data.read_asn(asn_len).ok()?;
    data.read_asn(asn_len).ok()?;
    data.read_u16().ok()?; // interface index
    let afi = data.read_afi().ok()?;
    data.read_address(&afi).ok()?;
    data.read_address(&afi).ok()?;
    Some(data)
}

/// Anchor validation warnings to the byte ranges they concern.
///
/// The parser does not track offsets on its hot path, so spans are
/// correlated here against the dissection tree: attribute-keyed warnings
/// point at the matching `bgp.attr.{code}` node (the Nth occurrence for
/// duplicate attributes), NLRI warnings at the NLRI section, and everything
/// else falls back to the enclosing section or the whole record.
pub fn span_record_warnings(
    warnings: &[BgpValidationWarning],
    tree: &DissectionNode,
) -> Vec<SpannedWarning> {
    // Most records are clean: don't walk the tree for them at all.
    if warnings.is_empty() {
        return Vec::new();
    }
    // Index the tree once: a record can carry as many warnings as it has
    // attributes, and walking the whole tree per warning is quadratic.
    let index = SpanIndex::build(tree);
    let mut duplicate_counts: HashMap<u8, usize> = HashMap::new();
    warnings
        .iter()
        .map(|warning| SpannedWarning {
            span: locate_warning_span(warning, &index, &mut duplicate_counts)
                .unwrap_or_else(|| tree.span()),
            warning: warning.clone(),
        })
        .collect()
}

/// Spans of every node in a dissection tree, keyed by field name, in tree
/// (pre-order) order: `nth(field, 0)` is the node `DissectionNode::find`
/// would return, and `nth(field, n)` the `n`th match of `find_all`.
struct SpanIndex<'a> {
    spans: HashMap<&'a str, Vec<Span>>,
}

impl<'a> SpanIndex<'a> {
    fn build(tree: &'a DissectionNode) -> Self {
        let mut spans = HashMap::new();
        Self::walk(tree, &mut spans);
        Self { spans }
    }

    fn walk(node: &'a DissectionNode, spans: &mut HashMap<&'a str, Vec<Span>>) {
        spans
            .entry(node.field.as_str())
            .or_default()
            .push(node.span());
        for child in &node.children {
            Self::walk(child, spans);
        }
    }

    fn nth(&self, field: &str, occurrence: usize) -> Option<Span> {
        self.spans.get(field)?.get(occurrence).copied()
    }
}

fn locate_warning_span(
    warning: &BgpValidationWarning,
    index: &SpanIndex<'_>,
    duplicate_counts: &mut HashMap<u8, usize>,
) -> Option<Span> {
    use BgpValidationWarning as W;

    let attr_span = |code: u8, occurrence: usize| -> Option<Span> {
        index.nth(&format!("bgp.attr.{code}"), occurrence)
    };
    // Anchor to the attribute occurrence the warning is about. The parser
    // emits warnings while observing headers in wire order and reports
    // `DuplicateAttribute` before any other finding for that duplicate
    // header, so the number of duplicates seen so far is the occurrence
    // every attribute-keyed warning of that type belongs to.
    let current_attr_span = |code: u8| -> Option<Span> {
        let occurrence = duplicate_counts.get(&code).copied().unwrap_or(0);
        attr_span(code, occurrence)
    };
    let section_span = |field: &str| -> Option<Span> { index.nth(field, 0) };

    match warning {
        W::AttributeFlagsError { attr_type, .. }
        | W::AttributeLengthError { attr_type, .. }
        | W::OptionalAttributeError { attr_type, .. }
        | W::PartialAttributeError { attr_type, .. }
        | W::AggregatorContainsAs0 { attr_type }
        | W::AsPathContainsAsSet { attr_type }
        | W::AsPathContainsConfedSet { attr_type }
        | W::MpAttributeNotFirst { attr_type }
        | W::ReservedAttributeFlags { attr_type, .. } => current_attr_span(u8::from(*attr_type))
            .or_else(|| section_span("bgp.update.path_attributes")),
        W::DuplicateAttribute { attr_type } => {
            let code = u8::from(*attr_type);
            let count = duplicate_counts.entry(code).or_insert(0);
            *count += 1;
            attr_span(code, *count).or_else(|| section_span("bgp.update.path_attributes"))
        }
        W::InvalidOriginAttribute { .. } => current_attr_span(1),
        W::InvalidNextHopAttribute { .. } | W::NextHopWithOnlyMpReach => current_attr_span(3),
        W::InvalidMpReachNextHop { .. }
        | W::VpnNextHopNonZeroRd { .. }
        | W::MpReachNextHopLengthMismatch { .. }
        | W::FlowSpecNextHopLengthNonZero { .. } => {
            current_attr_span(14).or_else(|| section_span("bgp.update.path_attributes"))
        }
        W::MalformedFlowSpecNlri { nlri_type, .. } => match *nlri_type {
            "mp_unreach" => current_attr_span(15),
            _ => current_attr_span(14),
        }
        .or_else(|| section_span("bgp.update.path_attributes")),
        W::FlowSpecNonRecommendedValueLength { nlri_type, .. } => match *nlri_type {
            "mp_unreach" => current_attr_span(15),
            _ => current_attr_span(14),
        }
        .or_else(|| section_span("bgp.update.path_attributes")),
        W::MalformedAsPath { .. } | W::AsPathContainsAs0 => current_attr_span(2),
        W::As4PathContainsAs0 => current_attr_span(17),
        W::UnrecognizedWellKnownAttribute { attr_type_code } => current_attr_span(*attr_type_code)
            .or_else(|| section_span("bgp.update.path_attributes")),
        W::MissingWellKnownAttribute { .. } | W::MalformedAttributeList { .. } => {
            section_span("bgp.update.path_attributes")
        }
        W::InvalidNetworkField { .. } => {
            section_span("bgp.update.nlri").or_else(|| section_span("bgp.update.withdrawn_routes"))
        }
        W::MultipleNlriCarriers { .. } => {
            section_span("bgp.update").or_else(|| section_span("bgp.update.path_attributes"))
        }
        W::TrailingBitsNonZero {
            nlri_type,
            attr_occurrence,
            ..
        } => match *nlri_type {
            "withdrawn" => section_span("bgp.update.withdrawn_routes"),
            "announced" => section_span("bgp.update.nlri"),
            "mp_reach" => attr_span(14, *attr_occurrence)
                .or_else(|| section_span("bgp.update.path_attributes")),
            "mp_unreach" => attr_span(15, *attr_occurrence)
                .or_else(|| section_span("bgp.update.path_attributes")),
            _ => None,
        },
        W::MalformedNlri { nlri_type, .. } => match *nlri_type {
            "withdrawn" => section_span("bgp.update.withdrawn_routes"),
            "announced" => section_span("bgp.update.nlri"),
            "mp_reach" => current_attr_span(14),
            "mp_unreach" => current_attr_span(15),
            _ => None,
        },
        W::OpenMyAsZero => index
            .nth("bgp.open.asn", 0)
            .or_else(|| section_span("bgp.open")),
        W::OpenHoldTimeUnacceptable { .. } => index
            .nth("bgp.open.hold_time", 0)
            .or_else(|| section_span("bgp.open")),
        W::OpenUnsupportedVersion { .. } => index
            .nth("bgp.open.version", 0)
            .or_else(|| section_span("bgp.open")),
        W::OpenBgpIdentifierZero => index
            .nth("bgp.open.bgp_identifier", 0)
            .or_else(|| section_span("bgp.open")),
        W::UnknownRouteRefreshSubtype { .. } | W::InvalidRouteRefreshLength { .. } => {
            section_span("bgp.route_refresh")
        }
        W::MultipleAddPathCapabilities { .. }
        | W::DuplicateRoleCapability { .. }
        | W::ConflictingRoleCapabilities { .. } => section_span("bgp.open"),
        W::TunnelEncapMalformedAttribute { .. }
        | W::TunnelEncapMalformedTlv { .. }
        | W::TunnelEncapNoValidTlvs { .. }
        | W::TunnelEncapMalformedEgressEndpoint { .. }
        | W::TunnelEncapMalformedSubTlv { .. }
        | W::TunnelEncapDuplicateSubTlv { .. }
        | W::TunnelEncapDisregardedSubTlv { .. } => {
            current_attr_span(23).or_else(|| section_span("bgp.update.path_attributes"))
        }
        W::PrefixSidMissingLabelIndex
        | W::PrefixSidMalformedTlv { .. }
        | W::PrefixSidTlvIgnoredForFamily { .. }
        | W::PrefixSidDuplicateTlv { .. }
        | W::PrefixSidMalformedSrv6ServiceTlv { .. }
        | W::PrefixSidInvalidSidStructure { .. }
        | W::PrefixSidIgnoredSidWithArguments { .. } => {
            current_attr_span(40).or_else(|| section_span("bgp.update.path_attributes"))
        }
        W::BierDuplicateSubDomain { .. }
        | W::BierMissingEncapsulationSubTlv { .. }
        | W::BierEncapSubTlvIgnored { .. }
        | W::BierEncapSubTlvsIgnored { .. }
        | W::BierTlvIgnored { .. }
        | W::BierDuplicateNexthopSubTlv { .. } => {
            current_attr_span(41).or_else(|| section_span("bgp.update.path_attributes"))
        }
        W::AigpMaxMetricValue => {
            current_attr_span(26).or_else(|| section_span("bgp.update.path_attributes"))
        }
        W::NhcDuplicateCharacteristic { .. }
        | W::NhcCharacteristicsOutOfOrder
        | W::NhcNextHopLessNlri { .. }
        | W::NhcLinkLocalNextHopWithoutBgpId
        | W::NhcNextHopMismatch { .. }
        | W::NhcMalformedCharacteristic { .. }
        | W::NhcDuplicateBgpId => {
            current_attr_span(39).or_else(|| section_span("bgp.update.path_attributes"))
        }
        W::MessageHeaderConnectionNotSynchronized => index
            .nth("bgp.header.marker", 0)
            .or_else(|| section_span("bgp.header")),
        W::MessageHeaderLengthTooLarge { .. } | W::MessageHeaderLengthMismatch { .. } => index
            .nth("bgp.header.length", 0)
            .or_else(|| section_span("bgp.header")),
        W::DuplicateCapability { .. }
        | W::MultipleCapabilitiesParameters { .. }
        | W::MultipleGracefulRestartCapabilities { .. }
        | W::UnsupportedOptionalParameter { .. }
        | W::MalformedCapabilityValue { .. }
        | W::LlgrWithoutGracefulRestart => section_span("bgp.open"),
        W::As4PathConfedSegmentsDiscarded { .. } => current_attr_span(17),
        W::NextHopWithMpReach | W::NextHopWithoutLegacyNlri => current_attr_span(3),
        W::InvalidShutdownCommunicationSubcode { .. }
        | W::ShutdownCommunicationMalformedLength { .. }
        | W::ShutdownCommunicationInvalidUtf8 { .. }
        | W::UnexpectedMessageTypeDataLength { .. } => {
            section_span("bgp.notification.data").or_else(|| section_span("bgp.notification"))
        }
        W::TransportClassInvalidExtendedCommunity { .. } | W::FlowSpecRedirectToIpv4Ignored => {
            current_attr_span(16).or_else(|| section_span("bgp.update.path_attributes"))
        }
        W::FlowSpecRedirectToIpv6Ignored => {
            current_attr_span(25).or_else(|| section_span("bgp.update.path_attributes"))
        }
        W::ClassfulTransportPrefixSidTransposition => {
            current_attr_span(40).or_else(|| section_span("bgp.update.path_attributes"))
        }
        W::BmpMissingRequiredTlv { .. }
        | W::BmpRouteMirroringNoTlvs
        | W::BmpRouteMirroringErroredPduWithoutBgpMessage
        | W::BmpStatsReportEmpty
        | W::BmpStatsInvalidLength { .. }
        | W::BmpStatsDuplicateGlobal { .. }
        | W::BmpStatsDuplicateAfiSafi { .. }
        | W::BmpStatsPeerTypeMismatch { .. }
        | W::BmpStatsCountDiscrepancy { .. }
        | W::BmpPeerUpInvalidVrTableNameLength { .. }
        | W::BmpPeerUpInvalidVrTableNameUtf8 { .. }
        | W::BmpLocalRibPeerUpMissingFourOctetAs
        | W::BmpLocalRibPeerUpMissingAddressFamily
        | W::BmpLocalRibPeerDownInvalidReason { .. }
        | W::BmpLocallySourcedRouteNotLocalRib => None,
        W::RouteRefreshOrfInvalidMaxLen { .. } | W::RouteRefreshOrfMalformed { .. } => {
            section_span("bgp.route_refresh")
        }
        W::GeoPeerTableMixedNanCoordinates { .. } => None,
        W::BgpsecPathMalformed { .. }
        | W::BgpsecSecurePathUnassignedFlags { .. }
        | W::BgpsecSignatureSegmentCountMismatch { .. } => {
            current_attr_span(33).or_else(|| section_span("bgp.update.path_attributes"))
        }
        W::BgpsecPathWithAsPath => current_attr_span(33)
            .or_else(|| current_attr_span(2))
            .or_else(|| section_span("bgp.update.path_attributes")),
        W::BgpsecPrefixNotInMpReach => {
            current_attr_span(33).or_else(|| section_span("bgp.update.nlri"))
        }
        W::BgpsecUpdateMultiplePrefixes { .. } => current_attr_span(33)
            .or_else(|| current_attr_span(14))
            .or_else(|| section_span("bgp.update.path_attributes")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::net::IpAddr;
    use std::str::FromStr;

    fn update_record(attributes: Attributes) -> MrtRecord {
        MrtRecord {
            common_header: CommonHeader {
                timestamp: 1_700_000_000,
                microsecond_timestamp: None,
                entry_type: EntryType::BGP4MP,
                entry_subtype: Bgp4MpType::MessageAs4 as u16,
                length: 0,
            },
            message: MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(Bgp4MpMessage {
                msg_type: Bgp4MpType::MessageAs4,
                peer_asn: Asn::new_32bit(64496),
                local_asn: Asn::new_32bit(64497),
                interface_index: 0,
                peer_ip: IpAddr::from_str("192.0.2.1").unwrap(),
                local_ip: IpAddr::from_str("192.0.2.2").unwrap(),
                bgp_message: BgpMessage::Update(BgpUpdateMessage {
                    withdrawn_prefixes: vec![],
                    attributes,
                    announced_prefixes: vec![NetworkPrefix::from_str("203.0.113.0/24").unwrap()],
                }),
            })),
        }
    }

    fn valid_attributes() -> Attributes {
        let mut attributes = Attributes::default();
        attributes.add_attr(AttributeValue::Origin(Origin::IGP).into());
        attributes.add_attr(AttributeValue::AsPath(AsPath::from_sequence([64500])).into());
        attributes
            .add_attr(AttributeValue::NextHop(IpAddr::from_str("192.0.2.254").unwrap()).into());
        attributes
    }

    fn update_wire_body(withdrawn: &[u8], attributes: &[u8], announced: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&(withdrawn.len() as u16).to_be_bytes());
        body.extend_from_slice(withdrawn);
        body.extend_from_slice(&(attributes.len() as u16).to_be_bytes());
        body.extend_from_slice(attributes);
        body.extend_from_slice(announced);
        body
    }

    fn bgp4mp_update_wire(withdrawn: &[u8], attributes: &[u8], announced: &[u8]) -> Vec<u8> {
        let update_body = update_wire_body(withdrawn, attributes, announced);
        bgp4mp_message_wire(BgpMessageType::UPDATE, &update_body)
    }

    fn bgp4mp_route_refresh_wire(subtype: u8, orf_data: &[u8]) -> Vec<u8> {
        let mut refresh_body = vec![0x00, 0x01, subtype, 0x01];
        refresh_body.extend_from_slice(orf_data);
        bgp4mp_message_wire(BgpMessageType::ROUTE_REFRESH, &refresh_body)
    }

    fn bgp4mp_message_wire(msg_type: BgpMessageType, msg_body: &[u8]) -> Vec<u8> {
        let mut bgp_message = vec![0xff; 16];
        bgp_message.extend_from_slice(&((19 + msg_body.len()) as u16).to_be_bytes());
        bgp_message.push(msg_type as u8);
        bgp_message.extend_from_slice(msg_body);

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

    fn valid_update_attributes_wire() -> Vec<u8> {
        vec![
            0x40, 0x01, 0x01, 0x00, // ORIGIN = IGP
            0x40, 0x02, 0x00, // AS_PATH = empty
            0x40, 0x03, 0x04, 192, 0, 2, 254, // NEXT_HOP
        ]
    }

    fn assert_wire_validation(
        wire: Vec<u8>,
        expected_warning: impl Fn(&BgpValidationWarning) -> bool,
    ) {
        let mut iter = BgpkitParser::from_reader(Cursor::new(wire.clone())).into_diagnostic_iter();
        match iter.next().unwrap() {
            DiagnosticEvent::Record { warnings, raw, .. } => {
                assert!(
                    warnings.iter().any(expected_warning),
                    "expected validation warning, got {warnings:?}"
                );
                assert_eq!(raw.raw_bytes().as_ref(), wire.as_slice());
            }
            event => panic!("expected record event with warnings, got {event:?}"),
        }
        assert!(iter.next().is_none());
    }

    #[test]
    fn diagnostic_iterator_flags_unknown_route_refresh_subtype() {
        // RFC 7313 Section 5: subtype other than 0-2 is ignored on the wire
        let wire = bgp4mp_route_refresh_wire(3, &[]);
        assert_wire_validation(wire, |warning| {
            matches!(
                warning,
                BgpValidationWarning::UnknownRouteRefreshSubtype { subtype: 3 }
            )
        });
    }

    #[test]
    fn diagnostic_iterator_flags_borr_with_trailing_data() {
        // RFC 7313 Section 5: a BoRR/EoRR body must be exactly 4 bytes
        let wire = bgp4mp_route_refresh_wire(1, &[0xDE, 0xAD]);
        assert_wire_validation(wire, |warning| {
            matches!(
                warning,
                BgpValidationWarning::InvalidRouteRefreshLength {
                    subtype: 1,
                    length: 6
                }
            )
        });
    }

    #[test]
    fn diagnostic_iterator_passes_normal_route_refresh_with_orf_data_clean() {
        // A normal (subtype 0) refresh may carry ORF data (RFC 5291)
        let wire = bgp4mp_route_refresh_wire(0, &[0x01, 0x80, 0x00, 0x01, 0xaa]);
        let mut iter = BgpkitParser::from_reader(Cursor::new(wire)).into_diagnostic_iter();
        match iter.next().unwrap() {
            DiagnosticEvent::Record {
                record, warnings, ..
            } => {
                assert!(warnings.is_empty());
                assert!(matches!(
                    record.message,
                    MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(Bgp4MpMessage {
                        bgp_message: BgpMessage::RouteRefresh(_),
                        ..
                    }))
                ));
            }
            event => panic!("expected clean record event, got {event:?}"),
        }
        assert!(iter.next().is_none());
    }

    #[test]
    fn diagnostic_iterator_yields_clean_record() {
        let wire = update_record(valid_attributes()).encode().unwrap().to_vec();
        let mut iter = BgpkitParser::from_reader(Cursor::new(wire)).into_diagnostic_iter();

        match iter.next().unwrap() {
            DiagnosticEvent::Record {
                record, warnings, ..
            } => {
                assert!(warnings.is_empty());
                assert!(matches!(record.message, MrtMessage::Bgp4Mp(_)));
            }
            event => panic!("expected clean record event, got {event:?}"),
        }
        assert!(iter.next().is_none());
    }

    #[test]
    fn diagnostic_iterator_yields_validation_with_original_bytes() {
        let wire = update_record(Attributes::default())
            .encode()
            .unwrap()
            .to_vec();
        let mut iter = BgpkitParser::from_reader(Cursor::new(wire.clone())).into_diagnostic_iter();

        match iter.next().unwrap() {
            DiagnosticEvent::Record {
                record,
                warnings,
                raw,
                ..
            } => {
                assert!(matches!(record.message, MrtMessage::Bgp4Mp(_)));
                assert!(warnings.iter().any(|warning| {
                    matches!(
                        warning,
                        BgpValidationWarning::MissingWellKnownAttribute {
                            attr_type: AttrType::ORIGIN
                        }
                    )
                }));
                assert_eq!(raw.raw_bytes().as_ref(), wire.as_slice());
            }
            event => panic!("expected record event with warnings, got {event:?}"),
        }
    }

    #[test]
    fn diagnostic_iterator_preserves_body_error_and_continues() {
        let header = CommonHeader {
            timestamp: 2,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP,
            entry_subtype: 0,
            length: 4,
        };
        let mut input = header.encode().to_vec();
        input.extend_from_slice(&[0xff; 4]);
        let invalid_record = input.clone();
        input.extend_from_slice(&update_record(valid_attributes()).encode().unwrap());

        let mut iter = BgpkitParser::from_reader(Cursor::new(input)).into_diagnostic_iter();
        match iter.next().unwrap() {
            DiagnosticEvent::ParseError {
                common_header,
                raw_bytes,
                ..
            } => {
                assert_eq!(common_header, Some(header));
                assert_eq!(raw_bytes.as_deref(), Some(invalid_record.as_slice()));
            }
            event => panic!("expected parse error event, got {event:?}"),
        }
        assert!(matches!(iter.next(), Some(DiagnosticEvent::Record { .. })));
        assert!(iter.next().is_none());
    }

    #[test]
    fn diagnostic_iterator_preserves_partial_body_context() {
        let header = CommonHeader {
            timestamp: 3,
            microsecond_timestamp: None,
            entry_type: EntryType::BGP4MP,
            entry_subtype: 0,
            length: 4,
        };
        let mut input = header.encode().to_vec();
        input.extend_from_slice(&[0, 1]);

        match BgpkitParser::from_reader(Cursor::new(input.clone()))
            .into_diagnostic_iter()
            .next()
            .unwrap()
        {
            DiagnosticEvent::ParseError {
                common_header,
                raw_bytes,
                ..
            } => {
                assert_eq!(common_header, Some(header));
                assert_eq!(raw_bytes.as_deref(), Some(input.as_slice()));
            }
            event => panic!("expected parse error event, got {event:?}"),
        }
    }

    #[test]
    fn diagnostic_iterator_parse_error_carries_partial_tree() {
        // A BGP4MP record whose UPDATE body is truncated: the partial tree
        // must still walk the header, subheader, and BGP message header.
        let mut bgp = vec![0xFF; 16];
        bgp.extend_from_slice(&21u16.to_be_bytes()); // claims 2 body bytes
        bgp.push(2);
        bgp.extend_from_slice(&[0x00]); // only 1 of 2 withdrawn-length bytes

        let mut body = Vec::new();
        body.extend_from_slice(&64496u32.to_be_bytes());
        body.extend_from_slice(&64497u32.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&1u16.to_be_bytes());
        body.extend_from_slice(&[192, 0, 2, 1]);
        body.extend_from_slice(&[192, 0, 2, 2]);
        body.extend_from_slice(&bgp);

        let mut wire = CommonHeader {
            timestamp: 1,
            microsecond_timestamp: None,
            entry_type: EntryType::BGP4MP,
            entry_subtype: Bgp4MpType::MessageAs4 as u16,
            length: body.len() as u32,
        }
        .encode()
        .to_vec();
        wire.extend_from_slice(&body);

        match BgpkitParser::from_reader(Cursor::new(wire))
            .into_diagnostic_iter()
            .next()
            .unwrap()
        {
            DiagnosticEvent::ParseError { partial, .. } => {
                let partial = partial.expect("partial tree on parse error");
                assert!(partial.find("mrt.header.type").is_some());
                assert!(partial.find("mrt.bgp4mp.peer_asn").is_some());
                assert!(partial.find("bgp.header.marker").is_some());
                assert!(partial.find("bgp.update.path_attributes").is_none());
            }
            event => panic!("expected parse error event, got {event:?}"),
        }
    }

    #[test]
    fn diagnostic_iterator_terminates_after_framing_error() {
        let header = CommonHeader {
            timestamp: 3,
            microsecond_timestamp: None,
            entry_type: EntryType::BGP4MP,
            entry_subtype: Bgp4MpType::MessageAs4 as u16,
            length: 16 * 1024 * 1024 + 1,
        };
        let mut input = header.encode().to_vec();
        input.extend_from_slice(&update_record(valid_attributes()).encode().unwrap());

        let mut iter = BgpkitParser::from_reader(Cursor::new(input)).into_diagnostic_iter();
        match iter.next().unwrap() {
            DiagnosticEvent::ParseError {
                common_header,
                raw_bytes,
                ..
            } => {
                assert_eq!(common_header, Some(header));
                assert_eq!(raw_bytes.as_deref(), Some(header.encode().as_ref()));
            }
            event => panic!("expected parse error event, got {event:?}"),
        }
        assert!(iter.next().is_none());
    }

    #[test]
    fn diagnostic_iterator_continues_after_unknown_entry_type() {
        // An unknown entry type is skipped whole, so the reader is still on a
        // record boundary and the following record must be reported.
        let mut unknown = vec![
            0, 0, 0, 1, // timestamp
            0x77, 0x77, // unknown entry type
            0, 0, // subtype
            0, 0, 0, 20, // length
        ];
        unknown.extend_from_slice(&[0, 0, 0, 1, 0, 5, 0, 7, 0, 0, 0, 32]);
        unknown.extend_from_slice(&[0xaa; 8]);
        let mut input = unknown.clone();
        input.extend_from_slice(&update_record(valid_attributes()).encode().unwrap());

        let mut iter = BgpkitParser::from_reader(Cursor::new(input)).into_diagnostic_iter();
        match iter.next().unwrap() {
            DiagnosticEvent::ParseError {
                error,
                common_header,
                raw_bytes,
                ..
            } => {
                assert!(matches!(error, ParserError::ParseError(_)));
                assert_eq!(common_header, None);
                assert_eq!(raw_bytes.as_deref(), Some(unknown.as_slice()));
            }
            event => panic!("expected parse error event, got {event:?}"),
        }
        assert!(matches!(iter.next(), Some(DiagnosticEvent::Record { .. })));
        assert!(iter.next().is_none());
    }

    #[test]
    fn diagnostic_iterator_terminates_after_truncated_unknown_entry_type() {
        // The declared body outruns the stream, so no boundary is known and the
        // iterator must not poll again.
        let input = vec![
            0, 0, 0, 1, // timestamp
            0x77, 0x77, // unknown entry type
            0, 0, // subtype
            0, 0, 0, 8, // length, but only 4 body bytes follow
            1, 2, 3, 4,
        ];

        let mut iter = BgpkitParser::from_reader(Cursor::new(input.clone())).into_diagnostic_iter();
        match iter.next().unwrap() {
            DiagnosticEvent::ParseError { raw_bytes, .. } => {
                assert_eq!(raw_bytes.as_deref(), Some(input.as_slice()));
            }
            event => panic!("expected parse error event, got {event:?}"),
        }
        assert!(iter.next().is_none());
    }

    #[test]
    fn diagnostic_iterator_preserves_invalid_header_bytes() {
        let invalid_header = vec![
            0, 0, 0, 1, // timestamp
            0xff, 0xff, // unknown entry type
            0, 0, // subtype
            0, 0, 0, 0, // length
        ];

        match BgpkitParser::from_reader(Cursor::new(invalid_header.clone()))
            .into_diagnostic_iter()
            .next()
            .unwrap()
        {
            DiagnosticEvent::ParseError {
                common_header,
                raw_bytes,
                partial,
                ..
            } => {
                assert_eq!(common_header, None);
                assert_eq!(raw_bytes.as_deref(), Some(invalid_header.as_slice()));
                // The bytes still frame a 12-byte header, so the partial tree
                // walks the header fields but nothing beyond them.
                let partial = partial.unwrap();
                assert!(partial.find("mrt.header.type").is_some());
                assert!(partial.find("mrt.body").is_none());
            }
            event => panic!("expected parse error event, got {event:?}"),
        }
    }

    #[test]
    fn diagnostic_iterator_ignores_filters() {
        let wire = update_record(valid_attributes()).encode().unwrap().to_vec();
        let parser = BgpkitParser::from_reader(Cursor::new(wire))
            .add_filter("prefix", "198.51.100.0/24")
            .unwrap();

        assert!(matches!(
            parser.into_diagnostic_iter().next(),
            Some(DiagnosticEvent::Record { .. })
        ));
    }

    #[test]
    fn diagnostic_iterator_reports_wire_level_nlri_warnings_and_continues() {
        let malformed_nlri = [0xc8, 0x01];
        let invalid_wire = bgp4mp_update_wire(
            &malformed_nlri,
            &valid_update_attributes_wire(),
            &malformed_nlri,
        );
        let mut input = invalid_wire.clone();
        input.extend_from_slice(&update_record(valid_attributes()).encode().unwrap());

        let mut iter = BgpkitParser::from_reader(Cursor::new(input)).into_diagnostic_iter();
        match iter.next().unwrap() {
            DiagnosticEvent::Record { warnings, raw, .. } => {
                assert!(warnings.iter().any(|warning| {
                    matches!(
                        warning,
                        BgpValidationWarning::MalformedNlri {
                            nlri_type: "withdrawn",
                            raw_bytes,
                            ..
                        } if raw_bytes == &malformed_nlri
                    )
                }));
                assert!(warnings.iter().any(|warning| {
                    matches!(
                        warning,
                        BgpValidationWarning::MalformedNlri {
                            nlri_type: "announced",
                            raw_bytes,
                            ..
                        } if raw_bytes == &malformed_nlri
                    )
                }));
                assert_eq!(raw.raw_bytes().as_ref(), invalid_wire.as_slice());
            }
            event => panic!("expected record event with warnings, got {event:?}"),
        }
        assert!(matches!(iter.next(), Some(DiagnosticEvent::Record { .. })));
        assert!(iter.next().is_none());
    }

    #[test]
    fn diagnostic_iterator_reports_wire_level_attribute_warnings() {
        let announced = [0x18, 10, 0, 0];
        let mut flags_and_duplicate = valid_update_attributes_wire();
        flags_and_duplicate[0] = 0x80;
        flags_and_duplicate.extend_from_slice(&[0x40, 0x01, 0x01, 0x00]);
        assert_wire_validation(
            bgp4mp_update_wire(&[], &flags_and_duplicate, &announced),
            |warning| {
                matches!(
                    warning,
                    BgpValidationWarning::AttributeFlagsError {
                        attr_type: AttrType::ORIGIN,
                        ..
                    }
                )
            },
        );
        assert_wire_validation(
            bgp4mp_update_wire(&[], &flags_and_duplicate, &announced),
            |warning| {
                matches!(
                    warning,
                    BgpValidationWarning::DuplicateAttribute {
                        attr_type: AttrType::ORIGIN
                    }
                )
            },
        );

        let mut invalid_origin = valid_update_attributes_wire();
        invalid_origin[3] = 3;
        assert_wire_validation(
            bgp4mp_update_wire(&[], &invalid_origin, &announced),
            |warning| matches!(warning, BgpValidationWarning::MalformedAttributeList { .. }),
        );

        let malformed_as_path = vec![
            0x40, 0x01, 0x01, 0x00, // ORIGIN = IGP
            0x40, 0x02, 0x02, 0x02, 0x01, // AS_PATH segment lacks its ASN
            0x40, 0x03, 0x04, 192, 0, 2, 254, // NEXT_HOP
        ];
        assert_wire_validation(
            bgp4mp_update_wire(&[], &malformed_as_path, &announced),
            |warning| matches!(warning, BgpValidationWarning::MalformedAsPath { .. }),
        );

        let invalid_next_hop = vec![
            0x40, 0x01, 0x01, 0x00, // ORIGIN = IGP
            0x40, 0x02, 0x00, // AS_PATH = empty
            0x40, 0x03, 0x03, 192, 0, 2, // NEXT_HOP has the wrong length
        ];
        assert_wire_validation(
            bgp4mp_update_wire(&[], &invalid_next_hop, &announced),
            |warning| {
                matches!(
                    warning,
                    BgpValidationWarning::AttributeLengthError {
                        attr_type: AttrType::NEXT_HOP,
                        ..
                    }
                )
            },
        );
    }

    #[test]
    fn diagnostic_iterator_collects_table_dump_batch_and_rib_warnings() {
        let table_dump_messages = vec![
            TableDumpMessage {
                view_number: 0,
                sequence_number: 1,
                prefix: NetworkPrefix::from_str("192.0.2.0/24").unwrap(),
                status: 1,
                originated_time: 1,
                peer_ip: IpAddr::from_str("192.0.2.1").unwrap(),
                peer_asn: Asn::new_16bit(64512),
                attributes: Attributes::default(),
            },
            TableDumpMessage {
                view_number: 0,
                sequence_number: 1,
                prefix: NetworkPrefix::from_str("198.51.100.0/24").unwrap(),
                status: 1,
                originated_time: 2,
                peer_ip: IpAddr::from_str("192.0.2.2").unwrap(),
                peer_asn: Asn::new_16bit(64513),
                attributes: Attributes::default(),
            },
        ];
        let table_dump_record = MrtRecord {
            common_header: CommonHeader {
                timestamp: 1,
                microsecond_timestamp: None,
                entry_type: EntryType::TABLE_DUMP,
                entry_subtype: 1,
                length: 0,
            },
            message: MrtMessage::TableDumpMessageBatch(table_dump_messages),
        };
        let table_dump_wire = table_dump_record.encode().unwrap().to_vec();
        match BgpkitParser::from_reader(Cursor::new(table_dump_wire.clone()))
            .into_diagnostic_iter()
            .next()
            .unwrap()
        {
            DiagnosticEvent::Record {
                record, warnings, ..
            } => {
                assert!(matches!(
                    record.message,
                    MrtMessage::TableDumpMessageBatch(_)
                ));
                assert_eq!(warnings.len(), 6);
            }
            event => panic!("expected record event, got {event:?}"),
        }

        let rib_record = MrtRecord {
            common_header: CommonHeader {
                timestamp: 2,
                microsecond_timestamp: None,
                entry_type: EntryType::TABLE_DUMP_V2,
                entry_subtype: TableDumpV2Type::RibIpv4Unicast as u16,
                length: 0,
            },
            message: MrtMessage::TableDumpV2Message(TableDumpV2Message::RibAfi(RibAfiEntries {
                rib_type: TableDumpV2Type::RibIpv4Unicast,
                sequence_number: 1,
                prefix: NetworkPrefix::from_str("203.0.113.0/24").unwrap(),
                rib_entries: vec![RibEntry {
                    peer_index: 0,
                    originated_time: 1,
                    path_id: None,
                    attributes: Attributes::default(),
                }],
            })),
        };
        let rib_wire = rib_record.encode().unwrap().to_vec();
        match BgpkitParser::from_reader(Cursor::new(rib_wire))
            .into_diagnostic_iter()
            .next()
            .unwrap()
        {
            DiagnosticEvent::Record { warnings, .. } => {
                assert_eq!(warnings.len(), 3);
            }
            event => panic!("expected record event, got {event:?}"),
        }
    }

    #[test]
    fn with_dissection_attaches_tree_and_spans() {
        // Attribute flags error on ORIGIN: the spanned warning must point at
        // the first ORIGIN attribute node's byte range.
        let announced = [0x18, 10, 0, 0];
        let mut bad_flags = valid_update_attributes_wire();
        bad_flags[0] = 0x80;
        let wire = bgp4mp_update_wire(&[], &bad_flags, &announced);

        let mut iter = BgpkitParser::from_reader(Cursor::new(wire))
            .into_diagnostic_iter()
            .with_dissection();
        match iter.next().unwrap() {
            DissectedDiagnosticEvent::Record { warnings, tree, .. } => {
                // MRT header, BGP4MP subheader, and BGP layers all present
                assert!(tree.find("mrt.header.type").is_some());
                assert!(tree.find("mrt.bgp4mp.peer_asn").is_some());
                assert!(tree.find("bgp.header.type").is_some());
                assert!(tree.find("bgp.attr.1").is_some());

                let origin = tree.find("bgp.attr.1").unwrap();
                assert_eq!(warnings.len(), 1);
                assert!(matches!(
                    warnings[0].warning,
                    BgpValidationWarning::AttributeFlagsError { .. }
                ));
                assert_eq!(warnings[0].span, origin.span());
            }
            event => panic!("expected dissected record event, got {event:?}"),
        }
    }

    #[test]
    fn with_dissection_anchors_duplicate_to_second_occurrence() {
        // Two ORIGIN attributes: the duplicate warning and its companion
        // flags warning both belong to the SECOND occurrence.
        let mut attrs = Vec::new();
        attrs.extend_from_slice(&[0x40, 0x01, 0x01, 0x00]); // first, clean
        attrs.extend_from_slice(&[0x80, 0x01, 0x01, 0x00]); // duplicate, bad flags
        let announced = [0x18, 10, 0, 0];
        let wire = bgp4mp_update_wire(&[], &attrs, &announced);

        let mut iter = BgpkitParser::from_reader(Cursor::new(wire))
            .into_diagnostic_iter()
            .with_dissection();
        match iter.next().unwrap() {
            DissectedDiagnosticEvent::Record { warnings, tree, .. } => {
                let mut origins = Vec::new();
                tree.find_all("bgp.attr.1", &mut origins);
                assert_eq!(origins.len(), 2, "two ORIGIN attributes on the wire");

                let duplicate = warnings
                    .iter()
                    .find(|w| matches!(w.warning, BgpValidationWarning::DuplicateAttribute { .. }))
                    .expect("duplicate warning");
                // NTH-occurrence anchoring: the duplicate points at #2
                assert_eq!(duplicate.span, origins[1].span());

                // The flags error accompanying the duplicate header must
                // also anchor to the second occurrence, not the first.
                let flags = warnings
                    .iter()
                    .find(|w| matches!(w.warning, BgpValidationWarning::AttributeFlagsError { .. }))
                    .expect("flags warning");
                assert_eq!(flags.span, origins[1].span());
            }
            event => panic!("expected dissected record event, got {event:?}"),
        }
    }

    #[test]
    fn with_dissection_passes_through_parse_error_partial() {
        // A truncated record still yields a ParseError carrying the partial
        // tree through the dissecting iterator.
        let header = CommonHeader {
            timestamp: 3,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP,
            entry_subtype: 0,
            length: 4,
        };
        let mut input = header.encode().to_vec();
        input.extend_from_slice(&[0xff; 4]);
        input.extend_from_slice(&update_record(valid_attributes()).encode().unwrap());

        let mut iter = BgpkitParser::from_reader(Cursor::new(input))
            .into_diagnostic_iter()
            .with_dissection();
        match iter.next().unwrap() {
            DissectedDiagnosticEvent::ParseError { partial, .. } => {
                assert!(partial.is_some());
            }
            event => panic!("expected dissected parse error event, got {event:?}"),
        }
        assert!(matches!(
            iter.next(),
            Some(DissectedDiagnosticEvent::Record { .. })
        ));
    }

    #[test]
    fn record_validation_warnings_reachable_from_crate_root() {
        // Regression: the helper must be re-exported, not just declared pub
        // in a private module. It reports the findings stored on the parsed
        // attributes, so attach one directly.
        let record = update_record(valid_attributes());
        assert!(crate::record_validation_warnings(&record).is_empty());

        let mut attributes = Attributes::default();
        attributes.add_validation_warning(BgpValidationWarning::MissingWellKnownAttribute {
            attr_type: AttrType::ORIGIN,
        });
        let flagged = update_record(attributes);
        assert_eq!(crate::record_validation_warnings(&flagged).len(), 1);
    }

    #[test]
    fn with_dissection_spans_nlri_warning() {
        let malformed_nlri = [0xc8, 0x01];
        let mut body = Vec::new();
        body.extend_from_slice(&(malformed_nlri.len() as u16).to_be_bytes());
        body.extend_from_slice(&malformed_nlri);
        body.extend_from_slice(&(valid_update_attributes_wire().len() as u16).to_be_bytes());
        body.extend_from_slice(&valid_update_attributes_wire());
        let wire = bgp4mp_message_wire(BgpMessageType::UPDATE, &body);

        let mut iter = BgpkitParser::from_reader(Cursor::new(wire))
            .into_diagnostic_iter()
            .with_dissection();
        match iter.next().unwrap() {
            DissectedDiagnosticEvent::Record { warnings, tree, .. } => {
                let withdrawn = tree.find("bgp.update.withdrawn_routes").unwrap();
                let warning = warnings
                    .iter()
                    .find(|w| {
                        matches!(
                            w.warning,
                            BgpValidationWarning::MalformedNlri {
                                nlri_type: "withdrawn",
                                ..
                            }
                        )
                    })
                    .expect("withdrawn NLRI warning");
                assert_eq!(warning.span, withdrawn.span());
            }
            event => panic!("expected dissected record event, got {event:?}"),
        }
    }
}
